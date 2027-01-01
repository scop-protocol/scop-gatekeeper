import { SCOPHttpError } from "../auth/dpop.js";
import type {
  AuthState,
  GuestCategory,
  HostState,
  MotionState,
  PluginEndpointDescriptor,
  SCOPAccessEndpoint,
  SCOPAccessRequest,
  SCOPAccessResponse,
  SCOPGatekeeperPolicy,
  SCOPMode,
  SCOPTier,
} from "../types.js";

const AUTOMOTIVE_UNSAFE_MOTION_STATES: ReadonlySet<MotionState> = new Set([
  "driving",
  "moving",
  "unknown",
]);

const IOT_TRANSPORT_PREFIXES = ["coap-", "mqtt-", "matter-"] as const;

export function classifyProtocolCategory(
  protocol: string,
  descriptor?: PluginEndpointDescriptor
): GuestCategory {
  if (descriptor?.category) {
    return descriptor.category;
  }
  if (protocol.startsWith("mcp-")) return "mcp_tools";
  if (
    protocol.startsWith("webrtc-") ||
    protocol.startsWith("coap-") ||
    protocol.startsWith("mqtt-") ||
    protocol.startsWith("matter-")
  ) {
    return "transport";
  }
  if (
    protocol.startsWith("matrix-") ||
    protocol.startsWith("xmpp-") ||
    protocol.startsWith("mls-")
  ) {
    return "messaging";
  }
  if (protocol.endsWith("-bridge")) return "social_bridge";
  if (protocol === "sandboxed-intake-form") return "intake";
  return "unclassified";
}

function isPhysicalIotOrCustomTransport(protocol: string): boolean {
  if (IOT_TRANSPORT_PREFIXES.some((prefix) => protocol.startsWith(prefix))) {
    return true;
  }
  // Custom domain/vendor-namespaced transports (e.g., com.acme.energy-v1, x-vendor-*)
  if (protocol.includes(".") || protocol.startsWith("x-")) {
    return true;
  }
  return false;
}

export interface IntersectionInput {
  policy: SCOPGatekeeperPolicy;
  authState: AuthState;
  hostState: HostState;
  request: SCOPAccessRequest;
  gatekeeperUri: string;
  pluginCatalog: ReadonlyMap<string, PluginEndpointDescriptor>;
  signSessionToken: (params: {
    sub: string;
    aud: string;
    scopProtocol: string;
    jkt: string;
    policyEpoch: number;
    expiresInSeconds: number;
    deviceTrust: HostState["device_trust"];
    permittedTools?: string[];
  }) => Promise<string>;
  guestSessionUri?: string;
}

export interface IntersectionResult {
  httpStatus: 200;
  body: SCOPAccessResponse;
  linkHeaders: string[];
}

export async function evaluateCapabilityIntersection(
  input: IntersectionInput
): Promise<IntersectionResult> {
  const {
    policy,
    authState,
    hostState,
    request,
    gatekeeperUri,
    pluginCatalog,
    signSessionToken,
    guestSessionUri,
  } = input;

  const activeMode: SCOPMode = hostState.current_mode_override ?? policy.currentMode;
  const policyEpoch = hostState.policy_epoch ?? 1;

  // Stage 1: Tier Resolution (InnerCircle > Business > Unknown)
  let matchedTier: SCOPTier = "Unknown";
  if (authState.dpop_verified && authState.solid_oidc_issuer_verified && authState.authenticated_webid) {
    const caller = authState.authenticated_webid;
    if (policy.tiers.InnerCircle.members.includes(caller)) {
      matchedTier = "InnerCircle";
    } else if (policy.tiers.Business.members.includes(caller)) {
      matchedTier = "Business";
    }
  }

  // Stage 1b: Ephemeral guest tier suppression
  if (
    hostState.device_trust === "ephemeral_guest" &&
    policy.guestDevicePolicy?.suppressedTiers?.includes(matchedTier as "InnerCircle" | "Business")
  ) {
    matchedTier = "Unknown";
  }

  const tierRule = policy.tiers[matchedTier];
  const modeOverride = policy.modeOverrides?.[activeMode];

  // Stage 2: Availability Mode Filter
  if (
    (activeMode === "EmergencyOnly" && (matchedTier === "Business" || matchedTier === "Unknown")) ||
    (matchedTier !== "InnerCircle" && modeOverride?.deniedTiers?.includes(matchedTier))
  ) {
    throw new SCOPHttpError({
      type: "https://w3id.org/scop/problems/policy-denied",
      title: "Capability Access Denied by Active Policy Mode",
      status: 403,
      error_code: "policy_denied",
      detail: "The Principal's Gatekeeper does not accept requests for this trust tier at this time.",
    });
  }

  let survivingChannels = [...tierRule.allowedChannels];
  let survivingTools = [...tierRule.allowedTools];

  if (matchedTier === "Business" && (activeMode === "FocusWork" || activeMode === "Traveling")) {
    survivingChannels = survivingChannels.filter(
      (ch) => ch !== "webrtc-video" && ch !== "webrtc-audio"
    );
  } else if (matchedTier === "InnerCircle" && activeMode === "EmergencyOnly") {
    const explicitModeAllowed = new Set(modeOverride?.allowedChannels ?? []);
    survivingChannels = survivingChannels.filter((ch) => {
      if (ch === "webrtc-video") return explicitModeAllowed.has(ch);
      if (isPhysicalIotOrCustomTransport(ch)) return explicitModeAllowed.has(ch);
      return true;
    });
  }

  if (modeOverride?.suppressedChannels && modeOverride.suppressedChannels.length > 0) {
    const suppressed = new Set(modeOverride.suppressedChannels);
    survivingChannels = survivingChannels.filter((ch) => !suppressed.has(ch));
  }

  // Stage 3: Guest Category & Projection Overlay
  if (hostState.device_trust === "ephemeral_guest" && policy.guestDevicePolicy) {
    const permittedCategories = new Set(policy.guestDevicePolicy.permittedCategories);
    const allowedSocialProjections = new Set(policy.guestDevicePolicy.allowedSocialProjections);

    survivingChannels = survivingChannels.filter((ch) => {
      const descriptor = pluginCatalog.get(ch);
      const category = classifyProtocolCategory(ch, descriptor);
      if (category === "unclassified") return false;
      if (!permittedCategories.has(category)) return false;
      if (
        (category === "social_bridge" || category === "messaging") &&
        allowedSocialProjections.size > 0 &&
        !allowedSocialProjections.has(ch)
      ) {
        return false;
      }
      return true;
    });
  }

  // Stage 4: Hardware Availability & Fail-Closed Physical Safety Guard
  const installedPlugins = new Set(hostState.installed_plugins);
  survivingChannels = survivingChannels.filter((ch) => installedPlugins.has(ch));

  let effectiveMotionState: MotionState = hostState.motion_state;
  const telemetryStale =
    hostState.telemetry_age_seconds !== undefined && hostState.telemetry_age_seconds > 5;
  if (hostState.sensor_conflict || telemetryStale) {
    effectiveMotionState = "unknown";
  }

  const channelConstraints = new Map<string, string>();
  const isAutomotiveUnsafe =
    (hostState.device_type === "vehicle" || hostState.device_type === "mobile") &&
    AUTOMOTIVE_UNSAFE_MOTION_STATES.has(effectiveMotionState);

  let videoSuppressedBySafety = false;
  if (isAutomotiveUnsafe && survivingChannels.includes("webrtc-video")) {
    survivingChannels = survivingChannels.filter((ch) => ch !== "webrtc-video");
    videoSuppressedBySafety = true;
  }

  if (videoSuppressedBySafety && survivingChannels.includes("webrtc-audio")) {
    channelConstraints.set(
      "webrtc-audio",
      "Video suppressed by automotive motion safety interlock."
    );
  }

  // Stage 5: Caller Protocol Intersection
  const callerProtocols = new Set(request.supported_protocols);
  const intersectedChannels = survivingChannels.filter((ch) => callerProtocols.has(ch));
  const nonIntakeChannels = intersectedChannels.filter((ch) => ch !== "sandboxed-intake-form");

  // Unknown tier or zero non-intake channels -> check restricted_fallback
  if (matchedTier === "Unknown" || nonIntakeChannels.length === 0) {
    const unknownAllowsIntake =
      policy.tiers.Unknown.allowedChannels.includes("sandboxed-intake-form") &&
      installedPlugins.has("sandboxed-intake-form");

    if (
      unknownAllowsIntake &&
      (matchedTier === "Unknown" ||
        intersectedChannels.includes("sandboxed-intake-form") ||
        callerProtocols.has("sandboxed-intake-form"))
    ) {
      const intakeDescriptor = pluginCatalog.get("sandboxed-intake-form");
      if (!intakeDescriptor) {
        throw new SCOPHttpError({
          type: "https://w3id.org/scop/problems/empty-intersection",
          title: "No Compatible Endpoint Plugins",
          status: 403,
          error_code: "empty_intersection",
          detail: "No compatible intake plugin is configured on this Gatekeeper.",
        });
      }

      const body: SCOPAccessResponse = {
        status: "restricted_fallback",
        matched_tier: matchedTier === "Unknown" ? "Unknown" : matchedTier,
        endpoints: [
          {
            protocol: "sandboxed-intake-form",
            uri: intakeDescriptor.uri,
          },
        ],
      };

      return {
        httpStatus: 200,
        body,
        linkHeaders: [],
      };
    }

    throw new SCOPHttpError({
      type: "https://w3id.org/scop/problems/empty-intersection",
      title: "No Compatible Capability Intersection",
      status: 403,
      error_code: "empty_intersection",
      detail: "Three-way capability intersection yielded zero compatible endpoints.",
    });
  }

  // Grant scoped endpoints with per-plugin partitioned permitted_tools & SCOPSessionJWT
  const expiresIn =
    hostState.device_trust === "ephemeral_guest"
      ? Math.min(120, policy.guestDevicePolicy?.maxSessionTtlSeconds ?? 120)
      : 300;

  const callerWebId = authState.authenticated_webid ?? "urn:scop:anonymous";
  const dpopJkt = authState.dpop_jkt;
  if (!dpopJkt) {
    throw new SCOPHttpError({
      type: "https://w3id.org/scop/problems/auth-required",
      title: "DPoP Key Binding Required",
      status: 401,
      error_code: "auth_required",
      detail: "Granted scoped sessions require a verified DPoP JWK thumbprint.",
    });
  }

  const endpoints: SCOPAccessEndpoint[] = [];
  for (const protocol of nonIntakeChannels) {
    const descriptor = pluginCatalog.get(protocol);
    if (!descriptor) continue;

    // Partition allowedTools strictly per plugin
    const ownedToolsSet = descriptor.ownedTools ? new Set(descriptor.ownedTools) : undefined;
    const partitionedTools = ownedToolsSet
      ? survivingTools.filter((tool) => ownedToolsSet.has(tool))
      : [];

    const sessionToken = await signSessionToken({
      sub: callerWebId,
      aud: descriptor.uri,
      scopProtocol: protocol,
      jkt: dpopJkt,
      policyEpoch,
      expiresInSeconds: expiresIn,
      deviceTrust: hostState.device_trust,
      permittedTools: partitionedTools.length > 0 ? partitionedTools : undefined,
    });

    const ep: SCOPAccessEndpoint = {
      protocol,
      uri: descriptor.uri,
      ...(descriptor.uri.startsWith("coaps://") && descriptor.authz_info_uri
        ? { authz_info_uri: descriptor.authz_info_uri }
        : {}),
      session_token: sessionToken,
      ...(partitionedTools.length > 0 ? { permitted_tools: partitionedTools } : {}),
      ...(channelConstraints.has(protocol)
        ? { constraints: channelConstraints.get(protocol) }
        : {}),
    };
    endpoints.push(ep);
  }

  if (endpoints.length === 0) {
    throw new SCOPHttpError({
      type: "https://w3id.org/scop/problems/empty-intersection",
      title: "No Compatible Endpoint Descriptors",
      status: 403,
      error_code: "empty_intersection",
      detail: "No configured plugin endpoints matched the surviving channels.",
    });
  }

  const linkHeaders = [
    `<https://w3id.org/scop/v1/schemas/scop-context.json>; rel="http://www.w3.org/ns/json-ld#context"; type="application/ld+json"`,
    `<${gatekeeperUri}>; rel="https://w3id.org/scop/rel/renegotiate"`,
  ];

  const isEphemeralGuest = hostState.device_trust === "ephemeral_guest";
  const resolvedGuestSessionUri =
    isEphemeralGuest && guestSessionUri
      ? guestSessionUri
      : isEphemeralGuest
        ? `${new URL(gatekeeperUri).origin}/scop/guest-sessions/gs_ephemeral`
        : undefined;

  if (resolvedGuestSessionUri) {
    linkHeaders.push(
      `<${resolvedGuestSessionUri}>; rel="https://w3id.org/scop/rel/guest-session"`
    );
  }

  const body: SCOPAccessResponse = {
    status: "granted_scoped",
    matched_tier: matchedTier,
    active_mode: activeMode,
    device_context: {
      device_type: hostState.device_type,
      motion_state: effectiveMotionState,
      device_trust: hostState.device_trust,
    },
    policy_epoch: policyEpoch,
    expires_in: expiresIn,
    renegotiate_uri: gatekeeperUri,
    ...(resolvedGuestSessionUri ? { guest_session_uri: resolvedGuestSessionUri } : {}),
    endpoints,
  };

  return {
    httpStatus: 200,
    body,
    linkHeaders,
  };
}
