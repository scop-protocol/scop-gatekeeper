import crypto from "node:crypto";
import { Hono, type Context } from "hono";
import type { HttpBindings } from "@hono/node-server";
import { RESPONSE_ALREADY_SENT } from "@hono/node-server/utils/response";
import {
  authenticateStep2Request,
  DEFAULT_SUPPORTED_ALGS,
  defaultVerifyOidcToken,
  ReplayCache,
  SCOPHttpError,
  SessionTokenManager,
  type OidcTokenVerifier,
} from "./auth/dpop.js";
import { evaluateCapabilityIntersection } from "./engine/intersection.js";
import {
  checkMcpToolsCallPermission,
  createDefaultToolRegistry,
  handleStatelessMcpRequest,
  type ToolDefinition,
} from "./mcp/server.js";
import { createDefaultDevPolicy, SolidPodClient } from "./pod/client.js";
import { getDefaultSchemaValidator, type SCOPSchemaValidator } from "./schemas/validator.js";
import type {
  HostState,
  PluginEndpointDescriptor,
  SCOPDiscoveryDocument,
  SCOPProblemDetails,
} from "./types.js";

export interface GatekeeperAppConfig {
  principalWebId: string;
  baseUri: string;
  supportedAlgs?: string[];
  podClient?: SolidPodClient;
  validator?: SCOPSchemaValidator;
  sessionManager: SessionTokenManager;
  replayCache?: ReplayCache;
  verifyOidcToken?: OidcTokenVerifier;
  getHostState?: () => HostState;
  pluginCatalog?: ReadonlyMap<string, PluginEndpointDescriptor>;
  toolRegistry?: ReadonlyMap<string, ToolDefinition>;
}

export function createDefaultPluginCatalog(
  baseUri: string
): Map<string, PluginEndpointDescriptor> {
  const origin = new URL(baseUri).origin;
  const catalog = new Map<string, PluginEndpointDescriptor>();

  catalog.set("mcp-2026-07-28", {
    protocol: "mcp-2026-07-28",
    uri: `${origin}/mcp`,
    category: "mcp_tools",
    ownedTools: ["read_free_busy", "propose_meeting", "book_slot"],
  });
  catalog.set("webrtc-audio", {
    protocol: "webrtc-audio",
    uri: `${origin}/rtc/audio`,
    category: "transport",
  });
  catalog.set("webrtc-video", {
    protocol: "webrtc-video",
    uri: `${origin}/rtc/video`,
    category: "transport",
  });
  catalog.set("matrix-messaging", {
    protocol: "matrix-messaging",
    uri: `${origin}/bridges/matrix`,
    category: "messaging",
  });
  catalog.set("sandboxed-intake-form", {
    protocol: "sandboxed-intake-form",
    uri: `${origin}/intake/public`,
    category: "intake",
  });

  return catalog;
}

function problemResponse(
  c: Context<{ Bindings: HttpBindings }>,
  problem: SCOPProblemDetails,
  extraHeaders: Record<string, string> = {},
  validator?: SCOPSchemaValidator
): Response {
  if (validator) {
    const check = validator.validateProblemDetails(problem);
    if (!check.valid) {
      throw new Error(`Internal invalid SCOPProblemDetails: ${check.errors.join("; ")}`);
    }
  }
  c.status(problem.status);
  c.header("Content-Type", "application/problem+json");
  for (const [key, value] of Object.entries(extraHeaders)) {
    c.header(key, value);
  }
  return c.body(JSON.stringify(problem));
}

export function createGatekeeperApp(config: GatekeeperAppConfig): Hono<{ Bindings: HttpBindings }> {
  const app = new Hono<{ Bindings: HttpBindings }>();
  const origin = new URL(config.baseUri).origin;
  const gatekeeperUri = `${origin}/scop/access`;
  const jwksUri = `${origin}/scop/keys`;
  const mcpUri = `${origin}/mcp`;

  const supportedAlgs = config.supportedAlgs ?? [...DEFAULT_SUPPORTED_ALGS];
  const validator = config.validator ?? getDefaultSchemaValidator();
  const replayCache = config.replayCache ?? new ReplayCache();
  const podClient =
    config.podClient ??
    new SolidPodClient({
      fallbackPolicy: createDefaultDevPolicy(config.principalWebId),
      validator,
    });
  const verifyOidcToken: OidcTokenVerifier =
    config.verifyOidcToken ??
    ((token, aud, algs) =>
      defaultVerifyOidcToken(token, aud, algs, (webid, iss) =>
        podClient.verifyWebIdOidcIssuer(webid, iss)
      ));
  const pluginCatalog = config.pluginCatalog ?? createDefaultPluginCatalog(origin);
  const toolRegistry = config.toolRegistry ?? createDefaultToolRegistry();

  const getHostState =
    config.getHostState ??
    (() => ({
      device_type: "cloud",
      motion_state: "stationary",
      device_trust: "owner",
      installed_plugins: Array.from(pluginCatalog.keys()),
      policy_epoch: 1,
    }));

  // Step 1: Self-sovereign discovery document
  app.get("/.well-known/scop", (c) => {
    const doc: SCOPDiscoveryDocument = {
      protocol_version: "1.1",
      principal_webid: config.principalWebId,
      gatekeeper_uri: gatekeeperUri,
      jwks_uri: jwksUri,
      supported_auth: ["solid-oidc-dpop"],
      supported_algs: supportedAlgs,
    };

    const validation = validator.validateDiscoveryDocument(doc);
    if (!validation.valid) {
      return problemResponse(
        c,
        {
          type: "https://w3id.org/scop/problems/policy-unavailable",
          title: "Invalid Discovery Document",
          status: 503,
          error_code: "policy_unavailable",
          detail: validation.errors.join("; "),
        },
        {},
        validator
      );
    }

    const bodyStr = JSON.stringify(doc);
    const etag = `"${crypto.createHash("sha256").update(bodyStr).digest("base64url").slice(0, 16)}"`;
    c.header("Content-Type", "application/json");
    c.header("Cache-Control", "public, max-age=300");
    c.header("ETag", etag);
    c.header("Link", `<${gatekeeperUri}>; rel="https://w3id.org/scop/rel/gatekeeper"`, {
      append: true,
    });
    c.header("Link", `<${jwksUri}>; rel="https://w3id.org/scop/rel/jwks"`, { append: true });
    return c.body(bodyStr, 200);
  });

  // Public JWKS for SCOPSessionJWT verification
  app.get("/scop/keys", (c) => {
    c.header("Content-Type", "application/json");
    c.header("Cache-Control", "public, max-age=300");
    return c.json(config.sessionManager.getPublicJwks(), 200);
  });

  // Step 2: Three-way capability handshake
  app.post("/scop/access", async (c) => {
    const contentType = c.req.header("content-type") ?? "";
    if (!contentType.toLowerCase().includes("application/json")) {
      return problemResponse(
        c,
        {
          type: "https://w3id.org/scop/problems/unsupported-media-type",
          title: "Unsupported Media Type",
          status: 415,
          error_code: "unsupported_media_type",
          detail: "Content-Type MUST be application/json.",
        },
        {},
        validator
      );
    }

    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return problemResponse(
        c,
        {
          type: "https://w3id.org/scop/problems/invalid-request",
          title: "Invalid SCOP Access Request Payload",
          status: 400,
          error_code: "invalid_request",
          detail: "Malformed JSON body.",
        },
        {},
        validator
      );
    }

    const reqValidation = validator.validateAccessRequest(rawBody);
    if (!reqValidation.valid || !reqValidation.data) {
      return problemResponse(
        c,
        {
          type: "https://w3id.org/scop/problems/invalid-request",
          title: "Invalid SCOP Access Request Payload",
          status: 400,
          error_code: "invalid_request",
          detail: reqValidation.errors.join("; "),
        },
        {},
        validator
      );
    }

    const accessRequest = reqValidation.data;

    try {
      const auth = await authenticateStep2Request({
        authorizationHeader: c.req.header("authorization"),
        dpopHeader: c.req.header("dpop"),
        callerWebId: accessRequest.caller_webid,
        gatekeeperUri,
        supportedAlgs,
        replayCache,
        verifyOidcToken,
      });

      const { policy, stale } = await podClient.loadPolicy();
      const hostState = getHostState();

      // Section 3.3: if cached policy is stale (within maxOfflinePolicyStalenessSeconds),
      // evaluation proceeds; if Pod is unreachable beyond maxOfflinePolicyStalenessSeconds,
      // loadPolicy() throws 503 policy_unavailable.
      void stale;

      const result = await evaluateCapabilityIntersection({
        policy,
        authState: {
          dpop_verified: auth.authenticated,
          solid_oidc_issuer_verified: auth.authenticated,
          authenticated_webid: auth.webid,
          dpop_jkt: auth.dpopJkt,
        },
        hostState,
        request: accessRequest,
        gatekeeperUri,
        pluginCatalog,
        signSessionToken: (tokenParams) =>
          config.sessionManager.signSessionToken({
            iss: origin,
            ...tokenParams,
          }),
      });

      const respValidation = validator.validateAccessResponse(result.body);
      if (!respValidation.valid) {
        throw new Error(`Generated invalid SCOPAccessResponse: ${respValidation.errors.join("; ")}`);
      }

      c.header("Content-Type", "application/json");
      if (hostState.device_trust === "ephemeral_guest") {
        c.header("Cache-Control", "no-store, max-age=0");
      }
      for (const link of result.linkHeaders) {
        c.header("Link", link, { append: true });
      }
      return c.body(JSON.stringify(result.body), 200);
    } catch (err) {
      if (err instanceof SCOPHttpError) {
        return problemResponse(c, err.problem, err.headers, validator);
      }
      throw err;
    }
  });

  // Step 3: Stateless MCP endpoint enforcing SCOPSessionJWT + DPoP + permitted_tools
  app.post("/mcp", async (c) => {
    let parsedBody: unknown;
    try {
      parsedBody = await c.req.json();
    } catch {
      return problemResponse(
        c,
        {
          type: "https://w3id.org/scop/problems/invalid-request",
          title: "Invalid JSON-RPC Payload",
          status: 400,
          error_code: "invalid_request",
          detail: "Malformed JSON body.",
        },
        {},
        validator
      );
    }

    const hostState = getHostState();
    const currentEpoch = hostState.policy_epoch ?? 1;

    let claims;
    try {
      claims = await config.sessionManager.verifyStep3Request({
        authorizationHeader: c.req.header("authorization"),
        dpopHeader: c.req.header("dpop"),
        expectedHtm: "POST",
        expectedEndpointUri: mcpUri,
        expectedProtocol: "mcp-2026-07-28",
        currentPolicyEpoch: currentEpoch,
        renegotiateUri: gatekeeperUri,
        supportedAlgs,
        replayCache,
      });
    } catch (err) {
      if (err instanceof SCOPHttpError) {
        return problemResponse(c, err.problem, err.headers, validator);
      }
      throw err;
    }

    const permCheck = checkMcpToolsCallPermission(parsedBody, claims.permitted_tools ?? []);
    if (!permCheck.permitted) {
      c.status(403);
      c.header("Content-Type", "application/json");
      return c.body(
        JSON.stringify({
          jsonrpc: "2.0",
          id: permCheck.requestId,
          error: {
            code: -32003,
            message: `Forbidden: tool '${permCheck.deniedTool ?? "unknown"}' is not permitted by SCOP session token`,
          },
        })
      );
    }

    await handleStatelessMcpRequest({
      incoming: c.env.incoming,
      outgoing: c.env.outgoing,
      parsedBody,
      claims,
      toolRegistry,
    });

    return RESPONSE_ALREADY_SENT;
  });

  return app;
}
