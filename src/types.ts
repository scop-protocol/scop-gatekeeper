export type SCOPMode = "Available" | "FocusWork" | "Traveling" | "EmergencyOnly";
export type SCOPTier = "InnerCircle" | "Business" | "Unknown";
export type DeviceType = "vehicle" | "home_hub" | "workstation" | "mobile" | "cloud";
export type MotionState = "parked" | "driving" | "stationary" | "moving" | "unknown";
export type DeviceTrust = "owner" | "ephemeral_guest";
export type GuestCategory =
  | "social_bridge"
  | "messaging"
  | "transport"
  | "mcp_tools"
  | "intake"
  | "unclassified";

export interface SchedulingWindow {
  timezone: string;
  days: Array<"MON" | "TUE" | "WED" | "THU" | "FRI" | "SAT" | "SUN">;
  startLocalTime: string;
  endLocalTime: string;
  enforcementScope?: "handshake" | "calendar_slots" | "both";
}

export interface TierRule {
  members: string[];
  allowedChannels: string[];
  allowedTools: string[];
  schedulingWindow?: SchedulingWindow;
  autoApproveScheduling?: boolean;
}

export interface ModeRule {
  suppressedChannels?: string[];
  allowedChannels?: string[];
  deniedTiers?: Array<"Business" | "Unknown">;
}

export interface GuestDevicePolicy {
  maxSessionTtlSeconds: number;
  allowPersistentStorage: false;
  permittedCategories: Array<Exclude<GuestCategory, "unclassified">>;
  suppressedTiers?: Array<"InnerCircle" | "Business">;
  allowedSocialProjections: string[];
}

export interface SCOPGatekeeperPolicy {
  principalWebId: string;
  currentMode: SCOPMode;
  maxOfflinePolicyStalenessSeconds?: number;
  tiers: {
    InnerCircle: TierRule;
    Business: TierRule;
    Unknown: TierRule;
  };
  modeOverrides?: Partial<Record<SCOPMode, ModeRule>>;
  guestDevicePolicy?: GuestDevicePolicy;
}

export interface SCOPDiscoveryDocument {
  protocol_version?: string;
  principal_webid: string;
  gatekeeper_uri: string;
  jwks_uri?: string;
  guest_device_auth_uri?: string;
  supported_auth: Array<"solid-oidc-dpop">;
  supported_algs?: string[];
}

export interface SCOPAccessRequest {
  caller_webid?: string;
  intent: string;
  supported_protocols: string[];
}

export interface DeviceContext {
  device_type?: DeviceType;
  motion_state?: MotionState;
  device_trust?: DeviceTrust;
}

export interface SCOPAccessEndpoint {
  protocol: string;
  uri: string;
  authz_info_uri?: string;
  session_token?: string;
  permitted_tools?: string[];
  constraints?: string;
}

export interface SCOPAccessResponse {
  status: "granted_scoped" | "restricted_fallback";
  matched_tier: SCOPTier;
  active_mode?: SCOPMode;
  device_context?: DeviceContext;
  policy_epoch?: number;
  expires_in?: number;
  renegotiate_uri?: string;
  guest_session_uri?: string;
  endpoints: SCOPAccessEndpoint[];
}

export interface SCOPSessionJWTClaims {
  iss: string;
  sub: string;
  aud: string;
  scop_protocol: string;
  cnf: {
    jkt: string;
  };
  iat: number;
  nbf: number;
  exp: number;
  jti: string;
  policy_epoch: number;
  device_trust?: DeviceTrust;
  permitted_tools?: string[];
}

export type SCOPProblemErrorCode =
  | "invalid_request"
  | "auth_required"
  | "use_dpop_nonce"
  | "webid_mismatch"
  | "policy_denied"
  | "empty_intersection"
  | "epoch_revoked"
  | "unsupported_media_type"
  | "rate_limited"
  | "policy_unavailable";

export interface SCOPProblemDetails {
  type: string;
  title: string;
  status: 400 | 401 | 403 | 409 | 415 | 429 | 503;
  error_code: SCOPProblemErrorCode;
  detail?: string;
  instance?: string;
  renegotiate_uri?: string;
}

export interface HostState {
  current_mode_override?: SCOPMode;
  device_type: DeviceType;
  motion_state: MotionState;
  device_trust: DeviceTrust;
  telemetry_age_seconds?: number;
  sensor_conflict?: boolean;
  installed_plugins: string[];
  policy_epoch?: number;
}

export interface AuthState {
  dpop_verified: boolean;
  solid_oidc_issuer_verified: boolean;
  authenticated_webid: string | null;
  dpop_jkt?: string;
}

export interface PluginEndpointDescriptor {
  protocol: string;
  uri: string;
  authz_info_uri?: string;
  category?: GuestCategory;
  ownedTools?: string[];
}
