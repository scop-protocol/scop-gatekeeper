import crypto from "node:crypto";
import {
  calculateJwkThumbprint,
  createRemoteJWKSet,
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  SignJWT,
  type JWK,
  type CryptoKey,
} from "jose";
import type { DeviceTrust, SCOPProblemDetails, SCOPSessionJWTClaims } from "../types.js";

export const DEFAULT_SUPPORTED_ALGS = ["ES256", "EdDSA"] as const;

export class SCOPHttpError extends Error {
  public readonly problem: SCOPProblemDetails;
  public readonly headers: Record<string, string>;

  constructor(problem: SCOPProblemDetails, headers: Record<string, string> = {}) {
    super(problem.detail ?? problem.title);
    this.name = "SCOPHttpError";
    this.problem = problem;
    this.headers = headers;
  }
}

export function isAsymmetricAlgAllowed(alg: unknown, supportedAlgs: readonly string[]): alg is string {
  if (typeof alg !== "string" || alg.length === 0) return false;
  if (alg === "none" || alg.startsWith("HS")) return false;
  return supportedAlgs.includes(alg);
}

export function computeSha256Base64Url(input: string): string {
  return crypto.createHash("sha256").update(input, "ascii").digest("base64url");
}

export function canonicalizeHtu(uri: string): string {
  const parsed = new URL(uri);
  return `${parsed.origin}${parsed.pathname}`;
}

export function hasPrivateJwkParams(jwk: Record<string, unknown>): boolean {
  const privateFields = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
  return privateFields.some((field) => field in jwk && jwk[field] !== undefined);
}

export class ReplayCache {
  private readonly seen = new Map<string, number>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;

  constructor(ttlSeconds = 180, maxEntries = 10_000) {
    this.ttlMs = Math.max(120, ttlSeconds) * 1000;
    this.maxEntries = maxEntries;
  }

  public checkAndRecord(jkt: string, jti: string, nowMs = Date.now()): boolean {
    this.prune(nowMs);
    const key = `${jkt}:${jti}`;
    const existing = this.seen.get(key);
    if (existing !== undefined && existing > nowMs) {
      return false;
    }
    if (this.seen.size >= this.maxEntries) {
      const oldestKey = this.seen.keys().next().value;
      if (oldestKey !== undefined) {
        this.seen.delete(oldestKey);
      }
    }
    this.seen.set(key, nowMs + this.ttlMs);
    return true;
  }

  private prune(nowMs: number): void {
    for (const [key, expiresAt] of this.seen.entries()) {
      if (expiresAt <= nowMs) {
        this.seen.delete(key);
      } else {
        break;
      }
    }
  }
}

export interface DPoPVerificationOptions {
  proofJwt: string;
  expectedHtm: string;
  expectedHtu: string;
  accessToken?: string;
  supportedAlgs: readonly string[];
  replayCache: ReplayCache;
  nowSeconds?: number;
  maxClockSkewSeconds?: number;
}

export interface VerifiedDPoPResult {
  jkt: string;
  jti: string;
  iat: number;
  alg: string;
}

function buildAuthRequiredError(
  detail: string,
  supportedAlgs: readonly string[],
  renegotiateUri?: string
): SCOPHttpError {
  return new SCOPHttpError(
    {
      type: "https://w3id.org/scop/problems/auth-required",
      title: "Solid-OIDC and DPoP Authentication Required",
      status: 401,
      error_code: "auth_required",
      detail,
      ...(renegotiateUri ? { renegotiate_uri: renegotiateUri } : {}),
    },
    {
      "WWW-Authenticate": `DPoP algs="${supportedAlgs.join(" ")}"`,
      ...(renegotiateUri
        ? { Link: `<${renegotiateUri}>; rel="https://w3id.org/scop/rel/renegotiate"` }
        : {}),
    }
  );
}

export async function verifyDPoPProof(opts: DPoPVerificationOptions): Promise<VerifiedDPoPResult> {
  const {
    proofJwt,
    expectedHtm,
    expectedHtu,
    accessToken,
    supportedAlgs,
    replayCache,
    nowSeconds = Math.floor(Date.now() / 1000),
    maxClockSkewSeconds = 60,
  } = opts;

  let header: ReturnType<typeof decodeProtectedHeader>;
  try {
    header = decodeProtectedHeader(proofJwt);
  } catch {
    throw buildAuthRequiredError("Malformed DPoP proof JWT header.", supportedAlgs);
  }

  if (header.typ !== "dpop+jwt") {
    throw buildAuthRequiredError("DPoP proof header.typ MUST be 'dpop+jwt'.", supportedAlgs);
  }
  if (!isAsymmetricAlgAllowed(header.alg, supportedAlgs)) {
    throw buildAuthRequiredError(
      `Unsupported or disallowed DPoP signature algorithm '${String(header.alg)}'.`,
      supportedAlgs
    );
  }
  if (!header.jwk || typeof header.jwk !== "object" || hasPrivateJwkParams(header.jwk as Record<string, unknown>)) {
    throw buildAuthRequiredError("DPoP proof header.jwk must be a public JWK.", supportedAlgs);
  }

  let verifyKey: CryptoKey | Uint8Array;
  let jkt: string;
  try {
    const publicJwk = header.jwk as JWK;
    verifyKey = (await importJWK(publicJwk, header.alg)) as CryptoKey | Uint8Array;
    jkt = await calculateJwkThumbprint(publicJwk, "sha256");
  } catch {
    throw buildAuthRequiredError("Invalid DPoP public JWK.", supportedAlgs);
  }

  let payload: Record<string, unknown>;
  try {
    const verified = await jwtVerify(proofJwt, verifyKey, {
      algorithms: [header.alg],
      typ: "dpop+jwt",
    });
    payload = verified.payload as Record<string, unknown>;
  } catch {
    throw buildAuthRequiredError("DPoP proof signature verification failed.", supportedAlgs);
  }

  if (payload.htm !== expectedHtm.toUpperCase()) {
    throw buildAuthRequiredError("DPoP proof htm mismatch.", supportedAlgs);
  }
  if (typeof payload.htu !== "string" || canonicalizeHtu(payload.htu) !== canonicalizeHtu(expectedHtu)) {
    throw buildAuthRequiredError("DPoP proof htu mismatch.", supportedAlgs);
  }
  if (typeof payload.iat !== "number" || Math.abs(nowSeconds - payload.iat) > maxClockSkewSeconds) {
    throw buildAuthRequiredError("DPoP proof iat outside allowed clock skew.", supportedAlgs);
  }
  if (typeof payload.jti !== "string" || payload.jti.length === 0) {
    throw buildAuthRequiredError("DPoP proof missing jti.", supportedAlgs);
  }
  if (accessToken !== undefined) {
    const expectedAth = computeSha256Base64Url(accessToken);
    if (payload.ath !== expectedAth) {
      throw buildAuthRequiredError("DPoP proof ath does not match token.", supportedAlgs);
    }
  }
  if (!replayCache.checkAndRecord(jkt, payload.jti, nowSeconds * 1000)) {
    throw buildAuthRequiredError("DPoP proof jti replay detected.", supportedAlgs);
  }

  return {
    jkt,
    jti: payload.jti,
    iat: payload.iat,
    alg: header.alg,
  };
}

export type SolidOidcIssuerVerifier = (webid: string, issuer: string) => Promise<boolean>;
export type OidcTokenVerifier = (
  token: string,
  expectedAudience: string,
  supportedAlgs: readonly string[]
) => Promise<{
  webid: string;
  iss: string;
  cnfJkt: string;
}>;

export async function defaultVerifyOidcToken(
  token: string,
  expectedAudience: string,
  supportedAlgs: readonly string[],
  verifyIssuerLink: SolidOidcIssuerVerifier
): Promise<{ webid: string; iss: string; cnfJkt: string }> {
  let header: ReturnType<typeof decodeProtectedHeader>;
  let unverifiedPayload: Record<string, unknown>;
  try {
    header = decodeProtectedHeader(token);
    unverifiedPayload = decodeJwt(token) as Record<string, unknown>;
  } catch {
    throw buildAuthRequiredError("Malformed Solid-OIDC access token.", supportedAlgs);
  }

  if (header.typ !== undefined && !["at+jwt", "JWT", "id_token", "at+JWT"].includes(header.typ)) {
    throw buildAuthRequiredError("Invalid Solid-OIDC token typ.", supportedAlgs);
  }
  if (!isAsymmetricAlgAllowed(header.alg, supportedAlgs)) {
    throw buildAuthRequiredError("Disallowed Solid-OIDC token algorithm.", supportedAlgs);
  }

  const webid = unverifiedPayload.webid ?? unverifiedPayload.sub;
  const iss = unverifiedPayload.iss;
  if (typeof webid !== "string" || !webid.startsWith("https://")) {
    throw buildAuthRequiredError("Solid-OIDC token missing HTTPS webid claim.", supportedAlgs);
  }
  if (typeof iss !== "string" || !iss.startsWith("https://")) {
    throw buildAuthRequiredError("Solid-OIDC token missing HTTPS iss claim.", supportedAlgs);
  }

  const issuerLinked = await verifyIssuerLink(webid, iss);
  if (!issuerLinked) {
    throw buildAuthRequiredError(
      "WebID RDF document does not declare matching solid:oidcIssuer.",
      supportedAlgs
    );
  }

  // Fetch OIDC discovery document to obtain jwks_uri
  let jwksUri: string;
  try {
    const configUrl = `${iss.replace(/\/$/, "")}/.well-known/openid-configuration`;
    const res = await fetch(configUrl, { headers: { Accept: "application/json" } });
    if (!res.ok) {
      throw new Error(`OIDC discovery returned ${res.status}`);
    }
    const oidcConfig = (await res.json()) as { jwks_uri?: string };
    if (typeof oidcConfig.jwks_uri !== "string" || !oidcConfig.jwks_uri.startsWith("https://")) {
      throw new Error("Missing jwks_uri");
    }
    jwksUri = oidcConfig.jwks_uri;
  } catch {
    throw buildAuthRequiredError("Unable to resolve Solid-OIDC issuer JWKS.", supportedAlgs);
  }

  let verifiedPayload: Record<string, unknown>;
  try {
    const jwks = createRemoteJWKSet(new URL(jwksUri));
    const verified = await jwtVerify(token, jwks, {
      issuer: iss,
      algorithms: [header.alg],
      clockTolerance: 5,
    });
    verifiedPayload = verified.payload as Record<string, unknown>;
  } catch {
    throw buildAuthRequiredError("Solid-OIDC token signature or claims invalid.", supportedAlgs);
  }

  const aud = verifiedPayload.aud;
  const audList = Array.isArray(aud) ? aud : typeof aud === "string" ? [aud] : [];
  if (!audList.includes("solid") && !audList.includes(expectedAudience)) {
    throw buildAuthRequiredError("Solid-OIDC token aud does not include solid or gatekeeper_uri.", supportedAlgs);
  }

  const cnf = verifiedPayload.cnf as { jkt?: unknown } | undefined;
  if (!cnf || typeof cnf.jkt !== "string") {
    throw buildAuthRequiredError("Solid-OIDC token missing cnf.jkt binding.", supportedAlgs);
  }

  return { webid, iss, cnfJkt: cnf.jkt };
}

export interface Step2AuthResult {
  authenticated: boolean;
  webid: string | null;
  dpopJkt?: string;
}

export async function authenticateStep2Request(params: {
  authorizationHeader: string | undefined;
  dpopHeader: string | undefined;
  callerWebId: string | undefined;
  gatekeeperUri: string;
  supportedAlgs: readonly string[];
  replayCache: ReplayCache;
  verifyOidcToken: OidcTokenVerifier;
}): Promise<Step2AuthResult> {
  const {
    authorizationHeader,
    dpopHeader,
    callerWebId,
    gatekeeperUri,
    supportedAlgs,
    replayCache,
    verifyOidcToken,
  } = params;

  if (!authorizationHeader && !dpopHeader) {
    if (callerWebId) {
      throw buildAuthRequiredError(
        "Asserting caller_webid requires a valid Solid-OIDC token and RFC 9449 DPoP proof.",
        supportedAlgs
      );
    }
    return { authenticated: false, webid: null };
  }

  if (!authorizationHeader || !dpopHeader) {
    throw buildAuthRequiredError(
      "Both Authorization: DPoP <token> and DPoP proof headers are required.",
      supportedAlgs
    );
  }

  if (!authorizationHeader.startsWith("DPoP ")) {
    throw buildAuthRequiredError("Authorization scheme MUST be DPoP.", supportedAlgs);
  }
  const accessToken = authorizationHeader.slice("DPoP ".length).trim();
  if (!accessToken) {
    throw buildAuthRequiredError("Empty DPoP access token.", supportedAlgs);
  }

  const dpopResult = await verifyDPoPProof({
    proofJwt: dpopHeader,
    expectedHtm: "POST",
    expectedHtu: gatekeeperUri,
    accessToken,
    supportedAlgs,
    replayCache,
  });

  const oidcResult = await verifyOidcToken(accessToken, gatekeeperUri, supportedAlgs);
  if (oidcResult.cnfJkt !== dpopResult.jkt) {
    throw buildAuthRequiredError("DPoP JWK thumbprint does not match token cnf.jkt.", supportedAlgs);
  }

  if (callerWebId && callerWebId !== oidcResult.webid) {
    throw new SCOPHttpError({
      type: "https://w3id.org/scop/problems/webid-mismatch",
      title: "Claimed caller_webid Mismatch",
      status: 403,
      error_code: "webid_mismatch",
      detail: "Request caller_webid does not match the authenticated Solid-OIDC webid claim.",
    });
  }

  return {
    authenticated: true,
    webid: oidcResult.webid,
    dpopJkt: dpopResult.jkt,
  };
}

export class SessionTokenManager {
  public readonly alg: string;
  public readonly kid: string;
  private readonly privateKey: CryptoKey;
  private readonly publicJwk: JWK;

  private constructor(alg: string, kid: string, privateKey: CryptoKey, publicJwk: JWK) {
    this.alg = alg;
    this.kid = kid;
    this.privateKey = privateKey;
    this.publicJwk = publicJwk;
  }

  public static async create(alg = "ES256", kid = "gk-default-1"): Promise<SessionTokenManager> {
    if (!isAsymmetricAlgAllowed(alg, [alg])) {
      throw new Error(`SCOPSessionJWT signing algorithm '${alg}' must be asymmetric.`);
    }
    const { publicKey, privateKey } = await generateKeyPair(alg);
    const jwk = await exportJWK(publicKey);
    jwk.kid = kid;
    jwk.use = "sig";
    jwk.alg = alg;
    return new SessionTokenManager(alg, kid, privateKey as CryptoKey, jwk);
  }

  public getPublicJwks(): { keys: JWK[] } {
    return { keys: [this.publicJwk] };
  }

  public async signSessionToken(params: {
    iss: string;
    sub: string;
    aud: string;
    scopProtocol: string;
    jkt: string;
    policyEpoch: number;
    expiresInSeconds: number;
    deviceTrust?: DeviceTrust;
    permittedTools?: string[];
    nowSeconds?: number;
    jti?: string;
  }): Promise<string> {
    const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);
    const claims: SCOPSessionJWTClaims = {
      iss: params.iss,
      sub: params.sub,
      aud: params.aud,
      scop_protocol: params.scopProtocol,
      cnf: { jkt: params.jkt },
      iat: now,
      nbf: now,
      exp: now + params.expiresInSeconds,
      jti: params.jti ?? `scop-sess-${crypto.randomUUID()}`,
      policy_epoch: params.policyEpoch,
      ...(params.deviceTrust ? { device_trust: params.deviceTrust } : {}),
      ...(params.permittedTools && params.permittedTools.length > 0
        ? { permitted_tools: params.permittedTools }
        : {}),
    };

    return new SignJWT(claims as unknown as Record<string, unknown>)
      .setProtectedHeader({
        alg: this.alg,
        typ: "scop-session+jwt",
        kid: this.kid,
      })
      .sign(this.privateKey);
  }

  public async verifyStep3Request(params: {
    authorizationHeader: string | undefined;
    dpopHeader: string | undefined;
    expectedHtm: string;
    expectedEndpointUri: string;
    expectedProtocol: string;
    currentPolicyEpoch: number;
    renegotiateUri: string;
    supportedAlgs: readonly string[];
    replayCache: ReplayCache;
    nowSeconds?: number;
  }): Promise<SCOPSessionJWTClaims> {
    const {
      authorizationHeader,
      dpopHeader,
      expectedHtm,
      expectedEndpointUri,
      expectedProtocol,
      currentPolicyEpoch,
      renegotiateUri,
      supportedAlgs,
      replayCache,
      nowSeconds = Math.floor(Date.now() / 1000),
    } = params;

    const safeRenegotiateUri = renegotiateUri.startsWith("https://") ? renegotiateUri : undefined;

    if (!authorizationHeader || !authorizationHeader.startsWith("DPoP ")) {
      throw buildAuthRequiredError(
        "Step 3 execution endpoints require Authorization: DPoP <session_token>.",
        supportedAlgs,
        safeRenegotiateUri
      );
    }
    if (!dpopHeader) {
      throw buildAuthRequiredError(
        "Step 3 execution endpoints require a DPoP proof header.",
        supportedAlgs,
        safeRenegotiateUri
      );
    }

    const sessionToken = authorizationHeader.slice("DPoP ".length).trim();
    if (!sessionToken) {
      throw buildAuthRequiredError("Empty session token.", supportedAlgs, safeRenegotiateUri);
    }

    let header: ReturnType<typeof decodeProtectedHeader>;
    try {
      header = decodeProtectedHeader(sessionToken);
    } catch {
      throw buildAuthRequiredError("Malformed session token.", supportedAlgs, safeRenegotiateUri);
    }

    if (header.typ !== "scop-session+jwt") {
      throw buildAuthRequiredError(
        "Session token header.typ MUST be 'scop-session+jwt'.",
        supportedAlgs,
        safeRenegotiateUri
      );
    }
    if (!isAsymmetricAlgAllowed(header.alg, supportedAlgs)) {
      throw buildAuthRequiredError(
        `Disallowed session token algorithm '${String(header.alg)}'.`,
        supportedAlgs,
        safeRenegotiateUri
      );
    }

    const verifyKey = await importJWK(this.publicJwk, this.alg);
    let claims: SCOPSessionJWTClaims;
    try {
      const verified = await jwtVerify(sessionToken, verifyKey, {
        algorithms: [this.alg],
        typ: "scop-session+jwt",
        currentDate: new Date(nowSeconds * 1000),
        clockTolerance: 5,
      });
      claims = verified.payload as unknown as SCOPSessionJWTClaims;
    } catch {
      throw buildAuthRequiredError(
        "Invalid or expired SCOPSessionJWT.",
        supportedAlgs,
        safeRenegotiateUri
      );
    }

    if (claims.aud !== expectedEndpointUri || claims.scop_protocol !== expectedProtocol) {
      throw new SCOPHttpError({
        type: "https://w3id.org/scop/problems/policy-denied",
        title: "Session Token Endpoint Mismatch",
        status: 403,
        error_code: "policy_denied",
        detail: "Session token aud or scop_protocol does not match this endpoint.",
      });
    }

    const dpopResult = await verifyDPoPProof({
      proofJwt: dpopHeader,
      expectedHtm,
      expectedHtu: expectedEndpointUri,
      accessToken: sessionToken,
      supportedAlgs,
      replayCache,
      nowSeconds,
    });

    if (claims.cnf?.jkt !== dpopResult.jkt) {
      throw buildAuthRequiredError(
        "DPoP key thumbprint does not match session token cnf.jkt.",
        supportedAlgs,
        safeRenegotiateUri
      );
    }

    if (claims.policy_epoch < currentPolicyEpoch) {
      throw new SCOPHttpError(
        {
          type: "https://w3id.org/scop/problems/epoch-revoked",
          title: "Session Policy Epoch Superseded by Context Transition",
          status: 409,
          error_code: "epoch_revoked",
          detail:
            "Active policy_epoch advanced due to a device safety or mode change; renegotiate capabilities.",
          renegotiate_uri: renegotiateUri,
        },
        {
          Link: `<${renegotiateUri}>; rel="https://w3id.org/scop/rel/renegotiate"`,
        }
      );
    }

    return claims;
  }
}
