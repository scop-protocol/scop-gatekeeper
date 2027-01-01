import fs from "node:fs";
import { getIriAll, getSolidDataset, getThing } from "@inrupt/solid-client";
import { Session } from "@inrupt/solid-client-authn-node";
import { SCOPHttpError } from "../auth/dpop.js";
import { getDefaultSchemaValidator, type SCOPSchemaValidator } from "../schemas/validator.js";
import type { SCOPGatekeeperPolicy } from "../types.js";

const SOLID_OIDC_ISSUER = "http://www.w3.org/ns/solid/terms#oidcIssuer";
const DEFAULT_MAX_OFFLINE_STALENESS_SECONDS = 300;

export interface PodClientOptions {
  policyUri?: string;
  fallbackPolicy?: SCOPGatekeeperPolicy;
  fallbackPolicyPath?: string;
  validator?: SCOPSchemaValidator;
  fetchImpl?: typeof fetch;
  solidAuth?: {
    oidcIssuer: string;
    clientId: string;
    clientSecret: string;
  };
}

interface CachedPolicy {
  policy: SCOPGatekeeperPolicy;
  etag?: string;
  fetchedAtMs: number;
}

export class SolidPodClient {
  private readonly policyUri?: string;
  private readonly fallbackPolicy?: SCOPGatekeeperPolicy;
  private readonly fallbackPolicyPath?: string;
  private readonly validator: SCOPSchemaValidator;
  private readonly fetchImpl: typeof fetch;
  private readonly solidAuth?: PodClientOptions["solidAuth"];
  private session?: Session;
  private cached?: CachedPolicy;

  constructor(options: PodClientOptions = {}) {
    this.policyUri = options.policyUri ?? process.env.SCOP_POD_POLICY_URI;
    this.fallbackPolicy = options.fallbackPolicy;
    this.fallbackPolicyPath = options.fallbackPolicyPath ?? process.env.SCOP_DEV_POLICY_PATH;
    this.validator = options.validator ?? getDefaultSchemaValidator();
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.solidAuth = options.solidAuth;
  }

  private async getAuthenticatedFetch(): Promise<typeof fetch> {
    if (!this.solidAuth) {
      return this.fetchImpl;
    }
    if (!this.session) {
      this.session = new Session();
    }
    if (!this.session.info.isLoggedIn) {
      await this.session.login({
        oidcIssuer: this.solidAuth.oidcIssuer,
        clientId: this.solidAuth.clientId,
        clientSecret: this.solidAuth.clientSecret,
        tokenType: "DPoP",
      });
    }
    return this.session.fetch;
  }

  private validateAndCache(rawPolicy: unknown, etag: string | undefined, nowMs: number): SCOPGatekeeperPolicy {
    const result = this.validator.validateGatekeeperPolicy(rawPolicy);
    if (!result.valid || !result.data) {
      throw new SCOPHttpError({
        type: "https://w3id.org/scop/problems/policy-unavailable",
        title: "Invalid Gatekeeper Policy Document",
        status: 503,
        error_code: "policy_unavailable",
        detail: `Gatekeeper policy failed schema validation: ${result.errors.join("; ")}`,
      });
    }
    this.cached = {
      policy: result.data,
      etag,
      fetchedAtMs: nowMs,
    };
    return result.data;
  }

  public async loadPolicy(nowMs = Date.now()): Promise<{ policy: SCOPGatekeeperPolicy; stale: boolean }> {
    if (this.policyUri) {
      try {
        const authedFetch = await this.getAuthenticatedFetch();
        const headers: Record<string, string> = {
          Accept: "application/json",
        };
        if (this.cached?.etag) {
          headers["If-None-Match"] = this.cached.etag;
        }

        const res = await authedFetch(this.policyUri, { headers });

        if (res.status === 304 && this.cached) {
          this.cached.fetchedAtMs = nowMs;
          return { policy: this.cached.policy, stale: false };
        }

        if (!res.ok) {
          throw new Error(`Solid Pod returned HTTP ${res.status}`);
        }

        const json = (await res.json()) as unknown;
        const etag = res.headers.get("etag") ?? undefined;
        const policy = this.validateAndCache(json, etag, nowMs);
        return { policy, stale: false };
      } catch (err) {
        if (this.cached) {
          const maxStaleSeconds = Math.min(
            this.cached.policy.maxOfflinePolicyStalenessSeconds ?? DEFAULT_MAX_OFFLINE_STALENESS_SECONDS,
            3600
          );
          const ageSeconds = (nowMs - this.cached.fetchedAtMs) / 1000;
          if (ageSeconds <= maxStaleSeconds) {
            return { policy: this.cached.policy, stale: true };
          }
        }

        if (!this.fallbackPolicy && !this.fallbackPolicyPath) {
          if (err instanceof SCOPHttpError) throw err;
          throw new SCOPHttpError({
            type: "https://w3id.org/scop/problems/policy-unavailable",
            title: "Solid Pod Policy Unavailable",
            status: 503,
            error_code: "policy_unavailable",
            detail:
              "Principal Solid Pod policy is unreachable beyond maxOfflinePolicyStalenessSeconds.",
          });
        }
      }
    }

    // Explicit dev/test fallback
    if (this.fallbackPolicy) {
      const policy = this.validateAndCache(this.fallbackPolicy, undefined, nowMs);
      return { policy, stale: false };
    }

    if (this.fallbackPolicyPath) {
      const raw = JSON.parse(fs.readFileSync(this.fallbackPolicyPath, "utf8")) as unknown;
      const policy = this.validateAndCache(raw, undefined, nowMs);
      return { policy, stale: false };
    }

    throw new SCOPHttpError({
      type: "https://w3id.org/scop/problems/policy-unavailable",
      title: "Gatekeeper Policy Not Configured",
      status: 503,
      error_code: "policy_unavailable",
      detail: "No Solid Pod policy URI or explicit dev/test fallback policy is configured.",
    });
  }

  public async verifyWebIdOidcIssuer(webid: string, expectedIssuer: string): Promise<boolean> {
    try {
      const dataset = await getSolidDataset(webid, { fetch: this.fetchImpl });
      const profileThing = getThing(dataset, webid);
      if (!profileThing) return false;
      const issuers = getIriAll(profileThing, SOLID_OIDC_ISSUER);
      const normalizedExpected = expectedIssuer.replace(/\/$/, "");
      return issuers.some((iss) => iss.replace(/\/$/, "") === normalizedExpected);
    } catch {
      return false;
    }
  }
}

export function createDefaultDevPolicy(principalWebId: string): SCOPGatekeeperPolicy {
  return {
    principalWebId,
    currentMode: "Available",
    maxOfflinePolicyStalenessSeconds: 300,
    tiers: {
      InnerCircle: {
        members: [],
        allowedChannels: ["mcp-2026-07-28", "webrtc-video", "webrtc-audio"],
        allowedTools: ["read_free_busy", "propose_meeting", "book_slot"],
        autoApproveScheduling: true,
      },
      Business: {
        members: [],
        allowedChannels: ["mcp-2026-07-28", "matrix-messaging", "webrtc-audio"],
        allowedTools: ["read_free_busy", "propose_meeting"],
        autoApproveScheduling: false,
      },
      Unknown: {
        members: [],
        allowedChannels: ["sandboxed-intake-form"],
        allowedTools: [],
      },
    },
    guestDevicePolicy: {
      maxSessionTtlSeconds: 900,
      allowPersistentStorage: false,
      permittedCategories: ["social_bridge", "messaging", "intake"],
      suppressedTiers: ["InnerCircle"],
      allowedSocialProjections: ["activitypub-bridge", "matrix-messaging"],
    },
  };
}
