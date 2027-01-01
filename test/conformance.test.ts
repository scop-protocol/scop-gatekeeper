import crypto from "node:crypto";
import fs from "node:fs";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "@hono/node-server";
import {
  calculateJwkThumbprint,
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  SignJWT,
  type JWK,
  type CryptoKey,
} from "jose";
import { describe, expect, it } from "vitest";
import { createDefaultPluginCatalog, createGatekeeperApp } from "../src/app.js";
import { computeSha256Base64Url, ReplayCache, SessionTokenManager } from "../src/auth/dpop.js";
import { SolidPodClient } from "../src/pod/client.js";
import { getDefaultSchemaValidator, type SchemaName } from "../src/schemas/validator.js";
import type {
  HostState,
  PluginEndpointDescriptor,
  SCOPAccessResponse,
  SCOPGatekeeperPolicy,
  SCOPProblemDetails,
} from "../src/types.js";

interface VectorEntry {
  id: string;
  description: string;
  auth_state: {
    dpop_verified: boolean;
    solid_oidc_issuer_verified: boolean;
    authenticated_webid: string | null;
    dpop_jkt?: string;
    token_policy_epoch?: number;
    server_policy_epoch?: number;
  };
  host_state: HostState;
  request?: Record<string, unknown>;
  invalid_request?: Record<string, unknown>;
  expected_http_status: number;
  expected_link_headers?: string[];
  expected_response_schema: SchemaName;
  expected_response: Record<string, unknown>;
}

interface VectorSuite {
  suite: string;
  version: string;
  policy_fixture: SCOPGatekeeperPolicy;
  vectors: VectorEntry[];
}

function loadConformanceSuite(): VectorSuite {
  const testDir = path.dirname(fileURLToPath(import.meta.url));
  const vectorsPath = path.resolve(
    testDir,
    "..",
    "..",
    "scop-spec",
    "vectors",
    "handshake-conformance-vectors.json"
  );
  return JSON.parse(fs.readFileSync(vectorsPath, "utf8")) as VectorSuite;
}

async function createCallerIdentity(webid: string, alg = "ES256"): Promise<{
  webid: string;
  alg: string;
  privateKey: CryptoKey;
  publicJwk: JWK;
  jkt: string;
}> {
  const { publicKey, privateKey } = await generateKeyPair(alg);
  const publicJwk = await exportJWK(publicKey);
  const jkt = await calculateJwkThumbprint(publicJwk, "sha256");
  return { webid, alg, privateKey: privateKey as CryptoKey, publicJwk, jkt };
}

async function createDpopProof(params: {
  privateKey: CryptoKey;
  publicJwk: JWK;
  alg: string;
  htm: string;
  htu: string;
  accessToken?: string;
  jti?: string;
}): Promise<string> {
  const payload: Record<string, unknown> = {
    jti: params.jti ?? crypto.randomUUID(),
    htm: params.htm,
    htu: params.htu,
    iat: Math.floor(Date.now() / 1000),
  };
  if (params.accessToken) {
    payload.ath = computeSha256Base64Url(params.accessToken);
  }
  return new SignJWT(payload)
    .setProtectedHeader({
      typ: "dpop+jwt",
      alg: params.alg,
      jwk: params.publicJwk,
    })
    .sign(params.privateKey);
}

function buildVectorPluginCatalog(baseUri: string): Map<string, PluginEndpointDescriptor> {
  const catalog = createDefaultPluginCatalog(baseUri);
  catalog.set("coap-v1", {
    protocol: "coap-v1",
    uri: "coaps://iot.sergio.example:5684/sensors/hvac",
    authz_info_uri: "coaps://iot.sergio.example:5684/ace/token",
    category: "transport",
  });
  catalog.set("mqtt-v5", {
    protocol: "mqtt-v5",
    uri: "mqtts://iot.sergio.example:8883/home/telemetry",
    category: "transport",
    ownedTools: ["sub:home/sensors/*", "pub:home/hvac/target"],
  });
  catalog.set("matter-1.4", {
    protocol: "matter-1.4",
    uri: `${baseUri}/matter/fabric-1`,
    category: "transport",
    ownedTools: ["matter.thermostat.read", "matter.thermostat.set_setpoint"],
  });
  catalog.set("com.acme.energy-v1", {
    protocol: "com.acme.energy-v1",
    uri: "wss://iot.sergio.example/acme/energy",
    // Intentionally omit category so Stage 3 evaluates it fail-closed as "unclassified"
    ownedTools: ["acme.inverter.read"],
  });
  return catalog;
}

describe("SCOP v1.1 Conformance Suite (../scop-spec/vectors)", () => {
  const suite = loadConformanceSuite();
  const validator = getDefaultSchemaValidator();
  const baseUri = "https://gk.sergio.example";

  it("validates policy_fixture against gatekeeper-policy.schema.json", () => {
    const res = validator.validateGatekeeperPolicy(suite.policy_fixture);
    expect(res.errors).toEqual([]);
    expect(res.valid).toBe(true);
  });

  it("serves valid SCOPDiscoveryDocument at GET /.well-known/scop with configurable supported_algs", async () => {
    const sessionManager = await SessionTokenManager.create("EdDSA", "gk-eddsa-1");
    const app = createGatekeeperApp({
      principalWebId: suite.policy_fixture.principalWebId,
      baseUri,
      supportedAlgs: ["EdDSA", "ES256"],
      sessionManager,
      validator,
    });

    const res = await app.request(`${baseUri}/.well-known/scop`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(res.headers.get("etag")).toBeTruthy();
    const body = (await res.json()) as { supported_algs?: string[]; gatekeeper_uri?: string };
    const validation = validator.validateDiscoveryDocument(body);
    expect(validation.errors).toEqual([]);
    expect(validation.valid).toBe(true);
    expect(body.supported_algs).toEqual(["EdDSA", "ES256"]);
    expect(body.gatekeeper_uri).toBe(`${baseUri}/scop/access`);
  });

  for (const vec of suite.vectors) {
    it(`${vec.id}: ${vec.description}`, async () => {
      const sessionManager = await SessionTokenManager.create("ES256", "gk-2026-12");
      const replayCache = new ReplayCache();
      const pluginCatalog = buildVectorPluginCatalog(baseUri);

      const expectedPolicyEpoch =
        (vec.expected_response.policy_epoch as number | undefined) ??
        vec.auth_state.server_policy_epoch ??
        1;

      const hostState: HostState = {
        ...vec.host_state,
        policy_epoch: expectedPolicyEpoch,
      };

      const callerWebId = vec.auth_state.authenticated_webid;
      const caller = callerWebId ? await createCallerIdentity(callerWebId, "ES256") : undefined;

      const app = createGatekeeperApp({
        principalWebId: suite.policy_fixture.principalWebId,
        baseUri,
        supportedAlgs: ["ES256", "EdDSA"],
        sessionManager,
        replayCache,
        validator,
        pluginCatalog,
        getHostState: () => hostState,
        podClient: new SolidPodClient({
          fallbackPolicy: suite.policy_fixture,
          validator,
        }),
        verifyOidcToken: async (token) => {
          if (!caller || token !== `oidc-token-${caller.webid}`) {
            throw new Error("Unexpected test OIDC token");
          }
          return {
            webid: caller.webid,
            iss: "https://oidc.example",
            cnfJkt: caller.jkt,
          };
        },
      });

      // VEC-09 tests Step 3 epoch revocation on /mcp
      if (vec.id === "VEC-09") {
        expect(caller).toBeDefined();
        const staleToken = await sessionManager.signSessionToken({
          iss: baseUri,
          sub: caller!.webid,
          aud: `${baseUri}/mcp`,
          scopProtocol: "mcp-2026-07-28",
          jkt: caller!.jkt,
          policyEpoch: vec.auth_state.token_policy_epoch!,
          expiresInSeconds: 300,
          deviceTrust: hostState.device_trust,
          permittedTools: ["read_free_busy"],
        });
        const dpopProof = await createDpopProof({
          privateKey: caller!.privateKey,
          publicJwk: caller!.publicJwk,
          alg: caller!.alg,
          htm: "POST",
          htu: `${baseUri}/mcp`,
          accessToken: staleToken,
        });

        const res = await app.request(`${baseUri}/mcp`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `DPoP ${staleToken}`,
            DPoP: dpopProof,
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
        });

        expect(res.status).toBe(vec.expected_http_status);
        expect(res.headers.get("content-type")).toContain("application/problem+json");
        const body = (await res.json()) as SCOPProblemDetails;
        const schemaRes = validator.validate(vec.expected_response_schema, body);
        expect(schemaRes.errors).toEqual([]);
        expect(body.error_code).toBe(vec.expected_response.error_code);
        expect(body.renegotiate_uri).toBe(vec.expected_response.renegotiate_uri);
        const linkHeader = res.headers.get("link") ?? "";
        for (const expectedLink of vec.expected_link_headers ?? []) {
          expect(linkHeader).toContain(expectedLink);
        }
        return;
      }

      // Step 2 handshake vectors (VEC-01..VEC-08, VEC-10, VEC-11)
      const payload = vec.request ?? vec.invalid_request ?? {};
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };

      if (vec.auth_state.dpop_verified && caller) {
        const oidcToken = `oidc-token-${caller.webid}`;
        headers.Authorization = `DPoP ${oidcToken}`;
        headers.DPoP = await createDpopProof({
          privateKey: caller.privateKey,
          publicJwk: caller.publicJwk,
          alg: caller.alg,
          htm: "POST",
          htu: `${baseUri}/scop/access`,
          accessToken: oidcToken,
        });
      }

      const res = await app.request(`${baseUri}/scop/access`, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
      });

      expect(res.status).toBe(vec.expected_http_status);
      const body = (await res.json()) as { supported_algs?: string[]; gatekeeper_uri?: string };
      const schemaValidation = validator.validate(vec.expected_response_schema, body);
      expect(schemaValidation.errors).toEqual([]);
      expect(schemaValidation.valid).toBe(true);

      if (vec.expected_http_status === 200) {
        const actual = body as SCOPAccessResponse;
        const expected = vec.expected_response as unknown as SCOPAccessResponse;
        expect(actual.status).toBe(expected.status);
        expect(actual.matched_tier).toBe(expected.matched_tier);
        expect(actual.active_mode).toBe(expected.active_mode);
        expect(actual.device_context).toEqual(expected.device_context);
        expect(actual.policy_epoch).toBe(expected.policy_epoch);
        expect(actual.expires_in).toBe(expected.expires_in);
        expect(actual.renegotiate_uri).toBe(expected.renegotiate_uri);

        if (expected.guest_session_uri) {
          expect(actual.guest_session_uri).toMatch(/^https:\/\/gk\.sergio\.example\/scop\/guest-sessions\//);
        } else {
          expect(actual.guest_session_uri).toBeUndefined();
        }

        if (expected.matched_tier === "Unknown") {
          expect(actual.active_mode).toBeUndefined();
          expect(actual.device_context).toBeUndefined();
          expect(actual.renegotiate_uri).toBeUndefined();
          expect(actual.guest_session_uri).toBeUndefined();
        }

        expect(actual.endpoints.length).toBe(expected.endpoints.length);
        for (let i = 0; i < expected.endpoints.length; i++) {
          const actEp = actual.endpoints[i]!;
          const expEp = expected.endpoints[i]!;
          expect(actEp.protocol).toBe(expEp.protocol);
          expect(actEp.uri).toBe(expEp.uri);
          expect(actEp.authz_info_uri).toBe(expEp.authz_info_uri);
          expect(actEp.permitted_tools).toEqual(expEp.permitted_tools);
          expect(actEp.constraints).toBe(expEp.constraints);

          if (expEp.session_token) {
            expect(actEp.session_token).toBeTruthy();
            const hdr = decodeProtectedHeader(actEp.session_token!);
            const claims = decodeJwt(actEp.session_token!);
            expect(hdr.typ).toBe("scop-session+jwt");
            expect(hdr.alg).toBe("ES256");
            const claimsValidation = validator.validateSessionTokenClaims(claims);
            expect(claimsValidation.errors).toEqual([]);
            expect(claims.iss).toBe(baseUri);
            expect(claims.sub).toBe(caller?.webid);
            expect(claims.aud).toBe(expEp.uri);
            expect(claims.scop_protocol).toBe(expEp.protocol);
            expect((claims.cnf as { jkt: string }).jkt).toBe(caller?.jkt);
            expect(claims.policy_epoch).toBe(expected.policy_epoch);
            expect(claims.device_trust).toBe(vec.host_state.device_trust);
            expect(claims.permitted_tools).toEqual(expEp.permitted_tools);
          }
        }

        if (vec.expected_link_headers) {
          const linkHeader = res.headers.get("link") ?? "";
          for (const expectedLink of vec.expected_link_headers) {
            if (expectedLink.includes("guest-sessions/")) {
              expect(linkHeader).toContain('rel="https://w3id.org/scop/rel/guest-session"');
            } else {
              expect(linkHeader).toContain(expectedLink);
            }
          }
        }
      } else {
        const actual = body as SCOPProblemDetails;
        const expected = vec.expected_response as unknown as SCOPProblemDetails;
        expect(actual.type).toBe(expected.type);
        expect(actual.status).toBe(expected.status);
        expect(actual.error_code).toBe(expected.error_code);
      }
    });
  }
});

describe("MCP Step 3 Enforcement & Solid Pod Caching", () => {
  it("enforces permitted_tools on POST /mcp (filters tools/list, allows permitted tools/call, returns 403 / -32003 for unpermitted tools/call)", async () => {
    const suite = loadConformanceSuite();
    const sessionManager = await SessionTokenManager.create("ES256", "gk-mcp-1");
    const caller = await createCallerIdentity("https://recruiter.example/profile/card#me", "ES256");

    let activeApp: ReturnType<typeof createGatekeeperApp>;
    const server = serve({
      fetch: (req, env) => activeApp.fetch(req, env),
      port: 0,
      hostname: "127.0.0.1",
    });
    await new Promise<void>((resolve) => {
      server.once("listening", () => resolve());
    });

    try {
      const addr = server.address() as AddressInfo;
      const origin = `http://127.0.0.1:${addr.port}`;
      const mcpUrl = `${origin}/mcp`;

      activeApp = createGatekeeperApp({
        principalWebId: suite.policy_fixture.principalWebId,
        baseUri: origin,
        sessionManager,
        podClient: new SolidPodClient({ fallbackPolicy: suite.policy_fixture }),
      });

      // Sign a token granting only read_free_busy (not book_slot)
      const sessionToken = await sessionManager.signSessionToken({
        iss: "https://gk.sergio.example",
        sub: caller.webid,
        aud: mcpUrl,
        scopProtocol: "mcp-2026-07-28",
        jkt: caller.jkt,
        policyEpoch: 1,
        expiresInSeconds: 300,
        deviceTrust: "owner",
        permittedTools: ["read_free_busy"],
      });

      // 1. Reject plain Bearer token
      const bearerRes = await fetch(mcpUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      expect(bearerRes.status).toBe(401);

      // 2. tools/list returns only permitted_tools
      const listProof = await createDpopProof({
        privateKey: caller.privateKey,
        publicJwk: caller.publicJwk,
        alg: caller.alg,
        htm: "POST",
        htu: mcpUrl,
        accessToken: sessionToken,
      });
      const listRes = await fetch(mcpUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `DPoP ${sessionToken}`,
          DPoP: listProof,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      });
      expect(listRes.status).toBe(200);
      const listJson = (await listRes.json()) as {
        result: { tools: Array<{ name: string }> };
      };
      expect(listJson.result.tools.map((t) => t.name)).toEqual(["read_free_busy"]);

      // 3. tools/call for permitted tool succeeds
      const callOkProof = await createDpopProof({
        privateKey: caller.privateKey,
        publicJwk: caller.publicJwk,
        alg: caller.alg,
        htm: "POST",
        htu: mcpUrl,
        accessToken: sessionToken,
      });
      const callOkRes = await fetch(mcpUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `DPoP ${sessionToken}`,
          DPoP: callOkProof,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "read_free_busy", arguments: { date: "2027-01-02" } },
        }),
      });
      expect(callOkRes.status).toBe(200);
      const callOkJson = (await callOkRes.json()) as {
        result: { content: Array<{ text: string }> };
      };
      expect(callOkJson.result.content[0]?.text).toContain("2027-01-02");

      // 4. tools/call for unpermitted tool returns HTTP 403 + JSON-RPC -32003
      const callDeniedProof = await createDpopProof({
        privateKey: caller.privateKey,
        publicJwk: caller.publicJwk,
        alg: caller.alg,
        htm: "POST",
        htu: mcpUrl,
        accessToken: sessionToken,
      });
      const callDeniedRes = await fetch(mcpUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `DPoP ${sessionToken}`,
          DPoP: callDeniedProof,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "book_slot", arguments: { start_iso: "2027-01-02T14:00:00Z" } },
        }),
      });
      expect(callDeniedRes.status).toBe(403);
      const callDeniedJson = (await callDeniedRes.json()) as {
        error: { code: number; message: string };
      };
      expect(callDeniedJson.error.code).toBe(-32003);

      // 5. Replay of identical DPoP jti is rejected
      const replayProof = await createDpopProof({
        privateKey: caller.privateKey,
        publicJwk: caller.publicJwk,
        alg: caller.alg,
        htm: "POST",
        htu: mcpUrl,
        accessToken: sessionToken,
        jti: "fixed-replay-jti-1",
      });
      const firstRes = await fetch(mcpUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `DPoP ${sessionToken}`,
          DPoP: replayProof,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/list" }),
      });
      expect(firstRes.status).toBe(200);

      const secondRes = await fetch(mcpUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `DPoP ${sessionToken}`,
          DPoP: replayProof,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "tools/list" }),
      });
      expect(secondRes.status).toBe(401);
    } finally {
      server.close();
    }
  });

  it("caches Solid Pod policy with ETag and fails closed with 503 policy_unavailable after maxOfflinePolicyStalenessSeconds", async () => {
    const suite = loadConformanceSuite();
    let failNetwork = false;
    let seenIfNoneMatch: string | null = null;

    const client = new SolidPodClient({
      policyUri: "https://sergio.example/profile/gatekeeper.json",
      fetchImpl: async (_url, init) => {
        if (failNetwork) {
          throw new Error("Network unreachable");
        }
        const headers = new Headers(init?.headers);
        seenIfNoneMatch = headers.get("if-none-match");
        if (seenIfNoneMatch === '"etag-v1"') {
          return new Response(null, { status: 304 });
        }
        return new Response(JSON.stringify(suite.policy_fixture), {
          status: 200,
          headers: { "Content-Type": "application/json", ETag: '"etag-v1"' },
        });
      },
    });

    const t0 = 1_700_000_000_000;
    const first = await client.loadPolicy(t0);
    expect(first.stale).toBe(false);

    const conditional = await client.loadPolicy(t0 + 10_000);
    expect(seenIfNoneMatch).toBe('"etag-v1"');
    expect(conditional.stale).toBe(false);

    failNetwork = true;
    // Within 300s staleness window -> returns cached policy marked stale
    const offlineWithinBound = await client.loadPolicy(t0 + 100_000);
    expect(offlineWithinBound.stale).toBe(true);

    // Beyond 300s staleness window -> throws 503 policy_unavailable
    await expect(client.loadPolicy(t0 + 400_000)).rejects.toMatchObject({
      problem: { status: 503, error_code: "policy_unavailable" },
    });
  });
});
