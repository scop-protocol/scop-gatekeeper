<p align="center">
  <img src="./docs/assets/scop-icon.svg" alt="SCOP Logo" width="72" height="72" />
</p>

# SCOP Gatekeeper

[![Protocol](https://img.shields.io/badge/SCOP-v1.1.0-4f8cff?style=flat-square)](https://w3id.org/scop/)
[![License](https://img.shields.io/badge/License-Apache--2.0-22c55e?style=flat-square)](./LICENSE)
[![Spec](https://img.shields.io/badge/Spec-scop--protocol%2Fscop--spec-1e293b?style=flat-square)](https://github.com/scop-protocol/scop-spec)

**TypeScript reference implementation of a Trusted Gatekeeper Node for [SCOP v1.1](https://w3id.org/scop/)** (*Sovereign Capability & Session Handshake Protocol*).

`scop-gatekeeper` enforces a Principal's W3C Solid Pod capability policy (`/profile/gatekeeper.json`), authenticates callers with **Solid-OIDC + RFC 9449 DPoP**, evaluates live hardware and physical safety interlocks, and issues sender-constrained, per-endpoint `SCOPSessionJWT` tokens—including stateless **Model Context Protocol (MCP)** tool isolation.

---

## Implemented Endpoints (Milestone 1)

| Method & Path | Purpose |
| :--- | :--- |
| `GET /.well-known/scop` | Returns `SCOPDiscoveryDocument` with configurable `supported_algs`, `ETag`, and RFC 8288 `Link` headers |
| `GET /scop/keys` | Publishes the Gatekeeper's public JWKS (`jwks_uri`) for verifying `SCOPSessionJWT` tokens |
| `POST /scop/access` | Executes the deterministic five-stage capability intersection (`PodPolicy ∩ ActiveDevicePlugins ∩ CallerProtocols`), automotive/motion safety guards, and `Unknown` `restricted_fallback` redaction |
| `POST /mcp` | Stateless Streamable HTTP MCP server (`@modelcontextprotocol/sdk`) enforcing `Authorization: DPoP <session_token>`, `policy_epoch` revocation (`409 epoch_revoked`), and `permitted_tools` (HTTP `403` / JSON-RPC `-32003`) |

---

## Architectural & Security Invariants

- **Zero Central Registry:** Discovery happens strictly via WebID RDF (`scop:gatekeeper`) or `GET /.well-known/scop`.
- **Schema-Validated Wire Payloads:** Every request, response, and RFC 9457 `application/problem+json` error is validated against `../scop-spec/schemas/*.schema.json` using **Ajv (JSON Schema Draft 2020-12)**.
- **Cryptographic Agility:** Signing and verification algorithms are configurable via IANA JOSE identifiers (`ES256`, `EdDSA`, etc.) in `supported_algs`.
- **Sender-Constrained Auth & Replay Protection:** Validates `Authorization: DPoP`, `typ: "dpop+jwt"`, `htm`, `htu`, `ath`, `|now - iat| <= 60s`, `solid:oidcIssuer` back-links, and a bounded single-use `jti` replay cache.
- **Solid Pod `ETag` Caching & Fail-Closed Staleness:** [src/pod/client.ts](./src/pod/client.ts) caches `/profile/gatekeeper.json` via `If-None-Match` and fails closed (`503 policy_unavailable`) beyond `maxOfflinePolicyStalenessSeconds`.

---

## Prerequisites

- **Node.js** `>= 22.12.0` (Node 24 LTS recommended)
- Sibling specification repository checked out at `../scop-spec` (`scop-protocol/scop-spec` v1.1.0)

## Quickstart

```bash
npm install
npm test
npm run dev
```

### Available Scripts

| Command | Description |
| :--- | :--- |
| `npm run dev` | Start the Gatekeeper in watch mode (`http://localhost:4000`) |
| `npm run build` | Compile TypeScript into `dist/` |
| `npm start` | Run the compiled Gatekeeper (`node dist/index.js`) |
| `npm run typecheck` | Run TypeScript (`tsc --noEmit`) |
| `npm test` | Run the Vitest conformance harness (`VEC-01`–`VEC-11`, MCP, and Solid Pod caching) |

### Local Solid Pod (Optional)

Start a local Community Solid Server (CSS) on port `3000` using [docker-compose.yml](./docker-compose.yml):

```bash
docker compose up -d
```

Then point `scop-gatekeeper` at your Pod policy:

```bash
SCOP_POD_POLICY_URI=http://localhost:3000/sergio/profile/gatekeeper.json npm run dev
```

---

## Related Repositories

- [`scop-protocol/scop-spec`](https://github.com/scop-protocol/scop-spec) — Normative SCOP v1.1 specification, JSON Schemas, and conformance vectors (`https://w3id.org/scop/`).
- [`scop-protocol/scop-pod-manager`](https://github.com/scop-protocol/scop-pod-manager) — Browser-based Solid Pod UI for managing `/profile/gatekeeper.json`, social persona projections, and WebID `scop:gatekeeper` links.

## License

Apache-2.0 — see [LICENSE](./LICENSE).
