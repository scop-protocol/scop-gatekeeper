# scop-gatekeeper

TypeScript reference implementation of a **Trusted Gatekeeper Node** for the **Sovereign Capability & Session Handshake Protocol (SCOP v1.1)**.

- **Specification:** [`https://w3id.org/scop/`](https://w3id.org/scop/)
- **Spec Repository:** [`https://github.com/scop-protocol/scop-spec`](https://github.com/scop-protocol/scop-spec)

## Overview

`scop-gatekeeper` implements the SCOP v1.1 Milestone 1 core runnable slice:

- `GET /.well-known/scop` — Self-sovereign discovery document (`SCOPDiscoveryDocument`) with configurable `supported_algs`.
- `GET /scop/keys` — Public JWKS endpoint (`jwks_uri`) for verifying `SCOPSessionJWT` tokens.
- `POST /scop/access` — Deterministic five-stage capability intersection (`PodPolicy(Tier, Mode) ∩ ActiveDevicePlugins(Hardware, Sensors) ∩ CallerProtocols`), fail-closed physical safety guards, privacy-minimized `restricted_fallback` for `Unknown` callers, and RFC 8288 `Link` headers.
- `POST /mcp` — Stateless Streamable HTTP MCP endpoint (`@modelcontextprotocol/sdk`) enforcing DPoP-bound `SCOPSessionJWT` tokens, `policy_epoch` revocation (`409 epoch_revoked`), and per-endpoint `permitted_tools` filtering (returning HTTP `403` / JSON-RPC `-32003` for unpermitted tool calls).
- `src/pod/client.ts` — Solid Pod policy loader (`@inrupt/solid-client` + `@inrupt/solid-client-authn-node`) with `ETag` caching, `maxOfflinePolicyStalenessSeconds` enforcement, and an explicit dev/test fallback.

## Prerequisites

- **Node.js** `>= 22.12.0` (Node 24 LTS recommended)
- Sibling specification repository checked out at `../scop-spec` (`scop-protocol/scop-spec` v1.1.0) for JSON Schemas and conformance test vectors.

## Quickstart

```bash
npm install
npm test
npm run dev
```

To build the TypeScript output (`dist/`):

```bash
npm run build
```

### Local Solid Pod (Optional)

A `docker-compose.yml` is provided to run Community Solid Server (CSS) on port `3000`:

```bash
docker compose up -d
```

## License

Apache-2.0 — see [LICENSE](./LICENSE).
