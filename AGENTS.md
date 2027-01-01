# AGENTS.md — SCOP Gatekeeper Reference Implementation Guide

## 1. Purpose & Specification Authority
This repository (`scop-protocol/scop-gatekeeper`) is the TypeScript reference implementation of the **Trusted Gatekeeper Node** for **SCOP v1.1** (*Sovereign Capability & Session Handshake Protocol*).

- **Single Source of Truth:** The sibling repository [`../scop-spec`](../scop-spec) (`scop-protocol/scop-spec`, v1.1.0) is the normative specification, schema, and conformance vector source of truth.
- **Read-Only Spec:** Treat `../scop-spec` as strictly read-only from this repository. Do **NOT** copy `SPEC.md`, `schemas/*.json`, or `vectors/*.json` into `scop-gatekeeper`. Reference them directly at runtime/test-time or via `https://w3id.org/scop/`.
- Follow all architectural and security rules in [`../scop-spec/AGENTS.md`](../scop-spec/AGENTS.md) and [`../scop-spec/SPEC.md`](../scop-spec/SPEC.md).

## 2. Mandatory Implementation Invariants
1. **No Central Registry / ARS:** Never introduce an Address Registration Server, `scop_ars`, or `ars_token`. Discovery is strictly via WebID RDF (`scop:gatekeeper`) or `GET /.well-known/scop`.
2. **Schema Validation:** Validate all request and response payloads against `../scop-spec/schemas/*.schema.json` using Ajv (JSON Schema Draft 2020-12).
3. **Cryptographic Agility:** Keep signing and verification algorithms configurable via IANA JOSE/COSE identifiers (`supported_algs`). Never hardcode a single curve or algorithm as the only permitted option, and never accept `"none"` or symmetric MAC (`HS*`) algorithms.
4. **Solid-OIDC + DPoP Enforcement:** In production mode, never trust a raw `caller_webid` without validating `Authorization: DPoP <token>` (including `solid:oidcIssuer` back-link verification and `cnf.jkt`) and the `DPoP` proof JWT (`typ == "dpop+jwt"`, `htm`, `htu`, `ath`, `|now - iat| <= 60s`, single-use `jti` replay cache).
5. **Deterministic Five-Stage Intersection & Physical Safety:** Compute negotiated endpoints in strict order:
   `TierResolution -> ModeFilter -> GuestCategoryOverlay -> LiveHardwareAndSafetyGuards -> CallerProtocols`
   (`PodPolicy(Tier, Mode) ∩ ActiveDevicePlugins(Hardware, Sensors) ∩ CallerProtocols`), with fail-closed automotive/motion safety guards and anti-stalking redaction when `matched_tier == "Unknown"`.
6. **Per-Endpoint Capability Isolation:** `SCOPSessionJWT` (`typ: "scop-session+jwt"`) tokens must bind `aud` to the exact `endpoints[i].uri`, `scop_protocol`, `policy_epoch`, and `cnf.jkt`, with `permitted_tools` partitioned strictly per plugin.
7. **DCO Sign-Off:** All commits must include a `Signed-off-by:` trailer (`git commit -s`).
