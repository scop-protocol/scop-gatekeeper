import { serve } from "@hono/node-server";
import { createGatekeeperApp } from "./app.js";
import { DEFAULT_SUPPORTED_ALGS, SessionTokenManager } from "./auth/dpop.js";

async function main(): Promise<void> {
  const port = Number(process.env.PORT ?? 4000);
  const baseUri = process.env.SCOP_BASE_URI ?? `https://localhost:${port}`;
  const principalWebId =
    process.env.SCOP_PRINCIPAL_WEBID ?? "https://sergio.example/profile/card#me";
  const signingAlg = process.env.SCOP_SIGNING_ALG ?? "ES256";
  const supportedAlgs = process.env.SCOP_SUPPORTED_ALGS
    ? process.env.SCOP_SUPPORTED_ALGS.split(",").map((s) => s.trim()).filter(Boolean)
    : [...DEFAULT_SUPPORTED_ALGS];

  if (!supportedAlgs.includes(signingAlg)) {
    supportedAlgs.unshift(signingAlg);
  }

  const sessionManager = await SessionTokenManager.create(signingAlg);
  const app = createGatekeeperApp({
    principalWebId,
    baseUri,
    supportedAlgs,
    sessionManager,
  });

  serve(
    {
      fetch: app.fetch,
      port,
    },
    (info) => {
      console.log(
        `scop-gatekeeper listening on http://localhost:${info.port} (baseUri=${baseUri}, alg=${signingAlg})`
      );
    }
  );
}

main().catch((err) => {
  console.error("Failed to start scop-gatekeeper:", err);
  process.exit(1);
});
