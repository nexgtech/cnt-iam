// Runs the mock Central IAM on http://127.0.0.1:9400 (local development only).
// Registers the sample UI as a WEB client using the public key from `npm run keygen`.

import { readFileSync } from "node:fs";
import { startMockIam } from "./mockIam.ts";

const appOrigin = process.env.APP_ORIGIN ?? "https://localhost:3443";
let jwks;
try {
  jwks = JSON.parse(readFileSync(".keys/client-jwks.json", "utf8"));
} catch {
  console.error("Missing .keys/client-jwks.json: run `npm run keygen` first.");
  process.exit(1);
}

const mock = await startMockIam({
  port: Number(process.env.MOCK_IAM_PORT ?? 9400),
  client: {
    clientId: process.env.CLIENT_ID ?? "sample-ui-local",
    redirectUris: [`${appOrigin}/auth/callback`],
    postLogoutRedirectUris: [`${appOrigin}/signed-out`],
    backchannelLogoutUri: `${appOrigin}/auth/backchannel-logout`,
    jwks,
  },
  resource: process.env.API_RESOURCE ?? "https://api.sample.local",
  resourceScopes: ["orders.read", "orders.write"],
});

console.log(`Mock Central IAM (local only)
  issuer:      ${mock.issuer}
  sample API:  ${mock.apiBaseUrl}
  sessions:    ${mock.issuer}/admin   (trigger back-channel logout)`);
