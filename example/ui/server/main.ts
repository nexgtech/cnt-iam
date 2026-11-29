// Entry point: HTTPS on APP_ORIGIN's port. In development Vite runs in
// middleware mode on the same origin; in production the built dist/ is served.

import { readFileSync } from "node:fs";
import { createServer as createHttpsServer } from "node:https";
import { resolve } from "node:path";
import express from "express";
import { createApp } from "./app.ts";
import { ConfigError, loadConfig } from "./config.ts";
import { log } from "./log.ts";

async function main(): Promise<void> {
  const config = loadConfig();
  if (!config.tls) throw new ConfigError("TLS_CERT_FILE and TLS_KEY_FILE are required (run `npm run dev-cert`)");
  const { app } = createApp({ config });
  const server = createHttpsServer(
    { cert: readFileSync(config.tls.certFile), key: readFileSync(config.tls.keyFile) },
    app,
  );

  if (config.production) {
    const dist = resolve("dist");
    app.use(express.static(dist, { index: false }));
    app.get(/^\/(?!auth\/|bff\/|api\/).*/, (_req, res) => res.sendFile(resolve(dist, "index.html")));
  } else {
    const { createServer } = await import("vite");
    const vite = await createServer({
      server: { middlewareMode: true, hmr: { server } },
      appType: "spa",
    });
    app.use(vite.middlewares);
  }

  server.listen(config.port, () => {
    log("info", "listening", { origin: config.appOrigin, issuer: config.issuer, mode: config.production ? "production" : "development" });
  });
}

main().catch((err: unknown) => {
  // Config errors carry names and reasons only, never values.
  console.error(err instanceof ConfigError ? `Configuration error: ${err.message}` : err);
  process.exit(1);
});
