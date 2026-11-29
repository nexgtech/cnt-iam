import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

// The app is served under /insight-ui/ (dev, preview and the production build),
// so it can sit behind a gateway path. Asset URLs in the build are prefixed with it.
export const APP_BASE = "/insight-ui/";

export default defineConfig(({ mode }) => {
  // Where the Platform Insights API runs (example/api). Not exposed to the browser.
  const apiTarget = loadEnv(mode, ".", "INSIGHT_").INSIGHT_API_URL ?? "http://localhost:8100";
  // The browser calls /insight-api/* on this origin; Vite forwards it to the API.
  const proxy = { "/insight-api": { target: apiTarget, changeOrigin: true } };
  return {
    base: APP_BASE,
    plugins: [react()],
    server: { port: 3000, host: "localhost", proxy },
    preview: { port: 4173, host: "localhost", proxy },
  };
});
