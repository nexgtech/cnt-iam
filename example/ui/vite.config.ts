import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The app is served under /insight-ui/ (dev, preview and the production build),
// so it can sit behind a gateway path. Asset URLs in the build are prefixed with it.
export const APP_BASE = "/insight-ui/";

export default defineConfig({
  base: APP_BASE,
  plugins: [react()],
  server: { port: 3000, host: "localhost" },
  preview: { port: 4173, host: "localhost" },
});
