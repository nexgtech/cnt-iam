import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The BFF (server/main.ts) hosts Vite in middleware mode during development,
// so the UI, /auth, /bff and /api share one HTTPS origin.
export default defineConfig({
  plugins: [react()],
  build: { outDir: "dist", sourcemap: false },
  test: { include: ["tests/**/*.test.ts"], environment: "node", testTimeout: 15_000 },
});
