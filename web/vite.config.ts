/// <reference types="vitest/config" />
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The Go server replaces every "__NPME_CSP_NONCE__" in index.html with a fresh nonce per response
// (internal/webui). The build goes straight into the Go embed directory.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  html: { cspNonce: "__NPME_CSP_NONCE__" },
  build: {
    outDir: "../internal/webui/dist",
    emptyOutDir: true,
  },
  server: {
    // Dev loop: `make dev-api` serves the API on the admin port (self-signed TLS). No changeOrigin, so the API
    // sees the browser's Host; SSE responses pass through the proxy unbuffered.
    proxy: {
      "/api": { target: process.env.NPME_API || "https://127.0.0.1:8081", secure: false },
    },
  },
  test: {
    environment: "node",
    // e2e/*.spec.ts are Playwright tests (npx playwright test), not unit tests.
    include: ["src/**/*.test.{ts,tsx}"],
    passWithNoTests: true,
  },
});
