import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";
import { fileURLToPath } from "node:url";
import sealDevServer from "./seal-dev-server.js";

const here = path.dirname(fileURLToPath(import.meta.url));

// The backend is the Rust `sealserver` (seal-rs). `npm run dev` starts it for you
// on 127.0.0.1:8080 (see seal-dev-server.js). To run it yourself instead:
//   SEAL_MANAGE=0 npm run dev        (Command Prompt: set SEAL_MANAGE=0 && npm run dev)
// To use a server elsewhere: SEAL_SERVER=http://127.0.0.1:9000
const target = process.env.SEAL_SERVER || "http://127.0.0.1:8080";

// Keep the browser's Host header (changeOrigin: false). sealserver rejects any
// browser request whose Origin does not match its Host, so the two must agree.
const proxy = {
  "/api": { target, changeOrigin: false },
};

export default defineConfig({
  plugins: [react(), sealDevServer({ sealRs: path.resolve(here, "../seal-rs") })],
  server: { port: 5173, proxy },
  preview: { port: 4173, proxy },
});
