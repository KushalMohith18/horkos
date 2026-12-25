import { defineConfig, loadEnv, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

// The dev server injects an inline script and styles, so the CSP meta tag applies to builds only.
const devWithoutCsp: Plugin = {
  name: "dev-without-csp",
  apply: "serve",
  transformIndexHtml: (html) => html.replace(/<meta http-equiv="Content-Security-Policy"[^>]*>/, ""),
};

export default defineConfig(({ command, mode }) => {
  // Mock data exists only on the dev server (VITE_MOCK=1 or --mode mock); a build can never include it.
  const mock = command === "serve" && (mode === "mock" || loadEnv(mode, ".", "VITE_").VITE_MOCK === "1");
  return {
    plugins: [react(), devWithoutCsp],
    define: { "import.meta.env.VITE_MOCK": JSON.stringify(mock ? "1" : "") },
    build: { outDir: "dist", sourcemap: false },
    // HTTPS only; trust the local CA with NODE_EXTRA_CA_CERTS=secrets/ca/ca_cert.pem (verification stays on)
    server: { proxy: { "/admin/v1": { target: "https://localhost:8081", changeOrigin: false } } /* the server compares Origin with Host */ },
  };
});
