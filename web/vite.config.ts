import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { defineConfig, loadEnv, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import brandBuild from "./src/ky-ui/brand-build.json" with { type: "json" };

/**
 * The page title, the install names and the push title come from ky-ui's generated
 * brand-build.json, so a white-label sync (--brand-config) rebrands the static files too.
 * Runs before kyverifyHashes, which hashes the rewritten files.
 */
const brand = brandBuild.products.kynotes;
const staticBrand = (): Plugin => ({
  name: "ky-brand",
  transformIndexHtml: (html) => html.replace(/<title>[^<]*<\/title>/, `<title>${brand.title}</title>`),
  writeBundle({ dir = "dist" }) {
    const edit = (file: string, change: (text: string) => string) => writeFileSync(join(dir, file), change(readFileSync(join(dir, file), "utf8")));
    edit("manifest.webmanifest", (text) => `${JSON.stringify({ ...JSON.parse(text), ...brand.manifest }, null, 2)}\n`);
    edit("sw.js", (text) => text.replace(/showNotification\("[^"]*"/, `showNotification(${JSON.stringify(brand.title)}`));
  },
});

/** The SRI form KyVerify manifests use (kyverify design §1): sha384- and base64. */
export const sri = (bytes: Buffer) => `sha384-${createHash("sha384").update(bytes).digest("base64")}`;

/**
 * Writes kyverify-hashes.json beside the build: every document, script, style, font and wasm file
 * by served path and SRI hash, the "documents" and "files" of a KyVerify release manifest. The
 * release signer adds the rest (app, sequence, CSP) and signs it.
 */
const kyverifyHashes = (): Plugin => ({
  name: "kyverify-hashes",
  apply: "build",
  closeBundle() {
    const out = { documents: {} as Record<string, string>, files: {} as Record<string, string> };
    const walk = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((entry) => (entry.isDirectory() ? walk(join(dir, entry.name)) : [join(dir, entry.name)]));
    for (const file of walk("dist").sort()) {
      const path = `/${relative("dist", file).split("\\").join("/")}`;
      if (/\.html$/.test(path)) out.documents[path] = sri(readFileSync(file));
      else if (/\.(js|mjs|css|wasm|woff2?)$/.test(path)) out.files[path] = sri(readFileSync(file));
    }
    writeFileSync("dist/kyverify-hashes.json", `${JSON.stringify(out, null, 2)}\n`);
  },
});

export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, ".", "VITE_");
  // A build without the runtime files fails here; the dev server pins them when they exist.
  const pq = (name: string) => { try { return sri(readFileSync(`public/assets/pq/${name}`)); } catch (error) { if (command === "build") throw error; return undefined; } };
  const wasm = pq("pq.wasm"), exec = pq("wasm_exec.js");
  return {
    plugins: [react(), staticBrand(), kyverifyHashes()],
    define: { __PQ_ASSETS__: JSON.stringify(wasm && exec ? { wasm, exec } : null) },
    // BlockNote's upstream locales/editor already produce ~620 KiB chunks; this
    // measured budget keeps the existing warning actionable above that baseline.
    build: { chunkSizeWarningLimit: 650 },
    server: {
      proxy: { "/api": env.VITE_API_PROXY_TARGET || "http://127.0.0.1:8080" },
    },
  };
});
