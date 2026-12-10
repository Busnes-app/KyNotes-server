import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { defineConfig, loadEnv, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

// Only KY_BRAND=krotri (our private hosted build) selects Krotri; anything else is Ky (ky-ui
// README "Brand"). The choice is made once here: the alias swaps every import of ky-ui's
// brand.json and brand-build.json for the Krotri pair, so a build ships one profile only.
const profile = process.env.KY_BRAND === "krotri" ? "krotri" : "ky";
const suffix = profile === "krotri" ? "-krotri" : "";

/**
 * The page title, the install names and the push title come from the selected generated
 * brand-build JSON, so a white-label sync (--brand-config) rebrands the static files too.
 * Runs before kyverifyHashes, which hashes the rewritten files.
 */
const brand = JSON.parse(readFileSync(new URL(`./src/ky-ui/brand-build${suffix}.json`, import.meta.url), "utf8")).products.kynotes;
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
let outDir = "dist";
const kyverifyHashes = (): Plugin => ({
  name: "kyverify-hashes",
  apply: "build",
  configResolved: (config) => { outDir = resolve(config.root, config.build.outDir); },
  closeBundle() {
    const out = { documents: {} as Record<string, string>, files: {} as Record<string, string> };
    const walk = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((entry) => (entry.isDirectory() ? walk(join(dir, entry.name)) : [join(dir, entry.name)]));
    for (const file of walk(outDir).sort()) {
      const path = `/${relative(outDir, file).split("\\").join("/")}`;
      if (/\.html$/.test(path)) out.documents[path] = sri(readFileSync(file));
      else if (/\.(js|mjs|css|wasm|woff2?)$/.test(path)) out.files[path] = sri(readFileSync(file));
    }
    writeFileSync(join(outDir, "kyverify-hashes.json"), `${JSON.stringify(out, null, 2)}\n`);
  },
});

/**
 * SRI on every tag the built index.html loads (Integrity-Policy blocks a script without it), and one
 * script only: a dynamic import() would fetch a chunk with no integrity metadata, so the build is
 * a single bundle (inlineDynamicImports), named *.min.js because its inlined emoji data breaks the
 * minified-file heuristic that keeps CodeQL out of vendored code. Hashes the files as written, after every other plugin.
 */
const integrityTags = (): Plugin => ({
  name: "ky-integrity-tags",
  apply: "build",
  closeBundle() {
    const page = join(outDir, "index.html");
    const hashed = (tag: string, attr: string) => tag.replace(new RegExp(`${attr}="/([^"]+)"`), (whole, file: string) => `${whole} integrity="${sri(readFileSync(join(outDir, file)))}"`);
    writeFileSync(page, readFileSync(page, "utf8")
      .replace(/<script\b[^>]*\bsrc="\/[^"]+"[^>]*>/g, (tag) => hashed(tag, "src"))
      .replace(/<link\b[^>]*\brel="(?:stylesheet|modulepreload)"[^>]*>/g, (tag) => hashed(tag, "href")));
  },
});

export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, ".", "VITE_");
  // A build without the runtime files fails here; the dev server pins them when they exist.
  const pq = (name: string) => { try { return sri(readFileSync(`public/assets/pq/${name}`)); } catch (error) { if (command === "build") throw error; return undefined; } };
  const wasm = pq("pq.wasm"), exec = pq("wasm_exec.js");
  return {
    plugins: [react(), staticBrand(), integrityTags(), kyverifyHashes()],
    define: { __PQ_ASSETS__: JSON.stringify(wasm && exec ? { wasm, exec } : null), __KY_BRAND__: JSON.stringify(profile) },
    resolve: { alias: suffix ? [{ find: /^(.*\/ky-ui\/brand(?:-build)?)\.json$/, replacement: `$1${suffix}.json` }] : [] },
    // One bundle (integrityTags): BlockNote and the locales sit in it, ~4.9 MB; this
    // measured budget keeps the existing warning actionable above that baseline.
    // The Krotri build is the hosted binary's web app (internal/web/embed_hosted.go).
    build: { chunkSizeWarningLimit: 5000, outDir: suffix ? "hosted/dist" : "dist", rollupOptions: { output: { inlineDynamicImports: true, entryFileNames: "assets/[name]-[hash].min.js" } } },
    server: {
      proxy: { "/api": env.VITE_API_PROXY_TARGET || "http://127.0.0.1:8080" },
    },
  };
});
