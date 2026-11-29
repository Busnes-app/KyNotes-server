// Vitest's Node environment runs the same WASM binary served to the browser.
import { readFile } from "node:fs/promises";
import "./public/assets/pq/wasm_exec.js";
const go = new globalThis.Go();
const wasm = await readFile(new URL("./public/assets/pq/pq.wasm",import.meta.url));
globalThis.pqWasmBytes = new Uint8Array(wasm); // pq.test.ts: the served bytes, for the integrity checks
const { instance } = await WebAssembly.instantiate(wasm,go.importObject);
void go.run(instance);
