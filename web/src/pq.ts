/** One implementation of PQ crypto: the pinned ky-primitives command, built locally/CI. */
type Result<T> = T | { error: string };
type PQ = {
  xwingGenerate(): Result<{ seed: Uint8Array; publicKey: Uint8Array }>;
  xwingSeal(pub: Uint8Array, info: Uint8Array, aad: Uint8Array, msg: Uint8Array): Result<Uint8Array>;
  xwingOpen(seed: Uint8Array, info: Uint8Array, aad: Uint8Array, msg: Uint8Array): Result<Uint8Array>;
  hybridsigGenerate(): Result<{ mldsaSeed: Uint8Array; ed25519Seed: Uint8Array; publicKey: Uint8Array }>;
  hybridsigSign(m: Uint8Array, e: Uint8Array, label: string, msg: Uint8Array): Result<Uint8Array>;
  hybridsigVerify(pub: Uint8Array, label: string, msg: Uint8Array, sig: Uint8Array): Result<boolean>;
  ktSafetyNumber(app: string, a: Uint8Array, b: Uint8Array): Result<{ digest: Uint8Array; digits: string; qr: string }>;
};
declare global {
  var pqwasm: PQ | undefined;
  var Go: { new(): { importObject: WebAssembly.Imports; run(instance: WebAssembly.Instance): Promise<void> } };
}
/** SRI SHA-384 of the two runtime files, fixed into this bundle at build time (vite.config.ts; KyNotes H5). */
declare const __PQ_ASSETS__: { wasm: string; exec: string } | null;
const pinned = typeof __PQ_ASSETS__ === "undefined" ? null : __PQ_ASSETS__;

/** The SRI form KyVerify manifests use: sha384- and the standard base64 of the digest. */
export async function sri(bytes: ArrayBuffer): Promise<string> {
  return `sha384-${btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest("SHA-384", bytes))))}`;
}

/** bytes only when they hash to expected; a bundle without a pin loads nothing. */
export async function checkedAsset(bytes: ArrayBuffer, expected: string | undefined): Promise<ArrayBuffer> {
  if (!expected || (await sri(bytes)) !== expected) throw new Error("Encryption module failed its integrity check");
  return bytes;
}

let loading: Promise<PQ> | undefined;
export function loadPQ(): Promise<PQ> {
  if (globalThis.pqwasm) return Promise.resolve(globalThis.pqwasm);
  if (loading) return loading;
  const attempt = (async () => {
    if (!pinned) throw new Error("Encryption module failed its integrity check");
    if (!globalThis.Go) {
      await new Promise<void>((resolve, reject) => {
        const script = document.createElement("script");
        script.src = "/assets/pq/wasm_exec.js";
        script.integrity = pinned.exec; // the browser refuses other bytes (SRI)
        script.crossOrigin = "anonymous"; // Integrity-Policy also refuses a script fetched in no-cors mode
        script.onload = () => resolve();
        script.onerror = () => {
          script.remove();
          reject(new Error("Could not load encryption runtime"));
        };
        document.head.append(script);
      });
    }
    const go = new globalThis.Go();
    const response = await fetch("/assets/pq/pq.wasm");
    if (!response.ok) throw new Error("Could not load encryption module");
    const { instance } = await WebAssembly.instantiate(await checkedAsset(await response.arrayBuffer(), pinned.wasm), go.importObject);
    void go.run(instance);
    if (!globalThis.pqwasm) throw new Error("Encryption module did not initialize");
    return globalThis.pqwasm;
  })();
  loading = attempt;
  attempt.catch(() => {
    if (loading === attempt) loading = undefined;
  });
  return attempt;
}
export function result<T>(value: Result<T>): T {
  if (typeof value === "object" && value !== null && "error" in value) throw new Error(value.error);
  return value;
}
export const XWING_PUBLIC_BYTES = 1216;
export const HYBRID_PUBLIC_BYTES = 2000;
export const HYBRID_SIGNATURE_BYTES = 3389;
export const PQ_PUBLIC_BYTES = 1 + 32 + XWING_PUBLIC_BYTES + HYBRID_PUBLIC_BYTES;
export const PQ_PRIVATE_BYTES = 129 + PQ_PUBLIC_BYTES;

export function pqReady(): PQ { if (!globalThis.pqwasm) throw new Error("Encryption module is not loaded"); return globalThis.pqwasm; }
