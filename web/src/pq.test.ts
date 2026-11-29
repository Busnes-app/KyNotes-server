import { afterEach, describe, expect, it, vi } from "vitest";

// pq-test-setup.mjs keeps the served pq.wasm bytes here.
const served = () => (globalThis as unknown as { pqWasmBytes: Uint8Array }).pqWasmBytes;

// KyNotes H5: the bundle pins the PQ runtime's hashes and loads no other bytes.
describe("PQ runtime integrity", () => {
  afterEach(() => { vi.unstubAllGlobals(); vi.resetModules(); vi.restoreAllMocks(); });

  it("hashes in the KyVerify SRI form", async () => {
    const { sri } = await import("./pq");
    expect(await sri(served().slice().buffer)).toMatch(/^sha384-[A-Za-z0-9+/]{64}$/);
  });

  it("refuses a pq.wasm whose bytes are not the pinned ones, before compiling it", async () => {
    const { sri } = await import("./pq");
    const swapped = served().slice();
    swapped[swapped.length - 1] ^= 1;
    vi.stubGlobal("__PQ_ASSETS__", { wasm: await sri(served().slice().buffer), exec: "sha384-unused" });
    vi.stubGlobal("pqwasm", undefined);
    vi.stubGlobal("fetch", vi.fn(async () => new Response(swapped)));
    const compile = vi.spyOn(WebAssembly, "instantiate");
    vi.resetModules();
    const { loadPQ } = await import("./pq");
    await expect(loadPQ()).rejects.toThrow("integrity check");
    expect(compile).not.toHaveBeenCalled();
  });

  it("loads nothing from a bundle built without pins", async () => {
    vi.stubGlobal("pqwasm", undefined);
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const { loadPQ } = await import("./pq");
    await expect(loadPQ()).rejects.toThrow("integrity check");
    expect(fetch).not.toHaveBeenCalled();
  });
});
