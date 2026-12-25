import { afterEach, describe, expect, it, vi } from "vitest";
import type { KeyFloor } from "./keyring";

/** Same-origin tabs: every channel of a name hears every other one, never itself. */
class FakeChannel {
  static open: FakeChannel[] = [];
  onmessage: ((event: MessageEvent) => void) | null = null;
  constructor(readonly name: string) { FakeChannel.open.push(this); }
  postMessage(data: unknown) {
    for (const peer of FakeChannel.open) if (peer !== this && peer.name === this.name) peer.onmessage?.({ data } as MessageEvent);
  }
}
const tab = async () => { vi.resetModules(); return import("./floors"); };
const cnt = `cnt_${"a".repeat(26)}`;

describe("floors across tabs", () => {
  afterEach(() => { vi.unstubAllGlobals(); FakeChannel.open = []; });

  it("a raise in one tab reaches another; malformed and lower messages are ignored", async () => {
    vi.stubGlobal("BroadcastChannel", FakeChannel);
    const [a, b] = [await tab(), await tab()];
    b.raiseFloorIn(cnt, { shared: 1, generation: 1 });
    a.raiseFloorIn(cnt, { shared: 2, generation: 3 });
    expect(b.floorOf(cnt)).toMatchObject({ shared: 2, generation: 3 });
    const forge = FakeChannel.open[0];
    for (const data of [
      { containerID: cnt, shared: 1, generation: 1 }, // lower: never lowers
      { containerID: cnt, shared: -1, generation: 9 },
      { containerID: cnt, shared: 2, generation: 1.5 },
      { containerID: cnt, shared: 2, generation: Number.MAX_SAFE_INTEGER + 1 },
      { containerID: cnt, shared: "9", generation: 9 },
      { containerID: "cnt_../../x", shared: 9, generation: 9 },
      { containerID: `cnt_${"I".repeat(26)}`, shared: 9, generation: 9 },
      null,
      "cnt",
    ]) forge.postMessage(data);
    expect(b.floorOf(cnt)).toMatchObject({ shared: 2, generation: 3 });
  });

  it("does not create a floor a tab has not loaded, applies a peer raise as a minimum on load, and works without a channel", async () => {
    vi.stubGlobal("BroadcastChannel", FakeChannel);
    const [a, b] = [await tab(), await tab()];
    a.raiseFloorIn(cnt, { shared: 2, generation: 2 });
    expect(b.floorOf(cnt)).toBeUndefined();
    // Held as a minimum: a lower stored floor loading later still comes out at the peer's floor.
    b.raiseFloorIn(cnt, { shared: 0, generation: 1 });
    expect(b.floorOf(cnt)).toMatchObject({ shared: 2, generation: 2 });
    vi.stubGlobal("BroadcastChannel", undefined);
    const alone = await tab();
    alone.raiseFloorIn(cnt, { shared: 1, generation: 1 });
    expect(alone.floorOf(cnt)).toMatchObject({ shared: 1, generation: 1 });
  });
  it("keeps only generations: a closure in a message or a stored floor from an older build is dropped", async () => {
    vi.stubGlobal("BroadcastChannel", FakeChannel);
    const [a, b] = [await tab(), await tab()];
    a.raiseFloorIn(cnt, { shared: 2, generation: 2, closed: 2 } as KeyFloor);
    expect(a.floorOf(cnt)).toEqual({ shared: 2, generation: 2 });
    b.raiseFloorIn(cnt, { shared: 2, generation: 2 });
    FakeChannel.open[0].postMessage({ containerID: cnt, shared: 2, generation: 3, closed: 2, reopened: true });
    expect(b.floorOf(cnt)).toEqual({ shared: 2, generation: 3 });
    // A message for a container not loaded yet is held as a minimum: also generations only.
    const other = `cnt_${"c".repeat(26)}`;
    FakeChannel.open[0].postMessage({ containerID: other, shared: 4, generation: 4, closed: 4 });
    b.raiseFloorIn(other, { shared: 1, generation: 1 });
    expect(b.floorOf(other)).toEqual({ shared: 4, generation: 4 });
  });

  it("a retired generation reaches the other tabs, loaded or not", async () => {
    vi.stubGlobal("BroadcastChannel", FakeChannel);
    const [a, b, c] = [await tab(), await tab(), await tab()];
    b.raiseFloorIn(cnt, { shared: 1, generation: 2 });
    a.raiseFloorIn(cnt, { shared: 1, generation: 2, retired: 2 });
    c.raiseFloorIn(cnt, { shared: 1, generation: 2 });
    for (const one of [a, b, c]) expect(one.floorOf(cnt)).toEqual({ shared: 1, generation: 2, retired: 2 });
    FakeChannel.open[0].postMessage({ containerID: cnt, shared: 1, generation: 2, retired: "9" });
    b.raiseFloorIn(cnt, { shared: 1, generation: 2, retired: 1 });
    expect(b.floorOf(cnt)?.retired).toBe(2);
  });

  it("a tab of the version before is told of a retirement as a generation it may not write below; its own number only retires", async () => {
    vi.stubGlobal("BroadcastChannel", FakeChannel);
    const a = await tab(), older = new FakeChannel("kynotes-floors"), heard: unknown[] = [];
    older.onmessage = (event) => { heard.push(event.data); };
    a.raiseFloorIn(cnt, { shared: 1, generation: 2 });
    a.raiseFloorIn(cnt, { shared: 1, generation: 2, retired: 2 });
    a.raiseFloorIn(cnt, { shared: 1, generation: 5 });
    expect(heard).toEqual([2, 3, 5].map((generation) => ({ containerID: cnt, shared: 1, generation, relayed: true })));
    for (const data of [
      { containerID: cnt, shared: 9, generation: 5 }, // what this tab knows already
      { containerID: cnt, shared: 9, generation: 9, relayed: true }, // another new tab's: said better on the other channel
      { containerID: cnt, shared: "9", generation: 9 },
      { containerID: cnt, shared: 9, generation: 9.5 },
      { containerID: cnt, shared: 9, generation: "9" },
      { containerID: "cnt_../../x", shared: 9, generation: 9 },
      { shared: 9, generation: 9 }, null, "cnt",
    ]) older.postMessage(data);
    expect(a.raiseFloorIn("cnt_../../x", { shared: 1, generation: 1 })).toEqual({ shared: 1, generation: 1 });
    expect(a.floorOf(cnt)).toEqual({ shared: 1, generation: 5, retired: 2 });
    older.postMessage({ containerID: cnt, shared: 9, generation: 9 });
    expect(a.floorOf(cnt)).toEqual({ shared: 1, generation: 5, retired: 5 });
    // The same number again is no news about the key after it. After a sign-out it is.
    a.raiseFloorIn(cnt, { shared: 1, generation: 6 });
    older.postMessage({ containerID: cnt, shared: 9, generation: 9 });
    expect(a.floorOf(cnt)).toEqual({ shared: 1, generation: 6, retired: 5 });
    a.clearFloors();
    a.raiseFloorIn(cnt, { shared: 1, generation: 6 });
    older.postMessage({ containerID: cnt, shared: 9, generation: 9 });
    expect(a.floorOf(cnt)).toEqual({ shared: 1, generation: 6, retired: 6 });
  });

  it("the floor store reads and forwards only the generations", () => {
    const source = import.meta.glob<string>("./floors.ts", { query: "?raw", import: "default", eager: true })["./floors.ts"];
    const code = source.replace(/\/\*[^]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    // Every floor field it destructures, builds or posts: the generations and the container ID.
    expect(code).not.toMatch(/\bclosed\b|\breopened\b|\.\.\.(?:floor|next|event\.data|data)\b/);
    expect(code).toContain("const { containerID, shared, generation, retired = 0, alone: held = 0 } = (event.data ?? {}) as Record<string, unknown>;");
  });
});
