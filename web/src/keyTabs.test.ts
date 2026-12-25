import "fake-indexeddb/auto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { asContentKey } from "./crypto";
import type { KeyState } from "./keyring";

vi.stubGlobal("localStorage", { getItem: () => null, removeItem: () => undefined });
const cnt = `cnt_${"a".repeat(26)}`, other = `cnt_${"c".repeat(26)}`, me = `usr_${"b".repeat(26)}`;

/** Same-origin tabs: every channel of a name hears every other one, never itself. held keeps messages back until deliver. */
class FakeChannel {
  static open: FakeChannel[] = [];
  static held: Array<() => void> | undefined;
  static deliver() { const held = FakeChannel.held ?? []; FakeChannel.held = undefined; for (const send of held) send(); }
  onmessage: ((event: MessageEvent) => void) | null = null;
  constructor(readonly name: string) { FakeChannel.open.push(this); }
  postMessage(data: unknown) {
    const send = () => { for (const peer of FakeChannel.open) if (peer !== this && peer.name === this.name) peer.onmessage?.({ data } as MessageEvent); };
    if (FakeChannel.held) FakeChannel.held.push(send); else send();
  }
}

/** One browser tab: its own copy of every module, over the vault and the channel all tabs share. As main.tsx wires them. */
async function tab(user = me, name = "me") {
  vi.resetModules();
  const [floors, observe, outbound, storage, keyring] = [await import("./floors"), await import("./observe"), await import("./outbound"), await import("./storage"), await import("./keyring")];
  /** broken: this tab's vault takes nothing. */
  const vault = { broken: false };
  const load = (id: string) => storage.getKeyState(name, user, id);
  const sink = { load, save: async (id: string, state: KeyState) => !vault.broken && storage.storeKeyState(name, user, id, state) };
  const unmount = floors.setFloorKeeper({ userID: user, save: sink.save });
  const row = (keyGeneration: number) => ({ id: cnt, kind: "team", keyGeneration, sharedGeneration: 1 });
  /** Every key there is, so that only the floor decides. */
  const ring = new Map(Array.from({ length: 9 }, (_, n) => [n + 1, asContentKey(new Uint8Array(32).fill(n + 1))]));
  outbound.setWriteKeySource({ stored: load, writeKey: (container) => {
    const floor = floors.floorOf(container.id);
    return floor && keyring.keysAllowed(container, floor) ? keyring.writeKey(container, ring, floor) : undefined;
  } });
  return {
    floors, storage, load, vault,
    /** main.tsx's signOut: the memory goes, then the workspace. */
    signOut: () => { floors.clearFloors(); unmount(); },
    /** This tab opened a key and took it; stored false: the vault didn't keep it. */
    accept: async (mark: number, stored = true) => {
      if (stored) await sink.save(cnt, { mark, digests: {} });
      floors.raiseFloorIn(cnt, keyring.provenFloor({ mark }), stored);
    },
    /** The server lists the container at this generation. */
    listed: (keyGeneration: number, broken: { load?: true; save?: true } = {}) => observe.observeContainer({
      load: broken.load ? async () => { throw new Error("no storage"); } : sink.load,
      save: broken.save ? async () => false : sink.save,
    }, row(keyGeneration)),
    /** Whether ciphertext sealed at this generation leaves while the server reports the same one. */
    writes: (generation: number) => outbound.sendCiphertext({ container: row(generation), generation }).then(() => true, () => false),
  };
}
type Tab = Awaited<ReturnType<typeof tab>>;

/** What storeKeyState did in the version before retirements: whole states by maximum, the record kept by a spread. Without a look after it. */
async function olderWrite(state: { mark: number; generation: number }, id = cnt) {
  const db = await new Promise<IDBDatabase>((resolve, reject) => { const open = indexedDB.open("kynotes-web"); open.onsuccess = () => resolve(open.result); open.onerror = () => reject(open.error); });
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction("keys", "readwrite"), store = tx.objectStore("keys"), get = store.get("me");
    get.onsuccess = () => {
      const record = get.result, prior = record.keyStates?.byContainer[id];
      const next = { mark: Math.max(prior?.mark ?? 0, state.mark), digests: prior?.digests ?? {}, shared: 1, generation: Math.max(prior?.generation ?? 0, state.generation) };
      store.put({ ...record, keyStates: { userID: me, byContainer: { ...record.keyStates?.byContainer, [id]: next } } });
    };
    tx.oncomplete = () => resolve(); tx.onerror = () => reject(tx.error);
  });
  db.close();
}
/** A tab of the version before: it says and stores one number, the higher of what it accepted and what a server reported to it. */
function olderTab() {
  const channel = new FakeChannel("kynotes-floors");
  let floor = 0;
  channel.onmessage = ({ data }) => { floor = Math.max(floor, data.generation); };
  return { says: (generation: number) => { floor = Math.max(floor, generation); channel.postMessage({ containerID: cnt, shared: 1, generation: floor }); } };
}
async function olderSave(one: Tab, state: { mark: number; generation: number }) {
  await olderWrite(state);
  return one.load(cnt);
}

describe("key memory across tabs and the vault", () => {
  beforeEach(async () => {
    vi.stubGlobal("BroadcastChannel", FakeChannel);
    const { storage } = await tab();
    await storage.clearAllDeviceKeys();
    await storage.openVault("me");
    FakeChannel.open = [];
  });
  afterEach(() => { FakeChannel.held = undefined; vi.unstubAllGlobals(); vi.stubGlobal("localStorage", { getItem: () => null, removeItem: () => undefined }); });

  // Tab A took key 3 and couldn't store it; the vault says 2. Tab B is told by A, and by the server that 4 is
  // current. In every order of the two, and of B's own first load, 3 is retired: B writes with neither 2 nor 3
  // when the server names them afterwards, and with 4 once it has that key.
  const orders: Array<[string, Array<"loads" | "hears A" | "hears 4" | "fails to load at 4">]> = [
    ["A, then B loads at 4", ["hears A", "hears 4"]],
    ["A, B loads, then 4", ["hears A", "loads", "hears 4"]],
    ["B loads, A, then 4", ["loads", "hears A", "hears 4"]],
    ["B loads at 4, then A", ["hears 4", "hears A"]],
    ["B loads, 4, then A", ["loads", "hears 4", "hears A"]],
    ["A, B can't read the vault at 4, then loads", ["hears A", "fails to load at 4", "loads"]],
    ["B can't read the vault at 4, A, then loads", ["fails to load at 4", "hears A", "loads"]],
  ];
  for (const saved of [true, false]) it.each(orders)(`retires a key only another tab knows of (${saved ? "" : "B can't store either; "}%s)`, async (_name, steps) => {
    const a = await tab(), b = await tab();
    await a.accept(2);
    b.floors.clearFloors(); // B heard that while it opened
    b.vault.broken = !saved;
    FakeChannel.held = [];
    await a.accept(3, false);
    const broken = saved ? {} : { save: true as const };
    for (const step of steps) {
      if (step === "hears A") FakeChannel.deliver();
      if (step === "loads") await b.listed(2, broken);
      if (step === "hears 4") await b.listed(4, broken);
      if (step === "fails to load at 4") await b.listed(4, { ...broken, load: true });
    }
    for (const generation of [2, 3]) {
      await b.listed(generation, broken);
      expect(await b.writes(generation), `writes with ${generation}`).toBe(false);
    }
    // A hears of it too, and a tab opened later reads it where B could store it.
    expect(await a.writes(3)).toBe(false);
    if (saved) {
      const c = await tab();
      await c.listed(3);
      expect(await c.writes(3)).toBe(false);
    }
    await b.accept(4, saved);
    await b.listed(4, broken);
    expect(await b.writes(4)).toBe(true);
  });

  /** Every open tab is reloaded; the server lists this generation to the new one. */
  const reloaded = async (keyGeneration: number) => {
    await settled();
    FakeChannel.open = [];
    const next = await tab();
    await next.listed(keyGeneration);
    return next;
  };
  /** What a tab stores by itself, without being waited for, is done. */
  const settled = () => new Promise((resolve) => setTimeout(resolve, 20));

  // A takes key 3 and can't store it. The server goes back to 2 after both reloaded.
  const reloads: Array<[string, { reported: boolean; listed: boolean }]> = [
    ["A saw 3 reported first, B lists before the reload", { reported: true, listed: true }],
    ["A saw 3 reported first, B reloads at once", { reported: true, listed: false }],
    ["A made key 3 itself, B lists before the reload", { reported: false, listed: true }],
    ["A made key 3 itself, B reloads at once", { reported: false, listed: false }],
  ];
  it.each(reloads)("of a key one tab took and couldn't store, the others keep that the one before is retired (%s)", async (_name, { reported, listed }) => {
    const a = await tab(), b = await tab();
    await a.accept(2);
    await b.listed(2);
    a.vault.broken = true;
    if (reported) await a.listed(3);
    await a.accept(3, false);
    if (listed) await b.listed(3);
    const c = await reloaded(2);
    // No mark without a digest: the envelope that brings key 3 may be from somebody who has left.
    expect(await c.load(cnt)).toEqual({ mark: 2, digests: {}, retired: 2 });
    expect(await c.writes(2)).toBe(false);
    await c.accept(3);
    await c.listed(3);
    expect(await c.writes(3)).toBe(true);
  });

  it("a first key one tab couldn't store leaves nothing in the others", async () => {
    const a = await tab();
    await tab();
    a.vault.broken = true;
    await a.accept(1, false);
    const c = await reloaded(0);
    expect(await c.load(cnt)).toEqual({ mark: 0, digests: {} });
    expect(a.floors.floorOf(cnt)).toEqual({ shared: 1, generation: 1 });
  });

  it("the tab that couldn't store what is retired tries again when the notebook is listed", async () => {
    const a = await tab();
    await a.accept(2);
    await a.accept(3, false);
    await a.listed(3);
    const b = await reloaded(3), c = await tab();
    expect(await b.load(cnt)).toEqual({ mark: 2, digests: {}, retired: 2 });
    c.vault.broken = b.vault.broken = true;
    await b.accept(4, false);
    await settled();
    expect((await c.load(cnt)).retired).toBe(2);
    expect(c.floors.floorOf(cnt) ?? (await c.listed(3), c.floors.floorOf(cnt))).toMatchObject({ retired: 3 }); // memory has it
    c.vault.broken = false;
    await c.listed(3);
    expect(await c.load(cnt)).toEqual({ mark: 2, digests: {}, retired: 3 });
  });

  it("a key retired by an earlier report, or by an older tab's number, stays so after a reload at once", async () => {
    const a = await tab();
    await a.listed(4); // no key here yet
    await a.accept(3);
    const b = await reloaded(3);
    expect(await b.writes(3)).toBe(false);
    await b.accept(4);
    await b.listed(4);
    olderTab().says(5);
    expect(await (await reloaded(4)).writes(4)).toBe(false);
  });

  it("what another account's tab says, or anyone's after a sign-out, is neither heard nor stored", async () => {
    const [mine, theirs] = [await tab(), await tab(`usr_${"d".repeat(26)}`, "them")];
    await mine.storage.openVault("them");
    await mine.accept(3);
    await settled();
    expect(theirs.floors.floorOf(cnt)).toBeUndefined();
    expect(await theirs.load(cnt)).toEqual({ mark: 0, digests: {} });
    await theirs.listed(2);
    expect(await theirs.writes(2)).toBe(true);
    // The same vault name for another account: nothing of the first one's memory is overwritten.
    const renamed = await tab(`usr_${"e".repeat(26)}`, "me");
    renamed.floors.raiseFloorIn(cnt, { shared: 1, generation: 9 });
    await settled();
    expect(await mine.load(cnt)).toEqual({ mark: 3, digests: {} });
    const left = await tab();
    left.signOut();
    mine.vault.broken = true;
    await mine.accept(4, false);
    await settled();
    expect((await mine.load(cnt)).mark).toBe(3);
  });

  it("a lower report doesn't replace an open higher one", async () => {
    const a = await tab(), b = await tab();
    await a.accept(2);
    await b.listed(2);
    FakeChannel.held = [];
    await a.accept(3, false);
    await b.listed(100);
    await b.listed(3);
    FakeChannel.deliver(); // A's "I have 3" comes last
    expect(await b.writes(3)).toBe(false);
    await a.accept(4);
    await b.listed(4);
    expect(await b.writes(4)).toBe(true);
  });

  it("a key already known here doesn't use up the report, and a sign-out does", async () => {
    const a = await tab(), b = await tab();
    await a.accept(2);
    await b.listed(2);
    await b.listed(4);
    await a.listed(3); // A retires 2 and says so: no news for B
    await a.accept(3, false);
    expect(await b.writes(3)).toBe(false);
    await b.listed(9);
    b.floors.clearFloors();
    await a.accept(4);
    await b.listed(4);
    expect(await b.writes(4)).toBe(true);
  });

  it("a report leaves a notebook unknown while the vault can't be read", async () => {
    const a = await tab(), b = await tab();
    await a.accept(2);
    await b.listed(4, { load: true, save: true });
    expect(b.floors.floorOf(cnt)).toBeUndefined();
    await b.listed(2);
    expect(b.floors.floorOf(cnt)).toEqual({ shared: 1, generation: 2, retired: 2 });
  });

  it.each([["at once", false], ["after a first look without it", true]])("the tab that couldn't store a retirement leaves it to the next one that can (%s)", async (_name, looked) => {
    const a = await tab(), b = await tab();
    await a.accept(2);
    await b.listed(2);
    FakeChannel.held = [];
    await a.listed(3, { save: true });
    expect((await b.load(cnt)).retired).toBeUndefined();
    b.vault.broken = true;
    FakeChannel.deliver();
    if (looked) expect(await b.writes(2)).toBe(false); // from A's message
    b.vault.broken = false;
    await b.listed(2);
    expect(await b.load(cnt)).toEqual({ mark: 2, digests: {}, retired: 2 });
    const c = await tab();
    await c.listed(2);
    expect(await c.writes(2)).toBe(false);
  });

  it("a retirement counts without a key of our own in the vault", async () => {
    vi.stubGlobal("BroadcastChannel", undefined); // no message: the vault alone says it
    const a = await tab(), b = await tab();
    b.floors.raiseFloorIn(cnt, { shared: 1, generation: 2 }); // taken here, and not stored
    expect(await b.writes(2)).toBe(true);
    await a.storage.storeKeyState("me", me, cnt, { mark: 0, digests: {}, retired: 2 });
    expect(await a.load(cnt)).toEqual({ mark: 0, digests: {}, retired: 2 });
    expect(await b.writes(2)).toBe(false);
  });

  it("a number an older tab was told once retires one key, however often it writes it back", async () => {
    vi.stubGlobal("BroadcastChannel", undefined); // tabs of that version aren't heard
    const b = await tab();
    await b.accept(2);
    // A server said 100. The old tab writes it, and again with each of its saves.
    expect(await olderSave(b, { mark: 2, generation: 100 })).toEqual({ mark: 2, digests: {}, retired: 2 });
    await b.listed(2);
    expect(await b.writes(2)).toBe(false);
    for (const next of [3, 4]) {
      await b.accept(next);
      expect(await olderSave(b, { mark: 2, generation: 100 })).toEqual({ mark: next, digests: {}, retired: 2 });
      await b.listed(next);
      expect(await b.writes(next)).toBe(true);
    }
    // The old tab takes key 5 itself: nor does that make its old number news.
    expect(await olderSave(b, { mark: 5, generation: 100 })).toEqual({ mark: 5, digests: {}, retired: 2 });
    // What this device retires itself survives the old tab, whose save knows no such field.
    await b.accept(5);
    await b.listed(6);
    expect(await olderSave(b, { mark: 2, generation: 100 })).toEqual({ mark: 5, digests: {}, retired: 5 });
    await b.accept(6);
    // Two old tabs, each with a number of its own, in turn.
    expect((await olderSave(b, { mark: 2, generation: 101 })).retired).toBe(6);
    await b.accept(7);
    for (const generation of [102, 101, 100, 102]) await olderSave(b, { mark: 2, generation });
    expect((await b.load(cnt)).retired).toBe(7);
    await b.accept(8);
    for (const generation of [100, 101, 102]) await olderSave(b, { mark: 2, generation });
    expect(await b.load(cnt)).toEqual({ mark: 8, digests: {}, retired: 7 });
  });

  it("an older tab's number belongs to the mark it was first found with", async () => {
    vi.stubGlobal("BroadcastChannel", undefined);
    const b = await tab();
    await b.accept(2);
    // Found by a look: used up then, so the key the old tab takes next isn't retired by it.
    expect((await olderSave(b, { mark: 2, generation: 100 })).retired).toBe(2);
    expect((await olderSave(b, { mark: 3, generation: 100 })).retired).toBe(2);
    // Found by a save, with no look before it.
    await b.storage.storeKeyState("me", me, other, { mark: 2, digests: {} });
    await olderWrite({ mark: 2, generation: 100 }, other);
    await b.storage.storeKeyState("me", me, other, { mark: 3, digests: {} });
    expect(await b.load(other)).toEqual({ mark: 3, digests: {}, retired: 2 });
  });

  // A tab of the version before took key 3 and couldn't store it: only its message says so. The server goes back to 2.
  const olderOrders: Array<[string, Array<"loads" | "hears it" | "hears C">]> = [
    ["B loads, then hears it", ["loads", "hears it"]],
    ["B hears it, then loads", ["hears it", "loads"]],
    ["B hears it, then C's 2, then loads", ["hears it", "hears C", "loads"]],
    ["B hears C's 2, then it, then loads", ["hears C", "hears it", "loads"]],
    ["B loads, hears C's 2, then it", ["loads", "hears C", "hears it"]],
  ];
  for (const saved of [true, false]) it.each(olderOrders)(`a key only an older tab took retires the one below it (${saved ? "" : "B can't store it; "}%s)`, async (_name, steps) => {
    const older = olderTab(), c = await tab();
    await c.accept(2);
    const b = await tab();
    for (const step of steps) {
      if (step === "loads") await b.listed(2, saved ? {} : { save: true });
      if (step === "hears it") older.says(3);
      if (step === "hears C") c.floors.raiseFloorIn(cnt, { shared: 1, generation: 2 });
    }
    expect(await b.writes(2)).toBe(false);
    expect(b.floors.floorOf(cnt)).toEqual({ shared: 1, generation: 2, retired: 2 }); // never a floor
    await b.listed(2);
    const later = await tab();
    await later.listed(2);
    expect(await later.writes(2)).toBe(false);
    await b.accept(3); // the real 3, or the next key made here
    older.says(3);
    await b.listed(3);
    expect(await b.writes(3)).toBe(true);
  });

  it.each([["the old message first", true], ["the new one first", false]])("an older and a new tab that took the same key agree (%s)", async (_name, first) => {
    const older = olderTab(), a = await tab(), b = await tab();
    await a.accept(2);
    await b.listed(2);
    if (first) older.says(3);
    await a.accept(3);
    if (!first) older.says(3);
    await b.listed(3);
    expect(await b.writes(2)).toBe(false);
    expect(await b.writes(3)).toBe(true);
  });

  it("an older tab that repeats a number far too high costs one key, not a series", async () => {
    const older = olderTab(), b = await tab();
    await b.accept(2);
    await b.listed(2);
    older.says(100);
    expect(await b.writes(2)).toBe(false);
    for (const next of [3, 4, 5]) {
      await b.accept(next);
      older.says(100);
      await b.listed(next);
      older.says(100);
      expect(await b.writes(next)).toBe(true);
    }
  });

  it("the first key this device takes counts against an older tab's higher number, said or stored", async () => {
    const older = olderTab(), b = await tab();
    await b.listed(2); // no key yet
    older.says(3);
    await b.accept(2, false);
    expect(await b.writes(2)).toBe(false);
    await b.accept(4);
    expect(await b.writes(4)).toBe(true);
    // The same from the vault alone, also when something else was saved in between.
    vi.stubGlobal("BroadcastChannel", undefined);
    const c = await tab();
    await olderWrite({ mark: 0, generation: 3 }, other);
    expect(await c.load(other)).toEqual({ mark: 0, digests: {} });
    await c.storage.storeKeyState("me", me, other, { mark: 0, digests: {}, objects: 2 });
    await c.storage.storeKeyState("me", me, other, { mark: 2, digests: {} });
    expect(await c.load(other)).toEqual({ mark: 2, digests: {}, objects: 2, retired: 2 });
    await c.storage.storeKeyState("me", me, other, { mark: 3, digests: {} });
    expect((await c.load(other)).retired).toBe(2);
  });

  it("one report far too high costs one key per tab, not every key made after it", async () => {
    const a = await tab(), b = await tab();
    await a.accept(2);
    await b.listed(2);
    await b.listed(4_000_000_000);
    await a.accept(3); // the next key, made in A: it may be older than the report, so it goes too
    expect(await b.writes(3)).toBe(false);
    await a.accept(4);
    await b.listed(4);
    expect(await a.writes(4)).toBe(true);
    expect(await b.writes(4)).toBe(true);
  });
});
