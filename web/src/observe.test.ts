import "fake-indexeddb/auto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { newContainerKey, writeKey, type KeyState } from "./keyring";
import { clearFloors, floorOf, raiseFloorIn } from "./floors";
import { createFor, createKeyed, NOT_CREATED, observeContainer, UNNAMED, UnkeyedError, UnnamedError, type FloorSink } from "./observe";
import { NotConfirmedError } from "./reauth";
import { clearAllDeviceKeys, getKeyState, openVault, storeKeyState } from "./storage";

vi.stubGlobal("localStorage", { getItem: () => null, removeItem: () => undefined });
const cnt = `cnt_${"a".repeat(26)}`, me = `usr_${"b".repeat(26)}`;

/** main.tsx's wiring: the vault's key memory; floors go to the tab-wide store. */
const sink = (load: (id: string) => Promise<KeyState> = (id) => getKeyState("me", me, id)): FloorSink => ({ load, save: (id, state) => storeKeyState("me", me, id, state) });

describe("observeContainer", () => {
  beforeEach(async () => { clearFloors(); await clearAllDeviceKeys(); await openVault("me"); });

  it("loads the stored floor before a row is used, so an unkeyed or lower report pauses writes", async () => {
    await storeKeyState("me", me, cnt, { mark: 5, digests: {} });
    await observeContainer(sink(), { id: cnt, keyGeneration: 1, sharedGeneration: 0 });
    expect(floorOf(cnt)).toEqual({ shared: 1, generation: 5 });
    const ring = new Map([[4, newContainerKey()], [5, newContainerKey()]]);
    expect(writeKey({ id: cnt, keyGeneration: 4, sharedGeneration: 2 }, ring, floorOf(cnt)!)).toBeUndefined();
    expect(writeKey({ id: cnt, keyGeneration: 5, sharedGeneration: 0 }, ring, floorOf(cnt)!)).toBeUndefined();
    expect(writeKey({ id: cnt, keyGeneration: 5, sharedGeneration: 2 }, ring, floorOf(cnt)!)?.generation).toBe(5);
  });

  it("a higher report raises nothing but retires this device's own generation, also after a reload", async () => {
    await storeKeyState("me", me, cnt, { mark: 2, digests: {} });
    const ring = new Map([[2, newContainerKey()]]);
    const wrong = await observeContainer(sink(), { id: cnt, keyGeneration: 4_000_000_000, sharedGeneration: 4_000_000_000 });
    expect(writeKey(wrong, ring, floorOf(cnt)!)).toBeUndefined();
    expect(await getKeyState("me", me, cnt)).toEqual({ mark: 2, digests: {}, retired: 2 });
    clearFloors();
    const right = await observeContainer(sink(), { id: cnt, keyGeneration: 2, sharedGeneration: 2 });
    expect(floorOf(cnt)).toEqual({ shared: 1, generation: 2, retired: 2 });
    expect(writeKey(right, ring, floorOf(cnt)!)).toBeUndefined();
    // The next key, once a steward made it, opens writing: the wrong number was never kept.
    await storeKeyState("me", me, cnt, { mark: 3, digests: {} });
    const next = await observeContainer(sink(), { id: cnt, keyGeneration: 3, sharedGeneration: 2 });
    expect(writeKey(next, new Map([[3, newContainerKey()]]), floorOf(cnt)!)?.generation).toBe(3);
  });

  it("keeps the retired generation in this tab where it cannot be stored", async () => {
    await storeKeyState("me", me, cnt, { mark: 2, digests: {} });
    await observeContainer({ ...sink(), save: async () => { throw new Error("no storage"); } }, { id: cnt, keyGeneration: 3, sharedGeneration: 2 });
    await observeContainer(sink(), { id: cnt, keyGeneration: 2, sharedGeneration: 2 });
    expect(floorOf(cnt)?.retired).toBe(2);
  });

  it("retires the newest key this tab accepted, also when storage holds an older one", async () => {
    await storeKeyState("me", me, cnt, { mark: 2, digests: {} });
    raiseFloorIn(cnt, { shared: 1, generation: 3 }, false); // accepted here, and the save failed
    await observeContainer(sink(), { id: cnt, keyGeneration: 4, sharedGeneration: 2 });
    expect(floorOf(cnt)).toEqual({ shared: 1, generation: 3, retired: 3 });
    expect(await getKeyState("me", me, cnt)).toEqual({ mark: 2, digests: {}, retired: 3 });
  });

  it("goes by the floor this tab holds when storage cannot be read, and leaves an unknown one unknown", async () => {
    const failing = async (): Promise<KeyState> => { throw new Error("no storage"); };
    raiseFloorIn(cnt, { shared: 1, generation: 2 });
    await observeContainer(sink(failing), { id: cnt, keyGeneration: 2, sharedGeneration: 2 });
    expect(floorOf(cnt)).toEqual({ shared: 1, generation: 2 });
    await observeContainer(sink(failing), { id: cnt, keyGeneration: 3, sharedGeneration: 2 });
    expect(floorOf(cnt)).toEqual({ shared: 1, generation: 2, retired: 2 });
    await observeContainer(sink(failing), { id: "other", keyGeneration: 3, sharedGeneration: 2 });
    expect(floorOf("other")).toBeUndefined();
  });

  it("keeps exactly one floor map: main.tsx reads floors only through floors.ts", () => {
    const main = import.meta.glob<string>("./main.tsx", { query: "?raw", import: "default", eager: true })["./main.tsx"];
    expect(main).not.toMatch(/Record<string, KeyFloor>|floorsRef|putFloor/);
    // What other tabs say is stored for the signed-in account.
    expect(main).toContain("useEffect(() => setFloorKeeper({ userID: auth.user.id, save: pinStore.saveKeyState }), []);");
  });

  it("is the only path to the raw container fetchers", () => {
    const sources = import.meta.glob<string>(["./**/*.{ts,tsx}", "!./**/*.test.{ts,tsx}", "!./api.ts", "!./observe.ts", "!./ky-ui/**"], { query: "?raw", import: "default", eager: true });
    expect(Object.keys(sources)).toEqual(expect.arrayContaining(["./main.tsx", "./components/UnsentEdits.tsx"]));
    const raw = /\b(containers|createContainer)\b/;
    const imports = (text: string) => [...text.matchAll(/import\s*\{([^}]*)\}\s*from\s*"[./]*\/?api"/g)].flatMap((match) => match[1].split(",").map((name) => name.trim()));
    expect(Object.entries(sources).filter(([, text]) => imports(text).some((name) => raw.test(name))).map(([name]) => name)).toEqual([]);
  });
});

describe("createKeyed", () => {
  const made = { id: "cnt_new" };
  it("deletes the empty container when keying or naming fails, and says it was not created (M2)", async () => {
    const remove = vi.fn(async () => {});
    await expect(createKeyed(async () => made, async () => { throw new Error("not keyed"); }, remove)).rejects.toThrow(NOT_CREATED);
    expect(remove).toHaveBeenCalledWith("cnt_new");
  });

  it("keeps the setup error when the delete is refused, and deletes nothing that was set up", async () => {
    await expect(createKeyed(async () => made, async () => { throw new Error("not keyed"); }, async () => { throw new Error("forbidden"); })).rejects.toThrow("not keyed");
    const remove = vi.fn(async () => {});
    await expect(createKeyed(async () => made, async (created) => ({ ...created, named: true }), remove)).resolves.toEqual({ id: "cnt_new", named: true });
    expect(remove).not.toHaveBeenCalled();
  });

  it("says why there was no key once the notebook is deleted, and the setup error while it is still there", async () => {
    const setUp = async () => { throw new UnkeyedError("reopen it", "Anna must upgrade"); };
    await expect(createKeyed(async () => made, setUp, async () => {})).rejects.toThrow("Anna must upgrade");
    await expect(createKeyed(async () => made, setUp, async () => { throw new Error("forbidden"); })).rejects.toThrow("reopen it");
    await expect(createKeyed(async () => made, async () => { throw new UnkeyedError("reopen it"); }, async () => {})).rejects.toThrow(NOT_CREATED);
  });

  it("says that the person did not confirm it, once nothing is left of it", async () => {
    const setUp = async () => { throw new NotConfirmedError("The confirmation was cancelled"); };
    await expect(createKeyed(async () => made, setUp, async () => {})).rejects.toThrow("The confirmation was cancelled. No notebook was created.");
    await expect(createKeyed(async () => made, setUp, async () => { throw new Error("offline"); })).rejects.toThrow(/^The confirmation was cancelled$/);
  });

  it("never asks to delete a notebook that has its key and only no name, and lists what stays", async () => {
    const remove = vi.fn(async () => {}), kept = vi.fn();
    await expect(createKeyed(async () => made, async () => { throw new UnnamedError({ cause: new Error("offline") }); }, remove, kept)).rejects.toThrow(UNNAMED);
    expect(remove).not.toHaveBeenCalled();
    expect(kept).toHaveBeenCalledExactlyOnceWith(made);
    // The server keeps one somebody already writes in; one it deleted is not listed.
    await expect(createKeyed(async () => made, async () => { throw new Error("no answer"); }, async () => { throw new Error("in use"); }, kept)).rejects.toThrow("no answer");
    expect(kept).toHaveBeenCalledTimes(2);
    await expect(createKeyed(async () => made, async () => { throw new Error("no answer"); }, remove, kept)).rejects.toThrow(NOT_CREATED);
    expect(kept).toHaveBeenCalledTimes(2);
  });

  it("creates nothing to delete when create itself fails", async () => {
    const remove = vi.fn(async () => {});
    await expect(createKeyed(async () => { throw new Error("offline"); }, async (c: { id: string }) => c, remove)).rejects.toThrow("offline");
    expect(remove).not.toHaveBeenCalled();
  });
});

describe("createFor", () => {
  /** The people of each reading, and a creation that refuses as long as somebody joined after it. */
  const team = (...readings: string[][]) => {
    let read = 0;
    const asked: Array<[string[], boolean]> = [];
    return {
      asked,
      people: async () => readings[Math.min(read++, readings.length - 1)],
      ask: (people: string[], changed: boolean) => { asked.push([people, changed]); return true; },
      create: vi.fn((people: string[]) => createKeyed(async () => ({ id: "cnt_new", people }), async (made) => {
        if (people.length < readings[readings.length - 1].length) throw new UnkeyedError("reopen it", "somebody joined", true);
        return made;
      }, async () => {})),
    };
  };

  it("names the people anew when somebody joined after the question, and only then creates", async () => {
    const { asked, people, ask, create } = team(["anna"], ["anna", "ben"]);
    await expect(createFor(people, ask, create)).resolves.toEqual({ id: "cnt_new", people: ["anna", "ben"] });
    expect(asked).toEqual([[["anna"], false], [["anna", "ben"], true]]);
  });

  it("creates nothing after a no, also to the second question", async () => {
    const { people, create } = team(["anna"], ["anna", "ben"]);
    await expect(createFor(people, (_, changed) => !changed, create)).resolves.toBeUndefined();
    expect(create).toHaveBeenCalledOnce();
  });

  it("asks nothing where nobody else is in the team, and doesn't try for ever", async () => {
    const alone = team([]);
    await createFor(alone.people, alone.ask, alone.create);
    expect(alone.asked).toEqual([]);
    const gone = vi.fn(() => createKeyed(async () => ({ id: "cnt_new" }), async () => { throw new UnkeyedError("reopen it", "somebody joined", true); }, async () => {}));
    await expect(createFor(async () => [], () => true, gone)).rejects.toThrow("somebody joined");
    expect(gone).toHaveBeenCalledOnce();
  });

  it("passes every other failure on at once", async () => {
    const create = vi.fn(() => createKeyed(async () => ({ id: "cnt_new" }), async () => { throw new UnkeyedError("reopen it", "must upgrade"); }, async () => {}));
    await expect(createFor(async () => ["anna"], () => true, create)).rejects.toThrow("must upgrade");
    expect(create).toHaveBeenCalledOnce();
  });
});
