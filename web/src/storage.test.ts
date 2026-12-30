import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getVerified, storeKeyPass, closeMemoryVault, openMemoryVault, clearAllDeviceKeys, putDraft, recoverDraft, settleDraft, getQueuedSave, clearQueuedSave, deleteNote, getNote, pendingSaves, pendingUploads, putNote, putUpload, clearUpload, replaceUpload, queueSave, replaceQueuedSave, clearDeviceKey, markFromKeyring, noteKeySession, noteSessionEnded, releaseEndedKey, releaseIdentityKey, sessionEnded, unmarkFromKeyring, getIdentityKey, getKeyState, getPins, identityStorage, loadIdentityRecord, rememberAfter, storeConfirmedPin, openVault, storeIdentityKey, storeKeyState, storePins, vaultReady, noteResetSent, resetSentKey } from "./storage";
import { generateIdentity } from "./teamKeys";
import { comparePins, confirmFingerprintChange, DISPUTED, PinConfirmation } from "./pins";
import type { HeldIdentity } from "./identity";
import type { KeyState } from "./keyring";
import type { FromKeyring, PendingSave, PendingUpload } from "./storage";

const shared = indexedDB;
const userID = "usr_0123456789abcdefghjkmnpqrs";
const held = { deviceId: "dev_00000000000000000000000000", ...generateIdentity() };

const local = new Map<string, string>();
vi.stubGlobal("localStorage", { getItem: (key: string) => local.get(key) ?? null, setItem: (key: string, value: string) => { local.set(key, value); }, removeItem: (key: string) => { local.delete(key); } });

describe("keys vault identity", () => {
  beforeEach(clearAllDeviceKeys);

  it("caches the identity for reloads, and nothing that can sign in", async () => {
    await openVault("alice");
    await storeIdentityKey("alice", userID, held);
    expect(await getIdentityKey("alice", userID)).toEqual(held);
    expect(Object.keys((await vaultRow("alice"))!).sort()).toEqual(["identity", "updatedAt", "username"]);
  });

  it("returns nothing for another user under the same name", async () => {
    await openVault("alice");
    await storeIdentityKey("alice", userID, held);
    expect(await getIdentityKey("alice", "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz")).toBeUndefined();
  });

  it("does not create a vault record on its own", async () => {
    await storeIdentityKey("alice", userID, held);
    expect(await getIdentityKey("alice", userID)).toBeUndefined();
  });

  it("keeps the identity when the vault is opened again", async () => {
    await openVault("alice");
    await storeIdentityKey("alice", userID, held);
    await openVault("alice");
    expect(await getIdentityKey("alice", userID)).toEqual(held);
  });

  it("forget this device removes it", async () => {
    await openVault("alice");
    await storeIdentityKey("alice", userID, held);
    await clearDeviceKey("alice");
    expect(await getIdentityKey("alice", userID)).toBeUndefined();
    await openVault("bob");
    await storeIdentityKey("bob", userID, held);
    await clearAllDeviceKeys();
    expect(await getIdentityKey("bob", userID)).toBeUndefined();
  });
});

describe("a vault in memory, for a borrowed browser", () => {
  beforeEach(clearAllDeviceKeys);

  it("works like the kept one, writes nothing and is gone when it closes", async () => {
    openMemoryVault("alice");
    expect(await vaultReady("alice")).toBe(true);
    expect(await storeIdentityKey("alice", userID, held, null)).toBe(true);
    expect(await storeIdentityKey("alice", userID, held, null)).toBe(false);
    expect(await getIdentityKey("alice", userID)).toEqual(held);
    expect(await storePins("alice", userID, { usr_b: "key-b" })).toEqual({ ok: true });
    expect(await storePins("alice", userID, { usr_b: "other", usr_c: "key-c" })).toEqual({ ok: false, conflicts: ["usr_b"] });
    expect(await getPins("alice", userID)).toEqual({ usr_b: "key-b" });
    expect(await storeKeyState("alice", userID, "ctr_a", { mark: 2, digests: { 2: "d" } })).toBe(true);
    expect(await getKeyState("alice", userID, "ctr_a")).toMatchObject({ mark: 2 });
    expect(await vaultRow("alice")).toBeUndefined();
    closeMemoryVault();
    expect(await vaultReady("alice")).toBe(false);
    expect(await getIdentityKey("alice", userID)).toBeUndefined();
  });

  it("leaves another account's kept record alone", async () => {
    await openVault("bob");
    openMemoryVault("alice");
    expect(await storeIdentityKey("bob", userID, held)).toBe(true);
    expect((await vaultRow("bob"))?.identity).toBeDefined();
    await clearDeviceKey("alice");
    expect(await vaultReady("alice")).toBe(false);
    expect(await getIdentityKey("bob", userID)).toEqual(held);
  });
});

describe("opening the vault record", () => {
  beforeEach(clearAllDeviceKeys);

  it("lets the identity be stored, and forget-device removes it", async () => {
    await openVault("sam");
    expect(await vaultReady("sam")).toBe(true);
    expect(await storeIdentityKey("sam", userID, held)).toBe(true);
    await clearDeviceKey("sam");
    expect(await vaultReady("sam")).toBe(false);
  });
});

describe("a reset this browser sent (M4)", () => {
  beforeEach(clearAllDeviceKeys);

  it("is remembered until this browser keeps that key, and only for its user", async () => {
    await openVault("alice");
    await storeIdentityKey("alice", userID, held);
    const next = { deviceId: "dev_11111111111111111111111111", ...generateIdentity() };
    await noteResetSent("alice", userID, next.publicKey);
    expect(await resetSentKey("alice", userID)).toEqual(next.publicKey);
    expect(await resetSentKey("alice", "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz")).toBeUndefined();
    // Another key kept (a link of the old one) leaves it; the reset's own key clears it.
    await storeIdentityKey("alice", userID, held);
    expect(await resetSentKey("alice", userID)).toEqual(next.publicKey);
    await storeIdentityKey("alice", userID, next);
    expect(await resetSentKey("alice", userID)).toBeUndefined();
  });
});

describe("vault writes follow the server and never fail it", () => {
  beforeEach(clearAllDeviceKeys);

  it("a refused sign-in leaves the vault, identity included, untouched", async () => {
    await openVault("alice");
    await storeIdentityKey("alice", userID, held);
    const before = await vaultRow("alice");
    await expect(rememberAfter(() => Promise.reject(new Error("invalid credentials")), "alice")).rejects.toThrow("invalid credentials");
    expect(await vaultRow("alice")).toEqual(before);
    expect(await getIdentityKey("alice", userID)).toEqual(held);
  });

  it("stores after a successful call, with the re-wrapped identity", async () => {
    expect(await rememberAfter(async () => "ok", "alice", { userID, identity: held })).toBe("ok");
    expect(await getIdentityKey("alice", userID)).toEqual(held);
  });

  it("succeeds when IndexedDB is unavailable", async () => {
    const real = globalThis.indexedDB;
    vi.stubGlobal("indexedDB", undefined);
    try {
      expect(await rememberAfter(async () => "ok", "alice", { userID, identity: held })).toBe("ok");
    } finally {
      vi.stubGlobal("indexedDB", real);
    }
  });
});

describe("pin and key-mark writes never downgrade", () => {
  beforeEach(clearAllDeviceKeys);
  const cnt = "cnt_aaaaaaaaaaaaaaaaaaaaaaaaaa";
  /** What storeKeyState did before `retired`: every number by its maximum, and only the fields it knew. */
  async function olderSave(state: KeyState & { shared: number; generation: number }) {
    const row = (await vaultRow("alice")) as { keyStates?: { byContainer: Record<string, typeof state> } };
    const prior = row.keyStates?.byContainer[cnt];
    const next = { mark: Math.max(prior?.mark ?? 0, state.mark), digests: {}, shared: Math.max(prior?.shared ?? 0, state.shared), generation: Math.max(prior?.generation ?? 0, state.generation) };
    await putVaultRow({ ...row, keyStates: { userID, byContainer: { [cnt]: next } } });
  }
  it("adds first-contact pins without overwriting, and replaces one only through a confirmation", async () => {
    await openVault("alice");
    const key = (fill: number) => btoa(String.fromCharCode(...new Uint8Array(32).fill(fill)));
    expect(await storePins("alice", userID, { usr_b: "old" })).toEqual({ ok: true });
    // A different key for a pinned member is a conflict, and nothing in that proposal is written.
    expect(await storePins("alice", userID, { usr_b: "server", usr_c: "new" })).toEqual({ ok: false, conflicts: ["usr_b"] });
    expect(await getPins("alice", userID)).toEqual({ usr_b: "old" });
    expect(await storePins("alice", userID, { usr_b: "old", usr_c: "new" })).toEqual({ ok: true });
    expect(await getPins("alice", userID)).toEqual({ usr_b: "old", usr_c: "new" });
    const member = { userId: "usr_b", username: "b", role: "editor", identity: { deviceId: "dev", publicKey: key(7) } };
    expect(await storeConfirmedPin("alice", userID, confirmFingerprintChange({}, member))).toBe(true);
    expect(await getPins("alice", userID)).toEqual({ usr_b: key(7), usr_c: "new" });
    // @ts-expect-error a raw key is not a confirmation
    expect(await storeConfirmedPin("alice", userID, key(8))).toBe(false);
    // @ts-expect-error nor is a look-alike object
    expect(await storeConfirmedPin("alice", userID, { userId: "usr_b", key: key(8), pins: {} })).toBe(false);
    const forged = Object.assign(Object.create(PinConfirmation.prototype), { userId: "usr_b", key: key(9), pins: {} });
    expect(await storeConfirmedPin("alice", userID, forged)).toBe(false);
    expect((await getPins("alice", userID)).usr_b).toBe(key(7));
    // With an expected previous pin, the replacement happens only while that pin is still stored.
    const next = { ...member, identity: { deviceId: "dev", publicKey: key(10) } };
    expect(await storeConfirmedPin("alice", userID, confirmFingerprintChange({}, next), key(6))).toBe(false);
    expect((await getPins("alice", userID)).usr_b).toBe(key(7));
    expect(await storeConfirmedPin("alice", userID, confirmFingerprintChange({}, next), key(7))).toBe(true);
    expect((await getPins("alice", userID)).usr_b).toBe(key(10));
  });
  it("keeps the highest key mark and first key digests per container, and reports when it cannot", async () => {
    expect(await storeKeyState("alice", userID, cnt, { mark: 3, digests: {} })).toBe(false);
    expect(await getKeyState("alice", userID, cnt)).toEqual({ mark: 0, digests: {} });
    await openVault("alice");
    expect(await storeKeyState("alice", userID, cnt, { mark: 3, digests: { 2: "aa" } })).toBe(true);
    expect(await storeKeyState("alice", userID, cnt, { mark: 2, digests: { 2: "bb", 3: "cc" } })).toBe(true);
    expect(await getKeyState("alice", userID, cnt)).toEqual({ mark: 3, digests: { 2: "aa", 3: "cc" } });
    expect(await getKeyState("alice", "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz", cnt)).toEqual({ mark: 0, digests: {} });
    await clearDeviceKey("alice");
    expect(await getKeyState("alice", userID, cnt)).toEqual({ mark: 0, digests: {} });
  });
  it("only adds key holders, and keeps them through a save of an older version", async () => {
    await openVault("alice");
    const holders = async () => (await getKeyState("alice", userID, cnt)).holders;
    await storeKeyState("alice", userID, cnt, { mark: 2, digests: {} });
    expect(await holders()).toBeUndefined(); // memory from before the list, not an empty list
    await storeKeyState("alice", userID, cnt, { mark: 2, digests: {}, holders: [] });
    expect(await holders()).toEqual([]);
    for (const next of [["usr_b"], ["usr_c"], undefined]) await storeKeyState("alice", userID, cnt, { mark: 2, digests: {}, holders: next });
    await olderSave({ mark: 2, digests: {}, shared: 2, generation: 2 });
    expect(await holders()).toEqual(["usr_b", "usr_c"]);
    await storeKeyState("alice", userID, "cnt_bbbbbbbbbbbbbbbbbbbbbbbbbb", { mark: 1, digests: {}, holders: ["usr_d"] });
    expect(await holders()).toEqual(["usr_b", "usr_c"]);
    // Another account under this name has none of them.
    await storeKeyState("alice", "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz", cnt, { mark: 1, digests: {} });
    expect((await getKeyState("alice", "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz", cnt)).holders).toBeUndefined();
  });
  it("keeps the content migration marker once seen, so an older name the server serves later is refused", async () => {
    await openVault("alice");
    expect((await getKeyState("alice", userID, cnt)).objects).toBeUndefined();
    expect(await storeKeyState("alice", userID, cnt, { mark: 0, digests: {}, objects: 2 })).toBe(true);
    expect(await storeKeyState("alice", userID, cnt, { mark: 3, digests: {} })).toBe(true);
    expect(await getKeyState("alice", userID, cnt)).toMatchObject({ mark: 3, objects: 2 });
  });
  it("keeps the highest retired generation", async () => {
    await openVault("alice");
    for (const retired of [2, 1, undefined]) expect(await storeKeyState("alice", userID, cnt, { mark: 3, digests: {}, retired })).toBe(true);
    expect(await getKeyState("alice", userID, cnt)).toEqual({ mark: 3, digests: {}, retired: 2 });
  });
  it("reads a retired generation an unreleased build kept in the key state, and keeps it through a save", async () => {
    await openVault("alice");
    await storeKeyState("alice", userID, cnt, { mark: 2, digests: {} });
    const row = await vaultRow("alice");
    await putVaultRow({ ...row, keyStates: { userID, byContainer: { [cnt]: { mark: 2, digests: {}, retired: 2 } } } });
    expect(await getKeyState("alice", userID, cnt)).toEqual({ mark: 2, digests: {}, retired: 2 });
    expect(await storeKeyState("alice", userID, cnt, { mark: 3, digests: {} })).toBe(true);
    expect(await getKeyState("alice", userID, cnt)).toEqual({ mark: 3, digests: {}, retired: 2 });
  });
  it("a retirement is not carried over to another person on the same browser", async () => {
    await openVault("alice");
    expect(await storeKeyState("alice", userID, cnt, { mark: 2, digests: {}, retired: 2 })).toBe(true);
    const next = `usr_${"z".repeat(26)}`;
    expect(await storeKeyState("alice", next, cnt, { mark: 1, digests: {} })).toBe(true);
    expect(await getKeyState("alice", next, cnt)).toEqual({ mark: 1, digests: {} });
  });
  it("takes the mark of an older build's record as retired when it had seen a higher generation, once", async () => {
    await openVault("alice");
    const read = () => getKeyState("alice", userID, cnt);
    await olderSave({ mark: 2, digests: {}, shared: 1, generation: 4_000_000_000 });
    expect(await read()).toEqual({ mark: 2, digests: {}, retired: 2 });
    // The next key is not retired by that number, and a tab of the older build keeps the retirement.
    expect(await storeKeyState("alice", userID, cnt, { mark: 3, digests: {} })).toBe(true);
    expect(await read()).toEqual({ mark: 3, digests: {}, retired: 2 });
    expect(await storeKeyState("alice", userID, cnt, { mark: 0, digests: {}, retired: 3 })).toBe(true);
    await olderSave({ mark: 3, digests: {}, shared: 1, generation: 3 });
    expect(await read()).toEqual({ mark: 3, digests: {}, retired: 3 });
    // The number it still holds from before is used up: written again after the next key, it retires nothing.
    expect(await storeKeyState("alice", userID, cnt, { mark: 4, digests: {} })).toBe(true);
    await olderSave({ mark: 2, digests: {}, shared: 1, generation: 4_000_000_000 });
    expect(await read()).toEqual({ mark: 4, digests: {}, retired: 3 });
    // Another one is news.
    await olderSave({ mark: 2, digests: {}, shared: 1, generation: 4_000_000_001 });
    expect(await read()).toEqual({ mark: 4, digests: {}, retired: 4 });
    // One that had seen no more than its own key retires nothing.
    await clearDeviceKey("alice");
    await openVault("alice");
    await olderSave({ mark: 3, digests: {}, shared: 1, generation: 3 });
    expect(await read()).toEqual({ mark: 3, digests: {} });
  });
  it("key memory keeps only the mark and digests", async () => {
    await openVault("alice");
    await storeKeyState("alice", "usr_0123456789abcdefghjkmnpqrs", cnt, { mark: 2, digests: { 2: "aa" }, shared: 2, generation: 2, closed: 2, reopened: true } as KeyState);
    expect(await getKeyState("alice", "usr_0123456789abcdefghjkmnpqrs", cnt)).toEqual({ mark: 2, digests: { 2: "aa" } });
  });

  it("keeps no number a server reported, nor a closure and a reopen mark, from an older build's record", async () => {
    await openVault("alice");
    const row = await vaultRow("alice");
    await putVaultRow({ ...row, keyStates: { userID, byContainer: { [cnt]: { mark: 1, digests: { 1: "d1" }, shared: 2, generation: 999999, closed: 2, reopened: true } } } });
    expect(await getKeyState("alice", userID, cnt)).toEqual({ mark: 1, digests: { 1: "d1" }, retired: 1 });
    await storeKeyState("alice", userID, cnt, { mark: 1, digests: {} });
    expect((await vaultRow(`\u0000${userID}`))?.keyStates.byContainer[cnt]).toEqual({ mark: 1, digests: { 1: "d1" }, generation: 2 });
  });
});

describe("colleague key pins", () => {
  beforeEach(clearAllDeviceKeys);
  it("keeps pins per signed-in user and clears them with the device", async () => {
    expect(await storePins("alice", userID, { usr_b: "key" })).toEqual({ ok: false, conflicts: [] }); // no vault record: not kept
    expect(await getPins("alice", userID)).toEqual({});
    await openVault("alice");
    expect(await storePins("alice", userID, { usr_b: "key" })).toEqual({ ok: true });
    expect(await getPins("alice", userID)).toEqual({ usr_b: "key" });
    expect(await getPins("alice", "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz")).toEqual({});
    await storeIdentityKey("alice", userID, held);
    await openVault("alice");
    expect(await getPins("alice", userID)).toEqual({ usr_b: "key" });
    await clearDeviceKey("alice");
    expect(await getPins("alice", userID)).toEqual({});
  });
});

describe("what this browser knows of colleagues and notebooks, by user ID", () => {
  beforeEach(clearAllDeviceKeys);
  const other = `usr_${"z".repeat(26)}`, cnt = "cnt_aaaaaaaaaaaaaaaaaaaaaaaaaa";
  const own = (id = userID) => `\u0000${id}`;
  const key = (fill: number) => btoa(String.fromCharCode(...new Uint8Array(32).fill(fill)));
  const member = (fill: number) => ({ userId: "usr_b", username: "b", role: "editor", identity: { deviceId: "dev", publicKey: key(fill) } });
  /** A row as versions before this kept it: everything under the username. */
  const older = (username: string, id = userID, { pin = 7, mark = 3, digest = "aa", verified = true } = {}) => putVaultRow({
    username, updatedAt: "2026-12-01T00:00:00Z", pins: { userID: id, keys: { usr_b: key(pin) } }, ...(verified ? { verified: { userID: id, keys: { usr_b: key(pin) } } } : {}),
    keyStates: { userID: id, byContainer: { [cnt]: { mark, digests: { [mark]: digest }, objects: 2 } } },
    retirements: { userID: id, byContainer: { [cnt]: { retired: 1, used: [9] } } }, holders: { userID: id, byContainer: { [cnt]: ["usr_b"] } },
  });
  const known = async (username: string, id = userID) => ({ pins: await getPins(username, id), verified: await getVerified(username, id), state: await getKeyState(username, id, cnt) });
  const all = { pins: { usr_b: key(7) }, verified: { usr_b: key(7) }, state: { mark: 3, digests: { 3: "aa" }, objects: 2, retired: 1, holders: ["usr_b"] } };
  const nothing = { pins: {}, verified: {}, state: { mark: 0, digests: {} } };

  it("moves what an earlier version kept under the username, once, and leaves the identity where it is", async () => {
    await older("alice");
    await storeIdentityKey("alice", userID, held);
    expect(await getPins("alice", userID)).toEqual(all.pins);
    expect(await storePins("alice", userID, { usr_c: key(8) })).toEqual({ ok: true });
    expect(Object.keys((await vaultRow("alice"))!).sort()).toEqual(["identity", "person", "updatedAt", "username"]);
    expect(await known("alice")).toEqual({ ...all, pins: { usr_b: key(7), usr_c: key(8) } });
    expect(await getIdentityKey("alice", userID)).toEqual(held);
  });
  it.each([true, false])("a renamed person keeps it, and the warning when a key changes (moved before the rename: %s)", async (before) => {
    await older("alice");
    if (before) await getKeyState("alice", userID, cnt);
    await openVault("alice.new");
    expect(await known("alice.new")).toEqual(all);
    expect(comparePins(await getPins("alice.new", userID), [member(8)]).changed).toEqual([{ member: member(8), pinned: key(7) }]);
    expect(await storePins("alice.new", userID, { usr_b: key(8) })).toEqual({ ok: false, conflicts: ["usr_b"] });
    expect(await storeKeyPass("alice.new", userID, cnt, { mark: 4, digests: { 4: "bb" } }, { mark: 0, digests: {} })).toEqual({ ok: false, conflicts: [], moved: true });
    expect(await storeKeyState("alice.new", userID, cnt, { mark: 4, digests: { 3: "xx", 4: "bb" } })).toBe(true);
    expect((await known("alice.new")).state).toMatchObject({ mark: 4, digests: { 3: "aa", 4: "bb" } });
  });
  it.each([true, false])("whoever gets the username next finds nothing, and takes nothing away (moved before: %s)", async (before) => {
    await older("alice");
    if (before) await getKeyState("alice", userID, cnt);
    await openVault("alice");
    expect(await known("alice", other)).toEqual(nothing);
    expect(await storePins("alice", other, { usr_b: key(9) })).toEqual({ ok: true });
    expect(await storeKeyState("alice", other, cnt, { mark: 1, digests: { 1: "zz" } })).toBe(true);
    expect(await known("alice", other)).toEqual({ pins: { usr_b: key(9) }, verified: {}, state: { mark: 1, digests: { 1: "zz" } } });
    await openVault("alice.new");
    expect(await known("alice.new")).toEqual(all);
  });
  it("two usernames that remember different keys: neither counts, and only the person's confirmation settles it", async () => {
    await older("alice");
    await older("alice.new", userID, { pin: 8, mark: 3, digest: "cc" });
    const both = await known("alice.new");
    expect(both).toMatchObject({ pins: { usr_b: DISPUTED }, verified: {}, state: { mark: 3, digests: { 3: DISPUTED } } });
    for (const now of [7, 8]) expect(comparePins(both.pins, [member(now)]).changed).toHaveLength(1);
    expect(await storePins("alice.new", userID, { usr_b: key(8) })).toEqual({ ok: false, conflicts: ["usr_b"] });
    // Still so once it is moved.
    await storePins("alice.new", userID, { usr_c: key(1) });
    expect((await vaultRow("alice"))!.pins).toBeUndefined();
    expect((await getPins("alice.new", userID)).usr_b).toBe(DISPUTED);
    expect(await storeConfirmedPin("alice.new", userID, confirmFingerprintChange({}, member(8)), key(7))).toBe(false);
    expect(await storeConfirmedPin("alice.new", userID, confirmFingerprintChange({}, member(8)), DISPUTED)).toBe(true);
    expect(await known("alice.new")).toMatchObject({ pins: { usr_b: key(8) }, verified: { usr_b: key(8) } });
  });
  it("two usernames that agree are one memory: the highest mark, every key and holder", async () => {
    await older("alice");
    await older("alice.new", userID, { mark: 5, digest: "ee", verified: false });
    expect(await known("alice.new")).toEqual({ ...all, state: { ...all.state, mark: 5, digests: { 3: "aa", 5: "ee" } } });
  });
  it("what a tab of an earlier version writes later is compared too", async () => {
    await older("alice");
    await getKeyState("alice", userID, cnt);
    await older("alice", userID, { pin: 8 });
    expect(await known("alice")).toMatchObject({ pins: { usr_b: DISPUTED }, verified: {} });
  });
  it.each([[userID], [undefined]])("forget this device removes it, also under an earlier username, and no late write brings it back (user ID: %s)", async (id) => {
    await openVault("alice");
    await storePins("alice", userID, { usr_b: key(7) });
    await openVault("bob");
    await storePins("bob", other, { usr_b: key(9) });
    await clearDeviceKey("alice", id);
    expect(await vaultRow(own())).toBeUndefined();
    expect(await storePins("alice", userID, { usr_b: key(7) })).toEqual({ ok: false, conflicts: [] });
    expect(await known("alice")).toEqual(nothing);
    expect(await getPins("bob", other)).toEqual({ usr_b: key(9) });
    if (!id) return;
    await older("alice");
    await openVault("alice.new");
    await clearDeviceKey("alice.new", id);
    await openVault("alice");
    expect(await known("alice")).toEqual(nothing);
  });
  it.each([true, false])("a tab of an earlier version finds no record to write into after that (moved before: %s)", async (before) => {
    // A hosted sign-out took the identity out of it; then the username changed.
    await older("alice");
    await openVault("alice.new");
    if (before) await getKeyState("alice.new", userID, cnt);
    expect((await vaultRow("alice"))!.pins === undefined).toBe(before);
    await clearDeviceKey("alice.new", userID);
    expect(await vaultRow("alice")).toBeUndefined(); // versions before this write only into a record that is there
  });
  it("an earlier username's record stays while it holds something of somebody else", async () => {
    await older("alice");
    await storeIdentityKey("alice", other, held);
    await openVault("alice.new");
    await getKeyState("alice.new", userID, cnt);
    await clearDeviceKey("alice.new", userID);
    expect(Object.keys((await vaultRow("alice"))!).sort()).toEqual(["identity", "updatedAt", "username"]);
  });
  it("forgetting under a username someone else had before leaves their memory", async () => {
    await openVault("alice");
    await storePins("alice", userID, { usr_b: key(7) });
    await openVault("alice");
    await storePins("alice", other, { usr_b: key(9) });
    await clearDeviceKey("alice", other);
    expect(await vaultRow(own(other))).toBeUndefined();
    expect(await getPins("alice.new", userID)).toEqual({ usr_b: key(7) });
  });
});

describe("queued saves", () => {
  const item = { id: "obj_1", containerID: "cnt_1", version: 3, payload: new Uint8Array([1]), updatedAt: "2026-10-07T00:00:00Z", keyGeneration: 0, owner: userID };
  const other = "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz";
  const mine = (entries: PendingSave[], owner = userID) => entries.filter((entry) => entry.owner === owner);
  beforeEach(async () => { for (const entry of await pendingSaves()) await replaceQueuedSave(entry); });

  it("replaces only the entry the caller read", async () => {
    await queueSave(item);
    expect(await replaceQueuedSave(item, { ...item, payload: new Uint8Array([2]), keyGeneration: 2 })).toBe(true);
    expect((await pendingSaves()).find((entry) => entry.id === item.id)?.keyGeneration).toBe(2);
    // A newer save replaced it meanwhile: a stale re-seal or a stale clear leaves it alone.
    const newer = { ...item, version: 4, updatedAt: "2026-10-07T00:01:00Z", keyGeneration: 2 };
    await queueSave(newer);
    expect(await replaceQueuedSave({ ...item, keyGeneration: 2 }, item)).toBe(false);
    expect(await replaceQueuedSave({ ...item, keyGeneration: 2 })).toBe(false);
    expect((await pendingSaves()).find((entry) => entry.id === item.id)).toEqual(newer);
    expect(await replaceQueuedSave(newer)).toBe(true);
    expect((await pendingSaves()).find((entry) => entry.id === item.id)).toBeUndefined();
  });

  it("clears only the save it was told about: a newer one queued meanwhile stays", async () => {
    const newer = { ...item, payload: new Uint8Array([2]), updatedAt: "2026-10-07T00:02:00Z" };
    await queueSave(newer);
    await clearQueuedSave(userID, item.id, item.updatedAt);
    expect(await pendingSaves()).toEqual([newer]);
    await clearQueuedSave(userID, item.id, newer.updatedAt);
    expect(await pendingSaves()).toEqual([]);
  });

  it("does not resurrect a cleared entry", async () => {
    await queueSave(item);
    await clearQueuedSave(userID, item.id, item.updatedAt);
    expect(await replaceQueuedSave(item, { ...item, keyGeneration: 2 })).toBe(false);
    expect(await pendingSaves()).toEqual([]);
  });

  it("keeps another account's queued save of the same page through this account's save, clear and replace", async () => {
    const theirs = { ...item, owner: other, payload: new Uint8Array([9]), updatedAt: "2026-10-07T00:05:00Z" };
    await queueSave(theirs);
    await queueSave(item);
    expect(mine(await pendingSaves(), other)).toEqual([theirs]);
    await queueSave({ ...item, version: 4 });
    expect(mine(await pendingSaves(), other)).toEqual([theirs]);
    expect(await replaceQueuedSave({ ...item, version: 4 })).toBe(true);
    await clearQueuedSave(userID, item.id, item.updatedAt);
    expect(await pendingSaves()).toEqual([theirs]);
  });

  it("goes with its object when that is deleted here, whatever its state, and another account's stays", async () => {
    const theirs = { ...item, owner: other };
    await queueSave(theirs);
    await putDraft({ ...item, conflicted: true });
    await deleteNote(userID, item.id);
    expect(await pendingSaves()).toEqual([theirs]);
    expect(await getNote(userID, item.id)).toBeUndefined();
  });
});

describe("note cache", () => {
  const note = { id: "obj_1", containerID: "cnt_1", version: 3, payload: new Uint8Array([1]), updatedAt: "2026-10-07T00:00:00Z", keyGeneration: 2 };
  const other = "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz";

  it("never returns, replaces or deletes another account's copy of the same page", async () => {
    await putNote(other, { ...note, payload: new Uint8Array([9]) });
    expect(await getNote(userID, note.id)).toBeUndefined();
    await putNote(userID, note);
    await deleteNote(userID, note.id);
    expect(await getNote(other, note.id)).toEqual({ ...note, payload: new Uint8Array([9]) });
    await deleteNote(other, note.id);
  });
});

describe("pending uploads", () => {
  const job = (uploadId: string, owner: string): PendingUpload => ({ uploadId, owner, containerID: "cnt_1", objectID: "obj_1", objectVersion: 1, keyGeneration: 2, chunkBytes: 1, nextChunk: 0, payload: new Uint8Array([1]), metadataCiphertext: "AA==", name: "secret.pdf", type: "application/pdf", size: 1 });
  const other = "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz";

  it("are listed and cleared only for the account that started them; one without an owner is nobody's", async () => {
    await putUpload(job("upl_mine", userID));
    await putUpload(job("upl_theirs", other));
    const { owner: _owner, ...unowned } = job("upl_unowned", "");
    await writeRaw("uploads", unowned); // as no build of v6 writes it
    expect((await pendingUploads(userID)).map((entry) => entry.uploadId)).toEqual(["upl_mine"]);
    expect((await pendingUploads(other)).map((entry) => entry.uploadId)).toEqual(["upl_theirs"]);
    expect(await pendingUploads("")).toEqual([]);
    // Another account's clear changes nothing.
    await clearUpload(other, "upl_mine");
    expect((await pendingUploads(userID)).map((entry) => entry.uploadId)).toEqual(["upl_mine"]);
    await clearUpload(userID, "upl_mine");
    await clearUpload(other, "upl_theirs");
    expect(await pendingUploads(userID)).toEqual([]);
  });

  it("are replaced only while still kept, so a cancelled one never comes back", async () => {
    const old = job("upl_old", userID);
    await putUpload(old);
    expect(await replaceUpload(old, { ...old, nextChunk: 1 })).toBe(true);
    expect(await pendingUploads(userID)).toMatchObject([{ uploadId: "upl_old", nextChunk: 1 }]);
    expect(await replaceUpload(old, { ...old, uploadId: "upl_new" })).toBe(true);
    // Another tab that also saw the old one end keeps nothing.
    expect(await replaceUpload(old, { ...old, uploadId: "upl_second" })).toBe(false);
    expect((await pendingUploads(userID)).map((entry) => entry.uploadId)).toEqual(["upl_new"]);
    expect(await replaceUpload({ ...old, uploadId: "upl_new", owner: other }, job("upl_x", other))).toBe(false);
    await clearUpload(userID, "upl_new");
    expect(await replaceUpload({ ...old, uploadId: "upl_new" }, { ...old, uploadId: "upl_new", nextChunk: 1 })).toBe(false);
    expect(await pendingUploads(userID)).toEqual([]);
  });
});

describe("version 6 and 7 upgrades", () => {
  const CID = `cnt_${"a".repeat(26)}`;
  /** A database as earlier builds left it: an owner-unknown cached page, a queue entry, an upload and a vault record holding the login secret. */
  const seed = (factory: IDBFactory, version: number) => new Promise<void>((resolve, reject) => {
    const open = factory.open("kynotes-web", version);
    open.onupgradeneeded = () => {
      const db = open.result;
      db.createObjectStore("notes", { keyPath: ["owner", "id"] }).put({ owner: "", id: "obj_a", containerID: CID, version: 1, payload: new Uint8Array(1), updatedAt: "t" });
      db.createObjectStore("pending", { keyPath: ["owner", "id"] }).put({ owner: "usr_x", id: "obj_b", containerID: CID, version: 1, payload: new Uint8Array(1), updatedAt: "t", keyGeneration: 0 });
      db.createObjectStore("uploads", { keyPath: "uploadId" }).put({ uploadId: "upl_c" });
      db.createObjectStore("keys", { keyPath: "username" }).put({ username: "alice", authSecret: "a".repeat(64), updatedAt: "t", pins: { userID, keys: { usr_b: "pin" } }, keyStates: { userID, byContainer: { [CID]: { mark: 2, digests: { 2: "d2" }, shared: 2, generation: 2 } } } });
    };
    open.onsuccess = () => { open.result.close(); resolve(); };
    open.onerror = () => reject(open.error);
  });
  const fresh = async (run: () => Promise<void>, version = 5) => {
    const factory = new IDBFactory();
    vi.stubGlobal("indexedDB", factory);
    try { await seed(factory, version); await run(); } finally { vi.stubGlobal("indexedDB", shared); local.clear(); }
  };

  it("a v5 database opens with empty stores and its vault, minus the login secret", () => fresh(async () => {
    localStorage.setItem("kynotes-pending-saves", "{}");
    expect(await pendingSaves()).toEqual([]);
    expect(await pendingUploads(userID)).toEqual([]);
    expect(await getNote("", "obj_a")).toBeUndefined();
    expect(await vaultRow("alice")).not.toHaveProperty("authSecret");
    expect(await vaultReady("alice")).toBe(true);
    expect(await getPins("alice", userID)).toEqual({ usr_b: "pin" });
    expect(await getKeyState("alice", userID, CID)).toEqual({ mark: 2, digests: { 2: "d2" } });
    expect(localStorage.getItem("kynotes-pending-saves")).toBeNull();
  }));

  it("opens where site storage is disabled: the upgrade never depends on localStorage", () => fresh(async () => {
    vi.stubGlobal("localStorage", { getItem: () => { throw new DOMException("denied", "SecurityError"); }, removeItem: () => { throw new DOMException("denied", "SecurityError"); } });
    try {
      expect(await pendingSaves()).toEqual([]);
      expect(await vaultReady("alice")).toBe(true);
    } finally {
      vi.stubGlobal("localStorage", { getItem: (key: string) => local.get(key) ?? null, setItem: (key: string, value: string) => { local.set(key, value); }, removeItem: (key: string) => { local.delete(key); } });
    }
  }));

  it("clears once: entries written after the upgrade survive every later open", () => fresh(async () => {
    const save = { id: "obj_d", containerID: CID, version: 1, payload: new Uint8Array([4]), updatedAt: "t", keyGeneration: 2, owner: userID };
    await queueSave(save);
    await putNote(userID, save);
    localStorage.setItem("kynotes-pending-saves", "{}"); // only the upgrade removes it
    expect(await pendingSaves()).toEqual([save]);
    const { owner: _owner, ...cached } = save;
    expect(await getNote(userID, save.id)).toEqual(cached);
    expect(localStorage.getItem("kynotes-pending-saves")).toBe("{}");
  }));

  it("a v6 database keeps its queue and vault, and drops only the login secret", () => fresh(async () => {
    expect(await pendingSaves()).toHaveLength(1);
    expect(Object.keys((await vaultRow("alice"))!).sort()).toEqual(["keyStates", "pins", "updatedAt", "username"]);
    expect(await getKeyState("alice", userID, CID)).toEqual({ mark: 2, digests: { 2: "d2" } });
  }, 6));
});

/** Writes a row as stored, bypassing the typed API. */
const writeRaw = (name: string, row: Record<string, unknown>) => new Promise<void>((resolve, reject) => {
  const open = indexedDB.open("kynotes-web");
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const tx = open.result.transaction(name, "readwrite");
    tx.objectStore(name).put(row);
    tx.oncomplete = () => { open.result.close(); resolve(); };
    tx.onerror = () => reject(tx.error);
  };
});
const vaultRow = (username: string) => new Promise<Record<string, any> | undefined>((resolve, reject) => {
  const open = indexedDB.open("kynotes-web");
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const request = open.result.transaction("keys").objectStore("keys").get(username);
    request.onsuccess = () => { open.result.close(); resolve(request.result); };
    request.onerror = () => reject(request.error);
  };
});
const putVaultRow = (row: Record<string, unknown>) => new Promise<void>((resolve, reject) => {
  const open = indexedDB.open("kynotes-web");
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const tx = open.result.transaction("keys", "readwrite");
    tx.objectStore("keys").put(row);
    tx.oncomplete = () => { open.result.close(); resolve(); };
    tx.onerror = () => reject(tx.error);
  };
});
const contains = (haystack: Uint8Array, needle: Uint8Array) => haystack.some((_, i) => needle.every((byte, j) => haystack[i + j] === byte));

describe("the identity at rest", () => {
  const me = `usr_${"b".repeat(26)}`;
  const held = () => ({ ...generateIdentity(), deviceId: `dev_${"c".repeat(26)}` });
  beforeEach(async () => { vi.stubGlobal("isSecureContext", true); await clearAllDeviceKeys(); await openVault("me"); });
  // Not unstubAllGlobals: that would also drop the file-level localStorage stub.
  afterEach(() => { vi.stubGlobal("isSecureContext", undefined); });

  it("keeps the private key sealed under a non-extractable device key, never raw", async () => {
    const identity = held();
    expect(identityStorage()).toBe("wrapped");
    expect(await storeIdentityKey("me", me, identity)).toBe(true);
    const stored = (await vaultRow("me"))!.identity;
    expect(stored.privateKey).toBeUndefined();
    expect(stored.deviceKey.extractable).toBe(false);
    expect(contains(stored.sealed, identity.privateKey)).toBe(false);
    expect(await getIdentityKey("me", me)).toEqual(identity);
  });

  it("seals a raw copy an earlier version wrote, on first read", async () => {
    const identity = held();
    const row = (await vaultRow("me"))!;
    await putVaultRow({ ...row, identity: { ...identity, userID: me } });
    expect(await getIdentityKey("me", me)).toEqual(identity);
    const stored = (await vaultRow("me"))!.identity;
    expect(stored.privateKey).toBeUndefined();
    expect(stored.deviceKey.extractable).toBe(false);
  });

  it("keeps the raw key on a plain-HTTP origin, where there is no WebCrypto, and says so", async () => {
    vi.stubGlobal("isSecureContext", false);
    const identity = held();
    expect(identityStorage()).toBe("plain");
    expect(await storeIdentityKey("me", me, identity)).toBe(true);
    expect((await vaultRow("me"))!.identity.privateKey).toEqual(identity.privateKey);
    expect(await getIdentityKey("me", me)).toEqual(identity);
  });

  it("returns nothing for a sealed copy its device key cannot open, or one that is not its public key's", async () => {
    const identity = held();
    await storeIdentityKey("me", me, identity);
    const row = (await vaultRow("me"))!;
    const otherKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    await putVaultRow({ ...row, identity: { ...row.identity, deviceKey: otherKey } });
    expect(await getIdentityKey("me", me)).toBeUndefined();
    await storeIdentityKey("me", me, { ...identity, publicKey: generateIdentity().publicKey });
    expect(await getIdentityKey("me", me)).toBeUndefined();
  });

  it("binds the sealed copy to its user and device ID", async () => {
    await storeIdentityKey("me", me, held());
    const row = (await vaultRow("me"))!;
    const other = `usr_${"z".repeat(26)}`;
    await putVaultRow({ ...row, identity: { ...row.identity, userID: other } });
    expect(await loadIdentityRecord("me", other)).toBeUndefined();
    await putVaultRow({ ...row, identity: { ...row.identity, deviceId: `dev_${"e".repeat(26)}` } });
    expect(await loadIdentityRecord("me", me)).toBeUndefined();
  });

  it("seals each write under a fresh device key and IV", async () => {
    const identity = held();
    await storeIdentityKey("me", me, identity);
    const first = (await vaultRow("me"))!.identity;
    await storeIdentityKey("me", me, identity);
    const second = (await vaultRow("me"))!.identity;
    expect(first.sealed.slice(0, 12)).not.toEqual(second.sealed.slice(0, 12));
    expect(first.deviceKey).not.toBe(second.deviceKey);
    await expect(crypto.subtle.exportKey("raw", second.deviceKey)).rejects.toThrow();
  });

  it("writes with an expected identity only while the vault still holds it", async () => {
    const first = held(), second = held();
    expect(await storeIdentityKey("me", me, first, null)).toBe(true);
    expect(await storeIdentityKey("me", me, second, null)).toBe(false);
    expect(await storeIdentityKey("me", me, second, held())).toBe(false);
    expect(await getIdentityKey("me", me)).toEqual(first);
    expect(await storeIdentityKey("me", me, second, first)).toBe(true);
    expect(await getIdentityKey("me", me)).toEqual(second);
  });

  it("lets exactly one of two racing creates keep its identity", async () => {
    const a = held(), b = held();
    const results = await Promise.all([storeIdentityKey("me", me, a, null), storeIdentityKey("me", me, b, null)]);
    expect(results.filter(Boolean)).toHaveLength(1);
    expect(await getIdentityKey("me", me)).toEqual(results[0] ? a : b);
  });

  it("hides a pending identity (no device ID yet) from use, but returns it for reconciliation", async () => {
    const pending = { ...held(), deviceId: "" };
    await storeIdentityKey("me", me, pending);
    expect(await getIdentityKey("me", me)).toBeUndefined();
    expect(await loadIdentityRecord("me", me)).toEqual(pending);
  });

  it("forget this device deletes the sealed identity and its device key together", async () => {
    await storeIdentityKey("me", me, held());
    await clearDeviceKey("me");
    expect(await vaultRow("me")).toBeUndefined();
    expect(await getIdentityKey("me", me)).toBeUndefined();
  });

  describe("a hosted sign-out", () => {
    const other = `usr_${"z".repeat(26)}`, fromKeyring = { ended: () => false };
    /** What unlockHosted does with a key a sign-in brought: kept, then marked. */
    const arrive = async (username: string, user: string, identity: HeldIdentity, expected: HeldIdentity | null | undefined, keyring: FromKeyring) =>
      await storeIdentityKey(username, user, identity, expected, keyring) && markFromKeyring(username, user, identity.publicKey, keyring);
    const row = (owner: string, id: string, extra = {}) => ({ id, owner, containerID: "cnt_1", version: 3, payload: new Uint8Array([1]), updatedAt: "2026-10-07T00:00:00Z", keyGeneration: 1, ...extra });
    const upload = (owner: string) => ({ uploadId: "upl_1", owner, containerID: "cnt_1", objectID: "obj_1", objectVersion: 1, keyGeneration: 2, chunkBytes: 1, nextChunk: 0, payload: new Uint8Array([1]), metadataCiphertext: "AA==", name: "a.pdf", type: "application/pdf", size: 1 });
    /** What it would do, what it did, and whether the key is still here. */
    const release = async (user = me) => [await releaseIdentityKey("me", user, false), await releaseIdentityKey("me", user, true), (await vaultRow("me"))?.identity !== undefined];

    it("removes only the key, and keeps what this browser remembers of others", async () => {
      await arrive("me", me, held(), null, fromKeyring);
      await storePins("me", me, { usr_b: "key" });
      await storeKeyState("me", me, "cnt_1", { mark: 3, digests: { 3: "d" } });
      expect(await releaseIdentityKey("me", me, false)).toBe("removed");
      expect(await vaultRow("me")).toHaveProperty("identity"); // only asked
      expect(await releaseIdentityKey("me", me, true)).toBe("removed");
      expect(await vaultRow("me")).not.toHaveProperty("identity");
      expect(await getPins("me", me)).toEqual({ usr_b: "key" });
      expect(await getKeyState("me", me, "cnt_1")).toEqual({ mark: 3, digests: { 3: "d" } });
      expect(await releaseIdentityKey("nobody", me, true)).toBe("removed"); // no record: nothing to remove, and none is made
      expect(await vaultRow("nobody")).toBeUndefined();
      const again = held();
      expect(await arrive("me", me, again, null, fromKeyring)).toBe(true); // the next sign-in brings it back
      expect(await loadIdentityRecord("me", me)).toEqual(again);
    });

    it("keeps a key KyIdentity never delivered here, until a sign-in has: it may be the only copy", async () => {
      const mine = held();
      await storeIdentityKey("me", me, mine);
      expect(await release()).toEqual(["only-copy", "only-copy", true]);
      expect(await markFromKeyring("me", me, held().publicKey, fromKeyring)).toBe(false); // another key
      expect(await markFromKeyring("me", other, mine.publicKey, fromKeyring)).toBe(false);
      expect(await release()).toEqual(["only-copy", "only-copy", true]);
      expect(await markFromKeyring("me", me, mine.publicKey, fromKeyring)).toBe(true);
      expect(await loadIdentityRecord("me", me)).toEqual(mine);
      expect(await release()).toEqual(["removed", "removed", false]);
    });

    it("needs neither the crypto program nor the key to open", async () => {
      await arrive("me", me, held(), null, fromKeyring);
      const stored = (await vaultRow("me"))!;
      const wrong = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      for (const fromHere of [true, undefined]) {
        await putVaultRow({ ...stored, identity: { ...stored.identity, deviceKey: wrong, fromKeyring: fromHere } });
        expect(await loadIdentityRecord("me", me)).toBeUndefined(); // what a locked page without the program sees
        expect(await release()).toEqual(fromHere ? ["removed", "removed", false] : ["only-copy", "only-copy", true]);
      }
    });

    it("looks at what is stored also where this sign-in works from memory", async () => {
      for (const from of [fromKeyring, undefined]) {
        if (from) await arrive("me", me, held(), null, from);
        else await storeIdentityKey("me", me, held(), null);
        openMemoryVault("me");
        expect(await release()).toEqual(from ? ["removed", "removed", false] : ["only-copy", "only-copy", true]);
      }
      openMemoryVault("nobody");
      expect(await releaseIdentityKey("nobody", other, true)).toBe("removed");
      expect(await vaultRow("nobody")).toBeUndefined();
    });

    it("leaves another person's key under the same username alone", async () => {
      const theirs = held();
      await arrive("me", other, theirs, null, fromKeyring);
      expect(await release(me)).toEqual(["removed", "removed", true]);
      expect(await loadIdentityRecord("me", other)).toEqual(theirs);
    });

    it("keeps the key while anything unsent of this person needs it", async () => {
      await arrive("me", me, held(), null, fromKeyring);
      const cases: Array<[string, (owner: string) => Promise<unknown>, (owner: string) => Promise<unknown>]> = [
        ["a queued save, also one that is never sent", (owner) => queueSave(row(owner, "obj_1", { previousKey: true })), (owner) => deleteNote(owner, "obj_1")],
        ["an upload", (owner) => putUpload(upload(owner)), (owner) => clearUpload(owner, "upl_1")],
        ["a page in conflict, or typed before it was queued", (owner) => putNote(owner, row(owner, "obj_1", { unsent: true })), (owner) => deleteNote(owner, "obj_1")],
      ];
      for (const [name, put, clear] of cases) {
        await put(me);
        expect(await release(), name).toEqual(["unsent", "unsent", true]);
        await clear(me);
        await put(other);
        expect(await releaseIdentityKey("me", me, false), `${name}, somebody else's`).toBe("removed");
        await clear(other);
      }
      await putNote(me, row(me, "obj_2")); // an ordinary cached page
      expect(await release()).toEqual(["removed", "removed", false]);
      await deleteNote(me, "obj_2");
    });

    it("lets no other tab write a draft between the look and the removal", async () => {
      await arrive("me", me, held(), null, fromKeyring);
      const [, fate] = await Promise.all([putNote(me, row(me, "obj_1", { unsent: true })), releaseIdentityKey("me", me, true)]);
      expect(fate === "unsent").toBe((await vaultRow("me"))!.identity !== undefined);
      await deleteNote(me, "obj_1");
    });

    describe("one the server says was ended", () => {
      const markA = "a".repeat(32), markB = "b".repeat(32), markD = "d".repeat(32);
      const from = (mark?: string) => ({ ended: () => false, mark });
      const here = async (username: string) => (await vaultRow(username))?.identity !== undefined;

      it("takes the key that session used last, under every username, and nobody else's", async () => {
        const mine = held();
        await openVault("me-before");
        await openVault("you");
        await arrive("me-before", me, mine, null, from(markA));
        await arrive("me", me, mine, null, from(markA));
        await arrive("you", other, held(), null, from(markB));
        expect(await releaseEndedKey("c".repeat(32))).toBe("removed"); // no key of that session: nothing to do
        expect([await here("me"), await here("me-before"), await here("you")]).toEqual([true, true, true]);
        expect(await releaseEndedKey(markA)).toBe("removed");
        expect([await here("me"), await here("me-before"), await here("you")]).toEqual([false, false, true]);
        expect(await sessionEnded(markA)).toBe(true); // a tab still starting keeps none
        expect(await arrive("me", me, mine, null, from(markA))).toBe(false);
      });

      it("goes by the last sign-in, also one that could not open or deliver the key", async () => {
        const mine = held();
        await arrive("me", me, mine, null, from(markA));
        await noteKeySession(other, markB); // somebody else's sign-in
        await noteKeySession(me, markB);
        expect(await loadIdentityRecord("me", me)).toEqual(mine);
        expect(await releaseEndedKey(markA)).toBe("removed");
        expect(await here("me")).toBe(true); // the later session's
        await unmarkFromKeyring(me);
        expect(await releaseEndedKey(markB)).toBe("only-copy");
        await noteKeySession(me, markD);
        await markFromKeyring("me", me, mine.publicKey, from(markD));
        await putNote(me, row(me, "obj_1", { unsent: true }));
        expect(await releaseEndedKey(markD)).toBe("unsent");
        expect(await here("me")).toBe(true);
        await deleteNote(me, "obj_1");
        expect(await releaseEndedKey(markD)).toBe("removed");
        expect(await here("me")).toBe(false);
      });

      it("takes no key that no session has marked, until its next sign-in has", async () => {
        const mine = held();
        await arrive("me", me, mine, null, from());
        expect(await releaseEndedKey(markA)).toBe("removed"); // somebody who has no key here
        expect(await here("me")).toBe(true);
        expect(await markFromKeyring("me", me, mine.publicKey, from(markB))).toBe(true);
        expect((await vaultRow("me"))!.identity).toMatchObject({ session: markB, fromKeyring: true });
        expect(await markFromKeyring("me", me, mine.publicKey, from())).toBe(false); // an older server names none
        expect((await vaultRow("me"))!.identity).toMatchObject({ session: markB, fromKeyring: true });
        expect(await releaseEndedKey(markB)).toBe("removed");
        expect(await here("me")).toBe(false);
      });

      it("is marked by no earlier session once a later one uses it, however late the earlier one comes", async () => {
        const mine = held();
        await arrive("me", me, mine, null, from(markA));
        await noteKeySession(me, markB); // the next sign-in, which has not opened the server's copy, or can't
        expect(await release()).toEqual(["only-copy", "only-copy", true]);
        for (const earlier of [from(markA), from()]) expect(await markFromKeyring("me", me, mine.publicKey, earlier)).toBe(false);
        expect((await vaultRow("me"))!.identity).toMatchObject({ session: markB });
        expect(await release()).toEqual(["only-copy", "only-copy", true]);
        // Nor by keeping it: only a mark says that it comes back.
        await clearDeviceKey("me", me);
        await openVault("me");
        expect(await storeIdentityKey("me", me, mine, null, from(markA))).toBe(true);
        await noteKeySession(me, markB);
        expect(await markFromKeyring("me", me, mine.publicKey, from(markA))).toBe(false);
        expect(await release()).toEqual(["only-copy", "only-copy", true]);
        expect(await markFromKeyring("me", me, mine.publicKey, from(markB))).toBe(true);
        expect(await release()).toEqual(["removed", "removed", false]);
      });

      it("stays after a sign-in without a mark, or one that couldn't be noted here, until one opens the server's copy", async () => {
        const mine = held();
        const missed = async () => {
          const cursor = vi.spyOn(IDBObjectStore.prototype, "openCursor").mockImplementationOnce(() => { throw new Error("storage failed"); });
          await expect(noteKeySession(me, markB)).rejects.toThrow();
          cursor.mockRestore();
        };
        for (const [name, signIn] of [["an older server's", () => noteKeySession(me, "")], ["not noted", missed]] as const) {
          await arrive("me", me, mine, undefined, from(markA));
          await signIn(); // and then the server's copy can't be read
          expect(await release(), name).toEqual(["only-copy", "only-copy", true]);
          expect(await markFromKeyring("me", me, mine.publicKey, from(markD)), name).toBe(false); // no other session's word
          await noteKeySession(me, markD);
          expect(await release(), name).toEqual(["only-copy", "only-copy", true]);
          expect(await markFromKeyring("me", me, mine.publicKey, from(markD)), name).toBe(true);
          expect(await release(), name).toEqual(["removed", "removed", false]);
        }
      });

      it("is marked by no session that has ended meanwhile", async () => {
        await arrive("me", me, held(), null, from(markA));
        await releaseEndedKey(markB);
        await noteKeySession(me, markB);
        expect((await vaultRow("me"))!.identity).toMatchObject({ session: markA });
        expect(await releaseEndedKey(markA)).toBe("removed");
        expect(await here("me")).toBe(false);
      });

      it("keeps the session with a key an earlier version wrote raw", async () => {
        const mine = held();
        vi.stubGlobal("isSecureContext", false);
        await arrive("me", me, mine, null, from(markA));
        vi.stubGlobal("isSecureContext", true);
        expect(await loadIdentityRecord("me", me)).toEqual(mine);
        expect((await vaultRow("me"))!.identity).toMatchObject({ session: markA, fromKeyring: true, sealed: expect.anything() });
      });
    });

    it("brings no key back once this sign-in was signed out in another tab", async () => {
      const mine = held(), ended = { ended: () => true };
      expect(await arrive("me", me, mine, null, ended)).toBe(false);
      expect(await vaultRow("me")).not.toHaveProperty("identity");
      // The sign-out says so before it removes: a write that comes after the removal finds it said.
      let said = false;
      await arrive("me", me, mine, null, fromKeyring);
      said = true;
      const [fate, stored] = await Promise.all([releaseIdentityKey("me", me, true), arrive("me", me, mine, undefined, { ended: () => said })]);
      expect([fate, stored]).toEqual(["removed", false]);
      expect(await vaultRow("me")).not.toHaveProperty("identity");
      await storeIdentityKey("me", me, mine);
      expect(await markFromKeyring("me", me, mine.publicKey, ended)).toBe(false);
      expect(await release()).toEqual(["only-copy", "only-copy", true]);
    });

    it("brings no key back long after the server ended the session, whatever happened to the record", async () => {
      const mine = held(), late = { ended: () => false, mark: "a".repeat(32) }, next = { ended: () => false, mark: "b".repeat(32) };
      await arrive("me", me, mine, null, late);
      expect(await releaseIdentityKey("me", me, false, late.mark)).toBe("removed");
      expect(await sessionEnded(late.mark)).toBe(false); // only asked
      expect(await releaseIdentityKey("me", me, true, late.mark)).toBe("removed");
      expect(await sessionEnded(late.mark)).toBe(true);
      expect(await arrive("me", me, mine, null, late)).toBe(false);
      await openVault("me-renamed");
      expect(await arrive("me-renamed", me, mine, null, late)).toBe(false);
      // Another sign-in keeps it, and the ended one no longer marks it.
      await storeIdentityKey("me", me, mine);
      expect(await markFromKeyring("me", me, mine.publicKey, late)).toBe(false);
      expect(await markFromKeyring("me", me, mine.publicKey, next)).toBe(true);

      // Forget this device takes the record, not what it knows of ended sessions.
      await clearDeviceKey("me", me, next.mark);
      await openVault("me"); // the starting tab goes on
      expect(await arrive("me", me, mine, null, next)).toBe(false);
      expect(await arrive("me", me, mine, null, late)).toBe(false);

      // The last sixteen; and a page without a mark names no session.
      for (let i = 0; i < 16; i += 1) await noteSessionEnded(i.toString(16).padStart(32, "0"));
      expect(await sessionEnded(late.mark)).toBe(false);
      expect(await sessionEnded("0".repeat(32))).toBe(true);
      await noteSessionEnded("");
      expect(await sessionEnded("")).toBe(false);
    });

    it("finds the key under an earlier username too, and removes only what comes back", async () => {
      const mine = held();
      await openVault("me-before");
      await storeIdentityKey("me-before", me, mine);
      await storePins("me-before", me, { usr_b: "key" });
      await arrive("me", me, mine, null, fromKeyring);
      expect(await release()).toEqual(["removed", "removed", false]);
      expect(await vaultRow("me-before")).not.toHaveProperty("identity"); // the same key
      expect(await getPins("me-before", me)).toEqual({ usr_b: "key" });

      await storeIdentityKey("me-before", me, held());
      await arrive("me", me, mine, null, fromKeyring);
      expect(await release()).toEqual(["only-copy", "only-copy", false]);
      expect(await vaultRow("me-before")).toHaveProperty("identity"); // another one, which nobody delivers

      await clearDeviceKey("me", me);
      expect(await vaultRow("me-before")).toBeUndefined();
    });

    it("no longer counts on KyIdentity once it couldn't give the key back", async () => {
      await openVault("me-before");
      await openVault("you");
      for (const [username, user] of [["me", me], ["me-before", me], ["you", other]]) await arrive(username, user, held(), null, fromKeyring);
      await unmarkFromKeyring(me);
      expect(await release()).toEqual(["only-copy", "only-copy", true]);
      expect(await releaseIdentityKey("you", other, false)).toBe("removed");
    });

    it("keeps the mark when it seals a key an earlier version wrote raw", async () => {
      vi.stubGlobal("isSecureContext", false);
      const mine = held();
      await arrive("me", me, mine, null, fromKeyring);
      vi.unstubAllGlobals();
      vi.stubGlobal("isSecureContext", true);
      expect(await loadIdentityRecord("me", me)).toEqual(mine);
      expect((await vaultRow("me"))!.identity.privateKey).toBeUndefined();
      expect(await release()).toEqual(["removed", "removed", false]);
    });
  });

  it("forget this device also deletes pins and key memory with the record", async () => {
    await storeIdentityKey("me", me, held());
    await storePins("me", me, { usr_b: "key" });
    await storeKeyState("me", me, "cnt_1", { mark: 3, digests: { 3: "d" } });
    await clearDeviceKey("me");
    expect(await vaultRow("me")).toBeUndefined();
    expect(await getPins("me", me)).toEqual({});
    expect(await getKeyState("me", me, "cnt_1")).toEqual({ mark: 0, digests: {} });
  });

  it("keeps nothing, and says so, without a vault record", async () => {
    await clearAllDeviceKeys();
    expect(await vaultReady("me")).toBe(false);
    expect(await storeIdentityKey("me", me, held())).toBe(false);
    await openVault("me");
    expect(await vaultReady("me")).toBe(true);
  });

  it("fails closed without IndexedDB: no identity is kept or read", async () => {
    const real = globalThis.indexedDB;
    vi.stubGlobal("indexedDB", undefined);
    try {
      expect(await vaultReady("me")).toBe(false);
      expect(await storeIdentityKey("me", me, held())).toBe(false);
      await expect(loadIdentityRecord("me", me)).rejects.toThrow();
    } finally {
      vi.stubGlobal("indexedDB", real);
    }
  });
});

describe("a vault write the browser aborts", () => {
  const me = `usr_${"b".repeat(26)}`;
  beforeEach(async () => { vi.stubGlobal("isSecureContext", true); await clearAllDeviceKeys(); await openVault("me"); });
  afterEach(() => { vi.restoreAllMocks(); vi.stubGlobal("isSecureContext", undefined); });

  // A put that throws (DataCloneError here; QuotaExceededError in a browser) aborts the transaction.
  const uncloneable = () => {
    vi.spyOn(crypto.subtle, "generateKey").mockResolvedValue({ notCloneable: () => 1 } as never);
    vi.spyOn(crypto.subtle, "encrypt").mockResolvedValue(new ArrayBuffer(48));
  };

  it("keeps nothing and says so, rather than hanging", { timeout: 2000 }, async () => {
    uncloneable();
    expect(await storeIdentityKey("me", me, { ...generateIdentity(), deviceId: `dev_${"c".repeat(26)}` })).toBe(false);
  });

  it("still returns a raw copy whose re-seal could not be kept", { timeout: 2000 }, async () => {
    const identity = { ...generateIdentity(), deviceId: `dev_${"c".repeat(26)}` };
    vi.stubGlobal("isSecureContext", false);
    await storeIdentityKey("me", me, identity);
    vi.stubGlobal("isSecureContext", true);
    uncloneable();
    expect(await getIdentityKey("me", me)).toEqual(identity);
    expect((await vaultRow("me"))!.identity.privateKey).toEqual(identity.privateKey);
  });

  it("rejects a queued-save replacement whose write aborts", { timeout: 2000 }, async () => {
    const entry = { id: "obj_abort", containerID: "cnt_1", version: 1, payload: new Uint8Array([1]), updatedAt: "2026-10-08T00:00:00Z", keyGeneration: 0, owner: me };
    await queueSave(entry);
    await expect(replaceQueuedSave(entry, { ...entry, version: 2, payload: (() => 1) as never })).rejects.toThrow();
    await clearQueuedSave(me, entry.id, entry.updatedAt);
  });
});


describe("durable draft settlement", () => {
 const save: PendingSave = {owner:userID,id:"obj_durable",containerID:"cnt_durable",version:3,keyGeneration:2,payload:new Uint8Array([1]),updatedAt:"same timestamp"};
 it("recovers only a marked unsent draft, with the same account boundary",async()=>{
  await putNote(userID,save);
  expect(await recoverDraft(userID,save.id)).toBeUndefined();
  await putNote(userID,{...save,unsent:true});
  expect(await recoverDraft("another-account",save.id)).toBeUndefined();
  expect(await recoverDraft(userID,save.id)).toEqual({...save,unsent:true});
 });
 it("preserves another tab's newer draft even at the same timestamp",async()=>{
  await putDraft(save);
  const newer={...save,payload:new Uint8Array([2]),unsent:true as const};
  await putNote(userID,newer);
  await settleDraft(save,4);
  expect(await getQueuedSave(userID,save.id)).toBeUndefined();
  expect((await getNote(userID,save.id))?.payload).toEqual(newer.payload);
  await recoverDraft(userID,save.id);
  await settleDraft(save);
  expect((await getQueuedSave(userID,save.id))?.payload).toEqual(newer.payload);
  expect((await getNote(userID,save.id))?.payload).toEqual(newer.payload);
 });
 it("keeps a server-held conflict stable, and recovers only a later edit for another send",async()=>{
  const conflicted={...save,conflicted:true as const};
  await putDraft(conflicted);
  expect((await recoverDraft(userID,save.id))?.conflicted).toBe(true);
  await putNote(userID,{...save,payload:new Uint8Array([3]),unsent:true});
  expect((await recoverDraft(userID,save.id))?.conflicted).toBeUndefined();
  await settleDraft(conflicted);
  expect((await getQueuedSave(userID,save.id))?.payload).toEqual(new Uint8Array([3]));
 });
 it("acknowledges exactly its persisted cache and queue copy",async()=>{
  await putDraft(save);
  await settleDraft(save,4);
  expect(await getQueuedSave(userID,save.id)).toBeUndefined();
  const {owner:_,...cached}=save;
  expect(await getNote(userID,save.id)).toEqual({...cached,version:4});
 });
});
