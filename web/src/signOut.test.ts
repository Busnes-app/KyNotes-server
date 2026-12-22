import "fake-indexeddb/auto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clearUpload, pendingSaves, pendingUploads, putUpload, queueSave, replaceQueuedSave, type PendingUpload } from "./storage";
import { clearSignOutPending, isPendingSession, markSignOutPending, signOutPending, signOutQuestion, waitingChanges } from "./signOut";

const me = "usr_0123456789abcdefghjkmnpqrs";
const other = "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz";
const save = (id: string, owner: string, extra = {}) => ({ id, containerID: "cnt_1", version: 3, payload: new Uint8Array([1]), updatedAt: "2026-10-07T00:00:00Z", keyGeneration: 0, owner, ...extra });
const upload = (uploadId: string, owner: string): PendingUpload => ({ uploadId, owner, containerID: "cnt_1", objectID: "obj_1", objectVersion: 1, keyGeneration: 2, chunkBytes: 1, nextChunk: 0, payload: new Uint8Array([1]), metadataCiphertext: "AA==", name: "a.pdf", type: "application/pdf", size: 1 });

const local = new Map<string, string>();
vi.stubGlobal("localStorage", { getItem: (key: string) => local.get(key) ?? null, setItem: (key: string, value: string) => { local.set(key, value); }, removeItem: (key: string) => { local.delete(key); } });

describe("waiting changes at sign-out", () => {
  beforeEach(async () => {
    for (const entry of await pendingSaves()) await replaceQueuedSave(entry);
    for (const owner of [me, other]) for (const job of await pendingUploads(owner)) await clearUpload(owner, job.uploadId);
  });

  it("counts this account's queued saves and uploads the next sign-in sends, and nobody else's", async () => {
    expect(await waitingChanges(me)).toBe(0);
    await queueSave(save("obj_1", me));
    await queueSave(save("obj_2", me));
    await queueSave(save("obj_3", other));
    await queueSave(save("obj_4", me, { previousKey: true })); // sealed for a replaced key: Unsent edits lists it
    await queueSave(save("obj_5", me, { gone: true })); // its page was deleted elsewhere
    await putUpload(upload("upl_1", me));
    await putUpload(upload("upl_2", other));
    expect(await waitingChanges(me)).toBe(3);
    expect(await waitingChanges(other)).toBe(2);
  });

  it("never blocks a sign-out when the count can't be read", async () => {
    vi.stubGlobal("indexedDB", { open: () => { throw new Error("storage disabled"); } });
    try {
      expect(await waitingChanges(me)).toBeUndefined();
    } finally {
      vi.unstubAllGlobals();
      vi.stubGlobal("localStorage", { getItem: (key: string) => local.get(key) ?? null, setItem: (key: string, value: string) => { local.set(key, value); }, removeItem: (key: string) => { local.delete(key); } });
    }
    expect(signOutQuestion(undefined)).toMatch(/^Some changes may not have been saved to the server yet\..*Sign out anyway\?$/);
  });

  it("asks only when something is waiting, in plain words", () => {
    expect(signOutQuestion(0)).toBeUndefined();
    expect(signOutQuestion(1)).toBe("1 change hasn’t been saved to the server yet. It stays encrypted in this browser and is sent the next time you sign in here. Sign out anyway?");
    expect(signOutQuestion(3)).toBe("3 changes haven’t been saved to the server yet. They stay encrypted in this browser and are sent the next time you sign in here. Sign out anyway?");
  });
});

describe("a sign-out the server has not confirmed", () => {
  const cookie = (token: string) => vi.stubGlobal("document", { cookie: token ? `theme=dark; csrf_token=${token}` : "theme=dark" });
  afterEach(() => local.clear());

  it("survives a reload, names its session by a hash only, and is cleared", async () => {
    cookie("csrf-of-session-one");
    expect(signOutPending()).toBeUndefined();
    await markSignOutPending(me);
    const pending = signOutPending();
    expect(pending?.user).toBe(me);
    expect(pending?.session).toMatch(/^[0-9a-f]{32}$/);
    expect(JSON.stringify([...local.values()])).not.toContain("csrf-of-session-one");
    expect(await isPendingSession(pending!, me)).toBe(true);
    clearSignOutPending();
    expect(signOutPending()).toBeUndefined();
  });

  it("never ends a later sign-in, by the same person or someone else", async () => {
    cookie("csrf-of-session-one");
    await markSignOutPending(me);
    const pending = signOutPending()!;
    cookie("csrf-of-session-two");
    expect(await isPendingSession(pending, me)).toBe(false);
    expect(await isPendingSession(pending, other)).toBe(false);
  });

  it("falls back to the account when the session's cookie was lost at sign-out", async () => {
    cookie("");
    await markSignOutPending(me);
    const pending = signOutPending()!;
    expect(pending.session).toBe("");
    cookie("csrf-reissued");
    expect(await isPendingSession(pending, me)).toBe(true);
    expect(await isPendingSession(pending, other)).toBe(false);
  });

  it("ignores an unreadable or old-format flag, and never throws when storage is refused", async () => {
    local.set("kynotes-sign-out-pending", "1");
    expect(signOutPending()).toBeUndefined();
    local.set("kynotes-sign-out-pending", "{not json");
    expect(signOutPending()).toBeUndefined();
    const refuse = () => { throw new DOMException("refused", "SecurityError"); };
    vi.stubGlobal("localStorage", { getItem: refuse, setItem: refuse, removeItem: refuse });
    try {
      cookie("csrf-of-session-one");
      await expect(markSignOutPending(me)).resolves.toBeUndefined();
      expect(signOutPending()).toBeUndefined();
      expect(() => clearSignOutPending()).not.toThrow();
    } finally {
      vi.stubGlobal("localStorage", { getItem: (key: string) => local.get(key) ?? null, setItem: (key: string, value: string) => { local.set(key, value); }, removeItem: (key: string) => { local.delete(key); } });
    }
  });
});
