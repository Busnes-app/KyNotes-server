import "fake-indexeddb/auto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clearUpload, pendingSaves, pendingUploads, putUpload, queueSave, replaceQueuedSave, type PendingUpload } from "./storage";
import { clearSignOutPending, markSignOutPending, pendingSignOutStep, PUSH_CLEANUP_MS, signOutPending, signOutQuestion, waitingChanges, within } from "./signOut";

const me = "usr_0123456789abcdefghjkmnpqrs";
const other = "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz";
const save = (id: string, owner: string, extra = {}) => ({ id, containerID: "cnt_1", version: 3, payload: new Uint8Array([1]), updatedAt: "2026-10-07T00:00:00Z", keyGeneration: 0, owner, ...extra });
const upload = (uploadId: string, owner: string): PendingUpload => ({ uploadId, owner, containerID: "cnt_1", objectID: "obj_1", objectVersion: 1, keyGeneration: 2, chunkBytes: 1, nextChunk: 0, payload: new Uint8Array([1]), metadataCiphertext: "AA==", name: "a.pdf", type: "application/pdf", size: 1 });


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
  const markA = "0123456789abcdef0123456789abcdef";
  const markB = "fedcba9876543210fedcba9876543210";
  const now = Date.parse("2026-12-22T10:00:00Z");
  const hard = "2026-12-22T22:00:00Z";
  // A browser cookie jar: what each write set, and what the page reads back.
  let jar: Map<string, string>;
  let written: string[];
  const browser = (protocol: string) => {
    jar = new Map([["csrf_token", "t"]]);
    written = [];
    vi.stubGlobal("location", { protocol });
    vi.stubGlobal("document", {
      get cookie() { return [...jar].map(([k, v]) => `${k}=${v}`).join("; "); },
      set cookie(value: string) {
        written.push(value);
        const [pair] = value.split("; ");
        const [name, val] = [pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1)];
        if (/Max-Age=0(;|$)/.test(value)) jar.delete(name); else jar.set(name, val);
      },
    });
  };
  afterEach(() => vi.unstubAllGlobals());

  it("is a cookie holding only the session's mark, Strict, Secure on https, living no longer than the session", () => {
    browser("https:");
    expect(signOutPending()).toBe("");
    markSignOutPending(markA, hard, now);
    expect(signOutPending()).toBe(markA);
    expect(written).toEqual([`kynotes_sign_out=${markA}; Path=/; Max-Age=43200; SameSite=Strict; Secure`]);
    clearSignOutPending();
    expect(signOutPending()).toBe("");
    expect(written[1]).toBe("kynotes_sign_out=; Path=/; Max-Age=0; SameSite=Strict; Secure");
    browser("http:"); // the dev server: the other cookies aren't Secure there either
    markSignOutPending(markA, hard, now);
    expect(written).toEqual([`kynotes_sign_out=${markA}; Path=/; Max-Age=43200; SameSite=Strict`]);
  });

  it("sets nothing without a mark or a live session, and ignores a value that is not a mark", () => {
    browser("https:");
    markSignOutPending("", hard, now); // an older server gave no mark
    markSignOutPending(markA, "2026-12-22T09:00:00Z", now); // the session already expired
    markSignOutPending(markA, "", now);
    markSignOutPending("not-a-mark; Domain=evil", hard, now);
    expect(written).toEqual([]);
    jar.set("kynotes_sign_out", "usr_0123456789abcdefghjkmnpqrs");
    expect(signOutPending()).toBe("");
  });

  it("finishes only the session it was set for, by the server's mark, never by the account", () => {
    expect(pendingSignOutStep(markA, { user: { id: me }, sessionMark: markA })).toBe("finish");
    // A later sign-in, by the same person or someone else, opens.
    expect(pendingSignOutStep(markA, { user: { id: me }, sessionMark: markB })).toBe("open");
    expect(pendingSignOutStep(markA, { user: { id: other }, sessionMark: markB })).toBe("open");
    expect(pendingSignOutStep(markA, "signed-out")).toBe("signed-out");
    // Which session this is can't be told: stay closed, with Try again.
    expect(pendingSignOutStep(markA, "no-answer")).toBe("closed");
    expect(pendingSignOutStep(markA, { user: { id: me } })).toBe("closed");
    expect(pendingSignOutStep(markA, { user: { id: me }, sessionMark: "" })).toBe("closed");
    expect(pendingSignOutStep(markA, { sessionMark: markA })).toBe("closed");
    expect(pendingSignOutStep(markA, {})).toBe("closed");
  });

  it("never lets a slow push clean-up hold the sign-out", async () => {
    vi.useFakeTimers();
    try {
      let settled = false;
      const done = within(new Promise<void>(() => undefined), PUSH_CLEANUP_MS).then(() => { settled = true; });
      await vi.advanceTimersByTimeAsync(PUSH_CLEANUP_MS - 1);
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await done;
      expect(settled).toBe(true);
      await expect(within(Promise.reject(new Error("push")), PUSH_CLEANUP_MS)).resolves.toBeUndefined();
      await expect(within(Promise.resolve(7), PUSH_CLEANUP_MS)).resolves.toBe(7);
    } finally {
      vi.useRealTimers();
    }
  });
});
