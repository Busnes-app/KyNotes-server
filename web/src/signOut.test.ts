import "fake-indexeddb/auto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clearAllDeviceKeys, clearDeviceKey, clearUpload, loadIdentityRecord, markFromKeyring, openVault, pendingSaves, pendingUploads, putUpload, queueSave, replaceQueuedSave, storeIdentityKey, type PendingUpload } from "./storage";
import { generateIdentity } from "./teamKeys";
import { clearSignOutPending, forgetSignedOut, KEY_WIPE_MS, keptAfter, keyKept, keysOwed, leaveSignedOut, markSignOutPending, NO_MARK, noteSignedOut, pendingSignOutStep, PUSH_CLEANUP_MS, rememberKeyKept, removed, settleOwedKeys, signOutQuestion, signOutsPending, STAYS_OUT_MS, staysSignedOut, WAITING_READ_MS, waitingChanges, within } from "./signOut";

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
    await queueSave(save("obj_6", me, { conflicted: true })); // waits for the person to choose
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
    // A read that never answers counts as unknown too, after WAITING_READ_MS and not before.
    vi.stubGlobal("indexedDB", { open: () => ({}) });
    vi.useFakeTimers();
    try {
      let count: number | "stalled" | undefined = "stalled";
      void waitingChanges(me).then((answer) => { count = answer; });
      await vi.advanceTimersByTimeAsync(WAITING_READ_MS - 1);
      expect(count).toBe("stalled");
      await vi.advanceTimersByTimeAsync(1);
      expect(count).toBeUndefined();
      expect(WAITING_READ_MS).toBeLessThanOrEqual(3000);
    } finally {
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
    expect(signOutQuestion(undefined)).toMatch(/^Some changes may not have been saved to the server yet\..*Sign out anyway\?$/);
  });

  it("asks only when something is waiting, in plain words", () => {
    expect(signOutQuestion(0)).toBeUndefined();
    expect(signOutQuestion(1)).toBe("1 change hasn’t been saved to the server yet. It stays encrypted in this browser and is sent the next time you sign in here. Sign out anyway?");
    expect(signOutQuestion(1, "unsent")).toBe("1 change hasn’t been saved to the server yet. It stays encrypted in this browser and is sent the next time you sign in here. Your encryption key stays in this browser too. Sign out anyway?");
    expect(signOutQuestion(undefined, "unsent")).toContain("Your encryption key stays in this browser too.");
    expect(signOutQuestion(0, "unsent")).toBe("Edits that were not sent are still in this browser. They stay here, and so does your encryption key. Sign out anyway?");
    expect(signOutQuestion(0, "only-copy")).toBe("This browser may hold the only copy of your encryption key, so it stays here. Sign out anyway?");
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

  it("is one cookie per waiting sign-out, named by its mark, __Host- and Secure on https, Strict, living no longer than the session", () => {
    browser("https:");
    expect(signOutsPending()).toEqual([]);
    markSignOutPending(markA, hard, now);
    expect(signOutsPending()).toEqual([markA]);
    expect(written).toEqual([`__Host-kynotes_sign_out_${markA}=1; Path=/; Max-Age=43200; SameSite=Strict; Secure`]);
    clearSignOutPending(markA);
    expect(signOutsPending()).toEqual([]);
    expect(written[1]).toBe(`__Host-kynotes_sign_out_${markA}=; Path=/; Max-Age=0; SameSite=Strict; Secure`);
    // A neighbouring subdomain can set the bare name for the parent domain: on https it is not ours.
    jar.set(`kynotes_sign_out_${markB}`, "1");
    expect(signOutsPending()).toEqual([]);
    browser("http:"); // the dev server: the other cookies aren't Secure there either, and __Host- needs Secure
    markSignOutPending(markA, hard, now);
    expect(written).toEqual([`kynotes_sign_out_${markA}=1; Path=/; Max-Age=43200; SameSite=Strict`]);
    expect(signOutsPending()).toEqual([markA]);
    jar.set(`__Host-kynotes_sign_out_${markB}`, "1");
    expect(signOutsPending()).toEqual([markA]);
  });

  it("keeps two tabs' sign-outs apart, whatever order their writes come in", () => {
    browser("https:"); // one cookie jar, shared by every tab
    markSignOutPending(markA, hard, now); // tab A signs out session A
    markSignOutPending(markB, hard, now); // tab B, now signed in as B, signs that out too
    expect(signOutsPending()).toEqual([markA, markB]);
    clearSignOutPending(markA); // A's late answer drops only A's flag
    expect(signOutsPending()).toEqual([markB]);
    markSignOutPending(markA, hard, now); // and a late write of A's never replaces B's
    expect(signOutsPending()).toEqual([markB, markA]);
    clearSignOutPending(markB);
    expect(signOutsPending()).toEqual([markA]);
    markSignOutPending(markB, hard, now);
    clearSignOutPending(); // a deliberate sign-in replaced every session they named
    expect(signOutsPending()).toEqual([]);
  });

  it("sets nothing without a live session, and ignores a name that is not a mark", () => {
    browser("https:");
    markSignOutPending("", "", now);
    markSignOutPending("", "2026-12-22T09:00:00Z", now);
    markSignOutPending(markA, "2026-12-22T09:00:00Z", now); // the session already expired
    markSignOutPending(markA, "", now);
    markSignOutPending("not-a-mark; Domain=evil", hard, now);
    expect(written).toEqual([]);
    jar.set("__Host-kynotes_sign_out_usr_0123456789abcdefghjkmnpqrs", "1");
    jar.set("__Host-kynotes_sign_out", markA);
    expect(signOutsPending()).toEqual([]);
  });

  it("keeps a sign-out whose page had no mark under one fixed name", () => {
    browser("https:");
    markSignOutPending("", hard, now); // an older server gave no mark
    expect(written).toEqual(["__Host-kynotes_sign_out_none=1; Path=/; Max-Age=43200; SameSite=Strict; Secure"]);
    expect(signOutsPending()).toEqual([NO_MARK]);
    markSignOutPending(markA, hard, now);
    clearSignOutPending(markA); // another sign-out's end leaves it
    expect(signOutsPending()).toEqual([NO_MARK]);
    clearSignOutPending("");
    expect(signOutsPending()).toEqual([]);
    markSignOutPending("", hard, now);
    clearSignOutPending(); // a deliberate sign-in
    expect(signOutsPending()).toEqual([]);
  });

  it("only keeps the notes closed for a sign-out without a mark: it ends and opens no session by itself", () => {
    for (const user of [{ id: me }, { id: other }]) {
      expect(pendingSignOutStep([NO_MARK], { user })).toBe("closed");
      expect(pendingSignOutStep([NO_MARK], { user, sessionMark: markA })).toBe("closed");
    }
    expect(pendingSignOutStep([NO_MARK], "no-answer")).toBe("closed");
    expect(pendingSignOutStep([NO_MARK], "signed-out")).toBe("signed-out");
    // Beside a marked sign-out: that one still finishes its own session, and any other stays closed.
    expect(pendingSignOutStep([NO_MARK, markA], { user: { id: me }, sessionMark: markA })).toBe("finish");
    expect(pendingSignOutStep([NO_MARK, markA], { user: { id: me }, sessionMark: markB })).toBe("closed");
    expect(pendingSignOutStep([NO_MARK, markA], { user: { id: me } })).toBe("closed");
  });

  it("finishes only a session a flag was set for, by the server's mark, never by the account", () => {
    expect(pendingSignOutStep([markA], { user: { id: me }, sessionMark: markA })).toBe("finish");
    // Two tabs signing out two sessions: whichever the browser holds now finishes.
    expect(pendingSignOutStep([markA, markB], { user: { id: me }, sessionMark: markA })).toBe("finish");
    expect(pendingSignOutStep([markA, markB], { user: { id: other }, sessionMark: markB })).toBe("finish");
    // A later sign-in, by the same person or someone else, opens.
    expect(pendingSignOutStep([markA], { user: { id: me }, sessionMark: markB })).toBe("open");
    expect(pendingSignOutStep([markA], { user: { id: other }, sessionMark: markB })).toBe("open");
    expect(pendingSignOutStep([markA], "signed-out")).toBe("signed-out");
    // Which session this is can't be told: stay closed, with Try again.
    expect(pendingSignOutStep([markA], "no-answer")).toBe("closed");
    expect(pendingSignOutStep([markA], { user: { id: me } })).toBe("closed");
    expect(pendingSignOutStep([markA], { user: { id: me }, sessionMark: "" })).toBe("closed");
    expect(pendingSignOutStep([markA], { sessionMark: markA })).toBe("closed");
    expect(pendingSignOutStep([markA], {})).toBe("closed");
  });

  it("loads a fresh page once the key wipe is done, waiting at most KEY_WIPE_MS, and never asks it in the address to wipe", async () => {
    vi.useFakeTimers();
    try {
      const went: string[] = [];
      await leaveSignedOut(Promise.resolve(), (url) => went.push(url), "/");
      expect(went).toEqual(["/?signedOut"]);
      const stalled = leaveSignedOut(new Promise(() => undefined), (url) => went.push(url), "/notes");
      await vi.advanceTimersByTimeAsync(KEY_WIPE_MS - 1);
      expect(went).toHaveLength(1);
      await vi.advanceTimersByTimeAsync(1);
      await stalled;
      // Anyone can send an address, so it never carries the wipe: the fresh page's 401 wipes again (main.tsx).
      expect(went).toEqual(["/?signedOut", "/notes?signedOut"]);
      await leaveSignedOut(Promise.reject(new Error("idb")), (url) => went.push(url), "/");
      expect(went[2]).toBe("/?signedOut");
    } finally {
      vi.useRealTimers();
    }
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

describe("Forget this device's key removal", () => {
  it("is done only when the deletion finished: a rejection or a deletion still waiting is not", async () => {
    let calls = 0;
    const flaky = () => (++calls === 1 ? Promise.reject(new Error("idb")) : clearDeviceKey("alice"));
    expect(await removed(flaky)).toBe(false); // the first attempt fails: not done
    expect(await removed(flaky)).toBe(true); // Try again works (storage.test.ts: the deletion itself)
    vi.useFakeTimers();
    try {
      let answer: boolean | undefined;
      const blocked = removed(() => new Promise<void>(() => undefined)).then((ok) => { answer = ok; });
      await vi.advanceTimersByTimeAsync(KEY_WIPE_MS - 1);
      expect(answer).toBeUndefined();
      await vi.advanceTimersByTimeAsync(1);
      await blocked;
      expect(answer).toBe(false); // blocked past KEY_WIPE_MS: a failure, never "signed out"
    } finally {
      vi.useRealTimers();
    }
  });

  it("remembers a sign-out on purpose until the click on Sign in, at most fifteen minutes", () => {
    const store = new Map<string, string>();
    vi.stubGlobal("localStorage", { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) });
    try {
      const at = Date.parse("2026-10-07T00:00:00Z");
      expect(staysSignedOut(at)).toBe(false);
      noteSignedOut(at);
      for (const [later, stays] of [[0, true], [STAYS_OUT_MS - 1, true], [STAYS_OUT_MS, false], [-STAYS_OUT_MS, false]] as const) expect(staysSignedOut(at + later), String(later)).toBe(stays);
      forgetSignedOut();
      expect(staysSignedOut(at)).toBe(false);
      store.set("kynotes-signed-out-at", "soon");
      expect(staysSignedOut(at)).toBe(false);
      vi.stubGlobal("localStorage", { getItem: () => { throw new Error("blocked"); }, setItem: () => { throw new Error("blocked"); }, removeItem: () => { throw new Error("blocked"); } });
      noteSignedOut(at);
      forgetSignedOut();
      expect(staysSignedOut(at)).toBe(false);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("remembers a key left in this browser for the signed-out page, and forgets it on request", () => {
    const store = new Map<string, string>();
    vi.stubGlobal("sessionStorage", { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v), removeItem: (k: string) => void store.delete(k) });
    try {
      expect(keyKept()).toBeNull();
      rememberKeyKept({ kind: "device", username: "alice" });
      expect(keyKept()).toEqual({ kind: "device", username: "alice" });
      for (const kept of [{ kind: "identity", username: "alice", userID: me }, { kind: "stays", why: "unsent" }, { kind: "stays", why: "only-copy" }, { kind: "hosted", why: "unsent" }] as const) {
        rememberKeyKept(kept);
        expect(keyKept()).toEqual(kept);
      }
      rememberKeyKept({ kind: "hosted" });
      expect(keyKept()).toEqual({ kind: "hosted" });
      rememberKeyKept(null);
      expect(keyKept()).toBeNull();
      for (const malformed of [{ kind: "device" }, { kind: "hosted", why: "x" }, { kind: "stays" }]) { // nothing is claimed
        store.set("kynotes-key-kept", JSON.stringify(malformed));
        expect(keyKept()).toBeNull();
      }
    } finally {
      vi.unstubAllGlobals();
    }
    vi.stubGlobal("sessionStorage", { getItem: () => { throw new Error("blocked"); }, setItem: () => { throw new Error("blocked"); }, removeItem: () => { throw new Error("blocked"); } });
    try {
      rememberKeyKept({ kind: "hosted" }); // storage blocked: no throw, and nothing read back
      expect(keyKept()).toBeNull();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("what is left to say about a key", () => {
  it("carries on why one stays through a wipe that failed, until a sign-in", () => {
    const failed = keptAfter(false, "unsent", null);
    expect(failed).toEqual({ kind: "hosted", why: "unsent" });
    expect(keptAfter(false, "removed", failed)).toEqual(failed); // nothing owed any more, still not wiped
    expect(keptAfter(true, "removed", failed)).toEqual({ kind: "stays", why: "unsent" });
    expect(keptAfter(true, "removed", { kind: "stays", why: "unsent" })).toEqual({ kind: "stays", why: "unsent" });
    expect(keptAfter(true, "only-copy", failed)).toEqual({ kind: "stays", why: "only-copy" });
  });
  it("says a key is still here until both went, and leaves one of this tab's own sign-out to its Try again", () => {
    expect(keptAfter(true, "removed", null)).toBeNull();
    expect(keptAfter(true, "removed", { kind: "hosted" })).toBeNull();
    for (const [wiped, fate] of [[false, "removed"], [true, undefined], [false, undefined]] as const) expect(keptAfter(wiped, fate, null)).toEqual({ kind: "hosted" });
    const own = { kind: "identity", username: "me", userID: me } as const;
    expect([keptAfter(true, "removed", own), keptAfter(false, "unsent", own)]).toEqual([own, own]);
  });
});

describe("a key the server said is to go", () => {
  const markA = "a".repeat(32), markB = "b".repeat(32), key = "kynotes-keys-owed";
  let kept: Map<string, string>;
  beforeEach(async () => {
    kept = new Map();
    vi.stubGlobal("localStorage", { getItem: (name: string) => kept.get(name) ?? null, setItem: (name: string, value: string) => { kept.set(name, value); }, removeItem: (name: string) => { kept.delete(name); } });
    await clearAllDeviceKeys();
    await openVault("me");
    const mine = { ...generateIdentity(), deviceId: `dev_${"c".repeat(26)}` }, keyring = { ended: () => false, mark: markA };
    await storeIdentityKey("me", me, mine, null, keyring);
    await markFromKeyring("me", me, mine.publicKey, keyring);
  });
  afterEach(() => { vi.unstubAllGlobals(); });
  const here = async () => (await loadIdentityRecord("me", me)) !== undefined;

  it("goes, and nothing is owed after it", async () => {
    expect(await settleOwedKeys()).toBe("removed"); // nothing owed: nothing touched
    expect(await settleOwedKeys(markB)).toBe("removed");
    expect(await here()).toBe(true);
    expect(await settleOwedKeys(markA)).toBe("removed");
    expect([await here(), keysOwed(), kept.size]).toEqual([false, [], 0]);
  });

  it("is owed until a removal finished, also after a reload", async () => {
    const works = indexedDB;
    for (const broken of [{ open: () => { throw new Error("storage disabled"); } }, { open: () => ({}) }]) {
      vi.stubGlobal("indexedDB", broken);
      expect(await settleOwedKeys(markA, 20)).toBeUndefined();
      expect(keysOwed()).toEqual([markA]); // the server says it once
      vi.stubGlobal("indexedDB", works);
    }
    expect(await here()).toBe(true);
    expect(await settleOwedKeys()).toBe("removed");
    expect([await here(), keysOwed()]).toEqual([false, []]);
  });

  it("says why one stays, and asks no more", async () => {
    await queueSave(save("obj_1", me));
    expect(await settleOwedKeys(markA)).toBe("unsent");
    expect([await here(), keysOwed()]).toEqual([true, []]);
    for (const entry of await pendingSaves()) await replaceQueuedSave(entry);
  });

  it("believes no mark it did not write, and works where localStorage does not", async () => {
    for (const bad of ["{", "1", JSON.stringify(["x", 3, null])]) {
      kept.set(key, bad);
      expect(keysOwed()).toEqual([]);
    }
    expect(await settleOwedKeys("x")).toBe("removed");
    expect(await here()).toBe(true);
    const blocked = () => { throw new Error("blocked"); };
    vi.stubGlobal("localStorage", { getItem: blocked, setItem: blocked, removeItem: blocked });
    expect(await settleOwedKeys(markA)).toBe("removed");
    expect(await here()).toBe(false);
  });
});
