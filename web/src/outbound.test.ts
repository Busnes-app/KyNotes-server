import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { decryptAttachment, decryptAttachmentMetadata, encryptAttachment, encryptAttachmentMetadata, fromBase64, base64, type KeyRef } from "./crypto";
import { attachmentStep, sealAttachment } from "./drain";
import { clearFloors, floorOf, raiseFloorIn } from "./floors";
import { keysAllowed, newContainerKey, WAITING_GENERATION, waitingKey, writeKey, type KeyState, type ReportedContainer } from "./keyring";
import { generateIdentity } from "./teamKeys";
import { confirmCheckCode, confirmTypedCheckCode, discardLinkKey, LINK_BUNDLE_BYTES, newLinkKey } from "./linking";
import { leavePageSession, openSession } from "./api";
import { collectLinkBundle, KeysWaitingError, SupersededError, sendCiphertext, sendComment, sendContainerName, sendEnvelopes, sendInvitation, sendLinkBundle, sendNextKey, sendObject, sendOwnCopies, sendUploadChunk, sendUploadFinal, sendUploadStart, setWriteKeySource } from "./outbound";
import type { PendingUpload } from "./storage";
import { PageGoneError } from "./whileThere";

const confirmed = vi.hoisted(() => ({ during: () => {} }));
vi.mock("./reauth", async (original) => ({ ...(await original<object>()), confirmSSOAction: async () => confirmed.during() }));

const cnt = `cnt_${"a".repeat(26)}`;
const waiting = waitingKey(generateIdentity());
const file = { name: "photo.png", type: "image/png", size: 4 };
const shared: ReportedContainer = { id: cnt, kind: "team", keyGeneration: 2, sharedGeneration: 2 };

// Everything that leaves with a container key, or sealed with one. A new wrapper goes in here ("outbound structure").
const row = { deviceId: "dev", keyGeneration: 2, alg: "a", envelope: "AA==" };
const sealed = { container: shared, generation: 2 };
const senders: Record<string, () => Promise<unknown>> = {
  saveObject: () => sendObject(sealed, "obj", new Uint8Array([1]), 1),
  updateContainer: () => sendContainerName(sealed, "AA==", 1),
  createComment: () => sendComment(sealed, "obj", "AA==", []),
  createUpload: () => sendUploadStart(sealed, 4, "00"),
  uploadChunk: () => sendUploadChunk(sealed, "upl", 0, new Uint8Array([1])),
  finalizeUpload: () => sendUploadFinal(sealed, "upl", "AA=="),
  putEnvelopes: () => sendEnvelopes(shared, [row]),
  putOwnEnvelopes: () => sendOwnCopies(shared, [row]),
  rotateKeys: () => sendNextKey(shared, [{ ...row, keyGeneration: 3 }]),
  inviteMember: () => sendInvitation(shared, "usr_x", "editor", [{ ...row, containerId: cnt }]),
};

describe("outbound ciphertext gate", () => {
  const ring = new Map<number, KeyRef>();
  let unregister = () => {};
  let stored = async (): Promise<KeyState> => ({ mark: 0, digests: {} });
  const fetches = vi.fn(async () => new Response(JSON.stringify({ receivedBytes: 4, nextChunk: 1 }), { status: 200 }));
  beforeEach(() => {
    clearFloors();
    ring.clear();
    fetches.mockClear();
    vi.stubGlobal("fetch", fetches);
    vi.stubGlobal("document", { cookie: "" });
    // main.tsx's writeKeyFor: the tab-wide floor and this tab's ring.
    stored = async () => ({ mark: 0, digests: {} });
    unregister = setWriteKeySource({
      writeKey: (container) => {
        const floor = floorOf(container.id);
        return floor && keysAllowed(container, floor) ? writeKey(container, ring, floor) : undefined;
      },
      stored: () => stored(),
    });
  });
  afterEach(() => { unregister(); vi.unstubAllGlobals(); });

  it("sends no chunk of a waiting pending upload, and re-seals it for the current key once that arrives", async () => {
    const plaintext = new Uint8Array([1, 2, 3, 4]);
    // Started while this browser had no key: sealed with the identity's waiting key.
    const job: PendingUpload = { uploadId: "upl", owner: "usr_me", containerID: cnt, objectID: "obj", objectVersion: 1, keyGeneration: WAITING_GENERATION, chunkBytes: 4, nextChunk: 0, payload: await encryptAttachment(waiting, cnt, "obj", plaintext), metadataCiphertext: base64(await encryptAttachmentMetadata(waiting, cnt, "obj", file)), ...file };
    raiseFloorIn(cnt, { shared: 2, generation: 2 });
    // Keys missing: the resume waits, and the gate refuses the stored chunk outright.
    expect((await attachmentStep(job, shared, floorOf(cnt), undefined, ring, waiting)).kind).toBe("wait");
    await expect(sendUploadChunk({ container: shared, generation: job.keyGeneration }, job.uploadId, 0, job.payload)).rejects.toThrow(KeysWaitingError);
    expect(fetches).not.toHaveBeenCalled();
    // The key arrives: the payload and metadata are re-sealed before any chunk is sent.
    const key = newContainerKey();
    ring.set(2, key);
    const write = writeKey(shared, ring, floorOf(cnt)!)!;
    const step = await attachmentStep(job, shared, floorOf(cnt), write, ring, waiting);
    expect(step.kind).toBe("reseal");
    if (step.kind !== "reseal") return;
    const resealed = await sealAttachment(write, cnt, "obj", step.plaintext, step.file);
    expect(resealed.keyGeneration).toBe(2);
    expect(await decryptAttachment(key, cnt, "obj", resealed.payload, false)).toEqual(plaintext);
    expect(await decryptAttachmentMetadata(key, cnt, "obj", fromBase64(resealed.metadataCiphertext), false)).toMatchObject(file);
    await expect(decryptAttachment(waiting, cnt, "obj", resealed.payload, true)).rejects.toThrow();
    // The old ciphertext still never passes; the re-sealed one does.
    await expect(sendUploadChunk({ container: shared, generation: WAITING_GENERATION }, job.uploadId, 0, job.payload)).rejects.toThrow(KeysWaitingError);
    await sendUploadChunk({ container: shared, generation: 2 }, "upl2", 0, resealed.payload);
    expect(fetches).toHaveBeenCalledOnce();
    expect((fetches.mock.calls[0] as unknown as [string, RequestInit])[1].body).toEqual(resealed.payload);
  });

  it("refuses a never-shared container (no login-key send), a stale container object, an unloaded floor, and any send with no workspace mounted", async () => {
    raiseFloorIn(cnt, { shared: 0, generation: 1 });
    const unshared: ReportedContainer = { id: cnt, kind: "team", keyGeneration: 1, sharedGeneration: 0 };
    await expect(sendCiphertext({ container: unshared, generation: 1 })).rejects.toThrow(KeysWaitingError);
    raiseFloorIn(cnt, { shared: 2, generation: 2 });
    await expect(sendCiphertext({ container: unshared, generation: 1 })).rejects.toThrow(KeysWaitingError);
    await expect(sendCiphertext({ container: { ...unshared, id: `cnt_${"b".repeat(26)}` }, generation: 1 })).rejects.toThrow(KeysWaitingError);
    unregister();
    ring.set(2, newContainerKey());
    await expect(sendCiphertext({ container: shared, generation: 2 })).rejects.toThrow(KeysWaitingError);
  });

  it("sends nothing with a key another tab has stored as retired, and what this tab holds decides where storage fails", async () => {
    ring.set(2, newContainerKey());
    raiseFloorIn(cnt, { shared: 1, generation: 2 });
    stored = async () => { throw new Error("no storage"); };
    await sendUploadChunk({ container: shared, generation: 2 }, "upl", 0, new Uint8Array([1]));
    expect(fetches).toHaveBeenCalledOnce();
    // No message has arrived: only storage knows.
    stored = async () => ({ mark: 2, digests: {}, retired: 2 });
    await expect(sendUploadChunk({ container: shared, generation: 2 }, "upl", 1, new Uint8Array([1]))).rejects.toThrow(KeysWaitingError);
    stored = async () => { throw new Error("no storage"); };
    await expect(sendUploadChunk({ container: shared, generation: 2 }, "upl", 1, new Uint8Array([1]))).rejects.toThrow(KeysWaitingError);
    expect(fetches).toHaveBeenCalledOnce();
  });

  const later = { shared: 1, generation: 3 }, retired = { shared: 1, generation: 2, retired: 2 };
  // What a person seals for themselves tells nobody a key: it has a rule of its own, below.
  describe.each(Object.entries(senders).filter(([name]) => name !== "putOwnEnvelopes"))("%s", (name, send) => {
    beforeEach(() => { ring.set(2, newContainerKey()); raiseFloorIn(cnt, { shared: 1, generation: 2 }); });
    // The next key is what a retired one waits for.
    const refused: Array<{ generation: number; retired?: number }> = name === "rotateKeys" ? [later] : [later, retired];

    it("leaves while the key is current, and not once this tab or only storage knows better, nor with no workspace mounted", async () => {
      await send();
      expect(fetches).toHaveBeenCalledOnce();
      for (const { generation, retired } of refused) {
        stored = async () => ({ mark: generation, digests: {}, retired });
        await expect(send()).rejects.toThrow(KeysWaitingError);
        stored = async () => ({ mark: 0, digests: {} });
        await expect(send(), "raised in this tab by then").rejects.toThrow(KeysWaitingError);
        clearFloors();
        raiseFloorIn(cnt, { shared: 1, generation, retired });
        await expect(send()).rejects.toThrow(KeysWaitingError);
        clearFloors();
        raiseFloorIn(cnt, { shared: 1, generation: 2 });
      }
      await send();
      expect(fetches).toHaveBeenCalledTimes(2);
      unregister();
      await expect(send()).rejects.toThrow(KeysWaitingError);
      expect(fetches).toHaveBeenCalledTimes(2);
    });

    it("asks again after a confirmation, and after the page's own session check", async () => {
      fetches.mockImplementationOnce(async () => new Response(JSON.stringify({ error: { code: "sso_step_up_required", challenge: "c" } }), { status: 403 }));
      confirmed.during = () => { raiseFloorIn(cnt, later); };
      await expect(send()).rejects.toThrow(KeysWaitingError);
      expect((fetches.mock.calls as unknown as [string, RequestInit][]).slice(1).map(([path, init]) => [init.method, path]), "only the confirmation is given back").toEqual([["DELETE", "/api/v1/auth/oidc/step-up/c"]]);
      clearFloors();
      raiseFloorIn(cnt, { shared: 1, generation: 2 });
      // A page whose server gave its session no mark reads the session before every write.
      const session = () => new Response(JSON.stringify({ user: { id: "usr_me" } }), { status: 200 });
      fetches.mockImplementationOnce(async () => session());
      await openSession();
      fetches.mockClear();
      fetches.mockImplementationOnce(async () => { raiseFloorIn(cnt, later); return session(); });
      await expect(send()).rejects.toThrow(KeysWaitingError);
      expect((fetches.mock.calls as unknown as [string][]).map(([path]) => path)).toEqual(["/api/v1/auth/session"]);
      fetches.mockImplementationOnce(async () => new Response(JSON.stringify({ sessionMark: "m" }), { status: 200 }));
      await openSession();
    });
  });
  it("sends many members' keys in requests the server takes, and stops where the person left", async () => {
    ring.set(2, newContainerKey());
    raiseFloorIn(cnt, { shared: 1, generation: 2 });
    const rows = Array.from({ length: 2001 }, (_, index) => ({ ...row, deviceId: `dev_${index}`, envelope: "A".repeat(6300) }));
    await sendEnvelopes(shared, rows);
    const bodies = (fetches.mock.calls as unknown as [string, RequestInit][]).map(([, init]) => String(init.body));
    expect(bodies.flatMap((body) => JSON.parse(body).envelopes)).toEqual(rows);
    for (const body of bodies) expect(body.length).toBeLessThan(8 << 20);
    fetches.mockClear();
    let asked = 0;
    await expect(sendEnvelopes(shared, rows, () => (asked += 1) > 1)).rejects.toThrow(SupersededError);
    expect(fetches).toHaveBeenCalledTimes(1);
  });
  it.each([
    ["sendEnvelopes", (left: () => boolean) => sendEnvelopes(shared, [row], left)],
    ["sendNextKey", (left: () => boolean) => sendNextKey(shared, [{ ...row, keyGeneration: 3 }], left)],
  ] as const)("%s sends no key once the person left the notebook, also while the confirmation was open", async (_name, send) => {
    ring.set(2, newContainerKey());
    raiseFloorIn(cnt, { shared: 1, generation: 2 });
    await expect(send(() => true)).rejects.toThrow(SupersededError);
    expect(fetches).not.toHaveBeenCalled();
    let left = false;
    fetches.mockImplementationOnce(async () => new Response(JSON.stringify({ error: { code: "sso_step_up_required", challenge: "c" } }), { status: 403 }));
    confirmed.during = () => { left = true; };
    await expect(send(() => left)).rejects.toThrow(SupersededError);
    expect((fetches.mock.calls as unknown as [string, RequestInit][]).slice(1).map(([path, init]) => [init.method, path])).toEqual([["DELETE", "/api/v1/auth/oidc/step-up/c"]]);
    confirmed.during = () => {};
  });
  it("a person's own copies leave at a retired generation too, and not once the person left, the page signs out or no workspace is mounted", async () => {
    raiseFloorIn(cnt, retired);
    await sendOwnCopies(shared, [row]);
    expect(fetches).toHaveBeenCalledOnce();
    expect((fetches.mock.calls[0] as unknown as [string, RequestInit])[0]).toBe(`/api/v1/containers/${cnt}/own-envelopes`);
    await expect(sendOwnCopies(shared, [row], () => true)).rejects.toThrow(SupersededError);
    unregister();
    await expect(sendOwnCopies(shared, [row])).rejects.toThrow(KeysWaitingError);
    expect(fetches).toHaveBeenCalledOnce();
  });
  const newSession = async () => { fetches.mockImplementationOnce(async () => new Response(JSON.stringify({ sessionMark: "m" }), { status: 200 })); await openSession(); fetches.mockClear(); };
  it("asks for no confirmation of what is no longer wanted, and gives nothing back once the page signs out", async () => {
    const asked = vi.fn();
    confirmed.during = asked;
    const required = (meanwhile: () => void) => fetches.mockImplementationOnce(async () => { meanwhile(); return new Response(JSON.stringify({ error: { code: "sso_step_up_required", challenge: "c" } }), { status: 403 }); });
    const givenBack = () => (fetches.mock.calls as unknown as [string, RequestInit][]).slice(1).map(([path, init]) => [init.method, path]);
    ring.set(2, newContainerKey());
    raiseFloorIn(cnt, { shared: 1, generation: 2 });
    let left = false;
    await newSession();
    required(() => { left = true; });
    await expect(sendEnvelopes(shared, [row], () => left)).rejects.toThrow(SupersededError);
    expect(givenBack()).toEqual([["DELETE", "/api/v1/auth/oidc/step-up/c"]]);
    // Without keys to ask the gate about, and with something sealed.
    for (const send of [() => sendInvitation(shared, "usr_x", "editor", []), () => sendObject(sealed, "obj", new Uint8Array([1]), 1)]) {
      await newSession();
      required(leavePageSession);
      await expect(send()).rejects.toThrow(PageGoneError);
      expect(givenBack()).toEqual([]);
    }
    expect(asked).not.toHaveBeenCalled();
    // Signing out while the confirmation is open ends it just the same.
    await newSession();
    required(() => {});
    confirmed.during = leavePageSession;
    await expect(sendInvitation(shared, "usr_x", "editor", [])).rejects.toThrow(PageGoneError);
    expect(givenBack()).toEqual([]);
    confirmed.during = () => {};
    await newSession();
  });

  it("raises no floor and sends nothing sealed once the page signs out, also while it reads what is stored", async () => {
    await newSession();
    ring.set(2, newContainerKey());
    raiseFloorIn(cnt, { shared: 1, generation: 2 });
    stored = async () => { leavePageSession(); return { mark: 2, digests: {}, retired: 1 }; };
    await expect(sendCiphertext(sealed)).rejects.toThrow(PageGoneError);
    await expect(sendObject(sealed, "obj", new Uint8Array([1]), 1)).rejects.toThrow(PageGoneError);
    expect(floorOf(cnt)?.retired).toBeUndefined();
    expect(fetches).not.toHaveBeenCalled();
    await newSession();
  });

  it("an invitation without keys needs none", async () => {
    raiseFloorIn(cnt, retired);
    await sendInvitation(shared, "usr_x", "editor", []);
    expect(fetches).toHaveBeenCalledOnce();
  });

  it("lets a link bundle leave only with that request's check-code confirmation", async () => {
    const id = `lnk_${"a".repeat(26)}`;
    const bundle = new Uint8Array(LINK_BUNDLE_BYTES);
    expect(() => sendLinkBundle({ requestID: id } as never, id, bundle)).toThrow(/check codes/);
    expect(() => sendLinkBundle(confirmTypedCheckCode(`lnk_${"b".repeat(26)}`, "123 456", "123456"), id, bundle)).toThrow(/check codes/);
    // A click-style confirmation, even for this request and code, is not the typed code.
    expect(() => sendLinkBundle(confirmCheckCode(id, "123 456"), id, bundle)).toThrow(/check codes/);
    expect(() => confirmTypedCheckCode(id, "123 456", "123 457")).toThrow(/not the code/);
    expect(fetches).not.toHaveBeenCalled();
    await sendLinkBundle(confirmTypedCheckCode(id, "123 456", "123456"), id, bundle);
    expect((fetches.mock.calls[0] as unknown as [string])[0]).toBe(`/api/v1/me/link-requests/${id}/approve`);
  });

  it("collects a link bundle only while this attempt's one-time key is held", async () => {
    const id = `lnk_${"a".repeat(26)}`;
    const key = newLinkKey();
    await collectLinkBundle(key, id);
    expect((fetches.mock.calls[0] as unknown as [string, RequestInit])[0]).toBe(`/api/v1/me/link-requests/${id}/collect`);
    discardLinkKey(key);
    // Collecting deletes the bundle; without the key it could never be opened.
    expect(() => collectLinkBundle(key, id)).toThrow(/ended/);
    expect(() => collectLinkBundle({ ...newLinkKey() }, id)).toThrow(/ended/);
    expect(fetches).toHaveBeenCalledOnce();
  });
});

describe("outbound structure", () => {
  const source = (path: string) => import.meta.glob<string>(["./**/*.{ts,tsx}", "!./**/*.test.{ts,tsx}", "!./ky-ui/**"], { query: "?raw", import: "default", eager: true })[path];
  const GATED = ["createComment", "createUpload", "finalizeUpload", "inviteMember", "putEnvelopes", "putOwnEnvelopes", "rotateKeys", "saveObject", "updateContainer", "uploadChunk"];

  it("only outbound.ts reaches the API functions that carry a key or something sealed with one", () => {
    const sources = import.meta.glob<string>(["./**/*.{ts,tsx}", "!./**/*.test.{ts,tsx}", "!./api.ts", "!./outbound.ts", "!./ky-ui/**"], { query: "?raw", import: "default", eager: true });
    expect(Object.keys(sources)).toContain("./main.tsx");
    const raw = new RegExp(`\\b(${[...GATED, "approveLinkRequest", "collectLinkRequest"].join("|")})\\b`);
    expect(Object.entries(sources).filter(([, text]) => raw.test(text)).map(([name]) => name)).toEqual([]);
    // Nor does anything else send by itself: the confirmation (reauth.ts) and the wasm download (pq.ts) carry no key.
    expect(Object.entries(sources).filter(([, text]) => /(?<![.\w])fetch\(|\b(?:XMLHttpRequest|sendBeacon|WebSocket)\b/.test(text)).map(([name]) => name).sort()).toEqual(["./pq.ts", "./reauth.ts"]);
    expect(Object.entries(sources).filter(([, text]) => /\b(?:request|actionFetch)\b[^;]*from "\.\/api"/.test(text)).map(([name]) => name).sort()).toEqual(["./backup.ts", "./staffAPI.ts"]);
  });

  it("every API function that writes a key or something sealed is known here, and takes the gate", () => {
    const functions = source("./api.ts").split(/^(?=export )/m).filter((text) => /^export (?:async )?(?:function|const) \w+/.test(text));
    const nameOf = (text: string) => /^export (?:async )?(?:function|const) (\w+)/.exec(text)![1];
    const carries = functions.filter((text) => /method: "(?:POST|PUT|PATCH)"/.test(text) && /ciphertext|envelope|keyGeneration|Uint8Array|digest/i.test(text.replace(/\/\*[^]*?\*\//g, "")));
    // A share link is sealed with a key of its own that only the link carries.
    expect(carries.map(nameOf).sort()).toEqual([...GATED, "createSealedShareLink"].sort());
    for (const text of carries) if (nameOf(text) !== "createSealedShareLink") {
      expect(text).toMatch(/^export (?:async )?(?:function|const) \w+(?: = )?\(gate: Gate, /);
      expect(text.match(/request</g)).toHaveLength(1);
      expect(text).toMatch(/\}, gate\);/);
    }
    expect(Object.keys(senders).sort()).toEqual(GATED);
  });

  it("never lets a failed local cache write stop an edit from being sent", () => {
    const main = import.meta.glob<string>("./main.tsx", { query: "?raw", import: "default", eager: true })["./main.tsx"];
    // A rejected cacheWrite is captured (cacheMiss) and reported; the send runs regardless.
    expect(main).not.toMatch(/await cacheWrite\(/);
    // Both page/object pre-send writes and post-commit settlements report local failure.
    expect(main.match(/await cacheMiss\(/g)).toHaveLength(4);
    // A conflict without a local copy says so; a failed queue write says the edit is not saved.
    expect(main).toContain("noteConflictMessage(uncached)");
    expect(main).not.toContain("preserved locally");
    expect(main.match(/await queueSave\(/g)?.length).toBe(main.match(/\)\.catch\(notSaved\)/g)?.length);
  });
});
