import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { decryptAttachment, decryptAttachmentMetadata, encryptAttachment, encryptAttachmentMetadata, fromBase64, base64, type KeyRef } from "./crypto";
import { attachmentStep, sealAttachment } from "./drain";
import { clearFloors, floorOf, raiseFloorIn } from "./floors";
import { keysAllowed, newContainerKey, WAITING_GENERATION, waitingKey, writeKey, type KeyState, type ReportedContainer } from "./keyring";
import { generateIdentity } from "./teamKeys";
import { confirmCheckCode, confirmTypedCheckCode, discardLinkKey, LINK_BUNDLE_BYTES, newLinkKey } from "./linking";
import { collectLinkBundle, KeysWaitingError, sendCiphertext, sendLinkBundle, sendUploadChunk, setWriteKeySource } from "./outbound";
import type { PendingUpload } from "./storage";

const cnt = `cnt_${"a".repeat(26)}`;
const waiting = waitingKey(generateIdentity());
const file = { name: "photo.png", type: "image/png", size: 4 };
const shared: ReportedContainer = { id: cnt, kind: "team", keyGeneration: 2, sharedGeneration: 2 };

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
    expect(await decryptAttachmentMetadata(key, cnt, "obj", fromBase64(resealed.metadataCiphertext), false)).toEqual(file);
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
  it("only outbound.ts reaches the ciphertext upload API functions", () => {
    const sources = import.meta.glob<string>(["./**/*.{ts,tsx}", "!./**/*.test.{ts,tsx}", "!./api.ts", "!./outbound.ts", "!./ky-ui/**"], { query: "?raw", import: "default", eager: true });
    expect(Object.keys(sources)).toContain("./main.tsx");
    const raw = /\b(saveObject|uploadChunk|finalizeUpload|createUpload|createComment|updateContainer|approveLinkRequest|collectLinkRequest)\b/;
    expect(Object.entries(sources).filter(([, text]) => raw.test(text)).map(([name]) => name)).toEqual([]);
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
