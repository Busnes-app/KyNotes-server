import { describe, expect, it, vi } from "vitest";
import { APIRequestError } from "./api";
import { base64, checkAttachment, decryptAttachment, decryptAttachmentMetadata, decryptObject, digestSha256Hex, fromBase64, encryptAttachment, encryptAttachmentMetadata, encryptNote, hkdfSha256, type KeyRef } from "./crypto";
import { attachmentStep, liveUploadRows, NOT_SAVED, noteConflictMessage, notSaved, queuedSaveStep, readyToSend, uploadOver, uploadRefusal, sealAttachment } from "./drain";
import { newContainerKey, WAITING_GENERATION, waitingKey, writeKey, type KeyFloor, type KeyedContainer, type Keyring } from "./keyring";
import type { PendingSave, PendingUpload } from "./storage";
import { generateIdentity } from "./teamKeys";

/** The v1 form older builds queued: nonce(12) ‖ AES-256-GCM(HKDF(key, containerID, label)), no AAD. */
async function sealV1(key: KeyRef, containerID: string, label: string, value: unknown) {
  const enc = new TextEncoder();
  const subkey = await crypto.subtle.importKey("raw", hkdfSha256(key, 32, enc.encode(containerID), enc.encode(label)).slice().buffer as ArrayBuffer, "AES-GCM", false, ["encrypt"]);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  return new Uint8Array([...nonce, ...new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, subkey, enc.encode(JSON.stringify(value))))]);
}

const cnt = `cnt_${"a".repeat(26)}`;
const waiting = waitingKey(generateIdentity());

/** The drain as main.tsx runs it: upload only what readyToSend returns. */
async function drain(item: PendingSave, container: KeyedContainer, floor: KeyFloor, ring: Keyring, upload: (save: PendingSave) => void) {
  const ready = await readyToSend(item, container, floor, writeKey(container, ring, floor), ring, waiting);
  if (ready) upload(ready);
  return ready;
}

describe("queued save drain", () => {
  it("never uploads a waiting edit while there is no write key; re-seals it when the key arrives", async () => {
    const note = { title: "draft", body: "made while keys were missing" };
    const draft: PendingSave = { id: "obj", containerID: cnt, version: 1, updatedAt: "t", keyGeneration: WAITING_GENERATION, owner: "usr_me", payload: await encryptNote(waiting, cnt, "obj", note) };
    const upload = vi.fn<(save: PendingSave) => void>();
    const floor: KeyFloor = { shared: 2, generation: 2 };
    for (const container of [{ id: cnt, keyGeneration: 1, sharedGeneration: 0 }, { id: cnt, keyGeneration: 2, sharedGeneration: 2 }])
      expect(await drain(draft, container, floor, new Map(), upload)).toBeUndefined();
    expect(upload).not.toHaveBeenCalled();
    const key = newContainerKey();
    const ready = await drain(draft, { id: cnt, keyGeneration: 2, sharedGeneration: 2 }, floor, new Map([[2, key]]), upload);
    expect(upload).toHaveBeenCalledOnce();
    expect(ready!.keyGeneration).toBe(2);
    expect(await decryptObject(key, cnt, "obj", ready!.payload, false)).toMatchObject(note);
    await expect(decryptObject(waiting, cnt, "obj", ready!.payload, false)).rejects.toThrow();
  });

  it("re-seals an entry from its own generation's key, and keeps one whose key this browser lacks", async () => {
    const k2 = newContainerKey(), k3 = newContainerKey();
    const container = { id: cnt, keyGeneration: 3, sharedGeneration: 2 };
    const floor: KeyFloor = { shared: 2, generation: 3 };
    const item: PendingSave = { id: "obj", containerID: cnt, version: 1, updatedAt: "t", keyGeneration: 2, owner: "usr_me", payload: await encryptNote(k2, cnt, "obj", { title: "mine", body: "queued at 2" }) };
    const upload = vi.fn<(save: PendingSave) => void>();
    const ready = await drain(item, container, floor, new Map([[2, k2], [3, k3]]), upload);
    expect(ready!.keyGeneration).toBe(3);
    expect(await decryptObject(k3, cnt, "obj", ready!.payload, false)).toMatchObject({ body: "queued at 2" });
    // Without generation 2's key nothing else is tried, the waiting key included: it stays queued.
    await expect(drain(item, container, floor, new Map([[3, k3]]), upload)).rejects.toThrow("no content key");
    // Below the first keyed generation there is no key at all.
    await expect(drain({ ...item, keyGeneration: 1 }, container, floor, new Map([[1, k2], [3, k3]]), upload)).rejects.toThrow("no content key");
    expect(upload).toHaveBeenCalledOnce();
  });

  it("re-seals this browser's own waiting pending upload", async () => {
    const key = newContainerKey();
    const ring = new Map([[2, key]]);
    const container = { id: cnt, keyGeneration: 2, sharedGeneration: 2 };
    const floor: KeyFloor = { shared: 2, generation: 2 };
    const file = { name: "a.png", type: "image/png", size: 2 };
    const job: PendingUpload = { uploadId: "upl", owner: "usr_me", containerID: cnt, objectID: "obj", objectVersion: 1, keyGeneration: WAITING_GENERATION, chunkBytes: 2, nextChunk: 0, payload: await encryptAttachment(waiting, cnt, "obj", new Uint8Array([1, 2])), metadataCiphertext: base64(await encryptAttachmentMetadata(waiting, cnt, "obj", file)), ...file };
    const step = await attachmentStep(job, container, floor, writeKey(container, ring, floor), ring, waiting);
    expect(step).toMatchObject({ kind: "reseal", file });
    if (step.kind === "reseal") expect(step.plaintext).toEqual(new Uint8Array([1, 2]));
    await expect(decryptAttachment(key, cnt, "obj", job.payload, true)).rejects.toThrow();
  });

  it("re-seals an older build's v1 entry and upload at the current generation as v2", async () => {
    const key = newContainerKey();
    const ring = new Map([[2, key]]);
    const container = { id: cnt, keyGeneration: 2, sharedGeneration: 2 };
    const floor: KeyFloor = { shared: 2, generation: 2 };
    const v2: PendingSave = { id: "obj", containerID: cnt, version: 1, updatedAt: "t", keyGeneration: 2, owner: "usr_me", payload: await encryptNote(key, cnt, "obj", { title: "new", body: "" }) };
    expect(await readyToSend(v2, container, floor, writeKey(container, ring, floor), ring)).toBe(v2);
    const v1 = { ...v2, payload: await sealV1(key, cnt, "kynotes/object/v1", { type: "page", title: "old", body: "" }) };
    const ready = await readyToSend(v1, container, floor, writeKey(container, ring, floor), ring);
    expect(ready).not.toBe(v1);
    await expect(decryptObject(key, cnt, "obj", ready!.payload, false)).resolves.toMatchObject({ title: "old" });
    const file = { name: "a", type: "t", size: 1 };
    const job: PendingUpload = { uploadId: "upl", owner: "usr_me", containerID: cnt, objectID: "obj", objectVersion: 1, keyGeneration: 2, chunkBytes: 2, nextChunk: 0, payload: await encryptAttachment(key, cnt, "obj", new Uint8Array([1])), metadataCiphertext: base64(await encryptAttachmentMetadata(key, cnt, "obj", file)), ...file };
    expect(await attachmentStep(job, container, floor, writeKey(container, ring, floor), ring)).toEqual({ kind: "send" });
    const old = { ...job, metadataCiphertext: base64(await sealV1(key, cnt, "kynotes/attachment-meta/v1", file)) };
    expect(await attachmentStep(old, container, floor, writeKey(container, ring, floor), ring)).toMatchObject({ kind: "reseal", file });
  });

  it("sends an entry as is only when it is sealed for the current write key; an unkeyed notebook has none and waits", () => {
    const ring = new Map([[1, newContainerKey()]]);
    const unkeyed = { id: cnt, keyGeneration: 1, sharedGeneration: 0 };
    expect(queuedSaveStep({}, 1, writeKey(unkeyed, ring, {}))).toBe("wait");
    expect(queuedSaveStep(undefined, 1, { key: ring.get(1)!, generation: 1 })).toBe("wait");
    expect(queuedSaveStep({}, 0, { key: ring.get(1)!, generation: 1 })).toBe("reseal");
    expect(queuedSaveStep({}, 1, { key: ring.get(1)!, generation: 1 })).toBe("send");
  });
});

describe("waiting edits", () => {
  it("a waiting edit survives a password change: it opens only with the identity's waiting key", async () => {
    const page = { title: "waiting", body: "edit" };
    const k2 = newContainerKey();
    const shared = { id: cnt, keyGeneration: 2, sharedGeneration: 2 };
    const before: PendingSave = { id: "obj", containerID: cnt, version: 1, updatedAt: "t", owner: "usr_me", keyGeneration: WAITING_GENERATION, payload: await encryptNote(waiting, cnt, "obj", page) };
    const ready = await readyToSend(before, shared, { shared: 2, generation: 2 }, { key: k2, generation: 2 }, new Map([[2, k2]]), waiting);
    expect(ready?.keyGeneration).toBe(2);
    await expect(decryptObject(k2, cnt, "obj", ready!.payload, false)).resolves.toMatchObject({ title: page.title });
    // Without the waiting key (another identity, or none) it stays queued, never re-sealed from a wrong key.
    await expect(readyToSend(before, shared, { shared: 2, generation: 2 }, { key: k2, generation: 2 }, new Map([[2, k2]]))).rejects.toThrow();
  });
});

describe("save failure messages", () => {
  it("never claims a local copy this browser could not keep", () => {
    expect(noteConflictMessage(false)).toMatch(/preserved locally/);
    expect(noteConflictMessage(true)).not.toMatch(/preserved|saved/i);
    expect(noteConflictMessage(true)).toMatch(/exists only in this tab.*copy or export it now/i);
    expect(() => notSaved()).toThrow(NOT_SAVED);
    expect(NOT_SAVED).toMatch(/^Not saved.*only in this tab/);
  });
});

describe("a failed upload", () => {
  it("keeps its row only while this browser keeps it or this tab sends it", () => {
    const rows = { kept: 1, sending: 2, elsewhere: 3 };
    expect(liveUploadRows(rows, [{ uploadId: "kept" } as PendingUpload], new Set(["sending"]))).toEqual({ kept: 1, sending: 2 });
    expect(liveUploadRows(rows, Object.keys(rows).map((uploadId) => ({ uploadId }) as PendingUpload), new Set())).toBe(rows);
  });
  const answer = (status: number, code?: string) => new APIRequestError("x", { error: { code } }, status);
  it("goes up anew only when the server has given it up", () => {
    for (const error of [answer(410, "gone"), answer(404, "not_found")]) expect(uploadOver(error)).toBe(true);
    for (const error of [new TypeError("Failed to fetch"), answer(401), answer(403, "forbidden"), answer(409), answer(413, "quota_exceeded"), answer(422), answer(503, "unavailable")]) expect(uploadOver(error)).toBe(false);
  });
  it("waits for Retry once refused for good, and goes on by itself after an outage, a pause or missing keys", () => {
    for (const error of [answer(400), answer(403, "forbidden"), answer(404), answer(410), answer(413, "payload_too_large"), answer(422, "digest_mismatch")]) expect(uploadRefusal(error)).toBeTruthy();
    expect(uploadRefusal(answer(413, "quota_exceeded"))).toMatch(/storage/);
    for (const error of [new TypeError("Failed to fetch"), new Error("keys"), answer(401, "unauthenticated"), answer(403, "org_not_active"), answer(403, "csrf_failed"), answer(409), answer(429), answer(500), answer(503, "unavailable")]) expect(uploadRefusal(error)).toBeUndefined();
  });
});

describe("an attachment's digest", () => {
  const write = { key: newContainerKey(), generation: 2 };
  const seal = (bytes: number[], file = { name: "a.png", type: "image/png", size: bytes.length }) => sealAttachment(write, cnt, "obj", new Uint8Array(bytes), file);
  const metaOf = (sealed: { metadataCiphertext: string }) => decryptAttachmentMetadata(write.key, cnt, "obj", fromBase64(sealed.metadataCiphertext), false);

  it("names the sealed bytes, so another attachment of the same page is refused", async () => {
    const [one, two] = [await seal([1]), await seal([2])];
    const metadata = await metaOf(one);
    expect(metadata).toEqual({ name: "a.png", type: "image/png", size: 1, ciphertextDigest: await digestSha256Hex(one.payload) });
    await expect(checkAttachment(metadata, one.payload)).resolves.toBeUndefined();
    await expect(checkAttachment(metadata, two.payload)).rejects.toThrow("another file");
  });

  it("is missing in older attachments, which stay readable, and is written anew when an upload is sealed again", async () => {
    await expect(checkAttachment({}, (await seal([1])).payload)).resolves.toBeUndefined();
    const again = await seal([1], await metaOf(await seal([1])));
    await expect(checkAttachment(await metaOf(again), again.payload)).resolves.toBeUndefined();
  });

  it("is checked before a downloaded file is opened, here and in the export", () => {
    const main = import.meta.glob<string>("./main.tsx", { query: "?raw", import: "default", eager: true })["./main.tsx"];
    // The third download only hashes what an older attachment holds (childPins).
    expect(main.match(/= await downloadAttachment\(/g)).toHaveLength(3);
    expect(main).toMatch(/await downloadAttachment\(attachment\.id\);\n\s*await checkAttachment\(attachment, encrypted\);/);
    expect(main).toMatch(/await downloadAttachment\(item\.id\);\n\s*await checkAttachment\(metadata, encrypted\);/);
  });
});

describe("pending upload provenance", () => {
  it("only the attach flow creates a pending upload, from a file the user picked", () => {
    const sources = import.meta.glob<string>(["./**/*.{ts,tsx}", "!./**/*.test.{ts,tsx}", "!./ky-ui/**"], { query: "?raw", import: "default", eager: true });
    const writers = Object.entries(sources).filter(([, text]) => /\bputUpload\(/.test(text)).map(([name]) => name);
    expect(writers.sort()).toEqual(["./main.tsx", "./storage.ts"]);
    const main = sources["./main.tsx"];
    // sealUpload stores what it just sealed; after that only the upload's ID and progress change.
    expect(main.match(/\bputUpload\([^;]*;/g)).toEqual(["putUpload(job);"]);
    expect(main.match(/\breplaceUpload\([^)]*\)/g)).toEqual(["replaceUpload(job, next)", "replaceUpload(job, { ...job, nextChunk })"]);
    expect(main).toMatch(/const next = \{ \.\.\.job, uploadId: upload\.uploadId, chunkBytes: upload\.chunkBytes, nextChunk: upload\.nextChunk \};\n\s*if \(!\(await replaceUpload\(job, next\)\)/);
    expect(main).toMatch(/const sealed = await sealAttachment\(write, container\.id, objectID, plaintext, file\);\n.*\n\s*const job = \{[^}]*\.\.\.sealed,/);
    // sealUpload's plaintext: the user's picked file, or a re-seal of this browser's own pending upload.
    const plaintexts = [...main.matchAll(/\bsealUpload\(\w+, [\w.]+, [\w.]+, ([^,]+?), /g)].map((match) => match[1]);
    expect(main.match(/\bsealUpload\(/g)).toHaveLength(plaintexts.length + 1); // + its definition
    expect(plaintexts.sort()).toEqual(["new Uint8Array(await file.arrayBuffer())", "plaintext"]);
    expect(main).toMatch(/resealUpload\(job, container, step\.plaintext, step\.file\)/);
  });
});
