import { approveLinkRequest, collectLinkRequest, createComment, createUpload, finalizeUpload, saveObject, updateContainer, uploadChunk, type LinkState } from "./api";
import { base64, digestSha256Hex } from "./crypto";
import { queuedSaveStep } from "./drain";
import { floorOf, raiseFloorIn } from "./floors";
import { provenFloor, type KeyState, type ReportedContainer, type WriteKey } from "./keyring";
import { isLiveLinkKey, isTypedCheckCodeConfirmation, type CheckCodeConfirmation } from "./linking";
import type { Identity } from "./teamKeys";

/** Ciphertext about to leave: the container it was sealed for and the generation it was sealed at. */
export type Sealed = { container: ReportedContainer; generation: number };

export class KeysWaitingError extends Error {
  constructor() {
    super("This notebook's keys changed or are not shared yet; the change stays on this device until they are.");
    this.name = "KeysWaitingError";
  }
}

type WriteKeySource = { writeKey: (container: ReportedContainer) => WriteKey | undefined; stored: (containerID: string) => Promise<KeyState> };
/** The mounted workspace's writeKeyFor and stored key memory; none mounted, nothing is sent. */
let current: WriteKeySource | undefined;
export function setWriteKeySource(source: WriteKeySource): () => void {
  current = source;
  return () => { if (current === source) current = undefined; };
}

/**
 * The one gate in front of every ciphertext upload: right before the
 * request, the sealing generation must be this tab's current write generation under the tab-wide
 * floor (queuedSaveStep "send"). Otherwise it throws KeysWaitingError and nothing is sent. What another
 * tab has stored as retired counts too, also before its message arrives; where storage can't be read, what
 * this tab holds decides.
 */
export async function sendCiphertext(sealed: Sealed): Promise<void> {
  const stored = await current?.stored(sealed.container.id).catch(() => undefined);
  if (stored && (stored.retired ?? 0) > (floorOf(sealed.container.id)?.retired ?? 0)) raiseFloorIn(sealed.container.id, provenFloor(stored));
  const write = current?.writeKey(sealed.container);
  if (queuedSaveStep(floorOf(sealed.container.id), sealed.generation, write) !== "send") throw new KeysWaitingError();
}

// main.tsx reaches these API calls only through the wrappers below (outbound.test.ts).
export const sendObject = async (sealed: Sealed, objectID: string, bytes: Uint8Array, baseVersion: number) => {
  const idempotencyKey = `${objectID}:${baseVersion}:${sealed.generation}:${await digestSha256Hex(bytes)}`;
  await sendCiphertext(sealed);
  return saveObject(objectID, bytes, baseVersion, sealed.generation, idempotencyKey);
};
export const sendContainerName = async (sealed: Sealed, metaCiphertext: string, baseVersion: number) => {
  await sendCiphertext(sealed);
  return updateContainer(sealed.container.id, metaCiphertext, baseVersion, sealed.generation);
};
export const sendComment = async (sealed: Sealed, objectID: string, bodyCiphertext: string, mentions: string[]) => {
  await sendCiphertext(sealed);
  return createComment(objectID, bodyCiphertext, sealed.generation, mentions);
};
export const sendUploadStart = async (sealed: Sealed, declaredBytes: number, expectedDigest: string) => {
  await sendCiphertext(sealed);
  return createUpload(sealed.container.id, declaredBytes, expectedDigest);
};
export const sendUploadChunk = async (sealed: Sealed, uploadID: string, index: number, bytes: Uint8Array) => {
  await sendCiphertext(sealed);
  return uploadChunk(uploadID, index, bytes);
};
export const sendUploadFinal = async (sealed: Sealed, uploadID: string, metadataCiphertext: string) => {
  await sendCiphertext(sealed);
  return finalizeUpload(uploadID, metadataCiphertext, sealed.generation);
};

/** A device-link bundle leaves only after the user typed the newcomer's check code for that request (confirmTypedCheckCode). */
export function sendLinkBundle(confirmation: CheckCodeConfirmation, requestID: string, bundle: Uint8Array): Promise<void> {
  if (!isTypedCheckCodeConfirmation(confirmation, requestID)) throw new Error("Compare the check codes on both screens first.");
  return approveLinkRequest(requestID, base64(bundle));
}

/** Collecting deletes an approved bundle: only an attempt still holding its one-time key may collect. */
export function collectLinkBundle(key: Identity, requestID: string): Promise<LinkState> {
  if (!isLiveLinkKey(key)) throw new Error("This link attempt ended. Start again on both browsers.");
  return collectLinkRequest(requestID);
}
