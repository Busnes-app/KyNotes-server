import { approveLinkRequest, collectLinkRequest, createComment, createUpload, finalizeUpload, inviteMember, pageSessionLeaving, putEnvelopes, putOwnEnvelopes, rotateKeys, saveObject, updateContainer, uploadChunk, type LinkState } from "./api";
import { base64, digestSha256Hex } from "./crypto";
import { queuedSaveStep } from "./drain";
import { floorOf, raiseFloorIn } from "./floors";
import { guardContainer, mergeFloor, provenFloor, type Envelope, type InvitationEnvelope, type KeyedContainer, type KeyFloor, type KeyState, type ReportedContainer, type WriteKey } from "./keyring";
import { isLiveLinkKey, isTypedCheckCodeConfirmation, type CheckCodeConfirmation } from "./linking";
import type { Identity } from "./teamKeys";
import { PageGoneError } from "./whileThere";

/** Ciphertext about to leave: the container it was sealed for and the generation it was sealed at. */
export type Sealed = { container: ReportedContainer; generation: number };

export class KeysWaitingError extends Error {
  constructor() {
    super("This notebook's keys changed or are not shared yet; the change stays on this device until they are.");
    this.name = "KeysWaitingError";
  }
}

/** The person has left what they agreed to share for (another notebook, a sign-out): nothing was sent. */
export class SupersededError extends Error {
  constructor() {
    super("Nothing was shared: another notebook was opened meanwhile.");
    this.name = "SupersededError";
  }
}

type WriteKeySource = { writeKey: (container: ReportedContainer) => WriteKey | undefined; stored: (containerID: string) => Promise<KeyState> };
/** The mounted workspace's writeKeyFor and stored key memory; none mounted, nothing is sent. */
let current: WriteKeySource | undefined;
export function setWriteKeySource(source: WriteKeySource): () => void {
  current = source;
  return () => { if (current === source) current = undefined; };
}

/** The floor as it is now: this tab's, raised to what another tab stored, also before its message arrives. Where storage can't be read, what this tab holds decides. Nothing is raised once the page signs out: the wipe has been. */
async function floorNow(containerID: string): Promise<KeyFloor | undefined> {
  const stored = await current?.stored(containerID).catch(() => undefined);
  const held = floorOf(containerID);
  if (!stored || pageSessionLeaving()) return held;
  const proven = provenFloor(stored), { shared, generation, retired } = mergeFloor(held, proven);
  if (shared === (held?.shared ?? 0) && generation === (held?.generation ?? 0) && retired === held?.retired) return held;
  return raiseFloorIn(containerID, proven);
}

/**
 * The one gate in front of everything that leaves with a container key, asked right before each request
 * (api.ts Gate). It throws KeysWaitingError and nothing is sent unless
 * - something sealed with the key (content, names, comments, uploads), and the key itself in an invitation,
 *   is at this tab's current write generation under the floor (queuedSaveStep "send");
 *   and the page isn't signing out (PageGoneError; an edit then stays sealed in this browser);
 * - envelopes for members (sendKeys) go to a server that isn't behind the floor, for a generation not retired;
 * - this person's own copies (sendOwnCopies) go while the page is still theirs: nobody else can open them.
 */
export async function sendCiphertext(sealed: Sealed): Promise<void> {
  const floor = await floorNow(sealed.container.id);
  if (pageSessionLeaving()) throw new PageGoneError();
  if (queuedSaveStep(floor, sealed.generation, current?.writeKey(sealed.container)) !== "send") throw new KeysWaitingError();
}
/**
 * generation: the newest one the envelopes make usable. superseded: whether the person's agreement still
 * stands; asked last, so also after an account confirmation that stayed open for minutes.
 */
async function sendKeys(container: KeyedContainer, generation: number, superseded: () => boolean): Promise<void> {
  const floor = await floorNow(container.id);
  if (superseded()) throw new SupersededError();
  if (!current || !floor || guardContainer(container, floor).rollback || generation <= (floor.retired ?? 0)) throw new KeysWaitingError();
}

// The only callers of these API functions (outbound.test.ts).
export const sendObject = async (sealed: Sealed, objectID: string, bytes: Uint8Array, baseVersion: number) =>
  saveObject(() => sendCiphertext(sealed), objectID, bytes, baseVersion, sealed.generation, `${objectID}:${baseVersion}:${sealed.generation}:${await digestSha256Hex(bytes)}`);
export const sendContainerName = (sealed: Sealed, metaCiphertext: string, baseVersion: number) =>
  updateContainer(() => sendCiphertext(sealed), sealed.container.id, metaCiphertext, baseVersion, sealed.generation);
export const sendComment = (sealed: Sealed, objectID: string, bodyCiphertext: string, mentions: string[]) =>
  createComment(() => sendCiphertext(sealed), objectID, bodyCiphertext, sealed.generation, mentions);
export const sendUploadStart = (sealed: Sealed, declaredBytes: number, expectedDigest: string) =>
  createUpload(() => sendCiphertext(sealed), sealed.container.id, declaredBytes, expectedDigest);
export const sendUploadChunk = (sealed: Sealed, uploadID: string, index: number, bytes: Uint8Array) =>
  uploadChunk(() => sendCiphertext(sealed), uploadID, index, bytes);
export const sendUploadFinal = (sealed: Sealed, uploadID: string, metadataCiphertext: string) =>
  finalizeUpload(() => sendCiphertext(sealed), uploadID, metadataCiphertext, sealed.generation);
/** An envelope is about 6.3 KB and the server takes 8 MiB at once. ponytail: a next key goes to everybody in one request, so a notebook has at most about 1,300 members. */
const ENVELOPE_BATCH = 1000;
/** Keys members are missing, older ones included: what was written with them stays readable. */
export async function sendEnvelopes(container: KeyedContainer, envelopes: Envelope[], superseded: () => boolean = () => false): Promise<void> {
  // Each stands by itself, so what one request cannot hold goes in the next; a pass that stops between two goes on at the next one.
  for (let from = 0; from < envelopes.length; from += ENVELOPE_BATCH)
    await putEnvelopes(() => sendKeys(container, container.keyGeneration, superseded), container.id, envelopes.slice(from, from + ENVELOPE_BATCH));
}
/**
 * Keys this browser accepted, sealed again by and for this same person. They tell nobody anything new, so a
 * retired generation doesn't hold them up: nobody may be left to share its key again.
 */
export const sendOwnCopies = (container: KeyedContainer, envelopes: Envelope[], superseded: () => boolean = () => false) =>
  putOwnEnvelopes(async () => {
    if (superseded()) throw new SupersededError();
    if (!current) throw new KeysWaitingError();
    if (pageSessionLeaving()) throw new PageGoneError();
  }, container.id, envelopes);
/** The container's first key, or the next one. */
export const sendNextKey = (container: KeyedContainer, envelopes: Envelope[], superseded: () => boolean = () => false) =>
  rotateKeys(() => sendKeys(container, container.keyGeneration + 1, superseded), container.id, container.keyGeneration, envelopes);
export const sendInvitation = (container: ReportedContainer, inviteeID: string, role: string, envelopes: InvitationEnvelope[]) =>
  inviteMember(async () => { for (const { keyGeneration } of envelopes) await sendCiphertext({ container, generation: keyGeneration }); }, container.id, inviteeID, role, envelopes);

/** A device-link bundle carries this account's identity key and no container key; it leaves only after the user typed the newcomer's check code for that request (confirmTypedCheckCode). */
export function sendLinkBundle(confirmation: CheckCodeConfirmation, requestID: string, bundle: Uint8Array): Promise<void> {
  if (!isTypedCheckCodeConfirmation(confirmation, requestID)) throw new Error("Compare the check codes on both screens first.");
  return approveLinkRequest(requestID, base64(bundle));
}

/** Collecting deletes an approved bundle: only an attempt still holding its one-time key may collect. */
export function collectLinkBundle(key: Identity, requestID: string): Promise<LinkState> {
  if (!isLiveLinkKey(key)) throw new Error("This link attempt ended. Start again on both browsers.");
  return collectLinkRequest(requestID);
}
