import { isPQPublic } from "./pqIdentity";
import { bytesToHex, randomBytes } from "@noble/ciphers/utils.js";
import { asContentKey, base64, fromBase64, hkdfSha256, sha256, type KeyRef } from "./crypto";
import type { HeldIdentity, PublicIdentity } from "./identity";
import { FingerprintChangedError, publicKeyBytes, sameKey, type PinChange, type Pins } from "./pins";
import { ENVELOPE_ALG, AUTH_ENVELOPE_ALG, envelopeSender, LEGACY_ENVELOPE_ALG, readSenderNote, unwrapEnvelope, wrapEnvelope, type Identity } from "./teamKeys";

/**
 * An envelope as written, and as read back from GET /containers/{id}/envelopes (every recipient's row for a session).
 * senderNote, on this person's own rows only: what a browser of theirs signed about its sender (signSenderNote).
 */
export type Envelope = { deviceId: string; keyGeneration: number; alg: string; envelope: string; senderNote?: string };
/** An envelope sent with an invitation; the web client seals only for the team invited to (never a teamId-claimed child). */
export type InvitationEnvelope = Envelope & { containerId: string };
/** The fields of a container that decide its keys. */
export type KeyedContainer = { id: string; keyGeneration: number; sharedGeneration: number };
/** Container keys this browser unwrapped, by generation. */
export type Keyring = ReadonlyMap<number, KeyRef>;
export type WriteKey = { key: KeyRef; generation: number };
/** keyResetAt: shown to owners and admins only, the member's last own key reset (it retires the notebook's key). */
/** keyResetAt: shown to owners and admins only, the member's last own key reset (it retires the notebook's key).
 * approved is false only for a member a server administrator added that no steward approved yet; api.ts sets it, failing closed.
 * Until then the server holds it as a viewer, and pendingRole is the role approval grants. */
export type Member = { userId: string; username: string; role: string; keyResetAt?: string; approved?: boolean; pendingRole?: string };
/** A member and its identity, when it has one the server shows us. */
export type MemberKey = Member & { identity?: Pick<PublicIdentity, "deviceId" | "publicKey"> };

/** This browser's identity and the user it belongs to. */
export type Me = HeldIdentity & { userId: string };
/**
 * Keys opened, pins to persist (only first-contact additions), key holders to surface
 * (fresh: pinned now; changed: refused), generations whose envelope disagreed with a key
 * already accepted, and this device's new high-water mark to persist (storeKeyMark).
 * senders: the public key each envelope from a holder of this notebook was opened with, for the notes about them.
 */
export type OpenedKeyring = { ring: Keyring; pins: Pins; fresh: MemberKey[]; changed: PinChange[]; conflicts: number[]; known: KeyState; senders: ReadonlyMap<Envelope, Uint8Array> };
/**
 * What this device remembers per container: the highest generation it accepted from itself or a
 * current steward, the SHA-256 (hex) of every key it accepted (a different key for a known
 * generation is refused even after a reload), and objects: 2 once it saw the content
 * migration marker (v1 refused from then on). retired: the mark at the time the server last reported a
 * higher generation (retiredBy); no new content, no invitation and no first key is sealed with it or an older one, whatever
 * is reported later. What was written with them stays readable, so a steward still wraps them for current members.
 * All of it only rises. The generation a server merely reports is never kept: one that is too high would
 * close the notebook for good, while a retired one of our own only costs the notebook a new key (planSweep).
 * holders: the user IDs whose keys this device accepted for this notebook. A pin says which key a person has, for
 * all notebooks alike; only this list says whose word counts in this one. undefined in memory from before it.
 */
export type KeyState = { mark: number; digests: Record<number, string>; objects?: 2; retired?: number; holders?: string[] };
/**
 * The lowest sharedGeneration and keyGeneration this device believes for a container, and the highest
 * generation it holds retired (provenFloor); absent is 0. Only rises.
 */
export type KeyFloor = { shared?: number; generation?: number; retired?: number };

/** For containers this device never tracks (a container this tab has not loaded a floor for). */
export const NO_FLOOR: KeyFloor = {};

/**
 * The floor the accepted keys prove: the notebook has a key, and its generation is at least the mark. A
 * retired generation holds without one: another tab may have accepted that key and not stored it.
 */
export const provenFloor = ({ mark, retired }: Pick<KeyState, "mark" | "retired">): KeyFloor => ({ ...(mark > 0 ? { shared: 1, generation: mark } : {}), ...(retired ? { retired } : {}) });

/** This device's own generation, once the server reports a higher one: the notebook has moved on from it. Undefined otherwise. */
export const retiredBy = (reported: number, { mark }: Pick<KeyState, "mark">): number | undefined => (mark > 0 && reported > mark ? mark : undefined);

/** Add-only merge of a floor into this device's in-memory one: no field ever falls. Only the generations survive. */
export const mergeFloor = <T extends KeyFloor>(floor: KeyFloor | undefined, next: T): T => {
  const retired = Math.max(floor?.retired ?? 0, next.retired ?? 0);
  return { shared: Math.max(floor?.shared ?? 0, next.shared ?? 0), generation: Math.max(floor?.generation ?? 0, next.generation ?? 0), ...(retired ? { retired } : {}) } as T;
};

/**
 * The one choke point for a server-reported container: sharing state never goes backwards on
 * this device. rollback is true when the server reports a lower keyGeneration than one this device
 * accepted a key for or holds retired, or no key at all after one; nothing may be written then (writeKey).
 */
export function guardContainer<C extends KeyedContainer>(container: C, floor: KeyFloor): { container: C; rollback: boolean } {
  const shared = floor.shared ?? 0, generation = floor.generation ?? 0;
  return {
    container: { ...container, sharedGeneration: Math.max(container.sharedGeneration, shared), keyGeneration: Math.max(container.keyGeneration, generation) },
    rollback: container.sharedGeneration < shared || container.keyGeneration < Math.max(generation, floor.retired ?? 0),
  };
}
/** A container as the server lists it; kind and teamId are server claims, for layout only. */
export type ReportedContainer = KeyedContainer & { kind: string; teamId?: string };

/**
 * Whether this device may hand out any key for the container now: not while the server reports an
 * older sharing state than this device holds a key for, or a retired generation. kind and teamId are
 * server claims and decide nothing.
 */
export function keysAllowed(container: KeyedContainer, floor: KeyFloor): boolean {
  return !guardContainer(container, floor).rollback && container.keyGeneration > (floor.retired ?? 0);
}
export type OpenKeyringInput = {
  containerID: string; envelopes: Envelope[]; me: Me | undefined; members: MemberKey[]; pins: Pins;
  /** This device's key memory for the container (getKeyState); never taken from the server. */
  known: KeyState;
  /** Keys accepted earlier in this session; they always win. Storage may not have kept them: they prove the notebook known all the same. */
  held?: Keyring;
  /** This tab's floor: what it, or another tab, accepted a key for. It counts as known too; only an accepted key raises the stored mark. */
  floor?: KeyFloor;
  /**
   * Hosted (Daybreak DB-H3): once this device holds keys (mark > 0), a steward it never pinned, or whose
   * keys it never took in this notebook, is not trusted on the server's word. It is reported in changed,
   * for the user to verify.
   */
  strict?: boolean;
  /** Whom the user accepted as a key holder of this notebook during this pass. */
  accepted?: ReadonlySet<string>;
};

export const isSteward = (role: string) => role === "owner" || role === "admin";

/**
 * Opens this identity's envelopes, accepting only keys a trusted sender sealed:
 * this identity itself, a current owner or admin whose identity key matches its
 * pin, or, below this device's own high-water mark (at it when the key is known), a holder of this
 * notebook pinned here (so a removed or demoted steward's history stays readable). The mark is
 * never taken from the server. A first-contact steward is pinned once its envelope
 * opens (TOFU); a changed steward key is surfaced and refused. The first key
 * accepted for a generation wins; a different one is reported, never used.
 * The role is the server's word, and a pin may come from another notebook. So once this
 * device holds a key here, an owner or admin who isn't a holder is a stranger: strict asks,
 * otherwise they are surfaced as fresh. Anybody pinned may bring a key this device already accepted.
 * This person's own envelopes come first, then those they left a note about; from the first one on, the
 * notebook counts as known. A note is no more than the first contact it replaces, and a browser that was deceived
 * may have written it: only while the notebook is unknown does it make its sender a holder. Later in the same call
 * it opens its one envelope and vouches for nobody. A device that knew the notebook before uses the public key in
 * it only where the key inside is one it already accepted.
 * Memory from before the list starts it with whoever's envelope opens to a key it already holds.
 * ponytail: a holder stays one after a removal, until key transparency covers roles (KeyVerifier).
 */
export async function openKeyring(input: OpenKeyringInput): Promise<OpenedKeyring> {
  const { containerID, envelopes, me, members, pins } = input;
  const ring = new Map<number, KeyRef>();
  const known = { ...input.known, mark: Math.max(0, input.known.mark), digests: { ...input.known.digests } };
  const senders = new Map<Envelope, Uint8Array>();
  const out = { ring, pins: { ...pins }, fresh: [] as MemberKey[], changed: [] as PinChange[], conflicts: [] as number[], known, senders };
  const pinnedKeys = Object.entries(pins).flatMap(([userId, key]) => { try { return [{ userId, key: publicKeyBytes(key) }]; } catch { return []; } });
  /** First key per generation wins, across reloads through the stored digest. */
  const digestOf = (key: KeyRef) => bytesToHex(sha256(key));
  const accept = (generation: number, key: KeyRef): boolean => {
    const digest = digestOf(key);
    const prior = ring.get(generation);
    const matches = prior ? digestOf(prior) === digest : (known.digests[generation] ?? digest) === digest;
    if (!matches) {
      if (!out.conflicts.includes(generation)) out.conflicts.push(generation);
      return false;
    }
    ring.set(generation, prior ?? key);
    known.digests[generation] ??= digest;
    return true;
  };
  // Held keys pass the same digest check as envelopes; a mismatch is dropped and reported.
  for (const [generation, key] of input.held ?? []) if (accept(generation, key)) known.mark = Math.max(known.mark, generation);
  if (!me) return out;
  /** The highest generation this device accepted, stored or not. */
  const mark = () => Math.max(known.mark, input.floor?.generation ?? 0);
  const before = mark() > 0;
  let established = before;
  const open = async (alg: string, envelope: Uint8Array, generation: number, sender: Uint8Array) => {
    try { return asContentKey(await unwrapEnvelope(alg, envelope, me.privateKey, containerID, generation, me.deviceId, sender, me.orgId ?? "")); } catch { return undefined; }
  };
  /** Whoever's envelope opens to a key this device already holds has given it one here. The server's roles prove nothing. */
  async function provenHolders(): Promise<string[]> {
    const proven = new Set<string>();
    for (const row of envelopes) {
      const digest = known.digests[row.keyGeneration], from = sealedBy(row);
      if (row.deviceId !== me!.deviceId || digest === undefined || from === undefined || from === me!.deviceId) continue;
      const envelope = fromBase64(row.envelope);
      for (const sender of pinnedKeys) {
        const key = await open(row.alg, envelope, row.keyGeneration, sender.key);
        if (key && digestOf(key) === digest) { proven.add(sender.userId); break; }
      }
    }
    return [...proven];
  }
  const holders = new Set([...(known.holders ?? (before ? await provenHolders() : [])), ...(input.accepted ?? [])]);
  const noted = async (row: Envelope, envelope: Uint8Array) => {
    if (!row.senderNote) return undefined;
    try { return await readSenderNote(fromBase64(row.senderNote), row.alg, envelope, containerID, row.keyGeneration, me, me.orgId ?? ""); } catch { return undefined; }
  };
  const ask = (member: MemberKey, pinned: string | undefined, holder: boolean) => {
    const prior = out.changed.find((change) => change.member.userId === member.userId);
    if (!prior) out.changed.push({ member, pinned, ...(holder ? { holder } : {}) });
    else if (holder) prior.holder = true;
  };
  // Pass 1: self and current stewards; these alone raise the mark. For a PQ identity its v4 rows go first,
  // and of each kind this person's own, then those with a note.
  const pq = isPQPublic(me.publicKey);
  const rank = (row: Envelope) => (pq && row.alg !== ENVELOPE_ALG ? 3 : 0) + (sealedBy(row) === me.deviceId ? 0 : row.senderNote ? 1 : 2);
  const rows = [...envelopes].sort((a, b) => rank(a) - rank(b));
  const deferred: Array<{ row: Envelope; envelope: Uint8Array; generation: number }> = [];
  for (const row of rows) {
    // v3 is sealed today; v2 rows written before it still open.
    if (row.deviceId !== me.deviceId || (row.alg !== ENVELOPE_ALG && row.alg !== AUTH_ENVELOPE_ALG && row.alg !== LEGACY_ENVELOPE_ALG)) continue;
    // A PQ identity opens classical rows only as history. Accepting one at the
    // write generation would let a future break of the retained classical key
    // downgrade new writes, even though v4 itself cannot be forged. Below the mark it
    // can never be the write key, whatever generation the server reports.
    if (pq && row.alg !== ENVELOPE_ALG && row.keyGeneration >= mark()) continue;
    try {
      const envelope = fromBase64(row.envelope);
      const sender = envelopeSender(row.alg, envelope);
      const self = sender === me.deviceId;
      const member = self ? undefined : members.find((entry) => entry.identity?.deviceId === sender);
      if (member?.userId === me.userId) continue;
      const steward = member && isSteward(member.role) ? member : undefined;
      const pinned = steward && out.pins[steward.userId];
      const digest = known.digests[row.keyGeneration];
      const note = self || (before && (pinned !== undefined || digest === undefined)) ? undefined : await noted(row, envelope);
      if (note && before) {
        // Nobody is asked about somebody whose envelope only brings a key this device already has.
        const key = await open(row.alg, envelope, row.keyGeneration, note);
        if (key && digestOf(key) === digest && accept(row.keyGeneration, key)) continue;
      } else if (note && (established || !(steward && sameKey(steward.identity!.publicKey, base64(note))))) {
        // The notebook is known by now, or whoever sent it isn't an owner or admin, or not with that key: it opens this one, nothing more.
        const key = await open(row.alg, envelope, row.keyGeneration, note);
        if (!key || !accept(row.keyGeneration, key)) continue;
        known.mark = Math.max(known.mark, row.keyGeneration);
        established = true;
        continue;
      }
      const unvouched = pinned === undefined && input.strict === true && established;
      const trusted = self || (steward && !unvouched && (pinned === undefined || sameKey(pinned, steward.identity!.publicKey)));
      const newHolder = steward !== undefined && established && !holders.has(steward.userId) && known.digests[row.keyGeneration] === undefined;
      if (steward && !trusted) ask(steward, pinned, newHolder);
      const key = trusted ? await open(row.alg, envelope, row.keyGeneration, self ? me.publicKey : publicKeyBytes(steward!.identity!.publicKey)) : undefined;
      if (!key) { deferred.push({ row, envelope, generation: row.keyGeneration }); continue; }
      if (newHolder && pinned !== undefined && input.strict) {
        ask(steward, pinned, true);
        continue;
      }
      if (!accept(row.keyGeneration, key)) continue;
      known.mark = Math.max(known.mark, row.keyGeneration);
      if (!steward) {
        established = true;
        continue;
      }
      if (pinned === undefined) out.pins[steward.userId] = steward.identity!.publicKey;
      if (pinned === undefined || newHolder) out.fresh.push(steward);
      if (pinned === undefined || newHolder || !established) holders.add(steward.userId);
      if (holders.has(steward.userId)) senders.set(row, publicKeyBytes(steward.identity!.publicKey));
      if (note) established = true;
    } catch { /* A row this identity cannot open is someone else's mistake, never a key. */ }
  }
  // Pass 2: history from identities pinned before this call, below the device's mark. At the mark only a key it
  // knows: whoever sent it may have left before the next one is here.
  for (const { row, envelope, generation } of deferred) {
    const digested = known.digests[generation] !== undefined;
    if (generation > mark() || (generation === mark() && !digested)) continue;
    const note = digested ? await noted(row, envelope) : undefined;
    for (const sender of [...(note ? [{ userId: undefined, key: note }] : []), ...pinnedKeys.filter((entry) => digested || holders.has(entry.userId))]) {
      const key = await open(row.alg, envelope, generation, sender.key);
      if (!key) continue;
      if (accept(generation, key) && sender.userId !== undefined && holders.has(sender.userId)) senders.set(row, sender.key);
      break;
    }
  }
  known.holders = [...holders];
  return out;
}

/**
 * The key new content in this container is sealed with: the container key at its current generation.
 * Never the login-derived key, which the server can derive (F1): a container that was never shared has
 * no write key until its first key is minted, and a retired generation has none until a steward mints
 * the next key. undefined means read-only and "waiting for keys".
 */
export function writeKey(reported: KeyedContainer, ring: Keyring, floor: KeyFloor): WriteKey | undefined {
  const { container } = guardContainer(reported, floor);
  if (!keysAllowed(reported, floor) || container.sharedGeneration === 0) return undefined;
  const key = ring.get(container.keyGeneration);
  return key && { key, generation: container.keyGeneration };
}

/**
 * Generation 0 marks a local edit made while the current key is missing. It is sealed with the
 * identity's waitingKey, stays on this device (server generations start at 1 and the queue never
 * sends it) and is re-sealed for the current key once that key arrives.
 */
export const WAITING_GENERATION = 0;

/**
 * Seals this browser's edits that wait for a key (N3). Derived from the identity alone, so they survive
 * a password change, and "Forget this device" once the identity comes back (link, recovery code, password).
 */
export const waitingKey = (identity: Pick<Identity, "privateKey">): KeyRef =>
  asContentKey(hkdfSha256(identity.privateKey.length === 32 ? identity.privateKey : identity.privateKey.subarray(1,33), 32, new Uint8Array(0), new TextEncoder().encode("kynotes/waiting/v1")));

/**
 * The HMAC key behind reminder ids (reminderPush.ts): from the identity alone, so every browser of the
 * account derives the same id for a task, and the server cannot link an id to a page. Not a content key.
 */
export const reminderIDKey = (identity: Pick<Identity, "privateKey">): Uint8Array =>
  hkdfSha256(identity.privateKey.length === 32 ? identity.privateKey : identity.privateKey.subarray(1,33), 32, new Uint8Array(0), new TextEncoder().encode("kynotes/reminder-id/v1"));

/**
 * The one key a server row may be read with: the container key of the row's own generation, at or
 * above the first keyed generation the server reports, and none while it reports none after a key was accepted.
 * A missing, malformed, waiting or older generation gets no key; nothing else is ever tried.
 */
export function readKeys(container: Pick<KeyedContainer, "sharedGeneration">, ring: Keyring, generation: number | undefined, floor: KeyFloor): KeyRef[] {
  const shared = Math.max(container.sharedGeneration, floor.shared ?? 0);
  if (shared === 0 || generation === undefined || !Number.isInteger(generation) || generation < shared) return [];
  const key = ring.get(generation);
  return key ? [key] : [];
}

/**
 * No key here for a row of a generation the notebook has had since it was shared: it can be read once
 * somebody shares that key. Any other generation is no missing key but a damaged row.
 */
export const keyMissing = (container: Pick<KeyedContainer, "sharedGeneration" | "keyGeneration">, ring: Keyring, generation: number | undefined, floor: KeyFloor): boolean =>
  generation !== undefined && Number.isInteger(generation) && generation <= container.keyGeneration
  && generation >= Math.max(container.sharedGeneration, floor.shared ?? 0, 1) && !ring.has(generation);

/** This browser's own envelopes in one string: a key pass finds nothing new while it is the same. */
export const ownEnvelopes = (rows: Envelope[], deviceId: string): string =>
  rows.filter((row) => row.deviceId === deviceId).map((row) => `${row.keyGeneration}:${row.envelope}`).sort().join("\n");

/** Keys for a copy this browser stored itself (cache, queue, upload): the waiting key for a waiting entry, otherwise readKeys. */
export const ownCopyKeys = (container: Pick<KeyedContainer, "sharedGeneration">, ring: Keyring, generation: number | undefined, floor: KeyFloor, waiting?: KeyRef): KeyRef[] =>
  generation === WAITING_GENERATION ? (waiting ? [waiting] : []) : readKeys(container, ring, generation, floor);

/** Runs open with each key in turn; AES-GCM authentication makes a wrong key fail, not misread. */
export async function openFirst<T>(keys: KeyRef[], open: (key: KeyRef) => Promise<T>): Promise<T> {
  let last: unknown = new Error("no content key");
  for (const key of keys) {
    try { return await open(key); } catch (error) { last = error; }
  }
  throw last;
}

export type SweepPlan =
  | { kind: "idle" }
  | { kind: "unrecoverable" }
  | { kind: "pq-upgrade"; members: string[] }
  | { kind: "mint"; recipients: MemberKey[] }
  | { kind: "wrap"; grants: Grant[] };
type Grant = { member: MemberKey; generation: number };

/** The device an envelope says it is from (a claim until it is opened); undefined when it is malformed. */
export const sealedBy = (row: Envelope): string | undefined => { try { return envelopeSender(row.alg, fromBase64(row.envelope)); } catch { return undefined; } };

/**
 * What an owner or admin's browser must do so every member holds the container keys.
 * - Never shared: mint the first key for every member with an identity (the others are wrapped by a
 *   later sweep), but only once the caller's own identity is recoverable: a key only a browser holds
 *   would lose the notebook with the browser.
 * - Shared, current generation empty (after a removal), or retired on this device: mint the next key.
 * - Otherwise wrap every generation this browser holds for each member missing it.
 * Only keys this browser unwrapped are ever wrapped (P2 rule 7).
 * Members an administrator added wait for a steward's approval (spec A §4).
 */
export function planSweep(input: { container: KeyedContainer; me: string; members: MemberKey[]; envelopes: Envelope[]; ring: Keyring; recoverable: boolean; retired?: number }): SweepPlan {
  const { container, me, members, envelopes, ring, retired = 0 } = input;
  const self = members.find((member) => member.userId === me);
  if (!self?.identity || !isSteward(self.role)) return { kind: "idle" };
  const keyed = members.filter((member) => member.identity && member.approved !== false);
  const legacy = keyed.filter((member) => !isPQPublic(publicKeyBytes(member.identity!.publicKey)));
  if (legacy.length) return { kind: "pq-upgrade", members: legacy.map((member)=>member.userId) };
  if (container.sharedGeneration > 0 && envelopes.some((row) => row.keyGeneration === container.keyGeneration && row.alg !== ENVELOPE_ALG)) return { kind: "mint", recipients: keyed };
  if (container.sharedGeneration === 0) return input.recoverable ? { kind: "mint", recipients: keyed } : { kind: "unrecoverable" };
  if (container.keyGeneration <= retired || !envelopes.some((row) => row.keyGeneration === container.keyGeneration)) return { kind: "mint", recipients: keyed };
  const held = new Set(envelopes.map((row) => `${row.deviceId}:${row.keyGeneration}`));
  const grants = keyed.flatMap((member) => [...ring.keys()]
    .filter((generation) => generation >= container.sharedGeneration && generation <= container.keyGeneration && !held.has(`${member.identity!.deviceId}:${generation}`))
    .map((generation) => ({ member, generation })));
  return grants.length ? { kind: "wrap", grants } : { kind: "idle" };
}

/**
 * Wraps key for member, sealed by this browser's identity. Wrapping for this user
 * only ever targets this browser's own identity. A first-seen recipient is pinned
 * and returned in fresh (persist pins, surface fresh); a changed key throws
 * FingerprintChangedError.
 */
export async function sealFor(member: MemberKey, containerID: string, generation: number, key: KeyRef, me: Me, pins: Pins): Promise<{ envelope: Envelope; pins: Pins; fresh: MemberKey[] }> {
  const identity = member.identity!;
  const recipient = publicKeyBytes(identity.publicKey);
  let next = pins;
  let fresh: MemberKey[] = [];
  if (member.userId === me.userId) {
    if (identity.deviceId !== me.deviceId || !sameKey(identity.publicKey, base64(me.publicKey))) throw new Error("own identity mismatch");
  } else if (pins[member.userId] === undefined) {
    next = { ...pins, [member.userId]: identity.publicKey };
    fresh = [member];
  } else if (!sameKey(pins[member.userId], identity.publicKey)) {
    throw new FingerprintChangedError(member, pins[member.userId]);
  }
  const envelope = base64(await wrapEnvelope(key, recipient, containerID, generation, identity.deviceId, me, me.orgId ?? ""));
  return { envelope: { deviceId: identity.deviceId, keyGeneration: generation, alg: ENVELOPE_ALG, envelope }, pins: next, fresh };
}

/** 32 bytes from the platform CSPRNG; noble throws rather than fall back to Math.random. */
export const newContainerKey = (): KeyRef => asContentKey(randomBytes(32));

export type MemberKeyStatus = "has-key" | "waiting" | "no-identity" | "unapproved";

/**
 * What each member holds, for the member list. Shared notebooks: the current generation's key
 * (has-key), an identity waiting for a steward (waiting), or no identity to wrap for. A
 * never-shared notebook lists only members without an identity; the first key is minted without them.
 * Built from server data: it informs and never decides trust.
 */
export function memberKeyStatus(container: KeyedContainer, members: MemberKey[], envelopes: Envelope[]): Record<string, MemberKeyStatus> {
  const held = new Set(envelopes.filter((row) => row.keyGeneration === container.keyGeneration).map((row) => row.deviceId));
  return Object.fromEntries(members.flatMap((member): Array<[string, MemberKeyStatus]> => {
    if (member.approved === false) return [[member.userId, "unapproved"]];
    if (!member.identity) return [[member.userId, "no-identity"]];
    if (container.sharedGeneration === 0) return [];
    return [[member.userId, held.has(member.identity.deviceId) ? "has-key" : "waiting"]];
  }));
}
