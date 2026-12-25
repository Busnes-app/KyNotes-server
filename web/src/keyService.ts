import { bytesToHex } from "@noble/ciphers/utils.js";
import { base64, fromBase64, sha256, type KeyRef } from "./crypto";
import type { HeldIdentity, PublicIdentity } from "./identity";
import type { Invitation } from "./api";
import { KeysWaitingError } from "./outbound";
import { PageGoneError } from "./whileThere";
import { guardContainer, keysAllowed, memberKeyStatus, mergeFloor, newContainerKey, openKeyring, ownEnvelopes, planSweep, provenFloor, sealFor, type Envelope, type InvitationEnvelope, type KeyedContainer, type KeyFloor, type KeyState, type Keyring, type Member, type MemberKey, type OpenedKeyring, type ReportedContainer, type SweepPlan } from "./keyring";
import { comparePins, confirmFingerprintChange, displayName, publicKeyBytes, sameKey, type PinChange, type PinConfirmation, type Pins } from "./pins";
import type { KeysKept, PinsStored } from "./storage";
import { isPQPublic } from "./pqIdentity";
import { signSenderNote } from "./teamKeys";

export type SenderNote = { keyGeneration: number; note: string };
export type KeyAPI = {
  /** The container's current generations; read at the start of every pass, never trusted from a tab's memory. */
  container: (containerID: string) => Promise<KeyedContainer>;
  envelopes: (containerID: string) => Promise<Envelope[]>;
  members: (containerID: string) => Promise<Member[]>;
  userIdentity: (userID: string) => Promise<PublicIdentity | undefined>;
  /** Proves the cached login secret again; envelope writes need a fresh user step-up. */
  stepUp: () => Promise<void>;
  /** These two are asked at the outbound gate: KeysWaitingError when the server went back, or a key was retired, since the pass read them. */
  wrap: (container: KeyedContainer, envelopes: Envelope[]) => Promise<void>;
  rotate: (container: KeyedContainer, envelopes: Envelope[]) => Promise<{ keyGeneration: number }>;
  /** Keeps this person's signed notes beside their own envelopes (signSenderNote); asks for no confirmation. */
  noteSenders: (containerID: string, notes: SenderNote[]) => Promise<void>;
};
/** This device's pins and per-container key memory. Writes return false when nothing was kept. */
export type PinStore = {
  load: () => Promise<Pins>;
  /** Add-only and atomic: a member already pinned to a different key is a conflict, and nothing is written. */
  addFresh: (pins: Pins) => Promise<PinsStored>;
  /**
   * Replaces one pin; only a confirmFingerprintChange result, and only while the pin is still expected
   * (the one the dialog showed; undefined when it showed none). The key also counts as verified.
   */
  confirm: (confirmation: PinConfirmation, expected: string | undefined) => Promise<boolean>;
  loadKeyState: (containerID: string) => Promise<KeyState>;
  saveKeyState: (containerID: string, state: KeyState) => Promise<boolean>;
  /**
   * What a pass learned and the pins of whom it met first, in one write, and only while this device's memory is
   * still from, what the pass started with. moved: another tab learned more meanwhile, and nothing was kept.
   */
  keepPass: (containerID: string, state: KeyState, from: KeyState, pins?: Pins) => Promise<KeysKept>;
};
/**
 * True only when member's current identity key was proven outside the page server: today a
 * fingerprint this user compared (a confirmed pin, storage.getVerified); later a D7
 * key-transparency proof that also covers the member's notebook role. Never a server row alone.
 */
export type KeyVerifier = (member: MemberKey) => Promise<boolean>;
/** The verifier the confirmed pins make: the member's key must equal the one the user confirmed. */
export const confirmedPins = (load: () => Promise<Pins>): KeyVerifier => async (member) => {
  const confirmed = (await load())[member.userId];
  return confirmed !== undefined && member.identity !== undefined && sameKey(confirmed, member.identity.publicKey);
};
/**
 * recoverable: the account's identity has a password or recovery-code copy on the server (identity.ts recoverable); a first key waits for it.
 * verify (hosted, owner D8; Daybreak DB-H1, DB-H3): no key is sealed for a colleague it does not vouch
 * for, and no new key is taken from a steward this device never pinned; both go to the confirmation.
 * only: the people the user was shown when they agreed to share. Work that would also give keys to
 * somebody else writes nothing and is reported as deferred, so they are shown first.
 */
export type Caller = { userId: string; identity?: HeldIdentity; canWrap: boolean; recoverable: boolean; verify?: KeyVerifier; only?: ReadonlySet<string> };

/** The members verify does not vouch for (none without a verifier); this user's own identity is never asked about. */
async function unvouched(caller: Caller, members: MemberKey[]): Promise<MemberKey[]> {
  if (!caller.verify) return [];
  const out: MemberKey[] = [];
  for (const member of members) if (member.userId !== caller.userId && member.identity && !(await caller.verify(member))) out.push(member);
  return out;
}

/** Thrown before sealing for a recipient verify does not vouch for; nothing has left the browser. */
export class UnvouchedRecipientError extends Error {
  constructor(readonly member: MemberKey) {
    super(`${member.username}'s encryption key is not verified`);
    this.name = "UnvouchedRecipientError";
  }
}
/**
 * plan: "untrusted" the user declined a changed colleague key, or another pass pinned a
 * different key first (members and userIds: only those, while changed also has whoever was confirmed before them); "pins-unsaved" this device could not keep a pin; "rollback" the server
 * reported an older sharing state than this device holds a key for. None of them shared anything. fresh: pinned by this call; changed: the
 * changed keys asked about; conflicts: generations whose envelope disagreed with an
 * accepted key (reported, never used or wrapped); known: the key memory written, and
 * keyStateSaved whether this device kept it. members and envelopes: what this pass last saw,
 * including its own writes (memberKeyStatus).
 */
export type KeySync = {
  container: KeyedContainer; ring: Keyring; minted: boolean; known: KeyState; keyStateSaved: boolean;
  plan: SweepPlan | { kind: "untrusted"; members: string[]; userIds: string[] } | { kind: "pins-unsaved" } | { kind: "rollback" };
  fresh: MemberKey[]; changed: PinChange[]; conflicts: number[];
  members: MemberKey[]; envelopes: Envelope[];
  /** A caller that may not wrap (canWrap false, or only) would mint or wrap now, or older keys were not written after a mint: the UI offers to share on request. False when the pass stopped. */
  deferred: boolean;
  /** The colleagues the mint or wrap this pass did not write would give keys to, also when it stopped. */
  waiting: MemberKey[];
  /** Those of waiting whose key changed or was never compared: sharing asks about them first. */
  toCompare: PinChange[];
};
type Pass = Omit<KeySync, "keyStateSaved">;
/** Another tab learned a key of this notebook during the pass: what the pass took on the server's word may be no first contact. */
class KeysMovedError extends Error {
  constructor() {
    super("This notebook's keys changed in another tab. Open the notebook again");
    this.name = "KeysMovedError";
  }
}

/** The most the server takes in one request (maxSenderNotes). */
const SENDER_NOTES = 64;
const code = (error: unknown) => (error as { code?: string }).code;
const untrusted = (members: MemberKey[]): KeySync["plan"] => ({ kind: "untrusted", members: members.map((member) => displayName(member.username, member.userId)), userIds: members.map((member) => member.userId) });
const uniqueBy = <T>(items: T[], id: (item: T) => string) => items.filter((item, i) => items.findIndex((other) => id(other) === id(item)) === i);

/**
 * Loads this browser's keys for a team container, authenticating senders against the
 * members' identities and this device's pins. When the caller is an owner or admin whose
 * session may wrap, it then shares keys: the first mint, the re-mint after a removal, and
 * wraps for members missing a generation. A changed colleague key stops everything unless
 * the user confirms it. Another steward winning a race (409 already_exists), people who changed before a new
 * key was accepted (400 invalid_request), and keys that changed before the upload (KeysWaitingError), are retried once from fresh server state. What a pass accepted is written before
 * anything of it is used: no key is returned or sealed and no note leaves before. If another tab wrote meanwhile, the
 * pass starts again from what that one knows.
 * onFloor receives the stored floor before any envelope fetch, and what was accepted right after each write, so the
 * caller's floor (merged with mergeFloor) is at least as high; it returns that floor. saved: whether this device kept
 * it. Only then may other tabs hear the number: without the key's digest and holders it says nothing.
 */
export async function syncContainerKeys(api: KeyAPI, containerID: string, caller: Caller, store: PinStore, confirmChanged: (changes: PinChange[]) => boolean | Promise<boolean>, held?: Keyring, onFloor?: (containerID: string, floor: KeyFloor, saved: boolean) => KeyFloor): Promise<KeySync> {
  const identity = caller.identity;
  const me = identity && { ...identity, userId: caller.userId };
  const own = identity && { deviceId: identity.deviceId, publicKey: base64(identity.publicKey) };
  // First-contact pins already stored by an attempt that lost a race.
  const carried: MemberKey[] = [];
  // A key the user confirmed during this call is vouched for at once, whatever the verifier stored.
  const confirmedNow: Pins = {};
  const accepted = new Set<string>();
  const checked: Caller = caller.verify ? { ...caller, verify: async (member) => (confirmedNow[member.userId] !== undefined && member.identity !== undefined && sameKey(confirmedNow[member.userId], member.identity.publicKey)) || caller.verify!(member) } : caller;

  /** Whether this device kept what the pass learned last. */
  let saved = false;
  const pass = async (attempt: number): Promise<Pass | "retry"> => {
    let container = await api.container(containerID);
    // Sharing state never goes below what this device's accepted keys prove, nor below what the caller
    // holds: storage may not have kept it.
    const known = await store.loadKeyState(container.id);
    const floor = mergeFloor(provenFloor(known), onFloor?.(container.id, provenFloor(known), true) ?? {});
    const { rollback } = guardContainer(container, floor);
    const envelopes = await api.envelopes(container.id);
    let seen: Envelope[] = envelopes;
    const members: MemberKey[] = await Promise.all((await api.members(container.id)).map(async (member) => ({ ...member, identity: member.userId === caller.userId && own ? own : await api.userIdentity(member.userId) })));
    // An open is speculative while it holds first-contact pins this device has not stored: its keys,
    // digests and mark are used only once they and those pins are stored (keep).
    const open = (pins: Pins, rows: Envelope[], from?: OpenedKeyring): Promise<OpenedKeyring> =>
      openKeyring({ containerID: container.id, envelopes: rows, me, members, pins, known: from?.known ?? known, held: from?.ring ?? held, floor, strict: caller.verify !== undefined, accepted });
    let base: KeyState = known;
    /** Stores what this pass learned. Without new pins it may be used even where storage takes nothing: this tab then holds it alone. */
    const keep = async (state: KeyState, met?: Pins): Promise<KeysKept> => {
      const kept = await store.keepPass(container.id, state, base, met).catch((error): KeysKept => { if (error instanceof PageGoneError) throw error; return { ok: false, conflicts: [] }; });
      if (!kept.ok && kept.moved) throw new KeysMovedError();
      saved = kept.ok;
      if (kept.ok) base = { mark: Math.max(base.mark, state.mark), digests: { ...state.digests, ...base.digests } };
      if (kept.ok || !met) onFloor?.(container.id, provenFloor(state), kept.ok);
      return kept;
    };
    const trusted = async (opened: OpenedKeyring): Promise<OpenedKeyring> => {
      await keep(opened.known);
      return opened;
    };
    /** A pass that stops puts nobody on the notebook's list of key holders, and starts none. */
    const unlisted = (opened: OpenedKeyring): OpenedKeyring => {
      const { holders: _, ...rest } = opened.known;
      return { ...opened, known: known.holders ? { ...rest, holders: known.holders } : rest };
    };
    /**
     * After a pin write failed or was refused: re-open against the pins actually stored. If that
     * still needs a first-contact pin, nothing new is adopted: only held keys matching the stored
     * digests, and this device's prior key memory.
     */
    const persistedOnly = async (): Promise<OpenedKeyring> => {
      const stored = await store.load();
      const again = await open(stored, envelopes);
      if (!again.fresh.length) return trusted(unlisted(again));
      await keep(known);
      return { ...(await open(stored, [])), known };
    };
    /** A conflict means another pass pinned a different key first: stop; the next pass asks about it. */
    const pinFailure = (stored: PinsStored | KeysKept): KeySync["plan"] | undefined => {
      if (stored.ok) return undefined;
      if (!stored.conflicts.length) return { kind: "pins-unsaved" };
      return untrusted(members.filter((member) => stored.conflicts.includes(member.userId)));
    };
    let deferred = false;
    let waiting: MemberKey[] = [];
    let toCompare: PinChange[] = [];
    // planSweep itself is idle for a caller who is not a steward with an identity.
    const plan = (opened: OpenedKeyring, rows: Envelope[] = envelopes): SweepPlan => {
      if (!me) return { kind: "idle" };
      const next = planSweep({ container, me: caller.userId, members, envelopes: rows, ring: opened.ring, recoverable: caller.recoverable, retired: floor.retired });
      const grants = next.kind === "wrap" ? next.grants.filter((grant) => !opened.conflicts.includes(grant.generation)) : [];
      const work: SweepPlan = next.kind !== "wrap" ? next : grants.length ? { kind: "wrap", grants } : { kind: "idle" };
      // A caller that may not wrap only reports the work; a refused first key writes nothing, so it is still explained.
      waiting = uniqueBy(targets(work), (member) => member.userId);
      const may = caller.canWrap && !(caller.only && waiting.some((member) => !caller.only!.has(member.userId)));
      deferred = !may && (work.kind === "mint" || work.kind === "wrap");
      return may || (work.kind === "unrecoverable" || work.kind === "pq-upgrade") ? work : { kind: "idle" };
    };
    const targets = (next: SweepPlan): MemberKey[] => (next.kind === "mint" ? next.recipients : next.kind === "wrap" ? next.grants.map((grant) => grant.member) : []).filter((member) => member.userId !== caller.userId);

    let pins = await store.load();
    let opened = await open(pins, envelopes);
    // Reads only: nothing is pinned, wrapped or minted against a rolled-back server.
    if (rollback) {
      const safe = opened.fresh.length ? await persistedOnly() : await trusted(unlisted(opened));
      return { container, changed: [], conflicts: safe.conflicts, known: safe.known, fresh: [], ring: safe.ring, plan: { kind: "rollback" }, minted: false, members, envelopes, deferred: false, waiting: [], toCompare: [] };
    }
    let sweep = plan(opened);
    const changed: PinChange[] = [];
    const result = (rest: Omit<Pass, "container" | "changed" | "conflicts" | "known" | "fresh" | "members" | "envelopes" | "deferred" | "waiting" | "toCompare">, fresh: MemberKey[], last = opened): Pass =>
      ({ container, changed, conflicts: last.conflicts, known: last.known, fresh: uniqueBy([...carried, ...fresh], (member) => member.userId), members, envelopes: seen, deferred, waiting, toCompare, ...rest });
    /** A pass that stops on a pin it could not keep returns only what the stored pins vouch for. */
    const stopped = async (plan: KeySync["plan"], fresh: MemberKey[]): Promise<Pass> => {
      deferred = false; // nothing is offered while the pass stopped
      const safe = await persistedOnly();
      return result({ ring: safe.ring, plan, minted: false }, fresh, safe);
    };
    const asking = async (members: MemberKey[]): Promise<PinChange[]> =>
      uniqueBy([...comparePins(pins, members).changed, ...(await unvouched(checked, members)).map((member): PinChange => ({ member, pinned: pins[member.userId] }))], (change) => change.member.userId);
    // Each confirmation pins the member's current key, so a re-opened ring or re-planned sweep can only add new members.
    for (;;) {
      const compare = new Set((await unvouched(checked, opened.changed.map((change) => change.member))).map((member) => member.userId));
      const senders = opened.changed.map((change): PinChange => change.holder && change.pinned !== undefined && sameKey(change.pinned, change.member.identity!.publicKey) && !compare.has(change.member.userId) ? { ...change, keyKnown: true } : change);
      const pending = uniqueBy([...senders, ...(await asking(targets(sweep)))], (change) => change.member.userId);
      if (!pending.length) break;
      changed.push(...pending);
      if ((await confirmChanged(pending)) !== true) {
        // A no to one of them leaves open what the others sent: whom this pass met first is pinned all the same.
        const met = opened.fresh.length > 0 && (await keep(known, opened.pins)).ok;
        return stopped(untrusted(pending.map((change) => change.member)), met ? opened.fresh : []);
      }
      // Only a yes to that question makes a holder, never one to a key or to a recipient.
      for (const change of senders) if (change.holder) accepted.add(change.member.userId);
      for (const change of pending) {
        if (change.keyKnown) continue;
        const confirmation = confirmFingerprintChange(pins, change.member);
        if (!(await store.confirm(confirmation, change.pinned))) return stopped({ kind: "pins-unsaved" }, []);
        pins = confirmation.pins;
        confirmedNow[change.member.userId] = confirmation.key;
      }
      opened = await open(pins, envelopes);
      sweep = plan(opened);
    }
    toCompare = await asking(waiting);
    const fresh = [...opened.fresh];
    // Refused first pins: the keys their senders sealed are never returned, adopted or remembered.
    const kept = await keep(opened.known, opened.fresh.length ? opened.pins : undefined);
    const firstContact = opened.fresh.length ? pinFailure(kept) : undefined;
    if (firstContact) return stopped(firstContact, []);
    // Whoever sealed an envelope may leave, and a new browser of this person's then has nobody to ask for their
    // public key. The envelope stays as it came; this only adds whose key opened it, once, and only for a holder.
    const notes = saved && me && isPQPublic(me.publicKey) ? [...opened.senders].filter(([row]) => !row.senderNote) : [];
    for (let from = 0; from < notes.length; from += SENDER_NOTES) {
      try {
        const signed = await Promise.all(notes.slice(from, from + SENDER_NOTES).map(async ([row, sender]) =>
          ({ keyGeneration: row.keyGeneration, note: base64(await signSenderNote(row.alg, fromBase64(row.envelope), container.id, row.keyGeneration, me!, sender, me!.orgId ?? "")) })));
        await api.noteSenders(container.id, signed);
      } catch (error) {
        if (error instanceof PageGoneError) throw error;
        break; // the keys are open here; the next pass tries again
      }
    }
    if (sweep.kind === "idle" || sweep.kind === "unrecoverable" || sweep.kind === "pq-upgrade") return result({ ring: opened.ring, plan: sweep, minted: false }, fresh);

    // Seal first so every recipient's pin is stored before anything leaves this browser.
    pins = opened.pins;
    /** One at a time: each seal sees the pins the one before it added. */
    const sealAll = async (grants: Array<{ member: MemberKey; generation: number; key: KeyRef }>): Promise<Envelope[]> => {
      const out: Envelope[] = [];
      for (const { member, generation, key } of grants) {
        if ((await unvouched(checked, [member])).length) throw new UnvouchedRecipientError(member);
        const sealed = await sealFor(member, container.id, generation, key, me!, pins);
        pins = sealed.pins;
        fresh.push(...sealed.fresh);
        out.push(sealed.envelope);
      }
      return out;
    };
    let rows: Envelope[];
    if (sweep.kind === "mint") {
      const key = newContainerKey();
      rows = await sealAll(sweep.recipients.map((member) => ({ member, generation: container.keyGeneration + 1, key })));
    } else {
      rows = await sealAll(sweep.grants.map((grant) => ({ member: grant.member, generation: grant.generation, key: opened.ring.get(grant.generation)! })));
    }
    // A pin another pass stored meanwhile wins: the sealed rows are discarded, never uploaded.
    const sealedFor = fresh.length > opened.fresh.length ? pinFailure(await store.addFresh(pins)) : undefined;
    if (sealedFor) return stopped(sealedFor, opened.fresh);
    try {
      await api.stepUp();
      if (sweep.kind === "mint") {
        const rotated = await api.rotate(container, rows);
        container = { ...container, keyGeneration: rotated.keyGeneration, sharedGeneration: container.sharedGeneration || rotated.keyGeneration };
      } else {
        await api.wrap(container, rows);
      }
    } catch (error) {
      // already_exists: another steward rotated or wrapped first. Re-read once; the caller's container may be stale.
      // invalid_request: a first or next key must reach exactly who is there, and somebody joined or left while this
      // was confirmed. Whoever nobody named gets nothing: the next attempt then only reports them (only).
      // KeysWaitingError: nothing left; what changed is in the caller's floor, so the next attempt plans with it.
      const moved = code(error) === "already_exists" || (sweep.kind === "mint" && code(error) === "invalid_request");
      if ((!moved && !(error instanceof KeysWaitingError)) || attempt > 0) throw error;
      carried.push(...fresh);
      return "retry";
    }
    // The rows just accepted include this browser's own envelope for the new key: no re-fetch to fail.
    seen = [...seen, ...rows];
    waiting = [];
    if (sweep.kind === "wrap") return result({ ring: opened.ring, plan: sweep, minted: false }, fresh);
    // Added to whatever another tab stored meanwhile: the one new key is this browser's own.
    const after = await open(pins, seen, opened);
    saved = await store.saveKeyState(container.id, after.known).catch(() => false);
    onFloor?.(container.id, provenFloor(after.known), saved);
    // One more plan in the same pass, never more: a steward who mints also wraps the older
    // generations members are missing (a reset member's team history). Its recipients were all
    // sealed for by the mint, so it asks nothing new; a changed or unstored pin, or a failed
    // write, leaves the wrap to the next pass, and is offered as deferred until then. The mint stands either way.
    const history = plan(after, seen);
    if (history.kind === "wrap") deferred = true;
    if (history.kind === "wrap" && !comparePins(pins, targets(history)).changed.length && !(await unvouched(checked, targets(history))).length) {
      const before = fresh.length;
      const wrapped = await sealAll(history.grants.map((grant) => ({ member: grant.member, generation: grant.generation, key: after.ring.get(grant.generation)! })));
      const unstored = fresh.length > before ? pinFailure(await store.addFresh(pins)) : undefined;
      if (!unstored) {
        try {
          await api.stepUp();
          await api.wrap(container, wrapped);
          seen = [...seen, ...wrapped];
          waiting = [];
          deferred = false;
        } catch (error) {
          if (error instanceof PageGoneError) throw error;
          // The next pass re-reads the server and wraps what is still missing.
        }
      }
    }
    return result({ ring: after.ring, plan: sweep, minted: true }, fresh, after);
  };

  for (let attempt = 0, moved = 0; ;) {
    try {
      const outcome = await pass(attempt);
      if (outcome !== "retry") return { ...outcome, keyStateSaved: saved };
      attempt += 1;
    } catch (error) {
      // Nothing was used or sent. The next one starts from what the other tab stored.
      if (!(error instanceof KeysMovedError) || (moved += 1) > 2) throw error;
    }
  }
}

/**
 * This browser's envelopes as a pass left them, if another pass over the same ones would bring nothing: it
 * didn't stop, and it opened the current key if there is one for this browser. Otherwise undefined: a colleague's
 * key may be verified, a pin kept, or the server back meanwhile.
 */
export function openedOwn(result: Pick<KeySync, "plan" | "ring" | "envelopes" | "container">, deviceId: string): string | undefined {
  const { plan, ring, envelopes, container } = result;
  if (plan.kind === "untrusted" || plan.kind === "pins-unsaved" || plan.kind === "rollback") return undefined;
  if (envelopes.some((row) => row.deviceId === deviceId && row.keyGeneration >= container.keyGeneration && !ring.has(row.keyGeneration))) return undefined;
  return ownEnvelopes(envelopes, deviceId);
}
/**
 * Before something queued is sent from a notebook whose key only somebody else's browser can bring: one look at
 * this browser's envelopes. The pass runs unless they are what the last one opened (openedOwn).
 */
export async function passUnlessSame<C>(container: C, opened: string | undefined, held: () => Promise<Pick<HeldIdentity, "deviceId"> | undefined>, envelopes: () => Promise<Envelope[]>, pass: () => Promise<C>): Promise<C> {
  const mine = await held();
  if (!mine || (opened !== undefined && ownEnvelopes(await envelopes(), mine.deviceId) === opened)) return container;
  return pass();
}
/** What a pass left a member of the notebook without: a key it has or could give, or already the encryption key to give one to. */
export function leftWithout(result: Pick<KeySync, "container" | "members" | "envelopes" | "waiting">, userID: string): "key" | "identity" | undefined {
  const member = result.members.find((entry) => entry.userId === userID);
  if (!member) return undefined;
  if (!member.identity) return "identity";
  return result.waiting.some((entry) => entry.userId === userID) || memberKeyStatus(result.container, result.members, result.envelopes)[userID] !== "has-key" ? "key" : undefined;
}

export type InviteAPI = Pick<KeyAPI, "userIdentity" | "stepUp"> & {
  /** Asked at the outbound gate when it carries keys. */
  invite: (container: ReportedContainer, inviteeID: string, role: string, envelopes: InvitationEnvelope[]) => Promise<Invitation>;
};
/**
 * sealed: the invitation carries the team's current key. Otherwise it went out without keys, and
 * a steward's sweep shares them after the invitee joins:
 * - cannot-wrap: this browser has no identity, or the session is single sign-on.
 * - rollback: the server reports an older sharing state than this device holds a key for, or a generation it holds retired (keysAllowed).
 * - no-keys: this browser holds no current shared key for the team that this device accepted
 *   (stored digest), or this tab has not loaded the team's floor yet.
 * - no-identity: the invitee's key is not visible (no identity, or no shared notebook with you).
 * - invalid-identity: the invitee's key is malformed, or the server refused the sealed key
 *   (invalid_request: their device changed meanwhile).
 * - untrusted: a changed key was not confirmed, or another pass pinned a different key first.
 * - unconfirmed: hosted, and the user did not confirm the invitee's fingerprint (owner D8).
 * - pins-unsaved: the invitee's pin could not be kept.
 * - moved: a generation changed meanwhile.
 */
export type InviteKeys = "sealed" | "cannot-wrap" | "rollback" | "no-keys" | "no-identity" | "invalid-identity" | "untrusted" | "unconfirmed" | "pins-unsaved" | "moved";
export type Invited =
  | { invitation: Invitation; keys: "sealed"; recipient: MemberKey & { identity: NonNullable<MemberKey["identity"]> } }
  | { invitation: Invitation; keys: Exclude<InviteKeys, "sealed">; recipient?: undefined };
/**
 * The team the user chose to invite to. Child workspaces are never added here: teamId is a server
 * claim. ponytail: team container only; children wait for the steward sweep after accept. Upgrade: a
 * verifiable parent link the team key authenticates. floor: this tab's in-memory floor (mergeFloor), merged with the stored one, which can lag;
 * undefined (not loaded yet) sends no keys.
 */
export type InviteTarget = { container: ReportedContainer; ring: Keyring; floor: KeyFloor | undefined };

/**
 * Invites invitee to the target team. Keys go only when this device's floor allows them, this
 * browser holds the team's current key, and it can see the invitee's identity. The key is sealed
 * for that identity: the pin is checked (a changed key only after confirmation) and a first-seen
 * pin is stored before anything leaves, then a fresh step-up runs. The server installs the
 * envelope at accept while the generation is unchanged. Anything less sends no keys.
 */
export async function inviteWithKeys(api: InviteAPI, target: InviteTarget, invitee: Member, caller: Caller, store: PinStore, confirmChanged: (changes: PinChange[]) => boolean | Promise<boolean>): Promise<Invited> {
  const { container, ring } = target;
  const plain = async (keys: Exclude<InviteKeys, "sealed">): Promise<Invited> => ({ invitation: await api.invite(container, invitee.userId, invitee.role, []), keys });
  if (!caller.identity || !caller.canWrap) return plain("cannot-wrap");
  if (!target.floor) return plain("no-keys");
  // This device's floor decides, never the server's sharing state alone.
  const state = await store.loadKeyState(container.id);
  if (!keysAllowed(container, mergeFloor(target.floor, provenFloor(state)))) return plain("rollback");
  const key = container.sharedGeneration > 0 ? ring.get(container.keyGeneration) : undefined;
  // Only the key this device accepted for the generation leaves it, never one the caller merely holds.
  if (!key || state.digests[container.keyGeneration] !== bytesToHex(sha256(key))) return plain("no-keys");
  const identity = await api.userIdentity(invitee.userId);
  if (!identity) return plain("no-identity");
  try { publicKeyBytes(identity.publicKey); } catch { return plain("invalid-identity"); }
  const member = { ...invitee, identity: { deviceId: identity.deviceId, publicKey: identity.publicKey } };
  let pins = await store.load();
  const { changed } = comparePins(pins, [member]);
  // Hosted: a first-contact or merely first-seen invitee is confirmed like a changed key (owner D8).
  const verifying = !changed.length && (await unvouched(caller, [member])).length > 0;
  if (verifying) changed.push({ member, pinned: pins[member.userId] });
  if (changed.length) {
    if ((await confirmChanged(changed)) !== true) return plain(verifying ? "unconfirmed" : "untrusted");
    const confirmation = confirmFingerprintChange(pins, member);
    if (!(await store.confirm(confirmation, changed[0].pinned))) return plain("pins-unsaved");
    pins = confirmation.pins;
  }
  const sealed = await sealFor(member, container.id, container.keyGeneration, key, { ...caller.identity, userId: caller.userId }, pins);
  // A first-seen pin is kept before the key leaves; a different pin another pass stored meanwhile wins.
  if (sealed.fresh.length) {
    // Only the invitee's pin: storePins merges under stored pins, so an unrelated pin never conflicts here.
    const stored = await store.addFresh({ [member.userId]: identity.publicKey });
    if (!stored.ok) return plain(stored.conflicts.length ? "untrusted" : "pins-unsaved");
  }
  await api.stepUp();
  try {
    return { invitation: await api.invite(container, invitee.userId, invitee.role, [{ ...sealed.envelope, containerId: container.id }]), keys: "sealed", recipient: member };
  } catch (error) {
    // already_exists: a generation moved after this browser read it; the sweep shares the new key after accept.
    // KeysWaitingError: this browser learned of it first, while the dialogs were open.
    if (code(error) === "already_exists" || error instanceof KeysWaitingError) return plain("moved");
    // invalid_request: the server refused the envelope (the invitee's device changed meanwhile).
    if (code(error) === "invalid_request") return plain("invalid-identity");
    throw error;
  }
}
