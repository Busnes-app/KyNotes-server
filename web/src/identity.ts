import { generatePQIdentity } from "./pqIdentity";
import { loadPQ } from "./pq";
import { base64, fromBase64, type LoginKeys } from "./crypto";
import { IDENTITY_WRAP_ALG, sameBytes, unwrapIdentity, wrapIdentity, type Identity } from "./teamKeys";

/** The password-wrapped identity; only local login and step-up responses carry it. */
export type IdentityRecord = { orgId?: string; deviceId: string; publicKey: string; fingerprint: string; wrapAlg: string; wrappedPrivateKey: string };
/** wrapAlg of an identity created from a single sign-on session: no server copy (P5 adds a recovery code). */
export const DEVICE_ONLY_WRAP = "none";
/** wrapAlg of a hosted member's identity: sealed under the KyIdentity app subkey (appKeyring.ts); the server copy outlives every browser. */
export const KEYRING_WRAP = "keyring/1";
/** passwordCopy "addable": a reset stripped the password copy; the user's own password change may re-add it. */
export type PublicIdentity = { wrappedPrivateKey?: string; deviceId: string; publicKey: string; fingerprint: string; orgId?: string; wrapAlg?: string; recoveryId?: string; recoverySetAt?: string; passwordCopy?: string };
export type IdentityUpload = { publicKey: string; orgId?: string; wrapAlg: string; wrappedPrivateKey: string };
export type HeldIdentity = Identity & { deviceId: string; orgId?: string };
export type IdentityAPI = {
  myIdentity: () => Promise<PublicIdentity | undefined>;
  putMyIdentity: (input: IdentityUpload) => Promise<{ deviceId: string; orgId?: string }>;
  /** Proves the password and returns the wrapped identity, if the session may receive it. */
  stepUp: (authSecret: string) => Promise<IdentityRecord | undefined>;
};

/** Unlocks the server copy and refuses a public key the private key does not produce. */
export function openIdentity(record: IdentityRecord, userKEK: Uint8Array, userID: string): HeldIdentity {
  if (record.wrapAlg !== IDENTITY_WRAP_ALG) throw new Error("unsupported identity wrap");
  const identity = unwrapIdentity(userKEK, fromBase64(record.wrappedPrivateKey), userID);
  if (!sameBytes(identity.publicKey, fromBase64(record.publicKey))) throw new Error("identity public key mismatch");
  return { ...identity, deviceId: record.deviceId, orgId: record.orgId };
}

/** Why a password sign-in yields no identity: an administrator set the password (the user's own change creates it), or the identity has no password copy (this browser must be linked or restored). */
export type NoIdentity = "admin-password" | "device-only";

const unlock = (record: IdentityRecord, keys: LoginKeys, userID: string): HeldIdentity | NoIdentity => (record.wrapAlg === DEVICE_ONLY_WRAP ? "device-only" : openIdentity(record, keys.userKEK, userID));

/**
 * Opens the identity from the login response, or creates it on first password sign-in.
 * PUT needs a fresh step-up, which also returns an identity another tab created meanwhile.
 * Never replaces an identity it cannot open.
 */
export async function ensureIdentity(api: IdentityAPI, userID: string, keys: LoginKeys, fromLogin: IdentityRecord | undefined): Promise<HeldIdentity | NoIdentity> {
  await loadPQ();
  if (fromLogin) return unlock(fromLogin, keys, userID);
  const existing = await api.stepUp(keys.authSecret);
  if (existing) return unlock(existing, keys, userID);
  const identity = await generatePQIdentity();
  const upload = { publicKey: base64(identity.publicKey), wrapAlg: IDENTITY_WRAP_ALG, wrappedPrivateKey: base64(wrapIdentity(keys.userKEK, identity.privateKey, userID)) };
  try {
    const { deviceId, orgId } = await api.putMyIdentity(upload);
    return { ...identity, deviceId, orgId };
  } catch (error) {
    const code = (error as { code?: string }).code;
    if (code === "password_change_required") return "admin-password";
    // Another tab won the create race: use its identity, not ours.
    const winner = code === "identity_exists" ? await api.stepUp(keys.authSecret) : undefined;
    if (!winner) throw error;
    return unlock(winner, keys, userID);
  }
}

/**
 * The password-change payload: the same private key under the new userKEK, bound to its device ID.
 * Undefined when no identity exists. SSO step-ups withhold the wrapped key, so the vault copy is
 * used only when it matches the server's current identity.
 */
export async function rewrapIdentity(api: Pick<IdentityAPI, "myIdentity" | "stepUp">, userID: string, current: LoginKeys, next: LoginKeys, cached: HeldIdentity | undefined): Promise<{ identity: HeldIdentity; identityDeviceId: string; wrappedIdentityKey: string } | undefined> {
  await loadPQ();
  const live = await api.myIdentity();
  if (!live) return undefined;
  const holdsLive = (held: HeldIdentity | undefined): held is HeldIdentity => held?.deviceId === live.deviceId && sameBytes(held.publicKey, fromBase64(live.publicKey));
  let identity: HeldIdentity | undefined;
  if (live.wrapAlg === DEVICE_ONLY_WRAP) {
    // A reset stripped the password copy: re-add it from the copy this browser holds (the server binds it to live.deviceId).
    if (live.passwordCopy !== "addable" || !holdsLive(cached)) return undefined;
    identity = cached;
  } else {
    const record = await api.stepUp(current.authSecret);
    identity = record ? openIdentity(record, current.userKEK, userID) : holdsLive(cached) ? cached : undefined;
    if (!identity) throw new Error("Sign in with your password on this device before changing it");
  }
  // next.userKEK and next.authSecret (the verifier the change sets) come from one derivation of the new
  // password; the copy must open under it to the listed key, or nothing is sent.
  const wrapped = wrapIdentity(next.userKEK, identity.privateKey, userID);
  if (!sameBytes(unwrapIdentity(next.userKEK, wrapped, userID).publicKey, fromBase64(live.publicKey))) throw new Error("This browser's copy of your key is damaged. Use Forget this device, then sign in again.");
  return { identity, identityDeviceId: identity.deviceId, wrappedIdentityKey: base64(wrapped) };
}

export type DeviceOnlyAPI = Pick<IdentityAPI, "myIdentity"> & { putDeviceOnlyIdentity: (publicKey: string) => Promise<{ deviceId: string; orgId?: string }> };
/**
 * This browser's vault copy: load includes a pending one (deviceId "") and throws when unreadable.
 * save is false when nothing was kept; with expected it writes only while the vault still holds
 * that identity (null: none), so two tabs never overwrite each other's key.
 */
export type IdentityStore = { load: () => Promise<HeldIdentity | undefined>; save: (identity: HeldIdentity, expected?: HeldIdentity | null) => Promise<boolean>; noteReset?: (publicKey: Uint8Array) => Promise<void> };
/** unsaved: this browser keeps no identity (no vault, or it was cleared meanwhile). */
export type Settled = { kind: "held"; identity: HeldIdentity } | { kind: "link" } | { kind: "orphaned" } | { kind: "unsaved" };

/**
 * Creates a single sign-on account's identity on this browser (device-only), or finishes one an
 * interrupted run created. The key is kept here, pending, before the server learns it, so a lost
 * response never leaves an identity no browser holds. A held identity the server no longer lists is
 * replaced only with replace (the user's explicit choice); another browser's identity means linking.
 * Server refusals (step_up_pending, sso_sign_in_required, password_change_required, a cancelled
 * KySignOn confirmation) are thrown unchanged and leave the pending key for the next run.
 */
export async function settleSSOIdentity(api: DeviceOnlyAPI, store: IdentityStore, replace = false, retried = false): Promise<Settled> {
  let local = await store.load();
  const live = await api.myIdentity();
  if (live) {
    // Another tab may have kept this key after the first read: read again before sending this browser to link.
    if (!holdsLive(local, live)) local = await store.load();
    return local && holdsLive(local, live) ? finish(store, { ...local, orgId: live.orgId }, live.deviceId) : { kind: "link" };
  }
  if (local?.deviceId && !replace) return { kind: "orphaned" };
  const pending = local && !local.deviceId ? local : { ...await generatePQIdentity(), deviceId: "" };
  // Compare-and-swap against what this run read: a key another tab kept meanwhile is never overwritten.
  if (pending !== local && !(await store.save(pending, local ?? null))) return retried ? { kind: "unsaved" } : settleSSOIdentity(api, store, false, true);
  try {
    const { deviceId, orgId } = await api.putDeviceOnlyIdentity(base64(pending.publicKey));
    return await finish(store, { ...pending, orgId }, deviceId);
  } catch (error) {
    if ((error as { code?: string }).code !== "identity_exists") throw error;
    // Another tab of this browser sent the same key first: finish it. A different key: settle against it once.
    const now = await api.myIdentity();
    if (now && holdsLive(pending, now)) return finish(store, { ...pending, orgId: now.orgId }, now.deviceId);
    if (!retried) return settleSSOIdentity(api, store, false, true);
    throw error;
  }
}

/**
 * After a password sign-in: opens or creates the account's identity and keeps it, compare-and-swap
 * against the vault copy read before the server round trips, so a key another tab kept meanwhile is
 * never overwritten. Kept: true; not kept: false; else why there is none (NoIdentity).
 */
export async function settlePasswordIdentity(api: IdentityAPI, store: IdentityStore, userID: string, keys: LoginKeys, fromLogin?: IdentityRecord): Promise<boolean | NoIdentity> {
  const before = await store.load();
  const identity = await ensureIdentity(api, userID, keys, fromLogin);
  return typeof identity === "string" ? identity : store.save(identity, before ?? null);
}

/**
 * M4: this browser sent a reset (sent: its new public key), the server lists that key, and the vault
 * still holds another one: the reset finished, but its answer never arrived here.
 */
export const unfinishedReset = (local: HeldIdentity | undefined, live: PublicIdentity | undefined, sent: Uint8Array | undefined): boolean =>
  Boolean(local && live && sent && sameBytes(sent, fromBase64(live.publicKey)) && !sameBytes(local.publicKey, sent));

/**
 * The account's key outlives every browser: the server holds a password copy, a keyring/1 copy or a recovery-code copy.
 * A notebook's first key waits for this (keyring.ts planSweep), so no notebook becomes lost with a browser.
 */
export const recoverable = (live: PublicIdentity | null | undefined): boolean =>
  Boolean(live && (live.wrapAlg === IDENTITY_WRAP_ALG || live.wrapAlg === KEYRING_WRAP || live.recoveryId));

const holdsLive = (local: HeldIdentity | undefined, live: PublicIdentity) => local !== undefined && sameBytes(local.publicKey, fromBase64(live.publicKey));

/** Records the server's device ID on the vault copy. Held only while the vault still keeps this key; else unsaved. */
async function finish(store: IdentityStore, local: HeldIdentity, deviceId: string): Promise<Settled> {
  const identity = { ...local, deviceId };
  if (local.deviceId === deviceId || (await store.save(identity, local))) return { kind: "held", identity };
  // Another tab may have finished it, or "Forget this device" removed it.
  const now = await store.load();
  return now?.deviceId === deviceId && sameBytes(now.publicKey, local.publicKey) ? { kind: "held", identity: now } : { kind: "unsaved" };
}

export type IdentityStatus = "held" | "link" | "create" | "orphaned";
/** What this browser can do: use its copy, be linked, create (or finish) one, or replace an orphan. */
export function identityStatus(local: HeldIdentity | undefined, live: PublicIdentity | undefined): IdentityStatus {
  if (!live) return local?.deviceId ? "orphaned" : "create";
  if (!local || !sameBytes(local.publicKey, fromBase64(live.publicKey))) return "link";
  return local.deviceId === live.deviceId ? "held" : "create";
}

/** The vault copy may seal and open keys only while the server lists it as this account's identity, or cannot be reached. */
export function currentCopy(local: HeldIdentity | undefined, live: PublicIdentity | undefined | "unreachable"): HeldIdentity | undefined {
  if (!local?.deviceId) return undefined;
  if (live === "unreachable") return local;
  if (identityStatus(local, live) !== "held") return undefined;
  return live?.orgId !== undefined && live.orgId !== local.orgId ? { ...local, orgId: live.orgId } : local;
}
