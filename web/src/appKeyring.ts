import { base64, fromBase64, sha256 } from "./crypto";
import { KEYRING_WRAP, type HeldIdentity, type PublicIdentity } from "./identity";
import * as ky from "./ky-ui/keyring";
import { loadPQ, pqReady, result } from "./pq";
import { generatePQIdentity, identityPublic } from "./pqIdentity";
import { within } from "./signOut";
import { concat, sameBytes } from "./teamKeys";

// Hosted members only (keyring spec 1.1-1.4). The app subkey from KyIdentity is a KEK root that wraps the
// account identity as a keyring/1 envelope. Never log or persist key material, #kh= fragments or bindings.

const APP = "kynotes";
const CALLBACK_PATH = "/api/v1/auth/oidc/callback";
const RESTART_KEY = "kynotes-keyring-restart";

export const keyringStore: ky.KeyringStore = ky.openKeyringStore(APP);

/** The app's own PQ WASM; no second download. */
export const xwingAdapter: ky.XWingAdapter = {
  async generate() { await loadPQ(); return result(pqReady().xwingGenerate()); },
  async open(seed, info, aad, packet) { await loadPQ(); return result(pqReady().xwingOpen(seed, info, aad, packet)); },
};

export type LockReason = ky.KeyringErrorCode | "legacy_key" | "write_refused" | "nothing_kept" | "unavailable";
export type KeyringState =
  | { kind: "ready"; kek: ky.CachedKek; identity: HeldIdentity }
  /** The server says no handoff is expected (administrator, staff): no encrypted surfaces. */
  | { kind: "none" }
  | { kind: "locked"; reason: LockReason };

let captured: ky.RawFragment | null | undefined;
/** Reads and strips #kh= before anything mounts; the first call decides, later calls return the same value. */
export function takeKeyringFragment(): ky.RawFragment | null {
  captured ??= ky.captureFragment();
  return captured;
}

const restarted = () => { try { return sessionStorage.getItem(RESTART_KEY) === "1"; } catch { return true; } };
const markRestart = (on: boolean) => { try { on ? sessionStorage.setItem(RESTART_KEY, "1") : sessionStorage.removeItem(RESTART_KEY); } catch { /* storage blocked: restarted() already fails closed */ } };

export type StartDeps = {
  config: () => Promise<{ issuerUrl: string }>;
  post: (returnTo: string, keyringPk: string, auto: boolean) => Promise<{ authorizeUrl: string }>;
  go: (url: string) => void;
};

/** Hosted sign-in: a keyring_pk goes by POST, and the URL is checked before the browser follows it. */
export async function beginKeyringSignIn(returnTo: string, deps: StartDeps, auto = false): Promise<void> {
  const path = ky.stashReturnTo(returnTo);
  const keyringPk = await ky.beginHandoff({ adapter: xwingAdapter, store: keyringStore });
  try {
    const [{ issuerUrl }, { authorizeUrl }] = await Promise.all([deps.config(), deps.post(path, keyringPk, auto)]);
    deps.go(ky.assertAuthorizeUrl(authorizeUrl, { issuerOrigin: issuerUrl, keyringPk }));
  } catch (error) {
    await ky.wipeSeed(keyringStore, keyringPk);
    throw error;
  }
}

const jitter = (seconds: number) => new Promise((resolve) => setTimeout(resolve, Math.min(10, Math.max(1, seconds)) * 1000 * (1 + Math.random() / 2)));

/** The binding the callback recorded, once: null when it is gone (replayed or over 60 s). */
export async function claimBinding(csrf: string, fetcher: typeof fetch = fetch): Promise<ky.HandoffBinding | null> {
  for (let attempt = 0; ; attempt++) {
    const res = await fetcher("/api/v1/auth/sso/keyring-binding", { method: "POST", credentials: "include", headers: { "X-CSRF-Token": csrf, Accept: "application/json" } });
    if (res.status === 429 && attempt < 2) { await jitter(Number(res.headers.get("Retry-After")) || 1); continue; }
    const failed = ky.errorForStatus(res.status);
    if (failed?.code === "binding_expired") return null;
    if (failed) throw failed;
    if (!res.ok) throw new ky.KeyringError("storage_unavailable", "unavailable");
    return (await res.json()) as ky.HandoffBinding;
  }
}

const wrapContext = (scope: string[], keyVersion: number): ky.WrapContext => ({ app: APP, orgId: scope[1], userId: scope[2], purpose: "identity", keyVersion });

export type UnlockDeps = {
  scope: string[];
  csrf: () => string;
  /** Restarts sign-in with a fresh keyring_pk. */
  restart: () => Promise<void>;
  /** False: a delivered subkey stays in this page's memory; one this browser already held still opens it. */
  persistKek?: boolean;
  /** Signed out meanwhile in another tab: a delivered subkey is not kept, or goes again. */
  ended?: () => boolean | Promise<boolean>;
  /** Another sign-in took this one's place in this browser, or that can't be ruled out: its subkey never takes the place of the later one's. */
  replaced?: () => boolean | Promise<boolean>;
  origin?: string;
  fetcher?: typeof fetch;
  /** Tests inject the captured fragment; the app reads it once at startup (takeKeyringFragment). */
  fragment?: ky.RawFragment | null;
};

/** The subkey for this session: the cached one, or what the handoff and its binding deliver (fresh: this sign-in brought it). */
export async function unlockKek(deps: UnlockDeps): Promise<{ kek: ky.CachedKek; fresh?: true } | { none: true } | { locked: LockReason } | { restarting: true }> {
  const fragment = deps.fragment !== undefined ? deps.fragment : takeKeyringFragment();
  const store = keptUnless(deps.ended, deps.replaced);
  let cached: ky.CachedKek | null;
  try { cached = await ky.loadCachedKek(store, deps.scope); } catch { return { locked: "storage_unavailable" }; }
  if (cached && !fragment) return { kek: cached };
  let binding: ky.HandoffBinding | null;
  try { binding = await claimBinding(deps.csrf(), deps.fetcher); } catch (error) { return { locked: reason(error) }; }
  if (!binding) {
    if (fragment) {
      // Over 60 s or replayed: the binding names no seed, so every seed goes; one click finishes unlocking.
      await keyringStore.purgeSeeds(Number.MAX_SAFE_INTEGER).catch(() => undefined);
      return { locked: "binding_expired" };
    }
    if (cached) return { kek: cached };
    if (restarted()) return { locked: "seed_missing" };
    markRestart(true); // a new browser: one automatic sign-in with keyring_pk, then a retry screen
    await deps.restart();
    return { restarting: true };
  }
  if (!(binding as ky.HandoffBinding & { handoff_expected?: boolean }).handoff_expected) {
    await ky.wipeSeed(keyringStore, binding.keyring_pk);
    return { none: true };
  }
  if (binding.org_id !== deps.scope[1] || binding.user_id !== deps.scope[2] || binding.client_id !== deps.scope[3] || binding.issuer !== deps.scope[0]) {
    await ky.wipeSeed(keyringStore, binding.keyring_pk);
    return { locked: "decrypt_failed" };
  }
  try {
    const kek = await ky.consumeHandoff({
      fragment, binding, adapter: xwingAdapter, store, persistKek: deps.persistKek,
      expected: { issuer: deps.scope[0], clientId: deps.scope[3], redirectUri: `${deps.origin ?? location.origin}${CALLBACK_PATH}` },
    });
    ky.restoreReturnHash();
    return { kek, fresh: true };
  } catch (error) {
    return { locked: reason(error) };
  }
}

const KEK_CHECK_MS = 5000;
/**
 * The store for one sign-in. A sign-out notes that the session ended, then deletes the subkey; so looking again after the
 * write leaves none. The question whether this is still the browser's sign-in and the change are one step among its tabs:
 * a later sign-in writes either before the question, which then says so, or after the change. No answer in time changes nothing.
 */
const keptUnless = (ended: NonNullable<UnlockDeps["ended"]> = () => false, replaced: NonNullable<UnlockDeps["replaced"]> = () => false): ky.KeyringStore => ({
  ...keyringStore,
  putKek: (record) => alone(async () => {
    if (await ended()) throw new Error("signed out meanwhile");
    await still(replaced);
    await keyringStore.putKek(record);
    if (await ended()) { await keyringStore.deleteKek(); throw new Error("signed out meanwhile"); }
  }),
  deleteKek: () => alone(async () => { await still(replaced); await keyringStore.deleteKek(); }),
});
const still = async (replaced: NonNullable<UnlockDeps["replaced"]>) => {
  if ((await within(Promise.resolve(replaced()), KEK_CHECK_MS)) !== false) throw new Error("another sign-in meanwhile"); // the subkey kept here may be that one's
};
/** Hosted servers are https only, where every browser has Web Locks; without them it runs as it is. */
const alone = <T>(change: () => Promise<T>): Promise<T> => globalThis.navigator?.locks ? navigator.locks.request("kynotes-kek", change) : change();

const reason = (error: unknown): LockReason => (error instanceof ky.KeyringError ? error.code : "unavailable");

export type IdentityDeps = {
  /** An export-only sign-in: it opens the key the account has and never makes one. */
  readOnly?: boolean;
  get: () => Promise<PublicIdentity | undefined>;
  /** A bare PUT: a 403 must stay an error here, never open the KySignOn confirmation. */
  put: (body: { publicKey: string; wrapAlg: string; wrappedPrivateKey: string }) => Promise<{ deviceId: string; orgId?: string } | "refused" | "exists">;
};

/** Opens the account's keyring/1 identity, or on a first open makes it silently and wraps it under the subkey. */
export async function keyringIdentity(kek: ky.CachedKek, scope: string[], deps: IdentityDeps, retried = false): Promise<{ identity: HeldIdentity } | { locked: LockReason }> {
  const ctx = wrapContext(scope, kek.key_version);
  const live = await deps.get();
  if (live) {
    // A legacy key is unsupported on a hosted account: a locked screen, never a passphrase fallback or an overwrite.
    if (live.wrapAlg !== KEYRING_WRAP || !live.wrappedPrivateKey) return { locked: "legacy_key" };
    try {
      await loadPQ(); // a cached subkey skips the handoff, which is what loads the module otherwise
      const privateKey = await ky.openEnvelope(kek.kek, ctx, fromBase64(live.wrappedPrivateKey));
      const publicKey = identityPublic(privateKey);
      if (!sameBytes(publicKey, fromBase64(live.publicKey))) return { locked: "decrypt_failed" };
      markRestart(false);
      return { identity: { publicKey, privateKey, deviceId: live.deviceId, orgId: live.orgId } };
    } catch (error) {
      return { locked: reason(error) };
    }
  }
  if (deps.readOnly) return { locked: "nothing_kept" };
  const fresh = await generatePQIdentity();
  const envelope = await ky.sealEnvelope(kek.kek, ctx, fresh.privateKey);
  const sent = await deps.put({ publicKey: base64(fresh.publicKey), wrapAlg: KEYRING_WRAP, wrappedPrivateKey: base64(envelope) });
  if (sent === "refused") return { locked: "write_refused" }; // no delivery evidence, or the 60 s allowance is spent
  if (sent === "exists") return retried ? { locked: "unavailable" } : keyringIdentity(kek, scope, deps, true); // another tab won
  markRestart(false);
  return { identity: { ...fresh, deviceId: sent.deviceId, orgId: sent.orgId } };
}

const COPY_LABEL = "kynotes/keyring-copy/v1";
/**
 * Stores held, the account's own key, again under the subkey this sign-in delivered, in the place of a server copy
 * that one doesn't open. The key signs the replacement of exactly the copy read here, for the page's session only
 * (its mark; keyprotocol.KeyringCopyMessage).
 * Nothing is sent when the copy opens by now or belongs to another key. The caller reloads: the page then reads the
 * new copy back, and only that marks this browser's key as one a sign-in brings back.
 */
export async function storeKeyAgain(kek: ky.CachedKek, scope: string[], held: HeldIdentity, session: string, deps: { get: IdentityDeps["get"]; put: (body: { replaces: string; wrappedPrivateKey: string; signature: string }) => Promise<void> }): Promise<void> {
  const live = await deps.get();
  const opened = await keyringIdentity(kek, scope, { get: async () => live, put: async () => "refused", readOnly: true });
  if ("identity" in opened) return; // stored again meanwhile
  if (opened.locked !== "decrypt_failed" || !live?.wrappedPrivateKey || !sameBytes(identityPublic(held.privateKey), fromBase64(live.publicKey))) throw new Error("not this account's key");
  const next = await ky.sealEnvelope(kek.kek, wrapContext(scope, kek.key_version), held.privateKey);
  const replaces = sha256(fromBase64(live.wrappedPrivateKey));
  const signature = result(pqReady().hybridsigSign(held.privateKey.subarray(65, 97), held.privateKey.subarray(97, 129), COPY_LABEL, concat(new TextEncoder().encode(session + live.deviceId), replaces, sha256(next))));
  await deps.put({ replaces: base64(replaces), wrappedPrivateKey: base64(next), signature: base64(signature) });
}

/** Wipes the cached subkey, and rejects when it could not. */
export const wipeKeyring = (): Promise<unknown> => ky.clearCachedKek(keyringStore);
/** Wipes the cached subkey (sign-out, back-channel logout, a changed scope). Best effort. */
export const forgetKeyring = () => wipeKeyring().catch(() => undefined);
/** Also the seeds of sign-ins under way: what a delivered subkey that nobody claimed would still open with. */
export const dropKeyring = () => Promise.all([forgetKeyring(), keyringStore.purgeSeeds(Number.MAX_SAFE_INTEGER).catch(() => undefined)]);

/** Restart once with a new keyring_pk after a failed first write; a second failure is a retry screen. */
export async function restartAfterRefusal(restart: () => Promise<void>): Promise<boolean> {
  if (restarted()) return false;
  markRestart(true);
  await restart();
  return true;
}
export const keyringRestarted = restarted;
