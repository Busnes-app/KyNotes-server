import "fake-indexeddb/auto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { beginKeyringSignIn, claimBinding, forgetKeyring, keyringIdentity, keyringStore, restartAfterRefusal, storeKeyAgain, unlockKek } from "./appKeyring";
import { base64, fromBase64, sha256 } from "./crypto";
import { KEYRING_WRAP, recoverable, type PublicIdentity } from "./identity";
import * as ky from "./ky-ui/keyring";
import { pqReady, result, XWING_PUBLIC_BYTES } from "./pq";
import { concat } from "./teamKeys";

const ISSUER = "https://id.example";
const SCOPE = [ISSUER, "org_a", "usr_one", "kynotes"];
const KH_RV = "0b0ad7a4-3c41-4f0e-9a39-0d2a9d4d6f01";
const SUBKEY = Uint8Array.from({ length: 32 }, (_, i) => i + 7);

type Binding = ky.HandoffBinding & { handoff_expected: boolean };
const binding = (pk: string, over: Partial<Binding> = {}): Binding => ({ handoff_expected: true, issuer: ISSUER, org_id: SCOPE[1], user_id: SCOPE[2], client_id: SCOPE[3], redirect_uri: "https://notes.example/api/v1/auth/oidc/callback", code: "code-1", nonce: "nonce-1", keyring_pk: pk, ...over });
const json = (status: number, body?: unknown) => new Response(body === undefined ? null : JSON.stringify(body), { status });
const claims = (b: Binding | null | number) => vi.fn(async () => (typeof b === "number" ? json(b) : b ? json(200, b) : json(404))) as unknown as typeof fetch;

/** What KyIdentity's /keyring-handoff does: seal the subkey to the seed's public key under the transcript. */
async function deliver(pk: string, b: Binding, over: { kh_pk?: string; kh_kv?: string; tamper?: boolean } = {}) {
  const { info, aad } = ky.handoffTranscript(b, { kh_kv: 1, kh_rv: KH_RV });
  const pub = Uint8Array.from(atob(pk.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
  const packet = result(pqReady().xwingSeal(pub, info, aad, SUBKEY));
  if (over.tamper) packet[packet.length - 1] ^= 1;
  return { kh: ky.encodeBytes(packet), kh_pk: over.kh_pk ?? "xwing:1", kh_kv: over.kh_kv ?? "1", kh_rv: KH_RV };
}

/** A sign-in start whose seed is stored, as beginKeyringSignIn leaves it. */
async function started() {
  let pk = "";
  await beginKeyringSignIn("/", { config: async () => ({ issuerUrl: ISSUER }), post: async (_p, k) => { pk = k; return { authorizeUrl: `${ISSUER}/oauth/authorize?keyring_pk=${k}` }; }, go: () => undefined });
  return pk;
}
const deps = (fetcher: typeof fetch, fragment: ky.RawFragment | null, restart = vi.fn(async () => undefined)) => ({ scope: SCOPE, csrf: () => "csrf", fetcher, fragment, origin: "https://notes.example", restart });

beforeEach(async () => {
  sessionStorage.clear();
  await forgetKeyring();
  await keyringStore.purgeSeeds(Number.MAX_SAFE_INTEGER);
});

describe("sign-in start (test 9)", () => {
  const cfg = async () => ({ issuerUrl: ISSUER });
  it("aborts when the authorize URL is on another origin or carries another keyring_pk", async () => {
    const go = vi.fn();
    await expect(beginKeyringSignIn("/", { config: cfg, post: async (_p, k) => ({ authorizeUrl: `https://evil.example/oauth/authorize?keyring_pk=${k}` }), go })).rejects.toMatchObject({ code: "invalid_authorize_url" });
    await expect(beginKeyringSignIn("/", { config: cfg, post: async () => ({ authorizeUrl: `${ISSUER}/oauth/authorize?keyring_pk=${"A".repeat(1622)}` }), go })).rejects.toMatchObject({ code: "invalid_authorize_url" });
    expect(go).not.toHaveBeenCalled();
  });
  it("refuses a return path that leaves the origin and keeps a #hash out of the request", async () => {
    const post = vi.fn(async (_p: string, k: string) => ({ authorizeUrl: `${ISSUER}/oauth/authorize?keyring_pk=${k}` }));
    for (const bad of ["https://evil.example/", "//evil.example/", "/\\evil.example"]) await expect(beginKeyringSignIn(bad, { config: cfg, post, go: () => undefined })).rejects.toMatchObject({ code: "invalid_return_to" });
    await beginKeyringSignIn("/#/settings/devices", { config: cfg, post, go: () => undefined });
    expect(post.mock.calls.at(-1)![0]).toBe("/");
    expect(sessionStorage.getItem(ky.RETURN_HASH_KEY)).toBe("#/settings/devices");
  });
  it("marks only the page's own automatic launch", async () => {
    const post = vi.fn(async (_p: string, k: string, _auto: boolean) => ({ authorizeUrl: `${ISSUER}/oauth/authorize?keyring_pk=${k}` }));
    await beginKeyringSignIn("/", { config: cfg, post, go: () => undefined }, true);
    await beginKeyringSignIn("/", { config: cfg, post, go: () => undefined });
    expect(post.mock.calls.map((c) => c[2])).toEqual([true, false]);
  });
  it("stores the seed under 10 minutes and nothing else in web storage", async () => {
    await started();
    expect(JSON.stringify({ ...localStorage })).not.toMatch(/seed|keyring_pk/);
  });
});

describe("unlocking from the handoff (tests 1-3, 6)", () => {
  it("opens the subkey, caches it non-extractable and reloads with no further call", async () => {
    const pk = await started();
    const b = binding(pk);
    const got = await unlockKek(deps(claims(b), await deliver(pk, b)));
    expect(got).toMatchObject({ kek: { key_version: 1, keyring_version: KH_RV, scope: SCOPE } });
    const cached = await keyringStore.getKek();
    expect(cached!.kek.extractable).toBe(false);
    expect(await keyringStore.getSeed(pk)).toBeUndefined(); // seed deleted in finally
    const fetcher = vi.fn() as unknown as typeof fetch;
    expect(await unlockKek(deps(fetcher, null))).toMatchObject({ kek: { key_version: 1 } });
    expect(fetcher).not.toHaveBeenCalled(); // reload: zero calls
  });
  it("keeps a delivered subkey in memory only where the browser is a borrowed one, so a reload signs in again", async () => {
    await ready();
    const pk = await started();
    const b = binding(pk);
    expect(await unlockKek({ ...deps(claims(b), await deliver(pk, b)), persistKek: false })).toMatchObject({ kek: { key_version: 1 } });
    expect(await keyringStore.getKek()).toBeUndefined();
    expect(await keyringStore.getSeed(pk)).toBeUndefined();
    const restart = vi.fn(async () => undefined);
    expect(await unlockKek({ ...deps(claims(null), null, restart), persistKek: false })).toEqual({ restarting: true });
  });
  it("keeps no subkey once this sign-in was signed out in another tab, before the write or during it", async () => {
    for (const answers of [[true], [false, true]]) {
      const pk = await started();
      const b = binding(pk);
      expect(await unlockKek({ ...deps(claims(b), await deliver(pk, b)), ended: async () => answers.shift()! })).toEqual({ locked: "storage_unavailable" });
      expect(answers).toEqual([]);
      expect(await keyringStore.getKek()).toBeUndefined();
      expect(await keyringStore.getSeed(pk)).toBeUndefined();
    }
  });
  it("neither overwrites nor deletes a later sign-in's subkey, however late an earlier tab comes", async () => {
    const one = await started(), first = binding(one);
    await unlockKek(deps(claims(first), await deliver(one, first)));
    const kept = await keyringStore.getKek();
    expect(kept).toBeDefined();
    const replaced = async () => true, noAnswer = async () => { throw new Error("no answer"); };
    for (const asked of [replaced, noAnswer]) for (const persistKek of [true, false]) {
      const pk = await started(), b = binding(pk);
      expect(await unlockKek({ ...deps(claims(b), await deliver(pk, b)), persistKek, replaced: asked }), `${asked.name} ${persistKek}`).toEqual({ locked: "storage_unavailable" });
      expect(await keyringStore.getKek(), `${asked.name} ${persistKek}`).toEqual(kept);
    }
    // Also a tab of another account, for which the kept one is a stranger's.
    expect(await unlockKek({ ...deps(claims(null), null), scope: [SCOPE[0], SCOPE[1], "usr_other", SCOPE[3]], replaced })).toEqual({ locked: "storage_unavailable" });
    expect(await keyringStore.getKek()).toEqual(kept);
  });
  it("leaves the later sign-in's subkey if that one arrives while an earlier tab is about to write", async () => {
    const [one, two] = [await started(), await started()], [a, b] = [binding(one), binding(two)];
    const arriving = deps(claims(b), await deliver(two, b));
    let later: ReturnType<typeof unlockKek> | undefined;
    // The server's answer was true when it was given: the later sign-in begins right after it, and is done if nothing holds it.
    const replaced = async () => {
      if (later) return true;
      later = unlockKek(arriving);
      await Promise.race([later, new Promise((resolve) => setTimeout(resolve, 300))]);
      return false;
    };
    await unlockKek({ ...deps(claims(a), await deliver(one, a)), replaced });
    const got = await later!;
    expect(got).toMatchObject({ fresh: true });
    expect((await keyringStore.getKek())?.cachedAt).toBe("kek" in got && got.kek.cachedAt);
  });
  it.each([
    ["a client the app is not", (b: Binding) => ({ ...b, client_id: "other" }), "decrypt_failed"],
    ["a tampered nonce", (b: Binding) => ({ ...b, nonce: "nonce-2" }), "decrypt_failed"],
    ["a tampered code", (b: Binding) => ({ ...b, code: "code-2" }), "decrypt_failed"],
    ["another org", (b: Binding) => ({ ...b, org_id: "org_b" }), "decrypt_failed"],
  ])("refuses %s and never unlocks", async (_name, alter, code) => {
    const pk = await started();
    const sealed = binding(pk);
    const got = await unlockKek(deps(claims(alter(sealed) as Binding), await deliver(pk, sealed)));
    expect(got).toEqual({ locked: code });
    expect(await keyringStore.getKek()).toBeUndefined();
    expect(await keyringStore.getSeed(pk)).toBeUndefined();
  });
  it("refuses a handoff sealed for another account even when its transcript is self-consistent", async () => {
    const pk = await started();
    const other = binding(pk, { org_id: "org_b", user_id: "usr_two" });
    expect(await unlockKek(deps(claims(other), await deliver(pk, other)))).toEqual({ locked: "decrypt_failed" });
    expect(await keyringStore.getKek()).toBeUndefined();
    expect(await keyringStore.getSeed(pk)).toBeUndefined();
  });
  it("refuses a tampered packet, a downgrade and a replayed binding", async () => {
    for (const [over, claim, code] of [
      [{ tamper: true }, true, "decrypt_failed"], [{ kh_pk: "p256:1" }, true, "downgrade_refused"], [{}, false, "binding_expired"],
    ] as const) {
      const pk = await started();
      const b = binding(pk);
      expect(await unlockKek(deps(claims(claim ? b : null), await deliver(pk, b, over)))).toEqual({ locked: code });
      expect(await keyringStore.getKek()).toBeUndefined();
      expect(await keyringStore.getSeed(pk)).toBeUndefined();
    }
  });
  it("locks on Continue without encryption key, even when the server says nothing is expected for a member", async () => {
    const pk = await started();
    expect(await unlockKek(deps(claims(binding(pk)), null))).toEqual({ locked: "continued_without_key" });
    expect(await keyringStore.getKek()).toBeUndefined();
  });
  it("continues without encrypted surfaces only when the server says no handoff is expected", async () => {
    const pk = await started();
    expect(await unlockKek(deps(claims(binding(pk, { handoff_expected: false })), null))).toEqual({ none: true });
  });
  it("restarts sign-in once on a new browser, then stops on a retry screen", async () => {
    const restart = vi.fn(async () => undefined);
    expect(await unlockKek(deps(claims(null), null, restart))).toEqual({ restarting: true });
    expect(await unlockKek(deps(claims(null), null, restart))).toEqual({ locked: "seed_missing" });
    expect(restart).toHaveBeenCalledTimes(1);
  });
  it("honours rate limits three times, then reports them", async () => {
    vi.useFakeTimers();
    const fetcher = vi.fn(async () => new Response(null, { status: 429, headers: { "Retry-After": "1" } })) as unknown as typeof fetch;
    const done = claimBinding("csrf", fetcher).catch((e) => e);
    await vi.advanceTimersByTimeAsync(20_000);
    expect(await done).toMatchObject({ code: "rate_limited" });
    expect(fetcher).toHaveBeenCalledTimes(3);
    vi.useRealTimers();
  });
  it("fails closed when the cache is for another account and wipes it on logout", async () => {
    const pk = await started();
    const b = binding(pk);
    await unlockKek(deps(claims(b), await deliver(pk, b)));
    expect(await ky.loadCachedKek(keyringStore, ["https://id.example", "org_a", "usr_other", "kynotes"])).toBeNull();
    expect(await keyringStore.getKek()).toBeUndefined();
    await ready();
    expect(await keyringStore.getKek()).toBeDefined();
    await forgetKeyring(); // sign-out, or the 401 of a back-channel logout
    expect(await keyringStore.getKek()).toBeUndefined();
  });
});

async function ready() {
  const pk = await started();
  const b = binding(pk);
  const got = await unlockKek(deps(claims(b), await deliver(pk, b)));
  if (!("kek" in got)) throw new Error("not unlocked");
  return got.kek;
}

describe("the keyring/1 identity (tests 1, 2, 12)", () => {
  it("makes one silently on a first open, wraps it under the subkey and a spy never sees the subkey", async () => {
    const kek = await ready();
    const sent: string[] = [];
    const got = await keyringIdentity(kek, SCOPE, { get: async () => undefined, put: async (body) => { sent.push(JSON.stringify(body)); return { deviceId: "dev_1", orgId: "org_a" }; } });
    expect(got).toMatchObject({ identity: { deviceId: "dev_1" } });
    const body = JSON.parse(sent[0]);
    expect(body.wrapAlg).toBe(KEYRING_WRAP);
    const envelope = fromBase64(body.wrappedPrivateKey);
    expect(envelope.length).toBe(3411);
    // No raw subkey, in any encoding, in anything sent; none in web storage.
    const forms = [base64(SUBKEY), ky.encodeBytes(SUBKEY), [...SUBKEY].map((b) => b.toString(16).padStart(2, "0")).join("")];
    for (const form of forms) { expect(sent.join()).not.toContain(form); expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain(form); }
    // Wrong key, org, user or key version: the envelope never opens.
    const ctx = { app: "kynotes", orgId: "org_a", userId: "usr_one", purpose: "identity", keyVersion: 1 };
    await expect(ky.openEnvelope(kek.kek, ctx, envelope)).resolves.toHaveLength(3378);
    for (const bad of [{ orgId: "org_b" }, { userId: "usr_two" }, { keyVersion: 2 }, { purpose: "other" }]) await expect(ky.openEnvelope(kek.kek, { ...ctx, ...bad }, envelope)).rejects.toMatchObject({ code: "decrypt_failed" });
    const other = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(9), "HKDF", false, ["deriveKey", "deriveBits"]);
    await expect(ky.openEnvelope(other, ctx, envelope)).rejects.toMatchObject({ code: "decrypt_failed" });
  });
  it("opens the stored copy on another browser, and recovers across browsers with the same subkey", async () => {
    const kek = await ready();
    let stored: PublicIdentity | undefined;
    const first = await keyringIdentity(kek, SCOPE, { get: async () => stored, put: async (b) => { stored = { ...b, deviceId: "dev_1", fingerprint: "f", orgId: "org_a" }; return { deviceId: "dev_1", orgId: "org_a" }; } });
    const again = await keyringIdentity(kek, SCOPE, { get: async () => stored, put: async () => { throw new Error("must not write"); } });
    expect("identity" in first && "identity" in again && base64(first.identity.privateKey) === base64(again.identity.privateKey)).toBe(true);
    expect(recoverable(stored)).toBe(true);
  });
  it("opens the stored copy in an export-only session, and makes no key where there is none", async () => {
    const kek = await ready();
    let stored: PublicIdentity | undefined;
    const put = vi.fn(async (b: Omit<PublicIdentity, "deviceId" | "fingerprint" | "orgId">) => { stored = { ...b, deviceId: "dev_1", fingerprint: "f", orgId: "org_a" }; return { deviceId: "dev_1", orgId: "org_a" }; });
    expect(await keyringIdentity(kek, SCOPE, { get: async () => stored, put, readOnly: true })).toEqual({ locked: "nothing_kept" });
    expect(put).not.toHaveBeenCalled();
    await keyringIdentity(kek, SCOPE, { get: async () => stored, put });
    expect(await keyringIdentity(kek, SCOPE, { get: async () => stored, put, readOnly: true })).toMatchObject({ identity: { deviceId: "dev_1" } });
    expect(put).toHaveBeenCalledTimes(1);
  });
  it("opens the stored copy from a cached subkey with the encryption module not loaded (a reload)", async () => {
    const kek = await ready();
    let stored: PublicIdentity | undefined;
    const put = async (b: Omit<PublicIdentity, "deviceId" | "fingerprint" | "orgId">) => { stored = { ...b, deviceId: "dev_1", fingerprint: "f", orgId: "org_a" }; return { deviceId: "dev_1", orgId: "org_a" }; };
    const made = await keyringIdentity(kek, SCOPE, { get: async () => stored, put });
    // A reload: the subkey comes from the cache, no handoff ran, and nothing has loaded pq.wasm yet.
    const bytes = (globalThis as unknown as { pqWasmBytes: Uint8Array }).pqWasmBytes;
    const warm = globalThis.pqwasm;
    try {
      const { sri } = await import("./pq");
      vi.stubGlobal("__PQ_ASSETS__", { wasm: await sri(bytes.slice().buffer), exec: "sha384-unused" });
      vi.stubGlobal("fetch", vi.fn(async () => new Response(bytes.slice())));
      vi.stubGlobal("pqwasm", undefined);
      vi.resetModules();
      const cold = await import("./appKeyring");
      expect(globalThis.pqwasm).toBeUndefined();
      const got = await cold.keyringIdentity(kek, SCOPE, { get: async () => stored, put: async () => { throw new Error("must not write"); } });
      expect("identity" in made && "identity" in got && base64(made.identity.privateKey) === base64(got.identity.privateKey)).toBe(true);
    } finally {
      vi.unstubAllGlobals();
      globalThis.pqwasm = warm;
    }
  });
  it("never overwrites a key it cannot open, and a legacy key is a locked screen", async () => {
    const kek = await ready();
    const live = { deviceId: "dev_1", publicKey: base64(new Uint8Array(3249)), fingerprint: "f", wrapAlg: KEYRING_WRAP, wrappedPrivateKey: base64(new Uint8Array(3411).fill(1)) } as PublicIdentity;
    const put = vi.fn();
    expect(await keyringIdentity(kek, SCOPE, { get: async () => live, put })).toEqual({ locked: "decrypt_failed" });
    expect(await keyringIdentity(kek, SCOPE, { get: async () => ({ ...live, wrapAlg: "none", wrappedPrivateKey: undefined }), put })).toEqual({ locked: "legacy_key" });
    expect(put).not.toHaveBeenCalled();
  });
  it("refuses a copy whose private key is not the listed public key", async () => {
    const kek = await ready();
    let stored: PublicIdentity | undefined;
    await keyringIdentity(kek, SCOPE, { get: async () => undefined, put: async (b) => { stored = { ...b, deviceId: "dev_1", fingerprint: "f" }; return { deviceId: "dev_1" }; } });
    const swapped = { ...stored!, publicKey: base64(new Uint8Array(32).fill(5)) };
    expect(await keyringIdentity(kek, SCOPE, { get: async () => swapped, put: async () => { throw new Error("must not write"); } })).toMatchObject({ locked: expect.stringMatching(/decrypt_failed|unavailable/) });
  });
  it("locks, then restarts sign-in once, when the first write is refused", async () => {
    const kek = await ready();
    expect(await keyringIdentity(kek, SCOPE, { get: async () => undefined, put: async () => "refused" })).toEqual({ locked: "write_refused" });
    const restart = vi.fn(async () => undefined);
    expect(await restartAfterRefusal(restart)).toBe(true);
    expect(await restartAfterRefusal(restart)).toBe(false);
    expect(restart).toHaveBeenCalledTimes(1);
  });
});

describe("storing the key again", () => {
  const SESSION = "5".repeat(32);
  /** An account whose server copy another subkey sealed, and the subkey this sign-in brought. */
  async function moved() {
    const kek = await ready();
    const older = { ...kek, kek: await crypto.subtle.importKey("raw", new Uint8Array(32).fill(9), "HKDF", false, ["deriveKey", "deriveBits"]) };
    let stored: PublicIdentity | undefined;
    const get = async () => stored;
    const deviceId = `dev_${"0".repeat(26)}`;
    const made = await keyringIdentity(older, SCOPE, { get, put: async (b) => { stored = { ...b, deviceId, fingerprint: "f", orgId: "org_a" }; return { deviceId, orgId: "org_a" }; } });
    if (!("identity" in made)) throw new Error("no key");
    const noWrite = async () => { throw new Error("must not write"); };
    return { kek, older, get, held: made.identity, stored: stored!, set: (next: PublicIdentity) => { stored = next; }, open: (by: typeof kek) => keyringIdentity(by, SCOPE, { get, put: noWrite }) };
  }
  it("seals the same key under this sign-in's subkey, and signs the replacement of exactly the copy it read", async () => {
    const m = await moved();
    expect(await m.open(m.kek)).toEqual({ locked: "decrypt_failed" });
    const put = vi.fn(async (body: { replaces: string; wrappedPrivateKey: string; signature: string }) => {
      expect(Object.keys(body).sort()).toEqual(["replaces", "signature", "wrappedPrivateKey"]);
      expect(body.replaces).toBe(base64(sha256(fromBase64(m.stored.wrappedPrivateKey!))));
      const message = concat(new TextEncoder().encode(SESSION + m.stored.deviceId), fromBase64(body.replaces), sha256(fromBase64(body.wrappedPrivateKey)));
      expect(result(pqReady().hybridsigVerify(m.held.publicKey.subarray(33 + XWING_PUBLIC_BYTES), "kynotes/keyring-copy/v1", message, fromBase64(body.signature)))).toBe(true);
      m.set({ ...m.stored, wrappedPrivateKey: body.wrappedPrivateKey });
    });
    await storeKeyAgain(m.kek, SCOPE, m.held, SESSION, { get: m.get, put });
    const opened = await m.open(m.kek);
    expect("identity" in opened && base64(opened.identity.privateKey)).toBe(base64(m.held.privateKey));
    // A second try finds a copy that opens, and sends nothing.
    await storeKeyAgain(m.kek, SCOPE, m.held, SESSION, { get: m.get, put });
    expect(put).toHaveBeenCalledTimes(1);
  });
  it("sends nothing for another key, a missing or an older kind of copy, or while the copy can't be read", async () => {
    const m = await moved(), other = await moved(), put = vi.fn();
    await expect(storeKeyAgain(m.kek, SCOPE, other.held, SESSION, { get: m.get, put })).rejects.toThrow();
    for (const live of [undefined, { ...m.stored, wrapAlg: "none", wrappedPrivateKey: undefined }]) await expect(storeKeyAgain(m.kek, SCOPE, m.held, SESSION, { get: async () => live, put })).rejects.toThrow();
    await expect(storeKeyAgain(m.kek, SCOPE, m.held, SESSION, { get: async () => { throw new Error("offline"); }, put })).rejects.toThrow("offline");
    expect(put).not.toHaveBeenCalled();
  });
  it("tells a subkey this sign-in brought from one this browser had", async () => {
    const pk = await started();
    const b = binding(pk);
    expect(await unlockKek(deps(claims(b), await deliver(pk, b)))).toMatchObject({ fresh: true });
    expect(await unlockKek(deps(claims(404), null))).not.toHaveProperty("fresh");
  });
});
