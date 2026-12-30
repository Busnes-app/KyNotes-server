import { identityPublic } from "./pqIdentity";
import { loadPQ } from "./pq";
import type { HeldIdentity } from "./identity";
import type { KeyState } from "./keyring";
import { keepStorage } from "./persist";
import { DISPUTED, isPinConfirmation, sameKey, type PinConfirmation, type Pins } from "./pins";
import { sameBytes } from "./teamKeys";
const databaseName = "kynotes-web";
const storeName = "notes";

export type CachedNote = { id: string; containerID: string; version: number; payload: Uint8Array; updatedAt: string; keyGeneration?: number; unsent?: true };
/**
 * owner: the user ID that queued it. The cache and queue are keyed by [owner, id], so one account never
 * reads or replaces another's. previousKey: waiting under the key a reset replaced; never sent (M5).
 * gone: the server no longer has its page (deleted elsewhere); never sent, listed under Unsent edits.
 */
export type PendingSave = CachedNote & { owner: string; previousKey?: true; gone?: true; conflicted?: true };
/** owner: the user ID that started it; only that account lists, resumes, re-seals or clears it. */
export type PendingUpload = { uploadId: string; owner: string; containerID: string; objectID: string; objectVersion: number; keyGeneration: number; chunkBytes: number; nextChunk: number; payload: Uint8Array; metadataCiphertext: string; name: string; type: string; size: number };

const OWNED = ["owner", "id"];

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(databaseName, 7);
    request.onupgradeneeded = (event) => {
      const db = request.result;
      // Version 6: content is sealed only with container keys or the identity's waiting key. Rows from
      // earlier builds may be sealed with the login key, which nothing opens any more: dropped, not tried.
      if (event.oldVersion < 6) {
        for (const name of [storeName, "pending", "uploads"]) if (db.objectStoreNames.contains(name)) db.deleteObjectStore(name);
        try { localStorage.removeItem("kynotes-pending-saves"); } catch { /* storage disabled: nothing was kept there either */ }
      }
      if (!db.objectStoreNames.contains(storeName)) db.createObjectStore(storeName, { keyPath: OWNED });
      if (!db.objectStoreNames.contains("pending")) db.createObjectStore("pending", { keyPath: OWNED });
      if (!db.objectStoreNames.contains("uploads")) db.createObjectStore("uploads", { keyPath: "uploadId" });
      if (!db.objectStoreNames.contains("keys")) db.createObjectStore("keys", { keyPath: "username" });
      // Version 7: earlier builds kept the login secret in the vault record, where it could sign in: dropped.
      if (event.oldVersion < 7) {
        const rows = request.transaction!.objectStore("keys").openCursor();
        rows.onsuccess = () => {
          const row = rows.result;
          if (!row) return;
          if ("authSecret" in row.value) { const { authSecret: _, ...kept } = row.value; row.update(kept); }
          row.continue();
        };
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("Unable to open local note store"));
  });
}

/** Settles when the transaction commits, and rejects when it errors or aborts, so a write never hangs. */
function committed<T>(transaction: IDBTransaction, result: () => T): Promise<T> {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve(result());
    transaction.onerror = () => reject(transaction.error ?? new Error("Local store write failed"));
    transaction.onabort = () => reject(transaction.error ?? new Error("Local store write aborted"));
  });
}

/** A request callback that aborts its transaction when it throws (DataCloneError, quota), instead of leaving it open. */
const guarded = (transaction: IDBTransaction, callback: () => void) => () => {
  try { callback(); } catch { transaction.abort(); }
};

/** One write to one store, resolved only once it commits. */
async function write(name: string, work: (store: IDBObjectStore) => void): Promise<void> {
  const db = await openDatabase();
  try {
    const transaction = db.transaction(name, "readwrite");
    const done = committed(transaction, () => undefined);
    guarded(transaction, () => work(transaction.objectStore(name)))();
    await done;
  } finally {
    db.close();
  }
}

export async function putNote(owner: string, note: CachedNote): Promise<void> {
  await write(storeName, (store) => store.put({ ...note, owner }));
}

async function getRow(key: string[]): Promise<CachedNote | undefined> {
  const db = await openDatabase();
  const row = await new Promise<(CachedNote & { owner: string }) | undefined>((resolve, reject) => {
    const request = db.transaction(storeName).objectStore(storeName).get(key);
    request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error);
  });
  db.close();
  if (!row) return undefined;
  const { owner: _owner, ...note } = row;
  return note;
}

export const getNote = (owner: string, id: string) => getRow([owner, id]);

/** Everything this browser keeps of an object that was deleted: its copy and its queued edit, together. */
export async function deleteNote(owner: string, id: string): Promise<void> {
  const db = await openDatabase();
  try {
    const tx = db.transaction([storeName, "pending"], "readwrite");
    const done = committed(tx, () => undefined);
    for (const name of [storeName, "pending"]) tx.objectStore(name).delete([owner, id]);
    await done;
  } finally { db.close(); }
}

export async function queueSave(note: PendingSave): Promise<void> {
  await write("pending", (store) => store.put(note));
}

/** Keep the cache and its unsent edit in one transaction: a persisted draft is always drainable. */
export async function putDraft(note: PendingSave): Promise<void> {
 const db = await openDatabase();
 try {
  const tx = db.transaction([storeName, "pending"], "readwrite");
  const done = committed(tx, () => undefined);
  guarded(tx, () => { tx.objectStore(storeName).put({...note,unsent:true}); tx.objectStore("pending").put(note); })();
  await done;
 } finally { db.close(); }
}

export async function getQueuedSave(owner: string, id: string): Promise<PendingSave | undefined> {
 const db = await openDatabase();
 try {
  return await new Promise<PendingSave | undefined>((resolve, reject) => {
   const read = db.transaction("pending").objectStore("pending").get([owner, id]);
   read.onsuccess = () => resolve(read.result); read.onerror = () => reject(read.error);
  });
 } finally { db.close(); }
}

/** Recover only marked unsent drafts, including a draft older than the current server version.
 * Ordinary old caches stay caches. Read and queue atomically so another tab's newer copy wins.
 */
// expectedLegacy is supplied only when a same-version plaintext comparison proves
// an old unmarked cache differs from the server; older ordinary caches stay untouched.
export async function recoverDraft(owner: string, id: string, expectedLegacy?: CachedNote): Promise<PendingSave | undefined> {
 const db = await openDatabase();
 try {
  const tx = db.transaction([storeName, "pending"], "readwrite");
  let result: PendingSave | undefined;
  const done = committed(tx, () => result);
  const queued = tx.objectStore("pending").get([owner,id]);
  queued.onsuccess = guarded(tx, () => {
   result = queued.result;
   const cached = tx.objectStore(storeName).get([owner,id]);
   cached.onsuccess = guarded(tx, () => {
    let draft: (CachedNote & {owner:string}) | undefined = cached.result;
    if (draft && expectedLegacy && !result?.gone && !result?.previousKey && sameDraft(draft,expectedLegacy)) {
      draft={...draft,unsent:true};tx.objectStore(storeName).put(draft);
    }
    if (!draft?.unsent || result?.gone || result?.previousKey) return;
    if (result && result.updatedAt > draft.updatedAt) return;
    if (result && sameBytes(result.payload,draft.payload)) return;
    result = {...draft,owner};
    tx.objectStore("pending").put(result);
   });
  });
  return await done;
 } finally { db.close(); }
}

export const sameDraft = (current: CachedNote | undefined, expected: CachedNote) => Boolean(current && current.updatedAt === expected.updatedAt && current.version === expected.version && current.keyGeneration === expected.keyGeneration && sameBytes(current.payload, expected.payload));

/** Settle exactly this edit, preserving another tab's newer draft even at the same timestamp.
 * A committed version acknowledges the cache; a recovered conflict deletes its obsolete cache.
 */
export async function settleDraft(expected: PendingSave, version?: number): Promise<void> {
 const db = await openDatabase();
 try {
  const tx = db.transaction([storeName,"pending"],"readwrite");
  const done = committed(tx,()=>undefined);
  const key=[expected.owner,expected.id];
  const queued=tx.objectStore("pending").get(key);
  queued.onsuccess=guarded(tx,()=>{if(sameDraft(queued.result,expected)) tx.objectStore("pending").delete(key);});
  const cached=tx.objectStore(storeName).get(key);
  cached.onsuccess=guarded(tx,()=>{
   const current: (CachedNote & {owner:string}) | undefined = cached.result;
   if(!current || !sameDraft(current,expected)) return;
   if(version===undefined) tx.objectStore(storeName).delete(key);
   else {const {unsent:_,...kept}=current;tx.objectStore(storeName).put({...kept,version});}
  });
  await done;
 } finally {db.close();}
}

/** Every account's queued saves. */
export async function pendingSaves(): Promise<PendingSave[]> {
  const db = await openDatabase();
  const result = await new Promise<PendingSave[]>((resolve, reject) => {
    const request = db.transaction("pending").objectStore("pending").getAll();
    request.onsuccess = () => resolve(request.result as PendingSave[]);
    request.onerror = () => reject(request.error);
  });
  db.close();
  return result;
}

/** Deletes owner's queued save of id only while it is the one saved at updatedAt: a newer save (another tab's) stays. */
export async function clearQueuedSave(owner: string, id: string, updatedAt: string): Promise<void> {
  await write("pending", (store) => {
    const read = store.get([owner, id]);
    read.onsuccess = guarded(store.transaction, () => {
      if ((read.result as PendingSave | undefined)?.updatedAt === updatedAt) store.delete([owner, id]);
    });
  });
}

/**
 * Replaces (or, with next undefined, deletes) the queued save expected only while it is still the
 * entry the caller read: a save that replaced it meanwhile is never overwritten. next keeps its owner and id.
 */
export async function replaceQueuedSave(expected: PendingSave, next?: PendingSave): Promise<boolean> {
  const db = await openDatabase();
  try {
    const tx = db.transaction([storeName, "pending"], "readwrite");
    let same = false;
    const done = committed(tx, () => same);
    const key = [expected.owner, expected.id];
    const pending = tx.objectStore("pending");
    const read = pending.get(key);
    read.onsuccess = guarded(tx, () => {
      same = sameDraft(read.result, expected);
      if (!same) return;
      if (!next) { pending.delete(key); return; }
      const replacement = { ...next, owner: expected.owner, id: expected.id };
      pending.put(replacement);
      // A re-seal and its source cache move together. Another tab's distinct
      // bytes still win, including when it used the same timestamp.
      const cached = tx.objectStore(storeName).get(key);
      cached.onsuccess = guarded(tx, () => {
        const current: CachedNote | undefined = cached.result;
        if (sameDraft(current, expected)) tx.objectStore(storeName).put({ ...replacement, unsent: current?.unsent });
      });
    });
    return await done;
  } finally { db.close(); }
}

export async function putUpload(upload: PendingUpload): Promise<void> {
  await write("uploads", (store) => store.put(upload));
}
/** owner's pending uploads; another account's, and any without an owner, are never returned. */
export async function pendingUploads(owner: string): Promise<PendingUpload[]> {
  const db = await openDatabase();
  const result = await new Promise<PendingUpload[]>((resolve, reject) => { const request = db.transaction("uploads").objectStore("uploads").getAll(); request.onsuccess = () => resolve(request.result as PendingUpload[]); request.onerror = () => reject(request.error); });
  db.close(); return owner ? result.filter((upload) => upload.owner === owner) : [];
}
/**
 * Stores next in place of old in one step, only while old is still kept, and reports whether it was: a
 * cancelled or finished upload, or one another tab replaced, never comes back.
 */
export async function replaceUpload(old: PendingUpload, next: PendingUpload): Promise<boolean> {
  let kept = false;
  await write("uploads", (store) => {
    const read = store.get(old.uploadId);
    read.onsuccess = guarded(store.transaction, () => {
      kept = (read.result as PendingUpload | undefined)?.owner === old.owner;
      if (!kept) return;
      store.delete(old.uploadId);
      store.put(next);
    });
  });
  return kept;
}
/** Deletes uploadId only while it is owner's. */
export async function clearUpload(owner: string, uploadId: string): Promise<void> {
  await write("uploads", (store) => {
    const read = store.get(uploadId);
    read.onsuccess = guarded(store.transaction, () => { if ((read.result as PendingUpload | undefined)?.owner === owner) store.delete(uploadId); });
  });
}

/**
 * Opens this browser's vault record for username, keeping what it holds. The record never holds a
 * login secret, so nothing kept here can sign in or step up: those always take the typed password.
 */
export async function openVault(username: string): Promise<void> {
  await write("keys", (store) => {
    const read = store.get(username);
    read.onsuccess = guarded(store.transaction, () => store.put({ ...read.result, username, updatedAt: new Date().toISOString() }));
  });
}

/** The record of a browser that keeps nothing: see openMemoryVault. */
let memoryVault: VaultRecord | undefined;
/**
 * Keeps username's vault record in this page alone, for a browser that is only borrowed: nothing of it is
 * written, and it is gone with the page.
 */
export function openMemoryVault(username: string): void {
  memoryVault = { username, updatedAt: new Date().toISOString() };
}
export function closeMemoryVault(): void { memoryVault = undefined; }

/** Runs the server call, then opens the vault and keeps the identity best-effort: the vault is a convenience and never fails a sign-in. */
export async function rememberAfter<T>(call: () => Promise<T>, username: string, held?: { userID: string; identity: HeldIdentity }): Promise<T> {
  const result = await call();
  try {
    await openVault(username);
    if (held) await storeIdentityKey(username, held.userID, held.identity);
  } catch { /* no IndexedDB: the next visit prompts for the password again */ }
  return result;
}

/**
 * The identity as the vault keeps it. Secure contexts: the private key sealed (AES-256-GCM, AAD
 * kynotes/device-identity/v1|<userID>|<deviceId>) under deviceKey, a non-extractable WebCrypto key
 * kept in the same record, so "Forget this device" stays one delete. This only keeps the raw key out
 * of the record's plain values: it is not at-rest protection (the browser writes deviceKey's bytes
 * to the same profile) and page script can call decrypt. Plain-HTTP origins have no WebCrypto and
 * keep the raw key, as before. deviceId "" marks an identity created here that the server has not
 * confirmed yet (settleSSOIdentity). fromKeyring: this browser opened the server's copy of this very key with the subkey from KyIdentity, or the server took it,
 * so the next one brings it back and a sign-out may remove it (releaseIdentityKey). Without it this may be the only copy.
 * session: the mark of the last hosted sign-in that used it, so that the end of that session finds it (releaseEndedKey); "" if that one had none.
 */
type SealedIdentity = { orgId?: string; userID: string; deviceId: string; publicKey: Uint8Array; fromKeyring?: true; session?: string; sealed: Uint8Array; deviceKey: CryptoKey };
type RawIdentity = { orgId?: string; userID: string; deviceId: string; publicKey: Uint8Array; fromKeyring?: true; session?: string; privateKey: Uint8Array };
type VaultIdentity = SealedIdentity | RawIdentity;
/** resetSent: the public key a reset from this browser sent; cleared once this browser keeps that key. */
/**
 * generation is for tabs and versions before Retirement: one above the retired generation, which they take
 * for the lowest to write at. They raise it to whatever a server reported to them, which retires the mark of
 * then (claimOf), and write that same number again with every save. Without a key yet it is kept for the first.
 */
type StoredKeyState = KeyState & { generation?: number };
/**
 * What this device holds retired, beside the key states because an older version rewrites a whole state and
 * leaves the rest of the record alone. used: the reported numbers of older versions that have retired a mark;
 * the same number never retires a later one. holders (KeyState) are beside them for the same reason.
 */
type Retirement = { retired: number; used?: number[] };
/** person: whose memory was last written while this username's record was open, or else moved out of it (updateMemory); it is in their own row. */
type VaultRecord = { username: string; updatedAt: string; person?: string; identity?: VaultIdentity; pins?: { userID: string; keys: Pins }; verified?: { userID: string; keys: Pins }; keyStates?: { userID: string; byContainer: Record<string, StoredKeyState> }; retirements?: { userID: string; byContainer: Record<string, Retirement> }; holders?: { userID: string; byContainer: Record<string, string[]> }; resetSent?: { userID: string; publicKey: Uint8Array } };

/**
 * How the vault stores the private key, not how well it is protected. "wrapped": sealed under a
 * non-exportable key stored beside it in the same profile (not at-rest protection). "plain": a
 * plain-HTTP origin has no WebCrypto and stores the raw key.
 */
export const identityStorage = (): "wrapped" | "plain" =>
  globalThis.isSecureContext === true && typeof globalThis.crypto?.subtle?.generateKey === "function" ? "wrapped" : "plain";

const identityAAD = (userID: string, deviceId: string) => new TextEncoder().encode(`kynotes/device-identity/v1|${userID}|${deviceId}`);

async function sealForDevice(userID: string, identity: HeldIdentity): Promise<VaultIdentity> {
  const base = { orgId: identity.orgId, userID, deviceId: identity.deviceId, publicKey: identity.publicKey.slice() };
  if (identityStorage() === "plain") return { ...base, privateKey: identity.privateKey.slice() };
  const deviceKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: identityAAD(userID, identity.deviceId) }, deviceKey, identity.privateKey.slice()));
  const sealed = new Uint8Array(12 + body.length);
  sealed.set(iv);
  sealed.set(body, 12);
  return { ...base, sealed, deviceKey };
}

/** The held identity, or undefined when the copy does not open or is not its public key's. */
async function openForDevice(stored: VaultIdentity): Promise<HeldIdentity | undefined> {
  try {
    const privateKey = "privateKey" in stored ? stored.privateKey
      : new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: stored.sealed.slice(0, 12), additionalData: identityAAD(stored.userID, stored.deviceId) }, stored.deviceKey, stored.sealed.slice(12)));
    if (privateKey.length !== 32) await loadPQ();
    return sameBytes(identityPublic(privateKey), stored.publicKey) ? { orgId: stored.orgId, deviceId: stored.deviceId, publicKey: stored.publicKey, privateKey } : undefined;
  } catch {
    return undefined;
  }
}

/** True when the record holds expected for userID (null: holds none), compared by public key. */
const holds = (record: VaultRecord, userID: string, expected: HeldIdentity | null) => {
  const current = record.identity?.userID === userID ? record.identity : undefined;
  return expected === null ? !current : current !== undefined && sameBytes(current.publicKey, expected.publicKey);
};

/**
 * Keeps the identity in the existing vault record. expected makes it a compare-and-swap inside one
 * IndexedDB transaction (sealing happens before it, because WebCrypto awaits would end the
 * transaction): another tab's key is never overwritten. False: nothing was kept (no record, no
 * IndexedDB, or the record no longer holds expected). With keyring it is that sign-in's key, but only
 * markFromKeyring says that a sign-in brings it back.
 */
export async function storeIdentityKey(username: string, userID: string, identity: HeldIdentity, expected?: HeldIdentity | null, keyring?: FromKeyring): Promise<boolean> {
  const plain = await sealForDevice(userID, identity).catch(() => undefined);
  const stored = plain && keyring?.mark ? { ...plain, session: keyring.mark } : plain;
  // Only in an opened vault record: updateRecord never creates one.
  const kept = stored ? await updateRecord(username, (record) => {
    if (keyring?.ended() || (expected !== undefined && !holds(record, userID, expected))) return undefined;
    const { resetSent, ...rest } = record;
    // Keeping the key a reset sent finishes that reset here.
    return resetSent && resetSent.userID === userID && sameBytes(resetSent.publicKey, identity.publicKey) ? { ...rest, identity: stored } : { ...record, identity: stored };
  }, keyring?.mark) : false;
  if (kept && !memoryVault) void keepStorage();
  return kept;
}

/**
 * The key came with, or was taken at, a hosted sign-in. ended: that sign-in was signed out meanwhile in another tab.
 * It is asked inside the write's transaction, and so is the list of ended sessions for mark, the sign-in's session:
 * the sign-out writes that in the transaction that removes the key, so whichever is second sees the other, and no
 * key comes back after it was removed, however late the write comes.
 */
export type FromKeyring = { ended: () => boolean; mark?: string };
/**
 * The sessions this browser signed out of, by their marks, in a row of their own beside the vault records: neither
 * "Forget this device" nor a new username loses it. A mark is no secret (signOut.ts names a cookie by it).
 */
const ENDED = "", ENDED_KEPT = 16;
const endedIn = (row: unknown): string[] => (row as { ended?: string[] } | undefined)?.ended ?? [];
/** Adds mark within the caller's transaction. A page of an older server has none (""). */
const putEnded = (keys: IDBObjectStore, mark: string) => {
  if (!mark) return;
  const read = keys.get(ENDED);
  read.onsuccess = guarded(keys.transaction, () => keys.put({ username: ENDED, ended: [...endedIn(read.result).filter((each) => each !== mark), mark].slice(-ENDED_KEPT) }));
};
export const noteSessionEnded = (mark: string): Promise<void> => write("keys", (keys) => putEnded(keys, mark));
/** Whether this browser signed out of mark's session. false too when its storage can't be read: then nothing is kept in it either. */
export async function sessionEnded(mark: string): Promise<boolean> {
  return mark !== "" && endedIn(await readRow(ENDED).catch(() => undefined)).includes(mark);
}
/**
 * Marks the key this browser already holds as one a hosted sign-in delivers. False: it holds another, keeps nothing, or
 * a later session uses the key by now: what an earlier one opened no longer says what a sign-in brings back. The caller
 * asks the server after its session was noted with the key and before this (unlockHosted): a session that noted itself
 * earlier shows there, a later one here.
 */
export async function markFromKeyring(username: string, userID: string, publicKey: Uint8Array, { ended, mark }: FromKeyring): Promise<boolean> {
  const marked = await updateRecord(username, (record) => (!ended() && record.identity?.userID === userID && sameBytes(record.identity.publicKey, publicKey) && (record.identity.session ?? mark ?? "") === (mark ?? "") ? { ...record, identity: { ...record.identity, fromKeyring: true, ...(mark && { session: mark }) } } : undefined), mark);
  if (marked) unnoted.delete(userID);
  return marked;
}
/** KyIdentity or this server just showed that it can't give userID's key back: what this browser holds may be the only copy. */
export async function unmarkFromKeyring(userID: string): Promise<void> {
  await write("keys", (keys) => eachRecord(keys, (record, row) => {
    if (record.identity?.userID !== userID || !record.identity.fromKeyring) return;
    const { fromKeyring: _, ...identity } = record.identity;
    row.update({ ...record, identity });
  }));
}
/**
 * From now on mark's session uses the key kept here for userID, also if this sign-in can't open or deliver it. Not one
 * that has ended meanwhile. That an earlier sign-in brought the key says nothing of this one: until this one opened the
 * server's copy and marks it anew (markFromKeyring), the key may be the only copy. So it is for a sign-in without a mark
 * (an older server's), and for one that couldn't be written here: this page then removes no key of theirs (unnoted).
 */
export async function noteKeySession(userID: string, mark: string): Promise<void> {
  unnoted.add(userID);
  await write("keys", (keys) => {
    const ended = keys.get(ENDED);
    ended.onsuccess = guarded(keys.transaction, () => {
      if (!endedIn(ended.result).includes(mark)) eachRecord(keys, (record, row) => {
        if (record.identity?.userID !== userID || record.identity.session === mark) return;
        const { fromKeyring: _, ...identity } = record.identity;
        row.update({ ...record, identity: { ...identity, session: mark } });
      });
    });
  });
  unnoted.delete(userID);
}
/** Whose key may still carry what an earlier sign-in showed, because this page's could not be noted with it. */
const unnoted = new Set<string>();
/** Every vault record, then end. */
function eachRecord(keys: IDBObjectStore, each: (record: VaultRecord, row: IDBCursorWithValue) => void, end = () => {}): void {
  const rows = keys.openCursor();
  rows.onsuccess = guarded(keys.transaction, () => {
    const row = rows.result;
    if (!row) return end();
    each(row.value as VaultRecord, row);
    row.continue();
  });
}

/** Records, before a reset is sent, the new public key; best-effort (M4: an unanswered reset is explained on the next load). */
export async function noteResetSent(username: string, userID: string, publicKey: Uint8Array): Promise<void> {
  await updateRecord(username, (record) => ({ ...record, resetSent: { userID, publicKey: publicKey.slice() } }));
}

/** The public key of a reset this browser sent and has not kept, if any. */
export async function resetSentKey(username: string, userID: string): Promise<Uint8Array | undefined> {
  const sent = (await readRecord(username).catch(() => undefined))?.resetSent;
  return sent?.userID === userID ? sent.publicKey : undefined;
}

/** This browser's identity for userID, a pending one (deviceId "") included. Throws when the vault cannot be read. */
export async function loadIdentityRecord(username: string, userID: string): Promise<HeldIdentity | undefined> {
  const stored = (await readRecord(username))?.identity;
  if (!stored || stored.userID !== userID) return undefined;
  const held = await openForDevice(stored);
  if (held && "privateKey" in stored && identityStorage() === "wrapped") {
    // Written raw by an earlier version: sealed now, only while the record still holds that copy.
    const upgraded = await sealForDevice(userID, held).catch(() => undefined);
    if (upgraded) await updateRecord(username, (record) => (record.identity && "privateKey" in record.identity && sameBytes(record.identity.privateKey, stored.privateKey) ? { ...record, identity: { ...upgraded, ...(record.identity.fromKeyring ? { fromKeyring: true as const } : {}), ...(record.identity.session !== undefined ? { session: record.identity.session } : {}) } } : undefined));
  }
  return held;
}

/** The identity this browser may use: a finished one only. */
export async function getIdentityKey(username: string, userID: string): Promise<HeldIdentity | undefined> {
  const held = await loadIdentityRecord(username, userID);
  return held?.deviceId ? held : undefined;
}

/** True when this browser can keep an identity: IndexedDB opens and the signed-in account has a vault record. */
export async function vaultReady(username: string): Promise<boolean> {
  try { return (await readRecord(username)) !== undefined; } catch { return false; }
}

async function readRecord(username: string): Promise<VaultRecord | undefined> {
  return memoryVault?.username === username ? memoryVault : readRow(username);
}
async function readRow(username: string): Promise<VaultRecord | undefined> {
  const db = await openDatabase();
  const record = await new Promise<VaultRecord | undefined>((resolve, reject) => {
    const request = db.transaction("keys").objectStore("keys").get(username);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  db.close();
  return record;
}

/** Read-modify-write of an existing vault record in one transaction. False: nothing kept (no record, no IndexedDB). */
/** change returning undefined leaves the record as it is, and the result is false. So does a session this browser signed out of. */
async function updateRecord(username: string, change: (record: VaultRecord) => VaultRecord | undefined, session = ""): Promise<boolean> {
  let found = false;
  try {
    if (memoryVault?.username === username) {
      const next = change(memoryVault);
      if (next) memoryVault = next;
      return next !== undefined;
    }
    await write("keys", (store) => {
      const apply = () => {
        const read = store.get(username);
        read.onsuccess = guarded(store.transaction, () => {
          const record = read.result as VaultRecord | undefined;
          const next = record && change(record);
          if (next) { store.put(next); found = true; }
        });
      };
      if (!session) return apply();
      const row = store.get(ENDED);
      row.onsuccess = guarded(store.transaction, () => { if (!endedIn(row.result).includes(session)) apply(); });
    });
    return found;
  } catch {
    return false;
  }
}

/**
 * What this browser knows of a person's colleagues and notebooks: in a row of its own under their user ID, so a new
 * username loses none of it and whoever gets the old one finds nothing. No username has a NUL.
 */
const memoryRow = (userID: string): string => `\u0000${userID}`;
const MEMORY = ["pins", "verified", "keyStates", "retirements", "holders"] as const;
const remembers = (record: VaultRecord, userID: string): boolean => record.username !== memoryRow(userID) && MEMORY.some((part) => record[part]?.userID === userID);
/** The record without userID's part of that memory. Another person's, who had the username before or since, stays. */
function withoutMemory(record: VaultRecord, userID: string): VaultRecord {
  const rest = { ...record };
  for (const part of MEMORY) if (rest[part]?.userID === userID) delete rest[part];
  return rest;
}
/**
 * userID's memory out of all vault rows: their own row and what earlier versions, or a tab of one that is still
 * open, kept under a username. Read like this until the next write moves it (updateMemory). Two rows can disagree,
 * as each began anew after a new username. Which was right can't be told, so neither is: a member's key becomes
 * DISPUTED, which no key equals, and is no longer confirmed, so the person is asked; a notebook's key gets a
 * digest that no key has, so that generation is refused and reported.
 */
function memoryOf(records: VaultRecord[], userID: string): VaultRecord {
  const own = memoryRow(userID);
  let memory: VaultRecord = records.find((record) => record.username === own) ?? { username: own, updatedAt: new Date().toISOString() };
  for (const record of records) if (remembers(record, userID)) memory = withMemory(memory, record, userID);
  return memory;
}
function withMemory(memory: VaultRecord, from: VaultRecord, userID: string): VaultRecord {
  const keys = agreed(pinsOf(memory, userID), pinsOf(from, userID), sameKey);
  const verified = Object.fromEntries(Object.entries({ ...verifiedOf(from, userID), ...verifiedOf(memory, userID) }).filter(([member, key]) => keys[member] !== undefined && sameKey(keys[member], key)));
  const byContainer = { ...statesOf(memory, userID) }, retirements = { ...retirementsOf(memory, userID) }, holders = { ...holdersOf(memory, userID) };
  for (const id of new Set([statesOf, retirementsOf, holdersOf].flatMap((part) => Object.keys(part(from, userID))))) {
    const mine: StoredKeyState = byContainer[id] ?? { mark: 0, digests: {} }, theirs: StoredKeyState = statesOf(from, userID)[id] ?? { mark: 0, digests: {} };
    const past = [retirementOf(memory, userID, id), retirementOf(from, userID, id)];
    const used = [...new Set(past.flatMap((each) => each.used ?? []))];
    // A number a tab of an earlier version wrote retires the key held now, whichever of the two rows has it.
    const claim = claimOf(theirs, { retired: 0, used });
    const retired = Math.max(...past.map((each) => each.retired), claim ? Math.max(mine.mark, theirs.mark) : 0);
    const waiting = theirs.mark === 0 && !used.includes(theirs.generation ?? 0) ? theirs.generation ?? 0 : 0;
    const generation = Math.max(mine.generation ?? 0, waiting);
    byContainer[id] = {
      mark: Math.max(mine.mark, theirs.mark),
      ...(generation ? { generation } : {}),
      digests: agreed(mine.digests, theirs.digests),
      ...(mine.objects === 2 || theirs.objects === 2 ? { objects: 2 as const } : {}),
    };
    const numbers = [...used, ...(claim ? [claim] : [])].slice(-usedClaims);
    if (retired) retirements[id] = { retired, ...(numbers.length ? { used: numbers } : {}) };
    const known = holdersOf(from, userID)[id];
    if (known) holders[id] = [...new Set([...(holders[id] ?? []), ...known])];
  }
  return { ...memory, pins: { userID, keys }, verified: { userID, keys: verified }, keyStates: { userID, byContainer }, retirements: { userID, byContainer: retirements }, holders: { userID, byContainer: holders } };
}
/** Both together; DISPUTED where they differ. */
function agreed<K extends string | number>(a: Record<K, string>, b: Record<K, string>, same: (x: string, y: string) => boolean = () => false): Record<K, string> {
  const both = { ...b, ...a };
  for (const key of Object.keys(a) as K[]) if (b[key] !== undefined && b[key] !== a[key] && !same(a[key], b[key])) both[key] = DISPUTED;
  return both;
}

/** loose: part of it still lies under a username. */
async function readMemory(username: string, userID: string): Promise<{ memory: VaultRecord; loose: boolean }> {
  if (memoryVault?.username === username) return { memory: memoryVault, loose: false };
  const db = await openDatabase();
  try {
    return await new Promise((resolve, reject) => {
      const request = db.transaction("keys").objectStore("keys").getAll();
      request.onsuccess = () => {
        const records = request.result as VaultRecord[];
        resolve({ memory: memoryOf(records, userID), loose: records.some((record) => remembers(record, userID)) });
      };
      request.onerror = () => reject(request.error);
    });
  } finally { db.close(); }
}
/**
 * updateRecord for that memory: only while username's vault record is open. The same transaction moves what was kept
 * under usernames into the person's row.
 */
async function updateMemory(username: string, userID: string, change: (memory: VaultRecord) => VaultRecord | undefined): Promise<boolean> {
  if (memoryVault?.username === username) return updateRecord(username, change);
  let kept = false;
  try {
    await write("keys", (store) => {
      const read = store.getAll();
      read.onsuccess = guarded(store.transaction, () => {
        const records = read.result as VaultRecord[];
        const next = records.some((record) => record.username === username) ? change(memoryOf(records, userID)) : undefined;
        if (!next) return;
        store.put(next);
        for (const record of records) {
          const here = record.username === username && record.person !== userID;
          if (here || remembers(record, userID)) store.put({ ...withoutMemory(record, userID), person: here ? userID : (record.person ?? userID) });
        }
        kept = true;
      });
    });
    return kept;
  } catch {
    return false;
  }
}

const pinsOf = (record: VaultRecord, userID: string): Pins => (record.pins?.userID === userID ? record.pins.keys : {});

/** Colleague key pins; "Forget this device" clears them too (clearDeviceKey). */
export async function getPins(username: string, userID: string): Promise<Pins> {
  return pinsOf((await readMemory(username, userID)).memory, userID);
}

/**
 * ok: every proposed pin is now stored (a proposal equal to the stored pin is fine). Otherwise
 * nothing was written: conflicts names members already pinned here to a different key (another
 * pass won; the caller must not wrap for them), and is empty when pins are not kept at all.
 */
export type PinsStored = { ok: true } | { ok: false; conflicts: string[] };
/** moved: another tab learned a key of the notebook since the pass read this device's memory (storeKeyPass). */
export type KeysKept = { ok: true } | { ok: false; conflicts: string[]; moved?: true };

/** Adds first-contact pins, compared with the stored pins in the same transaction; never overwrites. */
export async function storePins(username: string, userID: string, keys: Pins): Promise<PinsStored> {
  let conflicts: string[] = [];
  const kept = await updateMemory(username, userID, (record) => {
    const next = withPins(record, userID, keys);
    if (!Array.isArray(next)) return next;
    conflicts = next;
    return undefined;
  });
  return kept ? { ok: true } : { ok: false, conflicts };
}
/** The record with these pins added, or the members pinned to another key. */
function withPins(record: VaultRecord, userID: string, keys: Pins): VaultRecord | string[] {
  const stored = pinsOf(record, userID);
  const conflicts = Object.keys(keys).filter((member) => stored[member] !== undefined && stored[member] !== keys[member] && !sameKey(stored[member], keys[member]));
  return conflicts.length ? conflicts : { ...record, pins: { userID, keys: { ...keys, ...stored } } };
}

/**
 * Replaces one pin; only a confirmFingerprintChange result is accepted. With expected, only while
 * the stored pin is still that key (the "was" the user saw), checked in the same transaction.
 */
export async function storeConfirmedPin(username: string, userID: string, confirmation: PinConfirmation, expected?: string): Promise<boolean> {
  if (!isPinConfirmation(confirmation)) return false;
  return updateMemory(username, userID, (record) => {
    const keys = pinsOf(record, userID);
    const stored = keys[confirmation.userId];
    if (expected !== undefined && (stored === undefined || (stored !== expected && !sameKey(stored, expected)))) return undefined;
    const verified = { ...verifiedOf(record, userID), [confirmation.userId]: confirmation.key };
    return { ...record, pins: { userID, keys: { ...keys, [confirmation.userId]: confirmation.key } }, verified: { userID, keys: verified } };
  });
}

const verifiedOf = (record: VaultRecord, userID: string): Pins => (record.verified?.userID === userID ? record.verified.keys : {});

/** Keys this user confirmed by comparing fingerprints (storeConfirmedPin): keyService's confirmedPins verifier reads them. */
export async function getVerified(username: string, userID: string): Promise<Pins> {
  return verifiedOf((await readMemory(username, userID)).memory, userID);
}

const statesOf = (record: VaultRecord, userID: string): Record<string, StoredKeyState> => (record.keyStates?.userID === userID ? record.keyStates.byContainer : {});

const retirementsOf = (record: VaultRecord, userID: string): Record<string, Retirement> => (record.retirements?.userID === userID ? record.retirements.byContainer : {});
/** What the record holds about containerID's retired keys. An unreleased build kept the generation in the state itself. */
const retirementOf = (record: VaultRecord, userID: string, containerID: string): Retirement => {
  const past = retirementsOf(record, userID)[containerID];
  return { ...past, retired: Math.max(past?.retired ?? 0, statesOf(record, userID)[containerID]?.retired ?? 0) };
};
const holdersOf = (record: VaultRecord, userID: string): Record<string, string[]> => (record.holders?.userID === userID ? record.holders.byContainer : {});
/** Numbers kept in used: an older version can only write one of the last few back. */
const usedClaims = 32;
/** The number in state an older version was told that hasn't retired anything yet. Without a key it waits for the first one. */
const claimOf = ({ mark, generation = 0 }: StoredKeyState, { used = [] }: Retirement): number | undefined => (mark > 0 && generation > mark && !used.includes(generation) ? generation : undefined);

/** This device's key memory for containerID (high-water mark, digests of accepted keys); empty when unknown. */
export async function getKeyState(username: string, userID: string, containerID: string): Promise<KeyState> {
  const { memory: record, loose } = await readMemory(username, userID);
  const state = statesOf(record, userID)[containerID];
  if (!state) return { mark: 0, digests: {} };
  const past = retirementOf(record, userID, containerID);
  const claim = claimOf(state, past);
  const retired = Math.max(past.retired, claim ? state.mark : 0);
  // Used up now, at this mark: the next key is not retired by it. Nor by one that still lies with an earlier version's.
  if (claim || loose) await storeKeyState(username, userID, containerID, { mark: 0, digests: {}, retired });
  const holders = holdersOf(record, userID)[containerID];
  // Only the current fields: what else an older build stored (a closure) is ignored.
  return { mark: state.mark, digests: state.digests, ...(state.objects === 2 ? { objects: 2 } : {}), ...(retired ? { retired } : {}), ...(holders ? { holders } : {}) };
}

/** Merges key memory: the mark and the retired generation only rise, holders are only added and a stored digest is never replaced. False means it is not kept. */
export const storeKeyState = (username: string, userID: string, containerID: string, state: KeyState): Promise<boolean> =>
  updateMemory(username, userID, (record) => withKeyState(record, userID, containerID, state));

/**
 * What a key pass learned, with the keys of whom it met first, in one write: only while the mark and the digests
 * are still those it started from. Otherwise (moved) another tab learned more meanwhile, and nothing is kept.
 */
export async function storeKeyPass(username: string, userID: string, containerID: string, state: KeyState, from: KeyState, keys: Pins = {}): Promise<KeysKept> {
  let refused: { conflicts: string[]; moved?: true } = { conflicts: [] };
  const kept = await updateMemory(username, userID, (record) => {
    const now = statesOf(record, userID)[containerID] ?? { mark: 0, digests: {} };
    if (!sameKeys(now, from)) { refused = { conflicts: [], moved: true }; return undefined; }
    const next = withPins(record, userID, keys);
    if (Array.isArray(next)) { refused = { conflicts: next }; return undefined; }
    return withKeyState(next, userID, containerID, state);
  });
  return kept ? { ok: true } : { ok: false, ...refused };
}

/** The same mark and the same accepted keys. */
const sameKeys = (a: Pick<KeyState, "mark" | "digests">, b: Pick<KeyState, "mark" | "digests">): boolean => {
  const kept = Object.entries(a.digests);
  return a.mark === b.mark && kept.length === Object.keys(b.digests).length && kept.every(([generation, digest]) => b.digests[Number(generation)] === digest);
};

function withKeyState(record: VaultRecord, userID: string, containerID: string, state: KeyState): VaultRecord {
  const byContainer = statesOf(record, userID);
  const prior: StoredKeyState = byContainer[containerID] ?? { mark: 0, digests: {} };
  const past = retirementOf(record, userID, containerID);
  const claim = claimOf(prior, past);
  const retired = Math.max(past.retired, claim ? prior.mark : 0, state.retired ?? 0);
  const waiting = prior.mark ? 0 : prior.generation ?? 0;
  const used = [...(past.used ?? []), ...(claim ? [claim] : [])].slice(-usedClaims);
  const next: StoredKeyState = {
    mark: Math.max(prior.mark, state.mark),
    ...(retired || waiting ? { generation: Math.max(retired && retired + 1, waiting) } : {}),
    digests: { ...state.digests, ...prior.digests },
    // The migration marker, once seen, stays.
    ...(prior.objects === 2 || state.objects === 2 ? { objects: 2 as const } : {}),
  };
  const retirements = retired ? { retirements: { userID, byContainer: { ...retirementsOf(record, userID), [containerID]: { retired, ...(used.length ? { used } : {}) } } } } : {};
  const known = holdersOf(record, userID);
  const holders = state.holders ? { holders: { userID, byContainer: { ...known, [containerID]: [...new Set([...(known[containerID] ?? []), ...state.holders])] } } } : {};
  return { ...record, ...retirements, ...holders, keyStates: { userID, byContainer: { ...byContainer, [containerID]: next } } };
}

/**
 * Deletes username's vault record and what this browser remembers for that person: userID, and with it their records
 * under earlier usernames, or, where only the name is known, whoever last used it here. mark: the session it ends.
 */
export async function clearDeviceKey(username: string, userID?: string, mark = ""): Promise<void> {
  if (memoryVault?.username === username) closeMemoryVault();
  await write("keys", (store) => {
    putEnded(store, mark);
    eachRecord(store, (record, row) => {
      const person = userID ?? (record.username === username ? record.person : undefined);
      if (person) store.delete(memoryRow(person));
      if (record.username === username) store.delete(username);
      else if (userID && record.identity?.userID === userID) row.delete();
      else if (person && (record.person === person || remembers(record, person))) {
        // A tab of an earlier version writes only into a record that is there: one with nothing else in it goes.
        const rest = withoutMemory(record, person);
        if (rest.person === person) delete rest.person;
        if (rest.identity || (rest.resetSent && rest.resetSent.userID !== person) || MEMORY.some((part) => rest[part])) row.update(rest);
        else row.delete();
      }
    });
  });
}

/** What a hosted sign-out does with this person's key: "removed" (or none was here), or why it stays. */
export type KeyFate = "removed" | "unsent" | "only-copy";
/**
 * Removes userID's identity from every vault record that holds it, also one under an earlier username, only if
 * KyIdentity has it too (fromKeyring, not one this page's sign-in couldn't take back) and nothing unsent of theirs, which only it opens, is in this browser. One
 * transaction over all four stores, so no other tab writes in between; without opening the key, so it works offline
 * too. The same transaction notes that mark's session has ended. remove false: only says what it would do.
 * Everything else stays: the colleague pins and key states are no secret. Somebody else's key under the same
 * username is not touched, and is none of theirs.
 */
export async function releaseIdentityKey(username: string, userID: string, remove: boolean, mark = ""): Promise<KeyFate> {
  // An export-only sign-in works from memory, also where a key is stored that didn't open: the record below decides.
  if (remove && memoryVault?.username === username) closeMemoryVault();
  return releaseKeyOf(() => userID, remove, mark);
}
/**
 * The same once the server said that mark's session was ended, which names nobody: the key that session used last. One
 * another session used stays, and so does one no session has marked yet: it may be anybody's, and its next sign-in marks it.
 */
export const releaseEndedKey = (mark: string): Promise<KeyFate> => releaseKeyOf((held) => held.find(({ session }) => session === mark)?.userID, true, mark);

async function releaseKeyOf(whose: (held: VaultIdentity[]) => string | undefined, remove: boolean, mark: string): Promise<KeyFate> {
  const db = await openDatabase();
  try {
    const tx = db.transaction(["keys", storeName, "pending", "uploads"], remove ? "readwrite" : "readonly");
    let fate: KeyFate = "removed";
    const done = committed(tx, () => fate);
    /** Reads rows until one is unsent, then stops; next runs when none is. */
    const unless = (name: string, range: IDBKeyRange | undefined, unsent: (row: unknown) => boolean, next: () => void) => {
      const rows = tx.objectStore(name).openCursor(range);
      rows.onsuccess = guarded(tx, () => {
        const row = rows.result;
        if (!row) return next();
        if (unsent(row.value)) { if (fate === "removed") fate = "unsent"; return; }
        row.continue();
      });
    };
    guarded(tx, () => {
      const keys = tx.objectStore("keys");
      if (remove) putEnded(keys, mark);
      const held: Array<VaultRecord & { identity: VaultIdentity }> = [];
      eachRecord(keys, (record) => { if (record.identity) held.push({ ...record, identity: record.identity }); }, () => {
        const userID = whose(held.map(({ identity }) => identity));
        if (!userID) return;
        const copies = held.filter(({ identity }) => identity.userID === userID), mine = IDBKeyRange.bound([userID], [userID, []]);
        const going = unnoted.has(userID) ? [] : copies.filter((copy) => copies.some(({ identity }) => identity.fromKeyring && sameBytes(identity.publicKey, copy.identity.publicKey)));
        if (going.length < copies.length) fate = "only-copy";
        if (!going.length) return;
        unless("pending", mine, () => true, () =>
          unless("uploads", undefined, (row) => (row as PendingUpload).owner === userID, () =>
            // Also a page in conflict, and what was typed before it was queued.
            unless(storeName, mine, (row) => (row as CachedNote).unsent === true, () => { if (remove) for (const { identity: _, ...rest } of going) keys.put(rest); })));
      });
    })();
    return await done;
  } finally { db.close(); }
}

export async function clearAllDeviceKeys(): Promise<void> {
  closeMemoryVault();
  await write("keys", (store) => store.clear());
}
