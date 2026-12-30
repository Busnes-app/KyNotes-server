import { pendingSaves, pendingUploads, releaseEndedKey, type KeyFate } from "./storage";

/**
 * This account's changes still waiting in this browser: queued saves the next sign-in here sends
 * (not those sealed for a replaced key, for a page deleted elsewhere, or in conflict with another version:
 * they wait for the person) and pending uploads. undefined when the browser's storage could not be read within
 * WAITING_READ_MS: a stalled read never holds the sign-out, or keeps the notes open.
 */
export function waitingChanges(userID: string): Promise<number | undefined> {
  const count = async () => {
    const saves = (await pendingSaves()).filter((item) => item.owner === userID);
    const uploads = await pendingUploads(userID);
    return saves.filter((item) => !item.previousKey && !item.gone && !item.conflicted).length + uploads.length;
  };
  return within(count(), WAITING_READ_MS);
}
export const WAITING_READ_MS = 3000;

/**
 * What sign-out asks first, or undefined when nothing is waiting. An unknown count still asks, never blocks.
 * keyStays: why a hosted sign-out, which removes the key otherwise, would leave it here (releaseIdentityKey).
 */
export type KeyStays = Exclude<KeyFate, "removed">;
export const ONLY_COPY = "This browser may hold the only copy of your encryption key, so it stays here.";
export function signOutQuestion(waiting: number | undefined, keyStays?: KeyStays): string | undefined {
  if (waiting === 0 && keyStays === "only-copy") return `${ONLY_COPY} Sign out anyway?`;
  if (waiting === 0) return keyStays ? "Edits that were not sent are still in this browser. They stay here, and so does your encryption key. Sign out anyway?" : undefined;
  const later = `the next time you sign in here.${keyStays ? " Your encryption key stays in this browser too." : ""} Sign out anyway?`;
  if (waiting === undefined) return `Some changes may not have been saved to the server yet. Any that weren’t stay encrypted in this browser and are sent ${later}`;
  if (waiting === 1) return `1 change hasn’t been saved to the server yet. It stays encrypted in this browser and is sent ${later}`;
  return `${waiting} changes haven’t been saved to the server yet. They stay encrypted in this browser and are sent ${later}`;
}

/**
 * One cookie per waiting sign-out, named by its session's mark, so tabs signing out different sessions
 * never overwrite or drop each other's. On https the name is `__Host-` prefixed (Secure, Path=/, no
 * Domain), so no neighbouring subdomain can set one that passes for ours; plain http keeps the bare prefix.
 */
const flagPrefix = () => (location.protocol === "https:" ? "__Host-kynotes_sign_out_" : "kynotes_sign_out_");
const flagCookie = (mark: string, maxAge: number) => `${flagPrefix()}${mark || NO_MARK}=${maxAge > 0 ? "1" : ""}; Path=/; Max-Age=${maxAge}; SameSite=Strict${location.protocol === "https:" ? "; Secure" : ""}`;
const isMark = (value: string) => /^[0-9a-f]{32}$/.test(value);
/**
 * The flag of a sign-out whose page had no mark (an older server answered it during a rolling update).
 * It names no session, so it only keeps the notes closed: until a 401, a sign-in (which drops every
 * flag), or Try again, which signs out the session this browser holds then.
 */
export const NO_MARK = "none";

/**
 * Set from the moment a sign-out starts until the server confirms the session ended, so a reload
 * (this tab or another) finishes that sign-out instead of opening the still-live session. A cookie,
 * so a browser that keeps the session also keeps the flag: SameSite=Strict, Secure on https, no longer
 * than the session lives, and naming only the server's mark of the session it was set for, never a
 * later sign-in's. No mark ("", an older server): the flag is NO_MARK's.
 */
export function markSignOutPending(mark: string, hardExpiresAt: string, now = Date.now()): void {
  const seconds = Math.floor((Date.parse(hardExpiresAt) - now) / 1000);
  if ((mark && !isMark(mark)) || !(seconds > 0)) return;
  document.cookie = flagCookie(mark, seconds);
}

/**
 * Drops the flag of mark's sign-out, and no other: a sign-out that finishes late never drops a later
 * one still waiting (another tab signed in and began signing out meanwhile). "" is NO_MARK's; no
 * argument: every waiting sign-out's flag goes (a deliberate sign-in replaced the sessions they named).
 */
export function clearSignOutPending(mark?: string): void {
  for (const each of mark === undefined ? signOutsPending() : [mark || NO_MARK]) if (isMark(each) || each === NO_MARK) document.cookie = flagCookie(each, 0);
}

/** The marks of the sessions whose sign-outs are waiting (NO_MARK for one that had none), none when nothing is. */
export function signOutsPending(): string[] {
  const prefix = flagPrefix();
  return document.cookie.split("; ").map((pair) => pair.slice(0, pair.indexOf("="))).filter((name) => name.startsWith(prefix)).map((name) => name.slice(prefix.length)).filter((mark) => isMark(mark) || mark === NO_MARK);
}

/**
 * What start-up does with waiting sign-outs, from the session check's answer: a session one of them
 * names is ended ("finish"); another sign-in opens and the flags go ("open"); a 401 means it already
 * ended ("signed-out"). A 200 without a user or a mark, or no answer at all (503, offline), can't tell
 * which session this is, so the notes stay closed ("closed", with Try again). Never decided by the account.
 * NO_MARK's flag can't tell either: closed, whatever session answers, unless another flag names it.
 */
export function pendingSignOutStep(flags: string[], answer: { user?: unknown; sessionMark?: unknown } | "signed-out" | "no-answer"): "finish" | "open" | "signed-out" | "closed" {
  if (answer === "signed-out") return "signed-out";
  if (answer === "no-answer" || !answer.user || typeof answer.sessionMark !== "string" || !answer.sessionMark) return "closed";
  if (flags.includes(answer.sessionMark)) return "finish";
  return flags.includes(NO_MARK) ? "closed" : "open";
}

/** A slow push clean-up never holds a sign-out longer than this: the subscription lapses with the session anyway. */
export const PUSH_CLEANUP_MS = 3000;
export function within<T>(work: Promise<T>, ms: number): Promise<T | undefined> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(undefined), ms);
    work.then(resolve, () => resolve(undefined)).finally(() => clearTimeout(timer));
  });
}

/** The key wipe holds a confirmed sign-out at most this long; the fresh page it loads wipes again on its 401. */
export const KEY_WIPE_MS = 3000;

/**
 * Whether a key deletion finished within ms: a rejection, or a deletion still waiting (a blocked
 * IndexedDB), is false. "Forget this device" signs out only on true.
 */
export async function removed(remove: () => Promise<unknown>, ms = KEY_WIPE_MS): Promise<boolean> {
  return (await within(remove().then(() => true), ms)) === true;
}

/**
 * The marks of sessions the server ended (api.ts endedSession) whose key this browser still has to remove. The server
 * says it once, so it is noted before the removal, and every start tries again until one finished.
 */
const KEYS_OWED = "kynotes-keys-owed";
export function keysOwed(): string[] {
  try {
    const marks: unknown = JSON.parse(localStorage.getItem(KEYS_OWED) ?? "[]");
    return Array.isArray(marks) ? marks.filter((mark) => typeof mark === "string" && isMark(mark)) : [];
  } catch { return []; }
}
const oweKeys = (marks: string[]) => {
  try {
    if (marks.length) localStorage.setItem(KEYS_OWED, JSON.stringify(marks.slice(-16)));
    else localStorage.removeItem(KEYS_OWED);
  } catch { /* storage blocked: only this page knows */ }
};
/** Removes those keys, with that of ended ("" for none). What came of it: why one stays, or undefined when a removal didn't finish. */
export async function settleOwedKeys(ended = "", ms = KEY_WIPE_MS): Promise<KeyFate | undefined> {
  const owed = [...new Set([...keysOwed(), ...(isMark(ended) ? [ended] : [])])];
  if (!owed.length) return "removed";
  oweKeys(owed);
  const fates = await Promise.all(owed.map((mark) => within(releaseEndedKey(mark), ms)));
  oweKeys(keysOwed().filter((mark) => !fates[owed.indexOf(mark)]));
  return fates.includes(undefined) ? undefined : fates.find((fate) => fate !== "removed") ?? "removed";
}

/**
 * A key that is still here after a sign-out. This tab could not remove it: an everyday account's device key
 * ("Sign out anyway" after Forget this device failed), the identity a hosted sign-out removes, or the hosted app
 * key the signed-out page could not wipe (why: once that is gone, the identity still stays for this reason).
 * Or it stays on purpose ("stays"). Kept in this tab's
 * sessionStorage, so the signed-out page it loads keeps saying the key is still here until a
 * removal succeeds or someone signs in, and starts no sign-in by itself. Storage blocked: only this page knows.
 */
export type KeyKept = { kind: "device"; username: string; userID?: string } | { kind: "identity"; username: string; userID: string } | { kind: "stays"; why: KeyStays } | { kind: "hosted"; why?: KeyStays };
const KEY_KEPT = "kynotes-key-kept";
const isStay = (why: unknown): why is KeyStays => why === "unsent" || why === "only-copy";
export function keyKept(): KeyKept | null {
  try {
    const kept = JSON.parse(sessionStorage.getItem(KEY_KEPT) ?? "null") as KeyKept | null;
    if ((kept?.kind === "hosted" && (kept.why === undefined || isStay(kept.why))) || (kept?.kind === "stays" && isStay(kept.why))
      || ((kept?.kind === "device" || (kept?.kind === "identity" && typeof kept.userID === "string")) && typeof kept.username === "string")) return kept;
  } catch { /* unreadable: nothing was kept */ }
  return null;
}
/**
 * What is left to say after a try to remove the hosted keys. wiped: the app key is gone. fate: what became of the
 * identities still owed (settleOwedKeys). Why one stays is found out once, so a reason said before is carried on, also
 * through a wipe that failed. A key this tab's own sign-out could not remove goes by its own Try again.
 */
export function keptAfter(wiped: boolean, fate: KeyFate | undefined, before = keyKept()): KeyKept | null {
  if (before?.kind === "device" || before?.kind === "identity") return before;
  const why = isStay(fate) ? fate : before?.why;
  if (!wiped || !fate) return why ? { kind: "hosted", why } : { kind: "hosted" };
  return why ? { kind: "stays", why } : null;
}
export function rememberKeyKept(kept: KeyKept | null): void {
  try {
    if (kept) sessionStorage.setItem(KEY_KEPT, JSON.stringify(kept));
    else sessionStorage.removeItem(KEY_KEPT);
  } catch { /* storage blocked */ }
}
/**
 * The fresh page a confirmed sign-out loads: `?signedOut`, with no value. Anyone can send such a link,
 * so it does nothing by itself: never a wipe, and "You signed out" only after the session check's 401.
 */
export const SIGNED_OUT_PARAM = "signedOut";

/**
 * Who signed out of a single sign-on session on purpose isn't signed in again by itself: until the click on "Sign in",
 * at most STAYS_OUT_MS, a 401 in any tab shows the signed-out page. Storage blocked: only that page's address says it.
 */
export const STAYS_OUT_MS = 15 * 60_000;
const SIGNED_OUT_AT = "kynotes-signed-out-at";
export function noteSignedOut(now = Date.now()): void {
  try { localStorage.setItem(SIGNED_OUT_AT, String(now)); } catch { /* storage blocked */ }
}
export function forgetSignedOut(): void {
  try { localStorage.removeItem(SIGNED_OUT_AT); } catch { /* storage blocked */ }
  try { sessionStorage.removeItem(BORROWED); } catch { /* storage blocked */ }
}
/**
 * This tab opened an export-only sign-in in a browser that holds no key of the account, maybe somebody else's. An
 * ordinary sign-in would keep one, so from then on only a click starts it (forgetSignedOut), also after a reload.
 */
const BORROWED = "kynotes-borrowed";
export function noteBorrowed(): void {
  try { sessionStorage.setItem(BORROWED, "1"); } catch { /* storage blocked: nothing can be kept here either */ }
}
export function isBorrowed(): boolean {
  try { return sessionStorage.getItem(BORROWED) === "1"; } catch { return false; }
}
export function staysSignedOut(now = Date.now()): boolean {
  try {
    const at = Number(localStorage.getItem(SIGNED_OUT_AT));
    return at > 0 && Math.abs(now - at) < STAYS_OUT_MS;
  } catch { return false; }
}

/**
 * After a confirmed sign-out: waits for the key wipe (at most KEY_WIPE_MS), then loads a fresh page,
 * which checks the session before it says "You signed out", so nothing of the old account stays in
 * memory and a sign-in made meanwhile in another tab is opened, never covered. A wipe that didn't
 * finish is done again there by the 401 that every signed-out start-up answers with a wipe; a page that
 * finds a session (someone signed in again) keeps that sign-in's key.
 */
export async function leaveSignedOut(wipe: Promise<unknown>, go: (url: string) => void, path = location.pathname): Promise<void> {
  await within(wipe, KEY_WIPE_MS);
  go(`${path}?${SIGNED_OUT_PARAM}`);
}
