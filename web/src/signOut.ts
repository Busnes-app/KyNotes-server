import { pendingSaves, pendingUploads } from "./storage";

/**
 * This account's changes still waiting in this browser: queued saves the next sign-in here sends
 * (not those sealed for a replaced key, or for a page deleted elsewhere: Settings → Unsent edits
 * lists those) and pending uploads. undefined when the browser's storage could not be read.
 */
export async function waitingChanges(userID: string): Promise<number | undefined> {
  try {
    const saves = (await pendingSaves()).filter((item) => item.owner === userID);
    const uploads = await pendingUploads(userID);
    return saves.filter((item) => !item.previousKey && !item.gone).length + uploads.length;
  } catch {
    return undefined;
  }
}

/** What sign-out asks first, or undefined when nothing is waiting. An unknown count still asks, never blocks. */
export function signOutQuestion(waiting: number | undefined): string | undefined {
  if (waiting === 0) return undefined;
  const later = "the next time you sign in here. Sign out anyway?";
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
const flagCookie = (mark: string, maxAge: number, value = "1") => `${flagPrefix()}${mark || NO_MARK}=${maxAge > 0 ? value : ""}; Path=/; Max-Age=${maxAge}; SameSite=Strict${location.protocol === "https:" ? "; Secure" : ""}`;
const isMark = (value: string) => /^[0-9a-f]{32}$/.test(value);
/**
 * The flag of a sign-out whose page had no mark (an older server answered it during a rolling update).
 * Its value is the session's hard expiry in seconds, which every server version sends and a session
 * keeps for life: it tells that session from a later sign-in, whether or not the next answer has a mark.
 */
export const NO_MARK = "none";
const hardSeconds = (hardExpiresAt: unknown) => Math.floor(Date.parse(typeof hardExpiresAt === "string" ? hardExpiresAt : "") / 1000);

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
  document.cookie = mark ? flagCookie(mark, seconds) : flagCookie(mark, seconds, String(hardSeconds(hardExpiresAt)));
}

/**
 * Drops the flag of mark's sign-out, and no other: a sign-out that finishes late never drops a later
 * one still waiting (another tab signed in and began signing out meanwhile). "" is NO_MARK's; no
 * argument: every waiting sign-out's flag goes (a deliberate sign-in replaced the sessions they named).
 */
export function clearSignOutPending(mark?: string): void {
  for (const each of mark === undefined ? signOutsPending() : [mark || NO_MARK]) if (isMark(each) || each === NO_MARK) document.cookie = flagCookie(each, 0);
}

function flags(): [mark: string, value: string][] {
  const prefix = flagPrefix();
  return document.cookie.split("; ").filter((pair) => pair.startsWith(prefix)).map((pair): [string, string] => [pair.slice(prefix.length, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1)])
    .filter(([mark, value]) => isMark(mark) || (mark === NO_MARK && /^\d+$/.test(value)));
}
/** The marks of the sessions whose sign-outs are waiting (NO_MARK for one that had none), none when nothing is. */
export const signOutsPending = (): string[] => flags().map(([mark]) => mark);
/** The hard expiry NO_MARK's flag carries, in seconds; undefined without that flag. */
export const noMarkExpiry = (): number | undefined => flags().filter(([mark]) => mark === NO_MARK).map(([, value]) => Number(value))[0];

/**
 * What start-up does with waiting sign-outs, from the session check's answer: a session one of them
 * names is ended ("finish"); another sign-in opens and the flags go ("open"); a 401 means it already
 * ended ("signed-out"). A 200 without a user or a mark, or no answer at all (503, offline), can't tell
 * which session this is, so the notes stay closed ("closed", with Try again). Never decided by the account.
 * NO_MARK's flag (noMark: the hard expiry it carries) names the session with that expiry, marked by now
 * or not; one with another expiry is a later sign-in, and an answer without an expiry can't tell.
 */
export function pendingSignOutStep(flags: string[], answer: { user?: unknown; sessionMark?: unknown; hardExpiresAt?: unknown } | "signed-out" | "no-answer", noMark?: number): "finish" | "open" | "signed-out" | "closed" {
  if (answer === "signed-out") return "signed-out";
  if (answer === "no-answer" || !answer.user) return "closed";
  const marked = typeof answer.sessionMark === "string" && answer.sessionMark !== "";
  if (marked && flags.includes(answer.sessionMark as string)) return "finish";
  if (flags.includes(NO_MARK)) {
    const hard = hardSeconds(answer.hardExpiresAt);
    if (Number.isNaN(hard)) return "closed";
    if (hard === noMark) return "finish";
  }
  return marked || (flags.length > 0 && flags.every((flag) => flag === NO_MARK)) ? "open" : "closed";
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
 * A key this tab could not remove: an everyday account's device key ("Sign out anyway" after Forget
 * this device failed), or the hosted app key the signed-out page could not wipe. Kept in this tab's
 * sessionStorage, so the signed-out page it loads keeps saying the key is still here until a
 * removal succeeds or someone signs in. Storage blocked: only this page knows.
 */
export type KeyKept = { kind: "device"; username: string } | { kind: "hosted" };
const KEY_KEPT = "kynotes-key-kept";
export function keyKept(): KeyKept | null {
  try {
    const kept = JSON.parse(sessionStorage.getItem(KEY_KEPT) ?? "null") as KeyKept | null;
    if (kept?.kind === "hosted" || (kept?.kind === "device" && typeof kept.username === "string")) return kept;
  } catch { /* unreadable: nothing was kept */ }
  return null;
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
