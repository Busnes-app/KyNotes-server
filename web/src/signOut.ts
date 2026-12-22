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

const FLAG = "kynotes_sign_out";

/**
 * Set from the moment a sign-out starts until the server confirms the session ended, so a reload
 * (this tab or another) finishes that sign-out instead of opening the still-live session. A cookie,
 * so a browser that keeps the session also keeps the flag: SameSite=Strict, Secure on https, no longer
 * than the session lives, and holding only the server's mark of the session it was set for, never a
 * later sign-in's. No mark (an older server): nothing is set, and only this page knows.
 */
export function markSignOutPending(mark: string, hardExpiresAt: string, now = Date.now()): void {
  const seconds = Math.floor((Date.parse(hardExpiresAt) - now) / 1000);
  if (!/^[0-9a-f]{32}$/.test(mark) || !(seconds > 0)) return;
  document.cookie = `${FLAG}=${mark}; Path=/; Max-Age=${seconds}; SameSite=Strict${location.protocol === "https:" ? "; Secure" : ""}`;
}

export function clearSignOutPending(): void {
  document.cookie = `${FLAG}=; Path=/; Max-Age=0; SameSite=Strict${location.protocol === "https:" ? "; Secure" : ""}`;
}

/** The mark of the session a sign-out was started for, or "" when none is waiting. */
export function signOutPending(): string {
  const value = document.cookie.split("; ").find((v) => v.startsWith(`${FLAG}=`))?.slice(FLAG.length + 1) ?? "";
  return /^[0-9a-f]{32}$/.test(value) ? value : "";
}

/**
 * What start-up does with a waiting sign-out, from the session check's answer: the same session is
 * ended ("finish"); another sign-in opens and the flag goes ("open"); a 401 means it already ended
 * ("signed-out"). A 200 without a user or a mark, or no answer at all (503, offline), can't tell which
 * session this is, so the notes stay closed ("closed", with Try again). Never decided by the account.
 */
export function pendingSignOutStep(flag: string, answer: { user?: unknown; sessionMark?: unknown } | "signed-out" | "no-answer"): "finish" | "open" | "signed-out" | "closed" {
  if (answer === "signed-out") return "signed-out";
  if (answer === "no-answer" || !answer.user || typeof answer.sessionMark !== "string" || !answer.sessionMark) return "closed";
  return answer.sessionMark === flag ? "finish" : "open";
}

/** A slow push clean-up never holds a sign-out longer than this: the subscription lapses with the session anyway. */
export const PUSH_CLEANUP_MS = 3000;
export function within<T>(work: Promise<T>, ms: number): Promise<T | undefined> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(undefined), ms);
    work.then(resolve, () => resolve(undefined)).finally(() => clearTimeout(timer));
  });
}
