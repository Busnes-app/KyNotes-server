import { csrfToken } from "./api";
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

const PENDING = "kynotes-sign-out-pending";

/** The sign-out a browser started and the server has not confirmed: the account, and a mark of its session. */
export type PendingSignOut = { user: string; session: string };

/**
 * A mark of this browser's current session: a hash of its csrf_token cookie, which the server derives
 * from the session cookie (the same value whenever it is re-issued, a different one for every new
 * session). Only a hash is stored. "" when the cookie is missing or the browser cannot hash.
 */
async function sessionMark(): Promise<string> {
  const token = csrfToken();
  if (!token) return "";
  try {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
    return Array.from(digest.subarray(0, 16), (byte) => byte.toString(16).padStart(2, "0")).join("");
  } catch {
    return "";
  }
}

/**
 * Set from the moment a sign-out starts until the server confirms the session ended, so a reload
 * (this tab or another) finishes that sign-out instead of opening the still-live session. It names
 * the session it was set for, so it never ends a later sign-in.
 */
export async function markSignOutPending(user: string): Promise<void> {
  const value: PendingSignOut = { user, session: await sessionMark() };
  try {
    localStorage.setItem(PENDING, JSON.stringify(value));
  } catch {
    /* storage refused: the sign-out still runs in this page, but a reload cannot know about it */
  }
}

export function clearSignOutPending(): void {
  try {
    localStorage.removeItem(PENDING);
  } catch {
    /* nothing was stored */
  }
}

export function signOutPending(): PendingSignOut | undefined {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(PENDING) ?? "null");
    if (typeof value === "object" && value !== null && "user" in value && "session" in value && typeof value.user === "string" && typeof value.session === "string") return { user: value.user, session: value.session };
  } catch {
    /* unreadable: no sign-out to finish */
  }
  return undefined;
}

/**
 * Whether the session now open (signed in as user) is the one the pending sign-out was for. With
 * no session mark (the cookie was lost at sign-out) it falls back to the account.
 */
export async function isPendingSession(pending: PendingSignOut, user: string): Promise<boolean> {
  if (!pending.session) return pending.user === user;
  return pending.session === (await sessionMark());
}
