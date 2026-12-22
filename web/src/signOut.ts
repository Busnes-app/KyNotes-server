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

/**
 * Set from the moment a sign-out starts until the server confirms the session ended, so a reload
 * (this tab or another) finishes the sign-out instead of opening the still-live session.
 */
export function markSignOutPending(on: boolean): void {
  try {
    if (on) localStorage.setItem(PENDING, "1");
    else localStorage.removeItem(PENDING);
  } catch {
    /* storage disabled: the sign-out still runs in this page */
  }
}

export function signOutPending(): boolean {
  try {
    return localStorage.getItem(PENDING) === "1";
  } catch {
    return false;
  }
}
