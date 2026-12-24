import { names } from "./brand";
import { isSteward, type Member } from "./keyring";
import { displayName, shortName } from "./pins";

/**
 * Whether this user is an owner or admin of the open notebook, from its member list (never from kind:
 * a personal notebook's only member is its owner). undefined while this tab has no member list for it.
 */
export const stewardOf = (members: ReadonlyArray<Pick<Member, "userId" | "role">> | undefined, me: string): boolean | undefined => {
  if (!members) return undefined;
  const self = members.find((member) => member.userId === me);
  return Boolean(self && isSteward(self.role));
};

export const WAITING = "This notebook is read-only until its keys reach this browser.";
export const UNRECOVERABLE = "This notebook gets its own key once your encryption key can be recovered. Save a recovery code in Settings first.";
export const STEWARD_NO_KEY = "This notebook is read-only here: this browser does not hold your encryption key. Link it, or restore your key with your recovery code, in Settings.";
export const STEWARD_SHARED = "This notebook is read-only until another owner's browser shares its current key with you.";
export const STEWARD_DEFERRED = "This notebook is read-only until you set up its key.";
export const STEWARD_DEFERRED_LOCKED = "You can read and write in this notebook once you set up its key.";
export const STEWARD_UNKEYED = "This notebook is read-only until its key is set up. Reopen it to try again.";

type Named = Pick<Member, "userId" | "username" | "role">;
const listOf = (people: readonly string[], word: "and" | "or") => people.length < 3 ? people.join(` ${word} `) : `${people.slice(0, -1).join(", ")} ${word} ${people[people.length - 1]}`;
/** The owners and admins other than me: whoever can share the notebook's keys with me. */
export const otherStewards = (members: ReadonlyArray<Named> | undefined, me: string): string[] =>
  (members ?? []).filter((member) => member.userId !== me && isSteward(member.role)).map((member) => shortName(member.username, member.userId));
type Recipient = Pick<Member, "userId" | "username">;
/** People who are about to be trusted with keys: the user ID first, since a name alone can be anybody's. */
const recipients = (people: readonly Recipient[]) => listOf(people.map((member) => displayName(member.username, member.userId)), "and");
/** For the owner or admin whose browser can share: who can't read the notebook until it does. */
export const shareNotice = (people: readonly Recipient[]): string => people.length
  ? `${recipients(people)} can't read this notebook yet. Share its keys with them.`
  : "This notebook's keys are not set up or shared yet.";
/** The same for a notebook that isn't open. */
export const shareElsewhere = (notebook: string, people: readonly Recipient[]): string =>
  `${recipients(people)} can't read “${notebook}” until you share its keys.`;

export type WaitingNotice = { text: string; action?: "ask" | "settings" | "setup" };
/**
 * Why the open notebook is read-only for keys, and what helps. Only a member who cannot set keys up is
 * told to ask an owner; an owner (every personal notebook's user) is pointed at what this browser lacks.
 * stewards: the others who can share the key; locked: pages here are sealed with keys this browser lacks, so they can't be read either.
 * deferred: this browser would set the key up now and offers its button (single sign-on asks first), so nobody else is needed.
 * people: who gets that key with this step.
 */
export function waitingNotice(input: { steward: boolean | undefined; held: boolean; recoverable: boolean; shared: boolean; deferred: boolean; stewards: readonly string[]; locked: boolean; people?: readonly Recipient[] }): WaitingNotice {
  const who = input.stewards.length ? listOf(input.stewards, "or") : "a team owner";
  if (input.steward === undefined) return { text: WAITING };
  if (!input.steward) return {
    text: input.locked
      ? `Waiting for ${who} to open ${names.notes}. Once they share this notebook's keys with you, it opens here by itself.`
      : `Waiting for ${who} to open ${names.notes}. You can read this notebook; you can write again once they share its new key.`,
    action: "ask",
  };
  if (!input.held) return { text: STEWARD_NO_KEY, action: "settings" };
  if (input.deferred) return { text: `${input.locked ? STEWARD_DEFERRED_LOCKED : STEWARD_DEFERRED}${input.people?.length ? ` The key also goes to ${recipients(input.people)}.` : ""}`, action: "setup" };
  if (input.shared && input.stewards.length) return { text: STEWARD_SHARED, action: "ask" };
  return input.recoverable ? { text: STEWARD_UNKEYED } : { text: UNRECOVERABLE, action: "settings" };
}

/** This person said no to these colleagues' keys: they are offered for comparison, never for plain sharing. */
export const compareNotice = (declined: readonly Recipient[]): string =>
  `The encryption key of ${recipients(declined)} changed or is not verified. Compare fingerprints before this notebook's keys are exchanged with them.`;
/** The others who get their keys in the same step. */
export const alsoWaiting = (people: readonly Recipient[]): string => `${recipients(people)} can't read this notebook until then either.`;
/** The button beside a key to compare says so when it also shares. */
export const compareLabel = (sso: boolean, shares: boolean): string =>
  shares ? `Compare fingerprints and share keys (confirm with ${sso ? names.account : "your password"})` : "Compare fingerprints";
/** Shown instead of sharing when somebody joined after the names were on the screen. */
export const PEOPLE_CHANGED = "Nothing was shared: who waits for the keys changed meanwhile. Check the names and share again.";

export const resetWhen = (at: string): string => new Date(at).toLocaleString();

/**
 * For owners and admins (the server sends keyResetAt to them only): the member whose own key reset
 * most recently retired this notebook's key, so the cause of a wait is visible.
 */
export function resetNotice(members: ReadonlyArray<Pick<Member, "userId" | "username" | "keyResetAt">>): string | undefined {
  const latest = members.filter((member) => member.keyResetAt).sort((a, b) => Date.parse(b.keyResetAt!) - Date.parse(a.keyResetAt!))[0];
  return latest && `${displayName(latest.username, latest.userId)} reset their encryption key on ${resetWhen(latest.keyResetAt!)}, which retired this notebook's key; an owner's next open shares a new one.`;
}

/** The toast after an edit is kept only on this device. */
export const queuedNotice = (steward: boolean | undefined): string => steward === false
  ? "Saved on this device only. It is sent once a team owner shares this notebook's keys; until then, do not clear this browser's data."
  : "Saved on this device only. It is sent once this notebook's key reaches this browser; until then, do not clear this browser's data.";
