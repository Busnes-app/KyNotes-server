import { names } from "./brand";
import { isSteward, type Member } from "./keyring";
import type { KeySync } from "./keyService";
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
/** Letters of another script than Latin can look the same as Latin ones. */
const otherScript = (name: string) => /[^\p{Script=Latin}\P{L}]/u.test(name), latin = (name: string) => /\p{Script=Latin}/u.test(name);
/**
 * One person among others in a list: the name, with the user ID only where it could be taken for somebody else's there:
 * the same name, or letters of another script beside Latin ones. No trust question; removing somebody names the ID (displayName).
 */
export function personLabel(person: Pick<Member, "userId" | "username">, all: ReadonlyArray<Pick<Member, "userId" | "username">>): string {
  const folded = (one: typeof person) => shortName(one.username, one.userId).normalize("NFKC").toLowerCase();
  const name = shortName(person.username, person.userId), mine = folded(person);
  return all.some((other) => other.userId !== person.userId && folded(other) === mine) || (otherScript(name) && [person, ...all].some((other) => latin(other.username))) ? displayName(person.username, person.userId) : name;
}
/**
 * What a notebook is called whose name this browser can't show: somebody has yet to share it with this person, nobody
 * named it, or (keys missing here, or this person's to set up) it is locked.
 */
export const namelessLabel = (input: { named: boolean; held: boolean; keyed: boolean; steward: boolean | undefined }): string =>
  input.held && !input.keyed && input.steward === false ? "Waiting for access" : input.named ? "Locked notebook" : "Unnamed notebook";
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
/**
 * Items sealed with a key of the notebook that this browser lacks, while the current one is here. Which of the ways
 * helps depends on what the server can't say, so it promises none. stewards: the others who may have the key.
 */
export const olderKeyNotice = (count: number, stewards: readonly string[]): string =>
  `${count} item(s) in this notebook are sealed with an older key that this browser doesn't have, and are not shown. A browser you read them in before still shows them.${stewards.length
    ? ` If you never read them, ask ${listOf(stewards, "or")} to open this notebook in ${names.notes}, or to show them to you.`
    : ""}`;
/** Whether somebody manages the notebook is another question than whether their key is right, so it is asked by itself. */
export const newHolderQuestion = (person: Recipient, notebook: string): string =>
  `The server says ${recipients([person])} now manages the notebook ${notebook} and gives you its key. Is that right?\n\nIf you didn't expect it, choose Cancel and ask somebody in the notebook.`;
/** The same for a notebook that isn't open. */
export const shareElsewhere = (notebook: string, people: readonly Recipient[]): string =>
  `${recipients(people)} can't read “${notebook}” until you share its keys.`;

export const ROLLBACK = "The server reported an older key state for this notebook than this device has a key for; writes are paused.";
export const NOTEBOOK_GONE = "This notebook was deleted, or is no longer shared with you.";

/**
 * Whether another browser can still give this one the key it lacks: not without an identity here, against a
 * rolled-back server, or for a notebook that is gone. Before the first key everybody waits but its steward, who sets it up.
 */
export const awaitsKeys = (input: { identity: boolean; shared: number; steward: boolean | undefined; writable: boolean; rolledBack: boolean; gone: boolean }): boolean =>
  input.identity && keysToCome(input.shared, input.steward) && !input.writable && !input.rolledBack && !input.gone;
export const keysToCome = (shared: number, steward: boolean | undefined): boolean => shared > 0 || steward === false;

export type WaitingNotice = { text: string; action?: "ask" | "settings" | "setup" };
/**
 * Why the open notebook is read-only for keys, and what helps. Only a member who cannot set keys up is
 * told to ask an owner; an owner (every personal notebook's user) is pointed at what this browser lacks.
 * stewards: the others who can share the key; locked: pages here are sealed with keys this browser lacks, so they can't be read either.
 * deferred: this browser would set the key up now and offers its button (single sign-on asks first), so nobody else is needed.
 * people: who gets that key with this step. gone: the server no longer knows the notebook for this person.
 */
export function waitingNotice(input: { steward: boolean | undefined; held: boolean; recoverable: boolean; shared: boolean; deferred: boolean; stewards: readonly string[]; locked: boolean; gone?: boolean; people?: readonly Recipient[] }): WaitingNotice {
  if (input.gone) return { text: NOTEBOOK_GONE };
  const who = input.stewards.length ? listOf(input.stewards, "or") : "a team owner";
  if (input.steward === undefined) return { text: WAITING };
  if (!input.steward) {
    const open = `Waiting for ${who}. ${input.stewards.length > 1 ? "One of them needs" : "They need"} to open this notebook in ${names.notes}`;
    return {
      text: input.locked
        ? `${open} and share it with you. Then it opens here by itself.`
        : `${open} and share its new key with you. You can read it meanwhile, and write again after that.`,
      action: "ask",
    };
  }
  if (!input.held) return { text: STEWARD_NO_KEY, action: "settings" };
  if (input.deferred) return { text: `${input.locked ? STEWARD_DEFERRED_LOCKED : STEWARD_DEFERRED}${input.people?.length ? ` The key also goes to ${recipients(input.people)}.` : ""}`, action: "setup" };
  if (input.shared && input.stewards.length) return { text: STEWARD_SHARED, action: "ask" };
  return input.recoverable ? { text: STEWARD_UNKEYED } : { text: UNRECOVERABLE, action: "settings" };
}

/** Asked before a notebook inside a team is made: its key goes to the whole team at once. */
export const newTeamNotebook = (people: readonly Recipient[], changed = false): string =>
  `${changed ? "Nothing was created: the people in this team changed meanwhile. " : ""}The keys of the new notebook go to everybody in this team: ${recipients(people)}. Create it?`;
/** Why a new notebook got no key, where that can be said better than "try again". named: whom its question named. */
export function unkeyed(result: Pick<KeySync, "plan" | "waiting" | "deferred" | "members">, named: ReadonlySet<string>): { why?: string; joined?: boolean } {
  const { plan } = result;
  if (plan.kind === "pq-upgrade") return { why: `The notebook was not created: ${recipients(result.members.filter((member) => plan.members.includes(member.userId)))} must upgrade encryption in Settings → Account first.` };
  if (result.deferred && result.waiting.some((member) => !named.has(member.userId))) return { why: "The notebook was not created: the people in this team changed meanwhile.", joined: true };
  return {};
}
/**
 * After an approval, for whoever approved: that the person has no encryption key to give one to, or else where they
 * got none and why (what ended the passes). unlisted: what kept this browser from the team's list of notebooks;
 * always said, since nobody else would name the notebooks missing here.
 */
export function approvedWithout(person: Recipient, notebooks: readonly string[], keyless: boolean, why = "", unlisted = ""): string | undefined {
  const who = `${recipients([person])} is approved`;
  const said = keyless ? `${who}, but has no encryption key yet. Once they have set it up, open the team's notebooks to share the keys.`
    : notebooks.length ? `${who}, but can't read ${listOf(notebooks.map((name) => `“${name}”`), "and")} yet${why && ` (${why})`}. Open ${notebooks.length > 1 ? "each of them" : "it"}: its keys are shared there, or the page says what is missing.`
    : undefined;
  if (!unlisted) return said;
  return `${said ?? `${who}.`} This browser couldn't read the team's list of notebooks (${unlisted}), so some may be missing here. Reload the page and open the team's notebooks to share their keys.`;
}
/** This person said no to these colleagues' keys: they are offered for comparison, never for plain sharing. */
export const compareNotice = (declined: readonly Recipient[]): string =>
  `The encryption key of ${recipients(declined)} changed, is not verified or is new in this notebook. Check that before this notebook's keys are exchanged with them.`;
/** The others who get their keys in the same step. */
export const alsoWaiting = (people: readonly Recipient[]): string => `${recipients(people)} can't read this notebook until then either.`;
/** The button beside a key to compare says so when it also shares. */
export const compareLabel = (sso: boolean, shares: boolean): string =>
  shares ? `Compare fingerprints and share keys (confirm with ${sso ? names.account : "your password"})` : "Compare fingerprints";
/** Shown instead of sharing when somebody joined after the names were on the screen. */
export const PEOPLE_CHANGED = "Nothing was shared: who waits for the keys changed meanwhile. Check the names and share again.";

/**
 * What a key pass has to say. declined: whose key this person said no to; asked: it could open a dialog;
 * shared: the person clicked to share, not only to compare. Everybody the button beside it gives keys to is
 * named: whoever a first question confirmed is no longer in doubt, and still waits.
 */
export function passNotices(result: Pick<KeySync, "plan" | "waiting" | "deferred" | "minted" | "conflicts">, declined: readonly Recipient[], asked: boolean, shared: boolean): string[] {
  const notices: string[] = [];
  const plan = result.plan;
  if (declined.length) notices.push(compareNotice(declined));
  else if (shared && result.deferred && !result.minted) notices.push(PEOPLE_CHANGED);
  if (plan.kind === "pq-upgrade") notices.push(`Key sharing waits for ${plan.members.join(", ")} to upgrade encryption in Settings → Account. Existing notebooks remain readable.`);
  else if (plan.kind === "unrecoverable") notices.push(UNRECOVERABLE);
  else if (plan.kind === "untrusted") notices.push(asked ? `No keys were exchanged with ${plan.members.join(", ")}: you did not confirm them.` : `The encryption key of ${plan.members.join(", ")} changed, is not verified or is new in this notebook. Check that before this notebook's keys are exchanged with them.`);
  else if (plan.kind === "rollback") notices.push(ROLLBACK);
  else if (plan.kind === "pins-unsaved") notices.push("No keys were exchanged: this browser could not save the colleague keys it checked. Allow site storage and reopen the notebook.");
  const named = plan.kind === "untrusted" ? plan.userIds : declined.map((member) => member.userId);
  const others = named.length ? result.waiting.filter((member) => !named.includes(member.userId)) : [];
  if (others.length) notices.push(alsoWaiting(others));
  if (result.conflicts.length) notices.push("A different key was offered for this notebook than the one this device already accepted; it was refused.");
  return notices;
}

export const resetWhen = (at: string): string => new Date(at).toLocaleString();

/**
 * For owners and admins (the server sends keyResetAt to them only): the member whose own key reset
 * most recently retired this notebook's key, so the cause of a wait is visible.
 */
export function resetNotice(members: ReadonlyArray<Pick<Member, "userId" | "username" | "keyResetAt">>): string | undefined {
  const latest = members.filter((member) => member.keyResetAt).sort((a, b) => Date.parse(b.keyResetAt!) - Date.parse(a.keyResetAt!))[0];
  return latest && `${personLabel(latest, members)} reset their encryption key on ${resetWhen(latest.keyResetAt!)}, which retired this notebook's key; an owner's next open shares a new one.`;
}

/** The toast after an edit is kept only on this device. */
export const queuedNotice = (steward: boolean | undefined): string => steward === false
  ? "Saved on this device only. It is sent once a team owner shares this notebook's keys; until then, do not clear this browser's data."
  : "Saved on this device only. It is sent once this notebook's key reaches this browser; until then, do not clear this browser's data.";
