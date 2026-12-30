import { LoginLoader } from "./LoginLoader";
import { prepareDraft, prepareObjectDraft, localDraft } from "./drafts";
import { AdminConsole } from "./components/AdminConsole";
import { Appearance, ThemeSwitcher } from "./components/Appearance";
import { AppFrame, NavItem, usePhone } from "./components/AppNav";
import { LegalFooter } from "./components/LegalFooter";
import { setupProblem } from "./setup";
import { PQUpgrade, IdentityReset, keySetupLabel, RECOVERY_MISSING, RECOVERY_RESTORED, RecoveryRestore, RecoverySetup, RESET_UNFINISHED } from "./components/RecoveryCode";
import { downloadFile } from "./download";
import { ExportError, exportReason, NO_KEY, type Missing } from "./exportReasons";
import { zip, zipFile } from "./zip";
import { exportUnsent, retireWaiting } from "./stuckEdits";
import React, { lazy, Suspense, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  acceptInvitation,
  approveMember,
  attachToObject,
  APIRequestError,
  changePassword,
  changes,
  checkSetup,
  comments,
  createObject,
  deleteUpload,
  createSealedShareLink,
  deleteBlankContainer, deleteContainer,
  deleteComment,
  deleteObject,
  accessEnded,
  downloadAttachment,
  fetchShareCiphertext,
  login,
  loginParams,
  upgradeLoginIterations,
  endServerSession,
  checkPageSession,
  leavePageSession,
  pageSessionLeaving,
  openSession,
  sessionWasEnded,
  pageSessionHardExpiry,
  pageSessionMark,
  members,
  notifications,
  objectConflicts,
  conflictCiphertext,
  containerEnvelopes,
  putSenderNotes,
  stepUp,
  userIdentity,
  resolveConflict,
  objectAttachments,
  readObject,
  removeMember,
  session,
  setupInit,
  suitePeople,
  retryHostedSignIn,
  ssoConfig,
  signInRoute,
  updatePresence,
  uploadStatus,
  type Container,
  type Note,
  type Session,
  type SetupAccount,
  identityAPI,
  csrfToken,
  myIdentity,
  putKeyringIdentity,
  pageSessionStands,
  replaceKeyringCopy,
  putDeviceOnlyIdentity,
  serverReminders,
  putReminder,
  deleteReminder,
} from "./api";
import { sameBytes } from "./teamKeys";
import { currentCopy, identityStatus, recoverable, rewrapIdentity, settlePasswordIdentity, settleSSOIdentity, unfinishedReset, type HeldIdentity, type IdentityRecord, type IdentityStatus, type IdentityStore, type PublicIdentity } from "./identity";
import { LinkRequests, LinkStatus, LinkThisBrowser, type Status as LinkRefusal } from "./components/DeviceLink";
import { linkRefusal } from "./linkFlow";
import { keyMissing, keysAllowed, memberKeyStatus, NO_FLOOR, ownCopyKeys, ownEnvelopes, type KeyFloor, type MemberKeyStatus, openFirst, provenFloor, readKeys, reminderIDKey, WAITING_GENERATION, waitingKey, writeKey, type Keyring, type Member, type MemberKey, type ReportedContainer } from "./keyring";
import { confirmedPins, inviteWithKeys, leftWithout, openedOwn, passUnlessSame, syncContainerKeys, type InviteKeys, type KeyAPI, type KeySync, type PinStore } from "./keyService";
import { attachmentStep, liveUploadRows, noteConflictMessage, notSaved, readyToSend, sealAttachment, uploadOver, uploadRefusal, type AttachmentFile } from "./drain";
import { mentionedUserIDs } from "./mentions";
import { KeysWaitingError, SupersededError, sendComment, sendContainerName, sendEnvelopes, sendInvitation, sendNextKey, sendObject, sendUploadChunk, sendUploadFinal, sendUploadStart, setWriteKeySource, type Sealed } from "./outbound";
import { choosePerson } from "./choosePerson";
import { showToSend } from "./sendLink";
import { dropInvite, finalRefusal, inviteLink, keyRequestText, pendingInvite, sessionStore, takeInviteLink } from "./invitations";
import { PinnedKeys } from "./components/PinnedKeys";
import { UnsentEdits } from "./components/UnsentEdits";
import { ShareLinks } from "./components/ShareLinks";
import { keepShareLabel } from "./shareLabels";
import { clearFloors, floorOf, raiseFloorIn, setFloorKeeper, useFloors } from "./floors";
import { createFor, createKeyed, listContainers, newContainer, UnkeyedError, UnnamedError, type FloorSink } from "./observe";
import { displayName, fingerprint, pinnedFingerprint, sameKey, shortName, type PinChange } from "./pins";
import { names, profile, TRUST_TEXT } from "./brand";
import { askForgetDevice } from "./forgetDevice";
import { clearSignOutPending, forgetSignedOut, isBorrowed, KEY_WIPE_MS, keptAfter, keyKept, type KeyKept, keysOwed, type KeyStays, leaveSignedOut, markSignOutPending, NO_MARK, noteBorrowed, noteSignedOut, ONLY_COPY, pendingSignOutStep, PUSH_CLEANUP_MS, rememberKeyKept, removed, settleOwedKeys, SIGNED_OUT_PARAM, signOutQuestion, signOutsPending, staysSignedOut, waitingChanges, within } from "./signOut";
import { passwordChangeProblem } from "./passwordChange";
import { approvedWithout, awaitsKeys, compareLabel, keysToCome, namelessLabel, newHolderQuestion, newTeamNotebook, olderKeyNotice, otherStewards, passNotices, personLabel, queuedNotice, resetNotice, resetWhen, ROLLBACK, shareElsewhere, shareNotice, stewardOf, unkeyed, UNRECOVERABLE, WAITING, waitingNotice } from "./keyNotices";
import {
  decryptComment,
  decryptAttachment,
  decryptAttachmentMetadata,
  checkAttachment,
  type AttachmentMetadata,
  decryptContainerMeta,
  decryptObject,
  decryptSharePayload,
  legacyChildOpens,
  metaPin,
  openObject,
  deriveLoginKeys,
  LOGIN_ITERATIONS,
  type LoginKeys,
  digestSha256Hex,
  hasWebCrypto,
  NEEDS_HTTPS,
  encryptComment,
  encryptContainerMeta,
  encryptNote,
  encryptSharePayload,
  base64,
  fromBase64,
  type KeyRef,
  randomLoginSalt,
  type NotePayload,
} from "./crypto";
import { QUICK_NOTES, SECTION_COLORS, compareOrdered, conflictCopy, groupConflicts, endOrder, formatRoute, pagesInSection, parseRoute, reorder, resolveSection, SETTINGS_TABS, settingsHash, settingsTabOf, sortedSections, type Group, type Legacy, type ObjectPayload, type PagePayload, type Route, type Section, type SectionPayload, type SettingsTab } from "./pages";
import { migrateNotebook, type LoadedObject } from "./migrate";
import { PAGE_DRAG, SectionTabs } from "./components/SectionTabs";
import { AppMark, NavIcon } from "./NavIcon";
import { carryAll, carrySaved, carryVersions, editEntry, editOpenEntry, flushUntilStable, newestCopy, notePayload, samePayload, saveRefusal, unreadableNotice } from "./notes";
import { loadGate, passDue, passEach, passForJoined, passLane, type Expected } from "./loadGate";
import { PageGoneError, whileThere } from "./whileThere";
import { relativeDate } from "./relativeDate";
import { MAX_GROUP_DEPTH, ancestors, blockRange, displayLevels, dropBefore, groupMoveAllowed, groupOfSection, groupParents, groupPath, groupTargets, parseCollapsed, placeBlock, sectionGroup, sectionTargets, shiftLevel, siblingMove, visibleRows } from "./outline";
import { readChoice, saveChoice } from "./ky-ui/theme";
import { watchForUpdate } from "./ky-ui/update";
import { stepUpAsking } from "./stepup";
import { clearSignInPath, currentSignInPath, lastSignInPath, rememberSignInPath, signInFailed, signInFailure, startSignIn } from "./signIn";
import { beginKeyringSignIn, dropKeyring, forgetKeyring, keyringIdentity, restartAfterRefusal, storeKeyAgain, takeKeyringFragment, unlockKek, wipeKeyring, type LockReason, type StartDeps } from "./appKeyring";
import { loginFloor, pinLogin, upgradeLogin } from "./loginUpgrade";
import {
  clearDeviceKey,
  markFromKeyring,
  noteKeySession,
  releaseIdentityKey,
  noteSessionEnded,
  sessionEnded,
  unmarkFromKeyring,
  deleteNote as deleteCachedNote,
  getIdentityKey,
  getNote,
  getKeyState,
  getPins,
  getVerified,
  identityStorage,
  loadIdentityRecord,
  vaultReady,
  clearUpload,
  pendingSaves,
  getQueuedSave,
  putDraft,
  settleDraft,
  sameDraft,
  clearQueuedSave,
  pendingUploads,
  putNote,
  putUpload,
  replaceUpload,
  queueSave,
  rememberAfter,
  replaceQueuedSave,
  noteResetSent,
  resetSentKey,
  closeMemoryVault,
  openMemoryVault,
  openVault,
  storeIdentityKey,
  storeConfirmedPin,
  storeKeyPass,
  storeKeyState,
  storePins,
  type PendingSave,
  type PendingUpload,
} from "./storage";

/** An older account's sign-in upgrades it; best effort, so a failure keeps the old verifier and the next sign-in retries. */
async function upgradeOlderLogin(username: string, userID: string, password: string, keys: LoginKeys, identity?: IdentityRecord): Promise<{ keys: LoginKeys; identity?: IdentityRecord }> {
  try {
    const upgraded = await upgradeLogin(upgradeLoginIterations, userID, password, keys, identity);
    pinLogin(username);
    return upgraded;
  } catch {
    return { keys, identity };
  }
}

/** Opens or creates the identity after a password sign-in and keeps it on this browser; failures stay silent (the workspace offers linking). */
async function settleIdentity(username: string, userID: string, keys: LoginKeys, fromLogin?: IdentityRecord): Promise<void> {
  try {
    const store: IdentityStore = { load: () => loadIdentityRecord(username, userID), save: (identity, expected) => storeIdentityKey(username, userID, identity, expected) };
    await settlePasswordIdentity(identityAPI, store, userID, keys, fromLogin);
  } catch { /* the workspace shows what this browser can do instead */ }
}
import { applyStoredTheme } from "./theme";
import { contextualNotes, graphEdges, indexNotes, noteDatedTasks, openTaskNotes, searchNotes } from "./knowledge";
import { classifyTask, TASK_GROUPS } from "./taskDates";
import { dropPushSubscription, ensurePushSubscription, readReminderPrefs, ReminderSettings, useReminders, type ReminderPrefs } from "./reminders";
import { desiredReminders, planReconcile, type ServerReminder } from "./reminderPush";
import { documentText, emptyCanvasPage, hasInk, inkOnly, stringifyCanvasPage, withoutInk } from "./document";
import { commitToastLabel, commitToastVisible, COMMIT_TOAST_DURATION_MS } from "./commitToast";
import "./styles.css";
import "./ky-ui/tokens.css";
import "./ky-ui/navigation.css";
import "./ky-ui/shell.css";
import "./ky-ui/appearance.css";
import "./ky-ui/appearance-themes.css";

const MAX_CHANGE_PAGES = 100;
const MIGRATION_CONFLICTS = `This notebook's upgrade to the current encryption format is waiting on pages with conflicting versions saved by an older ${names.notes}. Open each page that says another device saved it first and choose Keep the other version as a copy; the upgrade finishes on a later visit. Until then, the notebook keeps working as it is.`;
const VIEW_ONLY = "You can read this notebook but not change its pages: your role here is viewer or commenter.";
/** Says why this sign-in only exports, from the organization's status (Session.organizationStatus). */
const exportOnlyText = (status?: string) => {
  const how = "you can read your notes here and save them with Export all notebooks below the notebook list, or with Export notebook in a notebook's menu; nothing can be changed.";
  if (status === "suspended") return `Your organization's plan is paused. Until it is active again, ${how}`;
  if (status === "active") return `This sign-in is only for saving your notes: ${how} Sign out and in again to work on them.`;
  return `Your organization is due for deletion. Until then ${how}`;
};
/** An export is being built: the page must not reload under it. */
let exportRunning = false;
/** What the last export of this page said when it ended: a reload would take that away, and maybe the download. */
let exportResult = "";
const EXPORT_ENDED = "Your access to these notes ended before the export was complete, so no file was saved. Sign in again to find out whether you can still export them.";
const ROLE_LOST = "You can no longer edit the page an unsent edit belongs to, so it cannot be saved. It is kept under Settings → Unsent edits, where you can export or discard it.";
const ROLE_UNKNOWN = "Your role in this notebook could not be loaded, so it is read-only for now. Reopen the notebook to try again.";
const structureTaken = (kind: "section" | "group", title: string) => `Another device changed ${kind === "section" ? "the section" : "the group"} "${title}" first, so its version is shown here. Make your change again if you still want it.`;
const structureDeleted = (kind: "section" | "group", title: string) => `${kind === "section" ? "The section" : "The group"} "${title}" was deleted on another device, so your change to it was not kept.${kind === "section" ? " Its pages are in Quick Notes." : ""}`;
const PAGE_GONE = "A page you edited was deleted elsewhere, so the edit cannot be saved to it. It is kept under Settings → Unsent edits, where you can export or discard it.";
const FLUSH_ROUNDS = 5;
const EXPORT_WARNING = "The export is not encrypted: anyone who gets the file can read these notes and attachments.";
const DELETE_NOTEBOOK_REAUTH = "Deleting a notebook needs a sign-in from the last 5 minutes. Sign out now, sign in again, then delete it?";
/** What Delete notebook deletes, for every member; the user types the name to confirm. */
function deleteNotebookPrompt(name: string, team: boolean): string {
  const what = team ? "its pages, comments and attachments, and every notebook in this team with theirs," : "its pages, comments and attachments";
  return `Delete "${name}"? This deletes ${what} for every member. It cannot be undone.\n\nType the notebook's name to confirm.`;
}

// A tab older than the running server asks for a chunk the server no longer has: reload once
// (no page has opened yet, so no edit is lost) instead of unmounting to a blank screen.
const CHUNK_RELOAD = "kynotes-chunk-reload";
/** sessionStorage can throw (storage blocked): then there is no marker, and no reload. */
const chunkMarker = (write?: string | null): string | null => {
  try {
    if (write === null) sessionStorage.removeItem(CHUNK_RELOAD);
    else if (write !== undefined) sessionStorage.setItem(CHUNK_RELOAD, write);
    return sessionStorage.getItem(CHUNK_RELOAD);
  } catch {
    return null;
  }
};
const CanvasPage = lazy(() => import("./CanvasPage").then((module) => {
  chunkMarker(null);
  return module;
}, (error: unknown) => {
  // Offline, a reload would only show the browser's offline page; CanvasBoundary says so instead.
  if (!navigator.onLine || chunkMarker() === location.href || chunkMarker(location.href) !== location.href) throw error;
  location.reload();
  return new Promise<never>(() => {});
}));
/** A page editor that could not be loaded leaves the rest of the app working, with a way back. */
class CanvasBoundary extends React.Component<{ children: React.ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="editor-loading" role="alert">
        <p>{navigator.onLine ? "This page's editor could not be loaded." : "This page's editor could not be loaded while offline."} Your other pages and unsent edits are safe. Reload once you are connected.</p>
        <button type="button" className="secondary" onClick={() => { chunkMarker(null); location.reload(); }}>Reload</button>
      </div>
    );
  }
}

type AuthState = {
  username: string;
  authSecret: string;
  user: Session["user"];
  /** A single sign-on session: it cannot prove the password, so it never wraps keys. */
  sso?: boolean;
  /** The password was set by someone else: nothing but the change runs until it is replaced. */
  passwordChangeRequired?: boolean;
  /** A hosted member whose app key from KyIdentity is missing: every encrypted surface stays locked (appKeyring.ts). */
  keyringLocked?: LockReason;
  /** A hosted member: the account's identity is a keyring/1 copy, so there is no recovery code or reset to offer. */
  hosted?: boolean;
  /** Signed in only to export (Session.exportOnly): the server refuses every write. */
  exportOnly?: boolean;
  /** With exportOnly: Session.organizationStatus. */
  organizationStatus?: string;
  /** With exportOnly: this browser held no key of the account and keeps none (openVaultFor). */
  borrowed?: boolean;
};

const hostedStart: StartDeps = { config: () => ssoConfig(), post: retryHostedSignIn, go: (url) => location.replace(url) };
/** Sign in again with a fresh keyring_pk (the keyring flow starts by POST only). */
const restartKeyringSignIn = () => beginKeyringSignIn(currentSignInPath(), hostedStart);

const LOCKED_TEXT: Record<LockReason, string> = {
  continued_without_key: "You continued without your encryption key, so your notebooks stay locked.",
  downgrade_refused: "Sign-in did not deliver your key safely. Restart sign-in.",
  binding_expired: "Sign-in took too long to finish unlocking. Finish unlocking to continue.",
  seed_missing: "This browser lost track of your sign-in. Retry sign-in.",
  decrypt_failed: "Your encryption key could not be opened here. Nothing was changed. Restart sign-in.",
  rate_limited: "Too many attempts. Wait a moment, then retry sign-in.",
  storage_unavailable: "Allow this site to store data, then retry sign-in.",
  invalid_return_to: "Sign-in could not return here. Retry sign-in.",
  invalid_authorize_url: "Sign-in could not start safely. Retry sign-in.",
  legacy_key: "This account holds an older encryption key that hosted sign-in cannot open, so your notebooks stay locked.",
  write_refused: "Your encryption key could not be saved yet. Retry sign-in.",
  nothing_kept: "You have no notes here to export: this account never saved any.",
  unavailable: "Your encryption key is not available right now. Retry sign-in.",
};

/** One page's attachment list; ready settles once it has loaded or the page has closed. */
function attachmentList(noteID: string) {
  let loaded!: () => void;
  const ready = new Promise<void>((resolve) => { loaded = resolve; });
  return { noteID, list: [] as PlainAttachment[], ready, loaded };
}

/** onStoreAgain: this browser holds the key whose server copy didn't open (offerStoreAgain). */
function KeyringLocked({ reason, onStoreAgain, onLogout }: { reason: LockReason; onStoreAgain?: () => Promise<void>; onLogout: () => void }) {
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notStored, setNotStored] = useState(false);
  const retry = () => { setBusy(true); setFailed(false); void restartKeyringSignIn().catch(() => { setFailed(true); setBusy(false); }); };
  const storeAgain = () => { setBusy(true); setFailed(false); setNotStored(false); void onStoreAgain?.().catch(() => { setNotStored(true); setBusy(false); }); };
  const text = notStored ? "Your encryption key could not be stored again. This browser still has it. Try again." : onStoreAgain ? "Your encryption key could not be opened here, but this browser still has it. Store it again, and your notebooks open wherever you sign in." : LOCKED_TEXT[reason];
  return (
    <AuthScreen tagline={`Unlock with your ${names.account}.`}>
      <div className="ky-auth-card">
        <p role="alert">{failed ? "Sign-in could not start. Try again." : text}</p>
        {onStoreAgain && <button type="button" className="ky-auth-submit" disabled={busy} onClick={storeAgain}>Store my key again (confirm with {names.account})</button>}
        {reason !== "legacy_key" && reason !== "nothing_kept" && <button type="button" className={onStoreAgain ? "ky-auth-link" : "ky-auth-submit"} disabled={busy} onClick={retry}>Unlock with {names.account}</button>}
        <button type="button" className="ky-auth-link" onClick={onLogout}>Sign out</button>
      </div>
    </AuthScreen>
  );
}
type PlainComment = {
  id: string;
  authorUserId: string;
  username: string;
  body: string;
  section?: string;
  createdAt: string;
};
/** page: the page it was listed for and is bound to. */
type PlainAttachment = AttachmentMetadata & { id: string; keyGeneration?: number; page: string };
type QueueEntry = { note: Note; container: Container };
const OLDER_META = "The server sent an older copy of a notebook's encrypted name than this device has seen (from before its encryption upgrade); it is not shown. Rename the notebook to replace it.";
const NOT_KEYED = "The notebook was created, but its key is not set up yet. Open it again to finish.";
const NO_KEY_HERE = "This browser does not hold your encryption key, so it cannot create a notebook. Link it, or restore your key with your recovery code, in Settings.";
const UNCACHED = "Saved to the server, but this browser could not keep its local copy (site storage may be full or blocked).";
/** What Settings suggests without a key: only an action this browser can actually take from here. */
function noKeyHint(state: IdentityStatus | "unknown", sso: boolean): string {
  if (state === "link") return " Link it from a browser that does, under Phones & apps.";
  if (state === "create") return sso ? " Set up your encryption key from the notebook list." : " Sign in with your password to create it.";
  return "";
}
const FORGET_DEVICE = `Forget this device and sign out? This browser's copy of your encryption key and your colleague key pins are removed. To get the key back here, link this browser from another one or enter your recovery code (or sign in with your password, if it still unlocks your key; accounts that use ${names.account} have no password copy). Unsent edits stay on this browser until they are sent, or until you discard them under Unsent edits.`;
/** A password session's reset: its typed password gives the step-up and the new key's password copy (recovery.ts resetIdentity). */
const passwordReset = (username: string) => ({
  derive: async (password: string) => { const params = await loginParams(username); return deriveLoginKeys(password, params.loginSalt, params.iterations, loginFloor(username)); },
  stepUp: (authSecret: string) => stepUp(authSecret),
});
const KEY_STATUS: Record<MemberKeyStatus, string> = { "has-key": "has key", waiting: "waiting for key", "no-identity": "no encryption key yet", unapproved: "awaiting approval" };
const UNNAMED_TEAM = "An administrator created this team notebook for you. Name it so its members can find it.";
const UNNAMED_OWN_TEAM = "This team notebook has no name yet. Name it so its members can find it.";
const NOBODY_ADDED = "Nobody added yet. People you invite are listed here once they have joined.";
const unknownPerson = (hosted: boolean) => `Nobody ${hosted ? "in your organization" : "here"} has this user ID. Ask the person for the one their Settings shows.`;
const approvalText = (name: string) => `${name} was added by an administrator. They get this notebook's keys only after you approve them.`;
const VERIFY_KEYS = "Check that you are sharing with the right people. This server does not prove whose encryption key it shows you, so before any of this notebook's keys go out, compare each fingerprint with the person, face to face or on a call. They find theirs under Settings → Account:";

/** What the person who invites reads beside the link (keyring.ts InviteKeys); only a sealed one gives access by itself. */
const SHARE_LATER = "Once they have joined, open the notebook and share it with them. Until then they can't read it.";
const INVITE_WITHOUT_KEYS: Record<Exclude<InviteKeys, "sealed">, string> = {
  "cannot-wrap": SHARE_LATER,
  rollback: "They can't read the notebook yet: the server reports an older sharing state for it than this browser has seen.",
  "no-keys": "This browser can't open the notebook's content yet. Once they have joined, another owner has to open the notebook and share it with them.",
  "no-identity": SHARE_LATER,
  "invalid-identity": `Their encryption key could not be used. ${SHARE_LATER}`,
  untrusted: "They can't read the notebook yet: you did not confirm this person's new encryption key.",
  unconfirmed: "They can't read the notebook yet: you did not confirm this person's encryption key. Compare the fingerprints, then share the notebook with them.",
  "pins-unsaved": "They can't read the notebook yet: this browser could not save this person's encryption key. Allow site storage.",
  moved: `The notebook's key changed meanwhile. ${SHARE_LATER}`,
};

/**
 * Opens the vault, or for an export-only sign-in in a browser that holds no key of this account one in this page's
 * memory: people export from any browser, also a borrowed one, and nothing may stay there. True for the latter.
 */
async function openVaultFor(username: string, userID: string, exportOnly?: boolean): Promise<boolean> {
  if (exportOnly && !(await loadIdentityRecord(username, userID).catch(() => undefined))) {
    openMemoryVault(username);
    return true;
  }
  await openVault(username).catch(() => undefined); // no IndexedDB: the identity cannot be kept
  return false;
}

/**
 * Unlocks a hosted member: the subkey (cached, or delivered by the handoff), then the account's keyring/1
 * identity, made silently on a first open and kept in this browser's vault. Null: unlocked. "restarting":
 * sign-in was restarted with a fresh keyring_pk. Else why every encrypted surface stays locked.
 */
const NOT_DELIVERED: ReadonlySet<LockReason> = new Set<LockReason>(["decrypt_failed", "legacy_key", "nothing_kept", "continued_without_key", "write_refused"]);
/** How long a sign-in that this page started by itself may take to leave it, before the page offers to try again. */
const RESTART_WAIT_MS = 20_000;
let hostedOpening: Promise<LockReason | "restarting" | null> | undefined;
/** One run per page load: the handoff's binding and fragment are single-use, so a repeated effect must not claim them again. */
const openHostedKeyring = (username: string, userID: string, scope: string[], readOnly = false, borrowed = false) => (hostedOpening ??= unlockHosted(username, userID, scope, readOnly, borrowed));
/** What the locked page offers when this browser can store the account's key again; undefined: nothing. */
let storeAgain: (() => Promise<void>) | undefined;
/**
 * Only with a subkey this very sign-in delivered: one cached from before may be the older one, and storing under it
 * would lock out the browsers that have the newer. This browser's key stays as it is, unmarked, until the page that
 * loads next has read the new copy back and opened it.
 */
async function offerStoreAgain(kek: Parameters<typeof storeKeyAgain>[0], username: string, userID: string, scope: string[]): Promise<void> {
  const [held, live] = await Promise.all([loadIdentityRecord(username, userID), myIdentity()]);
  if (!held || !live || !sameBytes(held.publicKey, fromBase64(live.publicKey))) return;
  storeAgain = async () => {
    await unmarkFromKeyring(userID);
    await storeKeyAgain(kek, scope, held, pageSessionMark(), { get: myIdentity, put: replaceKeyringCopy })
      // Another browser stored it first, or this one has a later sign-in: the next page opens what there is then.
      .catch((error) => { if (!(error instanceof APIRequestError && (error.code === "already_exists" || error.code === "session_changed"))) throw error; });
    location.reload();
  };
}
async function unlockHosted(username: string, userID: string, scope: string[], readOnly: boolean, borrowed: boolean): Promise<LockReason | "restarting" | null> {
  const keyring = { ended: signedOutElsewhere, mark: pageSessionMark() };
  await noteKeySession(userID, keyring.mark).catch(() => undefined);
  // Signed out meanwhile, nothing starts a sign-in by itself.
  const restart = async () => (await signedOutMeanwhile()) ? followSignOut() : restartKeyringSignIn();
  /** Another sign-in took this one's place in this browser: the page starts anew as that one. */
  const replaced = async () => (await pageSessionStands()) === false;
  /** Or that can't be ruled out: then the subkey kept here isn't touched. A page without a mark can't ask. */
  const unsure = async () => keyring.mark !== "" && !(await pageSessionStands());
  const startAnew = () => { location.reload(); return "restarting" as const; };
  /** Why it stays locked. If no sign-in brings the key back as things are, a sign-out may not remove this browser's copy. */
  const locked = async (reason: LockReason): Promise<LockReason | "restarting"> => {
    if (await replaced()) return startAnew();
    if (NOT_DELIVERED.has(reason)) await unmarkFromKeyring(userID).catch(() => undefined);
    return reason;
  };
  // A sign-in that couldn't be started: the locked screen offers it again.
  const unlocked = await unlockKek({ scope, csrf: csrfToken, restart, persistKek: !borrowed, ended: signedOutMeanwhile, replaced: unsure }).catch(() => ({ locked: "unavailable" as const }));
  if ("restarting" in unlocked) return "restarting";
  if ("locked" in unlocked) return locked(unlocked.locked);
  if ("none" in unlocked) return locked("continued_without_key"); // a member whose handoff was not expected stays locked
  const opened = await keyringIdentity(unlocked.kek, scope, { get: myIdentity, put: putKeyringIdentity, readOnly }).catch(() => ({ locked: "unavailable" as const }));
  if ("locked" in opened) {
    const why = await locked(opened.locked);
    // A refused first write (no delivery proof, spent allowance): restart sign-in once, then a retry screen.
    if (why === "write_refused" && (await restartAfterRefusal(restart).catch(() => false))) return "restarting";
    if (why === "decrypt_failed" && unlocked.fresh && !readOnly) await offerStoreAgain(unlocked.kek, username, userID, scope).catch(() => undefined);
    return why;
  }
  const local = await loadIdentityRecord(username, userID).catch(() => undefined);
  if (!local || !sameBytes(local.publicKey, opened.identity.publicKey) || local.deviceId !== opened.identity.deviceId) {
    if (!(await storeIdentityKey(username, userID, opened.identity, local ?? null, keyring).catch(() => false))) return "storage_unavailable";
  }
  // Only the browser's latest sign-in may say that the key comes back: asked once the key carries this session (markFromKeyring).
  const stands = await pageSessionStands();
  if (stands === false) return startAnew();
  if (stands) await markFromKeyring(username, userID, opened.identity.publicKey, keyring);
  return null;
}

// Whether this is the fresh page a confirmed sign-out loaded (leaveSignedOut). Anyone can send that
// address, so it only opens the early listener below and lets a 401 say "You signed out": no wipe.
const signedOutPage = new URLSearchParams(location.search).has(SIGNED_OUT_PARAM);

/** A shared link's page: its address holds the key, and it shows nothing of an account, so it goes nowhere at a sign-out. */
const sharedLink = location.pathname.startsWith("/share/");

/** Another tab signed out while this page was starting: this page heard it. */
let heardSignOut = false;
/**
 * Another tab signed out: this one goes to the signed-out page too, which finishes that sign-out if need be. A plain
 * reload would sign a hosted member in again by itself once the server has ended the session.
 */
const followSignOut = () => {
  heardSignOut = true;
  if (!sharedLink) location.replace(`${location.pathname}?${SIGNED_OUT_PARAM}`);
};
/** Heard, or its cookie names this page's session: from then on this page keeps no key. */
const signedOutElsewhere = () => heardSignOut || signOutsPending().includes(pageSessionMark() || NO_MARK);
/** Or it says so in this browser's storage, which goes on after the server ended the session and the cookie went. */
const signedOutMeanwhile = async () => signedOutElsewhere() || sessionEnded(pageSessionMark());
/**
 * The subkey goes at once, and again once this browser's storage says that mark's session is over: a starting tab
 * that kept it in between looks there afterwards (appKeyring.ts keptUnless).
 */
const wipeKek = (mark: string): Promise<unknown> => Promise.all([forgetKeyring(), noteSessionEnded(mark).catch(() => undefined).then(forgetKeyring)]);

function App() {
  const [auth, setAuth] = useState<AuthState | null>(null);
  const [sessionUser, setSessionUser] = useState<Session["user"] | null>(null);
  const [checking, setChecking] = useState(true);
  // "ended": not by the person here; the server says their session was ended (disabled, or signed out elsewhere).
  const [signedOut, setSignedOut] = useState<boolean | "ended">(false);
  const [exportOver, setExportOver] = useState<{ borrowed: boolean; result: string } | null>(null);
  // The session check could not get an answer (503, offline): not a sign-out. Bumping attempt retries in place.
  // "paused": the server answered that the organization isn't active; the session is kept for its return.
  const [unreachable, setUnreachable] = useState<false | "outage" | "paused">(false);
  const [attempt, setAttempt] = useState(0);
  // A sign-out whose server step is running ("pending") or could not finish ("failed", 503 or offline):
  // the keys and the signed-in view are already gone, but the session still works, so the page says so.
  const [ending, setEnding] = useState<"pending" | "failed" | null>(null);
  // A key this browser could not remove (Forget this device, or the wipe the signed-out page retries):
  // stuck, while still signed in, is the Try again / Sign out anyway choice; kept is said on the
  // signed-out page until a removal succeeds or someone signs in.
  const [stuck, setStuck] = useState<{ owner?: string; username: string } | null>(null);
  const [kept, setKept] = useState<KeyKept | null>(keyKept);
  const keepKey = (next: KeyKept | null) => {
    rememberKeyKept(next);
    setKept(next);
  };
  // A browser's push subscription belongs to the signed-in account: it ends with the session, but a slow
  // clean-up never holds the sign-out open longer than PUSH_CLEANUP_MS. mark: the session being ended.
  // Ended, the page is replaced by a fresh one that checks the session before saying "You signed out".
  // flag: the waiting sign-out this one settles, when that is not the session's own mark (NO_MARK).
  // again: the person's Try again, which ends this account's session even when the page can't tell it is its own.
  const finishSignOut = (mark: string, wipe = wipeKek(mark), flag = mark, again = false) => {
    leavePageSession();
    setEnding("pending");
    void within(dropPushSubscription(), PUSH_CLEANUP_MS).then(() => endServerSession(mark, again)).then((ended) => {
      clearSignOutPending(mark);
      // The browser now holds another sign-in, which the server kept: show that account, never "You signed out".
      if (ended === "changed") return recheck();
      clearSignOutPending(flag);
      return leaveSignedOut(wipe, (url) => { if (!sharedLink) location.replace(url); });
    }, () => setEnding("failed"));
  };
  // This page's listener from before its session check, until the usual one takes over.
  const early = useRef<BroadcastChannel | null>(null);
  const recheck = () => {
    setEnding(null);
    setSignedOut(false);
    setChecking(true);
    location.reload();
  };
  /** Another tab signed out. What this one shows and holds goes first: the server may be slow to send the next page. */
  const follow = () => {
    leavePageSession();
    closeMemoryVault();
    clearFloors();
    setAuth(null);
    setSessionUser(null);
    setEnding("pending");
    followSignOut();
  };
  /** An export-only sign-in is over, and signing in again waits for a click: what is open here goes first. */
  const stopExport = (borrowed: boolean) => {
    if (borrowed) void dropKeyring(); // also what a sign-in that came back by itself delivered
    leavePageSession();
    closeMemoryVault();
    clearFloors();
    setAuth(null);
    setSessionUser(null);
    setExportOver({ borrowed, result: exportResult });
  };
  // A page the browser kept whole for Back shows what was open then, also after a sign-out.
  useEffect(() => {
    const shown = (event: PageTransitionEvent) => { if (event.persisted) location.reload(); };
    window.addEventListener("pageshow", shown);
    return () => window.removeEventListener("pageshow", shown);
  }, []);
  /**
   * The server ended the session on purpose (ended: its mark), or an earlier removal is still owed: that person's key
   * goes, as at their own sign-out, before any sign-in starts. If it has to stay the page says so, and starts none.
   */
  const endedElsewhere = async (ended: string) => {
    const fate = await settleOwedKeys(ended); // first: it notes the end, which a starting tab looks for after it kept the subkey
    const wiped = await removed(wipeKeyring);
    // The other tabs drop their notes too, as when the person signs out in one. Not this page, which would hear it.
    early.current?.close();
    if (ended && typeof BroadcastChannel !== "undefined") {
      const channel = new BroadcastChannel("kynotes-account");
      channel.postMessage("");
      channel.close();
    }
    keepKey(keptAfter(wiped, fate));
    if (wiped && fate === "removed") return;
    setSignedOut((value) => value || "ended");
  };
  useEffect(() => {
    applyStoredTheme();
    // A sign-out this browser started and the server has not confirmed: finish it, never reopen that
    // session. Another sign-in is opened and the flags dropped; an answer that can't tell keeps the notes closed.
    const pending = signOutsPending();
    // Every page listens before it checks the session, so a sign-out in another tab is never missed while this one
    // is starting, and would write the key back. The page a sign-out loaded also listens for a sign-in in another
    // tab until its check is answered, so that is never covered by "You signed out".
    let checked = !signedOutPage;
    early.current?.close();
    early.current = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("kynotes-account") : null;
    if (early.current) early.current.onmessage = (event) => {
      if (!event.data) follow();
      else if (!checked) location.reload();
    };
    const listened = () => { early.current?.close(); early.current = null; };
    if (signedOutPage) {
      const url = new URL(location.href);
      url.searchParams.delete(SIGNED_OUT_PARAM);
      history.replaceState(history.state, "", url);
    }
    openSession()
      .then(async (res) => {
        checked = true;
        if (pending.length) {
          const step = pendingSignOutStep(pending, res);
          if (step !== "open") listened();
          if (step === "closed") return void setEnding("failed");
          const finishing = step === "finish" ? (res.sessionMark as string) : "";
          // Every other flag names a session this browser no longer holds.
          for (const mark of pending) if (mark !== finishing) clearSignOutPending(mark);
          if (finishing) return void finishSignOut(finishing);
          setEnding(null);
        }
        if (!res.user?.username) return listened();
        keepKey(null);
        clearSignInPath();
        // A key an ended session left goes before anybody's comes, also when an administrator, who has none, signs in.
        await settleOwedKeys();
        // An administrator browser keeps no vault record, and a password someone else set unlocks nothing.
        if (res.user.accountKind === "admin" || res.passwordChangeRequired) {
          setAuth({ username: res.user.username, authSecret: "", user: res.user, sso: res.sso, passwordChangeRequired: res.passwordChangeRequired });
          return;
        }
        // Opened in a borrowed browser, and an ordinary sign-in now: that one would keep the key here, so a click decides.
        if (res.sso && isBorrowed() && !res.exportOnly) return stopExport(true);
        // A single sign-on session never asks for a password: nothing it unlocks comes from one (I1).
        if (res.sso && res.keyringScope) {
          // A hosted member's key comes from KyIdentity; without it every encrypted surface stays locked.
          const borrowed = await openVaultFor(res.user.username, res.user.id, res.exportOnly);
          if (borrowed) noteBorrowed();
          const keyringLocked = await openHostedKeyring(res.user.username, res.user.id, res.keyringScope, res.exportOnly, borrowed);
          // The browser is on its way to sign in again. Ending here at once would show the sign-in page, which starts a
          // second sign-in beside it and leaves the first one's temporary key in this browser.
          if (keyringLocked === "restarting") await new Promise((resolve) => setTimeout(resolve, RESTART_WAIT_MS));
          if (await signedOutMeanwhile()) return follow();
          setAuth({ username: res.user.username, authSecret: "", user: res.user, sso: true, hosted: true, exportOnly: res.exportOnly, borrowed, organizationStatus: res.organizationStatus, keyringLocked: keyringLocked === "restarting" ? "unavailable" : keyringLocked ?? undefined });
          return;
        }
        if (res.sso) {
          const borrowed = await openVaultFor(res.user.username, res.user.id, res.exportOnly);
          if (borrowed) noteBorrowed();
          setAuth({ username: res.user.username, authSecret: "", user: res.user, sso: true, exportOnly: res.exportOnly, borrowed, organizationStatus: res.organizationStatus });
          return;
        }
        setSessionUser(res.user);
        // The vault keeps no login secret: this session reopens, and a step-up asks for the password.
        if (await vaultReady(res.user.username)) setAuth({ username: res.user.username, authSecret: "", user: res.user });
      }, (error) => {
        if (!signedOutPage) listened();
        // Signed out here (back-channel logout, expiry): the cached app key goes with the session.
        if (error instanceof APIRequestError && error.status === 401) {
          if (pending.length) {
            for (const mark of pending) clearSignOutPending(mark);
            setEnding(null);
          }
          if (pending.length || signedOutPage || staysSignedOut()) setSignedOut(true);
          else if (isBorrowed()) stopExport(true);
          if (error.endedSession || keysOwed().length) return endedElsewhere(error.endedSession ?? "");
          // Also what finishes a sign-out's wipe that its page left running. On the page a sign-out
          // loaded, a wipe that fails again is said: the key is still in this browser.
          if (!pending.length && !signedOutPage) return void forgetKeyring();
          return void removed(wipeKeyring).then((ok) => keepKey(keptAfter(ok, "removed")));
        }
        early.current?.close();
        // A sign-out may still be open, and which session this is can't be told: keep the notes closed.
        if (pending.length) return void setEnding("failed");
        // Any other failure (503, offline) keeps the key and shows no sign-in page, so nothing starts a sign-in.
        setUnreachable(error instanceof APIRequestError && error.code === "org_not_active" ? "paused" : "outage");
      })
      .catch(() => setSessionUser(null))
      .finally(() => setChecking(false));
  }, [attempt]);
  // Every tab shares the session cookie: once another tab signs in as someone else, this tab's
  // requests would act as that account under this one's name and keys. It reloads as the account now signed in.
  // A sign-out posts "" here, so every other tab drops its notes too: it goes to the signed-out page, where no sign-in starts by itself.
  const signedIn = auth?.user.id;
  const account = useRef<BroadcastChannel | null>(null);
  useEffect(() => {
    if (!signedIn || typeof BroadcastChannel === "undefined") return;
    early.current?.close(); // it would hear this page
    early.current = null;
    const channel = new BroadcastChannel("kynotes-account");
    channel.onmessage = (event) => { if (!event.data) follow(); else if (event.data !== signedIn) location.reload(); };
    channel.postMessage(signedIn);
    account.current = channel;
    return () => { account.current = null; channel.close(); };
  }, [signedIn]);
  // A page that opened without a mark (an older server answered its start-up check during a rolling
  // update) can't tell by its writes that another account signed in, so it reads its session before each
  // write (api.ts checkPageSession), when it comes back into view and every minute, and reloads once
  // that is another account's or has a mark.
  useEffect(() => {
    if (!signedIn || pageSessionMark()) return;
    const check = () => void checkPageSession().catch(() => undefined);
    const onVisible = () => { if (document.visibilityState === "visible") check(); };
    const timer = setInterval(check, 60_000);
    document.addEventListener("visibilitychange", onVisible);
    return () => { clearInterval(timer); document.removeEventListener("visibilitychange", onVisible); };
  }, [signedIn]);
  // The organization's status may change under an export-only sign-in: its words are read again with the tab and
  // every 15 seconds. Once the organization is active the server ends this sign-in (401), or another tab has signed
  // in again already: the page reloads and signs in by itself. An export under way says itself how it ended first.
  // After an export, whose result a reload would take away, and in a borrowed browser it stops and a click signs in.
  const exportOnly = auth?.exportOnly, borrowedHere = auth?.borrowed === true;
  useEffect(() => {
    if (!exportOnly) return;
    let on = true;
    const over = () => {
      if (!on || exportRunning) return;
      if (!borrowedHere && !exportResult) return location.reload();
      stopExport(borrowedHere);
      void sessionWasEnded().then((ended) => ended ? endedElsewhere(ended) : undefined); // the reload would have asked
    };
    const onVisible = () => {
      if (document.visibilityState !== "visible" || exportRunning) return;
      void session().then((now) => {
        if (!now.exportOnly) return over();
        setAuth((value) => value?.exportOnly && now.user.id === value.user.id && now.organizationStatus !== value.organizationStatus ? { ...value, organizationStatus: now.organizationStatus } : value);
      }, (error) => { if (error instanceof APIRequestError && error.status === 401) over(); });
    };
    const timer = setInterval(onVisible, 15_000);
    document.addEventListener("visibilitychange", onVisible);
    return () => { on = false; clearInterval(timer); document.removeEventListener("visibilitychange", onVisible); };
  }, [exportOnly, borrowedHere]);
  // After a sign-out (finished or not), this page still listens: another tab's sign-in, or a session
  // found signed in when the tab comes back into view, reloads it as the account now signed in. A
  // waiting sign-out is left to Try again, and a page whose session is the one signing out stays put.
  const afterSignOut = !signedIn && !exportOver && (signedOut || ending === "failed"); // an export's result stays, too
  useEffect(() => {
    if (!afterSignOut) return;
    // Taken over from the fresh page's early listener, which would also hear this page's own sign-in.
    early.current?.close();
    early.current = null;
    const channel = typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel("kynotes-account");
    if (channel) channel.onmessage = (event) => { if (event.data) location.reload(); };
    const onVisible = () => {
      if (document.visibilityState !== "visible") return;
      void session().then((res) => { if (pendingSignOutStep(signOutsPending(), res) === "open") location.reload(); }, () => undefined);
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => { channel?.close(); document.removeEventListener("visibilitychange", onVisible); };
  }, [afterSignOut]);
  if (checking) return profile !== "ky" ? <LoginLoader /> : <main className="center">Loading {names.notes}…</main>;
  if (sharedLink) return <SharedNote />;
  // While a flag is set, Try again checks which session this is first; without one (a browser that
  // keeps no cookie) this page's session is the one. A sign-out without a mark names none: this click
  // signs out the session the browser holds, unless that is another account's.
  const retrySignOut = () => {
    if (!signOutsPending().length) return finishSignOut(pageSessionMark(), undefined, undefined, true);
    if (signOutsPending().includes(NO_MARK)) return finishSignOut(pageSessionMark(), undefined, "", true);
    setChecking(true);
    setAttempt((n) => n + 1);
  };
  if (ending) return <SignOutUnfinished pending={ending === "pending"} keyHere={kept !== null} onRetry={retrySignOut} />;
  if (unreachable) return <Unreachable paused={unreachable === "paused"} onRetry={() => { setUnreachable(false); setChecking(true); setAttempt((n) => n + 1); }} />;
  // Keys first: someone leaving a shared computer loses the cached key, the open notes and every other
  // tab's view at once, even when the server can't be reached. Waiting changes are never dropped
  // silently: they stay sealed in this browser, and sign-out says so first.
  // Forget this device (forget: the username whose device key goes) deletes that key first, and only
  // a deletion that finished within KEY_WIPE_MS signs out. A failed or blocked one signs nothing out:
  // the page says so and offers Try again and Sign out anyway.
  // A hosted sign-out also removes the account's key, which KyIdentity delivers again at the next sign-in,
  // unless edits that only it opens are left here, or it may be the only copy. The question says what is so now;
  // what counts is the removal itself, and the signed-out page says what stayed.
  const releaseKey = async (key: { username: string; userID: string }, mark = "") => {
    const fate = await within(releaseIdentityKey(key.username, key.userID, true, mark), KEY_WIPE_MS);
    keepKey(fate === "removed" ? null : fate ? { kind: "stays", why: fate } : { kind: "identity", ...key });
  };
  const signOut = async (owner: string | undefined, forget?: string, asked = false) => {
    const key = auth?.hosted && forget === undefined && !asked ? { username: auth.username, userID: auth.user.id } : undefined;
    if (!asked) {
      const stays = key && ((await within(releaseIdentityKey(key.username, key.userID, false), KEY_WIPE_MS)) ?? "unsent");
      const question = signOutQuestion(owner ? await waitingChanges(owner) : 0, stays === "removed" ? undefined : stays);
      if (question && !confirm(question)) return;
    }
    if (forget !== undefined) {
      if (!(await removed(() => clearDeviceKey(forget, owner)))) return void setStuck({ owner, username: forget });
      setStuck(null);
    }
    const mark = pageSessionMark();
    leavePageSession(); // from here on no write of this page reloads it
    if (auth?.sso) noteSignedOut();
    markSignOutPending(mark, pageSessionHardExpiry());
    account.current?.postMessage("");
    // Told now, no other tab writes a key back: what one wrote since the deletion above goes with this one.
    const again = forget !== undefined && removed(() => clearDeviceKey(forget, auth?.user.id ?? sessionUser?.id, mark)).then((ok) => { if (!ok) keepKey({ kind: "device", username: forget, userID: owner }); });
    const wipe = Promise.all([wipeKek(mark), key && releaseKey(key, mark), again]);
    closeMemoryVault();
    await within(wipe, KEY_WIPE_MS);
    clearFloors();
    setAuth(null);
    setSessionUser(null);
    finishSignOut(mark, wipe);
  };
  const signOutHere = () => void signOut(auth?.user.id);
  if (stuck)
    return (
      <KeyNotRemoved
        onRetry={() => signOut(stuck.owner, stuck.username, true)}
        onSignOut={() => {
          keepKey({ kind: "device", username: stuck.username, userID: stuck.owner });
          setStuck(null);
          void signOut(stuck.owner, undefined, true);
        }}
      />
    );
  // The signed-out page's notice while a key could not be removed; Try again removes it.
  const keptNotice = kept && (
    <KeyStillHere
      why={kept.kind === "stays" ? kept.why : undefined}
      onRetry={async () => {
        const owed = await settleOwedKeys(), wiped = await removed(wipeKeyring);
        if (!owed || !wiped) return keepKey(keptAfter(wiped, owed, kept));
        if (kept.kind === "identity") return releaseKey(kept);
        if (kept.kind !== "device" || (await removed(() => clearDeviceKey(kept.username, kept.userID)))) keepKey(keptAfter(true, owed, kept.kind === "device" ? null : kept));
      }}
    />
  );
  if (exportOver) return <ExportOver {...exportOver} notice={keptNotice} />;
  if (auth?.passwordChangeRequired)
    return <ChoosePassword auth={auth} onChanged={(authSecret) => setAuth({ ...auth, authSecret: auth.user.accountKind === "admin" ? "" : authSecret, passwordChangeRequired: false })} onLogout={signOutHere} />;
  if (auth?.user.accountKind === "admin")
    return <AdminConsole deployment={auth.user.tenancy === "multi" ? "multi" : "single"} username={auth.username} sso={auth.sso === true} onLogout={signOutHere} password={<PasswordSettings username={auth.username} userID={auth.user.id} everyday={false} onAuthSecret={() => {}} onIdentityCreated={() => {}} />} />;
  if (auth?.keyringLocked) return <KeyringLocked reason={auth.keyringLocked} onStoreAgain={storeAgain} onLogout={signOutHere} />;
  return auth ? (
    <Workspace
      auth={auth}
      onAuthSecret={(authSecret) => setAuth((value) => value && { ...value, authSecret })}
      onLogout={signOutHere}
      onForgetDevice={() => void signOut(auth.user.id, auth.username)}
    />
  ) : (
    <Login
      signedOut={signedOut}
      sessionUser={sessionUser}
      onClearSession={() => void signOut(sessionUser?.id)}
      onForgetDevice={(username) => void signOut(sessionUser?.id, username)}
      onLogin={(next) => { clearSignOutPending(); keepKey(null); setAuth(next); }}
      notice={keptNotice}
    />
  );
}

const KEY_NOT_REMOVED = "This browser’s copy of your key could not be removed.";

/** Forget this device could not delete the key (failed, or blocked past KEY_WIPE_MS): still signed in. */
function KeyNotRemoved({ onRetry, onSignOut }: { onRetry: () => Promise<void>; onSignOut: () => void }) {
  const [busy, setBusy] = useState(false);
  return (
    <AuthScreen tagline="Not signed out.">
      <div className="ky-auth-card">
        <p role="alert">{KEY_NOT_REMOVED} You are still signed in. If you sign out anyway, the key stays in this browser.</p>
        <button type="button" className="ky-auth-submit" disabled={busy} onClick={() => { setBusy(true); void onRetry().finally(() => setBusy(false)); }}>
          Try again
        </button>
        <button type="button" className="ky-auth-link" disabled={busy} onClick={onSignOut}>
          Sign out anyway
        </button>
      </div>
    </AuthScreen>
  );
}

/** On the signed-out page: a key this browser could not remove is still here, until Try again removes it; or why it stays. */
function KeyStillHere({ why, onRetry }: { why?: KeyStays; onRetry: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  if (why) return <div className="conflict-banner" role="status">{why === "only-copy" ? ONLY_COPY : "Edits that were not sent are still in this browser, so your encryption key stays here too. Sign in to go on with them."}</div>;
  return (
    <div className="conflict-banner" role="alert">
      {KEY_NOT_REMOVED} It is still stored in this browser.{" "}
      <button type="button" className="secondary" disabled={busy} onClick={() => { setBusy(true); void onRetry().finally(() => setBusy(false)); }}>
        Try again
      </button>
    </div>
  );
}

/** The keys are gone but the server has not ended the session yet (still asking, or 503 and offline). */
function SignOutUnfinished({ pending, keyHere, onRetry }: { pending: boolean; keyHere: boolean; onRetry: () => void }) {
  if (pending) return <main className="center" role="status">Signing out of {names.notes}…</main>;
  return (
    <AuthScreen tagline="Not signed out yet.">
      <div className="ky-auth-card">
        <p role="alert">{names.notes} can’t be reached right now, so this browser’s session is still open. {keyHere ? "Your notes are already closed here, but your encryption key is still in this browser." : "The key and your notes are already closed here."}</p>
        <button type="button" className="ky-auth-submit" onClick={onRetry}>
          Try again
        </button>
      </div>
    </AuthScreen>
  );
}

function SharedNote() {
  const [state, setState] = useState<{ note?: NotePayload; error?: string }>(
    {},
  );
  useEffect(() => {
    const token = location.pathname.split("/").pop() ?? "";
    const key = location.hash.slice(1);
    if (!token || !key) {
      setState({ error: "This link is missing its decryption key." });
      return;
    }
    void fetchShareCiphertext(token)
      .then((bytes) => decryptSharePayload(bytes, key))
      .then((note) => setState({ note }))
      .catch((error) =>
        setState({
          error:
            error instanceof Error
              ? error.message
              : "Unable to decrypt this note.",
        }),
      );
  }, []);
  if (state.error)
    return (
      <AuthScreen tagline="Private notes on your own server.">
        <div className="ky-auth-card">
          <h2>Encrypted link unavailable</h2>
          <p className="error">{state.error}</p>
        </div>
      </AuthScreen>
    );
  if (!state.note)
    return <main className="center">Decrypting encrypted note…</main>;
  return (
    <div className="ky-legal-page">
      <main className="shared-page">
        <article className="shared-note">
          <p className="shared-note-source">Shared from {names.notes} · encrypted link</p>
          <h1>{state.note.title}</h1>
          <div className="shared-note-body">{documentText(state.note.body)}</div>
        </article>
      </main>
      <LegalFooter />
    </div>
  );
}

/** The start-up session check got no answer, or the organization is paused: nothing is signed out, so
 * offer a retry, not the sign-in page. */
function Unreachable({ paused, onRetry }: { paused: boolean; onRetry: () => void }) {
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const signIn = () => { setBusy(true); setFailed(false); forgetSignedOut(); void restartKeyringSignIn().catch(() => { setFailed(true); setBusy(false); }); };
  return (
    <AuthScreen tagline={paused ? `Your organization isn’t active in ${names.notes} right now.` : `Can’t reach ${names.notes} right now.`}>
      <div className="ky-auth-card">
        <p role="alert">{failed ? "Sign-in could not start. Try again." : <>{paused && "Ask your organization’s administrator. If its plan is paused or it is being deleted, sign in again to export your notes. "}Your key and any unsent edits stay in this browser.</>}</p>
        <button type="button" className="ky-auth-submit" onClick={onRetry}>
          Try again
        </button>
        {/* This sign-in began before the pause or the planned deletion; only a new one is let in, to export. */}
        {paused && <button type="button" className="ky-auth-link" disabled={busy} onClick={signIn}>Sign in again</button>}
      </div>
    </AuthScreen>
  );
}

/** After an export-only sign-in, where a click has to start the next one (stopExport). */
function ExportOver({ borrowed, result, notice }: { borrowed: boolean; result: string; notice?: React.ReactNode }) {
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const signIn = () => { setBusy(true); setFailed(false); forgetSignedOut(); void restartKeyringSignIn().catch(() => { setFailed(true); setBusy(false); }); };
  return (
    <AuthScreen tagline="Your sign-in for saving your notes has ended.">
      <div className="ky-auth-card">
        {result && <p role="status">{result}</p>}
        {notice}
        <p role="alert">{failed ? "Sign-in could not start. Try again." : `Sign in again to go on.${borrowed ? " This browser has kept none of your notes and no key. If you sign in now, it may keep your encryption key until you sign out. On a computer that isn’t yours, close this page instead." : ""}`}</p>
        <button type="button" className="ky-auth-submit" disabled={busy} onClick={signIn}>Sign in</button>
      </div>
    </AuthScreen>
  );
}

function HostedSignIn({ signedOut, notice }: { signedOut: boolean | "ended"; notice?: React.ReactNode }) {
  const [autoFailed, setAutoFailed] = useState(false);
  // A key that is still here after this tab's sign-out is said first: signing in by itself would take the notice away.
  const failed = signInFailed() || autoFailed;
  // Said once, it stays: "Try again" in the notice removes the key and signs nobody in.
  const said = useRef(false);
  said.current ||= Boolean(signedOut) || (Boolean(notice) && !failed);
  const out = said.current;
  const stopped = out || failed;
  const [busy, setBusy] = useState(false);
  const [retryFailed, setRetryFailed] = useState(false);
  const launched = useRef(false);
  const returnTo = signInFailed() ? lastSignInPath() : currentSignInPath();
  useEffect(() => {
    if (stopped || launched.current) return;
    launched.current = true;
    rememberSignInPath(returnTo);
    void beginKeyringSignIn(returnTo, hostedStart, true).catch(() => { setRetryFailed(true); setAutoFailed(true); });
  }, [returnTo, stopped]);
  async function retry() {
    setBusy(true);
    setRetryFailed(false);
    forgetSignedOut();
    try {
      rememberSignInPath(returnTo);
      await beginKeyringSignIn(returnTo, hostedStart);
    } catch {
      setRetryFailed(true);
      setBusy(false);
    }
  }
  if (!stopped) return profile !== "ky" ? <LoginLoader /> : <main className="center">Opening {names.account}…</main>;
  return (
    <AuthScreen tagline={`Sign in with your ${names.account}.`}>
      {notice}
      <div className="ky-auth-card">
        <p role={out && !retryFailed ? "status" : "alert"}>{out && !retryFailed ? `You ${signedOut === "ended" ? "were signed" : "signed"} out of ${names.notes}.` : signInFailure(`${names.notes} couldn’t complete sign-in.`)}</p>
        <button type="button" className="ky-auth-submit" disabled={busy} onClick={() => void retry()}>
          {out && !retryFailed ? "Sign in" : "Try again"}
        </button>
      </div>
    </AuthScreen>
  );
}

function Login({
  signedOut,
  onLogin,
  sessionUser,
  onClearSession,
  onForgetDevice,
  notice,
}: {
  signedOut: boolean | "ended";
  onLogin: (auth: AuthState) => void;
  sessionUser?: Session["user"] | null;
  onClearSession?: () => void;
  onForgetDevice?: (username: string) => void;
  notice?: React.ReactNode;
}) {
  const [mode, setMode] = useState<"loading" | "error" | "setup" | "hosted" | "email" | "manual-sso" | "password">("loading");
  const [step, setStep] = useState<{ kind: "email" } | { kind: "sso"; email: string } | { kind: "password" }>(() => signInFailed() ? { kind: "password" } : { kind: "email" });
  const [email, setEmail] = useState("");
  const [username, setUsername] = useState(() => sessionUser?.username ?? "");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [adminName, setAdminName] = useState("admin");
  const [everydayName, setEverydayName] = useState("");
  const [everydayPassword, setEverydayPassword] = useState("");
  const [everydayConfirm, setEverydayConfirm] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [setupToken, setSetupToken] = useState("");

  useEffect(() => {
    void ssoConfig().then(async (cfg) => {
      if (cfg.hosted) {
        setMode("hosted");
        return;
      }
      const setup = await checkSetup().catch(() => undefined);
      setMode(setup?.setupRequired ? "setup" : cfg.enabled && cfg.issuerUrl ? (cfg.domainRouting ? "email" : "manual-sso") : "password");
    }).catch(() => setMode("error"));
  }, []);

  useEffect(() => {
    if (sessionUser?.username) {
      setUsername(sessionUser.username);
    }
  }, [sessionUser]);

  async function submitSetup(event: React.FormEvent) {
    event.preventDefault();
    const problem = setupProblem({ admin: adminName, adminPassword: password, adminConfirm: confirmPassword, everyday: everydayName, everydayPassword, everydayConfirm });
    if (problem) {
      setError(problem);
      return;
    }
    setError("");
    setBusy(true);
    try {
      // Each password stays in this browser; the server sees only each account's authSecret.
      const account = async (name: string, secret: string): Promise<SetupAccount> => {
        const loginSalt = randomLoginSalt();
        return { username: name.trim(), authSecret: (await deriveLoginKeys(secret, loginSalt, 600000)).authSecret, loginSalt, iterations: 600000 };
      };
      const result = await setupInit(await account(adminName, password), await account(everydayName, everydayPassword), setupToken);
      onLogin({ username: adminName.trim(), authSecret: "", user: result.user });
    } catch (error) {
      setError(error instanceof Error ? error.message : "Setup failed");
    } finally {
      setBusy(false);
    }
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      const activeName = username.trim() || sessionUser?.username || "";
      const params = await loginParams(activeName);
      const derived = await deriveLoginKeys(password, params.loginSalt, params.iterations, loginFloor(activeName));
      const authSecret = derived.authSecret;
      // A password the server refuses never lets anyone in.
      const result = await login(activeName, authSecret);
      if (params.iterations >= LOGIN_ITERATIONS) pinLogin(activeName);
      const { keys, identity } = params.iterations < LOGIN_ITERATIONS && !result.passwordChangeRequired
        ? await upgradeOlderLogin(activeName, result.user.id, password, derived, result.identity)
        : { keys: derived, identity: result.identity };
      const everyday = result.user.accountKind === "user";
      // Only an everyday account on its own password keeps a vault record, after the server accepted the password.
      if (everyday && !result.passwordChangeRequired) {
        await rememberAfter(async () => result, activeName);
        await settleIdentity(activeName, result.user.id, keys, identity);
      }
      onLogin({ username: activeName, authSecret: everyday ? keys.authSecret : "", user: result.user, passwordChangeRequired: result.passwordChangeRequired });
      setPassword("");
    } catch (error) {
      setError(error instanceof Error ? error.message : "Unable to sign in");
    } finally {
      setBusy(false);
    }
  }

  async function submitEmail(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const entered = email.trim();
      const route = await signInRoute(entered);
      setStep(route.kind === "sso" ? { kind: "sso", email: entered } : { kind: "password" });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn’t check how to sign in.");
    } finally {
      setBusy(false);
    }
  }

  if (mode === "loading") return profile !== "ky" ? <LoginLoader /> : <main className="center">Loading {names.notes}…</main>;
  if (mode === "hosted") return <HostedSignIn signedOut={signedOut} notice={notice} />;
  if (mode === "error") {
    return (
      <AuthScreen tagline={`Sign in to ${names.notes}.`}>
        <div className="ky-auth-card">
          <p role="alert">{names.notes} couldn’t complete sign-in.</p>
          <button type="button" className="ky-auth-submit" onClick={() => location.reload()}>Try again</button>
        </div>
      </AuthScreen>
    );
  }
  if (mode === "email" && !sessionUser && step.kind !== "password") {
    return (
      <AuthScreen tagline="Private notes on your own server.">
        {notice}
        {step.kind === "email" ? (
          <form className="ky-auth-card" onSubmit={submitEmail}>
            <div className="ky-auth-field">
              <label htmlFor="login-email">Email address</label>
              <input id="login-email" type="email" autoComplete="email" autoCapitalize="none" spellCheck={false} autoFocus value={email} onChange={(event) => setEmail(event.target.value)} maxLength={254} required />
            </div>
            {error && <p className="error" role="alert">{error}</p>}
            <button className="ky-auth-submit" disabled={busy}>{busy ? "Checking…" : "Continue"}</button>
          </form>
        ) : (
          <div className="ky-auth-card">
            <p>This email domain uses single sign-on.</p>
            <button type="button" className="ky-auth-submit" autoFocus onClick={() => startSignIn({ returnTo: currentSignInPath(), email: step.email })}>Continue to single sign-on</button>
            <button type="button" className="ky-auth-link" onClick={() => setStep({ kind: "password" })}>Use a password instead</button>
          </div>
        )}
      </AuthScreen>
    );
  }
  if (mode === "setup") {
    return (
      <AuthScreen tagline="Private notes on your own server." help="Each password stays in this browser. It derives that account's sign-in verifier and is never sent to or stored on the server.">
        <form className="ky-auth-card setup-form" onSubmit={submitSetup}>
          <h2>Set up {names.notes}</h2>
          <p className="setup-lede">Create two accounts: one to run the server and one to write notes with.</p>
          <label>
            Setup token
            <input autoComplete="off" spellCheck={false} value={setupToken} onChange={(event) => setSetupToken(event.target.value)} required />
          </label>
          <p className="setup-hint">Proves you run this server. Find it in the server's startup log (<code>docker compose logs kynotes-server</code>) or in <code>secrets/setup.token</code> in its data volume.</p>
          <fieldset>
            <legend>Administrator login</legend>
            <p className="setup-hint">Manages users, teams, sign-on and backups. It cannot open notes.</p>
            <label>
              Administrator username
              <input autoComplete="username" value={adminName} onChange={(event) => setAdminName(event.target.value)} required />
            </label>
            <label>
              Administrator password
              <input type="password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} required />
            </label>
            <label>
              Confirm administrator password
              <input type="password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} required />
            </label>
          </fieldset>
          <fieldset>
            <legend>Everyday login</legend>
            <p className="setup-hint">The account you write notes with.</p>
            <label>
              Everyday username
              <input autoComplete="off" value={everydayName} onChange={(event) => setEverydayName(event.target.value)} required />
            </label>
            <label>
              Everyday password
              <input type="password" autoComplete="new-password" value={everydayPassword} onChange={(event) => setEverydayPassword(event.target.value)} required />
            </label>
            <label>
              Confirm everyday password
              <input type="password" autoComplete="new-password" value={everydayConfirm} onChange={(event) => setEverydayConfirm(event.target.value)} required />
            </label>
          </fieldset>
          {error && <p className="error" role="alert">{error}</p>}
          <button className="ky-auth-submit" disabled={busy}>{busy ? "Initializing…" : `Initialize ${names.notes}`}</button>
        </form>
      </AuthScreen>
    );
  }
  return (
    <AuthScreen tagline="Private notes on your own server." help="Your notes are encrypted in this browser before they leave it, and your password never leaves it.">
      {notice}
      <div className="ky-auth-card">
        {sessionUser && (
          <p className="auth-session" role="status">
            Signed in as <strong>{sessionUser.username || sessionUser.id}</strong>. Enter your password to keep using {names.notes} in this browser.
            {onClearSession && <button type="button" className="ky-auth-link" onClick={onClearSession}>Sign out</button>}
          </p>
        )}
        <form onSubmit={submit}>
          {!sessionUser && (
            <div className="ky-auth-field">
              <label htmlFor="login-username">Username</label>
              <input id="login-username" autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus value={username} onChange={(event) => setUsername(event.target.value)} required />
            </div>
          )}
          <div className="ky-auth-field">
            <label htmlFor="login-password">Password</label>
            <input id="login-password" type="password" autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} required autoFocus={!!sessionUser} />
          </div>
          {error && <p className="error" role="alert">{error}</p>}
          {/* No browser check runs here: the empty line keeps the card's rhythm. */}
          <p className="ky-auth-check" />
          <button className="ky-auth-submit" disabled={busy}><NavIcon name="signin" />{busy ? "Signing in…" : "Sign in"}</button>
        </form>
        {!sessionUser && (mode === "manual-sso" || mode === "email") && (
          <>
            {signInFailed() && <p role="alert">{signInFailure(`${names.notes} couldn’t complete single sign-on.`)}</p>}
            <button type="button" className="ky-auth-link" onClick={() => startSignIn({ returnTo: signInFailed() ? lastSignInPath() : currentSignInPath() })}>Sign in with single sign-on</button>
          </>
        )}
        {!sessionUser && mode === "email" && (
          <button type="button" className="ky-auth-link" onClick={() => { setPassword(""); setError(""); setStep({ kind: "email" }); }}>Use a different email address</button>
        )}
      </div>
    </AuthScreen>
  );
}

/** The suite sign-in frame (ky-ui shell): theme picker, mark, name, one card and the help line. */
function AuthScreen({ tagline, help, children }: { tagline: string; help?: string; children: React.ReactNode }) {
  return (
    <main className="ky-auth">
      <div className="ky-auth-theme"><ThemeSwitcher /></div>
      <div className="ky-auth-body">
        <div className="ky-auth-brand">
          <AppMark size={56} />
          <h1>{names.notes}</h1>
          <p>{tagline}</p>
        </div>
        {children}
        {help && <p className="ky-auth-help">{help}</p>}
      </div>
      <LegalFooter />
    </main>
  );
}

function Workspace({
  auth,
  onLogout,
  onForgetDevice,
  onAuthSecret,
}: {
  auth: AuthState;
  onLogout: () => void;
  onForgetDevice?: () => void;
  /** A password change: the vault keeps the new auth secret. */
  onAuthSecret: (authSecret: string) => void;
}) {
  const [items, setItems] = useState<Container[]>([]);
  const [showNotebookNavigation, setShowNotebookNavigation] = useState(false);
  // Phones show the page list or the open page; the list's back target is the page.
  const [phoneList, setPhoneList] = useState(false);
  const focusTitleNext = useRef(false);
  const pageTitleRef = useRef<HTMLInputElement>(null);
  const phone = usePhone();
  const [notebookNames, setNotebookNames] = useState<Record<string, string>>({});
  const [selected, setSelected] = useState<Container | null>(null);
  const [notes, setNotes] = useState<Note[]>([]);
  const notesRef = useRef<Note[]>([]);
  notesRef.current = notes;
  // Chained writes read notesRef before React renders, so they patch it directly.
  const patchNotes = (update: (value: Note[]) => Note[]) => {
    notesRef.current = update(notesRef.current);
    setNotes((value) => update(value));
  };
  const [sections, setSections] = useState<Section[]>([]);
  const sectionsRef = useRef<Section[]>([]);
  // Writes read sectionsRef synchronously, so every change goes through here.
  const patchSections = (update: (value: Section[]) => Section[]) => {
    sectionsRef.current = update(sectionsRef.current);
    setSections(sectionsRef.current);
  };
  const [groups, setGroups] = useState<Group[]>([]);
  const groupsRef = useRef<Group[]>([]);
  const patchGroups = (update: (value: Group[]) => Group[]) => {
    groupsRef.current = update(groupsRef.current);
    setGroups(groupsRef.current);
  };
  const parents = useMemo(() => groupParents(groups), [groups]);
  const [sectionID, setSectionID] = useState<string>(QUICK_NOTES);
  // The group whose tabs are shown; undefined is the notebook root.
  const [groupID, setGroupID] = useState<string | undefined>(undefined);
  const showSection = (id: string) => {
    setSectionID(id);
    setGroupID(groupOfSection(id, sectionsRef.current, groupParents(groupsRef.current)));
  };
  const [queueEntries, setQueueEntries] = useState<QueueEntry[]>([]);
  const [reminderPrefs, setReminderPrefs] = useState<ReminderPrefs>(() => readReminderPrefs(auth.user.id));
  // The last work-queue load read every personal notebook, every object included.
  const [queueComplete, setQueueComplete] = useState(false);
  const [selectedNote, setSelectedNote] = useState<Note | null>(null);
  useEffect(() => {
    if (selectedNote && phone) {
      setShowNotebookNavigation(false);
      // Focus follows a phone page choice; opening a deep link leaves focus alone.
      if (focusTitleNext.current) {
        focusTitleNext.current = false;
        setPhoneList(false);
        // The page replaces the list; focus after it has rendered.
        const frame = requestAnimationFrame(() => pageTitleRef.current?.focus());
        return () => cancelAnimationFrame(frame);
      }
    }
  }, [selectedNote?.id]);
  const [commentsForNote, setCommentsForNote] = useState<PlainComment[]>([]);
  const [attachmentsForNote, setAttachmentsForNote] = useState<PlainAttachment[]>([]);
  // The open page's attachments for resolveFileUrl. BlockNote asks once per image, on opening before
  // the list has arrived and straight after an inline upload, before React re-renders.
  const pageAttachments = useRef(attachmentList(""));
  // The page's comment and attachment panels open when they hold something and fold away when empty.
  const [commentsOpen, setCommentsOpen] = useState(false);
  const [recoveryDismissed, setRecoveryDismissed] = useState(auth.hosted === true); // a keyring/1 key needs no code
  const [attachmentsOpen, setAttachmentsOpen] = useState(false);
  const hasComments = commentsForNote.length > 0;
  const hasAttachments = attachmentsForNote.length > 0;
  useEffect(() => setCommentsOpen(hasComments), [selectedNote?.id, hasComments]);
  useEffect(() => setAttachmentsOpen(hasAttachments), [selectedNote?.id, hasAttachments]);
  const [attachmentSources, setAttachmentSources] = useState<Record<string, string>>({});
  // Object URLs resolveFileUrl made for the open page's editor, revoked when the page closes.
  const resolvedURLs = useRef<string[]>([]);
  const [uploadProgress, setUploadProgress] = useState<Record<string, { name: string; uploaded: number; total: number; failed?: "waiting" | "refused" }>>({});
  const cancelledUploads = useRef(new Set<string>());
  /** Uploads this tab is sending now, and those the server refused, which wait for Retry. */
  const sendingUploads = useRef(new Set<string>());
  const refusedUploads = useRef(new Set<string>());
  const [commentText, setCommentText] = useState("");
  const [commentSection, setCommentSection] = useState("");
  // A draft comment belongs to its page: opening another page must not carry it there.
  useEffect(() => { setCommentText(""); setCommentSection(""); }, [selectedNote?.id]);
  const [conflicted, setConflicted] = useState<Set<string>>(new Set());
  // A confirmed rejection stops that exact entry even when its local marker fails.
  // Newer bytes for the same page must still reach the server before recovery.
  const heldConflicts = useRef(new Map<string, PendingSave>());
  const [lastSavedAt, setLastSavedAt] = useState("");
  const [syncStatus, setSyncStatus] = useState<"saved" | "local" | "syncing" | "attention">("saved");
  const draining = useRef(false);
  const drainingUploads = useRef(false);
  // Live saves, structure writes and the queue drain run one at a time, so no two send the same base version.
  const saveChain = useRef(Promise.resolve());
  const syncChannel = useRef<BroadcastChannel | null>(null);
  const selectedNoteRef = useRef<Note | null>(null);
  const selectedRef = useRef<Container | null>(null);
  selectedRef.current = selected;
  selectedNoteRef.current = selectedNote;
  const [notificationCount, setNotificationCount] = useState(0);
  const [membersForTeam, setMembersForTeam] = useState<Member[]>([]);
  // This user's role in the open notebook, as its loaded member list says; undefined until known.
  const [openRole, setOpenRole] = useState("unknown");
  const openRoleRef = useRef(openRole);
  openRoleRef.current = openRole;
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  // Leave sites read dirtiness synchronously; a closure's `dirty` lags a save that just finished.
  const dirtyRef = useRef(false);
  const markDirty = (value: boolean) => { dirtyRef.current = value; setDirty(value); };
  // Set once this workspace is closed. From the start of a sign-out on, no key pass asks, keeps, raises or
  // sends anything more: what it kept would outlive the wipe. First of the effects, so StrictMode's second mount clears it before the others run.
  const closed = useRef(false);
  useEffect(() => { closed.current = false; return () => { closed.current = true; }; }, []);
  const over = () => closed.current || pageSessionLeaving();
  /** raiseFloorIn for key passes. */
  const raiseHere = (containerID: string, floor: KeyFloor, saved = true): KeyFloor => over() ? floor : raiseFloorIn(containerID, floor, saved);
  const ringsRef = useRef<Record<string, Keyring>>({});
  const [rings, setRings] = useState(ringsRef.current);
  const putRing = (containerID: string, ring: Keyring) => { ringsRef.current = { ...ringsRef.current, [containerID]: ring }; setRings(ringsRef.current); };
  const noKeys: Keyring = new Map();
  // The sharing state this device's accepted keys prove per container (provenFloor of its KeyState). Every key choice below goes through it, so a server cannot roll a keyed notebook back to
  // unkeyed or an older generation. A team container whose floor is not loaded gets no key.
  // The tab-wide store (floors.ts): subscribed for re-rendering, read by floorFor at decision time.
  useFloors();
  // Add-only: a pass that raised the floor and then failed never leaves memory below storage.
  // A thin lookup for every container, personal ones included: kind and teamId are server claims.
  const floorFor = (container: Pick<Container, "id">): KeyFloor | undefined => floorOf(container.id);
  /** Loads this device's floor for a container before its first use (normally empty for a new one). */
  async function ensureFloor(container: Pick<Container, "id">): Promise<KeyFloor> {
    const known = floorFor(container);
    if (known) return known;
    const loaded = await pinStore.loadKeyState(container.id);
    return raiseHere(container.id, provenFloor(loaded));
  }
  /** Keys a server row may be read with: its own generation's container key, never a default. */
  const readKeysFor = (container: Container, generation: number | undefined) => {
    const floor = floorFor(container);
    return floor ? readKeys(container, ringsRef.current[container.id] ?? noKeys, generation, floor) : [];
  };
  /** Keys for a copy this browser stored itself (cache, queue): as readKeysFor, plus the waiting key for a waiting edit. A notebook no longer listed has no container key here. */
  const ownCopyKeysFor = (container: Container | undefined, generation: number | undefined): KeyRef[] => {
    const floor = container && floorFor(container);
    if (container && !floor) return [];
    return ownCopyKeys(container ?? { sharedGeneration: 0 }, (container && ringsRef.current[container.id]) ?? noKeys, generation, floor ?? NO_FLOOR, waitingRef.current);
  };
  const writeKeyFor = (container: ReportedContainer) => {
    const floor = floorFor(container);
    return floor && keysAllowed(container, floor) ? writeKey(container, ringsRef.current[container.id] ?? noKeys, floor) : undefined;
  };
  // The outbound gate (outbound.ts) re-checks every ciphertext upload against this at send time.
  useEffect(() => setWriteKeySource({ writeKey: writeKeyFor, stored: pinStore.loadKeyState }), []);
  // What other tabs say about this account's keys is stored here too (floors.ts).
  useEffect(() => setFloorKeeper({ userID: auth.user.id, save: pinStore.saveKeyState }), []);
  // Notebooks whose migration marker (a v2 name carrying objects: 2) this device has seen, pinned in
  // its KeyState: their v1 objects, v1 names and unpinned v1 children are refused from then on.
  const migrated = useRef(new Set<string>());
  async function noteMigrated(containerID: string) {
    migrated.current.add(containerID);
    await pinStore.saveKeyState(containerID, { mark: 0, digests: {}, objects: 2 }).catch(() => false);
  }
  /** The listed name, opened (v1 too: callers refuse it after the marker); a marker found is pinned. */
  async function openMeta(container: Container) {
    // Container meta has no row generation: it is sealed with the current one.
    const meta = await openFirst(readKeysFor(container, container.keyGeneration), (key) => decryptContainerMeta(key, container.id, fromBase64(container.metaCiphertext), true));
    if (meta.objects === 2) await noteMigrated(container.id);
    return meta;
  }
  /** null after the marker for a name without it (v1 or an older v2 copy): a rollback, refused. */
  async function listedName(container: Container): Promise<string | null> {
    const meta = await openMeta(container);
    return migrated.current.has(container.id) && meta.objects !== 2 ? null : meta.name;
  }
  /** legacyChildOpens for a child of pageID as this tab holds the page. */
  const v1ChildOpens = (containerID: string, pageID: string, childID: string, ciphertext: Uint8Array) =>
    legacyChildOpens(notesRef.current.find((note) => note.id === pageID), migrated.current.has(containerID), childID, ciphertext);
  /** The file itself, downloaded and opened: only the one its metadata names. */
  async function attachmentBytes(container: Container, attachment: PlainAttachment): Promise<Uint8Array> {
    const encrypted = await downloadAttachment(attachment.id);
    await checkAttachment(attachment, encrypted);
    const v1 = await v1ChildOpens(container.id, attachment.page, attachment.id, encrypted);
    return openFirst(readKeysFor(container, attachment.keyGeneration), (key) => decryptAttachment(key, container.id, attachment.page, encrypted, v1));
  }
  /**
   * Local copies: the write key, or the identity's waiting seal at generation 0 that only this device sends
   * later. Never the login key: with no identity held here, there is no local copy (undefined).
   */
  const localKeyFor = (container: Container) => writeKeyFor(container) ?? (waitingRef.current && { key: waitingRef.current, generation: WAITING_GENERATION });
  /** The server reported an older sharing state than this device has seen: writes are paused. */
  const rolledBack = (container: Container) => { const floor = floorFor(container); return Boolean(floor && !keysAllowed(container, floor)); };
  /** Takes a container's new generations into the open notebook without dropping its other fields. */
  const adoptGenerations = (next: Container) => setSelected((value) => (value?.id === next.id ? { ...value, keyGeneration: next.keyGeneration, sharedGeneration: next.sharedGeneration } : value));
  // Read-only until this generation's key reaches this browser.
  // putRing and the floor store re-render this component, so this is recomputed when either changes.
  const keyWait = Boolean(selected && !writeKeyFor(selected));
  // Viewers and commenters read pages; the server refuses their page writes.
  // Until the load says otherwise the role is unknown, which is read-only too. Nobody writes in an export-only session.
  const writer = (role: string) => !auth.exportOnly && (role === "owner" || role === "admin" || role === "editor");
  const viewOnly = !writer(openRole);
  /** Whether this user is an owner or admin of the container, from its loaded member list (keyNotices.ts). */
  // Member management and team notebooks: the server's member list says whether this user is a steward of the open team (M1).
  const teamSteward = !auth.exportOnly && stewardOf(membersForTeam, auth.user.id) === true;
  // How much of the open notebook its last load could not read for want of a key.
  const [unread, setUnread] = useState(0);
  /** Read-only for want of keys, and not readable either: none are here, or not the ones its pages were sealed with. */
  const locked = (container: Container) => keysToCome(container.sharedGeneration, stewardHere(container)) && !writeKeyFor(container) && (unread > 0 || !ringsRef.current[container.id]?.size);
  /** The same for every notebook whose members this page has read, open or not. */
  const stewardIn = useRef<Record<string, boolean | undefined>>({});
  const stewardHere = (container: Container) => stewardOf(keyMembers?.containerID === container.id ? keyMembers.members : undefined, auth.user.id);
  const rollback = Boolean(selected && rolledBack(selected));
  /** keyWait at run time, for handlers: true (and says why) when nothing may change in the open notebook. */
  const readOnlyForKeys = () => {
    const open = selectedRef.current;
    if (!open || writeKeyFor(open)) return false;
    setError(rolledBack(open) ? ROLLBACK : WAITING);
    return true;
  };
  /** readOnlyForKeys, and true (saying why) when this user's role cannot change pages or sections here. */
  const readOnly = () => {
    if (readOnlyForKeys()) return true;
    if (!selectedRef.current || writer(openRoleRef.current)) return false;
    setError(auth.exportOnly ? exportOnlyText(auth.organizationStatus) : openRoleRef.current === "unknown" ? ROLE_UNKNOWN : VIEW_ONLY);
    return true;
  };
  const [keyNotice, setKeyNotice] = useState("");
  // The last key pass stopped at a colleague's key that this person has yet to compare.
  const [keyUnverified, setKeyUnverified] = useState(false);
  // The open notebook's members wait for keys this SSO steward did not share on its own (KySync.deferred).
  const [keyDeferred, setKeyDeferred] = useState(false);
  // Who waits for this steward in which notebook, so that it is seen whichever one is open.
  const [sharesDue, setSharesDue] = useState<Array<{ containerID: string; people: MemberKey[] }>>([]);
  /** Those waiting whose key this person said no to: they are offered for comparison again, never as an ordinary "Share keys". */
  const declinedBy = (result: KeySync) => result.deferred ? result.toCompare.filter((change) => declined(change, result.container.id)).map((change) => change.member) : [];
  const shareDue = (id: string, result: KeySync) =>
    !auth.exportOnly && result.deferred && result.waiting.length && !declinedBy(result).length ? [{ containerID: id, people: result.waiting }] : [];
  // The open notebook, once the server said it is gone or no longer this person's; a key pass that works says otherwise.
  const [goneNotebook, setGoneNotebook] = useState("");
  /** The notebook is gone, or no longer this person's: nobody waits for keys there, nor for it. */
  function dropWaiting(containerID: string) {
    setSharesDue((value) => value.filter((due) => due.containerID !== containerID));
    expecting.current.delete(containerID);
    if (selectedRef.current?.id !== containerID) return;
    setGoneNotebook(containerID);
    setKeyDeferred(false);
    setKeyUnverified(false);
    setKeyNotice("");
  }
  const notebookGone = (containerID: string) => (error: unknown): never => {
    if (error instanceof APIRequestError && error.status === 404) dropWaiting(containerID);
    throw error;
  };
  /** The login secret this tab asked for (keyAPI.stepUp), shared by every caller; dropped when cancelled or refused. */
  const asked = useRef<Promise<string> | undefined>(undefined);
  // The open notebook's members as its last key pass saw them, and what each holds (informational only).
  const [keyMembers, setKeyMembers] = useState<{ containerID: string; members: MemberKey[]; status: Record<string, MemberKeyStatus>; waiting: MemberKey[] } | undefined>(undefined);
  /** The compare button also shares: this browser holds keys that people named beside it wait for. */
  const compareShares = Boolean(selected && keyMembers?.containerID === selected.id && keyMembers.waiting.length);
  // A key pass also sees who joined, left or became owner since the notebook was opened, this person included.
  useEffect(() => {
    const open = selectedRef.current;
    if (!keyMembers || !open || open.id !== keyMembers.containerID) return;
    if (open.kind === "team") setMembersForTeam(keyMembers.members);
    const own = keyMembers.members.find((member) => member.userId === auth.user.id)?.role;
    // While the notebook still loads, the load itself says when the role is known.
    if (own && (open.kind === "team" || open.teamId) && openRoleRef.current !== "unknown") setOpenRole(own);
  }, [keyMembers]);
  // Usernames seen in key passes this session, for Settings' colleague keys.
  const colleagueNames = useRef<Record<string, string>>({});
  const [invitation, setInvitation] = useState(() => pendingInvite(sessionStore()));
  const namesRef = useRef(notebookNames);
  namesRef.current = notebookNames;
  // Changed colleague keys declined this session, by member and exact key: not asked again.
  const declinedKeys = useRef(new Set<string>());
  // Colleagues first pinned while the notebook was not open; announced when it opens.
  const unannounced = useRef<Record<string, MemberKey[]>>({});
  const identityRef = useRef<HeldIdentity | undefined>(undefined);
  // Seals edits waiting for a key (N3): set with the identity copy, so a password change never strands them.
  const waitingRef = useRef<KeyRef | undefined>(undefined);
  // Mirrors waitingRef for rendering, so Unsent edits re-checks once the identity loads.
  const [waitingHeld, setWaitingHeld] = useState(false);
  // The account's identity as the server lists it: recoverable() gates a notebook's first key, and Settings
  // shows the code state. null: checked, none (M5: key passes do not refetch; refreshIdentity re-checks
  // after an identity is created, restored or linked). undefined: not checked yet.
  const liveRef = useRef<PublicIdentity | null | undefined>(undefined);
  const [live, setLive] = useState<PublicIdentity | null>();
  // Settings opens the recovery code card right after an SSO key set-up.
  const [recoveryPrompt, setRecoveryPrompt] = useState(false);
  /** The vault copy, used only while the server lists it as this account's identity (or cannot be reached). */
  async function heldIdentity() {
    if (!identityRef.current) {
      const local = await getIdentityKey(auth.username, auth.user.id).catch(() => undefined);
      const live = local ? await myIdentity().catch(() => "unreachable" as const) : undefined;
      identityRef.current = currentCopy(local, live);
      waitingRef.current = identityRef.current && waitingKey(identityRef.current);
      setWaitingHeld(Boolean(waitingRef.current));
    }
    return identityRef.current;
  }
  // What this browser can do about the account's identity; "unknown" until checked.
  const [identityState, setIdentityState] = useState<IdentityStatus | "unknown">("unknown");
  // A reset from this browser committed but its answer never arrived: explained, nothing deleted (M4).
  const [resetUnfinished, setResetUnfinished] = useState(false);
  async function refreshIdentity() {
    identityRef.current = undefined;
    const [local, live, sent] = await Promise.all([loadIdentityRecord(auth.username, auth.user.id).catch(() => undefined), myIdentity(), resetSentKey(auth.username, auth.user.id)]);
    liveRef.current = live ?? null;
    setLive(live ?? null);
    setIdentityState(identityStatus(local, live));
    setResetUnfinished(unfinishedReset(local, live, sent));
    await heldIdentity();
  }
  /** After a reset here: edits waiting under the replaced key are never sent, and stay exportable when this browser held it (M5). */
  async function retireWaitingEdits(next: HeldIdentity) {
    const old = waitingRef.current;
    const fresh = waitingKey(next);
    await retireWaiting((await pendingSaves()).filter((item) => item.owner === auth.user.id), auth.user.id, async (item) => {
      const payload = old && (await decryptObject(old, item.containerID, item.id, item.payload, true));
      return payload ? encryptNote(fresh, item.containerID, item.id, payload) : undefined;
    }, replaceQueuedSave);
  }
  useEffect(() => { void refreshIdentity().catch(() => undefined); void heldIdentity().catch(() => undefined); }, []);
  /**
   * A created, restored, linked or reset identity: the notebook list and the open notebook are read
   * again, so names and items that could not be decrypted without it appear without a reload.
   */
  const afterIdentityChange = () => {
    setRecoveryPrompt(false);
    // The open notebook's "could not be read" notice is shown again if it still applies.
    setError("");
    void refreshIdentity().then(() => loadContainers(), () => undefined);
  };
  // A refused SSO key set-up or key share (an open KySignOn confirmation can be cancelled from it).
  const [identityRefusal, setIdentityRefusal] = useState<LinkRefusal>();
  const identityStore: IdentityStore = { load: () => loadIdentityRecord(auth.username, auth.user.id), save: (identity, expected) => storeIdentityKey(auth.username, auth.user.id, identity, expected), noteReset: (publicKey) => noteResetSent(auth.username, auth.user.id, publicKey) };
  /** A single sign-on account's key: created (or an orphan replaced) only on the user's click, confirmed with KySignOn. */
  async function setUpSSOIdentity(replace: boolean) {
    if (replace && !confirm("Replace this browser's encryption key with a new one? Team owners must share their notebooks' keys with you again, and colleagues are asked to trust your new key.")) return;
    setIdentityRefusal(undefined);
    try {
      const settled = await settleSSOIdentity({ myIdentity, putDeviceOnlyIdentity }, identityStore, replace);
      // The first browser shows the recovery code right away (§8 item 1).
      if (settled.kind === "held") { setRecoveryPrompt(true); openSettings("account"); }
      if (settled.kind === "unsaved") setIdentityRefusal({ message: "This browser cannot keep an encryption key (site storage is blocked or unavailable), so none was created." });
      await refreshIdentity();
    } catch (err) {
      setIdentityRefusal(linkRefusal(err, "set up an encryption key"));
    }
  }
  async function currentContainer(id: string): Promise<Container> {
    const listed = await listContainers(floorSink);
    setSharesDue((value) => value.every((due) => listed.some((entry) => entry.id === due.containerID)) ? value : value.filter((due) => listed.some((entry) => entry.id === due.containerID)));
    const found = listed.find((entry) => entry.id === id);
    if (!found) throw new APIRequestError("Notebook not found", { error: { code: "not_found" } }, 404);
    return found;
  }
  const keyAPI: KeyAPI = whileThere<KeyAPI>({
    container: currentContainer,
    envelopes: containerEnvelopes,
    members,
    userIdentity,
    // SSO sessions confirm each protected request with KySignOn (actionFetch); there is no session-wide step-up.
    // A reopened password session holds no login secret (the vault keeps none): every caller in this
    // tab shares one prompt, and its answer stays in memory only. A cancelled prompt asks again next time.
    stepUp: auth.sso ? async () => {} : async () => {
      if (auth.authSecret) return void (await stepUp(auth.authSecret));
      asked.current ??= stepUpAsking(auth.username).then((secret) => { onAuthSecret(secret); return secret; });
      try { await stepUp(await asked.current); } catch (error) { asked.current = undefined; throw error; }
    },
    wrap: (container, envelopes) => sendEnvelopes(container, envelopes, over),
    rotate: (container, envelopes) => sendNextKey(container, envelopes, over),
    // The server refuses it to an export-only sign-in; the keys are open all the same.
    noteSenders: async (containerID, notes) => { if (!auth.exportOnly) await putSenderNotes(containerID, notes); },
  }, over);
  // Reads are not caught: empty pins or key memory would make a swapped key look first-seen.
  const pinStore: PinStore = whileThere<PinStore>({
    load: () => getPins(auth.username, auth.user.id),
    addFresh: (pins) => storePins(auth.username, auth.user.id, pins),
    confirm: (confirmation, expected) => storeConfirmedPin(auth.username, auth.user.id, confirmation, expected),
    loadKeyState: (containerID) => getKeyState(auth.username, auth.user.id, containerID),
    saveKeyState: (containerID, state) => storeKeyState(auth.username, auth.user.id, containerID, state),
    keepPass: (containerID, state, from, pins) => storeKeyPass(auth.username, auth.user.id, containerID, state, from, pins),
  }, over);
  // Hosted (owner D8): keys move only with colleagues whose fingerprint this user compared. ponytail:
  // confirmed pins only; the D7 key-transparency proof plugs in here as a second KeyVerifier.
  const verify = auth.user.tenancy === "multi" ? confirmedPins(() => getVerified(auth.username, auth.user.id)) : undefined;
  // Every server container read passes the observer (observe.ts), which loads the tab-wide floors.
  const floorSink: FloorSink = { load: pinStore.loadKeyState, save: pinStore.saveKeyState };
  const fingerprintOf = (publicKey: string) => fingerprint(publicKey).catch(() => "unreadable key");
  // Pins are per user, so a decline covers every notebook; a different new key asks again.
  const declineID = (change: PinChange) => `${change.member.userId}:${change.member.identity?.publicKey ?? ""}`;
  /** A no to somebody as a key holder is for that notebook alone. */
  const holderID = (change: PinChange, containerID: string) => `${declineID(change)}:${containerID}`;
  const declined = (change: PinChange, containerID: string) =>
    (change.holder && declinedKeys.current.has(holderID(change, containerID))) || (!change.keyKnown && declinedKeys.current.has(declineID(change)));
  /**
   * The only path to a pin replacement: an explicit yes in a dialog that shows the fingerprints and names the
   * notebook. left: the person opened another notebook or signed out meanwhile, so nothing is asked any more.
   * again: they clicked to compare, so a key declined before is asked about once more.
   */
  function confirmChangedKeys(containerID: string, left: () => boolean = over, again = false) {
    return async (changes: PinChange[]) => {
      if (left() || (!again && changes.some((change) => declined(change, containerID)))) return false;
      const notebook = `“${shortName(namesRef.current[containerID] ?? "", `Notebook ${containerID.slice(4, 10)}`)}”`;
      for (const change of changes.filter((entry) => entry.holder)) {
        if (left()) return false;
        if (confirm(newHolderQuestion(change.member, notebook))) continue;
        declinedKeys.current.add(holderID(change, containerID));
        return false;
      }
      const keys = changes.filter((change) => !change.keyKnown);
      if (!keys.length) return !left();
      // Hosted: a key this browser never verified is checked before any key is exchanged with it (owner D8).
      const unseen = keys.filter((change) => change.pinned === undefined || sameKey(change.pinned, change.member.identity!.publicKey));
      if (unseen.length) {
        const prints = await Promise.all(unseen.map(async (change) => `${displayName(change.member.username, change.member.userId)}: ${await fingerprintOf(change.member.identity!.publicKey)}`));
        if (left()) return false;
        const verified = confirm(`Notebook ${notebook}\n\n${VERIFY_KEYS}\n\n${prints.join("\n")}\n\nDo these match what each person's Settings shows?`);
        if (!verified) for (const change of unseen) declinedKeys.current.add(declineID(change));
        if (!verified || unseen.length === keys.length) return verified;
      }
      const moved = keys.filter((change) => !unseen.includes(change));
      const lines = await Promise.all(moved.map(async (change) => `${displayName(change.member.username, change.member.userId)}: ${await fingerprintOf(change.member.identity!.publicKey)} (was ${await pinnedFingerprint(change.pinned!)})`));
      if (left()) return false;
      const accepted = confirm(`The encryption key of ${moved.map((change) => displayName(change.member.username, change.member.userId)).join(", ")} changed since this browser last saw it. A password reset or account recovery does this; so would a server substituting its own key. Compare these fingerprints with the person (Settings shows theirs) before continuing:\n\n${lines.join("\n")}\n\nTrust the new key and exchange the keys of the notebook ${notebook} with it?`);
      if (!accepted) for (const change of moved) declinedKeys.current.add(declineID(change));
      return accepted;
    };
  }
  async function keyNoticeFor(result: KeySync, fresh: MemberKey[], asked: boolean, shared: boolean) {
    const notices = passNotices(result, declinedBy(result), asked, shared);
    if (fresh.length) notices.push(`Now sharing with: ${(await Promise.all(fresh.map(async (member) => `${displayName(member.username, member.userId)} (fingerprint ${await fingerprintOf(member.identity!.publicKey)})`))).join(", ")}.`);
    if (!result.keyStateSaved) notices.push("This browser could not save its key memory; after a reload it cannot tell if this notebook's keys were swapped.");
    return notices.join(" ");
  }
  // One key pass per container at a time, so an older pass never replaces a newer ring.
  const keyPasses = useRef(new Map<string, Promise<unknown>>());
  function serialized<T>(containerID: string, run: () => Promise<T>): Promise<T> {
    const next = (keyPasses.current.get(containerID) ?? Promise.resolve()).catch(() => undefined).then(run);
    keyPasses.current.set(containerID, next.catch(() => undefined));
    return next;
  }
  /**
   * Loads this browser's keys for a team container and, as its owner or admin, shares them.
   * Returns it at its current generation. A background pass never opens a dialog: a changed
   * colleague key is only reported until the user opens the notebook. A superseded load's pass
   * (the user moved on) is treated as background from then on. only: the person clicked beside these names, so
   * nobody else gets a key, a declined key is asked about again, and once superseded nothing is sent; without share
   * nobody does. saw: gets what the pass found.
   */
  async function syncKeys(container: Container, background = false, superseded: () => boolean = () => false, share = false, only?: ReadonlySet<string>, saw?: (result: KeySync) => void, readOnly = false): Promise<Container> {
    // Every notebook gets a pass: its floor first, then its keys. A never-shared notebook the user owns is minted here.
    await ensureFloor(container);
    if (liveRef.current === undefined) await refreshIdentity().catch(() => undefined);
    return serialized(container.id, async () => {
      if (over()) throw new PageGoneError();
      const left = () => over() || superseded();
      const confirmChanged = background ? () => false : confirmChangedKeys(container.id, left, only !== undefined);
      const api: KeyAPI = only ? { ...keyAPI, wrap: (at, rows) => sendEnvelopes(at, rows, left), rotate: (at, rows) => sendNextKey(at, rows, left), ...(readOnly ? { noteSenders: async () => {} } : {}) } : keyAPI;
      const identity = await heldIdentity();
      const result = await syncContainerKeys(api, container.id, { userId: auth.user.id, identity, canWrap: share || (!only && !auth.sso && (!background || auth.authSecret !== "")), recoverable: recoverable(liveRef.current), verify, only }, pinStore, confirmChanged, ringsRef.current[container.id], raiseHere).catch(notebookGone(container.id));
      if (over()) throw new PageGoneError();
      setGoneNotebook((value) => (value === container.id ? "" : value));
      saw?.(result);
      if (identity) ownSeen.current.set(container.id, ownEnvelopes(result.envelopes, identity.deviceId));
      const opened = identity && openedOwn(result, identity.deviceId);
      if (opened === undefined) ownOpened.current.delete(container.id);
      else ownOpened.current.set(container.id, opened);
      putRing(container.id, result.ring);
      for (const member of result.members) colleagueNames.current[member.userId] = member.username;
      stewardIn.current[container.id] = stewardOf(result.members, auth.user.id);
      raiseHere(container.id, provenFloor(result.known), result.keyStateSaved);
      let next = { ...container, keyGeneration: result.container.keyGeneration, sharedGeneration: result.container.sharedGeneration };
      setItems((value) => value.map((entry) => (entry.id === next.id ? { ...entry, keyGeneration: next.keyGeneration, sharedGeneration: next.sharedGeneration } : entry)));
      let renamed = "";
      if (result.minted) [next, renamed] = await resealName(next, result.members.some((member) => member.userId !== auth.user.id));
      // Pins a failed save did not keep are not announced.
      const fresh = [...(unannounced.current[container.id] ?? []), ...(result.plan.kind === "pins-unsaved" ? [] : result.fresh)];
      // Left before the dialog, nobody said no: whoever waited still does.
      if (auth.sso && !(result.plan.kind === "untrusted" && left())) setSharesDue((value) => [...value.filter((due) => due.containerID !== container.id), ...shareDue(container.id, result)]);
      // Computed first: another notebook may be opened meanwhile, and gets none of this one's notices.
      const notice = [await keyNoticeFor(result, fresh, !background, share), renamed].filter(Boolean).join(" ");
      if (!superseded() && (loadingContainerID.current ?? selectedRef.current?.id) === container.id) {
        delete unannounced.current[container.id];
        // A rolled-back server's generations would mislabel every member; the rollback notice explains the pause.
        setKeyMembers({ containerID: container.id, members: result.members, status: result.plan.kind === "rollback" ? {} : memberKeyStatus(result.container, result.members, result.envelopes), waiting: result.waiting });
        const refused = declinedBy(result).length > 0;
        setKeyDeferred(!auth.exportOnly && result.deferred && !refused);
        setKeyUnverified(result.plan.kind === "untrusted" || refused);
        setKeyNotice(notice);
      } else {
        unannounced.current[container.id] = fresh;
      }
      return next;
    });
  }
  /** What waited for keys goes on: a notebook that was locked opens, one whose name alone is missing gets that, and edits queued without its key go out. */
  async function afterKeys(next: Container, waited: boolean) {
    adoptGenerations(next);
    if (!writeKeyFor(next)) return;
    if (waited) await openUnlocked(next);
    else if (!namesRef.current[next.id]) await openName(next);
    if (!over()) void drainQueue();
  }
  /** The notebook as the server lists it now, with its name; the pages of the open one stay as they are. */
  async function openName(container: Container, exporting = false): Promise<{ listed: Container; name: string | null | undefined }> {
    const listed = await currentContainer(container.id).catch((error) => { if (exporting && accessEnded(error)) throw error; return container; });
    const name = listed.metaCiphertext ? await listedName(listed).catch(() => undefined) : undefined;
    if (!over()) {
      setItems((value) => value.map((entry) => (entry.id === listed.id ? listed : entry)));
      if (name) setNotebookNames((value) => ({ ...value, [listed.id]: name }));
    }
    return { listed, name };
  }
  /** The keys a locked notebook waited for are here: its name and pages open where the person is, without a reload; no other notebook is touched. */
  async function openUnlocked(container: Container) {
    const { listed, name } = await openName(container);
    if (over() || loadingContainerID.current || selectedRef.current?.id !== listed.id) return;
    await selectContainer(listed, { container: listed.id, section: sectionID, page: selectedNoteRef.current?.id }, false, true);
    if (name === null) setError(OLDER_META);
  }
  /**
   * A person's explicit "share keys" or "compare": the same pass, which asks again. share: it may write, for the
   * people named beside the button only (each write asks KySignOn). Opening another notebook ends it.
   */
  async function shareKeysNow(share = true) {
    const open = selectedRef.current;
    const superseded = () => (loadingContainerID.current ?? selectedRef.current?.id) !== open?.id;
    if (!open || superseded()) return;
    const named = new Set(keyMembers?.containerID === open.id ? keyMembers.waiting.map((member) => member.userId) : []);
    setIdentityRefusal(undefined);
    const waited = locked(open);
    try {
      await afterKeys(await syncKeys(open, false, superseded, share, named), waited);
    } catch (err) { if (!(superseded() || err instanceof SupersededError || err instanceof PageGoneError)) setIdentityRefusal(linkRefusal(err, "share keys")); }
    // The step ended half-way: read once who still waits there, for the notice beside the notebook that is open now.
    if (superseded() && !over()) await syncKeys(open, true).catch(() => undefined);
  }
  /**
   * After a mint, the name this browser already shows is sealed again with the new key, so
   * members can read it. Only that trusted name is resealed, from the server's latest state.
   */
  async function resealName(container: Container, others: boolean): Promise<[Container, string]> {
    try {
      const latest = await currentContainer(container.id);
      // Never hand back the older generations: a newer one without its key must stay read-only.
      const current = { ...container, metaCiphertext: latest.metaCiphertext, metaVersion: latest.metaVersion, changeSeq: latest.changeSeq, keyGeneration: latest.keyGeneration, sharedGeneration: latest.sharedGeneration };
      const write = writeKeyFor(latest);
      if (!write || !latest.metaCiphertext) return [current, ""];
      const meta = fromBase64(latest.metaCiphertext);
      // A marker found here is kept: a reseal never drops it.
      const opened = (keys: KeyRef[]) => openFirst(keys, (key) => decryptContainerMeta(key, container.id, meta, !migrated.current.has(container.id))).then(async (value) => { if (value.objects === 2) await noteMigrated(container.id); return value.name; }, () => undefined);
      if ((await opened([write.key])) !== undefined) return [current, ""];
      const ring = ringsRef.current[container.id] ?? noKeys;
      let name = namesRef.current[container.id];
      if (name) {
        // Older container keys are tried only to compare with the name already shown.
        if ((await opened([...ring.values()])) !== name) return [current, "This notebook's name changed while its keys were shared. Rename it so every member can read it."];
      } else {
        // Not shown (the list could not open it: a re-mint another browser deferred). Only container
        // keys this browser accepted may supply it, newest first.
        const older = [...ring.entries()].filter(([generation]) => generation < write.generation).sort(([a], [b]) => b - a).map(([, key]) => key);
        name = (await opened(older)) ?? "";
        if (!name) return [current, others ? "This notebook's name could not be shared with its members yet. Rename it so every member can read it." : "This notebook's name could not be sealed with its key yet. Rename it to try again."];
        const shown = name;
        setNotebookNames((value) => ({ ...value, [container.id]: shown }));
      }
      const encoded = base64(await encryptContainerMeta(write.key, container.id, name, migrated.current.has(container.id)));
      const result = await sendContainerName({ container: latest, generation: write.generation }, encoded, latest.metaVersion);
      setItems((value) => value.map((entry) => (entry.id === container.id ? { ...entry, metaCiphertext: encoded, metaVersion: result.metaVersion, changeSeq: result.changeSeq } : entry)));
      // Visible on purpose: members see the name re-sealed under the new key.
      return [{ ...current, metaCiphertext: encoded, metaVersion: result.metaVersion, changeSeq: result.changeSeq }, others ? `Sealed this notebook's name with its key: ${name}.` : ""];
    } catch {
      return [container, others ? "This notebook's name could not be shared with its members yet. Rename it to try again." : "This notebook's name could not be sealed with its key yet. Rename it to try again."];
    }
  }
  // Bumped to remount the open page's editor on content it did not produce.
  const [editorRevision, setEditorRevision] = useState(0);
  // The page a conflict recovery is rewriting; it stays read-only until the run ends.
  const [recovering, setRecovering] = useState<string | null>(null);
  const recoveringRef = useRef(false);
  // Settings is #/settings/<tab>, so its tabs are links and Back leaves it; notebooks keep their own routes.
  const [settingsTab, setSettingsTab] = useState(() => settingsTabOf(location.hash));
  const [view, setView] = useState<"workspace" | "settings">(settingsTab ? "settings" : "workspace");
  function openSettings(tab: SettingsTab) { location.hash = settingsHash(tab); }
  const [queueMode, setQueueMode] = useState(false);
  const [loadingContainer, setLoadingContainer] = useState(false);
  const loadingContainerID = useRef<string | undefined>(undefined);
  // The address changed inside the notebook while it was loading: it is followed once the load is done.
  const lateHash = useRef(false);
  // Every hashchange goes to the newest route follower through one listener that stays: a listener that a render
  // takes out while the event is on its way is not called, nor is the one put in instead.
  const followHash = useRef(() => {});
  // The address this app last read or wrote. Another notebook address is newer: its hashchange is still queued.
  const seenHash = useRef(location.hash);
  // Addresses this app wrote whose hashchange is still queued. That one opens nothing: another notebook may be picked before it arrives.
  const ownAddresses = useRef<string[]>([]);
  const writeHash = (hash: string) => {
    location.hash = hash;
    seenHash.current = location.hash;
    ownAddresses.current.push(location.href);
  };
  const loads = useMemo(loadGate, []);
  // Versions saved while a load reads; the load's fresh list would otherwise drop them.
  const loadCarried = useRef(new Map<string, { version: number; updatedAt?: string }>());
  const carryDuringLoad = (id: string, saved: { version: number; updatedAt?: string }) => {
    if (loadingContainerID.current) loadCarried.current.set(id, saved);
  };
  // Cache writes apply in call order, so an older body never lands last.
  const cacheChain = useRef<Promise<unknown>>(Promise.resolve());
  const cacheWrite = (write: () => Promise<unknown>) => {
    const run = cacheChain.current.then(write);
    cacheChain.current = run.catch(() => {});
    return run;
  };
  /** The cache write's failure, if any: it never blocks the send, and the caller reports the missing local copy. */
  const cacheMiss = (write: () => Promise<unknown>) => cacheWrite(write).then(() => false, () => true);
  const [query, setQuery] = useState("");
  const [commitToastAt, setCommitToastAt] = useState<number | null>(null);
  const [, setCommitToastTick] = useState(0);
  const nameOf = (container: Container) =>
    notebookNames[container.id] || namelessLabel({ named: container.metaVersion > 0, held: identityState === "held", keyed: Boolean(writeKeyFor(container)), steward: stewardIn.current[container.id] });
  // Every keystroke patches notes; the search/graph index catches up off the typing path.
  const settledNotes = useDeferredValue(notes);
  const orderedNotes = useMemo(() => [...settledNotes].sort(compareOrdered), [settledNotes]);
  const sectionPages = useMemo(() => pagesInSection(notes, sections, sectionID), [notes, sections, sectionID]);
  const sectionLevels = useMemo(() => displayLevels(sectionPages), [sectionPages]);
  const collapsedKey = selected ? `kynotes-collapsed-${auth.user.id}-${selected.id}` : "";
  const [collapsed, setCollapsed] = useState<Set<string>>(() => new Set());
  useEffect(() => {
    setCollapsed(parseCollapsed(collapsedKey ? readChoice(collapsedKey) : null));
  }, [collapsedKey]);
  function toggleCollapsed(id: string) {
    const ids = new Set(notesRef.current.map((note) => note.id));
    const next = [...collapsed].filter((entry) => entry !== id && ids.has(entry));
    if (!collapsed.has(id)) next.push(id);
    // Blocked storage just leaves collapse unpersisted.
    if (collapsedKey) saveChoice(collapsedKey, JSON.stringify(next));
    setCollapsed(new Set(next));
  }
  const revealPage = (list: Note[], id: string) => {
    const above = ancestors(list, id);
    setCollapsed((value) => above.some((entry) => value.has(entry)) ? new Set([...value].filter((entry) => !above.includes(entry))) : value);
  };
  // A page opened from search, resurfacing or a link is never hidden under a collapsed parent.
  useEffect(() => {
    const id = selectedNote?.id;
    if (id) revealPage(sectionPages, id);
    // Only on opening a page: collapsing the open page's parent afterwards is allowed.
  }, [selectedNote?.id, sectionID, collapsedKey]);
  const sectionTitle = (id?: string) => sections.find((entry) => entry.id === id)?.title ?? "Quick Notes";
  const searchableNotes = useMemo(() => indexNotes(orderedNotes), [orderedNotes]);
  useEffect(() => {
    let cancelled = false;
    const urls: string[] = [];
    void Promise.all(
      (selected ? attachmentsForNote : [])
        .filter((attachment) => attachment.type.startsWith("image/"))
        .map(async (attachment) => {
          try {
            const plaintext = await attachmentBytes(selected!, attachment);
            const url = URL.createObjectURL(new Blob([plaintext.slice().buffer as ArrayBuffer], { type: attachment.type }));
            urls.push(url);
            return [attachment.id, url] as const;
          } catch {
            return null;
          }
        }),
    ).then((entries) => {
      if (cancelled) return;
      setAttachmentSources(Object.fromEntries(entries.filter((entry): entry is readonly [string, string] => entry !== null)));
    });
    return () => {
      cancelled = true;
      urls.forEach((url) => URL.revokeObjectURL(url));
      setAttachmentSources({});
    };
  }, [attachmentsForNote, rings, selected?.id, selected?.sharedGeneration]);
  useEffect(() => () => {
    resolvedURLs.current.forEach((url) => URL.revokeObjectURL(url));
    resolvedURLs.current = [];
  }, [selectedNote?.id]);
  const visibleNotes = useMemo(() => {
    const filtered = searchNotes(searchableNotes, query);
    return filtered.map((match) => match.note);
  }, [searchableNotes, query]);
  // The queue snapshot with this tab's newer copies of its pages, plus the open personal notebook's other pages.
  const liveQueue = useMemo(() => {
    const live = new Map(notes.map((note) => [note.id, note]));
    if (selectedNote) live.set(selectedNote.id, selectedNote);
    const queued = new Set(queueEntries.map((entry) => entry.note.id));
    const added = selected && selected.kind !== "team" && !selected.teamId
      ? [...live.values()].filter((note) => !queued.has(note.id)).map((note) => ({ note, container: selected }))
      : [];
    return [...queueEntries.map((entry) => ({ ...entry, note: live.get(entry.note.id) ?? entry.note })), ...added];
  }, [queueEntries, notes, selectedNote, selected]);
  const visibleQueueEntries = useMemo(() => {
    const indexed = indexNotes(liveQueue.map((entry) => entry.note));
    const matches = openTaskNotes(searchNotes(indexed, query));
    const entriesByID = new Map(liveQueue.map((entry) => [entry.note.id, entry]));
    return matches.map((match) => entriesByID.get(match.note.id)).filter((entry): entry is QueueEntry => Boolean(entry));
  }, [liveQueue, query]);
  const queueTasks = useMemo(() => liveQueue.flatMap((entry) => noteDatedTasks(indexNotes([entry.note])[0])
    .map((task) => ({ ...task, entry, key: `${entry.note.id}\n${task.raw}` }))), [liveQueue]);
  const missedReminders = useReminders(queueTasks, reminderPrefs);
  // Reminders read the same personal notebooks as the work queue, loaded once they are on.
  // A queue opened before the notebook list arrived is reloaded with it.
  useEffect(() => {
    if ((reminderPrefs.enabled || reminderPrefs.push || queueMode) && items.length) void loadWorkQueue().catch(() => undefined);
  }, [reminderPrefs.enabled, reminderPrefs.push, items.length]);
  // On open: re-registers this browser for this account (a server that lost the subscription or replaced
  // its key), or, with push off for this account, drops whatever subscription another account left here.
  useEffect(() => { void (reminderPrefs.push ? ensurePushSubscription() : dropPushSubscription()).catch(() => undefined); }, []);
  // Push reminders: the server holds {id, at} for exactly the open push:yes tasks with a future time.
  const pushTasks = useMemo(() => queueTasks.filter((task) => task.push).map((task) => ({ noteID: task.entry.note.id, remind: task.remind, push: true })), [queueTasks]);
  const pushTaskKey = pushTasks.map((task) => `${task.noteID}\n${task.remind}`).sort().join("\n");
  const reconciling = useRef(Promise.resolve());
  // What this tab last reconciled: later passes send only this tab's own changes (planReconcile).
  const reconciled = useRef<ServerReminder[] | undefined>(undefined);
  useEffect(() => {
    if (!reminderPrefs.push || !queueComplete) { reconciled.current = undefined; return; }
    reconciling.current = reconciling.current.then(async () => {
      const identity = await heldIdentity();
      if (!identity) return;
      const desired = desiredReminders(reminderIDKey(identity), pushTasks, Date.now());
      const plan = planReconcile(desired, await serverReminders(), queueComplete, reconciled.current);
      for (const id of plan.deletes) await deleteReminder(id);
      for (const row of plan.puts) await putReminder(row.id, row.at);
      reconciled.current = desired;
    }).catch(() => undefined);
  }, [reminderPrefs.push, queueComplete, pushTaskKey]);
  const listEntries = queueMode
    ? visibleQueueEntries
    : (query.trim() ? visibleNotes : sectionPages)
        .map((note) => ({ note, container: selected }))
        .filter((entry): entry is QueueEntry => Boolean(entry.container));
  const reorderable = !queueMode && !query.trim() && !viewOnly;
  const queueShown = new Set(visibleQueueEntries.map((entry) => entry.note.id));
  const queueRows = queueMode ? queueTasks.filter((task) => queueShown.has(task.entry.note.id))
    .map((task) => ({ ...task, missed: missedReminders.has(task.key), group: classifyTask(task, new Date(), missedReminders.has(task.key)) }))
    .sort((a, b) => (a.due ?? "~").localeCompare(b.due ?? "~")) : [];
  // An open group with no sections: the strip has no tab for sectionID, so no page list or new page.
  const sectionHidden = !queueMode && groupOfSection(sectionID, sections, parents) !== groupID;
  const groupEmpty = sectionHidden && reorderable;
  const listRows = reorderable && selected
    ? visibleRows(sectionHidden ? [] : sectionPages, collapsed).map((row) => ({ note: row.item, container: selected, row }))
    : listEntries.map((entry) => ({ ...entry, row: undefined }));
  const sectionIndex = (id: string) => sectionPages.findIndex((note) => note.id === id);
  const canShift = (id: string, delta: 1 | -1) => sectionIndex(id) >= 0 && shiftLevel(sectionPages, sectionIndex(id), delta) !== undefined;
  // Group menus ask for targets every render; recompute only when the groups change.
  const moveTargets = useMemo(() => {
    const cache = new Map<string, ReturnType<typeof groupTargets>>();
    return (kind: "section" | "group", id: string) => {
      const key = kind === "group" ? id : "";
      if (!cache.has(key)) cache.set(key, groupTargets(groups, parents, kind === "group" ? id : undefined));
      return cache.get(key)!;
    };
  }, [groups, parents]);
  const subpageCount = (id: string) => {
    const [start, end] = blockRange(sectionLevels, sectionIndex(id));
    return end - start - 1;
  };
  const beforeAt = (index: number | undefined) => index === undefined ? undefined : sectionPages[index]?.id ?? null;
  const relatedNotes = useMemo(
    () => contextualNotes(searchableNotes, selectedNote ? indexNotes([selectedNote])[0] : undefined).map((match) => match.note),
    [searchableNotes, selectedNote],
  );
  const links = useMemo(() => graphEdges(searchableNotes), [searchableNotes]);
  useEffect(() => {
    void loadContainers();
  }, []);
  useEffect(() => {
    void resumeUploads();
    const timer = window.setInterval(() => void resumeUploads(), 15000);
    return () => window.clearInterval(timer);
  }, []);
  useEffect(() => {
    const channel = typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel("kynotes-sync");
    syncChannel.current = channel;
    channel?.addEventListener("message", () => void drainQueue());
    const retry = () => void drainQueue();
    window.addEventListener("online", retry);
    void drainQueue();
    const timer = window.setInterval(retry, 15000);
    return () => {
      window.removeEventListener("online", retry);
      window.clearInterval(timer);
      channel?.close();
      syncChannel.current = null;
    };
  }, []);
  useEffect(() => {
    const follow = () => {
      const tab = settingsTabOf(location.hash);
      // An old jump link (#password…) takes its tab's address without a history entry.
      if (tab && location.hash !== settingsHash(tab)) history.replaceState(null, "", settingsHash(tab));
      if (tab) { setShowNotebookNavigation(false); setSettingsTab(tab); }
      setView(tab ? "settings" : "workspace");
    };
    follow();
    window.addEventListener("hashchange", follow);
    seenHash.current = location.hash; // no hashchange was heard before now
    return () => window.removeEventListener("hashchange", follow);
  }, []);
  // Read, not a dependency: a hash change to another page also flips the view, and re-running then would write the old page back.
  const viewRef = useRef(view);
  viewRef.current = view;
  useEffect(() => {
    // Leaving Settings by a nav row adds an entry, so Back returns to the tab.
    if (view !== "workspace" || !settingsTabOf(location.hash)) return;
    if (queueMode || !selected) history.pushState(null, "", location.pathname + location.search);
    else {
      writeHash(formatRoute({ container: selected.id, section: sectionID, page: selectedNote?.id }));
    }
  }, [view]);
  useEffect(() => {
    // A Settings hash whose hashchange is still queued is not ours to overwrite.
    if (viewRef.current !== "workspace" || settingsTabOf(location.hash) || queueMode || loadingContainer || lateHash.current || !selected) return;
    const next = formatRoute({ container: selected.id, section: sectionID, page: selectedNote?.id });
    if (location.hash === next) return;
    // Normalizing an empty or unparseable hash must not add a history entry.
    if (!parseRoute(location.hash).container) {
      history.replaceState(null, "", next);
      seenHash.current = location.hash;
    } else if (location.hash === seenHash.current) writeHash(next);
  }, [queueMode, loadingContainer, selected?.id, sectionID, selectedNote?.id]);
  useEffect(() => {
    const follow = () => void (async () => {
      seenHash.current = location.hash;
      // A pasted invitation link: out of the address bar, into the banner.
      const link = takeInviteLink(location, history, sessionStore());
      if (link) { setInvitation(link); return; }
      const route = parseRoute(location.hash);
      const container = items.find((item) => item.id === route.container);
      // The finished load is not rendered yet while loadingContainer still holds here.
      if (route.container && route.container === (loadingContainerID.current ?? (loadingContainer ? selected?.id : undefined))) { lateHash.current = true; return; }
      // Our own hash writes match the current state and stop here.
      if (!container || (container.id === selected?.id && route.section === sectionID && route.page === selectedNote?.id)) return;
      // A refused leave keeps the open page, so the URL goes back to it without a history entry.
      const stay = () => {
        if (!selected) return;
        history.replaceState(null, "", formatRoute({ container: selected.id, section: sectionID, page: selectedNoteRef.current?.id }));
        seenHash.current = location.hash;
      };
      if (container.id !== selected?.id) { if (!(await selectContainer(container, route))) stay(); return; }
      const page = notes.find((note) => note.id === route.page);
      if (route.page !== selectedNoteRef.current?.id && !(await flushOpenPage())) { stay(); return; }
      showSection(resolveSection(route.section, sections));
      if (page) { if (!(await selectNote(page))) stay(); }
      else if (!parseRoute(location.hash).page) setSelectedNote(null);
    })();
    followHash.current = follow;
    if (lateHash.current && !loadingContainer) { lateHash.current = false; follow(); }
  }, [items, selected?.id, sectionID, selectedNote?.id, notes, sections, loadingContainer]);
  useEffect(() => {
    const follow = (event: HashChangeEvent) => {
      const own = ownAddresses.current.indexOf(event.newURL);
      if (own < 0) followHash.current();
      else ownAddresses.current.splice(own, 1);
    };
    window.addEventListener("hashchange", follow);
    return () => window.removeEventListener("hashchange", follow);
  }, []);
  useEffect(() => {
    if (!commitToastAt) return;
    const timer = window.setInterval(() => setCommitToastTick((value) => value + 1), 1000);
    const expiry = window.setTimeout(() => setCommitToastAt(null), COMMIT_TOAST_DURATION_MS);
    return () => { window.clearInterval(timer); window.clearTimeout(expiry); };
  }, [commitToastAt]);
  useEffect(() => {
    if (!selected || auth.exportOnly) return;
    void updatePresence(
      selected.id,
      selectedNote ? "editing" : "viewing",
    ).catch(() => {});
    const timer = window.setInterval(() => {
      void updatePresence(
        selected.id,
        selectedNote ? "editing" : "viewing",
      ).catch(() => {});
    }, 30000);
    return () => window.clearInterval(timer);
  }, [selected?.id, selectedNote?.id]);
  // The open shared notebook's keys follow the 90-second foreground refresh, so a waiting banner clears.
  const refreshKeys = useRef<() => void>(() => undefined);
  const expecting = useRef<Expected>(new Map());
  // This browser's envelopes as the last pass or look of each notebook saw them: the brake for refreshKeysSoon only.
  const ownSeen = useRef(new Map<string, string>());
  // The same after a pass that left nothing of them to open (openedOwn): only then passToSend may skip one.
  const ownOpened = useRef(new Map<string, string>());
  const refreshedKeys = useRef(0);
  const lane = useRef(passLane());
  /** The open notebook waits for a key from another browser (awaitsKeys). */
  const looksForKeys = (open: Container | null): open is Container => Boolean(open && awaitsKeys({ identity: Boolean(identityRef.current), shared: open.sharedGeneration, steward: stewardHere(open), writable: Boolean(writeKeyFor(open)), rolledBack: rolledBack(open), gone: goneNotebook === open.id }));
  const somebodyWaits = useRef<() => boolean>(() => false);
  somebodyWaits.current = () => expecting.current.size > 0 || keyDeferred || looksForKeys(selectedRef.current);
  async function refreshOpen(open: Container) {
    refreshedKeys.current = Date.now();
    const waited = locked(open);
    await afterKeys(await syncKeys(open, true), waited);
  }
  refreshKeys.current = () => lane.current.refresh(async () => {
    const open = selectedRef.current;
    if (!open || loadingContainerID.current || document.visibilityState !== "visible") return;
    await refreshOpen(open);
  });
  /** Sooner while this person waits for keys, or for somebody they invited; and when they come back to the tab. */
  const refreshKeysSoon = useRef<() => void>(() => undefined);
  // One request each time; the key pass, which costs one per member, runs only when this browser got another
  // envelope or an invited person is there. After a failure the first is left to the 90-second refresh; an invited person is looked for again.
  refreshKeysSoon.current = () => lane.current.look(async () => {
    if (document.visibilityState !== "visible" || loadingContainerID.current) return;
    const open = selectedRef.current;
    if (looksForKeys(open)) {
      const rows = await keyAPI.envelopes(open.id).catch(notebookGone(open.id)).catch(() => undefined);
      const own = rows && identityRef.current && ownEnvelopes(rows, identityRef.current.deviceId);
      if (own !== undefined && own !== ownSeen.current.get(open.id) && selectedRef.current?.id === open.id) {
        ownSeen.current.set(open.id, own);
        await refreshOpen(open).catch(() => undefined);
      }
    }
    for (const [id, expected] of expecting.current) {
      const item = items.find((entry) => entry.id === id);
      if (!item || Date.now() > expected.until) { expecting.current.delete(id); continue; }
      const now = await keyAPI.members(id).catch(notebookGone(id)).catch(() => []);
      await passForJoined(expecting.current, id, now.map((member) => member.userId), () => selectedRef.current?.id === id ? refreshOpen(selectedRef.current) : syncKeys(item, true));
    }
  });
  useEffect(() => {
    const timer = window.setInterval(() => refreshKeysSoon.current(), 15000);
    const onVisible = () => { if (document.visibilityState === "visible" && passDue(Date.now() - refreshedKeys.current, somebodyWaits.current())) refreshKeys.current(); };
    document.addEventListener("visibilitychange", onVisible);
    return () => { window.clearInterval(timer); document.removeEventListener("visibilitychange", onVisible); };
  }, []);
  useEffect(() => {
    const refresh = () => {
      void notifications()
        .then((value) => setNotificationCount(value.length))
        .catch(() => setNotificationCount(0));
      refreshKeys.current();
    };
    refresh();
    const timer = window.setInterval(refresh, 90000);
    return () => window.clearInterval(timer);
  }, []);
  useEffect(() => {
    document.title = notificationCount
      ? `(${notificationCount}) ${names.notes}`
      : names.notes;
  }, [notificationCount]);
  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if (
        (event.ctrlKey || event.metaKey) &&
        event.shiftKey &&
        event.key.toLowerCase() === "l" &&
        selectedNote
      ) {
        event.preventDefault();
        void shareNote();
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [selectedNote]);
  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if (
        (event.ctrlKey || event.metaKey) &&
        event.key.toLowerCase() === "s" &&
        selectedNote
      ) {
        event.preventDefault();
        void save(selectedNote);
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [selectedNote, selected]);
  // A page in conflict is not autosaved: each send would be refused and kept as one more conflict copy.
  const autosaving = dirty && selectedNote !== null && !conflicted.has(selectedNote.id);
  useEffect(() => {
    if (!autosaving) return;
    const timer = window.setTimeout(() => {
      void save(selectedNote!, true);
    }, 900);
    return () => window.clearTimeout(timer);
  }, [selectedNote?.title, selectedNote?.body, autosaving]);
  useEffect(() => {
    if (!autosaving) return;
    // save() sends the newest open page; keystrokes must not restart this timer.
    const timer = window.setInterval(() => {
      if (selectedNoteRef.current) void save(selectedNoteRef.current, true);
    }, 15000);
    return () => window.clearInterval(timer);
  }, [selectedNote?.id, autosaving]);
  useEffect(() => {
    const flushDraft = () => {
      const note = selectedNoteRef.current;
      if (!note || !dirty) return;
      // Background tabs may throttle timers. Persist the encrypted draft
      // before the page is hidden, then let the normal queue drain finish it.
      persistDraft(note);
      void save(note, true);
    };
    const onVisibilityChange = () => {
      if (document.visibilityState === "hidden") flushDraft();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    window.addEventListener("pagehide", flushDraft);
    return () => {
      document.removeEventListener("visibilitychange", onVisibilityChange);
      window.removeEventListener("pagehide", flushDraft);
    };
  }, [dirty, selected?.id]);
  /** pick: open the routed or first notebook afterwards. */
  async function loadContainers(pick = true) {
    const opened = loads.mark();
    try {
      let loaded = await listContainers(floorSink);
      const nextNames: Record<string, string> = {};
      const due: typeof sharesDue = [];
      let olderMeta = false;
      const identity = await heldIdentity();
      // The list just fetched answers every pass, instead of one list fetch per container.
      const listed: KeyAPI = { ...keyAPI, container: async (id) => loaded.find((entry) => entry.id === id) ?? currentContainer(id) };
      for (const item of loaded) {
        try {
          let keyed: Container = item;
          // Team containers: this device's sharing floor first, so a server reporting "never shared" still gets the shared rules.
          const known = await pinStore.loadKeyState(item.id);
          raiseHere(item.id, provenFloor(known));
          if (known.objects === 2) migrated.current.add(item.id);
          // Shared names need their keys. This pass only reads: it never steps up, wraps, rotates
          // or asks about a changed key. A steward's sharing waits until the notebook is opened.
          // ponytail: a full key pass per shared notebook on every list load (members, one identity
          // fetch per member, all envelopes). Upgrade: a batch route returning this user's envelopes
          // and member identities for every container in one call.
          if (item.sharedGeneration > 0 || known.mark > 0) {
            const result = await serialized(item.id, async () => {
              const pass = await syncContainerKeys(listed, item.id, { userId: auth.user.id, identity, canWrap: false, recoverable: false, verify }, pinStore, () => false, ringsRef.current[item.id], raiseHere);
              putRing(item.id, pass.ring);
              for (const member of pass.members) colleagueNames.current[member.userId] = member.username;
              stewardIn.current[item.id] = stewardOf(pass.members, auth.user.id);
              raiseHere(item.id, provenFloor(pass.known), pass.keyStateSaved);
              return pass;
            });
            if (result.plan.kind !== "pins-unsaved" && result.fresh.length) unannounced.current[item.id] = [...(unannounced.current[item.id] ?? []), ...result.fresh];
            keyed = { ...item, keyGeneration: result.container.keyGeneration, sharedGeneration: result.container.sharedGeneration };
            if (auth.sso) due.push(...shareDue(item.id, result));
          }
          if (item.metaCiphertext) {
            const name = await listedName(keyed);
            if (name === null) olderMeta = true;
            else nextNames[item.id] = name;
          }
        } catch {
          /* encrypted metadata may be unavailable in a session-only resume */
        }
      }
      // A notebook opened or created meanwhile outranks the pick and may be missing from this list.
      if (opened()) return await loadContainers(false);
      setNotebookNames(nextNames);
      loaded = loaded.filter((item) => !unfinished.current.has(item.id));
      setItems(loaded);
      setSharesDue(due);
      if (olderMeta) setError(OLDER_META);
      const route = parseRoute(location.hash);
      const start = loaded.find((item) => item.id === route.container) ?? loaded[0];
      if (start && pick) await selectContainer(start, start.id === route.container ? route : undefined, false);
    } catch (error) {
      setError(
        error instanceof Error ? error.message : "Unable to load notebooks",
      );
    }
  }
  /**
   * legacy: objects whose server copy is v1, or not proven v2 (a newer local copy was shown). keyless: those of
   * unreadable that only wait for a key; the rest is damaged, or did not arrive.
   */
  async function readContainerObjects(container: Container, mode: "recover" | "read" = "recover"): Promise<{ notes: Note[]; sections: Section[]; groups: Group[]; unreadable: number; keyless: number; legacy: Set<string>; missing: Missing[] }> {
    let unreadable = 0;
    let keyless = 0;
    const missing: Missing[] = [];
    const legacy = new Set<string>();
    // Server copies: v1 only before the notebook's migration marker. Local copies: this browser sealed them.
    const v1 = !migrated.current.has(container.id);
    const loaded: Note[] = [];
    const found: Section[] = [];
    const foundGroups: Group[] = [];
    const add = (id: string, payload: ObjectPayload | undefined, version: number, updatedAt: string) => {
      // Opening the notebook says nothing of it, since another version may read it; an export leaves nothing out unsaid.
      if (!payload) return void missing.push({ what: "A page, section or group", id, reason: "this version cannot read its content" });
      if (payload.type === "section") found.push({ ...payload, id, version });
      else if (payload.type === "group") foundGroups.push({ ...payload, id, version });
      else loaded.push({ id, title: payload.title, body: payload.body, section: payload.section, order: payload.order, level: payload.level, legacy: payload.legacy, version, updatedAt });
    };
    let since = 0, complete = false;
    for (let page = 0; page < MAX_CHANGE_PAGES; page += 1) {
      const result = await changes(container.id, since);
      for (const change of result.changes.filter((entry) => entry.kind === "object" && !entry.deleted)) {
        let noKey = false;
        try {
          const object = await readObject(change.id);
          noKey = keyMissing(container, ringsRef.current[container.id] ?? noKeys, object.keyGeneration, floorFor(container) ?? NO_FLOOR);
          const server = (allowV1: boolean) => openFirst(readKeysFor(container, object.keyGeneration), (key) => openObject(key, container.id, change.id, object.bytes, allowV1));
          const cached = await localDraft({ owner: auth.user.id, id: change.id, version: object.version, mode,
            open: (cached) => openFirst(ownCopyKeysFor(container, cached.keyGeneration), (key) => decryptObject(key, container.id, change.id, cached.payload, true)),
            server: () => server(v1).then((opened) => opened.payload),
          });
          const useCache = Boolean(cached);
          const payload = useCache
            ? await openFirst(ownCopyKeysFor(container, cached!.keyGeneration), (key) => decryptObject(key, container.id, change.id, cached!.payload, true))
            : await server(v1).then((opened) => { if (opened.v1) legacy.add(change.id); return opened.payload; });
          // The server copy's format still decides migration.
          if (useCache && (await server(false).then(() => false, () => true))) legacy.add(change.id);
          add(change.id, payload, useCache ? cached!.version : object.version, useCache ? cached!.updatedAt : object.savedAt);
        } catch (error) {
          if (mode === "read" && accessEnded(error)) throw error; // an export is whole or says so, never what was left
          try {
            const cached = await getNote(auth.user.id, change.id);
            if (!cached) throw new Error("no local copy");
            add(change.id, await openFirst(ownCopyKeysFor(container, cached.keyGeneration), (key) => decryptObject(key, container.id, change.id, cached.payload, true)), cached.version, cached.updatedAt);
            legacy.add(change.id);
          } catch {
            unreadable += 1;
            if (noKey) keyless += 1;
            missing.push({ what: "A page, section or group", id: change.id, reason: noKey ? NO_KEY : exportReason(error) });
          }
        }
      }
      complete = !result.hasMore;
      if (complete) break;
      const next = Number(result.nextCursor);
      if (!Number.isSafeInteger(next) || next <= since) break;
      since = next;
    }
    if (!complete) missing.push({ what: "Whatever else the notebook holds", id: container.id, reason: "the list of its pages did not come to an end" });
    return { notes: loaded, sections: found, groups: foundGroups, unreadable, keyless, legacy, missing };
  }
  /** only: as for selectContainer. */
  async function chooseNotebook(container: Container, only?: ReadonlySet<string>) {
    // Back from Settings to the open notebook: nothing to reload.
    const back = view !== "workspace" && selected?.id === container.id && !queueMode;
    setView("workspace");
    if (back) {
      setShowNotebookNavigation(false);
      return;
    }
    // On phones the menu stays open so a page can be picked next.
    await selectContainer(container, undefined, true, false, only);
  }
  /** Null when the open page could not be flushed and stays open. */
  /** leaveQueue false: an automatic load (sign-in, reload) that must not close a work queue opened meanwhile. */
  /** keysHere: a key pass for it has just run, so its notices stay and none runs again. */
  /** only: it was made for these people just now, so opening it gives nobody a key (syncKeys without share). */
  async function selectContainer(container: Container, route?: Route, leaveQueue = true, keysHere = false, only?: ReadonlySet<string>): Promise<Note[] | null> {
    // Every call supersedes the ones before it, a second load of the same notebook included.
    const load = loads.begin();
    loadingContainerID.current = container.id;
    lateHash.current = false;
    setLoadingContainer(true);
    try {
      return await loadContainer(container, route, load.superseded, leaveQueue, keysHere, only);
    } finally {
      // A later load owns the flag now.
      if (!load.superseded()) {
        loadingContainerID.current = undefined;
        setLoadingContainer(false);
      }
    }
  }
  async function loadContainer(container: Container, route: Route | undefined, superseded: () => boolean, leaveQueue: boolean, keysHere: boolean, only?: ReadonlySet<string>): Promise<Note[] | null> {
    // Workspace navigation destroys the current editor. Finish its latest
    // encrypted save before replacing the note list so the next load cannot
    // fall back to an older plain document.
    if (!(await flushOpenPage())) return null;
    // Another load started meanwhile: its results win.
    if (superseded()) return [];
    // Nothing from the previous notebook may stay editable under this one's key.
    setSelected(container);
    setOpenRole("unknown");
    if (leaveQueue) setQueueMode(false);
    selectedNoteRef.current = null;
    setSelectedNote(null);
    patchNotes(() => []);
    patchSections(() => []);
    patchGroups(() => []);
    setGroupID(undefined);
    setCommentsForNote([]);
    setAttachmentsForNote([]);
    openPageAttachments("");
    loadCarried.current.clear();
    setUnread(0);
    if (!keysHere) {
      setKeyNotice("");
      setKeyUnverified(false);
      setKeyDeferred(false);
    }
    try {
      // Keys first: an owner may mint or re-mint here, and reads need the current generation.
      let people: readonly MemberKey[] | undefined = keyMembers?.containerID === container.id ? keyMembers.members : undefined;
      const keyed = keysHere ? container : await syncKeys(container, false, superseded, false, only, (result) => { people = result.members; }).catch((error) => {
        if (!superseded()) setError(error instanceof Error ? `Unable to share this notebook's keys: ${error.message}` : "Unable to share this notebook's keys");
        return container;
      });
      if (superseded()) return [];
      setSelected(keyed);
      if ((await pinStore.loadKeyState(keyed.id)).objects === 2) migrated.current.add(keyed.id);
      const objects = await readContainerObjects(keyed);
      if (superseded()) return [];
      setUnread(objects.keyless);
      // While its keys are missing the read-only notice says so for what waits for them. What is damaged is reported all the same.
      const damaged = objects.unreadable - (keyed.sharedGeneration === 0 ? 0 : objects.keyless);
      const older = keyed.sharedGeneration > 0 && writeKeyFor(keyed) ? objects.keyless : 0;
      if (damaged || older) setError([damaged ? unreadableNotice(damaged) : "", older ? olderKeyNotice(older, otherStewards(people, auth.user.id)) : ""].filter(Boolean).join(" "));
      const loaded = carryAll(objects.notes, loadCarried.current);
      const loadedSections = carryVersions(objects.sections, loadCarried.current);
      patchSections(() => loadedSections);
      patchGroups(() => carryVersions(objects.groups, loadCarried.current));
      loadCarried.current.clear();
      patchNotes(() => loaded);
      showSection(resolveSection(route?.section, loadedSections));
      const routed = route?.page ? loaded.find((note) => note.id === route.page) : undefined;
      if (routed) await selectNote(routed, keyed);
      // An unreadable list leaves the role unknown, which is read-only (the server would refuse a viewer's writes).
      const team = container.kind === "team" ? await members(container.id).catch(() => undefined) : [];
      if (!superseded()) setMembersForTeam(team ?? []);
      // A team's child notebook copies the team's memberships: its own member list holds this user's role.
      const own = container.teamId ? await members(container.id).catch(() => undefined) : team;
      // Writers migrate in the background once this load has rendered (migrateOpen); viewers never do.
      const role = container.kind === "team" || container.teamId ? own?.find((member) => member.userId === auth.user.id)?.role ?? "unknown" : "owner";
      if (!superseded()) setOpenRole(role);
      if (!superseded() && role === "unknown") setError(ROLE_UNKNOWN);
      if (!superseded() && writer(role)) await markRecoveredDraftDirty(superseded);
      if (!superseded() && writer(role)) {
        const kinds = [...loaded.map((note) => ({ id: note.id, type: "page" as const, legacy: note.legacy })), ...loadedSections.map(({ id }) => ({ id, type: "section" as const })), ...objects.groups.map(({ id }) => ({ id, type: "group" as const }))];
        migrationDue.current = { containerID: keyed.id, unreadable: objects.unreadable, objects: kinds.map((object) => ({ ...object, v1: objects.legacy.has(object.id) })) };
        setMigrationTick((value) => value + 1);
      }
      return loaded;
    } catch (error) {
      if (!superseded()) setError(error instanceof Error ? error.message : "Unable to load notebook");
      return [];
    }
  }
  async function markRecoveredDraftDirty(superseded: () => boolean) {
    // Read after selectNote has chosen the routed page and writer authority has loaded.
    const open = selectedNoteRef.current;
    if (!open) return;
    const pending = await getQueuedSave(auth.user.id, open.id).catch(() => undefined);
    if (!superseded() && selectedNoteRef.current?.id === open.id && pending && !pending.gone && !pending.previousKey && !pending.conflicted) markDirty(true);
  }
  async function loadWorkQueue() {
    const personalContainers = items.filter((item) => item.kind !== "team" && !item.teamId);
    const results = await Promise.allSettled(personalContainers.map(async (container) => {
      const { notes, unreadable } = await readContainerObjects(container);
      return { container, notes, unreadable };
    }));
    if (results.some((result) => result.status === "rejected")) {
      setError("Some personal notebooks could not be loaded; the work queue may be incomplete.");
    }
    setQueueComplete(results.every((result) => result.status === "fulfilled" && result.value.unreadable === 0));
    const entries = results.flatMap((result) => result.status === "fulfilled"
      ? result.value.notes.map((note) => ({ note, container: result.value.container }))
      : []);
    setQueueEntries(entries);
  }
  async function openWorkQueue() {
    setShowNotebookNavigation(false);
    setView("workspace");
    setQueueMode(true);
    setBusy(true);
    try {
      await loadWorkQueue();
    } catch (error) {
      setError(error instanceof Error ? error.message : "Unable to load work queue");
    } finally {
      setBusy(false);
    }
  }
  async function selectQueueNote(entry: QueueEntry) {
    const loaded = await selectContainer(entry.container);
    if (!loaded) return;
    const note = loaded.find((candidate) => candidate.id === entry.note.id);
    if (note) await selectNote(note, entry.container);
    setQueueMode(true);
  }
  /** False when the open page could not be flushed and stays open. */
  async function selectNote(selection: Note, container: Container | null = selected): Promise<boolean> {
    const containerID = container?.id ?? "";
    // A late caller (a comment reply, a page creation) must not reopen a page under another notebook:
    // its edits would be sealed with that notebook's key and become unreadable in their own.
    if (container && (loadingContainerID.current ?? selectedRef.current?.id) !== containerID) return false;
    const previous = selectedNoteRef.current;
    if (previous && previous.id !== selection.id && !(await flushOpenPage())) return false;
    // Again after the flush: the user may have switched notebook while it ran.
    if (container && (loadingContainerID.current ?? selectedRef.current?.id) !== containerID) return false;
    // Search and resurfacing rows hold deferred copies; open the live entry.
    const note = previous?.id === selection.id ? previous : notesRef.current.find((entry) => entry.id === selection.id) ?? selection;
    selectedNoteRef.current = note;
    if (pageAttachments.current.noteID !== note.id) openPageAttachments(note.id);
    setSelectedNote(note);
    if (previous?.id !== note.id) {
      markDirty(false);
      setLastSavedAt(note.version > 0 ? note.updatedAt : "");
      const pending = await getQueuedSave(auth.user.id, note.id).catch(() => undefined);
      if (pending && selectedNoteRef.current?.id === note.id) {
        setSyncStatus(pending.conflicted || pending.gone ? "attention" : "local");
        setLastSavedAt("");
      }
    }
    // A later selection or notebook switch owns the panels below.
    const current = () => selectedNoteRef.current?.id === note.id;
    try { const conflicts = await objectConflicts(note.id); setConflicted((value) => { const next = new Set(value); if (conflicts.some((item) => !item.resolved)) next.add(note.id); else next.delete(note.id); return next; }); } catch { /* conflict metadata is advisory */ }
    try {
      const remote = await comments(note.id);
      const decoded: PlainComment[] = [];
      for (const item of remote) {
        try {
          const bytes = fromBase64(item.bodyCiphertext);
          const v1 = await v1ChildOpens(containerID, note.id, item.id, bytes);
          const decrypted = await openFirst(container ? readKeysFor(container, item.keyGeneration) : [], (key) => decryptComment(key, containerID, note.id, bytes, v1));
          decoded.push({
            id: item.id,
            authorUserId: item.authorUserId,
            username: item.username,
            body: decrypted.body,
            section: decrypted.section,
            createdAt: item.createdAt,
          });
        } catch {
          /* Ignore comments encrypted for another key. */
        }
      }
      if (current()) setCommentsForNote(decoded);
    } catch {
      if (current()) setCommentsForNote([]);
    }
    try {
      const remote = await objectAttachments(note.id);
      const decoded: PlainAttachment[] = [];
      for (const item of remote) {
        try {
          const meta = fromBase64(item.metadataCiphertext);
          const v1 = await v1ChildOpens(containerID, note.id, metaPin(item.id), meta);
          const metadata = await openFirst(container ? readKeysFor(container, item.keyGeneration) : [], (key) => decryptAttachmentMetadata(key, containerID, note.id, meta, v1));
          decoded.push({ id: item.id, ...metadata, keyGeneration: item.keyGeneration, page: note.id });
        } catch { /* Ignore metadata encrypted for another key. */ }
      }
      if (current()) setPageAttachments(note.id, decoded);
    } catch {
      if (current()) setPageAttachments(note.id, []);
    }
    return true;
  }
  // Notebooks without their key and name so far: no list shows one, and one that is undone never comes back with a late list.
  const unfinished = useRef(new Set<string>());
  /**
   * Creates a notebook, mints its first key before anything is written (the user's click is the consent;
   * an SSO session confirms the rotation with KySignOn) and seals its name with that key. The login key
   * never seals. A notebook that got no key is deleted while still blank (createKeyed); if that is refused it stays
   * unnamed and read-only until its owner reopens it. One that has its key stays, whatever became of its name. people: who else gets its key; with
   * anybody else among its members it is not created.
   */
  async function createNamed(create: () => Promise<Container>, name: string, people: ReadonlySet<string> = new Set()): Promise<Container> {
    // Checked before anything is created: a refused mint must not leave an unnamed notebook behind.
    if (!(await heldIdentity())) throw new Error(NO_KEY_HERE);
    if (liveRef.current === undefined) await refreshIdentity().catch(() => undefined);
    if (!recoverable(liveRef.current)) throw new Error(UNRECOVERABLE);
    // Reloaded or closed while the confirmation is open: nothing else would remove the notebook, still blank then.
    let making = "", left: Promise<void> | undefined;
    const leave = () => { if (making) { left = deleteBlankContainer(making, true); left.catch(() => undefined); } };
    addEventListener("pagehide", leave);
    const named = await createKeyed(create, async (created) => {
      making = created.id;
      unfinished.current.add(making);
      let found: ReturnType<typeof unkeyed> = {};
      const container = await syncKeys(created, false, () => false, true, people, (result) => { found = unkeyed(result, people); });
      const write = writeKeyFor(container);
      if (!write) throw new UnkeyedError(NOT_KEYED, found.why, found.joined);
      // Empty, so already migrated: its first name carries the marker.
      try {
        const encoded = base64(await encryptContainerMeta(write.key, container.id, name, true));
        const result = await sendContainerName({ container, generation: write.generation }, encoded, container.metaVersion);
        return { ...container, metaCiphertext: encoded, metaVersion: result.metaVersion, changeSeq: result.changeSeq };
      } catch (error) {
        throw new UnnamedError({ cause: error });
      }
    }, async (id) => {
      // A page that comes back from the browser's memory may have removed it already.
      if (!(await left?.then(() => true, () => false))) await deleteBlankContainer(id);
    }, (kept) => {
      unfinished.current.delete(kept.id);
      loads.listed();
      setItems((value) => value.some((entry) => entry.id === kept.id) ? value : [...value, kept]);
    }).finally(() => removeEventListener("pagehide", leave));
    unfinished.current.delete(named.id);
    await noteMigrated(named.id);
    setNotebookNames((value) => ({ ...value, [named.id]: name }));
    loads.listed();
    setItems((value) => [...value.filter((entry) => entry.id !== named.id), named]);
    return named;
  }
  async function newWorkspace() {
    const name = prompt("Notebook name", "My notebook")?.trim();
    if (!name) return;
    setBusy(true);
    try {
      await chooseNotebook(await createNamed(() => newContainer(floorSink, "workbook"), name));
    } catch (error) {
      setError(error instanceof Error ? error.message : "Unable to create notebook");
    } finally {
      setBusy(false);
    }
  }
  /** Hosted: a member's own team notebook, then straight on to its first person. Elsewhere an administrator creates it. */
  async function newTeam() {
    const name = prompt("Notebook name", "Team notebook")?.trim();
    if (!name) return;
    let team: Container;
    setBusy(true);
    try {
      team = await createNamed(() => newContainer(floorSink, "team"), name);
      await chooseNotebook(team);
    } catch (error) {
      setError(error instanceof Error ? error.message : "Unable to create team notebook");
      return;
    } finally {
      setBusy(false);
    }
    if (selectedRef.current?.id === team.id) await invite(team);
  }
  async function newTeamWorkspace(teamContainer: Container) {
    const name = prompt("Notebook name", "New notebook")?.trim();
    if (!name) return;
    setBusy(true);
    try {
      let named: ReadonlySet<string> = new Set();
      const made = await createFor(
        async () => (await members(teamContainer.id)).filter((member) => member.userId !== auth.user.id && member.approved !== false),
        (people, changed) => confirm(newTeamNotebook(people, changed)),
        (people) => createNamed(() => newContainer(floorSink, "workbook", teamContainer.id), name, named = new Set(people.map((member) => member.userId))),
      );
      if (made) await chooseNotebook(made, named);
    } catch (error) {
      setError(error instanceof Error ? error.message : "Unable to create team notebook");
    } finally {
      setBusy(false);
    }
  }
  async function renameWorkspace() {
    if (!selected) return;
    const name = prompt("Notebook name", notebookNames[selected.id] ?? "")?.trim();
    if (!name) return;
    setBusy(true);
    try {
      // Seal with the server's current generation, never this tab's possibly retired one.
      const fresh = await syncKeys(await currentContainer(selected.id));
      const write = writeKeyFor(fresh);
      if (!write) throw new Error(WAITING);
      // A marker another device wrote is kept.
      if (fresh.metaCiphertext) await openMeta(fresh).catch(() => undefined);
      const encrypted = await encryptContainerMeta(write.key, fresh.id, name, migrated.current.has(fresh.id));
      const encoded = base64(encrypted);
      // The tab's base version keeps a concurrent rename a conflict instead of overwriting it.
      const result = await sendContainerName({ container: fresh, generation: write.generation }, encoded, selected.metaVersion);
      const next = {
        ...fresh,
        metaCiphertext: encoded,
        metaVersion: result.metaVersion,
        changeSeq: result.changeSeq,
      };
      setNotebookNames((value) => ({ ...value, [selected.id]: name }));
      setItems((value) =>
        value.map((entry) => (entry.id === next.id ? next : entry)),
      );
      // Only if it is still open: a late rename must not switch the workspace back under another notebook's page.
      setSelected((value) => (value?.id === next.id ? next : value));
    } catch (error) {
      setError(
        error instanceof Error ? error.message : "Unable to rename notebook",
      );
    } finally {
      setBusy(false);
    }
  }
  /** Owners only (the server refuses others): the user types the name, and an old sign-in is asked to sign in again. */
  async function deleteWorkspace() {
    const container = selectedRef.current;
    if (!container) return;
    const name = nameOf(container);
    const typed = prompt(deleteNotebookPrompt(name, container.kind === "team"));
    if (typed === null) return;
    if (typed.trim() !== name.trim()) {
      setError("The name did not match, so nothing was deleted.");
      return;
    }
    setBusy(true);
    try {
      await deleteContainer(container.id);
    } catch (error) {
      if (error instanceof APIRequestError && error.status === 403 && error.message === "re-authentication required") {
        if (confirm(DELETE_NOTEBOOK_REAUTH)) onLogout();
      } else setError(error instanceof Error ? error.message : "Unable to delete notebook");
      return;
    } finally {
      setBusy(false);
    }
    // Its pages are gone for every member: nothing of it may be saved or shown any more. Everything
    // that reads the open notebook happens before the first await, so a switch the user makes
    // meanwhile is never flushed or reloaded through this (stale) closure.
    const gone = (entry: Container) => entry.id === container.id || entry.teamId === container.id;
    const goneIDs = new Set(items.filter(gone).map((entry) => entry.id).concat(container.id));
    setItems((value) => value.filter((entry) => !gone(entry)));
    // The user may have opened another notebook while the delete ran: that one, and its edits, stay.
    const open = loadingContainerID.current ?? selectedRef.current?.id;
    const wasOpen = Boolean(open && goneIDs.has(open));
    const cached = wasOpen ? notesRef.current.map((note) => note.id) : [];
    let reopen: Promise<unknown> = Promise.resolve();
    if (wasOpen) {
      markDirty(false);
      selectedNoteRef.current = null;
      setSelectedNote(null);
      history.replaceState(null, "", location.pathname + location.search);
      const next = items.find((entry) => !gone(entry));
      if (next) reopen = selectContainer(next);
      else {
        setSelected(null);
        patchNotes(() => []);
        patchSections(() => []);
        patchGroups(() => []);
      }
    }
    // Only by ID from here on: its cached pages, and unsent edits to them, which have nowhere to go.
    for (const id of cached) await deleteCachedNote(auth.user.id, id).catch(() => undefined);
    for (const item of (await pendingSaves().catch(() => [])).filter((item) => item.owner === auth.user.id)) {
      if (goneIDs.has(item.containerID)) await clearQueuedSave(item.owner, item.id, item.updatedAt).catch(() => undefined);
    }
    await reopen;
  }
  /** One notebook's plaintext export, built here; nothing new is sent to the server. Its keys are open already. */
  async function exportFiles(container: Container, name: string, toMarkdown: import("./exportNotebook").NotebookInput<{ id: string }>["toMarkdown"], folder?: string) {
    const { buildNotebookExport } = await import("./exportNotebook");
    const loaded = await readContainerObjects(container, "read");
    const done = migrated.current.has(container.id);
    const pageOf = (pageID: string) => loaded.notes.find((note) => note.id === pageID);
    const keysOf = (generation: number | undefined) => {
      const keys = readKeysFor(container, generation);
      if (!keys.length) throw new ExportError(NO_KEY);
      return keys;
    };
    return buildNotebookExport({
      name, ...loaded, toMarkdown,
      attachments: {
        list: async (pageID) => (await objectAttachments(pageID)).map((item) => ({ ...item, pageID })),
        open: async (item) => {
          const keys = keysOf(item.keyGeneration);
          const meta = fromBase64(item.metadataCiphertext);
          const metaV1 = await legacyChildOpens(pageOf(item.pageID), done, metaPin(item.id), meta);
          const metadata = await openFirst(keys, (key) => decryptAttachmentMetadata(key, container.id, item.pageID, meta, metaV1));
          try {
            const encrypted = await downloadAttachment(item.id);
            await checkAttachment(metadata, encrypted);
            const v1 = await legacyChildOpens(pageOf(item.pageID), done, item.id, encrypted);
            return { id: item.id, ...metadata, bytes: await openFirst(keys, (key) => decryptAttachment(key, container.id, item.pageID, encrypted, v1)) };
          } catch (error) {
            if (accessEnded(error)) throw error;
            throw new ExportError(exportReason(error), metadata.name);
          }
        },
      },
      comments: async (pageID) => {
        const found = [], missing: Missing[] = [];
        for (const item of await comments(pageID)) {
          try {
            const keys = keysOf(item.keyGeneration);
            const bytes = fromBase64(item.bodyCiphertext);
            const v1 = await legacyChildOpens(pageOf(pageID), done, item.id, bytes);
            const { body, section } = await openFirst(keys, (key) => decryptComment(key, container.id, pageID, bytes, v1));
            found.push({ id: item.id, author: item.username, section: section || undefined, createdAt: item.createdAt, text: body });
          } catch (error) {
            missing.push({ what: `A comment by ${item.username} on “${pageOf(pageID)?.title.trim() || "Untitled page"}”`, id: item.id, reason: exportReason(error) });
          }
        }
        return { found, missing };
      },
    }, undefined, folder);
  }
  /** How an export of this page ended; it stays on the page's next screen too (exportResult). */
  const ended = (text: string) => { exportResult = text; setError(text); };
  async function exportWorkspace() {
    if (!selected) return;
    const name = nameOf(selected);
    if (rolledBack(selected)) { setError(`The notebook “${name}” can't be exported: ${lockedOut(selected, undefined)}.`); return; }
    if (!confirm(`${EXPORT_WARNING}\n\nExport "${name}"?`)) return;
    setBusy(true);
    exportRunning = true;
    try {
      const { blockNoteMarkdown, safeName } = await import("./exportNotebook");
      const result = await exportFiles(selected, name, await blockNoteMarkdown());
      downloadFile(`${safeName(name, "notebook")}.zip`, zip(result.entries), "application/zip");
      ended(`Exported ${result.pages} pages.${result.missing.length ? ` ${result.missing.length} items could not be read. “Not exported.txt” in the file names them and says why.` : ""}`);
    } catch (error) {
      ended(accessEnded(error) ? EXPORT_ENDED : error instanceof Error ? error.message : "Unable to export notebook");
    } finally {
      setBusy(false);
      exportRunning = false;
    }
  }
  /** Why this browser can open nothing of a notebook whose key pass has just run, or "". */
  function lockedOut(container: Container, pass: KeySync | undefined): string {
    if (rolledBack(container)) return "the server reported an older state of its keys than this browser knows";
    if (container.sharedGeneration === 0 || ringsRef.current[container.id]?.size) return "";
    if (pass?.plan.kind === "untrusted" || (pass && declinedBy(pass).length)) return "its key comes from somebody whose encryption key you did not confirm";
    return "you never got its key; ask one of its owners to share it with you";
  }
  /**
   * Every notebook of the list in one zip, a folder each. Each gets the key pass that opening it runs, which may ask
   * to compare a colleague's key, but gives nobody a key. One that can't be opened, or no longer fits, is named with
   * the reason, on the page and in the file, and never stops the others.
   */
  async function exportAll() {
    const all = [...personal, ...teams.flatMap((team) => [team, ...teamWorkspaces(team.id)])];
    if (!confirm(`${EXPORT_WARNING}\n\nExport all ${all.length} notebooks?`)) return;
    setBusy(true);
    exportRunning = true;
    try {
      const { blockNoteMarkdown, namer, notExported, notExportedRoom, safeName } = await import("./exportNotebook");
      const toMarkdown = await blockNoteMarkdown();
      const file = zipFile({ reserve: notExportedRoom(all.length) }), folderName = namer(), left: Missing[] = [];
      folderName("", "Not exported", ".txt");
      let notebooks = 0, pages = 0, items = 0;
      for (const [at, listed] of all.entries()) {
        setError(`Exporting notebook ${at + 1} of ${all.length}. Keep this page open.`);
        let container = listed, name = nameOf(listed);
        try {
          let pass: KeySync | undefined;
          container = await syncKeys(listed, false, undefined, false, new Set(), (result) => { pass = result; }, true);
          if ((await pinStore.loadKeyState(container.id)).objects === 2) migrated.current.add(container.id);
          if (!notebookNames[container.id]) name = (await openName(container, true)).name || name;
          const locked = lockedOut(container, pass);
          if (locked) throw new ExportError(locked);
          const result = await exportFiles(container, name, toMarkdown, folderName("", safeName(name, "Notebook")));
          try { file.add(result.entries); } catch { throw new ExportError("the file would get too large with it; open it and use Export notebook"); }
          notebooks += 1;
          pages += result.pages;
          items += result.missing.length;
        } catch (error) {
          if (over()) return;
          if (accessEnded(error)) throw error;
          left.push({ what: `The notebook “${name}”`, id: listed.id, reason: exportReason(error) });
        }
      }
      if (notebooks) downloadFile(`${names.notes} export ${new Date().toISOString().slice(0, 10)}.zip`, file.finish(left.length ? [notExported(left)] : []), "application/zip");
      ended([
        `Exported ${notebooks} of ${all.length} notebooks, ${pages} pages.`,
        ...left.map((item) => `${item.what} is not in the file: ${item.reason}.`),
        items ? `${items} items could not be read. “Not exported.txt” in the notebook's folder names them and says why.` : "",
      ].filter(Boolean).join(" "));
    } catch (error) {
      ended(accessEnded(error) ? EXPORT_ENDED : error instanceof Error ? error.message : "Unable to export the notebooks");
    } finally {
      setBusy(false);
      exportRunning = false;
    }
  }
  async function newNote() {
    if (!selected || keyWait || readOnly()) return;
    setBusy(true);
    try {
      // The open page's pending edit goes first, as on any other page switch.
      if (!(await flushOpenPage())) return;
      // Before createObject: an exhausted order key must not leave an empty object behind.
      const order = endOrder(pagesInSection(notesRef.current, sectionsRef.current, sectionID));
      const object = await createObject(selected.id);
      if ((loadingContainerID.current ?? selectedRef.current?.id) !== selected.id) {
        // The user left the notebook meanwhile: never open the new page under another one's key.
        await deleteObject(object.id).catch(() => undefined);
        return;
      }
      const note: Note = {
        id: object.id,
        title: "Untitled page",
        body: stringifyCanvasPage(emptyCanvasPage()),
        section: sectionID === QUICK_NOTES ? undefined : sectionID,
        order,
        legacy: {},
        version: 0,
        updatedAt: new Date().toISOString(),
      };
      patchNotes((value) => [note, ...value]);
      selectedNoteRef.current = note;
      openPageAttachments(note.id, true);
      setSelectedNote(note);
      markDirty(true);
      persistDraft(note);
      await save(note, true);
    } catch (error) {
      setError(
        error instanceof Error ? error.message : "Unable to create note",
      );
    } finally {
      setBusy(false);
    }
  }
  /** Returns the page it sent (saved, queued or kept as a conflict draft); undefined if nothing was. */
  async function saveNow(note: Note, automatic = false): Promise<Note | undefined> {
    // A viewer's or commenter's page write would be refused and queued forever.
    if (!selected || !writer(openRoleRef.current)) return undefined;
    if (!automatic) setBusy(true);
    try {
      const write = localKeyFor(selected) ?? notSaved();
      let prepared: PendingSave | undefined;
      const uncached = await cacheMiss(async () => {
        prepared = await prepareDraft({owner:auth.user.id, containerID:selected.id, note, write});
        await putDraft(prepared);
      });
      const item = prepared ?? notSaved();
      const encrypted = item.payload;
      const savedAt = item.updatedAt;
      const containerID = selected.id;
      if (write.generation === WAITING_GENERATION) {
        // No key for the current generation: queue the edit; the drain re-seals it once keys arrive.
        await queueSave({ id: note.id, containerID, version: note.version, payload: encrypted, updatedAt: savedAt, keyGeneration: write.generation, owner: auth.user.id }).catch(notSaved);
        setSyncStatus("local");
        setError(queuedNotice(stewardHere(selected)));
        return note;
      }
      try {
        const result = await sendObject({ container: selected, generation: write.generation }, note.id, encrypted, note.version);
        heldConflicts.current.delete(item.id);
        const unsettled = await cacheMiss(() => settleDraft(item, result.version));
        setCommitToastAt(Date.now());
        setConflicted((value) => { const next = new Set(value); next.delete(note.id); return next; });
        const saved = { ...note, version: result.version, updatedAt: savedAt };
        setLastSavedAt(savedAt);
        setSyncStatus("saved");
        if (uncached || unsettled) setError(UNCACHED);
        // Edits or a move may have landed while the request was in flight:
        // carry only the version forward, never the sent content.
        patchNotes((value) => carrySaved(value, saved.id, saved));
        carryDuringLoad(saved.id, saved);
        setQueueEntries((entries) => entries.flatMap((entry) => {
          if (entry.note.id !== saved.id) return [entry];
          return openTaskNotes(indexNotes([saved])).length ? [{ ...entry, note: saved }] : [];
        }));
        const open = selectedNoteRef.current;
        if (open?.id === saved.id) {
          const [carried] = carrySaved([open], saved.id, saved);
          selectedNoteRef.current = carried;
          setSelectedNote(carried);
          if (samePayload(open, note)) markDirty(false);
        }
      } catch (error) {
        if (error instanceof APIRequestError && error.code === "version_conflict") {
          heldConflicts.current.set(item.id, item);
          setConflicted((value) => new Set(value).add(note.id));
          setSyncStatus("attention");
          setError(noteConflictMessage(uncached));
          await replaceQueuedSave(item, { ...item, conflicted: true }).catch(() => undefined);
        } else {
          // A page deleted elsewhere: kept, never sent, and listed under Unsent edits.
          const gone = error instanceof APIRequestError && error.code === "not_found" ? { gone: true as const } : {};
          await queueSave({ ...item, ...gone }).catch(notSaved);
          syncChannel.current?.postMessage({ type: "queued", id: note.id });
          setSyncStatus("local");
          // The notebook's key generation moved on (or this tab's floor did): the queue re-encrypts the change for it.
          if ((error instanceof APIRequestError && error.code === "already_exists") || error instanceof KeysWaitingError) void drainQueue();
          else if (error instanceof APIRequestError && error.code === "not_found") {
            setSyncStatus("attention");
            setError(PAGE_GONE);
          } else {
            // Signed out, storage full, page too large: retrying alone never sends it, so say why.
            const refused = saveRefusal(error instanceof APIRequestError ? error.code : undefined);
            if (refused) setSyncStatus("attention");
            setError(refused ?? "Saved locally; encrypted change queued for the server.");
          }
        }
      }
      return note;
    } catch (error) {
      setError(error instanceof Error ? error.message : "Unable to save note");
      return undefined;
    } finally {
      if (!automatic) setBusy(false);
    }
  }

  function chained<T>(task: () => T | Promise<T>): Promise<T> {
    const run = saveChain.current.then(task);
    saveChain.current = run.then(() => {}, () => {});
    return run;
  }

  function save(note: Note, automatic = false) {
    return chained(() => {
      const current = selectedNoteRef.current;
      if (!current || current.id !== note.id) return;
      // Use the latest in-memory note when an older autosave was waiting in
      // the chain. This keeps the server request/version aligned with the
      // document currently shown in the editor.
      return saveNow(current, automatic);
    });
  }

  /** Leaving the open page. False keeps it open and dirty; callers must not switch away then. */
  async function flushOpenPage(): Promise<boolean> {
    if (!dirtyRef.current) return true;
    const state = await flushUntilStable(() => selectedNoteRef.current, (open) => save(open, true), FLUSH_ROUNDS);
    // A failed save already reported why.
    if (state === "busy") setError("This page is still saving. Try again in a moment.");
    return state === "done";
  }

  /** Queues one drain behind pending saves; a drain already waiting there sees new entries. */
  function drainQueue() {
    if (draining.current || auth.exportOnly) return;
    draining.current = true;
    void chained(drainNow);
  }
  async function drainNow() {
    try {
      // Only this account's edits: another account's entry could be sent, misattributed, to a notebook both share.
      // previousKey: sealed for a key a reset replaced; never sent (Settings → Unsent edits lists it).
      const queued = (await pendingSaves()).filter((item) => item.owner === auth.user.id).filter((item) => !item.previousKey);
      if (!queued.length) return;
      setSyncStatus("syncing");
      let remaining = false;
      let attention = false;
      // One key pass per container per drain.
      const synced = new Map<string, Promise<Container | undefined>>();
      for (const queuedItem of queued) {
        // gone: its page was deleted elsewhere; listed under Unsent edits, never sent, and never "saved".
        if (queuedItem.gone || queuedItem.conflicted || sameDraft(heldConflicts.current.get(queuedItem.id), queuedItem)) {
          if (queuedItem.gone || !(await takeServerStructure(queuedItem))) attention = true;
          continue;
        }
        let item = queuedItem;
        try {
          // Only ciphertext sealed for the current write key ever leaves: anything else is re-sealed
          // first or stays queued (waiting for keys). An edit for a notebook this user lost waits here
          // until Settings → Unsent edits exports or discards it. Waiting edits are sealed with the identity's
          // waiting key.
          // Its first call reads the notebook: an ended session or a forced password change is refused here.
          const ready = await sendable(item, synced).catch((error: unknown) => {
            const refused = saveRefusal(error instanceof APIRequestError ? error.code : undefined);
            if (refused) { attention = true; setError(refused); }
            return undefined;
          });
          if (!ready) {
            remaining = true;
            continue;
          }
          item = ready.item;
          const result = await sendObject({ container: ready.container, generation: item.keyGeneration! }, item.id, item.payload, item.version);
          // A newer save of the same page may have been queued while this one was in flight.
          heldConflicts.current.delete(item.id);
          await settleDraft(item, result.version);
          const saved = { version: result.version, updatedAt: item.updatedAt };
          patchNotes((value) => carrySaved(value, item.id, saved));
          carryDuringLoad(item.id, saved);
          patchSections((value) => value.map((entry) => entry.id === item.id ? { ...entry, version: result.version } : entry));
          patchGroups((value) => value.map((entry) => entry.id === item.id ? { ...entry, version: result.version } : entry));
          const open = selectedNoteRef.current;
          // The open page may hold newer edits than the queued payload, so it stays dirty.
          if (open?.id === item.id) {
            const [carried] = carrySaved([open], item.id, saved);
            selectedNoteRef.current = carried;
            setSelectedNote(carried);
            setLastSavedAt(item.updatedAt);
          }
        } catch (error) {
          if (error instanceof APIRequestError && error.code === "version_conflict") {
            heldConflicts.current.set(item.id, item);
            const held = { ...item, conflicted: true as const };
            await replaceQueuedSave(item, held).catch(() => undefined);
            if (await takeServerStructure(held)) continue;
            setConflicted((value) => new Set(value).add(item.id));
            attention = true;
            setError(noteConflictMessage(false));
          } else {
            // A section or group deleted elsewhere: nothing to export, so it goes here too. While that is
            // not certain the edit stays as it is, and the next drain asks again.
            const taken = error instanceof APIRequestError && error.code === "not_found" ? await takeServerStructure(item) : undefined;
            if (taken) continue;
            if (taken === false) remaining = true;
            else if (error instanceof APIRequestError && (error.code === "not_found" || error.code === "forbidden")) {
              // Its page was deleted elsewhere, or this user may no longer edit it (now a viewer or
              // commenter): kept under Unsent edits, never sent again.
              await replaceQueuedSave(item, { ...item, gone: true });
              attention = true;
              setError(error.code === "forbidden" ? ROLE_LOST : PAGE_GONE);
            } else {
              // A retired generation (already_exists): the next drain reads the container again and re-seals it.
              // A refusal a retry cannot fix stays queued too, but says why.
              const refused = saveRefusal(error instanceof APIRequestError ? error.code : undefined);
              if (refused) { attention = true; setError(refused); } else remaining = true;
            }
          }
        }
      }
      setSyncStatus(attention ? "attention" : remaining ? "local" : "saved");
    } catch {
      setSyncStatus("local");
    } finally {
      draining.current = false;
    }
  }
  /** The background pass before something queued is sent. While it can only wait for somebody else's browser, one look at this browser's envelopes may do instead (passUnlessSame). */
  async function passToSend(container: Container): Promise<Container> {
    const pass = () => syncKeys(container, true);
    if (!auth.sso || !floorFor(container) || writeKeyFor(container)) return pass();
    return passUnlessSame(container, ownOpened.current.get(container.id), heldIdentity, () => keyAPI.envelopes(container.id), pass);
  }
  /**
   * A queued save as it may be sent now (readyToSend against the container's current state and
   * this tab's floor), re-sealed for the current write key if needed; undefined keeps it queued.
   * Waiting edits are sealed with the identity's waiting key.
   */
  async function sendable(item: PendingSave, synced: Map<string, Promise<Container | undefined>>): Promise<{ item: PendingSave; container: Container } | undefined> {
    // One background key pass per container per drain; it never opens a dialog.
    if (!synced.has(item.containerID)) synced.set(item.containerID, currentContainer(item.containerID).then(async (found) => {
      // A recovered cache is not writer authority. Unknown/read-only membership
      // leaves the draft local; a later promotion can make it sendable again.
      const role = (await members(found.id)).find((member) => member.userId === auth.user.id)?.role;
      return role && writer(role) ? passToSend(found) : undefined;
    }));
    const container = await synced.get(item.containerID)!;
    if (!container) return undefined;
    adoptGenerations(container);
    const ready = await readyToSend(item, container, floorFor(container), writeKeyFor(container), ringsRef.current[container.id] ?? noKeys, waitingRef.current);
    if (!ready) return undefined;
    // Only drained (owned) entries reach here; a re-sealed copy carries the owner. It replaces the
    // entry only while it is still the one read: a newer save stays.
    const sealed = ready === item ? item : { ...ready, owner: auth.user.id };
    if (sealed === item || (await replaceQueuedSave(item, sealed))) return { item: sealed, container };
    return undefined;
  }
  async function remove(note: Note) {
    if (readOnly() || !confirm("Delete this page?")) return;
    try {
      await deleteObject(note.id);
      if (selectedNoteRef.current?.id === note.id) { selectedNoteRef.current = null; markDirty(false); }
      patchNotes((value) => value.filter((entry) => entry.id !== note.id));
      setSelectedNote(null);
      await forgetDeleted(note.id);
    } catch (error) {
      setError(
        error instanceof Error ? error.message : "Unable to delete note",
      );
    }
  }
  /** After deleting an object here: its unsent edits go with it, those that saves under way still leave included. */
  async function forgetDeleted(id: string) {
    await chained(async () => {
      await cacheChain.current;
      await deleteCachedNote(auth.user.id, id);
      await savedIfNothingWaits();
    }).catch(() => undefined); // left behind, it is listed under Unsent edits after the next drain
    unheldConflict(id);
  }
  /** Another edit may still wait for the server: only the last one ends "Needs attention" or "Saved locally". */
  async function savedIfNothingWaits() {
    if (!(await pendingSaves()).filter((item) => item.owner === auth.user.id).length) setSyncStatus("saved");
  }
  function unheldConflict(id: string) {
    heldConflicts.current.delete(id);
    setConflicted((value) => { if (!value.has(id)) return value; const next = new Set(value); next.delete(id); return next; });
  }
  /**
   * A change to a section or group that another device changed first: unlike a page it has no copy to keep, so the
   * server's version is taken and the person told. The edit stays queued otherwise: undefined for a page, false while the
   * server's version cannot be read, also because this user lost the notebook.
   */
  async function takeServerStructure(item: PendingSave): Promise<boolean | undefined> {
    const container = selectedRef.current?.id === item.containerID ? selectedRef.current : await currentContainer(item.containerID).catch(() => undefined);
    if (!container) return false;
    const mine = await openFirst(ownCopyKeysFor(container, item.keyGeneration), (key) => decryptObject(key, item.containerID, item.id, item.payload, true)).catch(() => undefined);
    if (mine?.type !== "section" && mine?.type !== "group") return undefined;
    try {
      const server = await readObject(item.id).catch((error: unknown) => {
        if (error instanceof APIRequestError && error.code === "not_found") return undefined; // deleted there
        throw error;
      });
      // The answer is the same for a notebook this user can no longer open: that throws here.
      if (!server) await currentContainer(item.containerID);
      const theirs = server && await openFirst(readKeysFor(container, server.keyGeneration), (key) => decryptObject(key, item.containerID, item.id, server.bytes, !migrated.current.has(item.containerID)));
      if (server && theirs?.type !== mine.type) return false;
      await settleDraft(item);
      unheldConflict(item.id);
      if ((loadingContainerID.current ?? selectedRef.current?.id) === item.containerID) {
        const taken = <T extends Section | Group>(value: T[]) => value.flatMap((entry) => entry.id !== item.id ? [entry] : server && theirs ? [{ ...entry, ...theirs, id: item.id, version: server.version } as T] : []);
        patchSections(taken);
        patchGroups(taken);
      }
      setError((server ? structureTaken : structureDeleted)(mine.type, mine.title));
      return true;
    } catch {
      return false;
    }
  }
  function persistDraft(note: Note) {
    if (!selected) return;
    const containerID = selected.id;
    const write = localKeyFor(selected);
    if (!write) return;
    void cacheWrite(async () => {
      const item = await prepareDraft({owner:auth.user.id, containerID, note, write});
      await putNote(auth.user.id, { ...item, unsent: true });
    }).catch(() => {});
  }
  /** Encrypted write for an object that is not the open page (sections, moved pages). */
  async function writeObject(id: string, version: number, payload: ObjectPayload): Promise<number | null> {
    if (!selected) return null;
    const write = localKeyFor(selected) ?? notSaved();
    const containerID = selected.id;
    let prepared: PendingSave | undefined;
    const uncached = await cacheMiss(async () => {
      prepared = await prepareObjectDraft({ owner: auth.user.id, containerID, id, version, content: payload, write });
      await putDraft(prepared);
    });
    const item = prepared ?? notSaved();
    const encrypted = item.payload, updatedAt = item.updatedAt;
    if (write.generation === WAITING_GENERATION) {
      await queueSave({ id, containerID, version, payload: encrypted, updatedAt, keyGeneration: write.generation, owner: auth.user.id }).catch(notSaved);
      setSyncStatus("local");
      setError(queuedNotice(stewardHere(selected)));
      return null;
    }
    try {
      const result = await sendObject({ container: selected, generation: write.generation }, id, encrypted, version);
      heldConflicts.current.delete(item.id);
      const unsettled = await cacheMiss(() => settleDraft(item, result.version));
      carryDuringLoad(id, { version: result.version, updatedAt });
      if (uncached || unsettled) setError(UNCACHED);
      return result.version;
    } catch (error) {
      if (error instanceof APIRequestError && error.code === "version_conflict") {
        heldConflicts.current.set(item.id, item);
        setConflicted((value) => new Set(value).add(id));
        setSyncStatus("attention");
        setError("This item changed on another device. Reopen the notebook before changing it again.");
        const held = { ...item, conflicted: true as const };
        await replaceQueuedSave(item, held).catch(() => undefined);
        if (payload.type !== "page" && await takeServerStructure(held)) await savedIfNothingWaits().catch(() => undefined);
      } else {
        await queueSave(item).catch(notSaved);
        syncChannel.current?.postMessage({ type: "queued", id });
        const refused = saveRefusal(error instanceof APIRequestError ? error.code : undefined);
        setSyncStatus(refused ? "attention" : "local");
        if (refused) setError(refused);
        if ((error instanceof APIRequestError && error.code === "already_exists") || error instanceof KeysWaitingError) void drainQueue();
      }
      return null;
    }
  }

  /**
   * Chained encrypted write of a section or group, from its newest local copy; resolves true once saved.
   */
  function updateStructure(kind: "section" | "group", id: string, change: Partial<Pick<SectionPayload, "title" | "color" | "order" | "group">>) {
    if (readOnly()) return Promise.resolve(false);
    const patch = (update: <T extends Section | Group>(value: T[]) => T[]) => (kind === "section" ? patchSections(update) : patchGroups(update));
    patch((value) => value.map((entry) => (entry.id === id ? { ...entry, ...change } : entry)));
    return chained(async () => {
      const current = kind === "section" ? sectionsRef.current.find((entry) => entry.id === id) : groupsRef.current.find((entry) => entry.id === id);
      if (!current) return false;
      const { id: _id, version, ...payload } = current;
      const saved = await writeObject(id, version, payload);
      if (saved !== null) patch((value) => value.map((entry) => (entry.id === id ? { ...entry, version: saved } : entry)));
      return saved !== null;
    });
  }

  // A load queues one background migration pass; it runs once that load has rendered, so its writes use
  // the loaded notebook (writeObject reads this render's selected).
  const migrationDue = useRef<{ containerID: string; objects: LoadedObject[]; unreadable: number } | undefined>(undefined);
  const [migrationTick, setMigrationTick] = useState(0);
  const migrating = useRef(false);
  useEffect(() => {
    const due = migrationDue.current;
    migrationDue.current = undefined;
    if (!due || migrating.current || selected?.id !== due.containerID || !writeKeyFor(selected)) return;
    migrating.current = true;
    void migrateOpen(selected, due).then((result) => {
      if (result === "conflicts" && selectedRef.current?.id === due.containerID) setError(MIGRATION_CONFLICTS);
    }, () => undefined).finally(() => { migrating.current = false; });
  }, [migrationTick]);
  /** migrate.ts on the open notebook; it stops writing once the user leaves it. */
  function migrateOpen(container: Container, due: { objects: LoadedObject[]; unreadable: number }) {
    const here = () => selectedRef.current?.id === container.id;
    return migrateNotebook(due.objects, due.unreadable, migrated.current.has(container.id), {
      pins: (pageID) => childPins(container, pageID),
      legacyConflict: async (pageID) => {
        for (const conflict of (await objectConflicts(pageID)).filter((item) => !item.resolved)) {
          const bytes = await conflictCiphertext(conflict.id);
          const keys = readKeysFor(container, conflict.keyGeneration);
          // Without its generation's key this browser cannot tell: the pass stays partial until the keys arrive.
          if (!keys.length) throw new Error("conflict key missing");
          const opens = (v1: boolean) => openFirst(keys, (key) => decryptObject(key, container.id, pageID, bytes, v1)).then(() => true, () => false);
          if (!(await opens(false)) && (await opens(true))) return true;
        }
        return false;
      },
      savePage: async (id, legacy) => here() && pinPage(id, legacy),
      saveStructure: async (kind, id) => here() && updateStructure(kind, id, {}),
      mark: async () => {
        const current = selectedRef.current;
        const name = namesRef.current[container.id];
        const write = current?.id === container.id ? writeKeyFor(current) : undefined;
        if (!current || !write || name === undefined) return false;
        const encoded = base64(await encryptContainerMeta(write.key, container.id, name, true));
        const result = await sendContainerName({ container: current, generation: write.generation }, encoded, current.metaVersion);
        await noteMigrated(container.id);
        const next = { metaCiphertext: encoded, metaVersion: result.metaVersion, changeSeq: result.changeSeq };
        setItems((value) => value.map((entry) => (entry.id === container.id ? { ...entry, ...next } : entry)));
        setSelected((value) => (value?.id === container.id ? { ...value, ...next } : value));
        return true;
      },
    });
  }
  /**
   * A page's v1 children that open with this notebook's keys, pinned by the SHA-256 of their ciphertext as
   * stored (attachment bytes downloaded and hashed here, never the server's digest). Children opening as
   * v2 need no pin; children that open in neither form are not pinned, and stay unreadable.
   */
  async function childPins(container: Container, pageID: string): Promise<Legacy> {
    const pins: Legacy = {};
    const opens = (generation: number | undefined, open: (key: KeyRef) => Promise<unknown>) => openFirst(readKeysFor(container, generation), open).then(() => true, () => false);
    const onlyV1 = async (generation: number | undefined, open: (key: KeyRef, v1: boolean) => Promise<unknown>) =>
      !(await opens(generation, (key) => open(key, false))) && opens(generation, (key) => open(key, true));
    for (const item of await comments(pageID)) {
      const bytes = fromBase64(item.bodyCiphertext);
      if (await onlyV1(item.keyGeneration, (key, v1) => decryptComment(key, container.id, pageID, bytes, v1))) pins[item.id] = await digestSha256Hex(bytes);
    }
    for (const item of await objectAttachments(pageID)) {
      const meta = fromBase64(item.metadataCiphertext);
      if (!(await onlyV1(item.keyGeneration, (key, v1) => decryptAttachmentMetadata(key, container.id, pageID, meta, v1)))) continue;
      // Bytes and metadata are pinned separately, so neither can be swapped in from another attachment.
      const bytes = await downloadAttachment(item.id);
      if (!(await opens(item.keyGeneration, (key) => decryptAttachment(key, container.id, pageID, bytes, true)))) continue;
      pins[item.id] = await digestSha256Hex(bytes);
      pins[metaPin(item.id)] = await digestSha256Hex(meta);
    }
    return pins;
  }
  /** A page re-saved v2 carrying its pins, from its newest local copy; true once saved on the server. */
  function pinPage(id: string, legacy: Legacy): Promise<boolean> {
    return chained(async () => {
      patchNotes((value) => editEntry(value, id, { legacy }));
      const open = selectedNoteRef.current;
      if (open?.id === id) {
        // The open page's own save carries the pins; the next load confirms it.
        const next = { ...open, legacy };
        selectedNoteRef.current = next;
        setSelectedNote(next);
        persistDraft(next);
        await saveNow(next, true);
        return false;
      }
      const entry = notesRef.current.find((note) => note.id === id);
      if (!entry) return false;
      const next = newestCopy(entry, await otherTabDraft(id));
      const saved = await writeObject(id, next.version, notePayload(next));
      if (saved !== null) patchNotes((value) => carrySaved(value, id, { version: saved }));
      return saved !== null;
    });
  }

  /** The shared cache's copy of a page; another tab may have written it. */
  async function otherTabDraft(id: string) {
    if (!selected) return undefined;
    const cached = await getNote(auth.user.id, id).catch(() => undefined);
    if (!cached) return undefined;
    const containerID = selected.id;
    const payload = await openFirst(ownCopyKeysFor(selected, cached.keyGeneration), (key) => decryptObject(key, containerID, id, cached.payload, true)).catch(() => undefined);
    return payload?.type === "page" ? { version: cached.version, title: payload.title, body: payload.body } : undefined;
  }

  async function placePage(id: string, placement: { section?: string; order?: string; level?: 0 | 1 | 2 }) {
    if (readOnly()) return;
    // An undefined level keeps the page's own; an undefined section means Quick Notes.
    const { level, ...rest } = placement;
    const change = level === undefined ? rest : placement;
    patchNotes((value) => editEntry(value, id, change));
    const open = selectedNoteRef.current;
    if (open?.id === id) {
      const next = { ...open, ...change };
      selectedNoteRef.current = next;
      setSelectedNote(next);
      // Dirty, so leaving the page before the queued save runs still flushes the move.
      markDirty(true);
      persistDraft(next);
      await save(next, true);
      return;
    }
    const entry = notesRef.current.find((note) => note.id === id);
    if (!entry) return;
    const next = newestCopy(entry, await otherTabDraft(id));
    patchNotes((value) => editEntry(value, id, { title: next.title, body: next.body }));
    const saved = await writeObject(id, next.version, notePayload(next));
    if (saved !== null) patchNotes((value) => carrySaved(value, id, { version: saved }));
  }
  const orderedSections = useMemo(() => sortedSections(sections), [sections]);
  const groupSections = useMemo(() => orderedSections.filter((entry) => sectionGroup(entry, parents) === groupID), [orderedSections, parents, groupID]);
  const childGroups = useMemo(() => groups.filter((entry) => parents.get(entry.id) === groupID).sort(compareOrdered), [groups, parents, groupID]);
  /** Sorted sections or groups directly inside `parent`, read at run time. */
  function siblings(kind: "section" | "group", parent: string | undefined): Array<Section | Group> {
    const current = groupParents(groupsRef.current);
    return kind === "section"
      ? sortedSections(sectionsRef.current).filter((entry) => sectionGroup(entry, current) === parent)
      : groupsRef.current.filter((entry) => current.get(entry.id) === parent).sort(compareOrdered);
  }
  async function newStructure(kind: "section" | "group") {
    // Before createObject: no empty object is left behind while keys are missing.
    if (!selected || readOnly()) return;
    setBusy(true);
    try {
      const parent = groupID;
      const order = endOrder(siblings(kind, parent));
      const object = await createObject(selected.id, "folder");
      if ((loadingContainerID.current ?? selectedRef.current?.id) !== selected.id) {
        // The user left the notebook meanwhile: never list (and later seal) it under another one's key.
        await deleteObject(object.id).catch(() => undefined);
        return;
      }
      const base = { id: object.id, version: object.version, order, group: parent };
      if (kind === "section") {
        patchSections((value) => [...value, { ...base, type: "section", title: "New section", color: SECTION_COLORS[value.length % SECTION_COLORS.length] }]);
        showSection(object.id);
      } else {
        patchGroups((value) => [...value, { ...base, type: "group", title: "New group", color: SECTION_COLORS[value.length % SECTION_COLORS.length] }]);
      }
      await updateStructure(kind, object.id, {});
    } catch (error) {
      setError(error instanceof Error ? error.message : `Unable to create ${kind}`);
    } finally {
      setBusy(false);
    }
  }
  const reportSection = (error: unknown) => setError(error instanceof Error ? error.message : "Unable to update section or group");
  function renameStructure(kind: "section" | "group", entry: Section | Group) {
    if (readOnly()) return;
    const title = prompt(kind === "section" ? "Section name" : "Group name", entry.title)?.trim();
    if (title) void updateStructure(kind, entry.id, { title }).catch(reportSection);
  }
  async function removeSection(section: Section) {
    if (readOnly()) return;
    const count = pagesInSection(notes, sections, section.id).length;
    if (!confirm(`Delete section "${section.title}"? Its ${count} page${count === 1 ? "" : "s"} will move to Quick Notes.`)) return;
    try {
      await deleteObject(section.id);
      patchSections((value) => value.filter((entry) => entry.id !== section.id));
      showSection(QUICK_NOTES);
      await forgetDeleted(section.id);
    } catch (error) {
      setError(error instanceof Error ? error.message : "Unable to delete section");
    }
  }
  /** Children move up one level first; a failed write stops before the delete, so nothing is lost. */
  async function removeGroup(group: Group) {
    if (readOnly() || !confirm(`Delete group "${group.title || "Untitled group"}"? Its sections and groups move up one level.`)) return;
    setBusy(true);
    try {
      const parent = groupParents(groupsRef.current).get(group.id);
      for (const kind of ["section", "group"] as const) {
        for (const child of siblings(kind, group.id)) {
          if (!(await updateStructure(kind, child.id, { group: parent }))) {
            setError((value) => value || "Could not move everything out of the group, so it was kept. Try again.");
            return;
          }
        }
      }
      await deleteObject(group.id);
      patchGroups((value) => value.filter((entry) => entry.id !== group.id));
      setGroupID((value) => (value === group.id ? parent : value));
      await forgetDeleted(group.id);
    } catch (error) {
      setError(error instanceof Error ? error.message : "Unable to delete group");
    } finally {
      setBusy(false);
    }
  }
  async function moveStructure(kind: "section" | "group", id: string, index: number) {
    const entry = kind === "section" ? sectionsRef.current.find((item) => item.id === id) : groupsRef.current.find((item) => item.id === id);
    if (!entry) return;
    const parent = kind === "section" ? sectionGroup(entry, parents) : parents.get(id);
    for (const update of reorder(siblings(kind, parent), id, index)) await updateStructure(kind, update.id, { order: update.order }).catch(reportSection);
  }
  async function moveIntoGroup(kind: "section" | "group", id: string, target: string | undefined) {
    if (kind === "group" && !groupMoveAllowed(id, target, groupParents(groupsRef.current))) {
      setError(`A group cannot move into itself or its own groups, or nest deeper than ${MAX_GROUP_DEPTH} levels.`);
      return;
    }
    const order = endOrder(siblings(kind, target).filter((entry) => entry.id !== id));
    await updateStructure(kind, id, { group: target, order }).catch(reportSection);
    if (kind === "section" && id === sectionID) setGroupID(target);
  }
  async function selectSection(id: string) {
    if (id === sectionID) return showSection(id);
    // Leaving the open page: finish its save first, as selectNote does.
    if (!(await flushOpenPage())) return;
    selectedNoteRef.current = null;
    setSelectedNote(null);
    showSection(id);
    // As in OneNote, a section opens on its first page.
    const first = pagesInSection(notesRef.current, sectionsRef.current, id)[0];
    if (first) await selectNote(first);
  }
  /** Shows a group's tabs and its first section; a group without sections shows no pages. */
  async function openGroup(id: string | undefined) {
    if (groupOfSection(sectionID, sections, parents) === id) return setGroupID(id);
    const first = orderedSections.find((entry) => sectionGroup(entry, parents) === id)?.id ?? (id === undefined ? QUICK_NOTES : undefined);
    if (first !== undefined) return selectSection(first);
    if (!(await flushOpenPage())) return;
    setSelectedNote(null);
    setGroupID(id);
  }
  const groupTrail = selected
    ? [{ id: undefined, title: nameOf(selected) }, ...groupPath(groupID, parents).map((id) => ({ id, title: groups.find((entry) => entry.id === id)?.title || "Untitled group" }))]
    : [];
  const moveChain = useRef(Promise.resolve());
  const pageSection = (page: { section?: string }) =>
    page.section && sectionsRef.current.some((entry) => entry.id === page.section) ? page.section : QUICK_NOTES;
  function onMoveChain(work: () => Promise<void>) {
    const run = moveChain.current.then(work);
    moveChain.current = run.catch(() => {});
    return run.catch((error) => setError(error instanceof Error ? error.message : "Unable to move page"));
  }
  /** Moves the block headed by `pageID` before page `beforeID` in `target`, or to its end. */
  function movePage(pageID: string, target: string, beforeID: string | null) {
    return onMoveChain(async () => {
      if (readOnly()) return;
      const page = notesRef.current.find((note) => note.id === pageID);
      if (!page) return;
      const source = pagesInSection(notesRef.current, sectionsRef.current, pageSection(page));
      const levels = displayLevels(source);
      const [start, end] = blockRange(levels, source.findIndex((note) => note.id === pageID));
      const block = source.slice(start, end);
      const inBlock = new Set(block.map((note) => note.id));
      const list = pagesInSection(notesRef.current, sectionsRef.current, target).filter((note) => !inBlock.has(note.id));
      const before = beforeID === null ? -1 : list.findIndex((note) => note.id === beforeID);
      const section = target === QUICK_NOTES ? undefined : target;
      for (const update of placeBlock(list, block, levels.slice(start, end), before < 0 ? list.length : before)) {
        const entry = notesRef.current.find((note) => note.id === update.id);
        await placePage(update.id, inBlock.has(update.id)
          ? { section, order: update.order, level: update.level }
          : { section: entry?.section, order: update.order });
      }
    });
  }
  function indentPage(pageID: string, delta: 1 | -1) {
    return onMoveChain(async () => {
      if (readOnly()) return;
      const page = notesRef.current.find((note) => note.id === pageID);
      if (!page) return;
      const list = pagesInSection(notesRef.current, sectionsRef.current, pageSection(page));
      const level = shiftLevel(list, list.findIndex((note) => note.id === pageID), delta);
      if (level === undefined) return;
      // Indenting under a collapsed parent must not hide the row being worked on.
      revealPage(list.map((note) => (note.id === pageID ? { ...note, level } : note)), pageID);
      await placePage(pageID, { section: page.section, order: page.order, level });
    });
  }
  /** OneNote model: the server version stays the page; every rejected version becomes a copy after it. */
  /**
   * Keeps one rejected version as a page next to original. True only once the copy is saved on the
   * server: writeObject returns null for a copy that was only queued or kept locally, and then this
   * is false, so the caller never resolves the record while the copy exists only in this browser.
   */
  async function placeConflictCopy(containerID: string, original: Pick<Note, "id" | "section" | "order" | "level">, payload: PagePayload, sameNotebook: () => boolean = () => true): Promise<boolean> {
    const { page, moves } = conflictCopy(pagesInSection(notesRef.current, sectionsRef.current, pageSection(original)), original, payload);
    const object = await createObject(containerID);
    const copy: Note = { id: object.id, title: page.title, body: page.body, section: page.section, order: page.order, level: page.level, legacy: page.legacy, version: 0, updatedAt: new Date().toISOString() };
    if (sameNotebook()) patchNotes((value) => [...value, copy]);
    const saved = await writeObject(object.id, 0, page);
    if (saved === null) return false;
    if (sameNotebook()) patchNotes((value) => carrySaved(value, object.id, { version: saved }));
    const run = moveChain.current.then(async () => {
      for (const move of moves) await placePage(move.id, { section: notesRef.current.find((note) => note.id === move.id)?.section, order: move.order });
    });
    moveChain.current = run.catch(() => {});
    await run;
    return true;
  }
  async function keepConflictCopies() {
    const open = selectedNoteRef.current;
    if (recoveringRef.current || !selected || !open || readOnly()) return;
    recoveringRef.current = true;
    setRecovering(open.id);
    const container = selected;
    const containerID = selected.id;
    // A notebook switch replaces notes[]: copies are on the server and appear on its next load.
    const sameNotebook = () => (loadingContainerID.current ?? selectedRef.current?.id) === containerID;
    try {
      // Unsent edits become one more rejected version instead of vanishing in the reload.
      if (dirty) await save(open, true);
      const latest = selectedNoteRef.current;
      if (latest?.id === open.id && !samePayload(latest, open)) await save(latest, true);
      await cacheChain.current;
      const queued = await getQueuedSave(auth.user.id, open.id).catch(() => undefined);
      const recovered = queued?.conflicted ? queued : undefined;
      // Reload before placing copies: they belong next to the server's placement, and a
      // renumber may have to write the original at its server version.
      const server = await readObject(open.id);
      const v1 = !migrated.current.has(containerID);
      const payload = await openFirst(readKeysFor(container, server.keyGeneration), (key) => decryptObject(key, containerID, open.id, server.bytes, v1));
      if (payload?.type !== "page") throw new Error("Unable to read the server version of this page.");
      const reloaded = { title: payload.title, body: payload.body, section: payload.section, order: payload.order, level: payload.level, legacy: payload.legacy, version: server.version };
      if (sameNotebook()) patchNotes((value) => value.map((note) => (note.id === open.id ? { ...note, ...reloaded } : note)));
      if (selectedNoteRef.current?.id === open.id) {
        const next = { ...selectedNoteRef.current, ...reloaded };
        selectedNoteRef.current = next;
        setSelectedNote(next);
        markDirty(false);
        setEditorRevision((value) => value + 1);
      }
      setError("");
      let failed = 0;
      let unreadable = 0;
      const rejected: Array<{ id: string; createdAt: string; payload: PagePayload }> = [];
      const copyable = (await objectConflicts(open.id)).filter((item) => !item.resolved);
      for (const conflict of copyable) {
        try {
          const bytes = await conflictCiphertext(conflict.id);
          const decrypted = await openFirst(readKeysFor(container, conflict.keyGeneration), (key) => decryptObject(key, containerID, open.id, bytes, v1)).catch(() => undefined);
          if (decrypted?.type === "page") rejected.push({ id: conflict.id, createdAt: conflict.createdAt, payload: decrypted });
          else unreadable += 1;
        } catch (error) {
          failed += 1;
          setError(error instanceof Error ? error.message : "Unable to read a conflicting version");
        }
      }
      // Retried offline saves leave one record per attempt: copy each distinct text once.
      const { resolveOnly, groups } = groupConflicts(reloaded, rejected);
      for (const id of resolveOnly) await resolveConflict(id).catch(() => { failed += 1; });
      for (const group of groups) {
        // Placement needs this notebook's page list; the rest stay on the server for a later run.
        if (!sameNotebook() || readOnly()) { failed += 1; continue; }
        try {
          const current = notesRef.current.find((note) => note.id === open.id) ?? { id: open.id, ...reloaded };
          if (!(await placeConflictCopy(containerID, current, group.payload, sameNotebook))) { failed += 1; continue; }
          // ponytail: records stay open until resolve succeeds, so a retry after a failed
          // resolve, or after a copy that was only queued locally, adds a duplicate copy.
          // Upgrade: record the source conflict IDs in the copy and skip records already copied.
          for (const id of group.ids) await resolveConflict(id);
        } catch (error) {
          failed += 1;
          setError(error instanceof Error ? error.message : "Unable to keep a conflicting version");
        }
      }
      // Another device may have moved the page: show the section that now holds it and its copies.
      const placed = notesRef.current.find((note) => note.id === open.id);
      if (placed && sameNotebook() && selectedNoteRef.current?.id === open.id) {
        showSection(pageSection(placed));
      }
      if (unreadable) setError(`${unreadable} version(s) could not be opened with this notebook's key and remain on the server.`);
      else if (failed) setError((value) => value || "Some conflicting versions could not be copied; try again.");
      if (!failed && !unreadable) {
        if (recovered) await settleDraft(recovered);
        const remaining = await getQueuedSave(auth.user.id, open.id).catch(() => undefined);
        if (remaining) { setSyncStatus(remaining.conflicted ? "attention" : "local"); return; }
        heldConflicts.current.delete(open.id);
        setConflicted((value) => { const next = new Set(value); next.delete(open.id); return next; });
        setSyncStatus("saved");
      }
    } catch (error) {
      setError(error instanceof Error ? error.message : "Unable to keep the conflicting version");
    } finally {
      recoveringRef.current = false;
      setRecovering(null);
    }
  }
  function editOpen(pageID: string, change: { title?: string; body?: string }) {
    const open = selectedNoteRef.current;
    // A late change from a page's editor after another page opened is dropped.
    if (open?.id !== pageID || recovering === pageID) return;
    const next = { ...open, ...change };
    selectedNoteRef.current = next;
    setSelectedNote(next);
    patchNotes((value) => editOpenEntry(value, open, next, change));
    markDirty(true);
    persistDraft(next);
  }
  /** Encrypts a file for the container's current key and registers a resumable upload for it. */
  async function sealUpload(container: Container, objectID: string, objectVersion: number, plaintext: Uint8Array, file: AttachmentFile): Promise<PendingUpload> {
    const write = writeKeyFor(container);
    if (!write) throw new KeysWaitingError();
    const sealed = await sealAttachment(write, container.id, objectID, plaintext, file);
    const upload = await sendUploadStart({ container, generation: sealed.keyGeneration }, sealed.payload.byteLength, await digestSha256Hex(sealed.payload));
    const job = { uploadId: upload.uploadId, owner: auth.user.id, containerID: container.id, objectID, objectVersion, ...sealed, chunkBytes: upload.chunkBytes, nextChunk: upload.nextChunk, name: file.name, type: file.type, size: file.size };
    await putUpload(job);
    return job;
  }
  /** Replaces a pending upload sealed for a retired key with one sealed for the current key. */
  async function resealUpload(job: PendingUpload, container: Container, plaintext: Uint8Array, file: AttachmentFile): Promise<PendingUpload> {
    const next = await sealUpload(container, job.objectID, job.objectVersion, plaintext, file);
    await deleteUpload(job.uploadId).catch(() => undefined);
    await clearUpload(auth.user.id, job.uploadId);
    dropUploadRow(job.uploadId);
    return next;
  }
  /** Sends the kept ciphertext of an upload the server has given up as a new upload, unless it was cancelled meanwhile. */
  async function restartUpload(job: PendingUpload, sealed: Sealed): Promise<PendingUpload> {
    if (cancelledUploads.current.has(job.uploadId)) throw new Error("Upload cancelled");
    const upload = await sendUploadStart(sealed, job.payload.byteLength, await digestSha256Hex(job.payload));
    const next = { ...job, uploadId: upload.uploadId, chunkBytes: upload.chunkBytes, nextChunk: upload.nextChunk };
    if (!(await replaceUpload(job, next)) || cancelledUploads.current.has(job.uploadId)) {
      await clearUpload(auth.user.id, next.uploadId);
      await deleteUpload(next.uploadId).catch(() => undefined);
      throw new Error("Upload cancelled");
    }
    dropUploadRow(job.uploadId);
    return next;
  }
  /** Streams what the server lacks of job and finalizes it. */
  async function sendPending(job: PendingUpload, sealed: Sealed) {
    const unlessCancelled = () => { if (cancelledUploads.current.has(job.uploadId)) throw new Error("Upload cancelled"); };
    const status = await uploadStatus(job.uploadId);
    unlessCancelled();
    if (status.status !== "pending" && status.status !== "finalized") throw new APIRequestError("The upload has ended.", { error: { code: "gone" } }, 410);
    let nextChunk = status.nextChunk;
    let offset = nextChunk * job.chunkBytes;
    setUploadProgress((value) => ({ ...value, [job.uploadId]: { name: job.name, uploaded: status.receivedBytes, total: job.payload.byteLength } }));
    while (offset < job.payload.byteLength) {
      const chunk = job.payload.slice(offset, offset + job.chunkBytes);
      const result = await sendUploadChunk(sealed, job.uploadId, nextChunk, chunk);
      nextChunk = result.nextChunk;
      offset += chunk.byteLength;
      await replaceUpload(job, { ...job, nextChunk });
      unlessCancelled();
      setUploadProgress((value) => ({ ...value, [job.uploadId]: { name: job.name, uploaded: result.receivedBytes, total: job.payload.byteLength } }));
    }
    return sendUploadFinal(sealed, job.uploadId, job.metadataCiphertext);
  }
  async function uploadPending(job: PendingUpload, tries = 0, restarted = false): Promise<{ id: string; keyGeneration: number; ciphertextDigest: string }> {
    // Only this account's own upload: another's could be finalized, misattributed, in a notebook both share.
    if (job.owner !== auth.user.id) throw new Error("This upload belongs to another account.");
    sendingUploads.current.add(job.uploadId);
    try {
      if (tries > 1) throw new KeysWaitingError();
      // Before the first chunk: the job must still be sealed for this notebook's current key and floor.
      const container = await passToSend(await currentContainer(job.containerID));
      const step = await attachmentStep(job, container, floorFor(container), writeKeyFor(container), ringsRef.current[container.id] ?? noKeys, waitingRef.current);
      if (step.kind === "wait") throw new KeysWaitingError();
      if (step.kind === "reseal") return await uploadPending(await resealUpload(job, container, step.plaintext, step.file), tries + 1, restarted);
      const sealed = { container, generation: job.keyGeneration };
      let finalized: Awaited<ReturnType<typeof sendPending>>;
      try {
        finalized = await sendPending(job, sealed);
      } catch (error) {
        // The key generation moved during the upload: the next attempt re-reads it and re-seals first.
        if (error instanceof APIRequestError && error.code === "already_exists") return await uploadPending(job, tries + 1, restarted);
        if (restarted || !uploadOver(error)) throw error;
        return await uploadPending(await restartUpload(job, sealed), tries, true);
      }
      await attachToObject(job.objectID, finalized.attachmentId, job.objectVersion);
      await clearUpload(auth.user.id, job.uploadId);
      dropUploadRow(job.uploadId);
      return { id: finalized.attachmentId, keyGeneration: job.keyGeneration, ciphertextDigest: await digestSha256Hex(job.payload) };
    } catch (error) {
      await uploadFailed(job, error);
      throw error;
    } finally {
      sendingUploads.current.delete(job.uploadId);
    }
  }
  /** Says why job isn't uploaded, and whether it goes on by itself; one no longer kept (cancelled, or finished or replaced in another tab) says nothing and loses its row. */
  async function uploadFailed(job: PendingUpload, error: unknown) {
    const kept = await pendingUploads(auth.user.id).catch(() => undefined);
    if (!kept || cancelledUploads.current.has(job.uploadId)) return;
    if (!kept.some((entry) => entry.uploadId === job.uploadId)) return dropUploadRow(job.uploadId);
    const refusal = uploadRefusal(error);
    if (refusal) refusedUploads.current.add(job.uploadId);
    setUploadProgress((value) => ({ ...value, [job.uploadId]: { name: job.name, uploaded: 0, total: job.payload.byteLength, failed: refusal ? "refused" : "waiting" } }));
    setError(refusal ? `Attachment not uploaded: ${job.name}. ${refusal}` : `Attachment waiting to resume: ${job.name}`);
  }
  function dropUploadRow(uploadId: string) {
    setUploadProgress((value) => { const rest = { ...value }; delete rest[uploadId]; return rest; });
  }
  async function resumeUploads() {
    if (drainingUploads.current || auth.exportOnly) return;
    drainingUploads.current = true;
    try {
      const kept = await pendingUploads(auth.user.id);
      setUploadProgress((value) => liveUploadRows(value, kept, sendingUploads.current));
      for (const job of kept) {
        // One this tab is sending needs no second sender, and a refused one waits for Retry.
        if (sendingUploads.current.has(job.uploadId) || refusedUploads.current.has(job.uploadId)) continue;
        try {
          await uploadPending(job);
          setError(`Attachment uploaded: ${job.name}`);
        } catch { /* uploadFailed said why. */ }
      }
    } catch { /* IndexedDB is optional until the browser supports it. */ }
    finally { drainingUploads.current = false; }
  }
  async function cancelAttachmentUpload(uploadId: string) {
    cancelledUploads.current.add(uploadId);
    try { await deleteUpload(uploadId); } catch { /* The server may already have expired it. */ }
    await clearUpload(auth.user.id, uploadId);
    dropUploadRow(uploadId);
  }
  async function retryAttachmentUpload(uploadId: string) {
    if (sendingUploads.current.has(uploadId)) return;
    cancelledUploads.current.delete(uploadId);
    refusedUploads.current.delete(uploadId);
    const job = (await pendingUploads(auth.user.id)).find((entry) => entry.uploadId === uploadId);
    if (!job) return dropUploadRow(uploadId);
    try {
      await uploadPending(job);
      setError(`Attachment uploaded: ${job.name}`);
    } catch { /* uploadFailed said why. */ }
  }
  async function uploadAttachment(file: File): Promise<PlainAttachment> {
    if (!selected || !selectedNote) throw new Error("Select a note first");
      const job = await sealUpload(selected, selectedNote.id, selectedNote.version, new Uint8Array(await file.arrayBuffer()), { name: file.name, type: file.type, size: file.size });
      // A re-sealed upload reports the generation it was actually sent under.
      const uploaded = await uploadPending(job);
      return { ...uploaded, name: file.name, type: file.type, size: file.size, page: job.objectID };
  }
  async function addAttachment(file: File) {
    if (!selected || !selectedNote || readOnly()) return;
    setBusy(true);
    try {
      addPageAttachment(await uploadAttachment(file));
      setError("Attachment uploaded and encrypted.");
    } catch (error) {
      setError(error instanceof Error ? error.message : "Unable to upload attachment");
    } finally {
      setBusy(false);
    }
  }
  async function uploadInlineFile(file: File): Promise<string> {
    const attachment = await uploadAttachment(file);
    addPageAttachment(attachment);
    return `attachment://${attachment.id}`;
  }
  /** Starts the open page's attachment list; a new page has none to wait for. */
  function openPageAttachments(noteID: string, empty = false) {
    pageAttachments.current.loaded();
    pageAttachments.current = attachmentList(noteID);
    if (empty) pageAttachments.current.loaded();
  }
  function setPageAttachments(noteID: string, list: PlainAttachment[]) {
    setAttachmentsForNote(list);
    if (pageAttachments.current.noteID !== noteID) return;
    pageAttachments.current.list = list;
    pageAttachments.current.loaded();
  }
  function addPageAttachment(attachment: PlainAttachment) {
    setAttachmentsForNote((value) => [...value, attachment]);
    const page = pageAttachments.current;
    if (page.noteID === attachment.page) page.list = [...page.list, attachment];
  }
  async function resolveFileUrl(url: string): Promise<string> {
    if (!url.startsWith("attachment://") || !selected) return url;
    const attachmentID = url.slice("attachment://".length);
    const existing = attachmentSources[attachmentID];
    if (existing) return existing;
    const page = pageAttachments.current;
    const find = () => page.list.find((value) => value.id === attachmentID);
    // Wait for the list instead of handing BlockNote a URL it would keep; a page switch ends the wait.
    if (!find() && page.noteID === selectedNoteRef.current?.id) await page.ready;
    const attachment = find();
    if (!attachment) return url;
    const plaintext = await attachmentBytes(selected, attachment);
    const objectURL = URL.createObjectURL(new Blob([plaintext.slice().buffer as ArrayBuffer], { type: attachment.type }));
    resolvedURLs.current.push(objectURL);
    return objectURL;
  }
  async function openAttachment(attachment: PlainAttachment) {
    if (!selected) return;
    try {
      const plaintext = await attachmentBytes(selected, attachment);
      const url = URL.createObjectURL(new Blob([plaintext.slice().buffer as ArrayBuffer], { type: attachment.type || "application/octet-stream" }));
      const link = document.createElement("a");
      link.href = url; link.download = attachment.name; link.click();
      URL.revokeObjectURL(url);
    } catch (error) {
      setError(error instanceof Error ? error.message : "Unable to open attachment");
    }
  }
  async function removeComment(comment: PlainComment) {
    const pageID = selectedNoteRef.current?.id;
    const containerID = selectedRef.current?.id;
    if (!pageID || !containerID || (comment.authorUserId !== auth.user.id && openRoleRef.current !== "owner" && openRoleRef.current !== "admin")) return;
    if (!confirm("Delete this comment for everyone? This cannot be undone.")) return;
    setBusy(true);
    const current = () => selectedNoteRef.current?.id === pageID && selectedRef.current?.id === containerID;
    try {
      await deleteComment(comment.id);
      if (current()) setCommentsForNote((items) => items.filter((item) => item.id !== comment.id));
    } catch (error) {
      if (current()) setError(error instanceof Error ? error.message : "Unable to delete comment");
    } finally {
      setBusy(false);
    }
  }
  async function addComment() {
    if (!selectedNote || !selected || !commentText.trim() || readOnlyForKeys()) return;
    setBusy(true);
    try {
      const write = writeKeyFor(selected);
      if (!write) throw new Error(WAITING);
      const encrypted = await encryptComment(write.key, selected.id, selectedNote.id, commentText.trim(), commentSection.trim());
      try {
        const mentionable = keyMembers?.containerID === selected.id ? keyMembers.members : membersForTeam;
        await sendComment({ container: selected, generation: write.generation }, selectedNote.id, base64(encrypted), mentionedUserIDs(commentText, mentionable, auth.user.id));
      } catch (error) {
        if (!(error instanceof APIRequestError && error.code === "already_exists")) throw error;
        // The notebook was re-keyed meanwhile: pick up the new key; the text stays in the box.
        const synced = await syncKeys(selected);
        setSelected((value) => (value?.id === synced.id ? synced : value));
        throw new Error("This notebook's keys just changed. Send the comment again.");
      }
      // Sent. Only if the page is still open: a late reply never pulls the user back to it.
      if (selectedNoteRef.current?.id !== selectedNote.id) return;
      setCommentText("");
      setCommentSection("");
      await selectNote(selectedNote);
    } catch (error) {
      setError(
        error instanceof Error ? error.message : "Unable to add comment",
      );
    } finally {
      setBusy(false);
    }
  }
  async function invite(team: Container) {
    const members = new Set([auth.user.id, ...(selectedRef.current?.id === team.id ? membersForTeam.map((member) => member.userId) : [])]);
    // Elsewhere a password session has no KyIdentity to look names up at.
    const chosen = await choosePerson({ search: auth.hosted ? suitePeople : undefined, members });
    if (!chosen) return;
    const userID = chosen.userId;
    try {
      // Only the notebook the user chose: kind and teamId never pick which keys leave this browser.
      const target = { container: team, ring: ringsRef.current[team.id] ?? noKeys, floor: floorFor(team) };
      const invitee = { userId: userID, username: chosen.name || (colleagueNames.current[userID] ?? ""), role: "editor" };
      const caller = { userId: auth.user.id, identity: await heldIdentity(), canWrap: !auth.sso, recoverable: recoverable(liveRef.current), verify };
      const { invitation: made, keys, recipient } = await inviteWithKeys({ userIdentity, stepUp: keyAPI.stepUp, invite: sendInvitation }, target, invitee, caller, pinStore, confirmChangedKeys(team.id));
      expecting.current.set(team.id, { until: Date.now() + 60 * 60_000, people: new Set([...(expecting.current.get(team.id)?.people ?? []), userID]) });
      const carried = keys === "sealed"
        ? `With this link they can read the notebook at once. Before you send it, compare this fingerprint with ${displayName(invitee.username, userID)}, face to face or on a call; their Settings → Account must show the same: ${await fingerprintOf(recipient.identity.publicKey)}`
        : INVITE_WITHOUT_KEYS[keys];
      await showToSend({
        title: "Send the invitation",
        lines: [`Send this link to ${shortName(invitee.username, userID)}. Only they can use it, once, until ${new Date(made.expiresAt).toLocaleString()}.`, carried],
        label: "Invitation link",
        text: inviteLink(location.origin, made),
      });
    } catch (error) {
      // The server says only "not found": it doesn't tell whether the ID is somebody of another organization.
      const unknown = error instanceof APIRequestError && (error.code === "not_found" || error.code === "invalid_request");
      setError(unknown ? unknownPerson(auth.hosted === true) : error instanceof Error ? error.message : "Unable to invite member");
    }
  }
  function dropInvitation() {
    setInvitation(undefined);
    dropInvite(sessionStore());
  }
  async function joinTeam() {
    const link = invitation;
    if (!link) return;
    // Hidden now so a second click cannot accept twice; kept only if the failure may pass.
    setInvitation(undefined);
    try {
      await acceptInvitation(link.id, link.token);
      dropInvitation();
      setError("You joined the team.");
    } catch (error) {
      const api = error instanceof APIRequestError ? error : undefined;
      const message = error instanceof Error ? error.message : "Unable to join the team";
      if (finalRefusal(api?.status, api?.code)) {
        dropInvitation();
        setError(api?.code === "not_found"
          ? "This invitation is no longer valid: it expired, was already used, is for another account, or its sender can no longer invite."
          : api?.code === "already_exists" ? "You are already a member of this team." : message);
      } else {
        setInvitation(link);
        setError(`Could not join the team: ${message}. The invitation is kept; choose Join team to try again.`);
      }
    }
    await loadContainers();
  }
  async function askForKeys() {
    const open = selectedRef.current;
    if (!open) return;
    const known = keyMembers?.containerID === open.id ? keyMembers.members : [];
    const stewards = known.filter((member) => (member.role === "owner" || member.role === "admin") && member.userId !== auth.user.id).map((member) => personLabel(member, known));
    const identity = await heldIdentity();
    const text = keyRequestText({ notebook: notebookNames[open.id], stewards, fingerprint: identity ? await fingerprintOf(base64(identity.publicKey)) : "", link: `${location.origin}/${formatRoute({ container: open.id })}` });
    await showToSend({ title: "Ask for access", lines: [`Send this to ${stewards.join(" or ") || "a team owner"}. It asks them to open the notebook and share it with you.`], label: "Message", text });
  }
  async function removeTeamMember(userID: string) {
    const person = membersForTeam.find((member) => member.userId === userID);
    if (!selected || !confirm(`Remove ${displayName(person?.username ?? "", userID)} from “${nameOf(selected)}”?`)) return;
    try {
      await removeMember(selected.id, userID);
      // Forward secrecy: the removal retired every key; mint new ones now rather than at the next open.
      await reloadTeamMembers(selected);
    } catch (error) {
      setError(
        error instanceof Error ? error.message : "Unable to remove member",
      );
    }
  }
  /**
   * Re-reads the team's members and runs the key pass on it and its workspaces. approved: shares their keys, under
   * single sign-on with this person only (a password session's passes share with everybody by themselves), and says
   * once where they still have none, whichever notebook is open by then.
   */
  async function reloadTeamMembers(team: Container, approved?: Pick<MemberKey, "userId" | "username">) {
    // Read anew: a notebook made in another browser may be missing from this tab's list.
    const reason = (error: unknown) => error instanceof Error ? error.message : "the server did not answer";
    let unlisted = "";
    const listed = await listContainers(floorSink).catch((error) => { unlisted = reason(error); return items; });
    const inTeam = listed.filter((entry) => entry.teamId === team.id && !unfinished.current.has(entry.id));
    setItems((value) => [...value, ...inTeam.filter((entry) => !value.some((item) => item.id === entry.id))]);
    const only = approved && auth.sso ? new Set([approved.userId]) : undefined;
    const shown = new Map<string, string>();
    let keyless = false, declined = false;
    const { left, error } = await passEach([...inTeam, team], async (entry) => {
      let without: ReturnType<typeof leftWithout>;
      const next = await syncKeys(entry, false, () => false, approved !== undefined, only, (result) => { without = approved && leftWithout(result, approved.userId); declined = approved !== undefined && result.plan.kind === "untrusted"; });
      if (without === "identity") keyless = true;
      // The key pass can take a while (each SSO wrap asks KySignOn): apply it only to the notebook still open.
      if (entry.id === team.id) setSelected((value) => (value?.id === next.id ? next : value));
      else if (!namesRef.current[entry.id]) shown.set(entry.id, (await openName(next)).name || nameOf(entry));
      // One no is the answer for all of them: asked again at each, a wrong key gets its yes by mistake.
      return declined ? "stop" : without === "key";
    });
    if (error !== undefined && !approved) throw error;
    if (over()) return;
    const why = error !== undefined ? reason(error) : declined ? "you did not confirm an encryption key" : "";
    const notice = approved && approvedWithout(approved, left.map((entry) => shown.get(entry.id) ?? namesRef.current[entry.id] ?? nameOf(entry)), keyless, why, unlisted);
    if (notice) setError(notice);
    // What the approval left undone stays on the page, whatever else fails now.
    const people = await members(team.id).catch((error) => { if (!notice) throw error; return undefined; });
    if (people && selectedRef.current?.id === team.id) setMembersForTeam(people);
  }
  async function approve(userID: string) {
    if (selected?.kind !== "team") return;
    setBusy(true);
    try {
      await approveMember(selected.id, userID);
      // "Approve and share keys" is explicit intent, for the person named beside it: an SSO steward wraps too (each write
      // asks KySignOn). Where others wait as well, everybody is named first.
      await reloadTeamMembers(selected, membersForTeam.find((member) => member.userId === userID) ?? { userId: userID, username: "" });
    } catch (error) {
      setError(error instanceof Error ? error.message : "Unable to approve");
    } finally {
      setBusy(false);
    }
  }
  async function shareNote() {
    if (!selectedNote) return;
    // The shared view shows text only: a page that is only a drawing would arrive blank.
    if (inkOnly(selectedNote.body)) {
      setError("This page has only a drawing. Shared links show a page's text, so there is nothing to share yet; add text to share it.");
      return;
    }
    try {
      const sealed = await encryptSharePayload({
        title: selectedNote.title,
        body: withoutInk(selectedNote.body),
      });
      const link = await createSealedShareLink(
        sealed.ciphertext,
        new Date(Date.now() + 7 * 86400000).toISOString(),
      );
      // Only this browser learns which page the link shares (Settings → Share links); best effort.
      const write = selected && localKeyFor(selected);
      if (selected && write) await keepShareLabel(auth.user.id, link.id, selected.id, write, { title: selectedNote.title, notebook: nameOf(selected) }).catch(() => undefined);
      await navigator.clipboard.writeText(
        `${location.origin}/share/${link.token}#${sealed.key}`,
      );
      // The shared view shows text only; say so when the page holds ink it will not show.
      const ink = hasInk(selectedNote.body);
      setError(
        ink
          ? "Encrypted share link copied. It shows the page's text only; drawings are not included. The key is only in the URL fragment. Revoke it under Settings → Share links."
          : "Encrypted share link copied. The key is only in the URL fragment. Revoke it under Settings → Share links.",
      );
    } catch (error) {
      setError(
        error instanceof APIRequestError && error.code === "payload_too_large"
          ? "This page is too large to share as a link. Export it instead, or split it into smaller pages."
          : error instanceof Error
          ? error.message
          : "Unable to create encrypted link",
      );
    }
  }
  const personal = items.filter((item) => item.kind !== "team" && !item.teamId);
  const teams = items.filter((item) => item.kind === "team");
  const teamWorkspaces = (teamID: string) => items.filter((item) => item.teamId === teamID);
  const inWorkspace = view === "workspace";
  // The open notebook, section and page are marked bold (aria-current="true"); only the current
  // destination (Notes or Work queue) carries the accent (aria-current="page"); on Settings, the footer's gear does.
  // As in OneNote, the open notebook's sections (and its ⋯ menu) sit right under it.
  const notebookItem = (container: Container, icon: "notebook" | "team", nested = false) => {
    const open = !queueMode && selected?.id === container.id;
    const row = (
      <button
        className={`ky-nav-item nav-item notebook-item${nested ? " nested-nav-item" : ""}`}
        aria-current={open ? "true" : undefined}
        data-open={selected?.id === container.id ? "true" : undefined}
        key={container.id}
        onClick={() => { setPhoneList(true); void chooseNotebook(container); }}
      >
        <NavIcon name={icon} />
        <span>{nameOf(container)}</span>
      </button>
    );
    if (!open || !selected) return row;
    return (
      <React.Fragment key={container.id}>
        <div className="notebook-row">
          {row}
          <button className="icon-button quiet menu-button" popoverTarget="notebook-menu" aria-label="Notebook options" style={{ anchorName: "--notebook-menu" }}><NavIcon name="more" /></button>
          <div className="section-menu anchored-menu" id="notebook-menu" popover="auto" style={{ positionAnchor: "--notebook-menu" } as React.CSSProperties}>
            <button className="quiet" disabled={busy || auth.exportOnly} onClick={() => { closeMenu("notebook-menu"); void renameWorkspace(); }}>Rename notebook</button>
            <button className="quiet" disabled={busy} onClick={() => { closeMenu("notebook-menu"); void exportWorkspace(); }}>Export notebook</button>
            <button className="quiet" disabled={busy || keyWait || viewOnly} onClick={() => { closeMenu("notebook-menu"); void newStructure("section"); }}>New section</button>
            <button className="quiet" disabled={busy || keyWait || viewOnly || groupPath(groupID, parents).length >= MAX_GROUP_DEPTH} onClick={() => { closeMenu("notebook-menu"); void newStructure("group"); }}>New section group</button>
            {selected.kind === "team" && teamSteward && <button className="quiet" onClick={() => { closeMenu("notebook-menu"); void invite(selected); }}>Add person</button>}
            {selected.kind === "team" && teamSteward && <button className="quiet" disabled={busy} onClick={() => { closeMenu("notebook-menu"); void newTeamWorkspace(selected); }}>Create team notebook</button>}
            {openRole === "owner" && !auth.exportOnly && <button className="quiet danger" disabled={busy} onClick={() => { closeMenu("notebook-menu"); void deleteWorkspace(); }}>Delete notebook</button>}
          </div>
        </div>
        <div className="notebook-sections">
          <SectionTabs
            sections={groupSections}
            groups={childGroups}
            path={groupTrail}
            current={sectionID}
            busy={busy || keyWait || viewOnly}
            moveTargets={moveTargets}
            onSelect={(id) => { setView("workspace"); setShowNotebookNavigation(false); setPhoneList(true); void selectSection(id); }}
            onRename={renameStructure}
            onColor={(kind, entry, color) => void updateStructure(kind, entry.id, { color }).catch(reportSection)}
            onDelete={(section) => void removeSection(section)}
            onDeleteGroup={(group) => void removeGroup(group)}
            onMove={(kind, id, index) => void moveStructure(kind, id, index)}
            onMoveIntoGroup={(kind, id, target) => void moveIntoGroup(kind, id, target)}
            onOpenGroup={(id) => void openGroup(id)}
            onDropPage={(pageID, target) => {
              // A drop on the page's own section tab is not a move.
              const page = notesRef.current.find((note) => note.id === pageID);
              if (page && pageSection(page) !== target) void movePage(pageID, target, null);
            }}
          />
        </div>
      </React.Fragment>
    );
  };
  const closeMenu = (id: string) => document.getElementById(id)?.hidePopover();
  const saveStatus = dirty ? "Unsaved changes" : syncStatus === "syncing" ? "Syncing…" : syncStatus === "local" ? "Saved locally" : syncStatus === "attention" ? "Needs attention" : "Saved to server";
  const saveDetail = selectedNote && [
    autosaving ? "Autosaving…" : syncStatus === "local" ? "Encrypted, waiting to sync" : syncStatus !== "attention" && lastSavedAt ? new Date(lastSavedAt).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) : "",
    selectedNote.version ? `Version ${selectedNote.version}` : "Draft",
  ].filter(Boolean).join(" · ");
  // Notes: back to the open notebook (from Settings or the work queue), reloading nothing it need not.
  // Only a notebook load leaves the work queue, so from the queue Notes opens a notebook.
  const notesTarget = selected ?? items[0];
  const goToNotes = () => {
    setShowNotebookNavigation(false);
    if (queueMode && notesTarget) void chooseNotebook(notesTarget);
    else setView("workspace");
  };
  // Security-relevant, so always shown until dismissed for this session; the detail opens over the page.
  const recoveryNudge = identityState === "held" && live && !live.recoveryId && !recoveryDismissed && (
    <div className="recovery-notice">
      <details>
        <summary><NavIcon name="sso" /><span>Save a recovery code</span><NavIcon name="chevron" /></summary>
        <div className="recovery-notice-body" role="status">{RECOVERY_MISSING} <button className="secondary" onClick={() => openSettings("account")}>Create recovery code</button></div>
      </details>
      <button type="button" className="icon-button quiet" aria-label="Dismiss the recovery code reminder for now" onClick={() => setRecoveryDismissed(true)}><NavIcon name="close" /></button>
    </div>
  );
  return (
    <AppFrame
      className={`workspace${queueMode ? " queue-mode" : ""}${inWorkspace ? " has-panes" : ""}`}
      label="Primary"
      onSignOut={onLogout}
      user={{ name: auth.username || auth.user.id.slice(0, 12), role: "Everyday account" }}
      settings={{ items: SETTINGS_TABS.map(([id, label]) => ({ href: settingsHash(id), label, current: view === "settings" && (settingsTab ?? "account") === id })), current: view === "settings" }}
      nav={<>
        {/* On phones the notebook tree folds under the tabs; Notes, once current, opens and closes it. */}
        <NavItem icon="notes" label="Notes" current={inWorkspace && !queueMode} disabled={queueMode && !notesTarget}
          expanded={phone && inWorkspace && !queueMode ? showNotebookNavigation : undefined} controls={phone ? "notebook-tree" : undefined}
          onClick={() => phone && inWorkspace && !queueMode ? setShowNotebookNavigation((open) => !open) : goToNotes()} />
        {/* Ignored while busy rather than disabled, so keyboard focus stays on the chosen tab. */}
        <NavItem icon="work" label="Work queue" current={inWorkspace && queueMode} onClick={() => { if (!busy) { setPhoneList(true); void openWorkQueue(); } }} />
      </>}
      tree={<div id="notebook-tree" className="notes-tree" data-open={showNotebookNavigation || undefined}>
        <nav id="notebook-navigation" className="sidebar" aria-label="Notebooks">
          <div className="section-label">Notebooks</div>
          {personal.map((container) => notebookItem(container, "notebook"))}
          {teams.length > 0 && <div className="section-label team-label">Team notebooks</div>}
          {teams.map((container) => (
            <React.Fragment key={container.id}>
              {notebookItem(container, "team")}
              {teamWorkspaces(container.id).map((workspace) => notebookItem(workspace, "notebook", true))}
            </React.Fragment>
          ))}
          <button className="new-workspace personal-create" aria-label="＋ New notebook" disabled={busy || auth.exportOnly} onClick={() => void newWorkspace()}>
            <NavIcon name="plus" /> New notebook
          </button>
          {auth.hosted && <button className="new-workspace personal-create" aria-label="＋ New team notebook" disabled={busy || auth.exportOnly} onClick={() => void newTeam()}>
            <NavIcon name="plus" /> New team notebook
          </button>}
          {items.length > 0 && <button className="new-workspace" disabled={busy} onClick={() => void exportAll()}><NavIcon name="backups" /> Export all notebooks</button>}
          {selected?.kind === "team" && membersForTeam.length > 0 && (
            <div className="member-list">
              <div className="section-label">People in {nameOf(selected)}</div>
              {membersForTeam.map((member) => (
                <div className="member-row" key={member.userId} title={member.userId}>
                  <span>
                    {personLabel(member, membersForTeam)} · {member.pendingRole ? `${member.pendingRole} once approved` : member.role}
                    {keyMembers?.containerID === selected.id && keyMembers.status[member.userId] && ` · ${KEY_STATUS[keyMembers.status[member.userId]]}`}
                    {member.keyResetAt && ` · reset their key ${resetWhen(member.keyResetAt)}`}
                  </span>
                  {teamSteward && member.userId !== auth.user.id && (
                    <button className="quiet" onClick={() => void removeTeamMember(member.userId)}>
                      Remove
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </nav>
      </div>}
    >
        {/* The page list and the editor stay mounted behind Settings, so an open page keeps its pending edits. */}
        <div className="notes-panes" hidden={!inWorkspace} data-phone-view={!selected && !queueMode ? undefined : !selectedNote || phoneList ? "list" : "page"}>
          <section id="page-navigation" className={`note-list${!selected && !queueMode ? " no-notebook" : ""}`} aria-busy={loadingContainer} aria-labelledby="page-navigation-title">
            {selected && !queueMode && <p className="workspace-title">{nameOf(selected)}</p>}
            <div className="pane-head">
              <h2 id="page-navigation-title" className="pane-title">{queueMode ? "Work queue" : query.trim() ? "Search results" : sectionTitle(sectionID)}</h2>
              {selected && !queueMode && (
                <button
                  className="icon-button quiet"
                  aria-label="New page"
                  title="New page"
                  disabled={busy || sectionHidden || keyWait || viewOnly}
                  onClick={() => { setView("workspace"); setShowNotebookNavigation(false); setPhoneList(false); void newNote(); }}
                >
                  <NavIcon name="plus" />
                </button>
              )}
            </div>
            {queueMode && <p className="workspace-kind">Open tasks across your personal notebooks · {queueRows.length} open task{queueRows.length === 1 ? "" : "s"}</p>}
            {(selected || queueMode) && <label className="note-search-field">
              <NavIcon name="search" />
              <input
                aria-label={queueMode ? "Search the work queue" : "Search this notebook"}
                className="note-search"
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search"
              />
            </label>}
            {queueMode && TASK_GROUPS.map(([group, label]) => {
              const rows = queueRows.filter((task) => task.group === group);
              return rows.length > 0 && (
                <div className="task-group" key={group} data-task-group={group}>
                  <h3 className="notes-heading">{label}</h3>
                  {rows.map((task, index) => (
                    <div className={`note-row-wrap ${selectedNote?.id === task.entry.note.id ? "selected" : ""}`} key={`${task.key}\n${index}`}>
                      <button className="note-row" onClick={() => { setView("workspace"); focusTitleNext.current = phone; void selectQueueNote(task.entry); }}>
                        <strong>{task.text || "Untitled task"}</strong>
                        <span>{[task.due && `Due ${task.due}`, task.repeat && "repeats", task.push && "push", task.missed && "missed reminder", task.entry.note.title || "Untitled page"].filter(Boolean).join(" · ")}</span>
                      </button>
                    </div>
                  ))}
                </div>
              );
            })}
            {!queueMode && listRows.map(({ note, row }) => {
              const title = note.title || "Untitled page";
              return (
              <div
                className={`note-row-wrap ${selectedNote?.id === note.id ? "selected" : ""}`}
                key={note.id}
                style={row ? { paddingInlineStart: row.level * 16 } : undefined}
                onDragOver={(event) => { if (reorderable && event.dataTransfer.types.includes(PAGE_DRAG)) event.preventDefault(); }}
                onDrop={(event) => {
                  const pageID = event.dataTransfer.getData(PAGE_DRAG);
                  const from = sectionIndex(pageID);
                  if (!reorderable || from < 0) return;
                  const before = beforeAt(dropBefore(sectionLevels, from, sectionIndex(note.id)));
                  if (before !== undefined) void movePage(pageID, sectionID, before);
                }}
              >
                {row && !row.hasChildren && <span className="page-toggle-space" aria-hidden="true" />}
                {row?.hasChildren && (
                  <button
                    className="page-toggle quiet"
                    aria-expanded={!row.collapsed}
                    aria-label={`${row.collapsed ? "Expand" : "Collapse"} ${title}`}
                    onClick={() => toggleCollapsed(note.id)}
                  >
                    <NavIcon name="chevron" />
                  </button>
                )}
                <button
                  className="note-row"
                  aria-current={inWorkspace && selectedNote?.id === note.id ? "page" : undefined}
                  data-page-id={note.id}
                  draggable={!viewOnly}
                  onDragStart={(event) => { event.dataTransfer.effectAllowed = "move"; event.dataTransfer.setData(PAGE_DRAG, note.id); }}
                  onKeyDown={(event) => {
                    if (!reorderable) return;
                    const index = sectionIndex(note.id);
                    const bracket = event.ctrlKey && event.altKey
                      ? (event.key === "]" || event.code === "BracketRight" ? 1 : event.key === "[" || event.code === "BracketLeft" ? -1 : 0)
                      : 0;
                    if (bracket) {
                      const delta = bracket as 1 | -1;
                      if (!canShift(note.id, delta)) return;
                      event.preventDefault();
                      void indentPage(note.id, delta);
                      return;
                    }
                    if (!event.altKey || (event.key !== "ArrowUp" && event.key !== "ArrowDown")) return;
                    const before = beforeAt(siblingMove(sectionLevels, index, event.key === "ArrowUp" ? -1 : 1));
                    if (before === undefined) return;
                    event.preventDefault();
                    void movePage(note.id, sectionID, before).then(() =>
                      document.querySelector<HTMLElement>(`.note-row[data-page-id="${CSS.escape(note.id)}"]`)?.focus());
                  }}
                  aria-keyshortcuts={reorderable ? "Alt+ArrowUp Alt+ArrowDown Control+Alt+BracketRight Control+Alt+BracketLeft" : undefined}
                  onClick={() => {
                    setView("workspace");
                    if (selectedNote?.id === note.id) {
                      setShowNotebookNavigation(false);
                      setPhoneList(false);
                      if (phone) requestAnimationFrame(() => pageTitleRef.current?.focus());
                      return;
                    }
                    focusTitleNext.current = phone;
                    void selectNote(note);
                  }}
                >
                  <span className="note-row-head">
                    <strong>{title}</strong>
                    <time dateTime={note.updatedAt} title={note.updatedAt ? new Date(note.updatedAt).toLocaleString() : undefined}>{relativeDate(note.updatedAt)}</time>
                  </span>
                  {row && (row.level > 0 || row.hasChildren) && (
                    <span className="visually-hidden">
                      {row.level > 0 ? `, subpage level ${row.level}` : ""}
                      {row.hasChildren ? (row.collapsed ? `, collapsed, ${subpageCount(note.id)} subpages hidden` : ", expanded") : ""}
                    </span>
                  )}
                  <span className="note-snippet">
                    {query.trim() && <em className="page-section">{sectionTitle(note.section)} · </em>}
                    {indexNotes([note])[0].body.slice(0, 160) || "Empty page"}
                  </span>
                </button>
              </div>
              );
            })}
            {selected && (listEntries.length === 0 || groupEmpty) && (
              <p className="empty-list">
                {queueMode ? "No open tasks here. Tasks from note checklists appear here." : groupEmpty ? "This group has no sections. Add one from the notebook menu to add pages." : "No pages in this section yet."}
              </p>
            )}
            {relatedNotes.length > 0 && (
              <div className="context-panel">
                <div className="section-label">Resurfacing</div>
                {relatedNotes.map((note) => (
                  <button className="context-link" key={note.id} onClick={() => { setView("workspace"); void selectNote(note); }}>
                    {note.title || "Untitled page"}
                  </button>
                ))}
              </div>
            )}
            {links.length > 0 && (
              <div className="context-panel">
                <div className="section-label">Knowledge graph</div>
                <span className="config-muted">
                  {links.length} local link{links.length === 1 ? "" : "s"}
                </span>
              </div>
            )}
          </section>
          <section className="editor">
            <div className="workspace-notices">
              {auth.exportOnly && <div className="conflict-banner" role="status">{exportOnlyText(auth.organizationStatus)}</div>}
              {!queueMode && keyWait && (rollback || !keyUnverified) && selected && <div className={keyDeferred ? "conflict-banner" : "workspace-kind"} role="status">{rollback ? ROLLBACK : (() => {
                const notice = waitingNotice({ steward: stewardHere(selected), held: identityState === "held", recoverable: recoverable(live), shared: Math.max(selected.sharedGeneration, floorFor(selected)?.shared ?? 0) > 0, deferred: keyDeferred, stewards: otherStewards(keyMembers?.containerID === selected.id ? keyMembers.members : undefined, auth.user.id), locked: locked(selected), gone: goneNotebook === selected.id, people: keyMembers?.containerID === selected.id ? keyMembers.waiting : [] });
                const reset = goneNotebook !== selected.id && keyMembers?.containerID === selected.id ? resetNotice(keyMembers.members) : undefined;
                return <>{notice.text}{reset && <> {reset}</>}{notice.action === "ask" && <> <button className="quiet" onClick={() => void askForKeys()}>Ask an owner</button></>}{notice.action === "setup" && <> <button className="secondary" onClick={() => void shareKeysNow()}>{keySetupLabel(Boolean(auth.sso))}</button></>}{notice.action === "settings" && <> <button className="quiet" onClick={() => openSettings(identityState === "held" ? "account" : "devices")}>Open Settings</button></>}</>;
              })()}</div>}
              {!queueMode && keyNotice && <div className={keyUnverified ? "conflict-banner" : "workspace-kind"} role="status">{keyNotice}{keyUnverified && <> <button className="secondary" onClick={() => void shareKeysNow(compareShares)}>{compareLabel(Boolean(auth.sso), compareShares)}</button></>}</div>}
              {!queueMode && keyDeferred && !keyWait && <div className="conflict-banner" role="status">{shareNotice(keyMembers && keyMembers.containerID === selected?.id ? keyMembers.waiting : [])} <button className="secondary" onClick={() => void shareKeysNow()}>{keySetupLabel(Boolean(auth.sso), true)}</button></div>}
              {/* One at a time: the next one shows once this one is done. */}
              {items.filter((item) => item.id !== selected?.id || queueMode).flatMap((item) => sharesDue.filter((due) => due.containerID === item.id).map((due) => (
                <div className="conflict-banner" role="status" key={item.id}>{shareElsewhere(nameOf(item), due.people)} <button className="secondary" disabled={busy} onClick={() => void chooseNotebook(item)}>Open notebook</button></div>
              ))).slice(0, 1)}
              {resetUnfinished && <div className="conflict-banner" role="status">{RESET_UNFINISHED} <button className="secondary" onClick={() => { if (confirm(FORGET_DEVICE)) onForgetDevice?.(); }}>Forget this device</button></div>}
              {identityState === "link" && !resetUnfinished && <div className="conflict-banner" role="status">This browser does not hold your encryption key, so your notebooks are read-only here. <button className="secondary" onClick={() => openSettings("devices")}>Link this browser</button></div>}
              {auth.sso && !auth.hosted && identityState === "create" && <div className="conflict-banner" role="status">Set up your encryption key so you can write in your notebooks and team owners can share theirs with you. <button className="secondary" onClick={() => void setUpSSOIdentity(false)}>Set up encryption key</button></div>}
              {auth.sso && !auth.hosted && identityState === "orphaned" && <div className="conflict-banner" role="status">The server no longer lists the encryption key this browser holds (a reset from another browser replaced it). <button className="secondary" onClick={() => void setUpSSOIdentity(true)}>Replace encryption key</button></div>}
              {(!selectedNote || (phone && phoneList)) && recoveryNudge}
              {selected && teamSteward && selected.metaVersion === 0 && writeKeyFor(selected) && (
                <div className="conflict-banner" role="status">{auth.hosted ? UNNAMED_OWN_TEAM : UNNAMED_TEAM} <button className="secondary" onClick={() => void renameWorkspace()}>Name notebook</button></div>
              )}
              {auth.hosted && selected?.kind === "team" && teamSteward && membersForTeam.length === 1 && selected.metaVersion > 0 && (
                <div className="conflict-banner" role="status">{NOBODY_ADDED} <button className="secondary" disabled={busy} onClick={() => void invite(selected)}>Add person</button></div>
              )}
              {teamSteward && membersForTeam.filter((member) => member.approved === false).map((member) => (
                <div className="conflict-banner" role="status" key={member.userId}>
                  {approvalText(displayName(member.username, member.userId))} <button className="secondary" disabled={busy} onClick={() => void approve(member.userId)}>Approve and share keys</button>
                </div>
              ))}
              <LinkStatus status={identityRefusal} set={setIdentityRefusal} />
              {invitation && (
                <div className="conflict-banner" role="status">
                  You were invited to a team notebook.{" "}
                  <button className="secondary" onClick={() => void joinTeam()}>Join team</button>{" "}
                  <button className="quiet" onClick={dropInvitation}>Not now</button>
                </div>
              )}
            </div>
            {selectedNote ? (
              <>
                {conflicted.has(selectedNote.id) && (
                  <div className="conflict-banner" role="alert">
                    {recovering === selectedNote.id
                      ? "Saving the other version as a copy…"
                      : "Another device saved this page first. Your version was kept separately; save it as a copy next to this page."}
                    <button className="secondary" disabled={recovering !== null || keyWait || viewOnly} onClick={() => void keepConflictCopies()}>Keep the other version as a copy</button>
                  </div>
                )}
                <button type="button" className="quiet pane-back" onClick={() => { setPhoneList(true); requestAnimationFrame(() => document.querySelector<HTMLElement>(".note-list .note-row[aria-current]")?.focus()); }}>
                  <NavIcon name="back" /><span>{queueMode ? "Work queue" : sectionTitle(sectionID)}</span>
                </button>
                <div className="page-head">
                  <input
                    ref={pageTitleRef}
                    aria-label="Page title"
                    className="title-input"
                    readOnly={recovering === selectedNote.id || keyWait || viewOnly}
                    value={selectedNote.title}
                    onChange={(event) => editOpen(selectedNote.id, { title: event.target.value })}
                  />
                  <div className="page-head-actions">
                    {!(phone && phoneList) && recoveryNudge}
                    <p className="save-state" aria-live="polite">
                      <span className="ky-status" data-ky-status={dirty ? undefined : SYNC_TONE[syncStatus]}>{saveStatus}</span>
                      {saveDetail && <span className="save-detail">{saveDetail}</span>}
                    </p>
                    <button className="save-button secondary" disabled={busy} onClick={() => void save(selectedNote)}>
                      {busy ? "Saving…" : "Save"}
                    </button>
                    <button className="icon-button quiet menu-button" popoverTarget="page-menu" aria-label="Page options" style={{ anchorName: "--page-menu" }}><NavIcon name="more" /></button>
                    <div className="section-menu anchored-menu page-menu" id="page-menu" popover="auto" style={{ positionAnchor: "--page-menu" } as React.CSSProperties}>
                      <span className="menu-caption" aria-hidden="true">Section</span>
                      <div className="page-section-control">
                        <select
                          aria-label="Move page to section"
                          disabled={keyWait || viewOnly}
                          value={pagesInSection([selectedNote], sections, QUICK_NOTES).length ? QUICK_NOTES : selectedNote.section}
                          onChange={(event) => { closeMenu("page-menu"); void movePage(selectedNote.id, event.target.value, null); }}
                        >
                          {sectionTargets(sections, groups, parents).map((entry) => <option key={entry.id} value={entry.id}>{entry.label}</option>)}
                          <option value={QUICK_NOTES}>Quick Notes</option>
                        </select>
                        <NavIcon name="chevron" />
                      </div>
                      <button className="quiet" disabled={keyWait || viewOnly || !canShift(selectedNote.id, 1)} title="Ctrl+Alt+]" onClick={() => { closeMenu("page-menu"); void indentPage(selectedNote.id, 1); }}>Indent page</button>
                      <button className="quiet" disabled={keyWait || viewOnly || !canShift(selectedNote.id, -1)} title="Ctrl+Alt+[" onClick={() => { closeMenu("page-menu"); void indentPage(selectedNote.id, -1); }}>Outdent page</button>
                      <button className="quiet danger" disabled={keyWait || viewOnly} onClick={() => { closeMenu("page-menu"); void remove(selectedNote); }}>Delete page</button>
                    </div>
                  </div>
                </div>
                <div className="page-canvas">
                  <CanvasBoundary key={selectedNote.id}>
                  <Suspense fallback={<div className="editor-loading">Loading page…</div>}>
                    <CanvasPage
                      key={`${selectedNote.id}:${editorRevision}`}
                      pageID={selectedNote.id}
                      body={selectedNote.body}
                      editable={recovering !== selectedNote.id && !keyWait && !viewOnly}
                      onChange={(body) => editOpen(selectedNote.id, { body })}
                      onError={setError}
                      uploadFile={uploadInlineFile}
                      resolveFileUrl={resolveFileUrl}
                    />
                  </Suspense>
                  </CanvasBoundary>
                </div>
                <details className="page-panel comments" open={commentsOpen} onToggle={(event) => setCommentsOpen(event.currentTarget.open)}>
                  <summary><span>Comments</span>{commentsForNote.length > 0 && <span className="page-panel-count">{commentsForNote.length}</span>}<NavIcon name="chevron" /></summary>
                  {commentsForNote.map((comment) => (
                    <div className="comment" key={comment.id}>
                      <div className="comment-head">
                        <strong>{comment.username}{comment.section ? ` · § ${comment.section}` : ""}</strong>
                        {!auth.exportOnly && (comment.authorUserId === auth.user.id || openRole === "owner" || openRole === "admin") && <>
                          <button className="icon-button quiet menu-button" popoverTarget={`comment-menu-${comment.id}`} aria-label={`Comment options by ${comment.username}`} style={{ anchorName: `--comment-${comment.id}` }}><NavIcon name="more" /></button>
                          <div className="section-menu anchored-menu" id={`comment-menu-${comment.id}`} popover="auto" style={{ positionAnchor: `--comment-${comment.id}` } as React.CSSProperties}>
                            <button className="quiet danger" disabled={busy} onClick={() => { closeMenu(`comment-menu-${comment.id}`); void removeComment(comment); }}>Delete comment</button>
                          </div>
                        </>}
                      </div>
                      <span>{comment.body}</span>
                    </div>
                  ))}
                  <div className="comment-compose">
                    <input aria-label="Comment section (optional)" value={commentSection} onChange={(event) => setCommentSection(event.target.value)} placeholder="Section (optional)" />
                    <input aria-label="Comment" value={commentText} onChange={(event) => setCommentText(event.target.value)} placeholder="Add a comment…" />
                    <button className="secondary" disabled={busy || keyWait || auth.exportOnly} onClick={() => void addComment()}>
                      Comment
                    </button>
                  </div>
                </details>
                <details className="page-panel attachments" open={attachmentsOpen} onToggle={(event) => setAttachmentsOpen(event.currentTarget.open)}>
                  <summary><span>Attachments</span>{attachmentsForNote.length > 0 && <span className="page-panel-count">{attachmentsForNote.length}</span>}<NavIcon name="chevron" /></summary>
                  {Object.entries(uploadProgress).map(([uploadId, progress]) => (
                    <div className="upload-row" key={uploadId}>
                      <span>{progress.name} · {progress.failed ? (progress.failed === "refused" ? "not uploaded" : "waiting to retry") : `${Math.round(progress.uploaded / Math.max(progress.total, 1) * 100)}%`}</span>
                      <div className="upload-actions">
                        {progress.failed && <button className="quiet" onClick={() => void retryAttachmentUpload(uploadId)}>Retry</button>}
                        <button className="quiet" onClick={() => void cancelAttachmentUpload(uploadId)}>Cancel</button>
                      </div>
                    </div>
                  ))}
                  {attachmentsForNote.map((attachment) => (
                    <button className="attachment-row" key={attachment.id} onClick={() => void openAttachment(attachment)}>
                      <strong>{attachment.name}</strong>
                      <span>{Math.ceil(attachment.size / 1024)} KB</span>
                    </button>
                  ))}
                  <label className="attachment-picker">
                    <NavIcon name="plus" /><span>Add encrypted file</span>
                    <input type="file" disabled={busy || keyWait || viewOnly} onChange={(event) => { const file = event.target.files?.[0]; if (file) void addAttachment(file); event.currentTarget.value = ""; }} />
                  </label>
                </details>
              </>
            ) : (
              <div className="empty-editor">
                <h2>{!selected && !queueMode ? (items.length ? "Select a notebook" : "No notebooks yet") : "Your private desk"}</h2>
                <p>
                  {!selected && !queueMode ? "Start with a notebook to keep your notes together." : "Select a page or create one."} The server receives ciphertext only.
                </p>
                {!selected && !queueMode && (
                  <button disabled={busy || auth.exportOnly} onClick={() => void newWorkspace()}>New notebook</button>
                )}
                {!selected && !queueMode && auth.hosted && (
                  <button className="secondary" disabled={busy || auth.exportOnly} onClick={() => void newTeam()}>New team notebook</button>
                )}
                {selected && (
                  <button disabled={keyWait || viewOnly} onClick={() => void newNote()}>Create a note</button>
                )}
              </div>
            )}
          </section>
        </div>
        {view === "settings" && (
          <SettingsView
            tab={settingsTab ?? "account"}
            username={auth.username}
            userID={auth.user.id}
            colleagueNames={colleagueNames.current}
            keysFor={(item) => ownCopyKeysFor(items.find((entry) => entry.id === item.containerID), item.keyGeneration)}
            onForgetDevice={onForgetDevice}
            onAuthSecret={onAuthSecret}
            identityState={identityState}
            sso={Boolean(auth.sso)}
            hosted={auth.hosted === true}
            heldIdentity={heldIdentity}
            identityStore={identityStore}
            stepUp={keyAPI.stepUp}
            live={live}
            recoveryPrompt={recoveryPrompt}
            onIdentityChanged={afterIdentityChange}
            onReset={(next) => { void retireWaitingEdits(next).catch(() => undefined).finally(afterIdentityChange); }}
            resetUnfinished={resetUnfinished}
            waitingHeld={waitingHeld}
            reminders={reminderPrefs}
            onReminders={setReminderPrefs}
          />
        )}
      {commitToastAt && commitToastVisible(commitToastAt) && (
        <button className="toast commit-toast" onClick={() => setCommitToastAt(null)}>
          {commitToastLabel(commitToastAt)} ×
        </button>
      )}
      {error && (
        <button className="toast error" onClick={() => setError("")}>
          {error} ×
        </button>
      )}
    </AppFrame>
  );
}

/** everyday: the account holds an identity whose password copy is re-wrapped; an administrator account has none. */
function PasswordSettings({ username, userID, everyday, onAuthSecret, onIdentityCreated, onChanged }: { username: string; userID: string; everyday: boolean; onAuthSecret: (authSecret: string) => void; onIdentityCreated: () => void; onChanged?: (authSecret: string) => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    const confirmation = (
      (event.currentTarget as HTMLFormElement).elements.namedItem(
        "confirm",
      ) as HTMLInputElement
    )?.value;
    const problem = passwordChangeProblem(next, confirmation);
    if (problem) {
      setStatus(problem);
      return;
    }
    setBusy(true);
    try {
      const name = username || prompt("Username")?.trim();
      if (!name) throw new Error("Username is required");
      const oldParams = await loginParams(name);
      const currentKeys = await deriveLoginKeys(current, oldParams.loginSalt, oldParams.iterations, loginFloor(name));
      const newLoginSalt = randomLoginSalt();
      const newKeys = await deriveLoginKeys(next, newLoginSalt, 600000);
      if (!everyday) {
        await changePassword({ currentAuthSecret: currentKeys.authSecret, newAuthSecret: newKeys.authSecret, newLoginSalt, iterations: 600000 });
        pinLogin(name);
        setCurrent("");
        setNext("");
        setStatus("Password changed.");
        onChanged?.(newKeys.authSecret);
        return;
      }
      const cached = await getIdentityKey(name, userID).catch(() => undefined);
      const rewrapped = await rewrapIdentity(identityAPI, userID, currentKeys, newKeys, cached);
      await rememberAfter(() => changePassword({
        currentAuthSecret: currentKeys.authSecret,
        newAuthSecret: newKeys.authSecret,
        newLoginSalt,
        iterations: 600000,
        identityDeviceId: rewrapped?.identityDeviceId,
        wrappedIdentityKey: rewrapped?.wrappedIdentityKey,
      }), name, rewrapped && { userID, identity: rewrapped.identity });
      pinLogin(name);
      // No identity yet (e.g. an administrator set the old password): create it under the new one
      // before the workspace opens, so it never caches an absent identity.
      if (!rewrapped) {
        await settleIdentity(name, userID, newKeys);
        onIdentityCreated();
      }
      onAuthSecret(newKeys.authSecret);
      setCurrent("");
      setNext("");
      setStatus("Password changed.");
      onChanged?.(newKeys.authSecret);
    } catch (error) {
      setStatus(
        error instanceof Error ? error.message : "Unable to change password",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="config-card">
      <h2>Change password</h2>
      <p className="config-muted">
        Passwords are converted to client-derived secrets in this browser. They
        are never sent to the server. Changing it signs out your other browsers
        and unpairs your devices; this browser stays signed in.
      </p>
      <form onSubmit={submit}>
        <label className="field">
          <span>Current password</span>
          <input
            type="password"
            value={current}
            onChange={(event) => setCurrent(event.target.value)}
            required
          />
        </label>
        <label className="field">
          <span>New password</span>
          <input
            type="password"
            value={next}
            onChange={(event) => setNext(event.target.value)}
            required
          />
        </label>
        <label className="field">
          <span>Confirm new password</span>
          <input name="confirm" type="password" required />
        </label>
        <button disabled={busy}>
          {busy ? "Changing…" : "Change password"}
        </button>
      </form>
      {status && <p className="status-line">{status}</p>}
    </section>
  );
}

// Only saved and failed are a state with a colour; unsaved, syncing and waiting to sync are neutral.
const SYNC_TONE: Record<string, "success" | "danger" | undefined> = { saved: "success", attention: "danger" };

const CHOOSE_PASSWORD = "An administrator set this account's password. Choose your own before you continue.";

/** Shown before anything else while the server reports passwordChangeRequired; nothing runs before the change. */
function ChoosePassword({ auth, onChanged, onLogout }: { auth: AuthState; onChanged: (authSecret: string) => void; onLogout: () => void }) {
  return (
    <AuthScreen tagline="Choose your own password.">
      <div className="ky-auth-card choose-password">
        <p role="status">{CHOOSE_PASSWORD}</p>
        <PasswordSettings username={auth.username} userID={auth.user.id} everyday={auth.user.accountKind === "user"} onAuthSecret={() => {}} onIdentityCreated={() => {}} onChanged={onChanged} />
        <button type="button" className="ky-auth-link" onClick={onLogout}>Sign out</button>
      </div>
    </AuthScreen>
  );
}

function SettingsView({
  tab,
  username,
  userID,
  onForgetDevice,
  onAuthSecret,
  colleagueNames,
  keysFor,
  identityState,
  sso,
  hosted,
  heldIdentity,
  identityStore,
  stepUp,
  onIdentityChanged,
  onReset,
  resetUnfinished,
  waitingHeld,
  live,
  recoveryPrompt,
  reminders,
  onReminders,
}: {
  tab: SettingsTab;
  username: string;
  userID: string;
  /** Usernames seen in key passes this session, for the colleague keys card. */
  colleagueNames: Record<string, string>;
  /** Keys this browser holds for a queued edit: its notebook's key for that generation, or the waiting key. */
  keysFor: (item: { containerID: string; keyGeneration?: number }) => KeyRef[];
  onForgetDevice?: () => void;
  onAuthSecret: (authSecret: string) => void;
  identityState: IdentityStatus | "unknown";
  /** A single sign-on session: it creates its key from the notebook list, not with a password. */
  sso: boolean;
  /** A hosted member signs in with the identity provider only: no password to set. */
  hosted: boolean;
  heldIdentity: () => Promise<HeldIdentity | undefined>;
  identityStore: IdentityStore;
  stepUp: () => Promise<void>;
  /** A link, restore, reset or new identity: re-reads the identity, the waiting key and the code state, then runs a key pass. */
  onIdentityChanged: () => void;
  /** A reset from this browser: retires the waiting edits, then as onIdentityChanged. */
  onReset: (identity: HeldIdentity) => void;
  /** This browser's reset committed without its answer (M4). */
  resetUnfinished: boolean;
  /** A waiting key is held: waiting edits it does not open are listed as sealed under a previous key. */
  waitingHeld: boolean;
  live: PublicIdentity | null | undefined;
  recoveryPrompt: boolean;
  reminders: ReminderPrefs;
  onReminders: (prefs: ReminderPrefs) => void;
}) {
  const [ownFingerprint, setOwnFingerprint] = useState("");
  const [justLinked, setJustLinked] = useState<"" | "linked" | "restored">("");
  /** Before a reset: downloads every edit this account queued on this browser, opened here (M4). */
  async function exportWaiting(): Promise<number> {
    const queued = (await pendingSaves()).filter((item) => item.owner === userID);
    if (!queued.length) return 0;
    const file = await exportUnsent(queued, (item) => openFirst(keysFor(item), (key) => decryptObject(key, item.containerID, item.id, item.payload, true)));
    downloadFile("kynotes-unsent-edits.json", file.json, "application/json");
    return queued.length - file.unreadable;
  }
  useEffect(() => {
    // From this browser's own copy of the key, so the server cannot show a different one.
    void getIdentityKey(username, userID)
      .then((identity) => (identity ? fingerprint(base64(identity.publicKey)) : ""))
      .then(setOwnFingerprint, () => setOwnFingerprint(""));
  }, [username, userID, identityState]);
  return (
    <section className="page-view settings-view" aria-labelledby="settings-heading">
      <header className="ky-page-head">
        <div>
          <h1 id="settings-heading" className="ky-page-title">Settings</h1>
          <p className="ky-page-lede">Your account, the browsers linked to it, how {names.notes} looks, and your reminders and keys.</p>
        </div>
      </header>
      <nav className="ky-settings-tabs" aria-label="Settings sections">
        {SETTINGS_TABS.map(([id, label]) => <a key={id} className="ky-nav-item" href={settingsHash(id)} aria-current={tab === id ? "page" : undefined}>{label}</a>)}
      </nav>
      {/* Every tab stays mounted, so a recovery code or link code on screen survives a tab switch. */}
      {justLinked && <p role="status">{justLinked === "restored" ? RECOVERY_RESTORED : "Linked. This browser now holds your encryption key."}</p>}
      <div className="settings-content" hidden={tab !== "account"}>
        {!hosted && <div id="password">
          <PasswordSettings username={username} userID={userID} everyday onAuthSecret={onAuthSecret} onIdentityCreated={onIdentityChanged} />
        </div>}
        <section id="device" className="config-card">
          <h2>Trusted Device & SSO</h2>
          <p className="config-muted">
            {ownFingerprint
              ? "This browser holds your encryption key, so your notes open here while you are signed in. It keeps nothing that can sign you in."
              : "This browser keeps nothing that can sign you in."}
          </p>
          <p className="config-muted">{TRUST_TEXT}</p>
          <p className="config-muted">Your user ID: <code>{userID}</code>. Team owners need it to invite you.</p>
          <p className="config-muted">
            {ownFingerprint
              ? <>Your encryption key fingerprint: <code>{ownFingerprint}</code>. Team owners see it when your key changes; compare it with them in person.</>
              : `This browser holds no encryption key for team notebooks.${noKeyHint(identityState, sso)}`}
          </p>
          {ownFingerprint && <p className="config-muted">{identityStorage() === "wrapped"
            ? `This browser keeps it wrapped under a browser key that pages cannot export. That is not protection at rest: anyone who can read this browser's profile on disk can still recover it. ${hosted ? "Signing out removes it, unless unsent edits still need it or this may be the only copy." : "Use \"Forget this device\" on shared computers."}`
            : "This site is not served over HTTPS, so this browser stores your key unwrapped in its site storage. Anyone who can read this browser's profile can copy it. Use \"Forget this device\" on shared computers."}</p>}
          {onForgetDevice && (
            <button
              type="button"
              className="secondary danger"
              onClick={async () => { if (hosted ? await askForgetDevice(username, userID) : confirm(FORGET_DEVICE)) onForgetDevice(); }}
            >
              Forget this device & sign out
            </button>
          )}
        </section>
        {identityState === "held" && live && fromBase64(live.publicKey).length === 32 && <PQUpgrade userID={userID} held={heldIdentity} store={identityStore} stepUp={stepUp} password={sso ? undefined : passwordReset(username)} onUpgraded={onIdentityChanged} />}
        {identityState === "held" && <RecoverySetup userID={userID} held={heldIdentity} live={live} sso={sso} stepUp={stepUp} autoStart={recoveryPrompt} onSaved={onIdentityChanged} />}
        {resetUnfinished && <p role="status">{RESET_UNFINISHED}</p>}
        {live && <IdentityReset userID={userID} store={identityStore} live={live} held={identityState === "held"} stepUp={stepUp} exportWaiting={exportWaiting} onReset={onReset} password={sso ? undefined : passwordReset(username)} />}
      </div>
      <div className="settings-content" hidden={tab !== "devices"}>
        {identityState === "link" && <LinkThisBrowser userID={userID} canKeep={() => vaultReady(username)} store={identityStore} onLinked={() => { setJustLinked("linked"); onIdentityChanged(); }} />}
        {identityState === "link" && <RecoveryRestore userID={userID} sso={sso} store={identityStore} stepUp={stepUp} onRestored={() => { setJustLinked("restored"); onIdentityChanged(); }} />}
        {identityState === "held" && <LinkRequests userID={userID} held={heldIdentity} stepUp={stepUp} />}
        {identityState !== "link" && identityState !== "held" && <p className="config-muted">{`This browser holds no encryption key to link another browser with.${noKeyHint(identityState, sso)}`}</p>}
      </div>
      <div hidden={tab !== "appearance"}><Appearance /></div>
      <div className="settings-content" hidden={tab !== "reminders"}>
        <ReminderSettings userID={userID} prefs={reminders} onChange={onReminders} />
      </div>
      <div className="settings-content" hidden={tab !== "colleague-keys"}>
        <PinnedKeys username={username} userID={userID} names={colleagueNames} />
      </div>
      <div className="settings-content" hidden={tab !== "share-links"}>
        {tab === "share-links" && <ShareLinks userID={userID} keysFor={keysFor} />}
      </div>
      <div className="settings-content" hidden={tab !== "unsent"}>
        <UnsentEdits username={username} userID={userID} keysFor={keysFor} waitingHeld={waitingHeld} />
      </div>
    </section>
  );
}

// An invitation link opens the app at #/invite/…: keep it in this tab for after sign-in, out of the address bar.
takeKeyringFragment(); // #kh= is stripped before anything mounts
takeInviteLink(location, history, sessionStore());
watchForUpdate({ name: names.notes });
createRoot(document.getElementById("root")!).render(
  hasWebCrypto() ? <React.StrictMode><App /></React.StrictMode> : <p role="alert">{NEEDS_HTTPS}</p>,
);
