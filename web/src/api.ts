import { confirmSSOAction } from "./reauth";
import { PageGoneError } from "./whileThere";
import type { IdentityAPI, IdentityRecord, IdentityUpload, PublicIdentity } from "./identity";
import type { Envelope, InvitationEnvelope, Member } from "./keyring";
import type { SenderNote } from "./keyService";
import type { RecoveryAPI, RecoveryCopy } from "./recovery";
import type { LoginUpgrade } from "./loginUpgrade";
import type { Legacy } from "./pages";
export type AccountKind = "user" | "admin";
export type User = { id: string; role: string; username?: string; accountKind: AccountKind } & ({ tenancy: "multi" } | { tenancy?: never });
export type Session = { version?: string; sso?: boolean; /** The server's mark of this session (auth.SessionMark): stable for its life, another for every sign-in. */ sessionMark?: string; /** Signed in only to export, as the organization is paused or due for deletion: nothing can be written. */ exportOnly?: boolean; /** With exportOnly: the organization's status, for the page's words. */ organizationStatus?: string; /** Hosted member: [issuer, org_id, user_id, client_id], the scope of a cached app key. */ keyringScope?: string[]; user: User; passwordChangeRequired?: boolean; expiresAt: string; hardExpiresAt: string };
export type Container = { id: string; kind: string; teamId?: string; metaCiphertext: string; metaVersion: number; changeSeq: number; keyGeneration: number; sharedGeneration: number };
export type Comment = { id: string; authorUserId: string; username: string; bodyCiphertext: string; keyGeneration?: number; createdAt: string };
export type Invitation = { id: string; token: string; expiresAt: string };

/** A row generation from the server: a non-negative safe integer, else undefined, which readKeys never opens. */
export function serverGeneration(value: unknown): number | undefined {
  const parsed = typeof value === "string" ? (/^\d+$/.test(value) ? Number(value) : Number.NaN) : value;
  return typeof parsed === "number" && Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
}
const withGeneration = <T extends { keyGeneration?: unknown }>(rows: T[]) => rows.map((row) => ({ ...row, keyGeneration: serverGeneration(row.keyGeneration) }));
export type AdminUser = { id: string; username: string; role: string; accountKind: AccountKind; status: string; quotaBytes: number; createdAt: string };
export type AdminTeam = { id: string; ownerUserId: string; ownerUsername: string; memberCount: number; keyed: boolean; named: boolean };
export type Change = { id: string; kind: string; changeSeq: number; deleted: boolean };
export type Note = { id: string; title: string; body: string; version: number; updatedAt: string; section?: string; order?: string; level?: 0 | 1 | 2; legacy?: Legacy };

type APIError = { error?: { code?: string; message?: string; challenge?: string; reason?: string; sessionMark?: string }; conflictId?: string; currentVersion?: number };
/**
 * challenge: the open KySignOn confirmation a 409 step_up_pending names, so the caller can cancel it. endedSession: the
 * mark of this browser's last session when the server says it was ended on purpose, not that it ran out (said once).
 */
export class APIRequestError extends Error { code?: string; challenge?: string; endedSession?: string; conflictId?: string; currentVersion?: number; status?: number; constructor(message: string, detail: APIError, status?: number) { super(message); this.name = "APIRequestError"; this.code = detail.error?.code; this.challenge = typeof detail.error?.challenge === "string" ? detail.error.challenge : undefined; this.endedSession = status === 401 && detail.error?.reason === "ended" && typeof detail.error.sessionMark === "string" ? detail.error.sessionMark : undefined; this.conflictId = detail.conflictId; this.currentVersion = detail.currentVersion; this.status = status; } }

/** Marks writes from a bundle that seals shared containers with their container key; the server refuses shared-container writes without it. */
export const KEY_SCHEME = "shared-v2";

/** Names the session a page belongs to on every write; the server refuses a mismatch with 409 session_changed and changes nothing. */
export const HEADER_SESSION_MARK = "X-Kynotes-Session";
/** Marks the session check of a page that acts on the answer "ended" (startUp). */
const HEADER_START = "X-Kynotes-Start";
/**
 * The session this page opened: set by the start-up session check, a sign-in and setup, and never
 * cleared by a sign-out, so a page left open can't act under a later sign-in. A later read never
 * changes it. "" (no header) before any, and when an older server answered during a rolling update:
 * such a page remembers its user instead (checkPageSession).
 */
let pageSession = { mark: "", hardExpiresAt: "", user: "", leaving: false, replaced: false };
export const pageSessionMark = () => pageSession.mark;
export const pageSessionHardExpiry = () => pageSession.hardExpiresAt;
function belongsTo<T extends { sessionMark?: unknown; hardExpiresAt?: unknown; user?: { id?: unknown } }>(res: T): T {
  const text = (value: unknown) => (typeof value === "string" ? value : "");
  pageSession = { mark: text(res.sessionMark), hardExpiresAt: text(res.hardExpiresAt), user: text(res.user?.id), leaving: false, replaced: false };
  return res;
}
/** The page is signing out: its last requests are for the session it ends, and never reload it. */
export const leavePageSession = () => { pageSession.leaving = true; };
/** From the start of a sign-out on, before the page's own screens are gone. */
export const pageSessionLeaving = () => pageSession.leaving;
const otherSignIn = () => new APIRequestError("this page belongs to another sign-in", { error: { code: "session_changed" } }, 409);
/**
 * A page without a mark reads its session before every write, since the server can't refuse one that
 * names no session: once another account signed in, or the session has a mark, nothing more is
 * written and the page reloads as the session it finds. An answer without a user can't tell: refused too.
 * So is a write whose page began to sign out, or signed in anew, while its check was out.
 */
export async function checkPageSession(): Promise<void> {
  const page = pageSession;
  if (page.mark || !page.user) return;
  if (!page.replaced) {
    const leaving = page.leaving;
    const now = await session();
    if (page !== pageSession || page.leaving !== leaving) throw otherSignIn();
    if (now.user?.id === page.user && !now.sessionMark) return;
    if (now.user && !page.replaced && !leaving) {
      page.replaced = true;
      location.reload();
    }
  }
  throw otherSignIn();
}
/** Whether this browser's session is still the page's own. undefined: it can't tell (no answer, an older server's, or the page is signing out). */
export async function pageSessionStands(): Promise<boolean | undefined> {
  const page = pageSession;
  const now = await session().catch(() => undefined);
  if (page !== pageSession || page.leaving || !now?.user) return undefined;
  if (now.user.id !== page.user) return false;
  return page.mark && now.sessionMark ? now.sessionMark === page.mark : undefined;
}
/** Writes that open or end a session rather than act under the page's own. */
const SESSION_CHANGES = new Set(["/api/v1/setup", "/api/v1/auth/login-params", "/api/v1/auth/login", "/api/v1/auth/logout", "/api/v1/auth/sign-in-route", "/api/v1/auth/oidc/login"]);

export function csrfToken(): string {
  return document.cookie.split("; ").find((v) => v.startsWith("csrf_token="))?.slice(11) ?? "";
}

/** Refuses what is about to leave, by throwing. Every call that carries a container key, or something sealed with one, takes one (outbound.ts). */
export type Gate = () => Promise<void>;

// Both JSON operations and capsule downloads use this one bounded retry path. The gate is asked right before
// each send, and before the confirmation is asked for: it can stay open for minutes.
export async function actionFetch(path: string, init: RequestInit = {}, gate?: Gate): Promise<Response> {
 const page = pageSession;
 const gone = () => page !== pageSession || page.leaving;
 await gate?.();
 const response = await fetch(path, init);
 if (response.status !== 403) return response;
 let detail: unknown;
 try { detail = await response.clone().json(); } catch { return response; }
 if (typeof detail !== "object" || detail === null || !("error" in detail) || typeof detail.error !== "object" || detail.error === null) return response;
 const error = detail.error;
 if (!("code" in error) || error.code !== "sso_step_up_required" || !("challenge" in error) || typeof error.challenge !== "string") return response;
 const challenge = error.challenge;
 const wanted = async () => {
  try {
   await gate?.();
   if (gone()) throw new PageGoneError();
  } catch (refused) {
   // No longer wanted: given back, so it doesn't stay valid or stand in the way of the next one. A sign-out ends it with the session.
   if (!gone()) await cancelSSOStepUp(challenge).catch(() => undefined);
   throw refused;
  }
 };
 await wanted();
 await confirmSSOAction(challenge, csrfToken(), gone);
 await wanted();
 const headers = new Headers(init.headers); headers.set("X-Kynotes-Step-Up", challenge);
 return fetch(path, { ...init, headers });
}

/** What a refused response says, with its code; message replaces the server's own. */
async function refusal(response: Response, message?: string): Promise<APIRequestError> {
  let detail: APIError = {};
  try { detail = await response.json() as APIError; } catch { /* opaque server error */ }
  return new APIRequestError(message ?? detail.error?.message ?? `Request failed (${response.status})`, detail, response.status);
}

export async function request<T>(path: string, init: RequestInit = {}, gate?: Gate): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    if (!SESSION_CHANGES.has(path)) await checkPageSession();
    headers.set("X-CSRF-Token", csrfToken());
    headers.set("X-Kynotes-Key-Scheme", KEY_SCHEME);
    if (pageSession.mark && !headers.has(HEADER_SESSION_MARK)) headers.set(HEADER_SESSION_MARK, pageSession.mark);
  }
  const response = await actionFetch(path, { ...init, headers, credentials: "include" }, gate);
  if (!response.ok) throw await refusal(response);
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

export async function checkSetup() {
  return request<{ setupRequired: boolean }>("/api/v1/setup");
}

export type SetupAccount = { username: string; authSecret: string; loginSalt: string; iterations: number };

export function setupInit(admin: SetupAccount, everyday: SetupAccount, setupToken: string) {
  return request<{ ok: boolean; user: User; expiresAt: string; hardExpiresAt: string; sessionMark?: string }>("/api/v1/setup", {
    method: "POST",
    body: JSON.stringify({ admin, everyday, setupToken: setupToken.trim() }),
  }).then(belongsTo);
}

export async function loginParams(username: string) {
  return request<{ loginSalt: string; iterations: number }>("/api/v1/auth/login-params", {
    method: "POST", body: JSON.stringify({ username }),
  });
}

export async function login(username: string, authSecret: string) {
  return request<Session & { identity?: IdentityRecord }>("/api/v1/auth/login", {
    method: "POST", body: JSON.stringify({ username, authSecret }),
  }).then(belongsTo);
}

/** Secrets are write-only: the server reports only whether each is set. An empty field keeps it for the
 * same issuer and client; after a change the server asks for a new one or an explicit clear. */
export type SSOSettings = {
  enabled: boolean;
  issuerUrl: string;
  clientId: string;
  clientSecret?: string;
  clientSecretSet?: boolean;
  clearClientSecret?: boolean;
  redirectUri?: string;
  autoProvision: boolean;
  hmacSecretSet?: boolean;
  clearHmacSecret?: boolean;
};

export const ssoConfig = () => request<{ enabled: boolean; issuerUrl: string; clientId: string; hosted?: true; domainRouting?: true }>("/api/v1/auth/sso-config?browser=1");
/** auto: the page's own automatic launch, which the server limits to one attempt a minute; a click is never limited. */
export const retryHostedSignIn = (returnTo: string, keyringPk?: string, auto?: boolean) => request<{ authorizeUrl: string }>("/api/v1/auth/oidc/login", {
  method: "POST", body: JSON.stringify({ returnTo, ...(keyringPk ? { keyring_pk: keyringPk } : {}), ...(auto ? { auto: true } : {}) }), redirect: "error",
});
export const signInRoute = (email: string) => request<{ kind: "sso" | "password" }>("/api/v1/auth/sign-in-route", {
  method: "POST", body: JSON.stringify({ email }),
});
export const adminSSO = () => request<SSOSettings>("/api/v1/admin/sso");
export const saveAdminSSO = (settings: SSOSettings) => request<SSOSettings>("/api/v1/admin/sso", { method: "POST", body: JSON.stringify(settings) });
export const pairAdminSSO = (issuerUrl: string, pairingToken: string, callbackUrl?: string) => request<{ success: boolean; systemId: string; settings: SSOSettings }>("/api/v1/admin/sso/pair", { method: "POST", body: JSON.stringify({ issuerUrl, pairingToken, callbackUrl }) });

/** The office networks that skip the per-address sign-in limit: the admin's list, the configured one (read-only) and the count since the last change or start. */
export type ExemptNetworks = { networks: string; environment: string; exempted: number };
export const adminExemptNetworks = () => request<ExemptNetworks>("/api/v1/admin/rate-limit-networks");
export const saveAdminExemptNetworks = (networks: string) => request<ExemptNetworks>("/api/v1/admin/rate-limit-networks", { method: "PUT", body: JSON.stringify({ networks }) });

export const session = () => request<Session>("/api/v1/auth/session");
/** Asks as a starting page: only then does the server say that the session was ended (endedSession), once, so whoever asks must act on it. */
const startUp = () => request<Session>("/api/v1/auth/session", { headers: { [HEADER_START]: "1" } });
/** The start-up session check: the session it finds is the one this page belongs to from then on. */
export const openSession = () => startUp().then(belongsTo);
/** For a page that is done with its session and won't load again: the mark of the one the server ended, or "". */
export const sessionWasEnded = (): Promise<string> => startUp().then(() => "", (error: unknown) => (error instanceof APIRequestError && error.endedSession) || "");
export type SuiteApp = { id: string; name: string; url: string };
export const suiteApps = () => request<{ apps: SuiteApp[] }>("/api/v1/suite/apps");
/** Somebody KyIdentity lets this person find; userId is "" while they have no account here. */
export type FoundPerson = { name: string; email: string; userId: string };
export const suitePeople = async (typed: string) => (await request<{ people: FoundPerson[] }>(`/api/v1/suite/people?q=${encodeURIComponent(typed)}`)).people;
export const serverTheme = () => request<{ defaultTheme: string }>("/api/v1/theme");
/** mark: the session this sign-out is for; the server ends no other (409 session_changed). */
export const logout = (mark: string) => request<void>("/api/v1/auth/logout", { method: "POST", headers: mark ? { [HEADER_SESSION_MARK]: mark } : {} });

/** A read was refused because this sign-in, or its access, is over: whatever is read after it would be refused too. */
export const accessEnded = (error: unknown) => error instanceof APIRequestError && (error.status === 401 || error.status === 403);
const answered = (error: unknown, status: number, code?: string) => error instanceof APIRequestError && error.status === status && (code === undefined || error.code === code);

/**
 * Ends the session a sign-out was started for and resolves only once the server ended it:
 * "done", or "changed" when the browser now holds another sign-in (the server refused with 409
 * session_changed and ended nothing, or a 401's session read found that sign-in). Anything else rejects, because the session may still work:
 * a 503, a network error, and a 401 the session read does not confirm. Sign-out keeps its CSRF
 * check; a page that lost its csrf_token cookie reads the session once, which re-issues it, and tries again.
 *
 * A page without a mark can't have the server refuse, so it reads the session first: another
 * account's is "changed"; its own account's that has a mark, or another expiry, may be a later
 * sign-in, so it rejects and nothing is ended. again: the person's own Try again, which ends that one.
 */
export async function endServerSession(mark: string, again = false): Promise<"done" | "changed"> {
  if (!mark) {
    const page = pageSession;
    let now: Session;
    try {
      now = await session();
    } catch (error) {
      if (answered(error, 401)) return "done";
      throw error;
    }
    if (page.user && now.user && now.user.id !== page.user) return "changed";
    if (!now.user || (!again && (now.sessionMark || (now.hardExpiresAt ?? "") !== page.hardExpiresAt))) throw new Error("can't tell which session the sign-out was for");
    mark = now.sessionMark ?? "";
  }
  const end = async (): Promise<"done" | "changed"> => {
    try {
      await logout(mark);
      return "done";
    } catch (error) {
      if (answered(error, 409, "session_changed")) return "changed";
      if (!answered(error, 401)) throw error;
    }
    // A 401 is a sign-out only once the session read says so too; a read that finds another sign-in
    // (it replaced the cookie meanwhile) leaves that one alone.
    let now: Session;
    try {
      now = await session();
    } catch (error) {
      if (answered(error, 401)) return "done";
      throw error;
    }
    // Without a mark of its own (an older server's page) it can't tell another sign-in from its own
    // session, now named by a newer server: not ended, and the notes stay closed (signOut.ts NO_MARK).
    if (mark && now.user && now.sessionMark && now.sessionMark !== mark) return "changed";
    throw new Error("the server refused the sign-out, but the session still works");
  };
  try {
    return await end();
  } catch (error) {
    if (!answered(error, 403, "csrf_failed")) throw error;
  }
  try {
    await session();
  } catch (error) {
    if (answered(error, 401)) return "done";
    throw error;
  }
  return end();
}
export const containers = () => request<Container[]>("/api/v1/containers");

/** Created without a name: the server refuses one, and the name is sealed only once the first key exists. */
export function createContainer(kind = "workbook", teamId = "") {
  return request<Container>("/api/v1/containers", {
    method: "POST", body: JSON.stringify({ kind, teamId }),
  });
}

/** Owner only, and only within five minutes of sign-in (server rule). */
export const deleteContainer = (id: string) => request<void>(`/api/v1/containers/${encodeURIComponent(id)}`, { method: "DELETE" });
/** createKeyed's clean-up: deletes only what is still blank (409 not_blank); an older server knows no such route and deletes nothing. */
export const deleteBlankContainer = (id: string, keepalive = false) => request<void>(`/api/v1/containers/${encodeURIComponent(id)}/blank`, { method: "DELETE", keepalive });
/** keyGeneration is the generation the name was sealed with; a shared container refuses any but the current one. */
export function updateContainer(gate: Gate, id: string, metaCiphertext: string, baseVersion: number, keyGeneration: number) {
  return request<{ metaVersion: number; changeSeq: number }>(`/api/v1/containers/${encodeURIComponent(id)}`, {
    method: "PATCH", body: JSON.stringify({ metaCiphertext, baseVersion, keyGeneration }),
  }, gate);
}

export async function serviceStatus() {
  const [health, ready] = await Promise.all([
    fetch("/healthz").then((response) => response.ok, () => false),
    fetch("/readyz").then((response) => response.ok, () => false),
  ]);
  return { health, ready };
}
export const adminUsers = () => request<AdminUser[]>("/api/v1/admin/users");
export const adminAudit = () => request<Array<Record<string, string>>>("/api/v1/admin/audit");
export const adminTeams = () => request<AdminTeam[]>("/api/v1/admin/teams");
/** Created without a name, like createContainer; the everyday owner names it. */
export function createAdminTeam(ownerUserId: string) { return request<AdminTeam>("/api/v1/admin/teams", { method: "POST", body: JSON.stringify({ ownerUserId }) }); }
export function approveMember(containerID: string, userID: string) { return request<void>(`/api/v1/containers/${encodeURIComponent(containerID)}/members/${encodeURIComponent(userID)}/approve`, { method: "POST" }); }
export function createAdminUser(input: { username: string; authSecret: string; loginSalt: string; iterations: number; accountKind: AccountKind }) { return request<{ id: string }>("/api/v1/admin/users", { method: "POST", body: JSON.stringify(input) }); }
export function resetAdminPassword(id: string, input: { newAuthSecret: string; newLoginSalt: string; iterations: number }) { return request<void>(`/api/v1/admin/users/${encodeURIComponent(id)}/password`, { method: "POST", body: JSON.stringify(input) }); }
export function addAdminTeamMember(teamID: string, userID: string, role: string) { return request<void>(`/api/v1/admin/teams/${encodeURIComponent(teamID)}/members`, { method: "POST", body: JSON.stringify({ userId: userID, role }) }); }
export function removeAdminTeamMember(teamID: string, userID: string) { return request<void>(`/api/v1/admin/teams/${encodeURIComponent(teamID)}/members/${encodeURIComponent(userID)}`, { method: "DELETE" }); }
export const adminSettings = () => request<{ defaultTheme: string }>("/api/v1/admin/settings");
export function updateAdminSettings(defaultTheme: string) { return request<void>("/api/v1/admin/settings", { method: "PATCH", body: JSON.stringify({ defaultTheme }) }); }
export function updateAdminUser(user: AdminUser) { return request<void>(`/api/v1/admin/users/${encodeURIComponent(user.id)}`, { method: "PATCH", body: JSON.stringify(user) }); }
export function changePassword(input: { currentAuthSecret: string; newAuthSecret: string; newLoginSalt: string; iterations: number; identityDeviceId?: string; wrappedIdentityKey?: string }) { return request<void>("/api/v1/auth/password", { method: "POST", body: JSON.stringify(input) }); }
/** Swaps an older account's verifier and password copy for ones at LOGIN_ITERATIONS (loginUpgrade.ts). */
export function upgradeLoginIterations(input: LoginUpgrade) { return request<void>("/api/v1/auth/login-upgrade", { method: "POST", body: JSON.stringify(input) }); }
/** Re-proves the login secret for the current session; destructive admin routes answer step_up_required until this succeeds. */
export function stepUp(authSecret: string) { return request<{ identity: IdentityRecord } | undefined>("/api/v1/auth/step-up", { method: "POST", body: JSON.stringify({ authSecret }) }); }
export async function myIdentity(): Promise<PublicIdentity | undefined> {
  try { return await request<PublicIdentity>("/api/v1/me/identity"); }
  catch (error) { if (error instanceof APIRequestError && error.code === "not_found") return undefined; throw error; }
}
export const putMyIdentity = (input: IdentityUpload) => request<{ deviceId: string; fingerprint: string; orgId: string }>("/api/v1/me/identity", { method: "PUT", body: JSON.stringify(input) });
/**
 * The silent first write of a hosted member's keyring/1 identity. A bare fetch: a 403 (no delivery
 * proof, or the 60 s allowance spent) must never open the KySignOn confirmation behind the user's back.
 */
export async function putKeyringIdentity(body: { publicKey: string; wrapAlg: string; wrappedPrivateKey: string }): Promise<{ deviceId: string; orgId?: string } | "refused" | "exists"> {
  await checkPageSession();
  const headers: Record<string, string> = { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": csrfToken(), "X-Kynotes-Key-Scheme": KEY_SCHEME };
  if (pageSession.mark) headers[HEADER_SESSION_MARK] = pageSession.mark;
  const res = await fetch("/api/v1/me/identity", { method: "PUT", credentials: "include", body: JSON.stringify(body), headers });
  if (res.status === 403) return "refused";
  // Another sign-in's 409 is not this account's identity existing: the write was refused, nothing changed.
  if (res.status === 409 && (await res.clone().json().catch(() => null))?.error?.code === "session_changed") throw otherSignIn();
  if (res.status === 409) return "exists";
  if (!res.ok) throw new APIRequestError(`Request failed (${res.status})`, {}, res.status);
  return res.json();
}
/** Replaces the keyring/1 copy (appKeyring.ts storeKeyAgain), after a confirmation at KyIdentity. */
export const replaceKeyringCopy = (input: { replaces: string; wrappedPrivateKey: string; signature: string }) => request<void>("/api/v1/me/identity/keyring", { method: "PUT", body: JSON.stringify(input) });
export const putDeviceOnlyIdentity = (publicKey: string) => request<{ deviceId: string; fingerprint: string; orgId: string }>("/api/v1/me/identity", { method: "PUT", body: JSON.stringify({ publicKey, wrapAlg: "none" }) });
/** Sets or replaces the recovery-code copy (compare-and-swap); recovery.ts saveRecovery is the only caller. */
export const putRecovery: RecoveryAPI["putRecovery"] = (input) => request<{ recoveryId: string }>("/api/v1/me/identity/recovery", { method: "PUT", body: JSON.stringify(input) });
/** Behind a user-action step-up; undefined when the account has no identity or no copy (one 404 for both). */
export async function fetchRecovery(): Promise<RecoveryCopy | undefined> {
  try { return await request<RecoveryCopy>("/api/v1/me/identity/recovery/fetch", { method: "POST" }); }
  catch (error) { if (error instanceof APIRequestError && error.code === "not_found") return undefined; throw error; }
}
/** The self-service reset: a new identity with its recovery copy, replacing the one named by expectedDeviceId. */
export const replaceIdentity: RecoveryAPI["replaceIdentity"] = (input) => request<{ deviceId: string; fingerprint: string; orgId: string }>("/api/v1/me/identity", { method: "PUT", body: JSON.stringify({ ...input, replace: true }) });
export const recoveryAPI: RecoveryAPI = { myIdentity, putRecovery, fetchRecovery, replaceIdentity };
/** A device-link request as the trusted side lists it; newcomerKey is "" until revealed to this session. */
export type LinkRequestRow = { id: string; commitment: string; createdAt: string; expiresAt: string; claimed: boolean; newcomerKey: string };
/** The newcomer's view of its request; bundle once, after approval. */
export type LinkState = { state: "pending" | "claimed" | "revealed" | "approved"; expiresAt: string; approverKey?: string; bundle?: string };
const linkURL = (id: string, suffix = "") => `/api/v1/me/link-requests/${encodeURIComponent(id)}${suffix}`;
export const createLinkRequest = (commitment: string) => request<{ id: string; expiresAt: string }>("/api/v1/me/link-requests", { method: "POST", body: JSON.stringify({ commitment }) });
export const linkRequests = () => request<LinkRequestRow[]>("/api/v1/me/link-requests");
export const claimLinkRequest = (id: string, approverKey: string) => request<void>(linkURL(id, "/claim"), { method: "POST", body: JSON.stringify({ approverKey }) });
export const revealLinkRequest = (id: string, newcomerKey: string) => request<void>(linkURL(id, "/reveal"), { method: "POST", body: JSON.stringify({ newcomerKey }) });
/** Only outbound.ts sendLinkBundle calls this (outbound.test.ts). */
export const approveLinkRequest = (id: string, bundle: string) => request<void>(linkURL(id, "/approve"), { method: "POST", body: JSON.stringify({ bundle }) });
/** A POST (CSRF, no-store): collecting deletes the approved bundle. Only outbound.ts collectLinkBundle calls this. */
export const collectLinkRequest = (id: string) => request<LinkState>(linkURL(id, "/collect"), { method: "POST" });
/** keepalive: sent from pagehide, so the request outlives the page (same-origin, custom headers allowed). */
export const cancelLinkRequest = (id: string, keepalive = false) => request<void>(linkURL(id), { method: "DELETE", keepalive });
/** Cancels an open KySignOn confirmation (the challenge a 409 step_up_pending names). */
export const cancelSSOStepUp = (challenge: string) => request<void>(`/api/v1/auth/oidc/step-up/${encodeURIComponent(challenge)}`, { method: "DELETE" });
export const identityAPI: IdentityAPI = { myIdentity, putMyIdentity, stepUp: async (authSecret) => (await stepUp(authSecret))?.identity };
export const containerEnvelopes = (containerID: string) => request<Envelope[]>(`/api/v1/containers/${encodeURIComponent(containerID)}/envelopes`);
export const putEnvelopes = (gate: Gate, containerID: string, envelopes: Envelope[]) => request<void>(`/api/v1/containers/${encodeURIComponent(containerID)}/envelopes`, { method: "PUT", body: JSON.stringify({ envelopes }) }, gate);
/** This account's signed notes about who sealed its own envelopes: public keys, nothing sealed and no key. */
export const putSenderNotes = (containerID: string, notes: SenderNote[]) => request<void>(`/api/v1/containers/${encodeURIComponent(containerID)}/sender-notes`, { method: "PUT", body: JSON.stringify({ notes }) });
export const rotateKeys = (gate: Gate, containerID: string, expectedGeneration: number, envelopes: Envelope[]) => request<{ keyGeneration: number }>(`/api/v1/containers/${encodeURIComponent(containerID)}/key-rotations`, { method: "POST", body: JSON.stringify({ expectedGeneration, envelopes }) }, gate);
/** A colleague's public identity; undefined when they have none or the server will not show it. */
export async function userIdentity(userID: string): Promise<PublicIdentity | undefined> {
  try { return await request<PublicIdentity>(`/api/v1/users/${encodeURIComponent(userID)}/identity`); }
  catch (error) { if (error instanceof APIRequestError && error.code === "not_found") return undefined; throw error; }
}
export const members = async (containerID: string): Promise<Member[]> =>
  (await request<Array<Omit<Member, "approved"> & { approved?: unknown }>>(`/api/v1/containers/${encodeURIComponent(containerID)}/members`)).map((row) => ({ ...row, approved: row.approved === true }));
export const notifications = () => request<Array<{ id: string; objectId: string; authorUserId: string; createdAt: string; kind: string }>>("/api/v1/notifications");
export const presence = (containerID: string) => request<Array<{ userId: string; state: string }>>(`/api/v1/presence?containerId=${encodeURIComponent(containerID)}`);
export function updatePresence(containerID: string, state: "editing" | "viewing" | "idle") { return request<void>("/api/v1/presence", { method: "POST", body: JSON.stringify({ containerId: containerID, state }) }); }
/** Envelopes need a fresh password step-up on the server, so a keyless invitation sends none. */
export function inviteMember(gate: Gate, containerID: string, inviteeID: string, role: string, envelopes: InvitationEnvelope[] = []) {
  return request<Invitation>(`/api/v1/containers/${encodeURIComponent(containerID)}/invitations`, { method: "POST", body: JSON.stringify(envelopes.length ? { inviteeId: inviteeID, role, envelopes } : { inviteeId: inviteeID, role }) }, gate);
}
export const acceptInvitation = (id: string, token: string) => request<void>(`/api/v1/invitations/${encodeURIComponent(id)}/accept`, { method: "POST", body: JSON.stringify({ token }) });
export function removeMember(containerID: string, userID: string) { return request<void>(`/api/v1/containers/${encodeURIComponent(containerID)}/members/${encodeURIComponent(userID)}`, { method: "DELETE" }); }
export const comments = (objectID: string): Promise<Comment[]> => request<Comment[]>(`/api/v1/objects/${encodeURIComponent(objectID)}/comments`).then(withGeneration);
export const deleteComment = (id: string): Promise<void> => request<void>(`/api/v1/comments/${encodeURIComponent(id)}`, { method: "DELETE" });
export function createComment(gate: Gate, objectID: string, bodyCiphertext: string, keyGeneration: number, mentions: string[] = []) { return request<{ id: string }>(`/api/v1/objects/${encodeURIComponent(objectID)}/comments`, { method: "POST", body: JSON.stringify({ bodyCiphertext, keyGeneration, mentions }) }, gate); }

export async function changes(containerID: string, since = 0) {
  return request<{ changes: Change[]; nextCursor: string; hasMore: boolean }>(
    `/api/v1/containers/${encodeURIComponent(containerID)}/changes?since=${since}`,
  );
}

export async function createObject(containerID: string, kind: "note" | "folder" = "note") {
  return request<{ id: string; version: number; changeSeq: number }>(
    `/api/v1/containers/${encodeURIComponent(containerID)}/objects`, {
      method: "POST", body: JSON.stringify({ kind }),
    },
  );
}

export async function readObject(objectID: string, version?: number) {
  const response = await fetch(`/api/v1/objects/${encodeURIComponent(objectID)}${version ? `?version=${version}` : ""}`, {
    credentials: "include", headers: { Accept: "application/octet-stream" },
  });
  if (!response.ok) throw await refusal(response, `Unable to read note (${response.status})`);
  // A missing or malformed generation stays undefined so readKeys finds no key.
  const keyGeneration = serverGeneration(response.headers.get("X-Kynotes-Key-Generation"));
  // When the server stored this version: the page list's date ("" from a server that does not say).
  const savedAt = response.headers.get("X-Kynotes-Saved-At") ?? "";
  return { bytes: new Uint8Array(await response.arrayBuffer()), version: Number(response.headers.get("X-Kynotes-Version") ?? 0), keyGeneration, savedAt };
}

export async function saveObject(gate: Gate, objectID: string, bytes: Uint8Array, baseVersion: number, keyGeneration: number, idempotencyKey: string) {
  return request<{ version: number; resourceId?: string; commitReceipt?: string }>(`/api/v1/objects/${encodeURIComponent(objectID)}`, {
    method: "PUT",
    body: bytes as unknown as BodyInit,
    headers: {
      "Content-Type": "application/octet-stream",
      "X-Kynotes-Base-Version": String(baseVersion),
      "X-Kynotes-Key-Generation": String(keyGeneration),
      "Idempotency-Key": idempotencyKey,
    },
  }, gate);
}

export function createUpload(gate: Gate, containerID: string, declaredBytes: number, expectedDigest: string) { return request<{ uploadId: string; chunkBytes: number; nextChunk: number }>(`/api/v1/containers/${encodeURIComponent(containerID)}/uploads`, { method: "POST", body: JSON.stringify({ declaredBytes, expectedDigest, kind: "attachment" }) }, gate); }
export const uploadStatus = (uploadID: string) => request<{ uploadId: string; status: string; receivedBytes: number; nextChunk: number }>(`/api/v1/uploads/${encodeURIComponent(uploadID)}`);
export const deleteUpload = (uploadID: string) => request<void>(`/api/v1/uploads/${encodeURIComponent(uploadID)}`, { method: "DELETE" });
export function uploadChunk(gate: Gate, uploadID: string, index: number, bytes: Uint8Array) { return request<{ receivedBytes: number; nextChunk: number }>(`/api/v1/uploads/${encodeURIComponent(uploadID)}`, { method: "PATCH", body: bytes as unknown as BodyInit, headers: { "Content-Type": "application/octet-stream", "X-Kynotes-Chunk-Index": String(index) } }, gate); }
export function finalizeUpload(gate: Gate, uploadID: string, metadataCiphertext: string, keyGeneration: number) { return request<{ attachmentId: string; digest: string; bytes: number }>(`/api/v1/uploads/${encodeURIComponent(uploadID)}/finalize`, { method: "POST", body: JSON.stringify({ metadataCiphertext, keyGeneration }) }, gate); }
export function attachToObject(objectID: string, attachmentID: string, objectVersion: number) { return request<void>(`/api/v1/objects/${encodeURIComponent(objectID)}/attachments`, { method: "POST", body: JSON.stringify({ attachmentId: attachmentID, objectVersion }) }); }
export const objectAttachments = (objectID: string) => request<Array<{ id: string; bytes: number; metadataCiphertext: string; keyGeneration?: number }>>(`/api/v1/objects/${encodeURIComponent(objectID)}/attachments`).then(withGeneration);
export async function downloadAttachment(attachmentID: string) { const response = await fetch(`/api/v1/attachments/${encodeURIComponent(attachmentID)}`, { credentials: "include", headers: { Accept: "application/octet-stream" } }); if (!response.ok) throw await refusal(response, "Unable to download attachment"); return new Uint8Array(await response.arrayBuffer()); }

export const objectConflicts = (objectID: string) => request<Array<{ id: string; baseVersion: number; currentVersion: number; keyGeneration?: number; createdAt: string; resolved: boolean }>>(`/api/v1/objects/${encodeURIComponent(objectID)}/conflicts`).then(withGeneration);
export async function conflictCiphertext(conflictID: string) { const response = await fetch(`/api/v1/conflicts/${encodeURIComponent(conflictID)}`, { credentials: "include", headers: { Accept: "application/octet-stream" } }); if (!response.ok) throw new Error(`Unable to read conflicting version (${response.status})`); return new Uint8Array(await response.arrayBuffer()); }
export const resolveConflict = (conflictID: string) => request<void>(`/api/v1/conflicts/${encodeURIComponent(conflictID)}/resolve`, { method: "POST" });

export function createSealedShareLink(ciphertext: Uint8Array, expiresAt: string) {
  let binary = ""; for (const byte of ciphertext) binary += String.fromCharCode(byte);
  return request<{ id: string; token: string; expiresAt: string }>("/api/v1/share-links", { method: "POST", body: JSON.stringify({ ciphertext: btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", ""), expiresAt }) });
}

export type ShareLinkSummary = { id: string; createdAt: string; expiresAt: string; bytes: number };
export const listShareLinks = () => request<ShareLinkSummary[]>("/api/v1/share-links");
/** Whether share links of this person's organization work now; message says why not. */
export const shareLinksStatus = () => request<{ allowed: boolean; message: string }>("/api/v1/share-links/status");
export const revokeShareLink = (id: string) => request<void>(`/api/v1/share-links/${encodeURIComponent(id)}`, { method: "DELETE" });

export async function fetchShareCiphertext(token: string) {
  const response = await fetch(`/api/v1/share-links/${encodeURIComponent(token)}`, { headers: { Accept: "application/octet-stream" } });
  if (!response.ok) {
    const refused = await refusal(response);
    throw refused.code === "public_links_off" ? refused : new Error("This encrypted link is invalid or expired.");
  }
  return new Uint8Array(await response.arrayBuffer());
}

export const deleteObject = (objectID: string) => request<void>(`/api/v1/objects/${encodeURIComponent(objectID)}`, { method: "DELETE" });
// Reminder push (opt-in): an empty push at a UTC minute; the server never sees which task.
export const pushKey = () => request<{ publicKey: string }>("/api/v1/push/web/key");
/** False when another account registered this subscription and the server can't tell that it is this browser's: the browser needs a new one. */
export async function putPushSubscription(endpoint: string, keys?: Record<string, string>): Promise<boolean> {
  try { await request<void>("/api/v1/push/web/subscriptions", { method: "PUT", body: JSON.stringify({ endpoint, keys }) }); return true; }
  catch (error) { if (error instanceof APIRequestError && error.code === "subscription_in_use") return false; throw error; }
}
export const deletePushSubscription = (endpoint: string) => request<void>("/api/v1/push/web/subscriptions", { method: "DELETE", body: JSON.stringify({ endpoint }) });
export const serverReminders = () => request<Array<{ id: string; at: string }>>("/api/v1/reminders");
export const putReminder = (id: string, at: string) => request<void>(`/api/v1/reminders/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify({ at }) });
export const deleteReminder = (id: string) => request<void>(`/api/v1/reminders/${encodeURIComponent(id)}`, { method: "DELETE" });

/** Retains legacy decryption and replaces the password/recovery copies atomically. */
export const upgradeIdentity = (input: { deviceID: string; publicKey: string; wrapAlg: string; wrappedPrivateKey: string; recoveryKey: string }) => request<{ deviceId: string; recoveryId: string; orgId?: string }>("/api/v1/me/identity/pq-upgrade", { method: "POST", body: JSON.stringify(input) });
