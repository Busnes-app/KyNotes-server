import { names } from "./brand";
import { sessionStore } from "./invitations";
import { forgetSignedOut } from "./signOut";

const RETURN_PATH = "kynotes-sso-return";

export function currentSignInPath(): string {
  return location.pathname + location.search + location.hash;
}

export function signInFailed(): boolean {
  return new URLSearchParams(location.search).has("sso_failed");
}

const SEPARATE = `Sign out of ${names.account}, then sign in with a separate ${names.account} account for administration.`;
/** What a person can do about a refusal the server names (ssoKindMessages in internal/httpapi/sso_routes.go). */
const REFUSALS = new Map([
  ["admin_role_on_everyday_account", `This ${names.account} account carries the ${names.notes} administrator role, but it already has an everyday account here. ${SEPARATE}`],
  ["admin_username_taken", `Another account here already uses this user name. ${SEPARATE}`],
  ["admin_role_required", `This is an administrator account, and your sign-in came without the ${names.notes} administrator role. Ask whoever manages your ${names.account} accounts.`],
  ["admin_account_not_provisioned", `This ${names.account} account carries the ${names.notes} administrator role, but it has no administrator account here. Ask an administrator of this server.`],
]);

/** Why the last sign-in failed. Only a known code gets its own text: anyone can write one into the address. */
export function signInFailure(fallback: string): string {
  return REFUSALS.get(new URLSearchParams(location.search).get("sso_failed") ?? "") ?? fallback;
}

export function lastSignInPath(): string {
  try { return sessionStore()?.getItem(RETURN_PATH) ?? "/"; } catch { return "/"; }
}

export function rememberSignInPath(returnTo: string): void {
  try { sessionStore()?.setItem(RETURN_PATH, returnTo); } catch { /* optional retry context */ }
}

export function clearSignInPath(): void {
  try { sessionStore()?.removeItem(RETURN_PATH); } catch { /* storage may be unavailable */ }
}

export function startSignIn({ returnTo, email }: { returnTo: string; email?: string }): void {
  forgetSignedOut();
  rememberSignInPath(returnTo);
  const query = new URLSearchParams({ return_to: returnTo });
  if (email) query.set("login_hint", email);
  location.replace(`/api/v1/auth/oidc/login?${query}`);
}
