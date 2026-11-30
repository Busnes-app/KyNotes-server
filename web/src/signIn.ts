import { sessionStore } from "./invitations";

const RETURN_PATH = "kynotes-sso-return";

export function currentSignInPath(): string {
  return location.pathname + location.search + location.hash;
}

export function signInFailed(): boolean {
  return new URLSearchParams(location.search).get("sso_failed") === "1";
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
  rememberSignInPath(returnTo);
  const query = new URLSearchParams({ return_to: returnTo });
  if (email) query.set("login_hint", email);
  location.replace(`/api/v1/auth/oidc/login?${query}`);
}
