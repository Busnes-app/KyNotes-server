import { sessionStore } from "./invitations";

const ATTEMPT = "kynotes-sso-attempt";
const RETRY_WINDOW = 60_000;

function safePath(value: string): string {
  try {
    if (value.startsWith("/") && !value.startsWith("//") && new URL(value, location.origin).origin === location.origin && value.length <= 2048) return value;
  } catch { /* fall back to the app home */ }
  return "/";
}

export function currentSignInPath(): string {
  return safePath(location.pathname + location.search + location.hash);
}

export function signInFailed(): boolean {
  return new URLSearchParams(location.search).get("sso_failed") === "1";
}

export function lastSignInAttempt(): { at: number; returnTo: string } | undefined {
  try {
    const attempt: unknown = JSON.parse(sessionStore()?.getItem(ATTEMPT) ?? "null");
    if (attempt && typeof attempt === "object" && "at" in attempt && typeof attempt.at === "number" && "returnTo" in attempt && typeof attempt.returnTo === "string") {
      return { at: attempt.at, returnTo: safePath(attempt.returnTo) };
    }
  } catch { /* storage may be unavailable */ }
}

export function clearSignInAttempt(): void {
  try { sessionStore()?.removeItem(ATTEMPT); } catch { /* storage may be unavailable */ }
}

export function recentSignInAttempt(): boolean {
  const age = Date.now() - (lastSignInAttempt()?.at ?? 0);
  return age >= 0 && age < RETRY_WINDOW;
}

export function startSignIn({ returnTo, email, automatic = false }: { returnTo: string; email?: string; automatic?: boolean }): boolean {
  const store = sessionStore();
  try {
    store?.setItem(ATTEMPT, JSON.stringify({ at: Date.now(), returnTo }));
  } catch {
    if (automatic) return false;
  }
  if (!store && automatic) return false;
  const query = new URLSearchParams({ return_to: returnTo });
  if (email) query.set("login_hint", email);
  location.replace(`/api/v1/auth/oidc/login?${query}`);
  return true;
}
