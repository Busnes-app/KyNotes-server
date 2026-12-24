import { expect, test, type Page } from "@playwright/test";
import { shoot } from "./people";

const start = "**/api/v1/auth/oidc/login?*";
const deepLink = "/?view=recent#/notes/one";

async function signInMode(page: Page, mode: "hosted" | "email" | "manual-sso" | "password") {
  // The browser runs the embedded app on the throwaway server. Only the install's
  // sign-in mode is supplied here; Go tests run both modes through the actual routes.
  await page.route("**/api/v1/auth/sso-config?browser=1", (route) => route.fulfill({ json: {
    enabled: mode !== "password", issuerUrl: mode === "password" ? "" : "https://issuer.example", hosted: mode === "hosted", domainRouting: mode === "email",
  } }));
  await page.route("**/api/v1/setup", (route) => route.fulfill({ json: { setupRequired: false } }));
}

const provider = "https://issuer.example/authorize";
const callbackError = (page: Page) => new URL("/api/v1/auth/oidc/callback?state=web-test&error=access_denied", page.url()).href;

/** The hosted start: a POST carrying the browser's keyring_pk, answered with an authorize URL that echoes it. */
async function hostedStart(page: Page, seen: { returnTo: string; keyringPk: string }[], onPost?: () => Promise<void>) {
  await page.route("**/api/v1/auth/oidc/login", async (route) => {
    await onPost?.();
    expect(route.request().method()).toBe("POST");
    const body = route.request().postDataJSON() as { returnTo: string; keyring_pk: string };
    seen.push({ returnTo: body.returnTo, keyringPk: body.keyring_pk });
    return route.fulfill({ json: { authorizeUrl: `${provider}?keyring_pk=${body.keyring_pk}` } });
  });
}

test("hosted opens OIDC directly by POST with a keyring_pk, keeps the #hash out of the request and never renders a prompt", async ({ page }) => {
  await signInMode(page, "hosted");
  const forms: string[] = [];
  await page.exposeFunction("recordSignInPrompt", (text: string) => { forms.push(text); });
  await page.addInitScript(() => {
    new MutationObserver(() => {
      const prompt = document.querySelector("form input");
      if (prompt && "recordSignInPrompt" in window && typeof window.recordSignInPrompt === "function") {
        void window.recordSignInPrompt(prompt.id);
      }
    }).observe(document, { childList: true, subtree: true });
  });
  const seen: { returnTo: string; keyringPk: string }[] = [];
  let stashed: string | null = null;
  await hostedStart(page, seen, async () => { stashed = await page.evaluate(() => sessionStorage.getItem("ky-keyring-return-hash")); });
  const gets: string[] = [];
  page.on("request", (request) => { if (request.method() === "GET" && request.url().includes("/auth/oidc/login")) gets.push(request.url()); });
  await page.route(`${provider}*`, (route) => route.fulfill({ body: "Provider" }));
  await page.goto(deepLink);
  await expect(page).toHaveURL(new RegExp(`^${provider}\\?keyring_pk=`));
  expect(seen).toHaveLength(1);
  expect(seen[0].returnTo).toBe("/?view=recent");
  expect(seen[0].keyringPk).toHaveLength(1622);
  expect(new URL(page.url()).searchParams.get("keyring_pk")).toBe(seen[0].keyringPk);
  expect(stashed).toBe("#/notes/one"); // the app origin's sessionStorage, read while the POST was in flight
  expect(gets).toEqual([]);
  expect(forms).toEqual([]);
});

test("hosted refuses to follow an authorize URL on another origin or with another keyring_pk", async ({ page }) => {
  await signInMode(page, "hosted");
  for (const answer of [(pk: string) => `https://evil.example/authorize?keyring_pk=${pk}`, () => `${provider}?keyring_pk=${"A".repeat(1622)}`]) {
    await page.route("**/api/v1/auth/oidc/login", (route) => {
      const body = route.request().postDataJSON() as { keyring_pk: string };
      return route.fulfill({ json: { authorizeUrl: answer(body.keyring_pk) } });
    });
    await page.goto(deepLink);
    await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
    await expect(page).not.toHaveURL(/evil\.example|issuer\.example/);
    await page.unroute("**/api/v1/auth/oidc/login");
  }
});

test("hosted stops after a cancelled callback and resumes only on Try again", async ({ page }) => {
  await signInMode(page, "hosted");
  const seen: { returnTo: string; keyringPk: string }[] = [];
  await hostedStart(page, seen);
  await page.route(`${provider}*`, (route) => route.fulfill({ status: 302, headers: { location: callbackError(page) } }));
  await page.goto(deepLink);
  const retry = page.getByRole("button", { name: "Try again" });
  await expect(retry).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("couldn’t complete sign-in");
  await expect(page.getByLabel("Password", { exact: true })).toHaveCount(0);
  expect(seen).toHaveLength(1);
  await shoot("sso-signin", page, "hosted", "retry", retry);
  await retry.click();
  await expect.poll(() => seen.length).toBe(2);
  await expect(retry).toBeVisible();
  expect(seen[1].keyringPk).not.toBe(seen[0].keyringPk); // every attempt has its own X-Wing key
});

test("a replayed callback's retry screen starts no sign-in by itself, so it cannot loop", async ({ page }) => {
  await signInMode(page, "hosted");
  let launches = 0;
  await page.route("**/api/v1/auth/oidc/login*", (route) => { launches++; return route.fulfill({ json: { authorizeUrl: provider } }); });
  await page.goto("/?sso_failed=1");
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("couldn’t complete sign-in");
  await page.waitForTimeout(500);
  expect(launches).toBe(0);
  expect(new URL(page.url()).search).toBe("?sso_failed=1");
});

test("a refused administrator reads why, in place of the plain failure", async ({ page }) => {
  await signInMode(page, "hosted");
  await page.goto("/?sso_failed=admin_role_on_everyday_account");
  await expect(page.getByRole("alert")).toContainText("a separate KyIdentity account for administration");
  await expect(page.getByRole("alert")).not.toContainText("couldn’t complete sign-in");
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
});

test("hosted shows retry when the keyring start fails and never falls back to a GET start", async ({ page }) => {
  await signInMode(page, "hosted");
  let launches = 0;
  await page.route("**/api/v1/auth/oidc/login", (route) => { launches++; return route.fulfill({ status: 409, json: { error: { code: "sso_retry_required", message: "no" } } }); });
  await page.goto(deepLink);
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  expect(launches).toBe(1);
});

test("self-hosted email route uses a login hint and offers the local password path", async ({ page }) => {
  await signInMode(page, "email");
  await page.route("**/api/v1/auth/sign-in-route", (route) => {
    const input: unknown = route.request().postDataJSON();
    const email = input && typeof input === "object" && "email" in input ? input.email : undefined;
    return route.fulfill({ json: { kind: email === "name@suite.example" ? "sso" : "password" } });
  });
  await page.route(start, (route) => route.fulfill({ body: "Provider" }));
  await page.goto(deepLink);
  const enterEmail = async (value: string) => {
    await page.getByLabel("Email address").fill(value);
    await page.getByRole("button", { name: "Continue", exact: true }).click();
  };
  await expect(page.getByLabel("Password", { exact: true })).toHaveCount(0);
  await shoot("sso-signin", page, "single", "email", page.getByLabel("Email address"));
  await enterEmail("name@local.example");
  await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Use a different email address" }).click();
  await enterEmail("name@suite.example");
  const usePassword = page.getByRole("button", { name: "Use a password instead" });
  await expect(usePassword).toBeVisible();
  await shoot("sso-signin", page, "single", "choice", usePassword);
  await usePassword.click();
  await expect(page.getByLabel("Username")).toBeVisible();
  await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Use a different email address" }).click();
  await enterEmail("name@suite.example");
  await page.getByRole("button", { name: "Continue to single sign-on" }).click();
  await expect(page).toHaveURL(/\/auth\/oidc\/login\?/);
  const params = new URL(page.url()).searchParams;
  expect(params.get("login_hint")).toBe("name@suite.example");
  expect(params.get("return_to")).toBe(deepLink);
});

test("without SSO the original username and password form is unchanged", async ({ page }) => {
  await signInMode(page, "password");
  await page.goto("/");
  await expect(page.getByLabel("Username")).toBeVisible();
  await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
  await expect(page.getByLabel("Email address")).toHaveCount(0);
});

test("upgrading an existing self-hosted SSO install does not require a domain list", async ({ page }) => {
  await signInMode(page, "manual-sso");
  await page.route(start, (route) => route.fulfill({ body: "Provider" }));
  await page.goto(deepLink);
  await expect(page.getByLabel("Username")).toBeVisible();
  await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Email address")).toHaveCount(0);
  const sso = page.getByRole("button", { name: "Sign in with single sign-on" });
  await shoot("sso-signin", page, "single", "upgrade", sso);
  await sso.click();
  await expect(page).toHaveURL(/\/auth\/oidc\/login\?/);
  expect(new URL(page.url()).searchParams.get("return_to")).toBe(deepLink);
});
