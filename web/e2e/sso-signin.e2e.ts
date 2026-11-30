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

test("hosted opens OIDC directly with the full link and never renders a prompt", async ({ page }) => {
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
  await page.route(start, (route) => route.fulfill({ body: "Provider" }));
  await page.goto(deepLink);
  await expect(page).toHaveURL(/\/auth\/oidc\/login\?/);
  expect(new URL(page.url()).searchParams.get("return_to")).toBe(deepLink);
  expect(forms).toEqual([]);
});

test("hosted stops after a cancelled callback and resumes only on Try again", async ({ page }) => {
  await signInMode(page, "hosted");
  let launches = 0;
  await page.route(start, (route) => {
    launches++;
    return route.fulfill({ status: 302, headers: { location: "/api/v1/auth/oidc/callback?state=web-test&error=access_denied" } });
  });
  const provider = "https://issuer.example/authorize";
  await page.route("**/api/v1/auth/oidc/login", (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ returnTo: deepLink });
    launches++;
    return route.fulfill({ json: { authorizeUrl: provider } });
  });
  await page.route(provider, (route) => route.fulfill({ status: 302, headers: {
    location: new URL("/api/v1/auth/oidc/callback?state=web-test&error=access_denied", page.url()).href,
  } }));
  await page.goto(deepLink);
  const retry = page.getByRole("button", { name: "Try again" });
  await expect(retry).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("couldn’t complete sign-in");
  await expect(page.getByLabel("Password", { exact: true })).toHaveCount(0);
  expect(launches).toBe(1);
  await shoot("sso-signin", page, "hosted", "retry", retry);
  await retry.click();
  await expect(retry).toBeVisible();
  expect(launches).toBe(2);
});

test("hosted shows retry when the server refuses a second automatic redirect", async ({ page }) => {
  await signInMode(page, "hosted");
  let launches = 0;
  await page.route(start, (route) => {
    launches++;
    return route.fulfill({ status: 302, headers: { location: launches === 1 ? deepLink : "/?sso_failed=1" } });
  });
  await page.goto(deepLink);
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  expect(launches).toBe(2);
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
