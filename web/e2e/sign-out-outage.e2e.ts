import { expect, test, type Page } from "@playwright/test";
import { answerStepUp, ensureSetup, OWNER, openNotebooks, person, signIn, withDialog } from "./people";

// One edit is waiting; the exact wording per count is pinned in src/signOut.test.ts.
const WAITING = /^\d+ changes? (?:hasn’t|haven’t) been saved to the server yet\. (?:It stays|They stay) encrypted in this browser and (?:is|are) sent the next time you sign in here\. Sign out anyway\?$/;

// Keys-first sign-out while the server is down: the person is told about the waiting edit first,
// every tab closes its notes, a reload keeps "Not signed out yet", and after recovery the edit is sent.
test("sign-out during an outage keeps a waiting edit and sends it after the next sign-in", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    await openNotebooks(page);
    await withDialog(owner, { type: "prompt", text: "Notebook name", answer: "Sign-out outage" }, () => page.getByRole("button", { name: "＋ New notebook" }).click());
    await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
    const created = page.waitForResponse((r) => r.request().method() === "PUT" && /\/api\/v1\/objects\/obj_/.test(r.url()) && r.ok());
    await page.getByRole("button", { name: "New page", exact: true }).click();
    const url = (await created).url();
    const hash = await page.evaluate(() => location.hash);

    // The outage: saves of this page and sign-out both fail, in every tab of this browser.
    await context.route(url, (route) => (route.request().method() === "PUT" ? route.abort() : route.fallback()));
    await context.route("**/api/v1/auth/logout", (route) => route.fulfill({ status: 503, headers: { "Retry-After": "5" }, json: { error: "unavailable", code: "unavailable" } }));
    await page.locator(".title-input").fill("Written during the outage");
    await expect(page.locator(".toast.error")).toContainText("Saved locally");

    const other = await context.newPage();
    await answerStepUp(other, OWNER.password);
    await other.goto("/" + hash);
    await expect(other.locator(".title-input")).toHaveValue("Written during the outage");

    await withDialog(owner, { type: "confirm", text: WAITING }, () => page.getByRole("button", { name: "Sign out", exact: true }).click());
    for (const tab of [page, other]) {
      await expect(tab.getByText("Not signed out yet.")).toBeVisible();
      await expect(tab.locator(".title-input")).toHaveCount(0);
    }
    await page.reload();
    await expect(page.getByText("Not signed out yet.")).toBeVisible();
    await expect(page.locator(".title-input")).toHaveCount(0);

    // Recovery: the server ends the session, then the next sign-in sends the waiting edit.
    await context.unroute("**/api/v1/auth/logout");
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByLabel("Username")).toBeVisible();
    await other.close();
    await context.unroute(url);
    const sent = page.waitForResponse((r) => r.request().method() === "PUT" && r.url() === url, { timeout: 25_000 });
    await signIn(page, OWNER.username, OWNER.password);
    await page.goto("/" + hash);
    expect((await sent).status()).toBe(200);
    await page.reload();
    await expect(page.locator(".title-input")).toHaveValue("Written during the outage");
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

const FLAG = "kynotes_sign_out";
const flagOf = async (page: Page) => (await page.context().cookies()).find((c) => c.name === FLAG);
const sessionOf = (page: Page) => page.evaluate(async () => {
  const res = await fetch("/api/v1/auth/session");
  return { status: res.status, mark: res.ok ? ((await res.json()) as { sessionMark?: string }).sessionMark ?? "" : "" };
});
const NEITHER = /You signed out|Not signed out yet/;

// A network error is not a sign-out either; a 401 is, once the session read agrees. A strange answer
// keeps the notes closed. A flag left from an earlier sign-out never ends a later sign-in.
test("sign-out after a network error finishes on a confirmed 401, and an old flag leaves a new sign-in alone", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    const first = await sessionOf(page);
    await context.route("**/api/v1/auth/logout", (route) => route.abort("internetdisconnected"));
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await expect(page.getByText("Not signed out yet.")).toBeVisible();
    await expect(page.locator("#notebook-navigation")).toHaveCount(0);
    expect(await sessionOf(page)).toEqual({ status: 200, mark: first.mark });
    // The flag is a Strict cookie holding only the session's mark, gone when the session would be.
    expect(await flagOf(page)).toMatchObject({ value: first.mark, path: "/", sameSite: "Strict", httpOnly: false });
    expect((await flagOf(page))!.expires).toBeGreaterThan(Date.now() / 1000);

    // A session answer that can't say which session this is keeps the notes closed, reload or not.
    await context.route("**/api/v1/auth/session", (route) => route.fulfill({ status: 200, json: { user: { id: "usr_x" } } }));
    await page.reload();
    await expect(page.getByText("Not signed out yet.")).toBeVisible();
    await expect(page.locator("#notebook-navigation")).toHaveCount(0);
    await context.unroute("**/api/v1/auth/session");

    // A 401 while the session still works is not a sign-out.
    await context.unroute("**/api/v1/auth/logout");
    await context.route("**/api/v1/auth/logout", (route) => route.fulfill({ status: 401, json: { error: "unauthenticated", code: "unauthenticated" } }));
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByText("Not signed out yet.")).toBeVisible();
    expect((await sessionOf(page)).status).toBe(200);

    // The server ends the session but the answer says it was already gone: the read agrees, so it counts.
    await context.unroute("**/api/v1/auth/logout");
    await context.route("**/api/v1/auth/logout", async (route) => {
      await route.fetch();
      await route.fulfill({ status: 401, json: { error: "unauthenticated", code: "unauthenticated" } });
    });
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByLabel("Username")).toBeVisible();
    expect(await flagOf(page)).toBeUndefined();
    await context.unroute("**/api/v1/auth/logout");

    // A flag naming another session (left behind when a sign-out was cut short) is dropped, not acted on.
    await signIn(page, OWNER.username, OWNER.password);
    await context.addCookies([{ name: FLAG, value: "0".repeat(32), url: page.url(), sameSite: "Strict" }]);
    await page.reload();
    await expect(page.locator("#notebook-navigation")).toBeAttached();
    expect(await flagOf(page)).toBeUndefined();
    expect((await sessionOf(page)).status).toBe(200);
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// Another tab signs in while this tab's sign-out is still clearing its push subscription: the server
// refuses to end that new session, and this tab shows the account now signed in, never "You signed out"
// or "Not signed out yet".
test("a sign-in in another tab during a slow sign-out is kept and shown", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    const first = await sessionOf(page);
    // This tab's push clean-up never answers (the sign-out goes on after its cap), and its sign-out
    // request is held until the other tab has signed in.
    await page.evaluate(() => {
      Object.defineProperty(navigator.serviceWorker, "getRegistration", { configurable: true, value: () => new Promise(() => undefined) });
    });
    let release!: () => void;
    const released = new Promise<void>((resolve) => { release = resolve; });
    const held = new Promise<void>((resolve) => {
      void page.route("**/api/v1/auth/logout", async (route) => { resolve(); await released; await route.continue(); });
    });
    const asked = Date.now();
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await expect(page.getByText(/Signing out of/)).toBeVisible();

    // The other tab finishes that sign-out itself (it finds the flag), then signs in: a new session.
    const other = await context.newPage();
    await signIn(other, OWNER.username, OWNER.password);
    const second = await sessionOf(other);
    expect(second.status).toBe(200);
    expect(second.mark).not.toBe(first.mark);
    await held;
    expect(Date.now() - asked).toBeGreaterThanOrEqual(2_900); // the push clean-up ran out its cap first
    release();

    await expect(page.locator("#notebook-navigation")).toBeAttached();
    await answerStepUp(page, OWNER.password);
    await expect(page.getByText(NEITHER)).toHaveCount(0);
    expect(await sessionOf(page)).toEqual(second);
    expect(await flagOf(page)).toBeUndefined();
    await other.close();
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// After a finished sign-out the tab keeps listening: a sign-in in another tab opens that account here too.
test("a signed-out tab shows the account another tab signs in", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await expect(page.getByLabel("Username")).toBeVisible();
    expect((await sessionOf(page)).status).toBe(401);
    const other = await context.newPage();
    await signIn(other, OWNER.username, OWNER.password);
    await expect(page.locator("#notebook-navigation")).toBeAttached();
    await answerStepUp(page, OWNER.password);
    expect(await sessionOf(page)).toEqual(await sessionOf(other));
    await other.close();
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});
