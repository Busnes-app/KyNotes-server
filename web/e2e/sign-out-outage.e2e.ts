import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { ADMIN, adminConsole, answerStepUp, ensureSetup, OWNER, openNotebooks, openSettings, person, signIn, withDialog } from "./people";

// One edit is waiting; the exact wording per count is pinned in src/signOut.test.ts.
const WAITING = /^\d+ changes? (?:hasn’t|haven’t) been saved to the server yet\. (?:It stays|They stay) encrypted in this browser and (?:is|are) sent the next time you sign in here\. Sign out anyway\?$/;

const UNKNOWN = /^Some changes may not have been saved to the server yet\. .*encrypted in this browser.*Sign out anyway\?$/;

// The browser's storage never answers how many changes wait. Sign-out asks as if it could not know,
// after a few seconds, then closes the notes and ends the session.
test("a stalled read of the waiting changes holds a sign-out only briefly", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    await openNotebooks(page);
    await page.evaluate(() => {
      const getAll = IDBObjectStore.prototype.getAll;
      IDBObjectStore.prototype.getAll = function (this: IDBObjectStore, ...args: Parameters<IDBObjectStore["getAll"]>) {
        return this.name === "pending" ? ({} as IDBRequest<unknown[]>) : getAll.apply(this, args); // no answer, ever
      };
    });
    await withDialog(owner, { type: "confirm", text: UNKNOWN }, () => Promise.all([page.waitForEvent("dialog", { timeout: 30_000 }), page.getByRole("button", { name: "Sign out", exact: true }).click()]));
    await expect(page.getByLabel("Username")).toBeVisible();
    await expect(page.locator("#notebook-navigation")).toHaveCount(0);
    expect((await sessionOf(page)).status).toBe(401);
    expect(owner.unexpected).toEqual([]);
  } finally {
    await page.context().close();
  }
});

// A start-up check the server refuses because the organization is paused says so; no answer says that
// Notes can't be reached. Neither is a sign-out: Try again opens the notes once the check is answered.
test("opening Notes while the organization is paused says so and signs nobody out", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    const before = await sessionOf(page);
    for (const [status, code, text] of [[403, "org_not_active", /^Your organization isn’t active in .+ right now\.$/], [503, "unavailable", /^Can’t reach .+ right now\.$/]] as const) {
      await context.route("**/api/v1/auth/session", (route) => route.fulfill({ status, json: { error: { code, message: "refused" } } }));
      await page.reload();
      await expect(page.getByText(text)).toBeVisible();
      await expect(page.getByText("Ask your organization’s administrator.")).toHaveCount(code === "org_not_active" ? 1 : 0);
      await expect(page.getByText(/Your key and any unsent edits stay in this browser\./)).toBeVisible();
      await expect(page.getByLabel("Username")).toHaveCount(0);
      await context.unroute("**/api/v1/auth/session");
      await page.getByRole("button", { name: "Try again" }).click();
      await expect(page.locator("#notebook-navigation")).toBeVisible();
      expect(await sessionOf(page)).toEqual(before);
    }
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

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
    // The edit is sent while the notebook still loads: reload the open page, not the load.
    await expect(page.locator(".title-input")).toHaveValue("Written during the outage");
    expect(await page.evaluate(() => location.hash)).toBe(hash);
    await page.reload();
    await expect(page.locator(".title-input")).toHaveValue("Written during the outage");
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// One cookie per waiting sign-out, named by its session's mark (plain http here, so no __Host- prefix).
const FLAG = "kynotes_sign_out_";
const flagsOf = async (page: Page) => (await page.context().cookies()).filter((c) => c.name.startsWith(FLAG));
const flagOf = async (page: Page) => {
  const flags = await flagsOf(page);
  expect(flags.length).toBeLessThanOrEqual(1);
  return flags[0];
};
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
    expect(await flagOf(page)).toMatchObject({ name: FLAG + first.mark, value: "1", path: "/", sameSite: "Strict", httpOnly: false });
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
    await context.addCookies([{ name: FLAG + "0".repeat(32), value: "1", url: page.url(), sameSite: "Strict" }]);
    await page.reload();
    await expect(page.locator("#notebook-navigation")).toBeAttached();
    expect(await flagOf(page)).toBeUndefined();
    expect((await sessionOf(page)).status).toBe(200);
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// During a rolling update an older server answers without a mark (until newer()).
const olderServer = async (context: BrowserContext) => {
  const paths = ["**/api/v1/auth/session", "**/api/v1/auth/login"];
  for (const path of paths)
    await context.route(path, async (route) => {
      const response = await route.fetch();
      if (!response.ok()) return route.fulfill({ response });
      const { sessionMark: _, ...answer } = (await response.json()) as Record<string, unknown>;
      await route.fulfill({ response, json: answer });
    });
  return async () => { for (const path of paths) await context.unroute(path); };
};
// A sign-in made elsewhere in this browser, that no page heard of: another context's session, moved here.
const signInElsewhere = async (browser: Browser, page: Page, who: "owner" | "admin") => {
  const elsewhere = await person(browser);
  await (who === "admin" ? adminConsole(elsewhere.page) : signIn(elsewhere.page, OWNER.username, OWNER.password));
  await page.context().addCookies((await elsewhere.page.context().cookies()).filter((c) => c.name === "kynotes_session" || c.name === "csrf_token"));
  await elsewhere.page.context().close();
};

// A sign-out whose page had no mark and that failed keeps the notes closed across reloads, whatever
// session answers: it can't tell which one it was for, so it ends none by itself, not even one made in
// the same second. Try again signs out the session the browser holds; a sign-in opens the notes.
test("a sign-out whose session had no mark keeps the notes closed until Try again or a sign-in", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  const closed = async () => {
    await expect(page.getByText("Not signed out yet.")).toBeVisible();
    await expect(page.locator("#notebook-navigation")).toHaveCount(0);
    expect((await flagOf(page))?.name).toBe(FLAG + "none");
  };
  const opened = async () => {
    await expect(page.locator("#notebook-navigation")).toBeAttached();
    expect(await flagOf(page)).toBeUndefined();
  };
  let logouts = 0;
  page.on("request", (request) => { if (request.url().endsWith("/api/v1/auth/logout")) logouts++; });
  try {
    await ensureSetup(browser);
    let newer = await olderServer(context);
    await signIn(page, OWNER.username, OWNER.password);
    expect(await sessionOf(page)).toEqual({ status: 200, mark: "" });
    await context.route("**/api/v1/auth/logout", (route) => route.fulfill({ status: 503, headers: { "Retry-After": "5" }, json: { error: "unavailable", code: "unavailable" } }));
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await closed();
    await page.reload();
    await closed();
    await page.getByRole("button", { name: "Try again" }).click();
    await closed();
    await context.unroute("**/api/v1/auth/logout");

    // A later session, with the same expiry to the second: closed, but never ended by the old sign-out.
    const { hardExpiresAt } = await page.evaluate(async () => (await (await fetch("/api/v1/auth/session")).json()) as { hardExpiresAt: string });
    await newer();
    await signInElsewhere(browser, page, "owner");
    const later = await sessionOf(page);
    await context.route("**/api/v1/auth/session", async (route) => {
      const response = await route.fetch();
      await route.fulfill({ response, json: response.ok() ? { ...((await response.json()) as object), hardExpiresAt } : undefined });
    });
    logouts = 0;
    await page.reload();
    await closed();
    expect(await sessionOf(page)).toEqual(later);
    expect(logouts).toBe(0);
    await context.unroute("**/api/v1/auth/session");

    // The person's own click ends it, and a new sign-in opens the notes.
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByLabel("Username")).toBeVisible();
    expect((await sessionOf(page)).status).toBe(401);
    expect(await flagOf(page)).toBeUndefined();
    await signIn(page, OWNER.username, OWNER.password);
    await opened();

    // A sign-in in another tab drops the flag too: this tab's notes open again.
    newer = await olderServer(context);
    await page.reload();
    await opened();
    await context.route("**/api/v1/auth/logout", (route) => route.abort());
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await closed();
    await newer();
    await context.unroute("**/api/v1/auth/logout");
    await context.clearCookies({ name: "kynotes_session" });
    const other = await context.newPage();
    await signIn(other, OWNER.username, OWNER.password);
    await opened();
    await other.close();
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

// The page a sign-out loads listens on the account channel from before its session check; signing in
// again there must not hear its own announcement and reload.
test("signing in again on the signed-out page keeps that page", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    const fresh = page.waitForRequest((request) => request.isNavigationRequest() && new URL(request.url()).searchParams.has("signedOut"));
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await fresh;
    await expect(page.getByLabel("Username")).toBeVisible();
    await page.evaluate(() => { (window as unknown as { kept: boolean }).kept = true; });
    const listed = page.waitForResponse((response) => response.url().endsWith("/api/v1/containers") && response.ok());
    await page.getByLabel("Username").fill(OWNER.username);
    await page.getByLabel("Password", { exact: true }).fill(OWNER.password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.locator("#notebook-navigation")).toBeAttached();
    await listed;
    expect(await page.evaluate(() => (window as unknown as { kept?: boolean }).kept)).toBe(true);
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

const ADMIN_NAV = (page: Page) => page.getByRole("navigation", { name: "Administration sections" });

// Tab A's sign-out answers late, after another tab signed in as someone else and began signing that
// session out (the server down for it). A's answer drops only A's flag: the later sign-out stays waiting,
// so A's tab finishes it rather than opening the other account's console.
test("a sign-out that answers late leaves a later sign-out's flag alone", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    const first = await sessionOf(page);
    let release!: () => void;
    const released = new Promise<void>((resolve) => { release = resolve; });
    const held = new Promise<void>((resolve) => {
      void page.route("**/api/v1/auth/logout", async (route) => { resolve(); await released; await route.continue(); });
    });
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await held;

    // The other tab finishes A's sign-out on load, signs in as the administrator, and starts signing that out.
    const other = await context.newPage();
    await other.goto("/");
    await expect(other.getByLabel("Username")).toBeVisible();
    await adminConsole(other);
    const second = await sessionOf(other);
    expect(second.mark).not.toBe(first.mark);
    await other.route("**/api/v1/auth/logout", (route) => route.fulfill({ status: 503, headers: { "Retry-After": "5" }, json: { error: "unavailable", code: "unavailable" } }));
    await other.getByRole("button", { name: "Sign out", exact: true }).click();
    await expect(other.getByText("Not signed out yet.")).toBeVisible();
    expect((await flagOf(other))?.name).toBe(FLAG + second.mark);

    // A's request now names A's session under the administrator's cookie: "changed", and A's tab reloads.
    release();
    await expect(page.getByLabel("Username")).toBeVisible();
    await expect(ADMIN_NAV(page)).toHaveCount(0);
    expect((await sessionOf(page)).status).toBe(401);
    expect(await flagOf(page)).toBeUndefined();
    await other.close();
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// The server ends A's session, but the answer arrives only after another tab signed in as someone else
// (whose broadcast this tab, mid sign-out, can't hear). The confirmed sign-out loads a fresh page that
// checks the session first, so it opens that account instead of the sign-in page.
test("a confirmed sign-out opens the account another tab signed in meanwhile", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    let release!: () => void;
    const released = new Promise<void>((resolve) => { release = resolve; });
    const ended = new Promise<void>((resolve) => {
      void page.route("**/api/v1/auth/logout", async (route) => {
        // The browser applied the logout's cookie before the other tab signed in; only this page's
        // handling of the answer is late, so the held answer must not clear the newer cookie again.
        const response = await route.fetch();
        const headers = Object.fromEntries(Object.entries(response.headers()).filter(([name]) => name !== "set-cookie"));
        await context.clearCookies({ name: "kynotes_session" });
        resolve();
        await released;
        await route.fulfill({ status: response.status(), headers, body: await response.body() });
      });
    });
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await ended;
    expect((await sessionOf(page)).status).toBe(401);

    const other = await context.newPage();
    await adminConsole(other);
    const fresh = page.waitForRequest((request) => request.isNavigationRequest() && new URL(request.url()).searchParams.has("signedOut"));
    release();
    await fresh;
    await expect(ADMIN_NAV(page)).toBeVisible();
    await expect(page.getByRole("button", { name: "Sign in", exact: true })).toHaveCount(0);
    expect(new URL(page.url()).searchParams.has("signedOut")).toBe(false);
    expect(await sessionOf(page)).toEqual(await sessionOf(other));
    await other.close();
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// The cached app key, as a hosted sign-in caches it (appKeyring), read and written directly.
const kek = (page: Page, action: "put" | "get") => page.evaluate((action) => new Promise<unknown>((resolve, reject) => {
  const open = indexedDB.open("ky-kynotes-keyring", 1);
  open.onupgradeneeded = () => { open.result.createObjectStore("seed", { keyPath: "keyring_pk" }); open.result.createObjectStore("kek"); };
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const tx = open.result.transaction("kek", action === "put" ? "readwrite" : "readonly");
    const req = action === "put" ? tx.objectStore("kek").put({ cached: true }, "current") : tx.objectStore("kek").get("current");
    tx.oncomplete = () => { open.result.close(); resolve(req.result); };
    tx.onerror = () => reject(tx.error);
  };
}), action);
// In a tab whose sessionStorage holds "stall-kek-wipe", the key wipe never finishes (its transaction stays
// open until the page goes). Never on the fresh page a sign-out loads.
const stallKekWipe = (page: Page) => page.context().addInitScript(() => {
  if (new URLSearchParams(location.search).has("signedOut")) return;
  const remove = IDBObjectStore.prototype.delete;
  IDBObjectStore.prototype.delete = function (this: IDBObjectStore, key: IDBValidKey | IDBKeyRange) {
    if (this.name !== "kek" || !sessionStorage.getItem("stall-kek-wipe")) return remove.call(this, key);
    const spin = () => { this.get("current").onsuccess = spin; }; // keeps the transaction open
    spin();
    return this.get("current");
  };
});

// The cached app key's wipe never finishes in the signing-out page: the sign-out goes on after
// KEY_WIPE_MS, and the fresh page it loads (?signedOut, no value) wipes the key on its 401.
test("a stalled key wipe holds a sign-out only briefly and the fresh page wipes again", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await stallKekWipe(page);
    await signIn(page, OWNER.username, OWNER.password);
    await kek(page, "put");
    await page.evaluate(() => sessionStorage.setItem("stall-kek-wipe", "1"));
    const fresh = page.waitForRequest((request) => request.isNavigationRequest() && new URL(request.url()).searchParams.has("signedOut"));
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    expect(new URL((await fresh).url()).search).toBe("?signedOut");
    await expect(page.getByLabel("Username")).toBeVisible();
    expect((await sessionOf(page)).status).toBe(401);
    expect(await kek(page, "get")).toBeUndefined();
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// A page without a mark is still signing out when someone else's session, or a later one of the same
// account, takes this browser's cookie. The sign-out ends neither: another account's opens, the same
// account's stays until Try again.
test("a sign-out without a mark never ends a sign-in made before it was sent", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  await context.addInitScript(() => { Reflect.deleteProperty(window, "BroadcastChannel"); });
  let logouts = 0;
  page.on("request", (request) => { if (request.url().endsWith("/api/v1/auth/logout")) logouts++; });
  try {
    await ensureSetup(browser);
    await stallKekWipe(page);
    for (const who of ["admin", "owner"] as const) {
      const elsewhere = await person(browser);
      await (who === "admin" ? adminConsole(elsewhere.page) : signIn(elsewhere.page, OWNER.username, OWNER.password));
      const later = (await elsewhere.page.context().cookies()).filter((c) => c.name === "kynotes_session" || c.name === "csrf_token");
      await elsewhere.page.context().close();
      const newer = await olderServer(context);
      await signIn(page, OWNER.username, OWNER.password);
      await page.evaluate(() => sessionStorage.setItem("stall-kek-wipe", "1")); // holds the sign-out for KEY_WIPE_MS
      logouts = 0;
      await page.getByRole("button", { name: "Sign out", exact: true }).click();
      await expect.poll(() => flagOf(page)).toBeDefined(); // it names the session it signs out before that one is replaced
      await newer();
      await context.addCookies(later);
      expect(logouts).toBe(0);
      const { mark } = await sessionOf(page);
      if (who === "admin") {
        await expect(ADMIN_NAV(page)).toBeVisible();
        expect(await sessionOf(page)).toEqual({ status: 200, mark });
        expect(await flagOf(page)).toBeUndefined();
        expect(logouts).toBe(0);
        await context.clearCookies();
        await page.evaluate(() => sessionStorage.clear());
        await page.goto("/");
        continue;
      }
      await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
      expect(await sessionOf(page)).toEqual({ status: 200, mark });
      expect(logouts).toBe(0);
      await page.getByRole("button", { name: "Try again" }).click();
      await expect(page.getByLabel("Username")).toBeVisible();
      expect((await sessionOf(page)).status).toBe(401);
      expect(logouts).toBe(1);
    }
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// Anyone can send a link to the signed-out page. A signed-in person who opens it keeps the cached key
// and the session: the address wipes nothing and says nothing; only a 401 does.
test("a signed-in page opened at a signed-out address keeps its key and its session", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    const before = await sessionOf(page);
    expect(before.status).toBe(200);
    for (const address of ["/?signedOut=wipe", "/?signedOut"]) {
      await kek(page, "put");
      await page.goto(address);
      await expect(page.getByRole("button", { name: "Sign out", exact: true })).toBeVisible();
      await expect(page.getByText(NEITHER)).toHaveCount(0);
      expect(new URL(page.url()).searchParams.has("signedOut")).toBe(false);
      expect(await kek(page, "get"), address).toEqual({ cached: true });
      expect(await sessionOf(page)).toEqual(before);
    }
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// A sign-out whose wipe stalled, and another tab signs in and caches its key before the fresh page
// loads. The fresh page finds that session and opens it: it never wipes the new sign-in's key.
test("a sign-in in another tab before the fresh page loads keeps its key", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await stallKekWipe(page);
    await signIn(page, OWNER.username, OWNER.password);
    await kek(page, "put");
    await page.evaluate(() => sessionStorage.setItem("stall-kek-wipe", "1"));
    let release!: () => void;
    const released = new Promise<void>((resolve) => { release = resolve; });
    const held = new Promise<void>((resolve) => {
      void page.route((url) => url.searchParams.has("signedOut"), async (route) => {
        resolve();
        await released;
        await route.fallback();
      });
    });
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await held;
    // This page is mid-navigation, so the session is read beside it.
    expect((await context.request.get(new URL("/api/v1/auth/session", page.url()).href)).status()).toBe(401);
    const other = await context.newPage();
    await signIn(other, OWNER.username, OWNER.password);
    // Its write waits behind the signing-out page's stalled wipe, which ends when that page goes.
    const cached = kek(other, "put");
    release();
    await cached;
    await expect(page.getByRole("button", { name: "Sign out", exact: true })).toBeVisible();
    await expect(page.getByText(NEITHER)).toHaveCount(0);
    expect(await sessionOf(page)).toEqual(await sessionOf(other));
    expect(await kek(page, "get")).toEqual({ cached: true });
    await other.close();
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// A page whose start-up check reached an older server (no mark, as during a rolling update) reads its
// session before each write and when it comes back into view. Once another account signed in, or the
// session has a mark, it writes nothing more and reloads as the session it finds.
test("a page that opened without a mark reloads before it writes under another sign-in", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  // No other tab can tell this page of a sign-in.
  await context.addInitScript(() => { Reflect.deleteProperty(window, "BroadcastChannel"); });
  const writes: string[] = []; // the mark each carried; never undefined, which toEqual([]) would overlook
  page.on("request", (request) => { if (request.method() === "POST" && request.url().endsWith("/api/v1/containers")) writes.push(request.headers()["x-kynotes-session"] ?? "no mark"); });
  const newNotebook = (name: string) => withDialog(owner, { type: "prompt", text: "Notebook name", answer: name }, () => page.getByRole("button", { name: "＋ New notebook" }).click());
  // Signed in with a notebook open. Opening one sends the page's presence, a write that checks the
  // session too, so it is over before the session changes and the next write is this test's own.
  const opened = async () => {
    const present = page.waitForRequest((request) => request.method() === "POST" && request.url().endsWith("/api/v1/presence"));
    await signIn(page, OWNER.username, OWNER.password);
    await openNotebooks(page);
    await present;
  };
  // Tells a page that reloaded from one that did not.
  const stay = () => page.evaluate(() => { (window as unknown as { stayed?: boolean }).stayed = true; });
  const reloaded = () => expect.poll(() => page.evaluate(() => (window as unknown as { stayed?: boolean }).stayed ?? false).catch(() => true)).toBe(false);
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    await openNotebooks(page);
    await newNotebook("One to open");
    await expect.poll(() => writes.length).toBe(1);
    writes.length = 0;
    await context.clearCookies();
    await page.goto("/");
    for (const notice of ["write", "view"]) {
      const newer = await olderServer(context);
      await opened();
      await stay();
      await signInElsewhere(browser, page, "admin");
      if (notice === "write") await newNotebook("Under the wrong account");
      else await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await reloaded();
      await expect(page.getByRole("navigation", { name: "Administration sections" })).toBeVisible();
      expect(writes).toEqual([]);
      await newer();
      await context.clearCookies();
      await page.goto("/");
    }

    // The same session, named by a newer server now: the page reloads and its writes carry the mark.
    const newer = await olderServer(context);
    await opened();
    await stay();
    await newer();
    const { mark } = await sessionOf(page);
    const early = `Before the reload ${mark}`;
    const later = `Marked later ${mark}`;
    await newNotebook(early);
    await reloaded();
    await answerStepUp(page, OWNER.password);
    await openNotebooks(page);
    await newNotebook(later);
    const notebooks = page.getByRole("navigation", { name: "Notebooks", exact: true });
    await expect(notebooks.getByText(later, { exact: true })).toHaveCount(1);
    // The page's own presence may reload it just before the first click. That notebook is then
    // written once, by the reloaded page. No write goes without this session's mark either way.
    expect(writes.filter((sent) => sent !== mark)).toEqual([]);
    await expect(notebooks.getByText(early, { exact: true })).toHaveCount(writes.length - 1);
    expect(writes.length).toBeLessThanOrEqual(2);
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// This browser's device key for an account (storage.ts, store "keys"), read directly.
const deviceKey = (page: Page, username: string) => page.evaluate((username) => new Promise<unknown>((resolve, reject) => {
  const open = indexedDB.open("kynotes-web");
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const req = open.result.transaction("keys").objectStore("keys").get(username);
    req.onsuccess = () => { open.result.close(); resolve(req.result); };
    req.onerror = () => reject(req.error);
  };
}), username);
// A key deletion that fails, per this tab's sessionStorage "fail-delete-<store>": "once" throws once,
// "always" throws every time, "block" never finishes (its transaction stays open until the page goes).
const failDeletes = (page: Page) => page.context().addInitScript(() => {
  const remove = IDBObjectStore.prototype.delete;
  IDBObjectStore.prototype.delete = function (this: IDBObjectStore, key: IDBValidKey | IDBKeyRange) {
    const flag = `fail-delete-${this.name}`;
    const mode = sessionStorage.getItem(flag);
    if (mode === "once" || mode === "always") {
      if (mode === "once") sessionStorage.removeItem(flag);
      throw new DOMException("The key store refused the deletion.", "UnknownError");
    }
    if (mode !== "block") return remove.call(this, key);
    const spin = () => { this.count().onsuccess = spin; }; // keeps the transaction open
    spin();
    return this.count();
  };
});
const FORGET = /^Forget this device and sign out\? /;
const NOT_REMOVED = "This browser’s copy of your key could not be removed.";
const STILL_HERE = `${NOT_REMOVED} It is still stored in this browser.`;
const forgetDevice = async (owner: Awaited<ReturnType<typeof person>>) => {
  await openSettings(owner.page);
  await withDialog(owner, { type: "confirm", text: FORGET }, () => owner.page.getByRole("button", { name: "Forget this device & sign out" }).click());
};

// Forget this device deletes the key first and signs out only once that finished. A deletion that
// fails signs nothing out and says so; Try again removes the key and signs out.
test("forget this device whose key deletion fails once keeps the session, and Try again finishes it", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await failDeletes(page);
    await signIn(page, OWNER.username, OWNER.password);
    expect(await deviceKey(page, OWNER.username)).toBeDefined();
    await page.evaluate(() => sessionStorage.setItem("fail-delete-keys", "once"));
    await forgetDevice(owner);
    await expect(page.getByText(NOT_REMOVED)).toBeVisible();
    await expect(page.getByText(NEITHER)).toHaveCount(0);
    expect((await sessionOf(page)).status).toBe(200);
    expect(await flagsOf(page)).toEqual([]);
    expect(await deviceKey(page, OWNER.username)).toBeDefined();

    const fresh = page.waitForRequest((request) => request.isNavigationRequest() && new URL(request.url()).searchParams.has("signedOut"));
    await page.getByRole("button", { name: "Try again" }).click();
    await fresh;
    await expect(page.getByLabel("Username")).toBeVisible();
    expect((await sessionOf(page)).status).toBe(401);
    expect(await deviceKey(page, OWNER.username)).toBeUndefined();
    await expect(page.getByText(NOT_REMOVED)).toHaveCount(0);
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// A deletion that never finishes (a blocked key store) is a failure after a few seconds, never a
// sign-out. Sign out anyway signs out, and the signed-out page keeps saying the key is still here
// until its Try again removes it.
test("a blocked key deletion is not a sign-out, and after Sign out anyway the signed-out page says the key is still here", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await failDeletes(page);
    await signIn(page, OWNER.username, OWNER.password);
    await page.evaluate(() => sessionStorage.setItem("fail-delete-keys", "block"));
    await forgetDevice(owner);
    await expect(page.getByText(NOT_REMOVED)).toBeVisible({ timeout: 10_000 });
    expect((await sessionOf(page)).status).toBe(200);
    expect(await flagsOf(page)).toEqual([]);

    await page.evaluate(() => sessionStorage.setItem("fail-delete-keys", "always"));
    const fresh = page.waitForRequest((request) => request.isNavigationRequest() && new URL(request.url()).searchParams.has("signedOut"));
    await page.getByRole("button", { name: "Sign out anyway" }).click();
    await fresh;
    await expect(page.getByLabel("Username")).toBeVisible();
    expect((await sessionOf(page)).status).toBe(401);
    await expect(page.getByText(STILL_HERE)).toBeVisible();
    expect(await deviceKey(page, OWNER.username)).toBeDefined();
    await page.reload();
    await expect(page.getByText(STILL_HERE)).toBeVisible();
    const again = page.getByRole("button", { name: "Try again" });
    await again.click();
    await expect(again).toBeEnabled(); // that attempt finished, and was refused again
    await expect(page.getByText(STILL_HERE)).toBeVisible();
    await page.evaluate(() => sessionStorage.removeItem("fail-delete-keys"));
    await again.click();
    await expect(page.getByText(STILL_HERE)).toHaveCount(0);
    expect(await deviceKey(page, OWNER.username)).toBeUndefined();
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});

// The cached app key's wipe fails on the signing-out page and again on the fresh page's 401: the
// signed-out page says the key is still here instead of staying silent, and Try again wipes it.
test("a cached app key the signed-out page cannot wipe is said, and Try again wipes it", async ({ browser }) => {
  const owner = await person(browser);
  const page = owner.page;
  const context = page.context();
  try {
    await ensureSetup(browser);
    await failDeletes(page);
    await signIn(page, OWNER.username, OWNER.password);
    await kek(page, "put");
    await page.evaluate(() => sessionStorage.setItem("fail-delete-kek", "always"));
    const fresh = page.waitForRequest((request) => request.isNavigationRequest() && new URL(request.url()).searchParams.has("signedOut"));
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await fresh;
    await expect(page.getByLabel("Username")).toBeVisible();
    expect((await sessionOf(page)).status).toBe(401);
    await expect(page.getByText(STILL_HERE)).toBeVisible();
    expect(await kek(page, "get")).toBeDefined();
    await page.evaluate(() => sessionStorage.removeItem("fail-delete-kek"));
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByText(STILL_HERE)).toHaveCount(0);
    expect(await kek(page, "get")).toBeUndefined();
    expect(owner.unexpected).toEqual([]);
  } finally {
    await context.close();
  }
});
