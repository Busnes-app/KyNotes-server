import { expect, type Page, test } from "@playwright/test";
import { ensureSetup, OWNER, type Person, person, signIn, withDialog, openNotebooks } from "./people";

const EARLIER = "Load race earlier";
const FRESH = "Load race fresh";

test("a notebook created while the notebook list loads stays open", async ({ browser }) => {
  const owner = await person(browser);
  try {
    await ensureSetup(browser);
    await signIn(owner.page, OWNER.username, OWNER.password);
    const { page } = owner;
    const title = page.locator(".workspace-title");
    // Another notebook, so the list load has something else to pick.
    await openNotebooks(page);
    await withDialog(owner, { type: "prompt", text: "Notebook name", answer: EARLIER }, () => page.getByRole("button", { name: "＋ New notebook" }).click());
    await expect(title).toHaveText(EARLIER);
    await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
    const earlier = /#\/(cnt_[0-9a-z]+)/.exec(page.url())![1];

    // Left before the hold: a last background request of the old page would take it.
    await page.goto("about:blank");
    // After a fresh load, this tab's first list is read from the server at once but delivered late,
    // so the creation lands mid-load and the list predates it.
    let arrived!: () => void, release!: () => void;
    const fetching = new Promise<void>((resolve) => { arrived = resolve; });
    const held = new Promise<void>((resolve) => { release = resolve; });
    let first = true;
    await page.route((url) => url.pathname === "/api/v1/containers", async (route) => {
      if (route.request().method() !== "GET" || !first) return route.fallback();
      first = false;
      const response = await route.fetch();
      arrived();
      await held;
      await route.fulfill({ response });
    });
    await page.goto("/");
    await fetching;
    await openNotebooks(page);
    await withDialog(owner, { type: "prompt", text: "Notebook name", answer: FRESH }, () => page.getByRole("button", { name: "＋ New notebook" }).click());
    await expect(title).toHaveText(FRESH);
    await expect(page.getByRole("navigation", { name: "Notebooks" }).getByRole("button", { name: FRESH })).toHaveAttribute("aria-current", "true");

    // The list load finishes after the creation; it must not switch back to its own pick.
    const picked = page.waitForRequest((request) => request.url().includes(`/api/v1/containers/${earlier}/changes`), { timeout: 3_000 }).then(() => true, () => false);
    release();
    await openNotebooks(page);
    await expect(page.getByRole("button", { name: EARLIER })).toBeVisible();
    expect(await picked).toBe(false);
    await expect(title).toHaveText(FRESH);
    expect(owner.unexpected).toEqual([]);
  } finally {
    await owner.page.context().close();
  }
});

async function create(owner: Person, name: string) {
  const { page } = owner;
  await openNotebooks(page);
  await withDialog(owner, { type: "prompt", text: "Notebook name", answer: name }, () => page.getByRole("button", { name: "＋ New notebook" }).click());
  await expect(page.locator(".workspace-title")).toHaveText(name);
  await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
}

// Leaves the open page (its last background request would take the hold), then holds the answer to the
// next load's request for part until release.
async function hold(page: Page, part: string) {
  await page.goto("about:blank");
  let arrived!: () => void, release!: () => void;
  const fetching = new Promise<void>((resolve) => { arrived = resolve; });
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route((url) => url.pathname === part, async (route) => {
    const response = await route.fetch();
    arrived();
    await held;
    await route.fulfill({ response });
  }, { times: 1 });
  return { fetching, release };
}

// A link, a bookmark or Back to a page of the notebook that is still loading: the page opens and the
// address keeps it, whether it changed before or after the pages were read. A later pick wins.
test("an address opened while its notebook loads opens its page", async ({ browser }) => {
  const owner = await person(browser);
  try {
    await ensureSetup(browser);
    await signIn(owner.page, OWNER.username, OWNER.password);
    const { page } = owner;
    const other = `Address other ${Date.now()}`, target = `Address target ${Date.now()}`; // a retry finds the first try's
    const row = (name: string) => page.getByRole("navigation", { name: "Notebooks" }).getByRole("button", { name, exact: true });
    await create(owner, other);
    await create(owner, target);
    await page.getByRole("button", { name: "New page", exact: true }).click();
    await page.locator(".title-input").fill("Opened by address");
    await expect(page.locator(".save-state .ky-status")).toHaveText("Saved to server");
    const address = await page.evaluate(() => location.hash);
    const container = /#\/(cnt_[0-9a-z]+)/.exec(address)![1];
    const object = address.split("/").pop()!;

    for (const part of [`/api/v1/containers/${container}/changes`, `/api/v1/objects/${object}`]) {
      const load = await hold(page, part);
      await page.goto(`/#/${container}`);
      await load.fetching;
      await page.evaluate((hash) => { location.hash = hash; }, address);
      load.release();
      await expect(page.locator(".title-input")).toHaveValue("Opened by address");
      await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
      expect(await page.evaluate(() => location.hash)).toBe(address);
    }

    const load = await hold(page, `/api/v1/containers/${container}/changes`);
    await page.goto(`/#/${container}`);
    await load.fetching;
    await page.evaluate((hash) => { location.hash = hash; }, address);
    await openNotebooks(page);
    await row(other).click();
    load.release();
    await expect(page.locator(".workspace-title")).toHaveText(other);
    await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
    await expect(page.locator(".title-input")).toHaveCount(0);
    expect(await page.evaluate(() => location.hash)).not.toContain(container);
    expect(owner.unexpected).toEqual([]);
  } finally {
    await owner.page.context().close();
  }
});

// The address changes in the moment the load ends. The browser reports a change a little later, so the app
// may write its own address first ("late"), or hear of it before the finished load is in effect ("early").
test("an address opened just as its notebook finishes loading opens its page", async ({ browser }) => {
  const owner = await person(browser);
  try {
    await ensureSetup(browser);
    await signIn(owner.page, OWNER.username, OWNER.password);
    const { page } = owner;
    const title = page.locator(".title-input");
    await create(owner, `Address moment ${Date.now()}`);
    const root = await page.evaluate(() => location.hash);
    const container = root.split("/")[1]!;
    await page.getByRole("button", { name: "New page", exact: true }).click();
    await title.fill("Opened at the last moment");
    await expect(page.locator(".save-state .ky-status")).toHaveText("Saved to server");
    const address = await page.evaluate(() => location.hash);

    for (const report of ["late", "early"]) {
      const load = await hold(page, `/api/v1/containers/${container}/changes`);
      await page.goto(`/${root}`);
      await load.fetching;
      await page.evaluate(([hash, when]) => {
        const list = document.querySelector(".note-list")!;
        const tell = () => window.dispatchEvent(new HashChangeEvent("hashchange"));
        new MutationObserver((_, observer) => {
          if (list.getAttribute("aria-busy") !== "false") return;
          observer.disconnect();
          location.hash = hash!;
          if (when === "early") tell();
          // The browser's own report is swallowed; "late" gets one well after the app has settled.
          window.addEventListener("hashchange", (event) => { event.stopImmediatePropagation(); if (when === "late") setTimeout(tell, 200); }, { capture: true, once: true });
        }).observe(list, { attributes: true });
      }, [address, report]);
      load.release();
      await expect(title, report).toHaveValue("Opened at the last moment");
      expect(await page.evaluate(() => location.hash), report).toBe(address);
    }
    expect(owner.unexpected).toEqual([]);
  } finally {
    await owner.page.context().close();
  }
});

// The app renders while the browser is reporting the new address: here a letter is typed in that very moment.
test("an address opened while the app renders opens its page", async ({ browser }) => {
  const owner = await person(browser);
  try {
    await ensureSetup(browser);
    await signIn(owner.page, OWNER.username, OWNER.password);
    const { page } = owner;
    const title = page.locator(".title-input"), saved = page.locator(".save-state .ky-status");
    const at = () => page.evaluate(() => location.hash);
    await create(owner, `Address render ${Date.now()}`);
    const add = async (name: string) => {
      const before = await at();
      await page.getByRole("button", { name: "New page", exact: true }).click();
      await expect.poll(at).not.toBe(before); // or the open page takes the name
      await title.fill(name);
      await expect(saved).toHaveText("Saved to server");
      return at();
    };
    const address = await add("Target");
    await add("Open");

    // Listeners on the window run in the order they were added, so this one has to be there before the app's.
    await page.addInitScript(() => window.addEventListener("hashchange", () => {
      const input = document.querySelector<HTMLInputElement>(".title-input")!;
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, "Open, typed on");
      input.dispatchEvent(new Event("input", { bubbles: true }));
    }, { once: true }));
    await page.reload();
    await expect(title).toHaveValue("Open");
    await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
    await page.evaluate((hash) => { location.hash = hash; }, address);
    await expect(title).toHaveValue("Target");
    expect(await at()).toBe(address);
    await page.locator(".note-row").filter({ hasText: "Open, typed on" }).click(); // what was typed is kept
    await expect(title).toHaveValue("Open, typed on");
    expect(owner.unexpected).toEqual([]);
  } finally {
    await owner.page.context().close();
  }
});

// The app writes a notebook's address once it is open, and the browser reports that a moment later. A notebook
// picked in between stays the one that opens.
test("a notebook picked just after another one opened stays picked", async ({ browser }) => {
  const owner = await person(browser);
  try {
    await ensureSetup(browser);
    await signIn(owner.page, OWNER.username, OWNER.password);
    const { page } = owner;
    const first = `Picked first ${Date.now()}`, second = `Picked second ${Date.now()}`;
    await create(owner, first);
    await create(owner, second);
    // Listeners on the window run in the order they were added, so this one has to be there before the app's.
    await page.addInitScript((name) => {
      const row = () => Array.from(document.querySelectorAll<HTMLButtonElement>("#notebook-tree .notebook-item")).find((item) => item.innerText.trim() === name)!;
      window.addEventListener("hashchange", (event) => {
        event.stopImmediatePropagation();
        row().click();
        // Rendered as the one that loads by now, while the address is still the first one's.
        setTimeout(() => {
          window.dispatchEvent(new HashChangeEvent("hashchange", { newURL: event.newURL, oldURL: event.oldURL }));
          document.documentElement.dataset.picked = "";
        });
      }, { once: true });
    }, second);
    await page.reload();
    await expect(page.locator(".workspace-title")).toHaveText(second);
    await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
    await page.locator("#notebook-tree .notebook-item").filter({ hasText: first }).click();
    await page.waitForFunction(() => document.documentElement.dataset.picked === "");
    await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
    await expect(page.locator(".workspace-title")).toHaveText(second);
    // The first one's load would have won by now.
    await page.waitForLoadState("networkidle");
    await expect(page.locator(".workspace-title")).toHaveText(second);
    expect(owner.unexpected).toEqual([]);
  } finally {
    await owner.page.context().close();
  }
});

// Every other address that can arrive during a load: Back and Forward, a page that is gone or was never
// in this notebook, a notebook this person can't open, and another notebook.
test("Back, Forward and unknown addresses during a load behave as they do after it", async ({ browser }) => {
  const owner = await person(browser);
  try {
    await ensureSetup(browser);
    await signIn(owner.page, OWNER.username, OWNER.password);
    const { page } = owner;
    const other = `Address back other ${Date.now()}`, target = `Address back target ${Date.now()}`;
    const title = page.locator(".title-input"), notebook = page.locator(".workspace-title"), list = page.locator(".note-list");
    const at = () => page.evaluate(() => location.hash);
    const go = (hash: string) => page.evaluate((next) => { location.hash = next; }, hash);
    const add = async (name: string) => {
      const before = await at();
      await page.getByRole("button", { name: "New page", exact: true }).click();
      await expect.poll(at).not.toBe(before); // or the open page takes the name
      await title.fill(name);
      await expect(page.locator(".save-state .ky-status")).toHaveText("Saved to server");
      return at();
    };
    await create(owner, other);
    const elsewhere = await add("Elsewhere");
    await create(owner, target);
    const root = await at();
    const container = root.split("/")[1]!;
    const first = await add("First"), second = await add("Second"), gone = await add("Gone");
    await page.getByRole("button", { name: "Page options" }).click();
    await withDialog(owner, { type: "confirm", text: "Delete this page?" }, () => page.getByRole("button", { name: "Delete page" }).click());
    await expect(title).toHaveCount(0);

    // Opens start in a new document and runs during while its pages are still being read.
    const loading = async (start: string, during: () => Promise<unknown>) => {
      const load = await hold(page, `/api/v1/containers/${container}/changes`);
      await page.goto(`/${start}`);
      await load.fetching;
      await during();
      load.release();
      await expect(list).toHaveAttribute("aria-busy", "false");
    };
    const back = () => page.evaluate(() => history.back()), forward = () => page.evaluate(() => history.forward());

    await loading(root, async () => { await go(first); await go(second); await back(); await expect.poll(at).toBe(first); });
    await expect(title).toHaveValue("First");
    expect(await at()).toBe(first);
    await forward(); // the load left the later entry in place
    await expect(title).toHaveValue("Second");
    expect(await at()).toBe(second);

    await loading(root, async () => { await go(first); await go(second); await back(); await expect.poll(at).toBe(first); await forward(); await expect.poll(at).toBe(second); });
    await expect(title).toHaveValue("Second");
    expect(await at()).toBe(second);

    // From a page's address to the notebook's own: the page does not open after all.
    await loading(first, () => go(root));
    await expect(title).toHaveCount(0);
    expect(await at()).toBe(root);

    const foreign = `${root}/${elsewhere.split("/").pop()}`;
    for (const missing of [gone, foreign]) {
      await loading(root, () => go(missing));
      await expect(notebook).toHaveText(target);
      await expect(title).toHaveCount(0);
      await expect(page.getByRole("alert")).toHaveCount(0);
      await page.locator(".note-row").filter({ hasText: "First" }).click();
      await expect(title).toHaveValue("First");
      await expect.poll(at).toBe(first);
    }

    // A notebook this person can't open leaves the one that loads open, and its address comes back.
    await loading(first, () => go(`#/cnt_${"a".repeat(26)}`));
    await expect(notebook).toHaveText(target);
    await expect(title).toHaveValue("First");
    await expect.poll(at).toBe(first);

    // Another notebook's page wins over the load.
    await loading(first, () => go(elsewhere));
    await expect(notebook).toHaveText(other);
    await expect(title).toHaveValue("Elsewhere");
    expect(await at()).toBe(elsewhere);
    expect(owner.unexpected).toEqual([]);
  } finally {
    await owner.page.context().close();
  }
});
