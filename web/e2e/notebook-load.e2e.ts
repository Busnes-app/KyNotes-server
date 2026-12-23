import { expect, test } from "@playwright/test";
import { ensureSetup, OWNER, person, signIn, withDialog, openNotebooks } from "./people";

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
    await page.goto("about:blank");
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
    const create = async (name: string) => {
      await openNotebooks(page);
      await withDialog(owner, { type: "prompt", text: "Notebook name", answer: name }, () => page.getByRole("button", { name: "＋ New notebook" }).click());
      await expect(page.locator(".workspace-title")).toHaveText(name);
      await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
    };
    await create(other);
    await create(target);
    await page.getByRole("button", { name: "New page", exact: true }).click();
    await page.locator(".title-input").fill("Opened by address");
    await expect(page.locator(".save-state .ky-status")).toHaveText("Saved to server");
    const address = await page.evaluate(() => location.hash);
    const container = /#\/(cnt_[0-9a-z]+)/.exec(address)![1];
    const object = address.split("/").pop()!;

    // Holds the answer to the load's request for part until release.
    const hold = async (part: string) => {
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
    };
    for (const part of [`/api/v1/containers/${container}/changes`, `/api/v1/objects/${object}`]) {
      const load = await hold(part);
      await page.goto("about:blank");
      await page.goto(`/#/${container}`);
      await load.fetching;
      await page.evaluate((hash) => { location.hash = hash; }, address);
      load.release();
      await expect(page.locator(".title-input")).toHaveValue("Opened by address");
      await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
      expect(await page.evaluate(() => location.hash)).toBe(address);
    }

    const load = await hold(`/api/v1/containers/${container}/changes`);
    await page.goto("about:blank");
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
