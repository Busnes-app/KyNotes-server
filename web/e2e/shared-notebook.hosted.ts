import { expect as shortly, test, type Browser, type Page } from "@playwright/test";
import { backToNotes, openNotebooks, openSettings, person, saved, type Dialog, type Person } from "./people";

// Several browsers and the server share one machine in CI.
const expect = shortly.configure({ timeout: 15_000 });

// Members of a multi-tenant install, who sign in at KyIdentity and have no password here. Go runs the server
// and its KyIdentity, and starts this file: e2e/hosted_browser_test.go (bash e2e/check-browsers.sh).
const issuer = "https://id.runtime.test";
const authorize = process.env.KYNOTES_E2E_AUTHORIZE ?? "";

const confirming = (page: Page) => page.getByRole("dialog", { name: "Confirm this action" });

/** subject is "<name>.<org>"; KyIdentity signs that person in without a question. */
async function member(browser: Browser, subject: string, viewport?: { width: number; height: number }): Promise<Person> {
  const who = await person(browser, viewport && { viewport });
  await who.page.context().route(`${issuer}/**`, async (route) => {
    const asked = new URL(route.request().url());
    asked.searchParams.set("as", subject);
    const answer = await fetch(`${authorize}/authorize?${asked.searchParams}`);
    const location = await answer.text();
    if (!answer.ok) throw new Error(location);
    await route.fulfill({ status: 302, headers: { location } });
  });
  // KyIdentity confirms each step that sets up or shares keys, in a window of its own.
  const confirmation = confirming(who.page);
  await who.page.addLocatorHandler(confirmation, async () => { await confirmation.getByRole("button", { name: /^Continue to/ }).click(); await expect(confirmation).toBeHidden({ timeout: 30_000 }); });
  await who.page.goto("/");
  await expect(who.page.locator("#notebook-navigation")).toBeAttached({ timeout: 30_000 });
  return who;
}

/** What Settings shows about this person: the ID others invite, and the fingerprint they compare. */
async function own(page: Page) {
  await openSettings(page);
  const code = (label: RegExp) => page.locator("p", { hasText: label }).locator("code").first().innerText();
  const values = { id: await code(/Your user ID/), fingerprint: await code(/Your encryption key fingerprint/) };
  await backToNotes(page);
  return values;
}

/** The dialogs this action brings up, in this order; KyIdentity's confirmation in between is answered. */
async function answering(who: Person, dialogs: Dialog[], action: () => Promise<unknown>) {
  who.expected.push(...dialogs);
  await action();
  // The assertion inside runs the locator handler above; a poll alone runs none.
  await expect.poll(async () => { await expect(confirming(who.page)).toBeHidden(); return who.expected.map((dialog) => String(dialog.text)); }, { timeout: 15_000 }).toEqual([]);
}

const NAME: Dialog = { type: "prompt", text: "Notebook name", answer: "Team plans" };
const NOBODY = "Nobody added yet. People you invite are listed here once they have joined.";
const UNKNOWN = "Nobody in your organization has this user ID. Ask the person for the one their Settings shows.";
const idPrompt = (answer: string): Dialog => ({ type: "prompt", text: /^User ID to invite/, answer });

/** A hosted browser asks once about each key it has not seen; the person compares it with the other's Settings. */
const compare = (fingerprint: string): Dialog => ({ type: "confirm", text: new RegExp(`compare each fingerprint.*${fingerprint}`, "s") });

async function join(who: Person, link: string) {
  await who.page.goto("about:blank");
  await who.page.goto(link);
  await expect(who.page).not.toHaveURL(/invite/);
  await who.page.getByRole("button", { name: "Join team" }).click();
}

/** A fresh load of the notebook, as somebody coming back to it. */
async function open(page: Page, cid: string, name: string | RegExp) {
  await page.goto("about:blank");
  await page.goto(`/#/${cid}`);
  await expect(page.locator(".workspace-title")).toHaveText(name);
  await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
}

const editor = (page: Page) => page.locator(".bn-editor").first();

async function write(page: Page, text: string) {
  await editor(page).click();
  await page.keyboard.press("ControlOrMeta+End");
  await page.keyboard.type(text);
  await saved(page);
}

test.use({ actionTimeout: 12_000 });
test("members of one organization share a notebook that one of them started", async ({ browser }) => {
  test.setTimeout(150_000);
  const [anna, ben, cleo] = await Promise.all([member(browser, "anna.org_a"), member(browser, "ben.org_a"), member(browser, "cleo.org_b")]);
  const [annas, bens, cleos] = await Promise.all([own(anna.page), own(ben.page), own(cleo.page)]);

  // Create and name it; the question for the first person follows at once.
  let link = "";
  const sent: Dialog = { type: "prompt", text: /Send this link to the person you invited/, seen: (value) => { link = value; } };
  await openNotebooks(anna.page);
  await answering(anna, [NAME, idPrompt(bens.id), sent], () => anna.page.getByRole("button", { name: "＋ New team notebook" }).click());
  expect(link).toContain("invite");
  await expect(anna.page.getByText(NOBODY)).toBeVisible();

  // Somebody of another organization is nobody here: as an invited ID, and with somebody else's link.
  await answering(anna, [idPrompt(cleos.id)], () => anna.page.locator(".conflict-banner", { hasText: NOBODY }).getByRole("button", { name: "Add person" }).click());
  await expect(anna.page.getByText(UNKNOWN)).toBeVisible();
  await join(cleo, link);
  await expect(cleo.page.getByText("This invitation is no longer valid", { exact: false })).toBeVisible();

  await openNotebooks(anna.page);
  await anna.page.getByRole("button", { name: "New page" }).click();
  await anna.page.getByRole("button", { name: "Add text" }).click();
  await write(anna.page, "Written by Anna.");

  // Joined, and not yet able to read: the notebook's keys go out when somebody who has them shares them.
  await join(ben, link);
  await expect(ben.page.getByText("This notebook is read-only until its keys reach this browser.")).toBeVisible();
  await expect(ben.page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
  await expect(ben.page.getByText("You joined the team.")).toBeVisible();
  const cid = /#\/(cnt_[0-9a-z]+)/.exec(anna.page.url())![1];
  await open(anna.page, cid, NAME.answer!);
  await expect(anna.page.locator(".member-row", { hasText: "ben" })).toContainText("waiting for key");
  await expect(anna.page.getByText(NOBODY)).toHaveCount(0);
  await answering(anna, [compare(bens.fingerprint)], () => anna.page.getByRole("button", { name: "Set up keys (confirm with KyIdentity)" }).click());
  await expect(anna.page.locator(".member-row", { hasText: "ben" })).toContainText("has key");

  // Both write on one page.
  await open(ben.page, cid, NAME.answer!);
  expect(ben.unexpected).toEqual([]);
  await ben.page.locator(".note-row").first().click();
  await expect(editor(ben.page)).toContainText("Written by Anna.");
  await write(ben.page, " And by Ben.");
  await open(anna.page, cid, NAME.answer!);
  await anna.page.locator(".note-row").first().click();
  await expect(editor(anna.page)).toContainText("Written by Anna. And by Ben.");

  // Removed: the notebook is gone from Ben's list, and Anna writes on.
  await openNotebooks(anna.page);
  await answering(anna, [{ type: "confirm", text: "Remove this person from the team?" }], () => anna.page.locator(".member-row", { hasText: "ben" }).getByRole("button", { name: "Remove" }).click());
  await expect(anna.page.locator(".member-row", { hasText: "ben" })).toHaveCount(0);
  await expect(anna.page.getByText(NOBODY)).toBeVisible();
  await ben.page.goto("about:blank");
  await ben.page.goto("/");
  await openNotebooks(ben.page);
  await expect(ben.page.getByText("No notebooks yet")).toBeVisible();
  expect(await ben.page.evaluate(async (id) => (await fetch(`/api/v1/containers/${id}/changes?since=0`)).status, cid)).toBe(404);
  // The removal retired the key Ben had, so the next words wait for a new one; Anna sets it up without anybody's help.
  // Until then the name is sealed with a key that no longer counts, so a fresh load can't show it.
  await open(anna.page, cid, /^Notebook /);
  await expect(anna.page.getByText("This notebook is read-only until you set up its new key.")).toBeVisible();
  await expect(anna.page.getByRole("button", { name: "Ask an owner" })).toHaveCount(0);
  const setUp = anna.page.getByRole("button", { name: "Set up keys (confirm with KyIdentity)" });
  await answering(anna, [], () => setUp.click());
  await expect(setUp).toHaveCount(0);
  await expect(anna.page.locator(".workspace-title")).toHaveText(NAME.answer!);
  await anna.page.locator(".note-row").first().click();
  await write(anna.page, " Alone again.");
  expect([anna.unexpected, ben.unexpected, cleo.unexpected]).toEqual([[], [], []]);
});

test("a phone and the keyboard start one, and an interrupted start goes on later", async ({ browser }) => {
  const anna = await member(browser, "dora.org_a", { width: 390, height: 844 });
  const { page } = anna;
  await openNotebooks(page);
  // Named, then no person given: the page closes on a notebook that has a name and one member.
  await page.getByRole("button", { name: "＋ New team notebook" }).focus();
  await answering(anna, [NAME, { ...idPrompt(""), decline: true }], () => page.keyboard.press("Enter"));
  const cid = /#\/(cnt_[0-9a-z]+)/.exec(page.url())![1];
  await open(page, cid, NAME.answer!);
  await expect(page.getByText(NOBODY)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  // An ID nobody has, and one that is no ID at all.
  const add = page.locator(".conflict-banner", { hasText: NOBODY }).getByRole("button", { name: "Add person" });
  for (const nobody of ["usr_00000000000000000000000000", "ben"]) {
    await add.focus();
    await answering(anna, [idPrompt(nobody)], () => page.keyboard.press("Enter"));
    await expect(page.getByText(UNKNOWN)).toBeVisible();
    await page.getByText(UNKNOWN).click();
    await expect(page.getByText(UNKNOWN)).toHaveCount(0);
  }
  // No name given: nothing is created.
  const count = () => page.evaluate(async () => ((await (await fetch("/api/v1/containers")).json()) as unknown[]).length);
  const before = await count();
  await openNotebooks(page);
  await answering(anna, [{ ...NAME, decline: true }], () => page.getByRole("button", { name: "＋ New team notebook" }).click());
  expect(await count()).toBe(before);
  await page.screenshot({ path: "test-results/phone.png" });
  expect(anna.unexpected).toEqual([]);
});
