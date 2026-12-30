import { readFile } from "node:fs/promises";
import { expect as shortly, test, type Browser, type Page, type Route } from "@playwright/test";
import { backToNotes, openNotebooks, openSettings, person, saved, type Dialog, type Person } from "./people";

// Several browsers and the server share one machine in CI.
const expect = shortly.configure({ timeout: 15_000 });

// Members of a multi-tenant install, who sign in at KyIdentity and have no password here. Go runs the server
// and its KyIdentity, and starts this file: e2e/hosted_browser_test.go (bash e2e/check-browsers.sh).
const issuer = "https://id.runtime.test";
const authorize = process.env.KYNOTES_E2E_AUTHORIZE ?? "";

const confirming = (page: Page) => page.getByRole("dialog", { name: "Confirm this action" });

/** A new browser of this person, with no page open yet. subject is "<name>.<org>"; KyIdentity signs that person in without a question. */
async function newBrowser(browser: Browser, subject: string, viewport?: { width: number; height: number }): Promise<Person> {
  const who = await person(browser, viewport && { viewport });
  const signedIn = async (request: string) => {
    const asked = new URL(request);
    asked.searchParams.set("as", subject);
    const answer = await fetch(`${authorize}/authorize?${asked.searchParams}`);
    const location = await answer.text();
    if (!answer.ok) throw new Error(location);
    return { status: 302, headers: { location } };
  };
  await who.page.context().route(`${issuer}/**`, async (route) => route.fulfill(await signedIn(route.request().url())));
  // A sign-in that starts as a link redirects to KyIdentity; Playwright shows a route no redirect, so it is answered here.
  await who.page.context().route(/\/api\/(v1\/)?auth\/oidc\/login(\?|$)/, async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const started = await route.fetch({ maxRedirects: 0 });
    const location = started.headers().location ?? "";
    if (!location.startsWith(`${issuer}/`)) return route.fulfill({ response: started });
    return route.fulfill(await signedIn(location));
  });
  await answerConfirmations(who);
  return who;
}

async function member(...of: Parameters<typeof newBrowser>): Promise<Person> {
  const who = await newBrowser(...of);
  await who.page.goto("/");
  await expect(who.page.locator("#notebook-navigation")).toBeAttached({ timeout: 30_000 });
  return who;
}

/** KyIdentity confirms each step that sets up or shares keys, in a window of its own. The next step may follow at once. */
async function answerConfirmations(who: Person) {
  const confirmation = confirming(who.page);
  await who.page.addLocatorHandler(confirmation, async () => {
    const one = who.page.locator(`dialog[aria-labelledby="${await confirmation.getAttribute("aria-labelledby")}"]`);
    await one.getByRole("button", { name: /^Continue to/ }).click();
    await expect(one).toBeHidden({ timeout: 30_000 });
  }, { noWaitAfter: true });
}

/** What Settings shows about this person: the ID others invite, and the fingerprint they compare. */
async function own(page: Page) {
  await openSettings(page);
  const code = (label: RegExp) => page.locator("p", { hasText: label }).locator("code").first().innerText();
  const values = { id: await code(/Your user ID/), fingerprint: await code(/Your encryption key fingerprint/) };
  await backToNotes(page);
  return values;
}

/** KyIdentity reports that this person deleted everything of theirs. */
async function erase(subject: string) {
  const answer = await fetch(`${authorize}/erase?as=${subject}`);
  if (!answer.ok) throw new Error(await answer.text());
}

/** KyIdentity reports another username for this person. They must have opened KyNotes before: the first sign-in makes the account. */
async function rename(subject: string, username: string) {
  const answer = await fetch(`${authorize}/rename?as=${subject}&to=${username}`);
  if (!answer.ok) throw new Error(await answer.text());
}

/** KyIdentity signs this person out everywhere, as when they sign out of their account. */
async function endSessions(subject: string) {
  const answer = await fetch(`${authorize}/end?as=${subject}`);
  if (!answer.ok) throw new Error(await answer.text());
}

/** KyIdentity hands out another subkey for this person than before, or the first one again. */
const remakeSubkey = (subject: string, back = "") => fetch(`${authorize}/remake?as=${subject}${back}`);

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
const FIRST_OPEN = "Bea Example (bea@example.com) has to open KyNotes once first.";

/** The link of the invitation just made; the window with it is closed again. */
async function takeLink(page: Page) {
  const ready = page.getByRole("dialog", { name: "Send the invitation" });
  await expect(ready).toContainText("Once they have joined, open the notebook and share it with them.");
  const link = await ready.getByLabel("Invitation link").inputValue();
  await ready.getByRole("button", { name: "Done" }).click();
  await expect(ready).toHaveCount(0);
  return link;
}

const adding = (page: Page) => page.getByRole("dialog", { name: "Add a person" });
const looking = (page: Page, typed: string) => adding(page).getByLabel("Name, email address or user ID").fill(typed);
/** In the window that asks whom to add: a name to choose from the list, or a user ID. */
async function choose(page: Page, person: string) {
  const byID = person.startsWith("usr_");
  await looking(page, person);
  await adding(page).getByRole("button", { name: byID ? "Invite" : person }).click();
  await expect(adding(page)).toHaveCount(0);
}

const waitingFor = (name: string) => `Waiting for ${name}. They need to open this notebook in KyNotes and share it with you. Then it opens here by itself.`;
/** Without a reload: an open page looks every 15 seconds while somebody waits. */
const ITSELF = { timeout: 40_000 };
const share = (page: Page) => page.getByRole("button", { name: "Share keys (confirm with KyIdentity)", exact: true });
/** Compares and shares. Ends once the button is gone: KyIdentity's confirmation can come up after the last dialog, and only waiting on this page answers it. */
async function shareWith(who: Person, fingerprint: string) {
  await answering(who, [compare(fingerprint)], () => share(who.page).click());
  await expect(share(who.page)).toHaveCount(0, ITSELF);
}
const setUp = (page: Page) => page.getByRole("button", { name: "Set up keys (confirm with KyIdentity)" });
const cidOf = (page: Page) => /#\/(cnt_[0-9a-z]+)/.exec(page.url())?.[1] ?? "";
/** The notebook just made: its name is on the page a moment before its address is. */
async function made(page: Page, name: string, before = "") {
  await expect(page.locator(".workspace-title")).toHaveText(name);
  await expect.poll(() => cidOf(page)).not.toBe(before);
  return cidOf(page);
}

/** A hosted browser asks once about each key it has not seen; the person compares it with the other's Settings. */
const compare = (fingerprint: string): Dialog => ({ type: "confirm", text: new RegExp(`^Notebook “(?:Team plans|Notebook \\w+)”.*compare each fingerprint.*${fingerprint}`, "s") });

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

/** How many edits this browser still holds for the server. */
const unsent = (page: Page) => page.evaluate(() => new Promise<number>((resolve, reject) => {
  const open = indexedDB.open("kynotes-web");
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const read = open.result.transaction("pending").objectStore("pending").count();
    read.onsuccess = () => { open.result.close(); resolve(read.result); };
  };
}));

/** Every table of every database of this browser that holds something. */
const keptHere = (page: Page) => page.evaluate(async () => {
  const kept: string[] = [];
  for (const { name } of await indexedDB.databases()) await new Promise<void>((resolve, reject) => {
    const open = indexedDB.open(name!);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const stores = [...open.result.objectStoreNames];
      if (!stores.length) { open.result.close(); return resolve(); }
      const tx = open.result.transaction(stores);
      for (const store of stores) { const rows = tx.objectStore(store).count(); rows.onsuccess = () => { if (rows.result) kept.push(`${name}/${store}`); }; }
      tx.oncomplete = () => { open.result.close(); resolve(); };
    };
  });
  return kept;
});

test.use({ actionTimeout: 12_000 });
test("members of one organization share a notebook that one of them started", async ({ browser }) => {
  test.setTimeout(150_000);
  const [anna, ben, cleo] = await Promise.all([member(browser, "anna.org_a"), member(browser, "ben.org_a"), member(browser, "cleo.org_b")]);
  const [annas, bens, cleos] = await Promise.all([own(anna.page), own(ben.page), own(cleo.page)]);

  // Create and name it; the question for the first person follows at once.
  let link = "";
  await openNotebooks(anna.page);
  await answering(anna, [NAME], async () => {
    await anna.page.getByRole("button", { name: "＋ New team notebook" }).click();
    await looking(anna.page, "be");
    await expect(adding(anna.page).getByRole("status")).toHaveText(/^2 found/);
    await expect(adding(anna.page).getByText(FIRST_OPEN)).toBeVisible();
    await adding(anna.page).getByRole("button", { name: "Ben Example ben@example.com" }).click();
    link = await takeLink(anna.page);
  });
  expect(link).toContain("invite");
  await expect(anna.page.getByText(NOBODY)).toBeVisible();

  // Somebody of another organization is nobody here: as an invited ID, and with somebody else's link.
  await anna.page.locator(".conflict-banner", { hasText: NOBODY }).getByRole("button", { name: "Add person" }).click();
  for (const [typed, text] of [["cleo", "Nobody found."], ["anna", "Anna Example (anna@example.com) is in this notebook already."], ["outage", "Names can't be looked up right now."]]) {
    await looking(anna.page, typed);
    await expect(adding(anna.page)).toContainText(text);
    await expect(adding(anna.page).getByRole("button")).toHaveText(["Cancel"]);
  }
  // A long address is shown whole and can be searched for; while a search runs again, nobody found before can be chosen.
  const long = `${"d".repeat(70)}@example.com`, asked: string[] = [];
  let hold: Promise<void> | undefined, go = () => {};
  await anna.page.route("**/api/v1/suite/people?*", async (route) => {
    asked.push(new URL(route.request().url()).searchParams.get("q")!);
    await hold;
    await route.fulfill({ json: { people: [{ name: "", email: long, userId: cleos.id }] } });
  });
  await looking(anna.page, long);
  const found = adding(anna.page).getByRole("button", { name: long });
  await expect(found).toBeVisible();
  hold = new Promise((resolve) => { go = resolve; });
  await adding(anna.page).getByRole("textbox").press("Enter");
  await expect(found).toHaveCount(0);
  go();
  await expect(found).toBeVisible();
  expect(asked).toEqual([long.slice(0, 64), long.slice(0, 64)]);
  await anna.page.unroute("**/api/v1/suite/people?*");
  await choose(anna.page, cleos.id);
  await expect(anna.page.getByText(UNKNOWN)).toBeVisible();
  await join(cleo, link);
  await expect(cleo.page.getByText("This invitation is no longer valid", { exact: false })).toBeVisible();

  await openNotebooks(anna.page);
  await anna.page.getByRole("button", { name: "New page" }).click();
  await anna.page.getByRole("button", { name: "Add text" }).click();
  await write(anna.page, "Written by Anna.");

  // Joined, and not yet able to read: the notebook's keys go out when somebody who has them shares them.
  await join(ben, link);
  await expect(ben.page.getByText(waitingFor("anna"))).toBeVisible();
  await expect(ben.page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
  await expect(ben.page.getByText("You joined the team.")).toBeVisible();
  const cid = cidOf(anna.page);
  // Anna's page is still open. It says by itself who waits, and Ben's opens by itself after Anna's one step.
  await expect(anna.page.getByText(`${bens.id} · ben can't read this notebook yet. Share its keys with them.`)).toBeVisible(ITSELF);
  await expect(anna.page.locator(".member-row", { hasText: "ben" })).toContainText("waiting for key");
  await expect(anna.page.getByText(NOBODY)).toHaveCount(0);
  await answering(anna, [compare(bens.fingerprint)], () => share(anna.page).click());
  await expect(anna.page.locator(".member-row", { hasText: "ben" })).toContainText("has key");
  await expect(share(anna.page)).toHaveCount(0);
  await expect(ben.page.locator(".workspace-title")).toHaveText(NAME.answer!, ITSELF);
  await expect(ben.page.getByText(waitingFor("anna"))).toHaveCount(0);
  expect(ben.unexpected).toEqual([]);

  // Both write on one page.
  await ben.page.locator(".note-row").first().click();
  await expect(editor(ben.page)).toContainText("Written by Anna.");
  await write(ben.page, " And by Ben.");
  await open(anna.page, cid, NAME.answer!);
  await anna.page.locator(".note-row").first().click();
  await expect(editor(anna.page)).toContainText("Written by Anna. And by Ben.");

  // Removed: the notebook is gone from Ben's list, and Anna writes on.
  await openNotebooks(anna.page);
  await answering(anna, [{ type: "confirm", text: /^Remove usr_\S+ · ben from “Team plans”\?$/ }], () => anna.page.locator(".member-row", { hasText: "ben" }).getByRole("button", { name: "Remove" }).click());
  await expect(anna.page.locator(".member-row", { hasText: "ben" })).toHaveCount(0);
  await expect(anna.page.getByText("This notebook is read-only until you set up its key.")).toBeVisible();
  await expect(setUp(anna.page)).toBeVisible();
  await expect(anna.page.getByText(NOBODY)).toBeVisible();
  await ben.page.goto("about:blank");
  await ben.page.goto("/");
  await openNotebooks(ben.page);
  await expect(ben.page.getByText("No notebooks yet")).toBeVisible();
  expect(await ben.page.evaluate(async (id) => (await fetch(`/api/v1/containers/${id}/changes?since=0`)).status, cid)).toBe(404);
  // The removal retired the key Ben had, so the next words wait for a new one; Anna sets it up without anybody's help.
  // Until then the name is sealed with a key that no longer counts, so a fresh load can't show it.
  await open(anna.page, cid, /^(Locked notebook|Waiting for access)$/);
  await expect(anna.page.getByText("This notebook is read-only until you set up its key.")).toBeVisible();
  await expect(anna.page.getByRole("button", { name: "Ask an owner" })).toHaveCount(0);
  await answering(anna, [], () => setUp(anna.page).click());
  await expect(setUp(anna.page)).toHaveCount(0);
  await expect(anna.page.locator(".workspace-title")).toHaveText(NAME.answer!);
  await anna.page.locator(".note-row").first().click();
  await write(anna.page, " Alone again.");
  expect([anna.unexpected, ben.unexpected, cleo.unexpected]).toEqual([[], [], []]);
});

test("an owner who was away shares the keys on coming back, and whoever follows an erased owner writes on", async ({ browser }) => {
  test.setTimeout(200_000);
  const [eva, finn, gina] = await Promise.all([member(browser, "eva.org_a"), member(browser, "finn.org_a"), member(browser, "gina.org_a")]);
  const [finns, ginas] = await Promise.all([own(finn.page), own(gina.page)]);
  let link = "";
  await openNotebooks(eva.page);
  await answering(eva, [{ type: "prompt", text: "Notebook name", answer: "Eva's own" }], () => eva.page.getByRole("button", { name: "＋ New notebook" }).click());
  const evas = await made(eva.page, "Eva's own");
  await openNotebooks(eva.page);
  await answering(eva, [NAME], async () => { await eva.page.getByRole("button", { name: "＋ New team notebook" }).click(); await choose(eva.page, finns.id); link = await takeLink(eva.page); });
  const cid = cidOf(eva.page);
  const finnsLink = link;
  await eva.page.getByRole("button", { name: "New page" }).click();
  await eva.page.getByRole("button", { name: "Add text" }).click();
  await write(eva.page, "Written by Eva.");
  await eva.page.getByRole("button", { name: "New page" }).click();
  // The first page stays open until it is saved; what is typed before that lands there.
  await expect(eva.page.getByText("Click anywhere to type, or choose Add text.")).toBeVisible();
  await eva.page.getByRole("button", { name: "Add text" }).click();
  await write(eva.page, "Nobody edits this one.");
  await answering(eva, [], async () => { await eva.page.locator(".conflict-banner", { hasText: NOBODY }).getByRole("button", { name: "Add person" }).click(); await choose(eva.page, "Gina"); link = await takeLink(eva.page); });

  // Eva is away: Finn is told whom to wait for, and nothing there claims that a reload helps.
  await eva.page.goto("about:blank");
  await join(finn, finnsLink);
  await expect(finn.page.getByText(waitingFor("eva"))).toBeVisible();
  await expect(finn.page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
  // Eva comes back to another notebook, and still learns who waits.
  await open(eva.page, evas, "Eva's own");
  const elsewhere = eva.page.locator(".conflict-banner", { hasText: `${finns.id} · finn can't read “Team plans” until you share its keys.` });
  await elsewhere.getByRole("button", { name: "Open notebook" }).click();
  await expect(eva.page.locator(".workspace-title")).toHaveText(NAME.answer!);
  await expect(elsewhere).toHaveCount(0);
  await shareWith(eva, finns.fingerprint);
  await expect(finn.page.locator(".workspace-title")).toHaveText(NAME.answer!, ITSELF);
  await join(gina, link);
  await expect(gina.page.getByText(waitingFor("eva"))).toBeVisible();
  await open(eva.page, cid, NAME.answer!);
  await shareWith(eva, ginas.fingerprint);
  await expect(gina.page.locator(".workspace-title")).toHaveText(NAME.answer!, ITSELF);

  /** What the next owner finds on coming back: one step of their own, and nobody to wait for. */
  const takeOver = async (who: Person, dialogs: Dialog[], text: string) => {
    await open(who.page, cid, /^(Locked notebook|Waiting for access)$/);
    await expect(who.page.getByText("This notebook is read-only until you set up its key.")).toBeVisible();
    await expect(who.page.getByText(/another owner|Waiting for/)).toHaveCount(0);
    await expect(who.page.getByRole("button", { name: "Ask an owner" })).toHaveCount(0);
    await answering(who, dialogs, () => setUp(who.page).click());
    await expect(setUp(who.page)).toHaveCount(0);
    await expect(who.page.locator(".workspace-title")).toHaveText(NAME.answer!);
    const page = who.page.locator(".note-row", { hasText: "Written by Eva." });
    await expect(who.page.locator(".note-row", { hasText: "Nobody edits this one." })).toBeVisible();
    await expect(who.page.getByText(/could not be read or decrypted|older key/)).toHaveCount(0);
    await page.click();
    await expect(editor(who.page)).toContainText("Written by Eva.");
    await write(who.page, text);
  };
  // Two are left. Finn, the longer-standing one, owns it now; Gina waits for Finn, not for Eva, and goes on
  // reading meanwhile: this browser took Eva's keys while Eva was here.
  await erase("eva.org_a");
  await open(gina.page, cid, /^(Locked notebook|Waiting for access)$/);
  await expect(gina.page.getByText("Waiting for finn. They need to open this notebook in KyNotes and share its new key with you. You can read it meanwhile, and write again after that.")).toBeVisible();
  await gina.page.locator(".note-row", { hasText: "Nobody edits this one." }).click();
  await expect(editor(gina.page)).toContainText("Nobody edits this one.");
  await takeOver(finn, [compare(ginas.fingerprint)], " Finn goes on.");
  // Finn hands out keys for the first time: Gina compares before accepting them, and may say no first.
  const comparing = gina.page.locator(".conflict-banner", { hasText: "finn changed, is not verified or is new in this notebook." }).getByRole("button", { name: "Compare fingerprints" });
  await expect(comparing).toBeVisible(ITSELF);
  await expect(gina.page.getByText(/^Waiting for (?!access)/)).toHaveCount(0);
  // Whether Finn manages the notebook is asked by itself, before Finn's fingerprint.
  const manages: Dialog = { type: "confirm", text: new RegExp(`The server says ${finns.id} · finn now manages the notebook “.*” and gives you its key`) };
  const again = gina.page.getByRole("button", { name: "Compare fingerprints" });
  await answering(gina, [{ ...manages, decline: true }], () => comparing.click());
  await expect(gina.page.getByText("you did not confirm them", { exact: false })).toBeVisible();
  await answering(gina, [manages, { ...compare(finns.fingerprint), decline: true }], () => again.click());
  await expect(gina.page.getByText("you did not confirm them", { exact: false })).toBeVisible();
  await answering(gina, [manages, compare(finns.fingerprint)], () => again.click());
  await expect(again).toHaveCount(0);
  await expect(gina.page.locator(".workspace-title")).toHaveText(NAME.answer!);
  // One is left.
  await erase("finn.org_a");
  await takeOver(gina, [], " Gina alone.");
  await expect(editor(gina.page)).toContainText("Finn goes on.");
  // A browser of Gina's that never met Eva or Finn reads what both of them shared, and asks about nobody.
  const elsewhereGina = await member(browser, "gina.org_a");
  await open(elsewhereGina.page, cid, NAME.answer!);
  await expect(elsewhereGina.page.getByText(/could not be read or decrypted|older key/)).toHaveCount(0);
  await elsewhereGina.page.locator(".note-row", { hasText: "Nobody edits this one." }).click();
  await expect(editor(elsewhereGina.page)).toContainText("Nobody edits this one.");
  await elsewhereGina.page.locator(".note-row", { hasText: "Written by Eva." }).click();
  await expect(editor(elsewhereGina.page)).toContainText("Written by Eva. Finn goes on. Gina alone.");
  expect([eva.unexpected, finn.unexpected, gina.unexpected, elsewhereGina.unexpected]).toEqual([[], [], [], []]);
});

test("opening another notebook ends a step under way, and keys that arrive leave the person where they are", async ({ browser }) => {
  test.setTimeout(180_000);
  const [hana, ivo] = await Promise.all([member(browser, "hana.org_a"), member(browser, "ivo.org_a")]);
  const ivos = await own(ivo.page);
  const start = async (who: Person, name: string) => {
    await openNotebooks(who.page);
    await answering(who, [{ type: "prompt", text: "Notebook name", answer: name }], () => who.page.getByRole("button", { name: "＋ New notebook" }).click());
    return made(who.page, name);
  };
  const [hanas] = await Promise.all([start(hana, "Hana's own"), start(ivo, "Ivo's own")]);
  let link = "";
  await openNotebooks(hana.page);
  await answering(hana, [NAME], async () => { await hana.page.getByRole("button", { name: "＋ New team notebook" }).click(); await choose(hana.page, ivos.id); link = await takeLink(hana.page); });
  const cid = cidOf(hana.page);
  await join(ivo, link);
  await expect(ivo.page.getByText("You joined the team.")).toBeVisible();
  await open(ivo.page, cid, /^(Locked notebook|Waiting for access)$/);
  await expect(ivo.page.getByText(waitingFor("hana"))).toBeVisible();
  await openSettings(ivo.page);

  // Hana says no first. Coming back later doesn't turn that into an ordinary "Share keys".
  await expect(share(hana.page)).toBeVisible(ITSELF);
  await answering(hana, [{ ...compare(ivos.fingerprint), decline: true }], () => share(hana.page).click());
  const again = hana.page.getByRole("button", { name: "Compare fingerprints and share keys (confirm with KyIdentity)" });
  await expect(again).toBeVisible();
  await openNotebooks(hana.page);
  await hana.page.locator("#notebook-tree").getByRole("button", { name: "Hana's own" }).click();
  await expect(hana.page.locator(".workspace-title")).toHaveText("Hana's own");
  await expect(hana.page.getByText(/until you share its keys/)).toHaveCount(0);
  await hana.page.locator("#notebook-tree").getByRole("button", { name: "Team plans", exact: true }).click();
  await expect(again).toBeVisible();
  await expect(share(hana.page)).toHaveCount(0);

  // Hana compares and agrees, then opens another notebook while KyIdentity still asks. Its answer shares nothing any more.
  const rows = () => hana.page.evaluate(async (id) => ((await (await fetch(`/api/v1/containers/${id}/envelopes`)).json()) as unknown[]).length, cid);
  const before = await rows();
  const writes: string[] = [];
  hana.page.on("request", (request) => { if (request.method() === "PUT" && request.url().endsWith(`/${cid}/envelopes`)) writes.push(request.url()); });
  hana.expected.push(compare(ivos.fingerprint));
  await again.click();
  // evaluate, since an assertion would answer the confirmation (addLocatorHandler).
  const until = async (seen: () => Promise<boolean>) => { for (let tries = 0; tries < 150 && !(await seen()); tries++) await hana.page.waitForTimeout(100); expect.soft(await seen()).toBe(true); };
  await until(() => hana.page.evaluate(() => Array.from(document.querySelectorAll("button")).some((button) => /^Continue to/.test(button.innerText))));
  expect(writes).toHaveLength(1);
  await hana.page.evaluate((id) => { location.hash = `/${id}`; }, hanas);
  await until(() => hana.page.evaluate(() => document.querySelector(".workspace-title")?.textContent === "Hana's own"));
  await answering(hana, [], async () => { await expect(confirming(hana.page)).toBeHidden({ timeout: 30_000 }); });
  const elsewhere = hana.page.locator(".conflict-banner", { hasText: `${ivos.id} · ivo can't read “Team plans” until you share its keys.` });
  await expect(elsewhere).toBeVisible();
  expect([writes.length, await rows()]).toEqual([1, before]);

  // Back there, the key compared before is not asked about again: the ID beside the button is what tells who gets the keys.
  await elsewhere.getByRole("button", { name: "Open notebook" }).click();
  await expect(hana.page.getByText(`${ivos.id} · ivo can't read this notebook yet.`)).toBeVisible();
  await answering(hana, [], () => share(hana.page).click());
  await expect(share(hana.page)).toHaveCount(0);
  await expect.poll(rows).toBe(before + 1);

  // Ivo is in Settings all along: the notebook opens behind it, and it is still the one Ivo had open.
  const list = ivo.page.locator("#notebook-tree");
  await expect(list).toContainText("Team plans", ITSELF);
  await expect(ivo.page).toHaveURL(/#\/settings\/account$/);
  await backToNotes(ivo.page);
  await expect(ivo.page.locator(".workspace-title")).toHaveText(NAME.answer!);
  await expect(ivo.page.getByText(waitingFor("hana"))).toHaveCount(0);

  // A notebook inside the team goes to the whole team at once, so its people are named before it is made. A no makes none.
  const inside = async (decline: boolean) => answering(hana, [{ type: "prompt", text: "Notebook name", answer: "Minutes" }, { type: "confirm", text: `The keys of the new notebook go to everybody in this team: ${ivos.id} · ivo. Create it?`, decline }], async () => {
    await hana.page.getByRole("button", { name: "Notebook options" }).click();
    await hana.page.locator("#notebook-menu").getByRole("button", { name: "Create team notebook" }).click();
  });
  await inside(true);
  await expect(hana.page.getByText("Minutes")).toHaveCount(0);
  await inside(false);
  await open(ivo.page, await made(hana.page, "Minutes", cid), "Minutes");
  await expect(ivo.page.getByText(/^Waiting for (?!access)/)).toHaveCount(0);

  // Jana joins after Hana agreed to the names: nothing is made, and Hana is asked again with the new ones.
  const jana = await member(browser, "jana.org_a");
  const janas = await own(jana.page);
  await open(hana.page, cid, "Team plans");
  const options = async (name: string) => { await hana.page.getByRole("button", { name: "Notebook options" }).click(); await hana.page.locator("#notebook-menu").getByRole("button", { name }).click(); };
  await answering(hana, [], async () => { await options("Add person"); await choose(hana.page, janas.id); link = await takeLink(hana.page); });
  let joined = false;
  await hana.page.route("**/api/v1/containers", async (route) => {
    if (route.request().method() === "POST" && !joined) {
      joined = true;
      await join(jana, link);
      await expect(jana.page.getByText("You joined the team.")).toBeVisible();
    }
    await route.continue();
  });
  const both = [`${ivos.id} · ivo`, `${janas.id} · jana`].map((name) => `(?=.*${name})`).join("");
  await answering(hana, [
    { type: "prompt", text: "Notebook name", answer: "Decisions" },
    { type: "confirm", text: `The keys of the new notebook go to everybody in this team: ${ivos.id} · ivo. Create it?` },
    { type: "confirm", text: new RegExp(`^Nothing was created: the people in this team changed meanwhile\\. ${both}.*Create it\\?$`) },
    compare(janas.fingerprint),
  ], () => options("Create team notebook"));
  await open(jana.page, await made(hana.page, "Decisions", cid), "Decisions");
  await expect(jana.page.getByText(/^Waiting for (?!access)/)).toHaveCount(0);
  expect([hana.unexpected, ivo.unexpected, jana.unexpected]).toEqual([[], [], []]);
});

test("a notebook opened before its first key opens by itself, and a name that comes later leaves the page alone", async ({ browser }) => {
  test.setTimeout(150_000);
  const [kai, lea, mona] = await Promise.all([member(browser, "kai.org_a"), member(browser, "lea.org_a"), member(browser, "mona.org_a")]);
  const [leas, monas] = await Promise.all([own(lea.page), own(mona.page)]);
  // Started by a browser that never got to make its key.
  const cid = await kai.page.evaluate(async () => {
    const token = document.cookie.split("; ").find((entry) => entry.startsWith("csrf_token="))!.slice(11);
    const { sessionMark } = await (await fetch("/api/v1/auth/session")).json() as { sessionMark: string };
    const made = await fetch("/api/v1/containers", { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": token, "X-Kynotes-Key-Scheme": "shared-v2", "X-Kynotes-Session": sessionMark }, body: JSON.stringify({ kind: "team" }) });
    return (await made.json() as { id: string }).id;
  });
  await open(kai.page, cid, "Unnamed notebook");
  await expect(setUp(kai.page)).toBeVisible();
  let link = "";
  const option = async (name: string) => { await kai.page.getByRole("button", { name: "Notebook options" }).click(); await kai.page.locator("#notebook-menu").getByRole("button", { name }).click(); };
  const invite = async (id: string) => answering(kai, [], async () => { await option("Add person"); await choose(kai.page, id); link = await takeLink(kai.page); });
  await invite(leas.id);
  const leasLink = link;
  await invite(monas.id);
  await join(lea, leasLink);
  await expect(lea.page.getByText("You joined the team.")).toBeVisible();
  await open(lea.page, cid, "Waiting for access");
  await expect(lea.page.getByText(waitingFor("kai"))).toBeVisible();

  await open(kai.page, cid, "Unnamed notebook");
  await answering(kai, [compare(leas.fingerprint)], () => setUp(kai.page).click());
  await expect(setUp(kai.page)).toHaveCount(0);
  await expect(lea.page.getByText(waitingFor("kai"))).toHaveCount(0, ITSELF);
  await answering(kai, [NAME], () => option("Rename notebook"));
  await expect(kai.page.locator(".workspace-title")).toHaveText(NAME.answer!);
  await kai.page.getByRole("button", { name: "New page" }).click();
  await kai.page.getByRole("button", { name: "Add text" }).click();
  await write(kai.page, "Written by Kai.");

  // Somebody leaves, which retires the key: Lea still reads the page, but the name waits for the next one.
  await join(mona, link);
  await expect(mona.page.getByText("You joined the team.")).toBeVisible();
  await open(kai.page, cid, NAME.answer!);
  await answering(kai, [{ type: "confirm", text: /^Remove usr_\S+ · mona from “/ }], () => kai.page.locator(".member-row", { hasText: "mona" }).getByRole("button", { name: "Remove" }).click());
  await open(lea.page, cid, /^(Locked notebook|Waiting for access)$/);
  await lea.page.locator(".note-row").first().click();
  await expect(editor(lea.page)).toContainText("Written by Kai.");
  await expect(lea.page.getByText("and share its new key with you. You can read it meanwhile, and write again after that.", { exact: false })).toBeVisible();
  const reads: string[] = [];
  lea.page.on("request", (request) => { if (request.url().includes("/changes")) reads.push(request.url()); });
  await open(kai.page, cid, /^(Locked notebook|Waiting for access)$/);
  await answering(kai, [], () => setUp(kai.page).click());
  await expect(setUp(kai.page)).toHaveCount(0);
  await expect(lea.page.locator(".workspace-title")).toHaveText(NAME.answer!, ITSELF);
  await expect(editor(lea.page)).toContainText("Written by Kai.");
  await write(lea.page, " And by Lea.");
  expect(reads, "the pages under the reader were not loaded again").toEqual([]);
  // Mona isn't told to wait for a notebook that is no longer theirs.
  await expect(mona.page.getByText("This notebook was deleted, or is no longer shared with you.")).toBeVisible();
  await expect(mona.page.getByText(/^Waiting for (?!access)/)).toHaveCount(0);
  expect([kai.unexpected, lea.unexpected, mona.unexpected]).toEqual([[], [], []]);
});

test("a phone and the keyboard start one, and an interrupted start goes on later", async ({ browser }) => {
  const anna = await member(browser, "dora.org_a", { width: 390, height: 844 });
  const { page } = anna;
  await openNotebooks(page);
  // Named, then no person given: the page closes on a notebook that has a name and one member.
  await page.getByRole("button", { name: "＋ New team notebook" }).focus();
  await answering(anna, [NAME], () => page.keyboard.press("Enter"));
  await expect(adding(page)).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(adding(page)).toHaveCount(0);
  const cid = cidOf(page);
  await open(page, cid, NAME.answer!);
  await expect(page.getByText(NOBODY)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  // An ID nobody has, and one that is no ID at all.
  const add = page.locator(".conflict-banner", { hasText: NOBODY }).getByRole("button", { name: "Add person" });
  for (const nobody of ["usr_00000000000000000000000000", "usr_ben"]) {
    await add.focus();
    await page.keyboard.press("Enter");
    await page.keyboard.type(nobody);
    await page.keyboard.press("Enter");
    await expect(page.getByText(UNKNOWN)).toBeVisible();
    await page.getByText(UNKNOWN).click();
    await expect(page.getByText(UNKNOWN)).toHaveCount(0);
  }
  await add.focus();
  await page.keyboard.press("Enter");
  await page.keyboard.type("example");
  await expect(adding(page).getByRole("status")).toHaveText(/^\d found/);
  await page.screenshot({ path: "test-results/phone-add.png" });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await adding(page).getByRole("button", { name: "Cancel" }).click();
  // No name given: nothing is created.
  const count = () => page.evaluate(async () => ((await (await fetch("/api/v1/containers")).json()) as unknown[]).length);
  const before = await count();
  await openNotebooks(page);
  await answering(anna, [{ ...NAME, decline: true }], () => page.getByRole("button", { name: "＋ New team notebook" }).click());
  expect(await count()).toBe(before);
  await page.screenshot({ path: "test-results/phone.png" });
  expect(anna.unexpected).toEqual([]);
});

test("two people on phones share a notebook, and a start that is not confirmed leaves nothing", async ({ browser }) => {
  test.setTimeout(150_000);
  const phone = { width: 390, height: 844 };
  const [nell, otto] = await Promise.all([member(browser, "nell.org_a", phone), member(browser, "otto.org_a", phone)]);
  const { page } = nell;
  const ottos = await own(otto.page);
  const count = () => page.evaluate(async () => ((await (await fetch("/api/v1/containers")).json()) as unknown[]).length);
  const fits = async (one: Page, shot: string) => {
    await one.screenshot({ path: `test-results/${shot}.png` });
    expect(await one.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  };
  /** Up to KyIdentity's question, which this test answers itself. */
  const start = async () => {
    await openNotebooks(page);
    nell.expected.push(NAME);
    await page.getByRole("button", { name: "＋ New team notebook" }).click();
    await expect(confirming(page)).toBeVisible();
    expect(await count()).toBe(1);
  };
  await page.removeLocatorHandler(confirming(page));
  await start();
  await fits(page, "phone-confirm");
  await confirming(page).getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByText("The confirmation was cancelled. No notebook was created.")).toBeVisible();
  expect(await count()).toBe(0);
  await expect(page.getByText("No notebooks yet")).toBeVisible();
  // A list that arrives while the question is open shows nothing of it either, before and after.
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  // Only the start-up list waits; creating a notebook reads the list itself.
  let first = true;
  await page.route("**/api/v1/containers", async (route) => {
    if (first && route.request().method() === "GET") {
      first = false;
      await held;
    }
    await route.fallback();
  });
  await page.reload();
  await openNotebooks(page);
  nell.expected.push(NAME);
  await page.getByRole("button", { name: "＋ New team notebook" }).click();
  await expect(confirming(page)).toBeVisible();
  const listed = page.waitForResponse((answer) => answer.request().method() === "GET" && answer.url().endsWith("/api/v1/containers"));
  release();
  expect(await (await listed).json()).toHaveLength(1);
  await page.unroute("**/api/v1/containers");
  await expect(page.locator(".notebook-item")).toHaveCount(0);
  await confirming(page).getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByText("The confirmation was cancelled. No notebook was created.")).toBeVisible();
  await expect(page.locator(".notebook-item")).toHaveCount(0);
  expect(await count()).toBe(0);
  // Reloaded instead of answered.
  await start();
  await page.reload();
  await openNotebooks(page);
  await expect(page.getByText("No notebooks yet")).toBeVisible();
  await expect.poll(count).toBe(0);
  await answerConfirmations(nell);

  await openNotebooks(page);
  await answering(nell, [NAME], async () => {
    await page.getByRole("button", { name: "＋ New team notebook" }).click();
    await choose(page, ottos.id);
    await expect(page.getByRole("dialog", { name: "Send the invitation" })).toBeVisible();
    await fits(page, "phone-invitation");
  });
  const link = await takeLink(page);
  const cid = cidOf(page);
  await join(otto, link);
  await expect(otto.page.getByText(waitingFor("nell"))).toBeVisible();
  await expect(otto.page.locator(".workspace-title")).toHaveText("Waiting for access");
  await fits(otto.page, "phone-waiting");
  await otto.page.getByRole("button", { name: "Ask an owner" }).click();
  const asking = otto.page.getByRole("dialog", { name: "Ask for access" });
  await expect(asking).toContainText("Send this to nell.");
  expect(await asking.getByLabel("Message").inputValue()).toMatch(new RegExp(`^Hi nell: please open the team notebook at the link below in KyNotes and share it with me\\..*${ottos.fingerprint}.*#/${cid}$`));
  await fits(otto.page, "phone-ask");
  await asking.getByRole("button", { name: "Done" }).click();
  await open(page, cid, NAME.answer!);
  await openNotebooks(page);
  const row = page.locator(".member-row", { hasText: "otto" });
  await expect(row).toContainText(/^otto · editor · waiting for key/);
  await fits(page, "phone-people");
  await open(page, cid, NAME.answer!);
  await shareWith(nell, ottos.fingerprint);
  await expect(otto.page.locator(".workspace-title")).toHaveText(NAME.answer!, ITSELF);
  await answering(nell, [{ type: "confirm", text: /^Remove usr_\S+ · otto from “Team plans”\?$/, decline: true }], async () => { await openNotebooks(page); await row.getByRole("button", { name: "Remove" }).click(); });
  await expect(row).toContainText("has key");
  expect([nell.unexpected, otto.unexpected]).toEqual([[], []]);
});

test("people of an organization that is due for deletion read and export their notes in a new browser", async ({ browser }) => {
  test.setTimeout(180_000);
  const ivy = await member(browser, "ivy.org_c");
  await answering(ivy, [NAME], () => ivy.page.getByRole("main").getByRole("button", { name: "New notebook" }).click());
  await ivy.page.getByRole("button", { name: "New page" }).click();
  await ivy.page.getByRole("button", { name: "Add text" }).click();
  await write(ivy.page, "Keep this sentence");
  const answer = await fetch(`${authorize}/leave?org=org_c`);
  if (!answer.ok) throw new Error(await answer.text());
  // KyNotes reads the list of organizations by itself; from then on the old sign-in is over.
  await expect.poll(async () => (await ivy.page.request.get("/api/v1/containers")).status(), { timeout: 100_000 }).toBe(403);

  const again = await member(browser, "ivy.org_c");
  await expect(again.page.getByText("Your organization is due for deletion.", { exact: false })).toBeVisible();
  const written: string[] = [];
  again.page.on("request", (request) => { if (request.method() !== "GET") written.push(`${request.method()} ${new URL(request.url()).pathname}`); });
  await again.page.getByRole("button", { name: /Untitled page/ }).click();
  await expect(editor(again.page)).toContainText("Keep this sentence");
  await expect(editor(again.page)).toHaveAttribute("contenteditable", "false");
  for (const name of ["New page", "＋ New notebook", "＋ New team notebook"]) await expect(again.page.getByRole("button", { name, exact: true })).toBeDisabled();
  again.expected.push({ type: "confirm", text: /^The export is not encrypted/ });
  const download = again.page.waitForEvent("download");
  await again.page.getByRole("button", { name: "Notebook options" }).click();
  await again.page.getByRole("button", { name: "Export notebook" }).click();
  expect((await readFile(await (await download).path())).toString("latin1")).toContain("Keep this sentence");
  expect(written).toEqual([]);

  // Nothing of it stays in a browser that may be borrowed; a reload signs in again by itself.
  expect(await keptHere(again.page)).toEqual([]);
  await again.page.reload();
  await again.page.getByRole("button", { name: /Untitled page/ }).click();
  await expect(editor(again.page)).toContainText("Keep this sentence");
  const logins = () => written.filter((request) => request === "POST /api/v1/auth/oidc/login");
  expect(logins()).toHaveLength(1);
  expect(await keptHere(again.page)).toEqual([]);
  // One that came back by itself as an ordinary sign-in opens nothing here, as that would keep the key.
  await again.page.route("**/api/v1/auth/session", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...await response.json(), exportOnly: undefined } });
  });
  await again.page.reload();
  await expect(again.page.getByText("This browser has kept none of your notes and no key.", { exact: false })).toBeVisible();
  expect(logins()).toHaveLength(1);
  expect(await keptHere(again.page)).toEqual([]);
  await again.page.unroute("**/api/v1/auth/session");

  // The browser that was signed in before gets there with a new sign-in, and keeps its key.
  await ivy.page.reload();
  await ivy.page.getByRole("button", { name: "Sign in again" }).click();
  await expect(ivy.page.getByText("Your organization is due for deletion.", { exact: false })).toBeVisible();
  await ivy.page.getByRole("button", { name: /Untitled page/ }).click();
  await expect(editor(ivy.page)).toContainText("Keep this sentence");
  expect(await keptHere(ivy.page)).toContain("kynotes-web/keys");
});

test("a paused organization's people save a shared notebook with its files in a new browser", async ({ browser }) => {
  test.setTimeout(240_000);
  const [vera, walt] = await Promise.all([member(browser, "vera.org_d"), member(browser, "walt.org_d")]);
  const walts = await own(walt.page);
  let link = "";
  await openNotebooks(vera.page);
  await answering(vera, [NAME],
    async () => { await vera.page.getByRole("button", { name: "＋ New team notebook" }).click(); await choose(vera.page, walts.id); link = await takeLink(vera.page); });
  await openNotebooks(vera.page);
  await vera.page.getByRole("button", { name: "New page" }).click();
  await vera.page.getByRole("button", { name: "Add text" }).click();
  await write(vera.page, "Written by Vera");
  await vera.page.locator(".attachment-picker input").setInputFiles({ name: "budget.txt", mimeType: "text/plain", buffer: Buffer.from("the budget itself") });
  await expect(vera.page.getByText("Attachment uploaded and encrypted.")).toBeVisible();
  await saved(vera.page);
  await join(walt, link);
  await expect(walt.page.getByText(waitingFor("vera"))).toBeVisible();
  await expect(share(vera.page)).toBeVisible(ITSELF);
  await shareWith(vera, walts.fingerprint);
  await expect(walt.page.locator(".workspace-title")).toHaveText(NAME.answer!, ITSELF);

  await walt.page.locator(".note-row").first().click();
  await walt.page.locator(".page-panel.comments summary").click();
  await walt.page.getByLabel("Comment", { exact: true }).fill("Agreed by Walt");
  await walt.page.getByRole("button", { name: "Comment", exact: true }).click();
  await expect(walt.page.locator(".comment")).toContainText("Agreed by Walt");
  // A second notebook whose key he never gets.
  await openNotebooks(vera.page);
  await answering(vera, [{ ...NAME, answer: "Locked plans" }],
    async () => { await vera.page.getByRole("button", { name: "＋ New team notebook" }).click(); await choose(vera.page, walts.id); link = await takeLink(vera.page); });
  await join(walt, link);
  await expect(walt.page.locator("#notebook-navigation .notebook-item")).toHaveCount(2);

  const answer = await fetch(`${authorize}/pause?org=org_d`);
  if (!answer.ok) throw new Error(await answer.text());
  await expect.poll(async () => (await walt.page.request.get("/api/v1/containers")).status(), { timeout: 100_000 }).toBe(403);
  // Nothing goes from the browser that was signed in, and it says what to do.
  await walt.page.reload();
  await expect(walt.page.getByText("If its plan is paused or it is being deleted, sign in again to export your notes.", { exact: false })).toBeVisible();
  expect(await keptHere(walt.page)).toContain("kynotes-web/keys");

  const again = await member(browser, "walt.org_d");
  await expect(again.page.getByText("Your organization's plan is paused.", { exact: false })).toBeVisible();
  await expect(again.page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
  again.expected.push({ type: "confirm", text: /^The export is not encrypted.*Export all 2 notebooks\?$/s });
  const download = again.page.waitForEvent("download");
  await again.page.getByRole("button", { name: "Export all notebooks" }).click();
  const zip = (await readFile(await (await download).path())).toString("utf8");
  for (const text of ["Team plans/manifest.json", "Written by Vera", "the budget itself", "Agreed by Walt", '"unreadable": 0', "you never got its key"]) expect(zip).toContain(text);
  await expect(again.page.getByText(/Exported 1 of 2 notebooks, 1 pages\. The notebook “Waiting for access” is not in the file: you never got its key/)).toBeVisible();
  // Access that ends on the way, at a page or at a file, saves nothing and says so; a file that is gone is only counted.
  const files: string[] = [];
  again.page.on("download", (file) => files.push(file.suggestedFilename()));
  for (const [path, status] of [["attachments/*", 403], ["objects/*/comments", 403], ["objects/*", 401], ["attachments/*", 404]] as const) {
    const refuse = `**/api/v1/${path}`;
    await again.page.route(refuse, (route) => route.fulfill({ status, json: { error: { code: "refused", message: "refused" } } }));
    again.expected.push({ type: "confirm", text: /^The export is not encrypted/ });
    if (path === "attachments/*") {
      await again.page.getByRole("button", { name: "Notebook options" }).click();
      await again.page.getByRole("button", { name: "Export notebook" }).click();
    } else await again.page.getByRole("button", { name: "Export all notebooks" }).click();
    await expect(again.page.getByText(status === 404 ? "1 items could not be read" : "Your access to these notes ended before the export was complete, so no file was saved.", { exact: false })).toBeVisible();
    await again.page.unroute(refuse);
    if (status !== 404) expect(files).toEqual([]);
  }
  await expect.poll(() => files.length).toBe(1);
  // The words follow the organization's status when the tab comes back into view.
  await again.page.route("**/api/v1/auth/session", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...await response.json(), organizationStatus: "deletion_scheduled" } });
  });
  await again.page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await expect(again.page.getByText("Your organization is due for deletion.", { exact: false })).toBeVisible();
  await expect(again.page.getByText("Your organization's plan is paused.", { exact: false })).toBeHidden();
  await again.page.unroute("**/api/v1/auth/session");
  expect(await keptHere(again.page)).toEqual([]);

  // Three browsers are open when the plan is paid: this one, which held no key, and two that hold theirs, one of
  // them after an export.
  const [veras, walts2] = [signInsOf(vera.page), signInsOf(walt.page)];
  for (const { page } of [vera, walt]) {
    await page.reload();
    await page.getByRole("button", { name: "Sign in again" }).click();
    await expect(page.getByText("Your organization's plan is paused.", { exact: false })).toBeVisible();
    await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
  }
  walt.expected.push({ type: "confirm", text: /^The export is not encrypted/ });
  const kept = walt.page.waitForEvent("download");
  await walt.page.getByRole("button", { name: "Export all notebooks" }).click();
  await kept;
  const signIns = signInsOf(again.page);
  const paid = await fetch(`${authorize}/resume?org=org_d`);
  if (!paid.ok) throw new Error(await paid.text());
  // The browser with the key signs in again by itself, without a click.
  await expect(vera.page.getByRole("button", { name: "New page" })).toBeEnabled({ timeout: 100_000 });
  await expect(vera.page.getByText("Your organization's plan is paused.", { exact: false })).toBeHidden();
  expect(veras).toEqual(["POST", "POST"]);
  // After an export its result stays, until a click.
  const goOn = (page: Page) => page.getByRole("button", { name: "Sign in", exact: true });
  await expect(goOn(walt.page)).toBeVisible(ITSELF);
  await expect(walt.page.getByText(/Exported 1 of 2 notebooks.*you never got its key/)).toBeVisible();
  await expect(walt.page.getByText("This browser has kept none", { exact: false })).toBeHidden();
  expect(walts2).toEqual(["POST"]);
  await goOn(walt.page).click();
  await expect(walt.page.getByRole("button", { name: "New page" })).toBeEnabled({ timeout: 30_000 });
  // An ordinary sign-in's export only reads too: a key without a note of who gave it gets that note when its notebook
  // is opened, not from an export.
  await walt.page.route("**/api/v1/containers/*/envelopes", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: (await response.json()).map((row: object) => ({ ...row, senderNote: undefined })) });
  });
  const notes: string[] = [];
  await walt.page.route("**/api/v1/containers/*/sender-notes", async (route) => { notes.push(route.request().method()); await route.fulfill({ status: 204 }); });
  walt.expected.push({ type: "confirm", text: /^The export is not encrypted/ });
  await walt.page.getByRole("button", { name: "Export all notebooks" }).click();
  await expect(walt.page.getByText("Exported 1 of 2 notebooks", { exact: false })).toBeVisible();
  expect(notes).toEqual([]);
  await walt.page.reload();
  await expect.poll(() => notes.length, { timeout: 15_000 }).toBeGreaterThan(0);
  // The borrowed one keeps nothing and starts nothing by itself, after a reload either.
  await expect(goOn(again.page)).toBeVisible(ITSELF);
  await expect(again.page.getByText("Exported", { exact: false })).toBeVisible();
  for (const reload of [false, true]) {
    if (reload) await again.page.reload();
    await expect(again.page.getByText("This browser has kept none of your notes and no key.", { exact: false })).toBeVisible();
    await expect(again.page.locator("#notebook-navigation")).toHaveCount(0);
    expect(await keptHere(again.page)).toEqual([]);
    expect(signIns).toEqual([]);
  }
  await goOn(again.page).click();
  await expect(again.page.getByRole("button", { name: "New page" })).toBeEnabled({ timeout: 30_000 });
  expect(signIns).toEqual(["POST"]);
  await openNotebooks(again.page);
  await again.page.getByRole("button", { name: /^Team plans/ }).first().click();
  await again.page.locator(".note-row").first().click();
  await write(again.page, ", and paid for");
  await expect(editor(again.page)).toContainText("Written by Vera, and paid for");
  expect([vera.unexpected, walt.unexpected, again.unexpected]).toEqual([[], [], []]);
});

/** What this browser remembers of the account that signed in. forgetMark: as an earlier version left it, not known to come from KyIdentity. */
const vault = (page: Page, forgetMark = false) => page.evaluate((forgetMark) => new Promise<string[]>((resolve, reject) => {
  const open = indexedDB.open("kynotes-web");
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const tx = open.result.transaction("keys", "readwrite"), keys = tx.objectStore("keys"), read = keys.getAll();
    read.onsuccess = () => { if (forgetMark) for (const row of read.result.filter((row) => row.identity)) { delete row.identity.fromKeyring; keys.put(row); } };
    tx.oncomplete = () => { open.result.close(); resolve(read.result.flatMap((row: object) => Object.keys(row))); };
  };
}), forgetMark);
const appKey = async (page: Page) => (await keptHere(page)).filter((table) => table.startsWith("ky-kynotes-keyring"));
const signOut = (page: Page) => page.getByRole("button", { name: "Sign out", exact: true }).click();
const signedOut = (page: Page) => expect(page.getByText("You signed out of", { exact: false })).toBeVisible();

test("signing out leaves no key in the browser, unless an edit that was not sent needs it", async ({ browser }) => {
  const nora = await member(browser, "nora.org_b");
  const { page } = nora;
  await answering(nora, [NAME], () => page.getByRole("main").getByRole("button", { name: "New notebook" }).click());
  await page.getByRole("button", { name: "New page" }).click();
  await page.getByRole("button", { name: "Add text" }).click();
  await write(page, "Keep this sentence.");
  expect(await vault(page)).toContain("identity");

  const refused = "**/api/v1/objects/**";
  await page.route(refused, (route) => route.request().method() === "PUT" ? route.abort() : route.fallback());
  await editor(page).click();
  await page.keyboard.press("ControlOrMeta+End");
  await page.keyboard.type(" And this one.");
  await expect.poll(() => unsent(page)).toBe(1);
  await answering(nora, [{ type: "confirm", text: /^1 change hasn’t been saved .*Your encryption key stays in this browser too\./ }], () => signOut(page));
  await signedOut(page);
  expect(await vault(page)).toContain("identity");

  await page.unroute(refused);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByRole("button", { name: /Untitled page/ }).click();
  await expect(editor(page)).toContainText("And this one.");
  await expect.poll(() => unsent(page), ITSELF).toBe(0);
  await signOut(page);
  await signedOut(page);
  const left = await vault(page);
  expect(left).not.toContain("identity");
  expect(left).toContain("keyStates");
  expect(await appKey(page)).toEqual([]);

  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByRole("button", { name: /Untitled page/ }).click();
  await expect(editor(page)).toContainText("Keep this sentence. And this one.");
  expect(nora.unexpected).toEqual([]);
});

test("a key that may be the only copy stays at sign-out, also when the page can't open it", async ({ browser }) => {
  const omar = await member(browser, "omar.org_b");
  const { page } = omar;
  const signIns: string[] = [];
  page.on("request", (request) => { if (request.url().endsWith("/api/v1/auth/oidc/login")) signIns.push(request.method()); });
  // "Forget this device" removes the key in any case, so it says what becomes of it. Nobody confirms it here.
  const forget = page.getByRole("button", { name: "Forget this device & sign out" });
  await openSettings(page);
  await answering(omar, [{ type: "confirm", text: /^Forget this device and sign out\? .*Your key comes back here the next time you sign in\./, decline: true }], () => forget.click());
  await vault(page, true);
  await forget.click();
  const warning = page.getByRole("dialog", { name: "Forget this device?" });
  await expect(warning).toContainText("This browser may hold the only copy of an encryption key of yours.");
  await expect(warning.getByRole("button", { name: "Forget anyway" })).toBeVisible();
  await expect(warning.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(warning).toHaveCount(0);
  await forget.click();
  await expect(warning).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(warning).toHaveCount(0);
  expect(await vault(page)).toContain("identity");
  await backToNotes(page);
  // Without its subkey and the crypto program this page can open nothing, and can't tell what it holds.
  await page.evaluate(() => new Promise<void>((resolve) => {
    sessionStorage.setItem("kynotes-keyring-restart", "1");
    const open = indexedDB.open("ky-kynotes-keyring");
    open.onsuccess = () => { const tx = open.result.transaction("kek", "readwrite"); tx.objectStore("kek").clear(); tx.oncomplete = () => { open.result.close(); resolve(); }; };
  }));
  await page.route("**/assets/pq/**", (route) => route.abort());
  await page.route("**/api/v1/auth/sso/keyring-binding", (route) => route.fulfill({ status: 404, json: {} }));
  await page.reload();
  await expect(page.getByText("This browser lost track of your sign-in", { exact: false })).toBeVisible();
  await answering(omar, [{ type: "confirm", text: /^This browser may hold the only copy of your encryption key, so it stays here\./ }], () => signOut(page));
  await signedOut(page);
  expect(await vault(page)).toContain("identity");
  // It says so, also after a reload, and doesn't sign in again by itself.
  const stays = page.getByText("This browser may hold the only copy of your encryption key", { exact: false });
  await expect(stays).toBeVisible();
  await page.reload();
  await expect(stays).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
  expect(signIns).toEqual([]);

  // The next sign-in delivers the same key, so from then on it is not the only copy.
  await page.unrouteAll();
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.locator("#notebook-navigation")).toBeAttached({ timeout: 30_000 });
  await signOut(page);
  await signedOut(page);
  await expect(stays).toHaveCount(0);
  expect(await vault(page)).not.toContain("identity");
  expect(omar.unexpected).toEqual([]);
});

test("a sign-in KyIdentity ended takes its key out of the browser, also one opened later, unless something unsent needs it", async ({ browser }) => {
  const quinn = await member(browser, "quinn.org_b");
  const { page } = quinn, context = page.context();
  // Nobody is signed in again while this looks: KyIdentity answers with its own sign-in page.
  const asks = (route: Route) => route.fulfill({ status: 200, contentType: "text/html", body: "Who are you?" });
  const waits = async () => { await context.route(`${issuer}/**`, asks); return () => context.unroute(`${issuer}/**`, asks); };
  /** One sign-in by itself in a minute, and that one ended at "Who are you?": the next needs a click. */
  const signIn = async () => { await page.goto("/"); await page.getByRole("button", { name: "Try again" }).click(); };
  /** The browser's own storage of Notes while its page is elsewhere: a tab that runs none of the app. */
  const looking = await context.newPage();
  await looking.route("**/looking", (route) => route.fulfill({ status: 200, contentType: "text/html", body: "looking" }));
  await looking.goto("/looking");
  await answering(quinn, [NAME], () => page.getByRole("main").getByRole("button", { name: "New notebook" }).click());
  await page.getByRole("button", { name: "New page" }).click();
  await page.getByRole("button", { name: "Add text" }).click();
  await write(page, "Still here afterwards.");
  await saved(page);
  expect(await vault(looking)).toContain("identity");
  const other = await context.newPage();
  await other.goto("/");
  await expect(other.locator("#notebook-navigation")).toBeAttached({ timeout: 30_000 });

  // The page was open meanwhile: the next look at it says so, and the other tab closes its notes too.
  let back = await waits();
  await endSessions("quinn.org_b");
  await page.reload();
  await expect(page.getByText("Who are you?")).toBeVisible();
  expect(await vault(looking)).not.toContain("identity");
  expect(await appKey(looking)).not.toContain("ky-kynotes-keyring/kek"); // the sign-in that just started keeps a new one-time seed there
  await expect(other.locator("#notebook-navigation")).toHaveCount(0);
  await other.close();
  await back();

  // The next sign-in brings it back.
  await signIn();
  await page.getByRole("button", { name: /Untitled page/ }).click();
  await expect(editor(page)).toContainText("Still here afterwards.");
  expect(await vault(looking)).toContain("identity");

  // Closed when it happened, and opened only once the session's own cookie had run out.
  await page.goto("/looking").catch(() => undefined);
  await endSessions("quinn.org_b");
  await context.clearCookies({ name: /^(kynotes_session|csrf_token)$/ });
  back = await waits();
  // A look at the session that acts on nothing doesn't use the answer up.
  expect(await looking.evaluate(async () => (await (await fetch("/api/v1/auth/session")).json() as { error: { reason?: string } }).error.reason)).toBeUndefined();
  await page.goto("/");
  await expect(page.getByText("Who are you?")).toBeVisible();
  expect(await vault(looking)).not.toContain("identity");
  await back();

  // An edit that was not sent needs the key: it stays, the page says so and signs nobody in by itself.
  await signIn();
  await page.getByRole("button", { name: /Untitled page/ }).click();
  const refused = "**/api/v1/objects/**";
  await page.route(refused, (route) => route.request().method() === "PUT" ? route.abort() : route.fallback());
  await editor(page).click();
  await page.keyboard.press("ControlOrMeta+End");
  await page.keyboard.type(" And one more.");
  await expect.poll(() => unsent(page)).toBe(1);
  await endSessions("quinn.org_b");
  await page.reload();
  await expect(page.getByText("You were signed out of", { exact: false })).toBeVisible();
  await expect(page.getByText("so your encryption key stays here too", { exact: false })).toBeVisible();
  expect(await vault(looking)).toContain("identity");
  await page.unroute(refused);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByRole("button", { name: /Untitled page/ }).click();
  await expect(editor(page)).toContainText("And one more.");
  await expect.poll(() => unsent(page), ITSELF).toBe(0);
  expect(quinn.unexpected).toEqual([]);
});

test("an export's page keeps its result when KyIdentity ends the sign-in, and no key", async ({ browser }) => {
  const sven = await member(browser, "sven.org_b");
  const { page } = sven;
  await answering(sven, [NAME], () => page.getByRole("main").getByRole("button", { name: "New notebook" }).click());
  await page.getByRole("button", { name: "New page" }).click();
  await page.getByRole("button", { name: "Add text" }).click();
  await write(page, "Saved before the end.");
  await saved(page);
  // The page sees an export-only sign-in, as while a plan is paused.
  await page.route("**/api/v1/auth/session", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: response.ok() ? { ...await response.json(), exportOnly: true, organizationStatus: "export" } : await response.json() });
  });
  await page.reload();
  await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
  sven.expected.push({ type: "confirm", text: /^The export is not encrypted/ });
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export all notebooks" }).click();
  await download;
  expect(await vault(page)).toContain("identity");
  await endSessions("sven.org_b");
  await expect(page.getByText("Your sign-in for saving your notes has ended.")).toBeVisible(ITSELF);
  await expect(page.getByText("Exported 1", { exact: false })).toBeVisible();
  await expect.poll(() => vault(page)).not.toContain("identity");
  expect(await appKey(page)).toEqual([]);
  expect(sven.unexpected).toEqual([]);
});

test("a key KyIdentity no longer opens stays when it ends the sign-in", async ({ browser }) => {
  const rosa = await member(browser, "rosa.org_b");
  const { page } = rosa;
  await answering(rosa, [NAME], () => page.getByRole("main").getByRole("button", { name: "New notebook" }).click());
  await page.getByRole("button", { name: "New page" }).click();
  await page.getByRole("button", { name: "Add text" }).click();
  await write(page, "Only this browser opens it.");
  await saved(page);

  // The session ran out, and the next sign-in delivers a subkey that doesn't open the server's copy of the key.
  await remakeSubkey("rosa.org_b");
  await page.context().clearCookies();
  await page.goto("/");
  await expect(page.getByText("Your encryption key could not be opened here, but this browser still has it.", { exact: false })).toBeVisible({ timeout: 30_000 });
  await endSessions("rosa.org_b");
  await page.reload();
  await expect(page.getByText("This browser may hold the only copy of your encryption key", { exact: false })).toBeVisible();
  expect(await vault(page)).toContain("identity");

  await remakeSubkey("rosa.org_b", "&back");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByRole("button", { name: /Untitled page/ }).click();
  await expect(editor(page)).toContainText("Only this browser opens it.");
  expect(rosa.unexpected).toEqual([]);
});

test("a browser that still has the key stores it again, and then every browser opens it", async ({ browser }) => {
  test.setTimeout(120_000);
  const rita = await member(browser, "rita.org_b");
  const { page } = rita;
  await answering(rita, [NAME], () => page.getByRole("main").getByRole("button", { name: "New notebook" }).click());
  await page.getByRole("button", { name: "New page" }).click();
  await page.getByRole("button", { name: "Add text" }).click();
  await write(page, "Kept by this browser.");
  await saved(page);
  const second = await member(browser, "rita.org_b");

  await remakeSubkey("rita.org_b");
  const again = (on: Page) => on.getByRole("button", { name: /^Store my key again/ });
  const signInAgain = async (on: Page) => { await on.context().clearCookies(); await on.goto("/"); };
  // A browser without the key gets no offer.
  const third = await person(browser);
  await third.page.context().route(`${issuer}/**`, async (route) => {
    const asked = new URL(route.request().url());
    asked.searchParams.set("as", "rita.org_b");
    await route.fulfill({ status: 302, headers: { location: await (await fetch(`${authorize}/authorize?${asked.searchParams}`)).text() } });
  });
  await third.page.goto("/");
  await expect(third.page.getByText("Your encryption key could not be opened here. Nothing was changed.", { exact: false })).toBeVisible({ timeout: 30_000 });
  await expect(again(third.page)).toHaveCount(0);

  // Both browsers that have it get one.
  await signInAgain(page);
  await signInAgain(second.page);
  await expect(again(page)).toBeVisible({ timeout: 30_000 });
  await expect(again(second.page)).toBeVisible({ timeout: 30_000 });

  // The server doesn't take it: nothing changed, the key stays, and the offer too.
  await page.route("**/api/v1/me/identity/keyring", (route) => route.fulfill({ status: 503, json: { error: { code: "unavailable", message: "refused" } } }), { times: 1 });
  await again(page).click();
  await expect(page.getByText("could not be stored again", { exact: false })).toBeVisible();
  expect(await vault(page)).toContain("identity");
  await again(page).click();
  await expect(page.locator("#notebook-navigation")).toBeAttached({ timeout: 30_000 });

  // The other one finds the new copy and replaces nothing; the third one opens it with a new sign-in.
  const sent: string[] = [];
  second.page.on("request", (request) => { if (request.url().endsWith("/me/identity/keyring")) sent.push(request.method()); });
  await again(second.page).click();
  for (const one of [second.page, third.page]) {
    if (one === third.page) await one.getByRole("button", { name: /^Unlock with/ }).click();
    await one.getByRole("button", { name: /Untitled page/ }).click({ timeout: 30_000 });
    await expect(editor(one)).toContainText("Kept by this browser.");
  }
  expect(sent).toEqual([]);
  // Read back, the key is one a sign-in brings again: a sign-out removes it.
  await signOut(page);
  await signedOut(page);
  expect(await vault(page)).not.toContain("identity");
  for (const who of [rita, second, third]) expect(who.unexpected).toEqual([]);
});

test("a tab of an earlier sign-in doesn't say that a sign-in brings the key back", async ({ browser }) => {
  test.setTimeout(120_000);
  const ruth = await member(browser, "ruth.org_b");
  const { page } = ruth;
  await answering(ruth, [NAME], () => page.getByRole("main").getByRole("button", { name: "New notebook" }).click());
  // It has read the server's copy with the subkey of its own sign-in, and goes on only after the next one.
  const earlier = await page.context().newPage();
  let goOn = () => {}, asked = false;
  const held = new Promise<void>((resolve) => { goOn = resolve; });
  await earlier.route("**/api/v1/me/identity", async (route) => {
    const response = await route.fetch();
    asked = true;
    await held;
    await route.fulfill({ response });
  }, { times: 1 });
  await earlier.goto("/");
  await expect.poll(() => asked).toBe(true);

  await remakeSubkey("ruth.org_b");
  const marked = () => page.evaluate(() => new Promise<boolean>((resolve, reject) => {
    const open = indexedDB.open("kynotes-web");
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const read = open.result.transaction("keys").objectStore("keys").getAll();
      read.onsuccess = () => { open.result.close(); resolve(read.result.some((row) => row.identity?.fromKeyring)); };
    };
  }));
  expect(await marked()).toBe(true);
  // The next one can't ask for the server's copy at first: that says nothing of the key yet.
  await page.route("**/api/v1/me/identity", (route) => route.fulfill({ status: 503, json: { error: { code: "unavailable", message: "later" } } }), { times: 1 });
  await page.context().clearCookies();
  await page.goto("/");
  await expect(page.getByRole("button", { name: /^Unlock with/ })).toBeVisible({ timeout: 30_000 });
  expect(await marked()).toBe(false);
  const again = (on: Page) => on.getByRole("button", { name: /^Store my key again/ });
  await page.getByRole("button", { name: /^Unlock with/ }).click();
  await expect(again(page)).toBeVisible({ timeout: 30_000 });
  expect(await marked()).toBe(false);
  // The earlier tab notices, and starts anew as the sign-in the browser has now.
  const loaded = earlier.waitForEvent("load");
  goOn();
  await loaded;
  await expect(earlier.getByText("could not be opened here", { exact: false })).toBeVisible({ timeout: 30_000 });
  expect(await marked()).toBe(false);
  expect(await vault(page)).toContain("identity");
  await again(page).click();
  await expect(page.locator("#notebook-navigation")).toBeAttached({ timeout: 30_000 });
  await expect.poll(marked).toBe(true);
  expect(ruth.unexpected).toEqual([]);
});

test("a tab that is just opening brings no key back after another one signed out", async ({ browser }) => {
  test.setTimeout(120_000);
  // over: the server has ended the session, and its cookie is gone, before the opening tab writes. It hears nothing either.
  for (const [name, heard, over] of [["pia", true, true], ["piet", false, false], ["pola", false, true]] as const) {
    const pia = await member(browser, `${name}.org_b`);
    const { page } = pia;
    const opening = await page.context().newPage();
    // Without the channel only the sign-out's cookie can tell it, while the server hasn't answered yet.
    if (!heard) await opening.addInitScript(() => { Reflect.deleteProperty(window, "BroadcastChannel"); });
    const gate = () => { let open = () => {}; const opened = new Promise<void>((resolve) => { open = resolve; }); return { open, opened }; };
    const identity = gate(), server = gate();
    let asked = false;
    await opening.route("**/api/v1/me/identity", async (route) => { asked = true; await identity.opened; await route.continue().catch(() => undefined); });
    if (!over) await page.route("**/api/v1/auth/logout", async (route) => { await server.opened; await route.continue().catch(() => undefined); });
    await opening.goto("/");
    await expect.poll(() => asked).toBe(true);
    await signOut(page);
    if (over) await signedOut(page);
    else await expect(page.getByText("Signing out of", { exact: false })).toBeVisible();
    expect(await vault(page)).not.toContain("identity");
    identity.open();
    await signedOut(opening);
    server.open();
    await signedOut(page);
    expect(await vault(page)).not.toContain("identity");
    expect(await appKey(page)).toEqual([]);
    expect(pia.unexpected).toEqual([]);
  }
});

/** How often this browser starts a sign-in. */
function signInsOf(page: Page): string[] {
  const started: string[] = [];
  page.context().on("request", (request) => { if (request.url().endsWith("/api/v1/auth/oidc/login")) started.push(request.method()); });
  return started;
}

test("a page that signs in again by itself starts one sign-in, and offers it again if it gets nowhere", async ({ browser }) => {
  const sam = await member(browser, "sam.org_b");
  const { page } = sam;
  const signIns = signInsOf(page);
  const loseKey = () => page.evaluate(() => new Promise<void>((resolve) => {
    const open = indexedDB.open("ky-kynotes-keyring");
    open.onsuccess = () => { const tx = open.result.transaction("kek", "readwrite"); tx.objectStore("kek").clear(); tx.oncomplete = () => { open.result.close(); resolve(); }; };
  }));
  const unlock = page.getByRole("button", { name: /^Unlock with/ });
  const opened = () => expect(page.locator("#notebook-navigation")).toBeAttached({ timeout: 30_000 });

  // The server refuses to start it.
  await loseKey();
  await page.route("**/api/v1/auth/oidc/login", (route) => route.fulfill({ status: 503, json: { error: { code: "unavailable", message: "refused" } } }));
  await page.reload();
  await expect(unlock).toBeEnabled();
  expect(signIns).toEqual(["POST"]);
  await page.unroute("**/api/v1/auth/oidc/login");
  await unlock.click();
  await opened();
  expect(await keptHere(page)).not.toContain("ky-kynotes-keyring/seed");

  // KyIdentity sends no page: nothing else starts meanwhile, and after a while the person can try again. (A page
  // that waits for its next address for ever would do too, but Playwright reads nothing of one.)
  await loseKey();
  signIns.length = 0;
  let left = false;
  await page.route(`${issuer}/**`, async (route) => { await route.fulfill({ status: 204 }); left = true; });
  await page.clock.install();
  await page.reload();
  await expect.poll(() => left).toBe(true);
  await new Promise((resolve) => setTimeout(resolve, 1_000));
  expect(signIns).toEqual(["POST"]);
  await page.clock.fastForward(20_000);
  await expect(unlock).toBeEnabled();
  await page.unroute(`${issuer}/**`);
  await unlock.click();
  await opened();
  expect(signIns).toEqual(["POST", "POST"]);
  expect(sam.unexpected).toEqual([]);
});

test("who signed out stays signed out in every tab until they click Sign in", async ({ browser }) => {
  const quin = await member(browser, "quin.org_b");
  const { page } = quin;
  const other = await page.context().newPage();
  await other.goto("/");
  await expect(other.locator("#notebook-navigation")).toBeAttached({ timeout: 30_000 });
  const shared = await page.context().newPage();
  await shared.goto("/share/shr_none#the-key");
  await expect(shared.getByText("Encrypted link unavailable")).toBeVisible();
  const signIns = signInsOf(page);

  // The other tab's next page is slow: what it showed is gone all the same. It says so itself, as it leaves:
  // Playwright reads nothing of a page that waits for its next address.
  await other.evaluate(() => addEventListener("pagehide", () => localStorage.setItem("left-with", document.body.innerText)));
  await other.route("**/?signedOut", async (route) => { await new Promise((resolve) => setTimeout(resolve, 1_500)); await route.continue().catch(() => undefined); });
  await signOut(page);
  await signedOut(page);
  await signedOut(other);
  expect(await other.evaluate(() => localStorage.getItem("left-with"))).toMatch(/^Signing out of/);
  // A shared link's page keeps its address, which holds the link's key.
  await expect(shared).toHaveURL(/\/share\/shr_none#the-key$/);

  // A tab of an earlier version only reloads itself, at whatever address it had.
  await other.goto("about:blank");
  await other.goto("/");
  await signedOut(other);
  // Try again under the notice removes the key, and signs nobody in.
  await page.evaluate(() => sessionStorage.setItem("kynotes-key-kept", JSON.stringify({ kind: "hosted" })));
  await page.reload();
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("button", { name: "Try again" })).toHaveCount(0);
  await signedOut(page);
  expect(signIns).toEqual([]);

  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.locator("#notebook-navigation")).toBeAttached({ timeout: 30_000 });
  expect(signIns).toEqual(["POST"]);
  expect(quin.unexpected).toEqual([]);
});

test("a key that this sign-in couldn't deliver again is not removed", async ({ browser }) => {
  const rita = await member(browser, "rita.org_b");
  const { page } = rita;
  await page.route("**/api/v1/me/identity", async (route) => {
    const answer = await route.fetch();
    await route.fulfill({ response: answer, json: { ...(await answer.json()), wrapAlg: "older" } });
  });
  await page.reload();
  await expect(page.getByText("Unlock with your", { exact: false }).first()).toBeVisible();
  await answering(rita, [{ type: "confirm", text: /^This browser may hold the only copy of your encryption key, so it stays here\./ }], () => signOut(page));
  await signedOut(page);
  expect(await vault(page)).toContain("identity");
  expect(rita.unexpected).toEqual([]);
});

test("a section another browser changed first shows that version, and nothing stays unsent", async ({ browser }) => {
  const first = await member(browser, "june.org_b"), second = await member(browser, "june.org_b");
  /** Shorter than the 15 seconds until the unsent edits are looked through again. */
  const AT_ONCE = 8_000;
  const options = (page: Page, title: string) => page.getByRole("button", { name: `Section options for ${title}` });
  const rename = async (who: Person, from: string, to: string) => {
    await options(who.page, from).click();
    await answering(who, [{ type: "prompt", text: "Section name", answer: to }], () => who.page.getByRole("button", { name: "Rename", exact: true }).click());
  };
  await answering(first, [NAME], () => first.page.getByRole("main").getByRole("button", { name: "New notebook" }).click());
  await first.page.getByRole("button", { name: "Notebook options" }).click();
  /** The first browser's changes are on the server before the second one goes on. */
  const kept = async (change: () => Promise<unknown>) => {
    const answer = first.page.waitForResponse((response) => response.request().method() === "PUT" && response.url().includes("/api/v1/objects/"));
    await change();
    expect((await answer).status()).toBe(200);
  };
  await kept(() => first.page.getByRole("button", { name: "New section", exact: true }).click());
  await expect(options(first.page, "New section")).toBeVisible();
  await second.page.reload();
  await expect(options(second.page, "New section")).toBeVisible();
  await kept(() => rename(first, "New section", "Budget"));
  await expect(options(first.page, "Budget")).toBeVisible();

  await rename(second, "New section", "Travel");
  await expect(second.page.getByText('Another device changed the section "Travel" first', { exact: false })).toBeVisible({ timeout: AT_ONCE });
  await expect(options(second.page, "Budget")).toBeVisible();
  expect(await unsent(second.page)).toBe(0);
  await rename(second, "Budget", "Travel");
  await expect(options(second.page, "Travel")).toBeVisible();
  await expect.poll(() => unsent(second.page)).toBe(0);
  await first.page.reload();
  await expect(options(first.page, "Travel")).toBeVisible();

  // The same for a change made offline, and for one an earlier version already kept as refused.
  for (const [theirs, refused] of [["Costs", false], ["Income", true]] as const) {
    const before = theirs === "Costs" ? "Travel" : "Costs";
    await second.page.context().setOffline(true);
    await rename(second, before, "Offline");
    await expect.poll(() => unsent(second.page)).toBe(1);
    if (refused) await second.page.evaluate(() => new Promise<void>((resolve, reject) => {
      const open = indexedDB.open("kynotes-web");
      open.onsuccess = () => {
        const tx = open.result.transaction("pending", "readwrite"), rows = tx.objectStore("pending").getAll();
        rows.onsuccess = () => tx.objectStore("pending").put({ ...rows.result[0], conflicted: true });
        tx.oncomplete = () => { open.result.close(); resolve(); };
        tx.onerror = () => reject(tx.error);
      };
    }));
    await kept(() => rename(first, before, theirs));
    await second.page.context().setOffline(false);
    await expect(options(second.page, theirs)).toBeVisible({ timeout: AT_ONCE });
    await expect.poll(() => unsent(second.page)).toBe(0);
  }
});

test("a change to a section that another browser deleted says so and leaves nothing unsent", async ({ browser }) => {
  const first = await member(browser, "lou.org_b"), second = await member(browser, "lou.org_b");
  const options = (page: Page, title: string) => page.getByRole("button", { name: `Section options for ${title}` });
  await answering(first, [NAME], () => first.page.getByRole("main").getByRole("button", { name: "New notebook" }).click());
  /** A new section of the first browser that the second one renames without a connection. */
  const renamedOffline = async (title: string) => {
    await first.page.getByRole("button", { name: "Notebook options" }).click();
    await first.page.getByRole("button", { name: "New section", exact: true }).click();
    await expect(options(first.page, "New section")).toBeVisible();
    await expect.poll(() => unsent(first.page)).toBe(0);
    await second.page.reload();
    await second.page.getByRole("navigation", { name: "Sections" }).getByRole("button", { name: "New section", exact: true }).click();
    await expect(options(second.page, "New section")).toBeVisible();
    await second.page.context().setOffline(true);
    // The change is stored before it is sent: only after this request failed is every later one a retry.
    const failed = second.page.waitForEvent("requestfailed", (request) => request.method() === "PUT" && request.url().includes("/api/v1/objects/"));
    await options(second.page, "New section").click();
    await answering(second, [{ type: "prompt", text: "Section name", answer: title }], () => second.page.getByRole("button", { name: "Rename", exact: true }).click());
    await failed;
    await expect.poll(() => unsent(second.page)).toBe(1);
  };
  // The server also says "not found" while this person cannot open the notebook. That deletes nothing: the name goes out later.
  await renamedOffline("Kept");
  let step = 0;
  const notFound = { status: 404, json: { error: { code: "not_found", message: "not found" } } };
  await second.page.route("**/api/v1/objects/*", (route) => {
    const method = route.request().method();
    if ((step === 0 && method === "PUT") || (step === 1 && method === "GET")) { step++; return route.fulfill(notFound); }
    return route.fallback();
  });
  await second.page.route("**/api/v1/containers", (route) => {
    if (step !== 2 || route.request().method() !== "GET") return route.fallback();
    step++;
    return route.fulfill({ json: [] });
  });
  await second.page.context().setOffline(false);
  await expect.poll(() => step, { timeout: 30_000 }).toBe(3);
  await expect.poll(() => unsent(second.page), { timeout: 30_000 }).toBe(0);
  await expect(options(second.page, "Kept")).toBeVisible();
  await first.page.reload();
  await expect(options(first.page, "Kept")).toBeVisible();

  for (const [title, refused] of [["Travel", false], ["Taxes", true]] as const) {
    await renamedOffline(title);
    // Refused once, as after a change of the first browser, and kept until the server's version can be read.
    if (refused) await second.page.evaluate(() => new Promise<void>((resolve, reject) => {
      const open = indexedDB.open("kynotes-web");
      open.onsuccess = () => {
        const tx = open.result.transaction("pending", "readwrite"), rows = tx.objectStore("pending").getAll();
        rows.onsuccess = () => tx.objectStore("pending").put({ ...rows.result[0], conflicted: true });
        tx.oncomplete = () => { open.result.close(); resolve(); };
        tx.onerror = () => reject(tx.error);
      };
    }));
    await options(first.page, "New section").click();
    await answering(first, [{ type: "confirm", text: /^Delete section "New section"/ }], () => first.page.getByRole("button", { name: "Delete section" }).click());
    await expect(options(first.page, "New section")).toBeHidden();
    await second.page.context().setOffline(false);
    await expect(second.page.getByText(`The section "${title}" was deleted on another device`, { exact: false })).toBeVisible({ timeout: 30_000 });
    await expect(options(second.page, title)).toBeHidden();
    await expect.poll(() => unsent(second.page)).toBe(0);
  }
});

test("a browser keeps what it knows of colleagues when a username changes, and the next person with that username inherits nothing", async ({ browser }) => {
  test.setTimeout(150_000);
  const [zara, zeno] = await Promise.all([member(browser, "zara.org_a"), member(browser, "zeno.org_a")]);
  const { page } = zara;
  const [zaras, zenos] = await Promise.all([own(page), own(zeno.page)]);
  let link = "";
  await openNotebooks(page);
  await answering(zara, [NAME], async () => {
    await page.getByRole("button", { name: "＋ New team notebook" }).click();
    await choose(page, zenos.id);
    link = await takeLink(page);
  });
  const cid = cidOf(page);
  await join(zeno, link);
  await expect(zeno.page.getByText("You joined the team.")).toBeVisible();
  await open(page, cid, NAME.answer!);
  await shareWith(zara, zenos.fingerprint);

  const known = page.locator("#colleague-keys .pin-row");
  const nobody = page.getByText("No colleague keys yet.", { exact: false });
  const colleagueKeys = async () => { await page.goto("about:blank"); await page.goto("/#/settings/colleague-keys"); };
  await colleagueKeys();
  // shareWith compared the fingerprint, which marks the key as verified.
  await expect(known.getByText("Verified", { exact: true })).toBeVisible();

  // Another username, and the next sign-in: the same keys, still verified, and nobody is asked to compare again.
  await rename("zara.org_a", "zara-new");
  const signInAs = async (subject: string) => {
    await page.context().route(`${issuer}/**`, async (route) => {
      const asked = new URL(route.request().url());
      asked.searchParams.set("as", subject);
      await route.fulfill({ status: 302, headers: { location: await (await fetch(`${authorize}/authorize?${asked.searchParams}`)).text() } });
    });
    await page.context().clearCookies();
    await page.goto("about:blank");
    await page.goto("/");
    await expect(page.locator("#notebook-navigation")).toBeAttached({ timeout: 30_000 });
  };
  await signInAs("zara.org_a");
  expect(await page.evaluate(async () => (await (await fetch("/api/v1/auth/session")).json() as { user: { username: string } }).user.username)).toBe("zara-new");
  await colleagueKeys();
  await expect(known).toHaveCount(1);
  await expect(known).toContainText(zenos.id);
  await expect(known.locator("code").first()).toHaveText(zenos.fingerprint);
  await expect(known.getByText("Verified", { exact: true })).toBeVisible();
  await expect(known.getByText("matches the server")).toBeVisible();

  // The server shows another key for this colleague: the renamed person is warned.
  const theirs = `**/api/v1/users/${zenos.id}/identity`;
  await page.route(theirs, async (route) => {
    const answer = await route.fetch();
    const mine = await (await page.context().request.get(`/api/v1/users/${zaras.id}/identity`)).json() as object;
    await route.fulfill({ response: answer, json: { ...await answer.json(), ...mine, userId: zenos.id } });
  });
  await colleagueKeys();
  await expect(known).toContainText(`changed to ${zaras.fingerprint}`);
  await page.unroute(theirs);

  // Somebody else, so far only in another browser, has the old username now and signs in here.
  const yago = await member(browser, "yago.org_a");
  await rename("yago.org_a", "zara");
  await signInAs("yago.org_a");
  expect(await page.evaluate(async () => (await (await fetch("/api/v1/auth/session")).json() as { user: { username: string } }).user.username)).toBe("zara");
  await colleagueKeys();
  await expect(nobody).toBeVisible();
  await expect(known).toHaveCount(0);

  await signInAs("zara.org_a");
  await colleagueKeys();
  await expect(known.locator("code").first()).toHaveText(zenos.fingerprint);
  await expect(known.getByText("Verified", { exact: true })).toBeVisible();
  expect([zara.unexpected, zeno.unexpected, yago.unexpected]).toEqual([[], [], []]);
});

test("a page deleted with a conflict leaves nothing unsent behind", async ({ browser }) => {
  const first = await member(browser, "kim.org_b"), second = await member(browser, "kim.org_b");
  await answering(first, [NAME], () => first.page.getByRole("main").getByRole("button", { name: "New notebook" }).click());
  await first.page.getByRole("button", { name: "New page" }).click();
  await first.page.getByRole("button", { name: "Add text" }).click();
  await write(first.page, "One");
  await second.page.reload();
  await second.page.getByRole("button", { name: /Untitled page/ }).click();
  await expect(editor(second.page)).toContainText("One");
  await write(first.page, " and two");
  await editor(second.page).click();
  await second.page.keyboard.type("Three and ");
  await expect(second.page.getByText("Another device saved this page first", { exact: false })).toBeVisible({ timeout: 30_000 });
  await second.page.getByRole("button", { name: "Page options" }).click();
  await answering(second, [{ type: "confirm", text: "Delete this page?" }], () => second.page.getByRole("button", { name: "Delete page" }).click());
  await expect(second.page.getByRole("button", { name: /Untitled page/ })).toBeHidden();
  await expect.poll(() => unsent(second.page)).toBe(0);
});

// "/api/auth/oidc/login" is where KyIdentity's list of apps opens KyNotes: that sign-in brings no key, so the page starts its own.
for (const [n, address] of ["/", "/api/auth/oidc/login", "/api/v1/auth/oidc/login?return_to=%2F"].entries()) {
  test(`a new browser that starts at ${address} gets in without a click`, async ({ browser }) => {
    const { page, unexpected } = await newBrowser(browser, `una${n}.org_b`);
    const answers: number[] = [];
    page.on("response", (answer) => { if (answer.request().method() === "POST" && answer.url().endsWith("/api/v1/auth/oidc/login")) answers.push(answer.status()); });
    const signIns = signInsOf(page);
    await page.goto(address);
    await expect(page.locator("#notebook-navigation")).toBeAttached({ timeout: 30_000 });
    await expect(page.getByText("No notebooks yet")).toBeVisible();
    expect(signIns.filter((method) => method === "POST")).toHaveLength(1);
    expect(answers).toEqual([200]);
    expect(unexpected).toEqual([]);
  });
}

for (const [kind, who, button, arrives] of [
  ["personal", "vic.org_b", "＋ New notebook", "during the confirmation"],
  ["personal", "wes.org_b", "＋ New notebook", "after the naming"],
  ["team", "xia.org_b", "＋ New team notebook", "during the confirmation"],
  ["team", "yan.org_b", "＋ New team notebook", "after the naming"],
] as const) {
  test(`a new ${kind} notebook keeps its typed name when a list from before the naming arrives ${arrives}`, async ({ browser }) => {
    const owner = await member(browser, who);
    const { page } = owner;
    await page.removeLocatorHandler(confirming(page));
    let read = () => {}, release = () => {}, arrive = () => {};
    const created = new Promise<void>((resolve) => { read = resolve; }), held = new Promise<void>((resolve) => { release = resolve; }), arrived = new Promise<void>((resolve) => { arrive = resolve; });
    // Only the start-up list waits; creating a notebook reads the list itself.
    let first = true;
    await page.route("**/api/v1/containers", async (route) => {
      if (!first || route.request().method() !== "GET") return route.fallback();
      first = false;
      await created;
      const response = await route.fetch();
      expect(await response.json(), "the list has the notebook, still without a name").toMatchObject([{ metaVersion: 0 }]);
      await held;
      await route.fulfill({ response });
      arrive();
    });
    await page.reload();
    await openNotebooks(page);
    const typed = "Recipes for autumn";
    owner.expected.push({ type: "prompt", text: "Notebook name", answer: typed });
    await page.getByRole("button", { name: button }).click();
    await expect(confirming(page)).toBeVisible();
    read();
    if (arrives === "during the confirmation") {
      release();
      await arrived;
    }
    await answerConfirmations(owner);
    const cid = await made(page, typed);
    if (kind === "team") await adding(page).getByRole("button", { name: "Cancel" }).click();
    release();
    await arrived;
    await page.waitForTimeout(1_000); // nothing shows when the page has taken in a list that changes nothing
    await openNotebooks(page);
    await expect(page.locator("#notebook-tree")).toContainText(typed);
    await expect(page.locator(".workspace-title")).toHaveText(typed);
    await open(page, cid, typed);
    await openNotebooks(page);
    await expect(page.locator("#notebook-tree")).toContainText(typed);
    await expect(setUp(page)).toHaveCount(0);
    expect([owner.expected, owner.unexpected]).toEqual([[], []]);
  });
}

/** The first payment of this organization that KyNotes knows of, in Unix seconds; 0 for none. */
async function firstPaid(org: string, at: number) {
  const answer = await fetch(`${authorize}/paid?org=${org}&at=${at}`);
  if (!answer.ok) throw new Error(await answer.text());
}

test("public links work seven days after an organization's first payment, and can always be taken back", async ({ browser }) => {
  test.setTimeout(120_000);
  // org_a paid long ago and org_b never did, as KyIdentity's list says (hosted_browser_test.go).
  const [lena, luis] = await Promise.all([member(browser, "lena.org_a"), member(browser, "luis.org_b")]);
  const unpaid = "Public links start to work 7 days after your organization's first payment. No payment is recorded yet.";
  const copied = "Encrypted share link copied.";
  const startPage = async (who: Person) => {
    await openNotebooks(who.page);
    await answering(who, [{ type: "prompt", text: "Notebook name", answer: "Links" }], () => who.page.getByRole("button", { name: "＋ New notebook" }).click());
    await who.page.getByRole("button", { name: "New page", exact: true }).click();
    await who.page.getByRole("button", { name: "Add text" }).click();
    await write(who.page, "Words to share");
    // Whatever would reach the clipboard is kept here.
    await who.page.evaluate(() => { const kept: string[] = []; Object.assign(window, { kept }); navigator.clipboard.writeText = async (text) => { kept.push(text); }; });
  };
  const clipboard = (page: Page) => page.evaluate(() => (window as unknown as { kept: string[] }).kept);
  const shareLink = (page: Page) => page.keyboard.press("Control+Shift+L");
  await Promise.all([startPage(lena), startPage(luis)]);

  await shareLink(luis.page);
  await expect(luis.page.getByText(unpaid)).toBeVisible();
  expect(await clipboard(luis.page)).toEqual([]);
  await openSettings(luis.page, "Share links");
  const links = (page: Page) => page.locator("#share-links");
  await expect(links(luis.page).getByRole("status")).toHaveText(unpaid);
  await expect(links(luis.page)).toContainText("You have no live share links.");

  await shareLink(lena.page);
  await expect(lena.page.getByText(copied, { exact: false })).toBeVisible();
  const [link] = await clipboard(lena.page);
  const stranger = await person(browser);
  await stranger.page.goto(link);
  await expect(stranger.page.locator(".shared-note-body")).toContainText("Words to share");

  // A link from before the rule, of an organization that hasn't paid.
  await firstPaid("org_a", 0);
  try {
    await stranger.page.reload();
    await expect(stranger.page.getByText("The organization this link comes from can't use public links yet. Ask the person who sent it to you.")).toBeVisible();
    await expect(stranger.page.locator(".shared-note-body")).toHaveCount(0);
    await openSettings(lena.page, "Share links");
    await expect(links(lena.page).getByRole("status")).toHaveText(`${unpaid} Until then the links below don't open. You can still revoke them.`);
    await expect(links(lena.page).locator(".pin-row")).toHaveCount(1);
    await answering(lena, [{ type: "confirm", text: /^Revoke the share link/ }], () => links(lena.page).getByRole("button", { name: "Revoke" }).click());
    await expect(links(lena.page)).toContainText("You have no live share links.");
  } finally {
    await firstPaid("org_a", 1700000000);
  }
  await stranger.page.reload();
  await expect(stranger.page.getByText("This encrypted link is invalid or expired.")).toBeVisible();
  for (const who of [lena, luis, stranger]) expect(who.unexpected).toEqual([]);
});
