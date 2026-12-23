import { expect, test, type Page } from "@playwright/test";
import { ensureSetup, openNotebooks, OWNER, person, saved, signIn, withDialog } from "./people";

const NOTEBOOK = "Attachment retry E2E";
/** One timer pass of resumeUploads (every 15 s) and a margin. */
const PASS = 17_000;

const file = (name: string) => ({ name, mimeType: "text/plain", buffer: Buffer.from(`contents of ${name}`) });
/** The server's own cancel, as its expiry would end the upload. */
const endUpload = (page: Page, id: string) => page.evaluate(async (upload) => {
  const token = /(?:^|; )csrf_token=([^;]*)/.exec(document.cookie)![1];
  return (await fetch(`/api/v1/uploads/${upload}`, { method: "DELETE", headers: { "X-CSRF-Token": decodeURIComponent(token) } })).status;
}, id);
const kept = (page: Page) => page.evaluate(() => new Promise<number>((resolve, reject) => {
  const open = indexedDB.open("kynotes-web");
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const count = open.result.transaction("uploads").objectStore("uploads").count();
    count.onsuccess = () => { open.result.close(); resolve(count.result); };
  };
}));

test("an upload the server ended goes up anew, a refused one waits for Retry, and a cancelled one stays away", async ({ browser }) => {
  const owner = await person(browser);
  const { page } = owner;
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    await openNotebooks(page);
    await withDialog(owner, { type: "prompt", text: "Notebook name", answer: NOTEBOOK }, () => page.getByRole("button", { name: "＋ New notebook" }).click());
    await expect(page.locator(".workspace-title")).toHaveText(NOTEBOOK);
    await page.getByRole("button", { name: "New page" }).click();
    await page.locator(".title-input").fill("Files");
    await saved(page);
    const panel = page.locator(".attachments");
    if (!(await panel.evaluate((element) => (element as HTMLDetailsElement).open))) await panel.locator("summary").click();
    const picker = page.locator(".attachment-picker input");
    let started = 0;
    page.on("request", (request) => { if (request.method() === "POST" && /\/containers\/[^/]+\/uploads$/.test(request.url())) started += 1; });

    // The upload ends on the server before its first chunk arrives: the kept ciphertext goes up as a new one.
    let ended = "";
    await page.route("**/api/v1/uploads/*", async (route) => {
      if (route.request().method() === "PATCH" && !ended) {
        ended = route.request().url().split("/").pop()!;
        expect(await endUpload(page, ended)).toBe(204);
      }
      await route.continue();
    });
    const refusedChunk = page.waitForResponse((response) => response.request().method() === "PATCH");
    await picker.setInputFiles(file("ended.txt"));
    expect((await refusedChunk).status()).toBe(410);
    await expect(panel.locator(".attachment-row")).toHaveCount(1);
    await expect(panel.locator(".upload-row")).toHaveCount(0);
    expect(started).toBe(2);
    expect(await kept(page)).toBe(0);
    await page.unroute("**/api/v1/uploads/*");

    // Refused for good: says so, isn't sent again by the timer, and Retry starts over.
    let refusals = 0;
    await page.route("**/api/v1/uploads/*/finalize", async (route) => {
      refusals += 1;
      await endUpload(page, route.request().url().split("/").at(-2)!);
      await route.fulfill({ status: 413, contentType: "application/json", body: JSON.stringify({ error: { code: "quota_exceeded", message: "quota exceeded" } }) });
    });
    await picker.setInputFiles(file("refused.txt"));
    const row = panel.locator(".upload-row");
    await expect(row).toContainText("refused.txt · not uploaded");
    await page.waitForTimeout(PASS);
    expect([started, refusals]).toEqual([3, 1]);
    await expect(row).toContainText("refused.txt · not uploaded");
    await expect(page.getByText(/waiting to (resume|retry)/)).toHaveCount(0);
    await row.getByRole("button", { name: "Retry" }).click();
    await expect(page.getByText("Attachment not uploaded: refused.txt. There is not enough storage left.")).toBeVisible();
    expect([started, refusals]).toEqual([4, 2]);
    await page.unroute("**/api/v1/uploads/*/finalize");
    await row.getByRole("button", { name: "Retry" }).click();
    await expect(page.getByText("Attachment uploaded: refused.txt")).toBeVisible();
    await expect(row).toHaveCount(0);
    expect(started).toBe(5);
    expect(await kept(page)).toBe(0);

    // Cancelled while its chunk is on the way, or stored but not answered yet: it doesn't come back.
    for (const [name, stored] of [["unsent.txt", false], ["stored.txt", true]] as const) {
      let release!: () => void;
      const held = new Promise<void>((resolve) => { release = resolve; });
      await page.route("**/api/v1/uploads/*", async (route) => {
        if (route.request().method() !== "PATCH") return route.continue();
        const response = stored ? await route.fetch() : undefined;
        await held;
        await (response ? route.fulfill({ response }) : route.continue());
      });
      const answered = page.waitForResponse((response) => response.request().method() === "PATCH");
      await picker.setInputFiles(file(name));
      await row.getByRole("button", { name: "Cancel" }).click();
      await expect(row).toHaveCount(0);
      release();
      expect((await answered).status()).toBe(stored ? 200 : 410);
      await expect(picker).toBeEnabled();
      await page.unroute("**/api/v1/uploads/*");
    }
    await page.waitForTimeout(PASS);
    expect(started).toBe(7);
    expect(await kept(page)).toBe(0);
    await expect(row).toHaveCount(0);

    // A second tab finishes what this one is sending, or waits to send again: the row here goes too.
    const other = await page.context().newPage();
    let release!: () => void;
    const held = new Promise<void>((resolve) => { release = resolve; });
    let sent = "";
    await page.route("**/api/v1/uploads/*", async (route) => {
      if (route.request().method() === "PATCH") {
        sent = route.request().url().split("/").pop()!;
        await held;
      }
      await route.continue();
    });
    await picker.setInputFiles(file("replaced.txt"));
    await expect.poll(() => sent).not.toBe("");
    expect(await endUpload(page, sent)).toBe(204);
    await other.goto("/");
    await expect.poll(() => kept(page)).toBe(0);
    await expect(row).toHaveCount(1);
    release();
    await expect(row).toHaveCount(0, { timeout: 3_000 });
    await expect(picker).toBeEnabled();
    await page.unroute("**/api/v1/uploads/*");
    await other.goto("about:blank");

    await page.route("**/api/v1/uploads/*", (route) => route.request().method() === "PATCH" ? route.fulfill({ status: 503 }) : route.continue());
    await picker.setInputFiles(file("elsewhere.txt"));
    await expect(row).toContainText("elsewhere.txt");
    await expect(row.getByRole("button", { name: "Retry" })).toBeVisible();
    await other.goto("/");
    await expect.poll(() => kept(page)).toBe(0);
    await expect(row).toHaveCount(0, { timeout: PASS });
    await page.unroute("**/api/v1/uploads/*");
    await other.close();

    await page.reload();
    await page.locator(".note-row", { hasText: "Files" }).first().click();
    await expect(page.locator(".attachment-row strong")).toHaveText(["ended.txt", "refused.txt", "replaced.txt", "elsewhere.txt"]);
    expect(owner.unexpected).toEqual([]);
  } finally {
    await page.context().close();
  }
});
