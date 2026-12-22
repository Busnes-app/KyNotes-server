import { expect, test, type Page } from "@playwright/test";
import { ensureSetup, OWNER, person, signIn, withDialog, openNotebooks } from "./people";

const NOTEBOOK = "Inline image E2E";
const TITLE = "Pictured page";
// A 1x1 PNG.
const PNG = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=", "base64");

const objectSave = (page: Page) => page.waitForResponse((response) => response.request().method() === "PUT" && /\/api\/v1\/objects\/obj_/.test(response.url()) && response.ok());
const loaded = (page: Page) => page.locator(".bn-editor img").evaluateAll((images) => images.map((image) => (image as HTMLImageElement).naturalWidth > 0));

test("an inline image shows once the page's attachment list arrives, however late", async ({ browser }) => {
  const owner = await person(browser);
  try {
    await ensureSetup(browser);
    await signIn(owner.page, OWNER.username, OWNER.password);
    const { page } = owner;
    await openNotebooks(page);
    await withDialog(owner, { type: "prompt", text: "Notebook name", answer: NOTEBOOK }, () => page.getByRole("button", { name: "＋ New notebook" }).click());
    await expect(page.locator(".workspace-title")).toHaveText(NOTEBOOK);
    await expect(page.locator(".note-list")).toHaveAttribute("aria-busy", "false");
    const created = objectSave(page);
    await page.getByRole("button", { name: "New page" }).click();
    const cid = /#\/([^/?]+)/.exec(page.url())?.[1];
    await created;
    const titled = objectSave(page);
    await page.locator(".title-input").fill(TITLE);
    await titled;
    await page.getByRole("button", { name: "Add text" }).click();
    await page.locator(".bn-editor").first().click();
    const pictured = objectSave(page);
    await page.keyboard.type("/image");
    await page.keyboard.press("Enter");
    const chooser = page.waitForEvent("filechooser");
    await page.locator('[data-test="upload-input"]').click();
    await (await chooser).setFiles({ name: "pixel.png", mimeType: "image/png", buffer: PNG });
    await pictured;
    await expect.poll(() => loaded(page)).toEqual([true]);

    // Reopened with the attachment list held back, the editor asks for the image URL first.
    let release!: () => void;
    const held = new Promise<void>((resolve) => { release = resolve; });
    let asked = false;
    await page.route("**/api/v1/objects/obj_*/attachments", async (route) => {
      if (route.request().method() !== "GET") return route.continue();
      asked = true;
      await held;
      await route.continue();
    });
    await page.goto("about:blank");
    await page.goto(`/#/${cid ?? ""}`);
    await page.locator(".note-row", { hasText: TITLE }).first().click();
    await expect(page.locator(".bn-editor img")).toHaveCount(1);
    await expect.poll(() => asked).toBe(true);
    await page.waitForTimeout(500);
    release();
    await expect(page.locator(".page-panel-count").last()).toHaveText("1");
    await expect.poll(() => loaded(page), { timeout: 10_000 }).toEqual([true]);
  } finally {
    await owner.page.context().close();
  }
});
