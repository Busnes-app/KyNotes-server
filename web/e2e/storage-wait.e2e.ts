import { expect, test, type Route } from "@playwright/test";
import { ensureSetup, openNotebooks, OWNER, person, saved, signIn, withDialog } from "./people";

/** The server's answer while it can't say yet whether the organization has room (writeQuota). */
const wait = (route: Route) => route.fulfill({ status: 503, headers: { "Retry-After": "5" }, contentType: "application/json",
  body: JSON.stringify({ error: { code: "unavailable", message: "Your organization's storage limit can't be checked right now. Try again shortly." } }) });

test("an edit and an attachment made while the storage limit can't be checked go up by themselves", async ({ browser }) => {
  const owner = await person(browser);
  const { page } = owner;
  try {
    await ensureSetup(browser);
    await signIn(page, OWNER.username, OWNER.password);
    await openNotebooks(page);
    await withDialog(owner, { type: "prompt", text: "Notebook name", answer: "Storage wait E2E" }, () => page.getByRole("button", { name: "＋ New notebook" }).click());
    await expect(page.locator(".workspace-title")).toHaveText("Storage wait E2E");
    await page.getByRole("button", { name: "New page" }).click();
    await page.locator(".title-input").fill("Before");
    await saved(page);

    let refused = 0;
    await page.route("**/api/v1/objects/obj_*", async (route) => {
      if (route.request().method() !== "PUT") return route.fallback();
      refused += 1;
      await wait(route);
    });
    await page.locator(".title-input").fill("While it can't be checked");
    await expect(page.locator(".toast.error")).toContainText("Saved locally");
    await expect(page.getByText(/storage is full|not enough storage/i)).toHaveCount(0);
    const tried = refused;
    await expect.poll(() => refused, { timeout: 20_000 }).toBeGreaterThan(tried); // the timer keeps asking
    await page.unroute("**/api/v1/objects/obj_*");
    await expect(page.locator(".save-state .ky-status")).toHaveText("Saved to server", { timeout: 20_000 }); // nobody touched the page
    await page.reload();
    await expect(page.locator(".title-input")).toHaveValue("While it can't be checked");

    const panel = page.locator(".attachments");
    if (!(await panel.evaluate((element) => (element as HTMLDetailsElement).open))) await panel.locator("summary").click();
    let held = 0;
    await page.route("**/api/v1/uploads/*/finalize", async (route) => { held += 1; await wait(route); });
    await page.locator(".attachment-picker input").setInputFiles({ name: "held.txt", mimeType: "text/plain", buffer: Buffer.from("held") });
    await expect.poll(() => held).toBeGreaterThan(0);
    await expect(panel.locator(".upload-row")).toContainText("held.txt");
    await expect(page.getByText(/not enough storage/i)).toHaveCount(0);
    await page.unroute("**/api/v1/uploads/*/finalize");
    await expect(page.getByText("Attachment uploaded: held.txt")).toBeVisible({ timeout: 20_000 });
    await expect(panel.locator(".upload-row")).toHaveCount(0);
    await page.reload();
    await expect(panel.locator(".attachment-row")).toHaveCount(1);
  } finally {
    await page.context().close();
  }
});
