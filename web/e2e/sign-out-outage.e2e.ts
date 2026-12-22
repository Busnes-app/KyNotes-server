import { expect, test } from "@playwright/test";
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
