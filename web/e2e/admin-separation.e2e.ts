import { expect, test } from "@playwright/test";
import { ADMIN, CHOOSE_PASSWORD, OWNER, UNNAMED_TEAM, addToTeam, adminConsole, adminSection, approve, createTeamFor, createUser, nameTeam, person, shoot, signIn, signInAndChoose, withDialog, type Person, openNotebooks } from "./people";

const TEMPORARY = "temporary sep battery staple";
const ALICE_OWN = "alice own sep battery staple";
const OPS_OWN = "ops own sep battery staple";
const TEAM = "Separated Team E2E";
const ALICE_NOTEBOOK = "Alice First Notebook";
/** Read-only for want of keys, whoever it is that can help (src/keyNotices.ts). */
const WAITING = /^(Waiting for .+\. (They need|One of them needs) to open this notebook in KyNotes |This notebook is read-only until )/;
// Copied from components/AdminConsole.tsx: a changed string fails the run.
const ADMIN_ACCOUNT_NOTE = "This is an administrator account. It manages KyNotes and cannot open notes. Sign in with your everyday account to write.";

const apiStatus = (who: Person, path: string) => who.page.evaluate(async (p) => {
  const response = await fetch(p);
  return { status: response.status, code: ((await response.json().catch(() => ({}))) as { error?: { code?: string } }).error?.code };
}, path);
/** Rows in this browser's keys vault (saved sign-ins and identities); 0 when it was never created. */
const vaultRows = (who: Person) => who.page.evaluate(() => new Promise<number>((resolve) => {
  const open = indexedDB.open("kynotes-web");
  open.onupgradeneeded = () => open.transaction!.abort();
  open.onerror = () => resolve(0);
  open.onsuccess = () => {
    const db = open.result;
    if (!db.objectStoreNames.contains("keys")) { db.close(); resolve(0); return; }
    const count = db.transaction("keys").objectStore("keys").count();
    count.onsuccess = () => { db.close(); resolve(count.result); };
  };
}));

test("administrator and everyday accounts stay apart", async ({ browser }) => {
  const admin = await person(browser);
  const owner = await person(browser);
  const alice = await person(browser);
  const ops = await person(browser);
  try {
    // 1. The administrator console: no workspace, no notes, nothing kept in the browser.
    await adminConsole(admin.page);
    await adminSection(admin.page, "Server");
    await expect(admin.page.getByText(ADMIN_ACCOUNT_NOTE)).toBeVisible();
    // Office networks: a too-broad range is refused with the server's reason, a real one is stored canonically.
    const office = admin.page.getByRole("region", { name: "Office networks" });
    const networks = office.getByLabel("Networks that skip the per-address limit, one per line");
    await expect(networks).toBeEnabled();
    await networks.fill("10.0.0.0/8");
    await office.getByRole("button", { name: "Save networks" }).click();
    await expect(office.getByRole("alert")).toContainText("too broad");
    await expect(networks).toHaveValue("10.0.0.0/8");
    await networks.fill("203.0.113.9/24");
    await office.getByRole("button", { name: "Save networks" }).click();
    await expect(office.getByRole("status")).toContainText("Saved");
    await expect(networks).toHaveValue("203.0.113.0/24");
    // The administrator's gear offers its own two sections, none of the workspace's.
    await admin.page.getByRole("button", { name: "Settings", exact: true }).click();
    await expect(admin.page.getByRole("menuitem")).toHaveText(["Account", "Appearance"]);
    await admin.page.keyboard.press("Escape");
    expect(await apiStatus(admin, "/api/v1/containers")).toEqual({ status: 403, code: "admin_account" });
    expect(await vaultRows(admin)).toBe(0);
    await shoot("admin-separation", admin.page, "console", "admin", admin.page.getByRole("heading", { level: 1, name: "Server" }));

    // 2. The everyday owner from setup reaches notes and no administration.
    await signIn(owner.page, OWNER.username, OWNER.password);
    expect(await apiStatus(owner, "/api/v1/admin/users")).toEqual({ status: 403, code: "forbidden" });
    await expect(owner.page.getByRole("button", { name: "Admin" })).toHaveCount(0);

    // 3. Accounts an administrator creates change their password before anything else, even after a reload.
    await createUser(admin, "sep-alice", TEMPORARY);
    await createUser(admin, "sep-ops", TEMPORARY, "Administrator");
    await alice.page.goto("/");
    await alice.page.getByLabel("Username").fill("sep-alice");
    await alice.page.getByLabel("Password", { exact: true }).fill(TEMPORARY);
    await alice.page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(alice.page.getByText(CHOOSE_PASSWORD)).toBeVisible();
    expect(await apiStatus(alice, "/api/v1/containers")).toEqual({ status: 409, code: "password_change_required" });
    await shoot("admin-separation", alice.page, "choose-password", "everyday", alice.page.getByText(CHOOSE_PASSWORD));
    await alice.page.reload();
    // The identity is created under the new password before the workspace opens: hold its upload to prove the wait.
    let release = () => {};
    const held = new Promise<void>((resolve) => { release = resolve; });
    let uploads = 0;
    await alice.page.route("**/api/v1/me/identity", async (route) => {
      if (route.request().method() === "PUT") { uploads += 1; await held; }
      await route.continue();
    });
    await alice.page.getByLabel("Current password").fill(TEMPORARY);
    await alice.page.getByLabel("New password", { exact: true }).fill(ALICE_OWN);
    await alice.page.getByLabel("Confirm new password").fill(ALICE_OWN);
    await alice.page.getByRole("button", { name: "Change password" }).click();
    await expect.poll(() => uploads, { timeout: 30_000 }).toBe(1);
    await expect(alice.page.getByText(CHOOSE_PASSWORD)).toBeVisible();
    release();
    await expect(alice.page.getByText(CHOOSE_PASSWORD)).toHaveCount(0);
    await expect(alice.page.getByRole("button", { name: "Settings", exact: true })).toBeVisible();
    expect((await apiStatus(alice, "/api/v1/containers")).status).toBe(200);
    expect((await apiStatus(alice, "/api/v1/me/identity")).status).toBe(200);
    // Without a reload, the workspace holds the identity it was handed: a new notebook is keyed.
    await openNotebooks(alice.page);
    await withDialog(alice, { type: "prompt", text: "Notebook name", answer: ALICE_NOTEBOOK }, () => alice.page.getByRole("button", { name: "＋ New notebook" }).click());
    await expect(alice.page.locator(".workspace-title")).toHaveText(ALICE_NOTEBOOK);

    // 4. A team for the everyday owner: the owner names it, and approves the person the administrator added.
    const teamID = await createTeamFor(admin, OWNER.username);
    await addToTeam(admin, "sep-alice", teamID);
    await nameTeam(owner, teamID, TEAM);
    await expect(owner.page.getByText(UNNAMED_TEAM)).toHaveCount(0);
    await expect(owner.page.locator(".member-row", { hasText: "sep-alice" })).toContainText("awaiting approval");
    await alice.page.goto("about:blank"); // a fresh load lists the team she was just added to
    await alice.page.goto(`/#/${teamID}`);
    await expect(alice.page.getByText(WAITING)).toBeVisible();
    await shoot("admin-separation", owner.page, "approve", "owner", owner.page.locator(".conflict-banner", { hasText: "sep-alice" }));
    await approve(owner, "sep-alice");
    await expect(owner.page.locator(".member-row", { hasText: "sep-alice" })).toContainText("has key");
    await alice.page.reload();
    await expect(alice.page.locator(".workspace-title")).toHaveText(TEAM);
    await expect(alice.page.getByText(WAITING)).toHaveCount(0);

    // 5. The administrator sees the team's owner and count, never its name.
    await admin.page.reload();
    await expect(admin.page.locator(".admin-teams li", { hasText: teamID })).toContainText(`owner ${OWNER.username}`);
    await expect(admin.page.locator(".admin-teams li", { hasText: teamID })).toContainText("named");
    await expect(admin.page.getByText(TEAM)).toHaveCount(0);

    // 6. A second administrator account also changes its temporary password first, then gets the console.
    await signInAndChoose(ops.page, "sep-ops", TEMPORARY, OPS_OWN);
    await expect(ops.page.getByRole("navigation", { name: "Administration sections" })).toBeVisible();
    expect(await vaultRows(ops)).toBe(0);
    expect(ADMIN.username).not.toBe(OWNER.username);
  } finally {
    for (const who of [admin, owner, alice, ops]) expect(who.unexpected).toEqual([]);
  }
});
