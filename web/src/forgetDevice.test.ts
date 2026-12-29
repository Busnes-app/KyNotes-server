import "fake-indexeddb/auto";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { generateIdentity } from "./teamKeys";
import { askForgetDevice, HOSTED_FORGET_DEVICE } from "./forgetDevice";
import { clearAllDeviceKeys, markFromKeyring, openVault, queueSave, storeIdentityKey } from "./storage";

const me = `usr_${"b".repeat(26)}`, fromKeyring = { ended: () => false };
const held = () => ({ ...generateIdentity(), deviceId: `dev_${"c".repeat(26)}` });
/** A key a sign-in brought. */
const arrive = async () => { const mine = held(); await storeIdentityKey("me", me, mine, null, fromKeyring); await markFromKeyring("me", me, mine.publicKey, fromKeyring); };
const question = vi.fn((_: string) => true), warning = vi.fn(async () => false);
const ask = () => askForgetDevice("me", me, question, warning);

beforeEach(async () => { vi.stubGlobal("isSecureContext", true); await clearAllDeviceKeys(); await openVault("me"); });
afterEach(() => { vi.unstubAllGlobals(); question.mockClear(); warning.mockClear(); });

it("promises the key back when the next sign-in brings it, also while an edit waits for it", async () => {
  await arrive();
  expect(await ask()).toBe(true);
  await queueSave({ id: "obj_1", owner: me, containerID: "cnt_1", version: 1, payload: new Uint8Array([1]), updatedAt: "2026-12-25T00:00:00Z", keyGeneration: 1 });
  expect(await ask()).toBe(true);
  expect(question.mock.calls).toEqual([[HOSTED_FORGET_DEVICE], [HOSTED_FORGET_DEVICE]]);
  expect(warning).not.toHaveBeenCalled();
});

it.each([
  ["another key of theirs is here under an earlier username", async () => {
    await openVault("me-before");
    await storeIdentityKey("me-before", me, held());
    await arrive();
  }],
  ["the key isn't known to come from the server", async () => { await storeIdentityKey("me", me, held()); }],
  ["the storage can't be read", async () => {
    await arrive();
    vi.stubGlobal("indexedDB", { open: () => { throw new Error("blocked"); } });
  }],
])("warns instead when %s", async (_, given) => {
  await given();
  expect(await ask()).toBe(false);
  expect(warning).toHaveBeenCalledOnce();
  expect(question).not.toHaveBeenCalled();
});
