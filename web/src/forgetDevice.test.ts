import "fake-indexeddb/auto";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { generateIdentity } from "./teamKeys";
import { askForgetDevice, HOSTED_FORGET_DEVICE } from "./forgetDevice";
import { clearAllDeviceKeys, openVault, queueSave, storeIdentityKey } from "./storage";

const me = `usr_${"b".repeat(26)}`, fromKeyring = { ended: () => false };
const held = () => ({ ...generateIdentity(), deviceId: `dev_${"c".repeat(26)}` });
const question = vi.fn((_: string) => true), warning = vi.fn(async () => false);
const ask = () => askForgetDevice("me", me, question, warning);

beforeEach(async () => { vi.stubGlobal("isSecureContext", true); await clearAllDeviceKeys(); await openVault("me"); });
afterEach(() => { vi.unstubAllGlobals(); question.mockClear(); warning.mockClear(); });

it("promises the key back when the next sign-in brings it, also while an edit waits for it", async () => {
  await storeIdentityKey("me", me, held(), null, fromKeyring);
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
    await storeIdentityKey("me", me, held(), null, fromKeyring);
  }],
  ["the key isn't known to come from the server", async () => { await storeIdentityKey("me", me, held()); }],
  ["the storage can't be read", async () => {
    await storeIdentityKey("me", me, held(), null, fromKeyring);
    vi.stubGlobal("indexedDB", { open: () => { throw new Error("blocked"); } });
  }],
])("warns instead when %s", async (_, given) => {
  await given();
  expect(await ask()).toBe(false);
  expect(warning).toHaveBeenCalledOnce();
  expect(question).not.toHaveBeenCalled();
});
