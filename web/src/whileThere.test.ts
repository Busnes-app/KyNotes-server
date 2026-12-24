import { afterEach, describe, expect, it, vi } from "vitest";
import { clearFloors, floorOf } from "./floors";
import { observeContainer } from "./observe";
import { PageGoneError, whileThere } from "./whileThere";

describe("a page that is gone", () => {
  afterEach(clearFloors);

  it("asks and keeps nothing more, with a check at each call", async () => {
    let gone = false;
    const save = vi.fn(async (id: string) => id);
    const store = whileThere({ save }, () => gone);
    expect(await store.save("a")).toBe("a");
    gone = true;
    await expect(store.save("b")).rejects.toThrow(PageGoneError);
    expect(save).toHaveBeenCalledOnce();
  });

  it("raises no floor for a notebook list that arrives after the sign-out", async () => {
    let gone = false;
    const id = `cnt_${"a".repeat(26)}`;
    const save = vi.fn(async () => true);
    const sink = whileThere({ load: async () => ({ mark: 2, digests: {} }), save }, () => gone);
    gone = true;
    await expect(observeContainer(sink, { id, keyGeneration: 3 })).rejects.toThrow(PageGoneError);
    expect(floorOf(id)).toBeUndefined();
    expect(save).not.toHaveBeenCalled();
    gone = false;
    await observeContainer(sink, { id, keyGeneration: 2 });
    expect(floorOf(id)).toMatchObject({ generation: 2 });
  });
});
