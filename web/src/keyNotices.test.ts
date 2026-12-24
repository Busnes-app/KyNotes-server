import { describe, expect, it } from "vitest";
import { names } from "./brand";
import { otherStewards, queuedNotice, resetNotice, shareElsewhere, shareNotice, STEWARD_DEFERRED, STEWARD_DEFERRED_LOCKED, STEWARD_NO_KEY, STEWARD_SHARED, STEWARD_UNKEYED, stewardOf, UNRECOVERABLE, waitingNotice } from "./keyNotices";

const me = "usr_me";
const base = { held: true, recoverable: true, shared: false, deferred: false, stewards: ["anna"], locked: false };

describe("key waiting copy", () => {
  it("decides by this user's role in the member list, never by kind", () => {
    expect(stewardOf([{ userId: me, role: "owner" }], me)).toBe(true);
    expect(stewardOf([{ userId: "usr_o", role: "owner" }, { userId: me, role: "admin" }], me)).toBe(true);
    expect(stewardOf([{ userId: "usr_o", role: "owner" }, { userId: me, role: "editor" }], me)).toBe(false);
    expect(stewardOf(undefined, me)).toBeUndefined();
  });

  it("tells only a non-steward to wait for a team owner", () => {
    const text = (input: Partial<typeof base>) => { const notice = waitingNotice({ ...base, steward: false, ...input }); expect(notice.action).toBe("ask"); return notice.text; };
    expect(text({ locked: true })).toBe(`Waiting for anna to open ${names.notes}. Once they share this notebook's keys with you, it opens here by itself.`);
    expect(text({})).toBe(`Waiting for anna to open ${names.notes}. You can read this notebook; you can write again once they share its new key.`);
    expect(text({ stewards: ["anna", "ben", "cleo"] })).toMatch(/^Waiting for anna, ben or cleo to open/);
    expect(text({ stewards: [] })).toMatch(/^Waiting for a team owner to open/);
    expect(queuedNotice(false)).toMatch(/team owner/);
    for (const steward of [true, undefined]) {
      expect(waitingNotice({ ...base, steward }).text).not.toMatch(/team owner/);
      expect(queuedNotice(steward)).not.toMatch(/team owner/);
    }
  });

  it("points an owner (every personal notebook) at what this browser or account lacks", () => {
    expect(waitingNotice({ ...base, steward: true, held: false })).toEqual({ text: STEWARD_NO_KEY, action: "settings" });
    expect(waitingNotice({ ...base, steward: true, recoverable: false })).toEqual({ text: UNRECOVERABLE, action: "settings" });
    expect(waitingNotice({ ...base, steward: true })).toEqual({ text: STEWARD_UNKEYED });
    expect(waitingNotice({ ...base, steward: true, shared: true })).toEqual({ text: STEWARD_SHARED, action: "ask" });
    // The button beside it sets the key up: an owner who is alone is not sent to another owner.
    expect(waitingNotice({ ...base, steward: true, shared: true, deferred: true })).toEqual({ text: STEWARD_DEFERRED, action: "setup" });
    expect(waitingNotice({ ...base, steward: true, shared: true, deferred: true, locked: true })).toEqual({ text: STEWARD_DEFERRED_LOCKED, action: "setup" });
    expect(waitingNotice({ ...base, steward: true, shared: true, stewards: [] })).toEqual({ text: STEWARD_UNKEYED });
  });

  it("tells whoever can share the keys who waits for them", () => {
    const members = [{ userId: me, username: "me", role: "owner" }, { userId: "usr_a", username: "a\u202enna", role: "admin" }, { userId: "usr_b", username: "", role: "owner" }, { userId: "usr_c", username: "cleo", role: "editor" }] as const;
    expect(otherStewards(members, me)).toEqual(["a nna", "usr_b"]);
    expect(otherStewards(undefined, me)).toEqual([]);
    expect(shareNotice(["ben", "cleo"])).toBe("ben and cleo can't read this notebook yet. Share its keys with them.");
    expect(shareNotice([])).toBe("This notebook's keys are not set up or shared yet.");
    expect(shareElsewhere("Plans", ["ben"])).toBe("ben can't read “Plans” until you share its keys.");
  });
});

describe("resetNotice", () => {
  it("names the member whose reset most recently retired the key, and nothing without one", () => {
    const at = "2026-10-08T10:00:00Z";
    const later = "2026-10-08T12:00:00Z";
    const members = [
      { userId: `usr_${"a".repeat(26)}`, username: "ann" },
      { userId: `usr_${"b".repeat(26)}`, username: "bob", keyResetAt: at },
      { userId: `usr_${"c".repeat(26)}`, username: "cat", keyResetAt: later },
    ];
    const notice = resetNotice(members)!;
    expect(notice).toMatch(new RegExp(`^usr_${"c".repeat(26)} · cat reset their encryption key on .*retired this notebook.s key`));
    expect(notice).toContain(new Date(later).toLocaleString());
    expect(resetNotice(members.slice(0, 1))).toBeUndefined();
  });
});
