import { describe, expect, it } from "vitest";
import { names } from "./brand";
import { alsoWaiting, namelessLabel, personLabel, approvedWithout, awaitsKeys, compareLabel, compareNotice, newHolderQuestion, newTeamNotebook, NOTEBOOK_GONE, olderKeyNotice, otherStewards, passNotices, PEOPLE_CHANGED, queuedNotice, resetNotice, shareElsewhere, shareNotice, STEWARD_DEFERRED, STEWARD_DEFERRED_LOCKED, STEWARD_NO_KEY, STEWARD_SHARED, STEWARD_UNKEYED, stewardOf, unkeyed, UNRECOVERABLE, waitingNotice } from "./keyNotices";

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
    expect(text({ locked: true })).toBe(`Waiting for anna. They need to open this notebook in ${names.notes} and share it with you. Then it opens here by itself.`);
    expect(text({})).toBe(`Waiting for anna. They need to open this notebook in ${names.notes} and share its new key with you. You can read it meanwhile, and write again after that.`);
    expect(text({ stewards: ["anna", "ben", "cleo"] })).toMatch(/^Waiting for anna, ben or cleo\. One of them needs to open/);
    expect(text({ stewards: [] })).toMatch(/^Waiting for a team owner\. They need to open/);
    expect(queuedNotice(false)).toMatch(/team owner/);
    for (const steward of [true, undefined]) {
      expect(waitingNotice({ ...base, steward }).text).not.toMatch(/team owner/);
      expect(queuedNotice(steward)).not.toMatch(/team owner/);
    }
  });

  it("lists people by name, with the user ID only where two have the same one", () => {
    const people = [{ userId: "usr_a", username: "Anna" }, { userId: "usr_b", username: "ben" }, { userId: "usr_c", username: "anna" }, { userId: "usr_d", username: "" }];
    expect(people.map((person) => personLabel(person, people))).toEqual(["usr_a · Anna", "ben", "usr_c · anna", "usr_d"]);
  });

  it("adds the user ID to a name that only looks like another", () => {
    const list = (...names: string[]) => { const people = names.map((username, at) => ({ userId: `usr_${at}`, username })); return people.map((person) => personLabel(person, people)); };
    expect(list("anna", "\u0430nna")).toEqual(["anna", "usr_1 · \u0430nna"]); // Cyrillic a
    expect(list("anna", "\uff41nna")).toEqual(["usr_0 · anna", "usr_1 · \uff41nna"]); // full-width a
    expect(list("jos\u00e9", "jose\u0301")).toEqual(["usr_0 · jos\u00e9", "usr_1 · jose\u0301"]);
    expect(list("jos\u00e9", "ben", "li-2@example.org")).toEqual(["jos\u00e9", "ben", "li-2@example.org"]);
    expect(list("\u042e\u0440\u0438\u0439", "\u0410\u043d\u043d\u0430")).toEqual(["usr_0 · \u042e\u0440\u0438\u0439", "usr_1 · \u0410\u043d\u043d\u0430"]);
    expect(list("\u0391\u039d\u039d\u0391", "\u0410\u041d\u041d\u0410")).toEqual(["usr_0 · \u0391\u039d\u039d\u0391", "usr_1 · \u0410\u041d\u041d\u0410"]); // Greek and Cyrillic
    expect(list("ann\u0251", "Nguy\u1ec5n", "\u0141ukasz")).toEqual(["usr_0 · ann\u0251", "Nguy\u1ec5n", "\u0141ukasz"]); // Latin alpha
  });

  it("says what a notebook without a readable name waits for, never a code", () => {
    const input = { named: true, held: true, keyed: false, steward: false };
    expect(namelessLabel(input)).toBe("Waiting for access");
    expect(namelessLabel({ ...input, named: false })).toBe("Waiting for access");
    expect(namelessLabel({ ...input, named: false, keyed: true })).toBe("Unnamed notebook");
    // Nobody else has to do anything there, or it isn't known yet.
    for (const other of [{ held: false }, { keyed: true }, { steward: true }, { steward: undefined }]) expect(namelessLabel({ ...input, ...other })).toBe("Locked notebook");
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
    // About to be trusted with keys: the ID first, so nobody is let in under a colleague's name.
    const [anna, , cleo] = members.slice(1);
    expect(shareNotice([anna, cleo])).toBe("usr_a · a nna and usr_c · cleo can't read this notebook yet. Share its keys with them.");
    // No promise that an old browser or an owner brings the key: neither has to be true.
    expect(olderKeyNotice(3, ["anna", "ben"])).toBe(`3 item(s) in this notebook are sealed with an older key that this browser doesn't have, and are not shown. A browser you read them in before still shows them. If you never read them, ask anna or ben to open this notebook in ${names.notes}, or to show them to you.`);
    expect(olderKeyNotice(1, [])).toMatch(/A browser you read them in before still shows them\.$/);
    expect(newHolderQuestion(cleo, "“Plans”")).toBe("The server says usr_c · cleo now manages the notebook “Plans” and gives you its key. Is that right?\n\nIf you didn't expect it, choose Cancel and ask somebody in the notebook.");
    expect(shareNotice([])).toBe("This notebook's keys are not set up or shared yet.");
    expect(shareElsewhere("Plans", [cleo])).toBe("usr_c · cleo can't read “Plans” until you share its keys.");
    expect(waitingNotice({ ...base, steward: true, shared: true, deferred: true, people: [cleo] })).toEqual({ text: `${STEWARD_DEFERRED} The key also goes to usr_c · cleo.`, action: "setup" });
    expect(compareNotice([cleo])).toMatch(/^The encryption key of usr_c · cleo changed, is not verified or is new in this notebook\./);
    expect(newTeamNotebook([anna, cleo])).toBe("The keys of the new notebook go to everybody in this team: usr_a · a nna and usr_c · cleo. Create it?");
    expect(alsoWaiting([anna])).toBe("usr_a · a nna can't read this notebook until then either.");
    // Comparing shares nothing unless the button says so.
    expect([compareLabel(true, false), compareLabel(false, false)]).toEqual(["Compare fingerprints", "Compare fingerprints"]);
    expect(compareLabel(true, true)).toBe(`Compare fingerprints and share keys (confirm with ${names.account})`);
  });
});

describe("a wait for keys", () => {
  const open = { identity: true, shared: 1, steward: false as boolean | undefined, writable: false, rolledBack: false, gone: false };
  it("also starts before the first key, for everybody but the steward who has yet to set it up", () => {
    expect(awaitsKeys(open)).toBe(true);
    expect(awaitsKeys({ ...open, shared: 0 })).toBe(true);
    expect([true, undefined].map((steward) => awaitsKeys({ ...open, shared: 0, steward }))).toEqual([false, false]);
    expect(awaitsKeys({ ...open, steward: true })).toBe(true);
  });
  it("ends with the key and with the notebook, and never starts where none can arrive", () => {
    for (const end of [{ writable: true }, { gone: true }, { rolledBack: true }, { identity: false }]) expect(awaitsKeys({ ...open, ...end })).toBe(false);
    for (const steward of [true, false, undefined]) expect(waitingNotice({ ...base, steward, gone: true })).toEqual({ text: NOTEBOOK_GONE });
  });
});

describe("passNotices", () => {
  const ben = { userId: "usr_b", username: "ben", role: "editor" as const }, cleo = { ...ben, userId: "usr_c", username: "cleo" };
  const pass = { plan: { kind: "idle" as const }, waiting: [ben], deferred: true, minted: false, conflicts: [] };
  it("says that nothing was shared only after a click to share that shared nothing", () => {
    expect(passNotices(pass, [], true, true)).toEqual([PEOPLE_CHANGED]);
    expect(passNotices(pass, [], true, false)).toEqual([]);
    expect(passNotices({ ...pass, minted: true }, [], true, true)).toEqual([]);
    expect(passNotices({ ...pass, waiting: [ben, cleo] }, [ben], true, true)).toEqual([compareNotice([ben]), alsoWaiting([cleo])]);
  });
});

describe("after an approval", () => {
  const cleo = { userId: "usr_c", username: "cleo" };
  it("names every notebook the person can't read yet, once, and what to do", () => {
    expect(approvedWithout(cleo, ["Plans"], false)).toBe("usr_c · cleo is approved, but can't read “Plans” yet. Open it: its keys are shared there, or the page says what is missing.");
    expect(approvedWithout(cleo, ["Plans", "Budget"], false, "offline")).toBe("usr_c · cleo is approved, but can't read “Plans” and “Budget” yet (offline). Open each of them: its keys are shared there, or the page says what is missing.");
  });
  it("says that there is no key to give one to, instead of naming notebooks to open", () => {
    const keyless = "usr_c · cleo is approved, but has no encryption key yet. Once they have set it up, open the team's notebooks to share the keys.";
    expect(approvedWithout(cleo, [], true)).toBe(keyless);
    expect(approvedWithout(cleo, ["Plans"], true, "offline")).toBe(keyless);
    expect(approvedWithout(cleo, [], false)).toBeUndefined();
  });
  it("always says when the list of notebooks couldn't be read, whatever else there is to say", () => {
    const reload = "This browser couldn't read the team's list of notebooks (offline), so some may be missing here. Reload the page and open the team's notebooks to share their keys.";
    expect(approvedWithout(cleo, [], false, "", "offline")).toBe(`usr_c · cleo is approved. ${reload}`);
    for (const [notebooks, keyless] of [[["Plans"], false], [[], true]] as const)
      expect(approvedWithout(cleo, notebooks, keyless, "", "offline")).toBe(`${approvedWithout(cleo, notebooks, keyless)} ${reload}`);
  });
});

describe("a new notebook without a key", () => {
  const anna = { userId: "usr_a", username: "anna", role: "editor" } as const, ben = { userId: "usr_b", username: "ben", role: "editor" } as const;
  const pass = { plan: { kind: "idle" } as const, members: [anna, ben], waiting: [anna, ben], deferred: true };
  it("is told apart: somebody joined, or somebody must upgrade first", () => {
    expect(unkeyed(pass, new Set(["usr_a"]))).toEqual({ why: expect.stringContaining("changed meanwhile"), joined: true });
    expect(unkeyed(pass, new Set(["usr_a", "usr_b"]))).toEqual({});
    expect(unkeyed({ ...pass, deferred: false }, new Set(["usr_a"]))).toEqual({}); // it stopped for another reason
    const old = unkeyed({ ...pass, plan: { kind: "pq-upgrade", members: ["usr_b"] }, waiting: [], deferred: false }, new Set(["usr_a", "usr_b"]));
    expect(old.why).toBe("The notebook was not created: usr_b · ben must upgrade encryption in Settings → Account first.");
    expect(old.joined).toBeUndefined();
  });
  it("asks again with the new names", () => {
    expect(newTeamNotebook([anna, ben], true)).toBe(`Nothing was created: the people in this team changed meanwhile. ${newTeamNotebook([anna, ben])}`);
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
    expect(notice).toMatch(new RegExp(`^cat reset their encryption key on .*retired this notebook.s key`));
    expect(notice).toContain(new Date(later).toLocaleString());
    expect(resetNotice(members.slice(0, 1))).toBeUndefined();
  });
});
