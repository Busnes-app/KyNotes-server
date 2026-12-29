import { describe, expect, it } from "vitest";
import { loadGate, passEach, passDue, passForJoined, passLane, type Expected } from "./loadGate";

describe("background key passes", () => {
  it("run one at a time: a look is dropped meanwhile, the newest refresh waits, and a failure blocks nothing", async () => {
    const lane = passLane();
    const ran: string[] = [];
    const ends: Array<(ok: boolean) => void> = [];
    const run = (name: string) => () => { ran.push(name); return new Promise<void>((resolve, reject) => { ends.push((ok) => ok ? resolve() : reject(new Error("offline"))); }); };
    const settled = () => new Promise((resolve) => setTimeout(resolve));
    lane.look(run("first"));
    lane.look(run("dropped"));
    lane.refresh(run("older"));
    lane.refresh(run("newest"));
    expect(ran).toEqual(["first"]);
    ends[0](false);
    await settled();
    expect(ran).toEqual(["first", "newest"]);
    ends[1](true);
    await settled();
    lane.look(run("next"));
    expect(ran).toEqual(["first", "newest", "next"]);
  });

  it("follow a return to the tab soon while somebody waits, and otherwise only after a longer pause", () => {
    expect([passDue(16_000, true), passDue(14_000, true)]).toEqual([true, false]);
    expect([passDue(16_000, false), passDue(90_000, false), passDue(6 * 60_000, false)]).toEqual([false, false, true]);
  });
});

describe("invited people", () => {
  it("are looked for until a key pass has worked for them, also in an invitation sent meanwhile", async () => {
    const expecting: Expected = new Map([["n", { until: 1, people: new Set(["ben", "cleo"]) }]]);
    const passes: string[] = [];
    await passForJoined(expecting, "n", ["anna"], async () => { passes.push("nobody"); });
    await passForJoined(expecting, "n", ["ben"], async () => { passes.push("fails"); throw new Error("offline"); });
    expect([...expecting.get("n")!.people]).toEqual(["ben", "cleo"]);
    await passForJoined(expecting, "n", ["ben"], async () => { passes.push("works"); expecting.set("n", { until: 2, people: new Set([...expecting.get("n")!.people, "dora"]) }); });
    expect([...expecting.get("n")!.people]).toEqual(["cleo", "dora"]);
    await passForJoined(expecting, "n", ["ben", "cleo", "dora"], async () => { passes.push("works"); });
    expect(expecting.size).toBe(0);
    expect(passes).toEqual(["fails", "works", "works"]);
  });
});

describe("loadGate", () => {
  it("lets only the newest load finish, even for the same notebook", () => {
    const gate = loadGate();
    const first = gate.begin();
    expect(first.superseded()).toBe(false);
    const second = gate.begin();
    expect(first.superseded()).toBe(true);
    expect(second.superseded()).toBe(false);
  });

  it("marks whether a load began since, without superseding the one in flight", () => {
    const gate = loadGate();
    const inFlight = gate.begin();
    const opened = gate.mark();
    expect(opened()).toBe(false);
    expect(inFlight.superseded()).toBe(false);
    gate.begin();
    expect(opened()).toBe(true);
  });

  it("keeps gates apart", () => {
    const a = loadGate(), b = loadGate();
    const ticket = a.begin();
    b.begin();
    expect(ticket.superseded()).toBe(false);
  });
});

describe("loadGate listed", () => {
  it("tells a list fetched before that it may lack a new notebook, and supersedes no load", () => {
    const gate = loadGate(), ticket = gate.begin(), before = gate.mark();
    expect(before()).toBe(false);
    gate.listed();
    expect(before()).toBe(true);
    expect(gate.mark()()).toBe(false);
    expect(ticket.superseded()).toBe(false);
  });
});

describe("passEach", () => {
  it("runs one after the other and names those whose pass says something is missing", async () => {
    const ran: string[] = [];
    const outcome = await passEach(["a", "b", "c"], async (id) => { ran.push(id); await Promise.resolve(); ran.push(`${id} done`); return id !== "b"; });
    expect(outcome).toEqual({ left: ["a", "c"] });
    expect(ran).toEqual(["a", "a done", "b", "b done", "c", "c done"]);
  });

  it("stops at the first failure, and counts that one and those after it as missing", async () => {
    const error = new Error("offline"), ran: string[] = [];
    const outcome = await passEach(["a", "b", "c"], async (id) => { ran.push(id); if (id === "b") throw error; return false; });
    expect(outcome).toEqual({ left: ["b", "c"], error });
    expect(ran).toEqual(["a", "b"]);
  });

  it("asks no further once the person said no, and counts that one and those after it as missing", async () => {
    const ran: string[] = [];
    const outcome = await passEach(["a", "b", "c"], async (id) => { ran.push(id); return id === "b" && "stop"; });
    expect(outcome).toEqual({ left: ["b", "c"] });
    expect(ran).toEqual(["a", "b"]);
  });
});

describe("main.tsx load wiring", () => {
  it("decides superseded loads by ticket, never by notebook ID", () => {
    const main = import.meta.glob<string>("./main.tsx", { query: "?raw", import: "default", eager: true })["./main.tsx"];
    expect(main).toMatch(/loads\.begin\(\)/);
    // A notebook opened while the list loaded discards that list and its automatic pick.
    expect(main).toMatch(/const opened = loads\.mark\(\);[\s\S]*?if \(opened\(\)\) return await loadContainers\(false\);\n\s+setNotebookNames\(nextNames\);/);
    // A notebook that joins the list while one loads, finished or kept without its key, isn't dropped by it.
    expect(main.match(/loads\.listed\(\);\n\s+setItems\(/g)).toHaveLength(2);
    // The key pass of a superseded load opens no fingerprint prompt and sets no error.
    expect(main).toMatch(/syncKeys\(container, false, superseded, false, only, \(result\) => \{ people = result\.members; \}\)\.catch\(\(error\) => \{\n\s+if \(!superseded\(\)\) setError/);
    expect(main).not.toMatch(/loadingContainerID\.current !== container\.id/);
    expect(main).not.toMatch(/if \(loadingContainerID\.current === container\.id\)/);
  });
});
