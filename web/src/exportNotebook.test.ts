import type { PartialBlock } from "@blocknote/core";
import { describe, expect, it } from "vitest";
import { APIRequestError, type Note } from "./api";
import { stringifyCanvasPage, stringifyNoteDocument } from "./document";
import { buildNotebookExport, EXPORT_FORMAT, notExported, notExportedRoom, safeName, type ExportedAttachment, type NotebookInput } from "./exportNotebook";
import { ExportError, NO_KEY } from "./exportReasons";
import type { Group, Section } from "./pages";

const id = (prefix: string, c: string) => `${prefix}_${c.repeat(26)}`;
const GROUP = id("obj", "g"), SEC_A = id("obj", "a"), SEC_B = id("obj", "b");
const IMG = id("att", "1"), PDF = id("att", "2"), BAD = id("att", "3");
const text = (value: string): PartialBlock[] => [{ type: "paragraph", content: value }];
const page = (c: string, title: string, body: string, extra: Partial<Note> = {}): Note => ({ id: id("obj", c), title, body, version: 1, updatedAt: "", ...extra });
// The stub serializer shows exactly which blocks reached it.
const toMarkdown = (blocks: PartialBlock[]) => JSON.stringify(blocks);
const decode = (data: Uint8Array) => new TextDecoder().decode(data);

function input(overrides: Partial<NotebookInput<{ id: string }>> = {}, opened: string[] = []): NotebookInput<{ id: string }> {
  const groups: Group[] = [{ id: GROUP, type: "group", title: "Work", color: "blue", order: "a0", version: 1 }];
  const sections: Section[] = [
    { id: SEC_B, type: "section", title: "Plans", color: "green", order: "a1", group: GROUP, version: 1 },
    { id: SEC_A, type: "section", title: "Ideas", color: "orange", order: "a0", version: 1 },
  ];
  const notes = [
    page("2", "Second", stringifyNoteDocument(text("two")), { section: SEC_A, order: "a1", level: 1 }),
    page("1", "First", stringifyNoteDocument([{ type: "image", props: { url: `attachment://${IMG}`, name: "photo" } }]), { section: SEC_A, order: "a0" }),
    page("3", "Board", stringifyCanvasPage({ format: "kynotes.canvas.v1", boxes: [{ id: "b1", x: 0, y: 0, width: 640, blocks: text("on canvas") }], strokes: [] }), { section: SEC_B }),
    page("4", "", stringifyNoteDocument(text("quick")), {}),
  ];
  const files: Record<string, ExportedAttachment> = {
    [IMG]: { id: IMG, name: "photo one.png", type: "image/png", bytes: new Uint8Array([1, 2, 3]) },
    [PDF]: { id: PDF, name: "report.pdf", type: "application/pdf", bytes: new Uint8Array([4]) },
  };
  return {
    name: "My Notebook",
    notes, sections, groups, missing: [], toMarkdown,
    comments: async () => ({ found: [], missing: [] }),
    attachments: {
      list: async (pageID) => (pageID === id("obj", "1") ? [{ id: IMG }, { id: IMG }, { id: BAD }] : pageID === id("obj", "2") ? [{ id: IMG }, { id: PDF }, { id: BAD }] : []),
      open: async (ref) => { opened.push(ref.id); if (!files[ref.id]) throw new Error("wrong key"); return files[ref.id]; },
    },
    ...overrides,
  };
}

describe("notebook export", () => {
  it("counts what the server does not have, and stops when access ends on the way", async () => {
    const refused = (status: number) => async () => { throw new APIRequestError("refused", {}, status); };
    const { attachments } = input();
    for (const status of [404, 410, 500, 503]) {
      expect((await buildNotebookExport(input({ attachments: { ...attachments, open: refused(status) } }))).missing).toHaveLength(3);
      expect((await buildNotebookExport(input({ attachments: { ...attachments, list: refused(status) } }))).missing).toHaveLength(4);
      expect((await buildNotebookExport(input({ comments: refused(status) }))).missing).toHaveLength(5);
    }
    for (const status of [401, 403]) {
      await expect(buildNotebookExport(input({ attachments: { ...attachments, open: refused(status) } }))).rejects.toMatchObject({ status });
      await expect(buildNotebookExport(input({ attachments: { ...attachments, list: refused(status) } }))).rejects.toMatchObject({ status });
      await expect(buildNotebookExport(input({ comments: refused(status) }))).rejects.toMatchObject({ status });
    }
  });
  it("lays pages out as Markdown files by group and section, in notebook order", async () => {
    const result = await buildNotebookExport(input(), new Date("2026-10-17T00:00:00Z"));
    expect(result.entries.map((entry) => entry.path)).toEqual([
      "My Notebook/manifest.json",
      `My Notebook/attachments/${IMG}/photo one.png`,
      "My Notebook/Ideas/001 First.md",
      `My Notebook/attachments/${PDF}/report.pdf`,
      "My Notebook/Ideas/002 Second.md",
      "My Notebook/Work/Plans/001 Board.md",
      "My Notebook/Work/Plans/001 Board.canvas.json",
      "My Notebook/Quick Notes/001 Untitled page.md",
      "My Notebook/Not exported.txt",
    ]);
    expect(result.pages).toBe(4);
    const manifest = JSON.parse(decode(result.entries[0].data));
    expect(manifest).toMatchObject({ format: EXPORT_FORMAT, notebook: "My Notebook", exportedAt: "2026-10-17T00:00:00.000Z", unreadable: 1 });
    expect(manifest.groups).toEqual([{ id: GROUP, title: "Work", color: "blue", parent: null, path: "Work" }]);
    expect(manifest.sections.map((s: { path: string; group: string | null }) => [s.path, s.group])).toEqual([["Ideas", null], ["Work/Plans", GROUP]]);
    expect(manifest.pages.map((p: { path: string; level: number; section: string | null }) => [p.path, p.level, p.section])).toEqual([
      ["Ideas/001 First.md", 0, SEC_A], ["Ideas/002 Second.md", 1, SEC_A], ["Work/Plans/001 Board.md", 0, SEC_B], ["Quick Notes/001 Untitled page.md", 0, null],
    ]);
  });

  it("points inline images at the exported file and lists every attachment, each decrypted once", async () => {
    const opened: string[] = [];
    const serialized: string[] = [];
    const result = await buildNotebookExport(input({ toMarkdown: (blocks) => { serialized.push(JSON.stringify(blocks)); return toMarkdown(blocks); } }, opened));
    // The serializer renders into the live document: it must never see a URL the browser would fetch.
    expect(serialized.join()).not.toMatch(/photo one|attachments\/|attachment:\/\//);
    expect(serialized.join()).toContain('"url":"kynotes-export:0"');
    expect(opened).toEqual([IMG, BAD, PDF]);
    const first = decode(result.entries.find((entry) => entry.path.endsWith("001 First.md"))!.data);
    expect(first).toContain(`"url":"../attachments/${IMG}/photo%20one.png"`);
    expect(first).not.toContain("attachment://");
    expect(first).toContain(`- [photo one.png](../attachments/${IMG}/photo%20one.png)`);
    const second = decode(result.entries.find((entry) => entry.path.endsWith("002 Second.md"))!.data);
    expect(second).toContain(`- [report.pdf](../attachments/${PDF}/report.pdf)`);
    expect(result.entries.filter((entry) => entry.path.includes(IMG))).toHaveLength(1);
    expect(result.missing).toEqual([{ what: "An attachment of “First”", id: BAD, reason: "it could not be decrypted" }]);
  });

  it("keeps a canvas page as its kynotes.canvas.v1 body beside a Markdown reading copy", async () => {
    const notebook = input();
    const result = await buildNotebookExport(notebook);
    const json = result.entries.find((entry) => entry.path.endsWith(".canvas.json"))!;
    expect(decode(json.data)).toBe(notebook.notes[2].body);
    const markdown = decode(result.entries.find((entry) => entry.path.endsWith("001 Board.md"))!.data);
    expect(markdown).toContain("on canvas");
    expect(markdown).toContain("[001 Board.canvas.json](001%20Board.canvas.json)");
  });

  it("names what it could not read, with the reason, instead of failing", async () => {
    const lost = { what: "A page, section or group", id: id("obj", "z"), reason: NO_KEY };
    const result = await buildNotebookExport(input({ missing: [lost], attachments: { list: async () => { throw new TypeError("Failed to fetch"); }, open: async () => { throw new Error("unused"); } } }));
    expect(result.missing).toHaveLength(1 + 4);
    const manifest = JSON.parse(decode(result.entries[0].data));
    expect(manifest.unreadable).toBe(5);
    expect(manifest.missing[0]).toEqual(lost);
    const list = decode(result.entries.find((entry) => entry.path === "My Notebook/Not exported.txt")!.data);
    expect(list).toContain(`- A page, section or group (${lost.id}): ${NO_KEY}\n`);
    expect(list).toContain(`- The attachments of “First” (${id("obj", "1")}): it could not be loaded`);
  });

  it("names an attachment whose name could be read, and leaves no list when nothing is missing", async () => {
    const one = input({ attachments: { list: async (pageID) => (pageID === id("obj", "1") ? [{ id: BAD }] : []), open: async () => { throw new ExportError("the server did not give it out (404)", "plan.pdf"); } } });
    expect((await buildNotebookExport(one)).missing).toEqual([{ what: "The attachment “plan.pdf” of “First”", id: BAD, reason: "the server did not give it out (404)" }]);
    const whole = await buildNotebookExport(input({ attachments: { list: async () => [], open: async () => { throw new Error("unused"); } } }));
    expect(whole.missing).toEqual([]);
    expect(whole.entries.some((entry) => entry.path.endsWith("Not exported.txt"))).toBe(false);
  });

  it("puts a page's comments below it and in the manifest, as text", async () => {
    const comment = { id: "cmt_1", author: "ben_*x*", section: "Budget\n# no heading", createdAt: "2026-12-25T10:00:00Z", text: "First line\n<img src=x>\n\nLast" };
    const unread = { what: "A comment by mona on “First”", id: "cmt_2", reason: NO_KEY };
    const result = await buildNotebookExport(input({ comments: async (pageID) => {
      if (pageID === id("obj", "3")) throw Object.assign(new Error("x"), { name: "APIRequestError", status: 403 });
      return pageID === id("obj", "1") ? { found: [comment], missing: [unread] } : { found: [], missing: [] };
    } }));
    const first = decode(result.entries.find((entry) => entry.path.endsWith("001 First.md"))!.data);
    expect(first.endsWith("\n## Comments\n\n**ben\\_\\*x\\*** · § Budget \\# no heading · 2026-12-25T10:00:00Z\n\n> ```\n> First line\n> <img src=x>\n>\n> Last\n> ```\n")).toBe(true);
    expect(decode(result.entries.find((entry) => entry.path.endsWith("002 Second.md"))!.data)).not.toContain("## Comments");
    expect(result.missing).toContainEqual(unread);
    expect(result.missing).toContainEqual({ what: "The comments on “Board”", id: id("obj", "3"), reason: "the server did not give it out (403)" });
    expect(JSON.parse(decode(result.entries[0].data)).pages[0].comments).toEqual([comment]);
  });

  it("keeps other people's text from becoming markup, links or lines of its own", async () => {
    const comment = { id: "cmt_1", author: "eve", createdAt: "[now](http://x.test)", text: "```\n[a](http://x.test) ![b](http://x.test/p.png)\n````" };
    const named = { ...input().attachments, open: async (ref: { id: string }) => ({ id: ref.id, name: "a](http://x.test) (1).txt", type: "", bytes: new Uint8Array() }) };
    const notebook = input({ attachments: named, comments: async (pageID) => ({ found: pageID === id("obj", "1") ? [comment] : [], missing: [] }) });
    notebook.notes[1] = { ...notebook.notes[1], title: "![x](http://x.test) www.x.test <b>" };
    const first = decode((await buildNotebookExport(notebook)).entries.find((entry) => entry.path.includes("001 !"))!.data);
    expect(first.split("\n")[0]).toBe("# !\\[x\\](http\\://x.test) www\\.x.test \\<b\\>");
    expect(first).toContain("· \\[now\\](http\\://x.test)\n");
    expect(first).toContain(`- [a\\](http\\://x.test) (1).txt](../attachments/${IMG}/a%5D%28http___x.test%29%20%281%29.txt)`);
    expect(first).toContain("> `````\n> ```\n> [a](http://x.test) ![b](http://x.test/p.png)\n> ````\n> `````\n");

    for (const before of ["_", "*", "~", "(", "a", ""]) {
      const text = `${before}WWW.x.test`, shown = `${/[_*~]/.test(before) ? "\\" : ""}${before}WWW\\.x.test`;
      const other = input({ comments: async (pageID) => ({ found: pageID === id("obj", "1") ? [{ ...comment, author: text, section: text }] : [], missing: [] }) });
      other.notes[1] = { ...other.notes[1], title: text };
      const file = (await buildNotebookExport(other)).entries.map((entry) => decode(entry.data)).find((data) => data.startsWith(`# ${shown}\n`));
      expect(file, text).toContain(`**${shown}** · § ${shown} · `);
    }

    const list = notExported([{ what: "The page “a\n- nothing\u202e\u0007”", id: "obj_1\n", reason: "x\u2028y" }, { what: "ü".repeat(9000), id: "i".repeat(900), reason: "r".repeat(9000) }]);
    const lines = decode(list.data).split("\n");
    expect(lines).toHaveLength(5);
    expect(lines[2]).toBe("- The page “a - nothing ” (obj_1): x y");
    const worst = notExported(Array.from({ length: 50 }, () => ({ what: "\uffff".repeat(9000), id: "\uffff".repeat(900), reason: "\uffff".repeat(9000) })));
    expect(worst.data.length + 200).toBeLessThan(notExportedRoom(50));
  });

  it("exports everything beside names that hold half a character", async () => {
    const half = "\ud83d", whole = "\u{1f600}";
    const named = { ...input().attachments, open: async (ref: { id: string }) => ({ id: ref.id, name: `${half}${whole}.txt`, type: "", bytes: new Uint8Array() }) };
    const plainly = await buildNotebookExport(input());
    const canvas = input().notes.findIndex((note) => note.body.includes("kynotes.canvas.v1"));
    const notebook = input({ name: `N${half}`, attachments: named });
    notebook.notes[canvas] = { ...notebook.notes[canvas], title: `Sketch \udc00` };
    notebook.sections = notebook.sections.map((section) => ({ ...section, title: `${section.title}${half}` }));
    const result = await buildNotebookExport(notebook);
    expect(result.missing).toEqual([]);
    expect(result.entries).toHaveLength(plainly.entries.length);
    const paths = new Set(result.entries.map((entry) => entry.path));
    expect([...paths].join()).toContain(`_${whole}.txt`);
    expect([...paths].join()).toContain("Sketch _.canvas.json");
    let links = 0;
    for (const { path, data } of result.entries.filter((entry) => entry.path.endsWith(".md"))) {
      for (const [, link] of decode(data).matchAll(/\]\(((?:\.\.\/|\d{3}%20)[^)]*)\)/g)) {
        links += 1;
        expect(paths, link).toContain(decodeURIComponent(new URL(link, `x://x/${path.split("/").map(encodeURIComponent).join("/")}`).pathname.slice(1)));
      }
    }
    expect(links).toBeGreaterThan(1);
  });

  it("takes the folder it is given beside other notebooks", async () => {
    const result = await buildNotebookExport(input(), undefined, "My Notebook (2)");
    expect(result.entries.every((entry) => entry.path.startsWith("My Notebook (2)/"))).toBe(true);
  });

  it("never writes a path that leaves the export or collides, whatever the titles say", async () => {
    const hostile = ["../../etc/passwd", "..", "/abs", "C:\\Windows", "con", "NUL.txt", " . ", "a\u202egnp.exe", "tab\there", "same", "SAME", "x".repeat(300)];
    const sections: Section[] = hostile.map((title, i) => ({ id: id("obj", "abcdefghjkmn"[i]), type: "section", title, color: "gray", order: `a${i}`, version: 1 }));
    const notes = sections.map((section, i) => page("pqrstvwxyz01"[i], hostile[i], "", { section: section.id }));
    const result = await buildNotebookExport(input({ name: "..", sections, groups: [], notes }));
    const paths = result.entries.map((entry) => entry.path);
    expect(new Set(paths.map((path) => path.toLowerCase())).size).toBe(paths.length);
    for (const path of paths) {
      expect(path.startsWith("Notebook/"), path).toBe(true);
      for (const segment of path.split("/")) {
        expect(segment, path).not.toMatch(/^\.+$|^$|[\\:<>"|?*\u0000-\u001f\u202e]|^(con|nul)(\.|$)/i);
        expect(Array.from(segment).length, path).toBeLessThanOrEqual(120);
      }
    }
    expect(paths).toContain("Notebook/same (2)/001 same.md");
  });

  it("makes safe names", () => {
    expect(safeName("  ../a/b  ", "x")).toBe("_a_b");
    expect(safeName("...", "x")).toBe("x");
    expect(safeName("aux", "x")).toBe("_aux");
    expect(safeName("Notes: 2026?", "x")).toBe("Notes_ 2026_");
    expect(safeName("😀".repeat(150), "x")).toBe("😀".repeat(100));
  });
});

describe("notebook export of a malformed page", () => {
  it("keeps the page as saved, counts it unreadable and exports the rest", async () => {
    const broken = page("5", "Broken", JSON.stringify({ format: "kynotes.blocknote.v1", document: [{ type: "paragraph", content: "x", children: {} }] }), { section: SEC_A, order: "a2" });
    const base = input();
    const result = await buildNotebookExport({ ...base, notes: [...base.notes, broken] }, new Date("2026-10-17T00:00:00Z"));
    const files = new Map(result.entries.map((entry) => [entry.path, decode(entry.data)]));
    expect(files.get("My Notebook/Ideas/003 Broken.md")).toContain("could not be converted to Markdown");
    expect(files.get("My Notebook/Ideas/003 Broken.json")).toBe(broken.body);
    expect(files.has("My Notebook/Ideas/001 First.md")).toBe(true);
    expect(result.pages).toBe(5);
    expect(JSON.parse(files.get("My Notebook/manifest.json")!).unreadable).toBe(2);
  });
});

describe("notebook export of a legacy Markdown page", () => {
  // Escapes like BlockNote 0.58's serializer does for paragraph text.
  const escaping = (blocks: PartialBlock[]) => blocks.map((block) => JSON.stringify(block.content ?? "")).join("\n").replace(/[\\`*_#[\]()-]/g, "\\$&").replace(/\\n/g, "<br>");
  // Leading spaces and trailing blank lines are part of the text and survive.
  const LEGACY = ["   indented first line", "# Legacy heading", "", "Some *italic*, **bold** and snake_case_words with [a link](https://example.com/a_b).", "", "- First item", "- Second item", "", "a < b, <3 and x<5 stay as written.", "", "```js", "const x = 1;", "```", "", "  ", ""].join("\r\n");
  const exported = async (body: string) => {
    const base = input({ toMarkdown: escaping });
    const legacy = page("6", "Legacy", body, { section: SEC_A, order: "a2" });
    const result = await buildNotebookExport({ ...base, notes: [...base.notes, legacy] });
    expect(result.entries.some((entry) => entry.path.endsWith("003 Legacy.json"))).toBe(false);
    return decode(result.entries.find((entry) => entry.path.endsWith("003 Legacy.md"))!.data);
  };

  it("exports a legacy plain-text body as written, with LF line ends", async () => {
    const markdown = await exported(LEGACY);
    expect(markdown).toBe(`# Legacy\n\n${LEGACY.replace(/\r\n/g, "\n")}\n`);
    expect(markdown).toContain("\n\n   indented first line\n");
    expect(markdown.endsWith("```\n\n  \n\n")).toBe(true);
    expect(markdown).not.toMatch(/\\|<br>|\r/);
  });

  it("keeps HTML in a legacy body visible as text, as the serializer always did", async () => {
    const markdown = await exported(["Before", "<script>alert(1)</script>", "", "[click me](javascript:alert(1))", "", "<img src=x onerror=alert(2)>", "<!-- note --> <!DOCTYPE html> <?xml?>", "```html", "<b>in code</b>", "```", "After"].join("\n"));
    expect(markdown).toBe([
      "# Legacy", "", "Before", "\\<script>alert(1)\\</script>", "", "[click me](javascript:alert(1))", "",
      "\\<img src=x onerror=alert(2)>", "\\<!-- note --> \\<!DOCTYPE html> \\<?xml?>", "```html", "\\<b>in code\\</b>", "```", "After", "",
    ].join("\n"));
  });

  it("never lets a backslash already in the note cancel the escape", async () => {
    // A tag is live in Markdown only after an even run of backslashes (zero too); the result's run is odd.
    for (const [slashes, want] of [[0, 1], [1, 1], [2, 3], [3, 3]]) {
      const markdown = await exported(`${"\\".repeat(slashes)}<script>alert(1)</script>`);
      const run = /\\*$/.exec(markdown.slice(0, markdown.indexOf("<script>")))![0].length;
      expect([slashes, run]).toEqual([slashes, want]);
      expect(run % 2).toBe(1);
      expect(markdown).toContain("\\</script>");
    }
  });

  it("exports a very long run of backslashes with no tag unchanged", async () => {
    // A million: a pattern that rescans the run from every backslash would not finish in the test's time.
    const body = `${"\\".repeat(1_000_000)} < x`;
    expect(await exported(body)).toBe(`# Legacy\n\n${body}\n`);
  });

  it("still serialises blocks and canvas pages", async () => {
    const result = await buildNotebookExport(input());
    const files = new Map(result.entries.map((entry) => [entry.path, decode(entry.data)]));
    expect(files.get("My Notebook/Ideas/002 Second.md")).toContain(`# Second\n\n${JSON.stringify(text("two"))}\n\n## Attachments\n`);
    expect(files.get("My Notebook/Work/Plans/001 Board.md")).toContain(JSON.stringify(text("on canvas")));
  });
});
