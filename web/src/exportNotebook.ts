import type { PartialBlock } from "@blocknote/core";
import { accessEnded, type Note } from "./api";
import { CANVAS_FORMAT, isStructuredNoteBody, pageBlocks } from "./document";
import { displayLevels, groupParents, groupPath, sectionGroup } from "./outline";
import { compareOrdered, pagesInSection, QUICK_NOTES, sortedSections, type Group, type Section } from "./pages";
import { exportReason, type Missing } from "./exportReasons";
import type { ZipEntry } from "./zip";

/** docs/EXPORT.md describes this layout; bump the version when it changes. */
export const EXPORT_FORMAT = "kynotes.export.v2";
const ATTACHMENT_URL = "attachment://";
const ATTACHMENTS = "attachments";
// No fetch: browsers load no image from an unknown scheme.
const PLACEHOLDER = "kynotes-export:";
const MAX_NAME = 100;
const NOT_EXPORTED = "Not exported";

export type ExportedAttachment = { id: string; name: string; type: string; bytes: Uint8Array };
export type ExportedComment = { id: string; author: string; section?: string; createdAt: string; text: string };
/** Reads one page's attachments; open decrypts one, and is called once per attachment id. */
export type AttachmentSource<T extends { id: string }> = {
  list: (pageID: string) => Promise<T[]>;
  open: (ref: T) => Promise<ExportedAttachment>;
};
export type NotebookInput<T extends { id: string }> = {
  name: string;
  notes: Note[];
  sections: Section[];
  groups: Group[];
  /** What the notebook's own reading left out. */
  missing: Missing[];
  attachments: AttachmentSource<T>;
  /** One page's comments, oldest first; missing: those that did not open. */
  comments: (pageID: string) => Promise<{ found: ExportedComment[]; missing: Missing[] }>;
  toMarkdown: (blocks: PartialBlock[]) => string;
};

const UNSAFE = /[\u0000-\u001f\u007f-\u009f<>:"/\\|?*‎‏‪-‮⁦-⁩]/g;
const RESERVED = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)/i;

/** One path segment that is safe on Windows, macOS and Linux and can never climb out of the export. Half a character
 * (an unpaired surrogate) is replaced too: no link can be made of it. */
export function safeName(name: string, fallback: string): string {
  const trim = (value: string) => value.replace(/^[\s.]+|[\s.]+$/g, "");
  const cleaned = trim(Array.from(trim(name.replace(/\p{Surrogate}/gu, "_").normalize("NFC").replace(UNSAFE, "_"))).slice(0, MAX_NAME).join(""));
  if (!cleaned) return fallback;
  return RESERVED.test(cleaned) ? `_${cleaned}` : cleaned;
}

/** Text of a person's own choosing on one line, without characters that steer or hide what is shown. */
const oneLine = (value: string) => value.replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, " ").replace(/\s+/g, " ").trim();
const cut = (value: string, most: number) => { const line = oneLine(value); return line.length > most ? `${line.slice(0, most)}…` : line; };

/** The list of what an export leaves out, as a text file of its own: one line each, long names cut short. */
export const notExported = (missing: Missing[], dir = ""): ZipEntry => ({
  path: join(dir, `${NOT_EXPORTED}.txt`),
  data: new TextEncoder().encode(`Not in this export:\n\n${missing.map((item) => `- ${cut(item.what, 400)}${item.id ? ` (${cut(item.id, 100)})` : ""}: ${cut(item.reason, 400)}`).join("\n")}\n`),
});
/** What such a list, with its zip headers, takes at most: at most 3 bytes for each of a line's 900 characters. */
export const notExportedRoom = (items: number) => 3072 * (items + 1);

/** Hands out names unique per directory, case-insensitively, as "Name (2)". */
export function namer() {
  const used = new Map<string, Set<string>>();
  return (dir: string, name: string, extension = "") => {
    const taken = used.get(dir) ?? new Set<string>();
    used.set(dir, taken);
    for (let n = 1; ; n += 1) {
      const candidate = n === 1 ? name : `${name} (${n})`;
      const keys = [candidate + extension, ...(extension === ".md" ? [`${candidate}.canvas.json`, `${candidate}.json`] : [])].map((key) => key.toLowerCase());
      if (keys.some((key) => taken.has(key))) continue;
      keys.forEach((key) => taken.add(key));
      return candidate;
    }
  };
}

const join = (...segments: string[]) => segments.filter(Boolean).join("/");
/** Relative, URL-encoded link from file `from` to file `to`. */
function linkTo(from: string, to: string): string {
  const dir = from.split("/").slice(0, -1), target = to.split("/");
  let shared = 0;
  while (shared < dir.length && shared < target.length - 1 && dir[shared] === target[shared]) shared += 1;
  return "../".repeat(dir.length - shared) + target.slice(shared).map((part) => encodeURIComponent(part).replace(/[()]/g, (c) => (c === "(" ? "%28" : "%29"))).join("/");
}

function isCanvas(body: string): boolean {
  try { return (JSON.parse(body) as { format?: unknown }).format === CANVAS_FORMAT; } catch { return false; }
}

/**
 * Markdown for one page, with inline attachment URLs pointing at the exported files (unknown ids
 * stay as they were). BlockNote's serializer renders media into the live document, which would
 * fetch any URL it sees: it gets inert placeholders and the real URLs go in afterwards.
 */
function pageMarkdown(blocks: PartialBlock[], toMarkdown: (blocks: PartialBlock[]) => string, paths: Map<string, string>, from: string): string {
  const urls: string[] = [];
  const hide = (list: PartialBlock[]): PartialBlock[] => list.map((block) => {
    const url = (block.props as { url?: unknown } | undefined)?.url;
    let placeholder: string | undefined;
    if (typeof url === "string" && url) {
      const target = url.startsWith(ATTACHMENT_URL) ? paths.get(url.slice(ATTACHMENT_URL.length)) : undefined;
      placeholder = `${PLACEHOLDER}${urls.push(target ? linkTo(from, target) : url) - 1}`;
    }
    return {
      ...block,
      ...(placeholder ? { props: { ...block.props, url: placeholder } } : {}),
      ...(block.children ? { children: hide(block.children) } : {}),
    } as PartialBlock;
  });
  return toMarkdown(hide(blocks)).replace(new RegExp(`${PLACEHOLDER}(\\d+)`, "g"), (_, index: string) => urls[Number(index)] ?? "");
}

/** Text of a person's own choosing on one line of Markdown, never as markup, nor as an address that a viewer makes a link. */
const plain = (value: string) => oneLine(value).replace(/[\\`*_[\]<>#&~|@]|:(?=\/\/)|(?<=www)\./gi, "\\$&");
/** Text of several lines as it was typed, in a code block, where nothing is markup or a link. */
const verbatim = (value: string) => {
  const fence = "`".repeat((value.match(/`+/g) ?? []).reduce((most, run) => Math.max(most, run.length), 2) + 1);
  return `${fence}\n${value.replace(/\r\n?/g, "\n")}\n${fence}`;
};

const commentMarkdown = (comment: ExportedComment) =>
  `**${plain(comment.author)}**${comment.section ? ` · § ${plain(comment.section)}` : ""} · ${plain(comment.createdAt)}\n\n${verbatim(comment.text).split("\n").map((line) => `> ${line}`.trimEnd()).join("\n")}`;

/**
 * Builds the plaintext export of one decrypted notebook: Markdown per page, canvas pages also as
 * their kynotes.canvas.v1 JSON, attachments as files, and manifest.json. Runs in the browser only.
 * folder: the notebook's folder, where it shares a zip with others.
 * An item that can't be read is named in missing; access that ends on the way (accessEnded) fails the whole export.
 */
export async function buildNotebookExport<T extends { id: string }>(input: NotebookInput<T>, exportedAt = new Date(), folder?: string): Promise<{ entries: ZipEntry[]; pages: number; missing: Missing[] }> {
  const encoder = new TextEncoder();
  const name = namer();
  const root = folder ?? safeName(input.name, "Notebook");
  const entries: ZipEntry[] = [];
  const missing = [...input.missing];
  name(root, "manifest", ".json");
  name(root, NOT_EXPORTED, ".txt");
  name(root, ATTACHMENTS);

  const parents = groupParents(input.groups);
  const groupDirs = new Map<string, string>();
  const groupDir = (id: string | undefined): string => {
    if (id === undefined) return root;
    const known = groupDirs.get(id);
    if (known !== undefined) return known;
    const parentDir = groupDir(parents.get(id));
    const group = input.groups.find((entry) => entry.id === id)!;
    const dir = join(parentDir, name(parentDir, safeName(group.title, "Untitled group")));
    groupDirs.set(id, dir);
    return dir;
  };
  // Siblings get their names in notebook order, so "(2)" goes to the later one.
  [...input.groups].sort(compareOrdered).sort((a, b) => groupPath(a.id, parents).length - groupPath(b.id, parents).length).forEach((group) => groupDir(group.id));
  const sections = sortedSections(input.sections);
  const sectionDirs = new Map(sections.map((section) => {
    const parentDir = groupDir(sectionGroup(section, parents));
    return [section.id, join(parentDir, name(parentDir, safeName(section.title, "Untitled section")))] as const;
  }));

  const attachmentPaths = new Map<string, string>();
  const attachmentMeta = new Map<string, { id: string; name: string; type: string; path: string }>();
  const failed = new Set<string>();
  const pageAttachments = async (pageID: string, title: string) => {
    let refs: T[];
    try { refs = await input.attachments.list(pageID); } catch (error) { if (accessEnded(error)) throw error; missing.push({ what: `The attachments of “${title}”`, id: pageID, reason: exportReason(error) }); return []; }
    const found: Array<{ id: string; name: string; type: string; path: string }> = [];
    for (const ref of refs) {
      if (failed.has(ref.id) || found.some((entry) => entry.id === ref.id)) continue;
      let meta = attachmentMeta.get(ref.id);
      if (!meta) {
        try {
          const opened = await input.attachments.open(ref);
          const dir = join(root, ATTACHMENTS, safeName(ref.id, "attachment"));
          const path = join(dir, safeName(opened.name, "file"));
          meta = { id: ref.id, name: opened.name, type: opened.type, path };
          attachmentMeta.set(ref.id, meta);
          attachmentPaths.set(ref.id, path);
          entries.push({ path, data: opened.bytes });
        } catch (error) {
          if (accessEnded(error)) throw error;
          failed.add(ref.id);
          const known = (error as { itemName?: string }).itemName;
          missing.push({ what: known ? `The attachment “${known}” of “${title}”` : `An attachment of “${title}”`, id: ref.id, reason: exportReason(error) });
          continue;
        }
      }
      found.push(meta);
    }
    return found;
  };

  const pageComments = async (pageID: string, title: string) => {
    try {
      const read = await input.comments(pageID);
      missing.push(...read.missing);
      return read.found;
    } catch (error) {
      if (accessEnded(error)) throw error;
      missing.push({ what: `The comments on “${title}”`, id: pageID, reason: exportReason(error) });
      return [];
    }
  };

  const manifestPages: unknown[] = [];
  const lists: Array<[string | undefined, string]> = [
    ...sections.map((section) => [section.id, sectionDirs.get(section.id)!] as [string, string]),
    [undefined, join(root, name(root, "Quick Notes"))],
  ];
  for (const [sectionID, dir] of lists) {
    const pages = pagesInSection(input.notes, input.sections, sectionID ?? QUICK_NOTES);
    const levels = displayLevels(pages);
    for (const [index, page] of pages.entries()) {
      const title = page.title.trim() || "Untitled page";
      const base = name(dir, `${String(index + 1).padStart(3, "0")} ${safeName(title, "Untitled page")}`, ".md");
      const path = join(dir, `${base}.md`);
      const attachments = await pageAttachments(page.id, title);
      const comments = await pageComments(page.id, title);
      const canvas = isCanvas(page.body);
      // One malformed page (another client's, a newer build's blocks) never stops the export: its body
      // is kept as saved beside a note, and it counts as unreadable.
      const raw = join(dir, `${base}${canvas ? ".canvas" : ""}.json`);
      let converted = true;
      let text: string;
      try {
        // A legacy plain-text body is already Markdown: kept as written, never re-serialised (which escapes it)
        // or trimmed. Only line endings change, and HTML stays visible text as it always was.
        text = page.body && !isStructuredNoteBody(page.body) ? legacyMarkdown(page.body) : pageMarkdown(pageBlocks(page.body), input.toMarkdown, attachmentPaths, path).trim();
      } catch {
        converted = false;
        missing.push({ what: `The page “${title}” as Markdown`, id: page.id, reason: "it could not be converted; its content is in the export as saved" });
        text = `_This page could not be converted to Markdown. Its content is kept as saved in [${plain(base)}${canvas ? ".canvas" : ""}.json](${linkTo(path, raw)})._`;
      }
      let markdown = `# ${plain(title)}\n\n${text}\n`;
      if (canvas && converted) markdown += `\n_Canvas page: positions and ink are in [${plain(base)}.canvas.json](${linkTo(path, raw)})._\n`;
      if (attachments.length) markdown += `\n## Attachments\n\n${attachments.map((entry) => `- [${plain(entry.name)}](${linkTo(path, entry.path)})`).join("\n")}\n`;
      if (comments.length) markdown += `\n## Comments\n\n${comments.map(commentMarkdown).join("\n\n")}\n`;
      entries.push({ path, data: encoder.encode(markdown) });
      if (canvas || !converted) entries.push({ path: raw, data: encoder.encode(page.body) });
      manifestPages.push({
        id: page.id,
        title: page.title,
        section: sectionID ?? null,
        level: levels[index],
        path: path.slice(root.length + 1),
        ...(canvas ? { canvas: join(dir, `${base}.canvas.json`).slice(root.length + 1) } : {}),
        attachments: attachments.map((entry) => ({ ...entry, path: entry.path.slice(root.length + 1) })),
        comments,
      });
    }
  }

  const manifest = {
    format: EXPORT_FORMAT,
    notebook: input.name,
    exportedAt: exportedAt.toISOString(),
    groups: input.groups.map((group) => ({ id: group.id, title: group.title, color: group.color, parent: parents.get(group.id) ?? null, path: groupDirs.get(group.id)!.slice(root.length + 1) })),
    sections: sections.map((section) => ({ id: section.id, title: section.title, color: section.color, group: sectionGroup(section, parents) ?? null, path: sectionDirs.get(section.id)!.slice(root.length + 1) })),
    pages: manifestPages,
    unreadable: missing.length,
    missing,
  };
  entries.unshift({ path: join(root, "manifest.json"), data: encoder.encode(`${JSON.stringify(manifest, null, 2)}\n`) });
  if (missing.length) entries.push(notExported(missing, root));
  return { entries, pages: manifestPages.length, missing };
}

/** A legacy body as Markdown: LF line ends, and every `<` that could open an HTML tag, comment or
 * declaration escaped, inside code too (no second Markdown parser to fool), so it shows as text.
 * An odd run of backslashes before it already escapes it; an even run (zero too) gets one more. */
export const legacyMarkdown = (body: string): string =>
  // Count the run back from each candidate `<` instead of matching it, so a long run with no tag stays linear.
  body.replace(/\r\n?/g, "\n").replace(/<(?=[A-Za-z/!?])/g, (tag: string, at: number, all: string) => {
    let start = at;
    while (start > 0 && all[start - 1] === "\\") start--;
    return (at - start) % 2 ? tag : "\\<";
  });

/** BlockNote's own Markdown serializer, loaded only when an export runs. Needs a DOM, not a mounted editor. */
export async function blockNoteMarkdown(): Promise<(blocks: PartialBlock[]) => string> {
  const { BlockNoteEditor } = await import("@blocknote/core");
  const editor = BlockNoteEditor.create();
  return (blocks) => editor.blocksToMarkdownLossy(blocks);
}
