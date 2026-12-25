# Notebook export

"Export notebook" in the web client downloads the open notebook as one zip. The browser
decrypts every page and attachment and builds the zip itself. The export reads the notebook
the same way opening it does and sends nothing to the server.

**The zip is not encrypted.** Anyone who gets the file can read the notes. The browser says
so and asks before it starts.

"Export all notebooks", below the notebook list, puts every notebook of the list in one zip, each in a
folder of its own as below; a second notebook of the same name gets ` (2)`. It reads one notebook after
the other. As when a notebook is opened, it may ask you to compare a colleague's key; it gives nobody a key.

**What can't be opened is named, with the reason**, and never stops the rest:

- a page, section, group, attachment or comment: in `Not exported.txt` in the notebook's folder and in
  `missing` of its `manifest.json`. The title of a page that doesn't open isn't known; its ID is given.
- a whole notebook, such as one whose key you never got: on the page and in `Not exported.txt` at the
  top of the zip. So is one with which the zip would go past its limits; "Export notebook" saves it alone.

The export writes nothing to the server, in an ordinary sign-in either, and doesn't start for a notebook of which the
server reports an older state than this browser knows. A page or file whose access this person lost on the way counts as missing.

If the sign-in or its access ends while the export runs (the server answers 401 or 403), the page says so and saves
no file. That holds for "Export all notebooks" too.

**Not in the export:** earlier versions of a page, and who the members of a notebook are.

## Layout (`kynotes.export.v2`)

```
<Notebook>/
  manifest.json
  Not exported.txt            (only if something is missing)
  <Group>/<Sub-group>/<Section>/001 <Page title>.md
  <Group>/<Section>/002 <Canvas page>.md
  <Group>/<Section>/002 <Canvas page>.canvas.json
  Quick Notes/001 <Page title>.md
  attachments/<attachment id>/<file name>
```

- **Folders:** groups and sections become folders. Pages with no section go in `Quick Notes`.
- **Page order:** pages are numbered in notebook order. Subpage nesting is in the manifest, not in
  the folders.
- **Page files:** each page is Markdown. It starts with `# <title>`, followed by BlockNote's own
  Markdown output (`blocksToMarkdownLossy`), which loses some formatting. A page still stored as
  legacy plain-text Markdown is written as saved, with line ends changed to LF. HTML tags in such
  an old note are exported as visible text (`\<` before each tag), as before.
- **Canvas pages** get two files:
  - a `.md` file with the text boxes in reading order (top to bottom, then left to right);
  - a `.canvas.json` file holding the stored `kynotes.canvas.v1` body unchanged.
- **Attachments:** inline images link to their exported file. Every attachment is also listed
  under `## Attachments` at the end of its page. An attachment shared by several pages is
  stored once.
- **Comments** are listed under `## Comments` at the end of their page, oldest first, with who wrote
  each, its section and the time. Their text is in a code block, as it was typed, so nothing in it is a link, an image or HTML.
- **File and folder names:** characters invalid on Windows, macOS or Linux become `_`,
  as do control and bidirectional-override characters. Leading and trailing dots and spaces
  are removed. Names are capped at 100 characters. A name reserved on Windows gets a `_`
  prefix. A name that clashes with another in the same folder gets ` (2)`, ` (3)` and so on.
  No path can lead outside the notebook folder.
- **Zip format:** entries are stored uncompressed, with UTF-8 names. One zip holds at most
  65 534 files and just under 4 GiB.

## `kynotes.canvas.v1`

```json
{
  "format": "kynotes.canvas.v1",
  "boxes": [{ "id": "…", "x": 0, "y": 0, "width": 640, "blocks": [ /* BlockNote blocks */ ] }],
  "strokes": [{ "id": "…", "tool": "pen", "color": "ink", "size": 4, "points": [x, y, pressure, …] }]
}
```

- **Coordinates:** page pixels from the top-left corner, from 0 to 100 000.
- **Boxes:** `width` is 160–2 000. `blocks` are BlockNote `PartialBlock`s.
- **Strokes:**
  - `tool` is `pen` or `highlighter`.
  - `color` is one of `ink`, `blue`, `red`, `green`, `orange`, `yellow`.
  - `size` is 1–64.
  - `points` is a flat list of `x, y, pressure` triples, where pressure is 0–1.
  - The web client draws each stroke with `perfect-freehand` (`web/src/ink.ts`).
- **Limits:** at most 500 boxes, 5 000 strokes and 10 000 points per stroke. Ids match
  `[A-Za-z0-9-]{1,64}`.

## `manifest.json`

| Field | Meaning |
|---|---|
| `format` | `"kynotes.export.v2"`. Version 1 had no `comments` and no `missing`. |
| `notebook` | The notebook name |
| `exportedAt` | The time of the export, in RFC 3339 |
| `groups[]` | `id`, `title`, `color`, `parent` (group id or `null`), `path` |
| `sections[]` | `id`, `title`, `color`, `group` (group id or `null`), `path` |
| `pages[]` | `id`, `title`, `section` (section id or `null` for Quick Notes), `level` (0–2 subpage depth), `path`, `canvas` (canvas pages only), `attachments[]` with `id`, `name`, `type`, `path`; `comments[]` with `id`, `author`, `section` (if any), `createdAt`, `text` |
| `unreadable` | How many entries `missing` has |
| `missing[]` | `what` (in words), `id`, `reason`: what this browser could not decrypt or fetch |

Every `path` is relative to the notebook folder.
