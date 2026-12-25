Added

- **Export all notebooks**, below the notebook list, saves every notebook in one zip file, a folder each. Works in an export-only sign-in too.
- The export of a notebook now holds the comments on its pages. What could not be read is named with the reason in `Not exported.txt`, and so is a notebook whose key you never got. Earlier versions of a page and the members of a notebook are not part of the export (`docs/EXPORT.md`, format `kynotes.export.v2`).
- A sign-in that could only export because the plan was paused no longer stays read-only after the plan is active again: the open page signs in again by itself, within a minute, without you signing out.
