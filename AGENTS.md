# KyNotes Server

KyNotes Server is a web-based note management app.
Please see the css directory and fonts directory for look and feel.

# Ponytail, lazy senior dev mode

Use the smallest correct change.

1. Reuse what already exists.
2. Prefer stdlib and native platform APIs.
3. Add dependencies only when they remove meaningful code.
4. Fix shared root causes, not one caller.
5. If a shortcut has a limit, mark it with `ponytail:` and name the upgrade path.

Non-trivial logic must include one runnable check (unit test or minimal self-check).

# DOX framework

## Core Contract

- AGENTS.md files are binding contracts for their subtree.
- Read from root to nearest AGENTS.md before editing.
- The nearest AGENTS.md controls local details; parent docs keep global rules.

## Update After Editing

- Keep this root file under 16 KB; put new detail in the child doc that owns it.

- Run a DOX pass for every meaningful change.
- Update nearest owning AGENTS.md when behavior, responsibilities, or verification changes.
- Keep Child DOX Index entries current and delete stale rules.

## Design

- Hosted Krotri sign-in shows the 64px bird, the branded app name and “Checking your session” in that order while the session or automatic SSO is pending. Keep the static image for reduced motion and show prompts, errors and ready views immediately.
- `DESIGN.md` is the current product and server architecture design.
- Keep implementation changes aligned with its encryption, sync, storage, and
  self-hosting contracts; update `DESIGN.md` when those contracts change.
- PostgreSQL writes: before changing quota, auth, lifecycle or database mutation paths, read the
  [writer scope protocol and inventory](docs/superpowers/specs/2026-11-30-kynotes-per-org-locks.md).
  Select the scope at the outer transaction; keep the existing authorization checks.


## Child DOX Index

- `docs/agents/user-preferences.md` - KyNotes product behavior and suite preferences; read before changing user-facing behavior.
- `docs/agents/verification.md` - verification contracts and CI behavior; read before changing or verifying affected code.
- `docs/agents/browser-ui.md` - shared browser UI contract; read before editing browser UI.
- `docs/agents/child-index.md` - detailed subtree ownership and local contracts; read before editing the listed areas.
- `docs/agents/operator-documentation.md` - operator documentation ownership; read before changing operator docs.
- `docs/agents/durable-drafts.md` - durable draft retry and exact save replay; read before editing save replay.
- `docs/agents/deleted-notebook-writes.md` - deleted notebook write admission; read before editing notebook write paths.
