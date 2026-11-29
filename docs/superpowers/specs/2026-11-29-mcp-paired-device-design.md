# MCP as a paired device (owner decision D16)

Status: draft for the owner's approval, 29 Nov 2026. Hosted KyNotes refuses the bridge until this is built.

## Why

Today `kynotes-mcp` signs in with an everyday account's password and keeps its limits (one
notebook, read-only, append-only, the audit log, 60 calls a minute) in its own process. Anything
that can read its password file can sign in as that account and skip every limit. Hosted KyNotes
also refuses password sign-in for everyday accounts. Owner D16 asks for member-owned bots and MCP,
paired as devices, before hosted launch.

## The shape

The member pairs the bridge from the web app. The server records a **scoped device** and enforces
its scope on every request. The bridge never holds a password or an ordinary session.

1. **Pairing.** In Settings → Phones & apps, the member chooses "Connect an agent", picks one
   notebook, picks read or append, and picks an expiry (default 30 days, at most 90). The browser
   shows a one-time pairing code. `kynotes-mcp pair <code>` creates an X-Wing + ML-DSA-65 device key
   on the agent's machine and claims the code. This reuses the link-request flow
   (`/api/v1/me/link-requests`): the browser checks the claimed device's fingerprint and approves it
   under the member's step-up. The device belongs to the member, not to a separate account.
2. **The credential.** The server issues a random device secret (the existing device-secret
   format, stored hashed). It is not a password and opens no session. It is sent as the device
   credential (`RequireDevice`). The server stores the scope with the device row: `container_id`,
   `scope` (`read` or `append`), `expires_at`, `revoked_at`, and the device's public keys.
3. **Keys.** The approving browser seals only that notebook's current key generations to the
   device key, and the sweep seals later generations while the scope lasts. The device never
   receives the member's identity key, so it cannot open another notebook's envelopes, even with
   a stolen database copy. Removing the member, revoking the device or expiry rotates nothing
   extra: the next steward sweep leaves the device out, the same as a removed member.
4. **Enforcement, on the server.** A scoped device reaches an allowlist of routes, and every
   handler checks `container_id` against the request's notebook:
   - read: list, changes, objects and envelopes of that notebook;
   - append: those, plus creating a page and saving a new version of a page. The server can't
     see that a version only appends, so the bridge's append-only rule stays local. The server
     does enforce that a scoped device never deletes, moves, renames or changes membership,
     comments, attachments or share links.
   - Rate limit per device on the server (60 a minute by default). Every request is audited
     server-side with the device ID (`device.mcp.*` events, no content).
5. **Revocation and expiry.** The member, a notebook steward or an org admin revokes the device
   in Settings or the member list. Expiry is checked on every request. Suspension, SSO logout and
   directory deactivation end it like any device of the member.
6. **Hosted.** Multi mode admits only scoped devices for MCP. The cell checks (`home_region`,
   `OrgServes`) apply to the device's org like any credential, and the cross-org matrix gains the
   scoped-device credential type.

## Tests that gate it

- A scoped device reaches only its allowlist and its notebook, refused on every other route
  (a router-driven test like `TestExportOnlyAdmitsOnlyTheExportRoutes`).
- A read device can't write. An append device can't delete, move or change members.
- Expiry, revocation, member removal and org suspension each end access at once.
- The device's envelopes open only the paired notebook's keys.
- The cross-org matrix with the scoped-device credential.
- `TestHostedRefusesTheBridge` changes to: a password bridge is refused, a paired one works.

## Open questions, with recommendations

1. **Write scope.** Should append also allow editing existing text? Recommendation: no. Ship read
   and append; add "edit" later as a separate scope.
2. **Who may pair in a team notebook?** Recommendation: any editor for append, any member for
   read. A steward can see and revoke every agent device on the notebook.
3. **Self-hosted.** Recommendation: the password bridge stays in single mode for one release with
   a deprecation notice, then pairing becomes the only way in both modes.
