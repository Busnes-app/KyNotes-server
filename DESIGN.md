# KyNotes Server Design

## 1. Purpose

KyNotes is a self-hosted, zero-knowledge note service. It stores encrypted
structured note documents and encrypted attachments, synchronizes them between trusted
clients, and supports small teams of fewer than 20 people.

The server is a Go application distributed in a Docker container. It stores
metadata and ciphertext, but it must never need plaintext note content,
attachment content, or private encryption keys.

The public `GET /healthz` returns cached `ky.health/1` dependency health for
startup readiness and SQLite connectivity: 200 when both pass, 503 otherwise.
Responses contain fixed check names and statuses, without error details or
user data. `GET /livez` retains the alive-only response; `GET /readyz` retains
its existing startup-readiness response, to which multi-tenant mode adds one word
while no replica can read KyIdentity's organizations.

## 2. Initial scope

The first release includes:

- Account login using KyPassword's authentication and key-management
  contracts.
- Web, Android, and iOS clients. Desktop is deferred.
- QR/deep-link device pairing with device-wrapped keys.
- Encrypted workbooks, folders, structured notes, and attachments.
- Explicit sync selection for workbooks, projects, and teams.
- Near-real-time HTTPS synchronization with offline support.
- Personal inboxes and personal workbooks.
- Projects as top-level containers.
- Teams, roles, encrypted collaboration, activity history, and notifications.
- Tasks represented in Markdown with YAML front matter and checkboxes.
- Push notifications through the existing KyPost model, with pull fallback.
- A single-directory self-hosted storage and backup model.

Templates, web clipping, rich media editing, and desktop
clients are designed as later phases unless required by the client teams.

## 3. Product model

### Containers

- A **Workbook** is a personal top-level encrypted container for folders,
  notes, tasks, and attachments.
- A **Project** is a separate top-level container. It may contain notes, task
  data, folders, and attachments.
- A **Section** is an encrypted `folder` object inside a workbook. Its payload
  `{type:"section", title, color, order, group?}` is ciphertext; the server sees only the kind.
- A **Section group** is also an encrypted `folder` object, payload
  `{type:"group", title, color, order, group?}`; a section's or group's optional `group` names
  its parent group. Groups nest at most 4 deep. A missing parent, a cycle or a chain past the
  cap shows the item at the notebook root, without writing anything; deleting a group first
  moves its sections and groups up one level.
- A **Page** is an encrypted `note` object. Its payload carries `section` (a section
  object ID), a fractional `order` key and an optional subpage `level` (0-2; missing is 0). The
  client displays each page at most one level below the page before it, never below a page
  from a different stored section (Quick Notes orphans of a deleted section), and writes `level` only
  when a page is indented, outdented or moved, so each page owns its placement and no shared
  manifest is written. Pages without a live section appear in the client's virtual
  Quick Notes section; deleting a section never deletes pages. The first reorder of a
  section that holds legacy unordered pages renumbers every page in it: a one-time burst of
  writes, which other open devices may see as one conflict and from which the server can
  infer that those objects share a list.
  The page list shows each page's title, the first lines of its decrypted text and the time its
  current version was saved. Title and text come from the payloads the client already decrypted;
  the time is the server's own `created_at` for that version, returned as `X-Kynotes-Saved-At` on
  object reads. No snippet, title or plaintext is sent to or stored by the server.
- A **Team** is a membership and key-management container. Teams contain
  shared projects and shared notes.
Each container has its own encryption key and explicit device sync selection.

### Notes and tasks

Notes are versioned structured documents edited in the client. Markdown and
HTML are import/export formats only; the encrypted note payload is a versioned
editor document so formatting, images, and comment anchors do not depend on
re-parsing text.

Every new or edited page body is `kynotes.canvas.v1`: positioned rich-text boxes
(BlockNote block arrays) plus ink strokes as flat `[x, y, pressure]` arrays, all inside
the object ciphertext. Older BlockNote, Tiptap and Markdown bodies open as one box at the
origin and are rewritten only when edited. Clients clamp and cap decoded canvas input and
refuse new ink past 9 MiB of serialized body. Decrypted images display from `blob:`
URLs, so the server CSP allows `img-src 'self' data: blob:`.

The task screen provides:

- A global personal view organized by date.
- Views scoped to a personal workbook.
- Views scoped to a project or team.
- Due dates, recurrence, priority, status, assignee, subtasks, and reminders.

The personal inbox is a normal encrypted inbox folder. Captured Markdown can
later be moved into another folder, workbook, or project, or converted into a
task by the client.

## 4. Security model

### Authentication

KyNotes reuses KyPassword's client-derived authentication, KDF, login,
lockout, session, and recovery contracts. The server receives and stores only
the authentication verifier required by that protocol.

All application communication uses HTTPS. Push delivery may use FCM or APNs;
push payloads contain notification metadata only and never note content or
keys.

Task reminder push is opt-in per task (`push:yes` beside `remind:`) and per account and browser. The
browser sends the server only `{id, at}`: an HMAC id derived from the identity, which the server cannot
link to a page, and a UTC minute. At that minute the server sends Web Push (VAPID, standard library
only) with an **empty** body to the account's registered browser endpoints, which must belong to a known
browser push service (Google, Mozilla, Apple, Microsoft); the service worker shows a fixed "A reminder is
due". This deliberately leaks reminder times, their count and the owning account to the server, and push
delivery metadata to the browser's push service. The `kynotes.changes` payload contract is unchanged.

A browser subscription belongs to the sign-in that made it, and each visit moves it to the current one.
Signing out, signing out everywhere, a KyIdentity logout of that sign-in, a password or identity
change elsewhere, a reset, a recovery, disabling or removing the account, and deleting its organisation
delete it, in the same transaction. The sender asks again right before each request whether it is still
there; a push that was allowed just before the sign-out still arrives, and it is empty. A restore that
revokes the sessions deletes every subscription. A session that runs out does not, but the subscription ends 30 days after the sign-in at
the latest. While the organisation is stopped or the person is paused it is kept and nothing is sent. The row
keeps the sign-in's names (issuer, client, subject, `sid`), because the session's own row goes sooner.
The release that brings this (migration 0045) is not rolled out side by side: every old server, its reminder
worker included, stops before the first new one starts (`docs/DEPLOYMENT.md`). An old one knows none of these
rules and would send after a sign-out. A subscription that names no sign-in, as every one from before this
release, gets nothing until the browser's next signed-in visit renews it.

### Single sign-on and directory trust

OIDC login verifies signed ID tokens using `ky-primitives/oidcverify`, binding the
configured issuer, client audience and a one-use login nonce. Existing local usernames
are adopted only by trusted directory provisioning; the login callback never silently
links them. Directory events use `ky-primitives/syncauth` signatures and a durable event
ID and resource revision admitted in the same SQLite transaction as account changes,
credential revocation and audit. Failed applications can retry; identical deliveries
acknowledge the committed revision without repeating account changes.

### Encryption

Encryption and decryption happen in clients. The server stores:

- Encrypted container key envelopes.
- Encrypted structured note-document blobs.
- Encrypted attachment blobs.
- Encrypted collaboration and audit details.
- Non-sensitive routing metadata required for synchronization.

Each container has a randomly generated content-encryption key. That key is
wrapped for each authorized device and member using public-key envelopes. A
device can decrypt only the containers explicitly enrolled on that device.

Each user holds a versioned X-Wing/HybridSig identity (with a classical read key), represented on the server as a
`devices` row with `platform = 'identity'` and an unusable `secret_hash`. Its
private key is wrapped (AES-256-GCM, AAD `kynotes/identity/v1` || user ID) under
a `userKEK` that the browser derives from the same PBKDF2 output as the login
verifier, with HKDF label `kynotes/user-kek/v1`. The server stores only the
wrapped key and never sees `userKEK`. The browser derives at 600 000 PBKDF2 iterations and refuses
fewer, except to sign in to an older account (at least 100 000) it has not pinned, which
it then upgrades in place with its password copy (`POST /auth/login-upgrade`). The wrapped key is returned only in the
bodies of local password login and step-up, never by `GET /me/identity`, so a
session cookie alone yields no offline-guessing target. The browser caches it
in the IndexedDB vault with the other device secrets; "Forget this device"
clears it. On a self-hosted server logout keeps it. On a hosted one, where the next sign-in brings the
key back from KyIdentity, "Sign out" removes it from the vault, and keeps only what is no secret there
(colleague key pins, key states). The key itself says whether it may go: the vault marks it once this
browser opened the server's copy with the subkey from KyIdentity, or the server took a new one (`fromKeyring`), and takes the mark
back once a sign-in shows that the key can't be delivered as things are. Each sign-in sets it anew: the first page of one takes an earlier one's back, also without a session mark (an older server's), and a page that couldn't write that removes no key. Only the browser's latest sign-in may set it: the key first carries that session's mark,
then the server still names that session, and the write checks the mark again; a tab of an earlier sign-in starts anew instead, and leaves the later one's cached subkey alone. One transaction over keys, pages, queue and uploads removes it only if it is
this person's, carries the mark, and nothing unsent of theirs is here (`releaseIdentityKey`), also from a record under an earlier username. It needs no
crypto program and no network. Otherwise the key stays, sign-out asks first, and the signed-out page says why and
starts no sign-in by itself. A page that is just starting hears a sign-out in another tab, or finds its cookie or its
session on the list of ended sessions inside the write's own transaction, and brings no key back. That list (the last 16
session marks) is written in the transaction that removes the key, so it holds after the server has ended the session and
the cookie is gone. Who signed out of a single sign-on session on purpose isn't signed in again by itself: every tab shows the signed-out page until
the click on "Sign in", at most 15 minutes. A tab that follows another one's sign-out closes its notes before it asks for the next page.

If the subkey a hosted sign-in just delivered doesn't open the server's copy but this browser still holds the account's key, the
locked page offers to store it again under that subkey. The person confirms at KyIdentity, and the key signs which copy it replaces,
with what and in which sign-in, so the identity stays the same, nobody without the key can replace the copy, and of two browsers one wins
(`PUT /api/v1/me/identity/keyring`). Notes, shares, sessions and devices stay as they are. This browser's key stays, without the
mark, until the page has loaded again and opened the new copy from the server.

A hosted sign-in that is ended elsewhere on purpose removes the key too: any logout from KyIdentity but `org_not_active`, also
`sign_in_again`, after which a phone keeps its data; the person signed out everywhere; or the account was disabled, removed or
erased, also after the sign-in had run out or been revoked (a restore revokes all) or its organization was stopped. One that only ran out, an outage and a stopped organization remove nothing. In the transaction that ends the sessions the server notes the hash of each one's
token and its mark (`ended_sessions`, migration 0050, 30 days; no person, and it outlives the account), and the start-up
session check of the browser that holds that session's cookie answers 401 with `reason: "ended"` and the mark. Only a check that says it
is a page's start (`X-Kynotes-Start`) hears it; any other gets a plain 401 and leaves the cookies to the next start. The session's
cookies last as long as the session, at most a day, so the hosted page's browser also holds the token's hash for 30 days
(`kynotes_last_session`, HttpOnly, only for `/api/`): it signs nobody in, and says no more than which session the question is about.
The cookies go with the answer, so it is said once; the page notes the mark in `localStorage` before it removes anything, and tries
again at every start until a removal finished. The vault keeps beside the key the mark of the hosted session that used it last, and only that
key goes, under the same rules as at a sign-out here; a key without a mark stays, and gets one at its next sign-in.
If it has to stay, the page says so and starts no sign-in by itself. Limits: a closed browser keeps the key until Notes is opened there
again, after 30 days it can't tell any more, and in a browser several people use only the last one's session is asked about.
If somebody withdraws their Notes key at KyIdentity through its API and the session is ended before the next sign-in, this browser
still takes its copy for one that comes back and removes it, although it was the last.

The vault never holds the login verifier (`authSecret`): what a
device keeps can open its notes but cannot sign in or step up, so a reopened tab asks for the
password before its first step-up. In secure contexts the vault stores the private key
encrypted under a non-extractable WebCrypto key kept in the same record; that is not
at-rest protection (browsers write the key's bytes into the same profile and page script
can call `decrypt`), it only keeps the raw key out of the record's plain values. The web
app needs WebCrypto, which browsers expose only over HTTPS or on localhost: elsewhere it
says so and does not start (no pure-JS cipher or `Math.random` fallback), so the vault's
unwrapped `plain` mode (`identityStorage`) is no longer reachable; without IndexedDB
the browser holds no identity. "Forget this device" keeps the encrypted save queue. Identity rows never authenticate as a device,
are not listed, revoked or selected through device routes or directory
deactivation and role changes, and are excluded from the device-envelope save
gate. No password-wrapped identity is created while someone other than the
user knows the password (`users.password_admin_known`: admin create and reset,
bootstrap, `user add`), and no local password step-up admits an identity action
(identity creation, envelope writes, rotations, invitation keys; `409
password_change_required`), so that password never acts for an SSO user's
device-only identity. The user's own password change or recovery clears the
flag, and the browser then creates the identity under the new password. On an
account that signs in through KySignOn, changing a password an administrator set
also needs a KySignOn confirmation of that request, so the administrator cannot
clear the flag by changing the password. A local-only account has no second proof:
until its user changes the password, whoever set it can act as the user. That is
an accepted residual of administrator-set passwords. The change revokes every
other session and device credential of the account in the same transaction. Envelopes are v4 HPKE base X-Wing (0x647A), HKDF-SHA256, AES-256-GCM with
ML-DSA-65 + Ed25519 sender signatures; both halves must verify. Organization,
container, generation, device IDs and version are bound into HPKE and the signed
message. Stored v2/v3 classical envelopes remain read-only. The explicit Settings
upgrade preserves the classical read key and envelope history, replaces recovery
copies, and retires future keys. Every approved keyed member upgrades before a
steward mints the next generation. `docs/PQC.md` owns exact encodings, upgrade
semantics, browser WASM/CSP and interoperability checks. The existing steward,
pin and generation-floor trust rules below apply to all envelope versions.
A password change
re-wraps the identity in the same transaction. Recovery and administrator
password resets remove only its password copy and write an audit row (an administrator
reset also revokes paired device credentials): another
browser or the recovery code still restores it, and nothing re-wraps it under the
new password until the user's own password change re-adds the copy from a browser
that holds the identity (not on an account linked to KySignOn). Only the user deletes an identity: the self-service reset, behind a
user-action step-up and a compare-and-swap on the identity the browser saw, swaps
it in one transaction for a new one with a new recovery copy (and, for a password
account, a new password copy, as on a first identity; an account linked to KySignOn
never gets one, from any session), deletes the old envelopes,
copies and link requests, and revokes the account's other sessions and paired
device credentials with their envelopes (except a last copy of a key, which stays). It refuses the old identity's own key. Like a member
removal, it advances the key generation of every keyed container the user belongs to, so a stolen
browser holding the old identity opens nothing written afterwards: the new generation has no
envelopes and takes no writes until a steward mints it. A steward's browser mints on its next
open and wraps the team's history for the new key in the same pass. An account may reset at most
three times a rolling day, so one member cannot keep a team waiting, and owners and admins see in
the member list and on the waiting notice who reset and when. Personal notebooks are then lost, and
stewards re-share team keys. An SSO session creates a
device-only identity (`wrap_alg = none`) after a KySignOn confirmation of the
request; no password copy exists on the server, and other
browsers receive it by device linking. A password never unlocks or re-wraps it.
Every account may also keep a recovery-code copy: the identity private key sealed
in the browser under a key derived (PBKDF2-SHA256, 600 000 iterations) from a
one-time 128-bit code the browser shows once. The server stores the copy, never
the code. It hands the copy only to a session of the same account behind a
user-action step-up (for an SSO browser holding nothing, a KySignOn confirmation
of that request), audits each fetch and rate-limits it, and answers the same 404
whether the account has no identity or no copy. A new code replaces the copy by
compare-and-swap, so the old code opens nothing on the live database. The code
is 128 random bits written as 28 Crockford base32 symbols with a 10-bit
checksum; `testdata/protocol/recovery_vectors.json` pins the format.

An owner or admin mints a container's content key for each key generation
through `POST /containers/{id}/key-rotations`. In one transaction it advances
the generation and installs envelopes for the caller and every active member
identity. Envelopes are insert-only per container, generation and recipient.
The one exception is a member's own identity envelope, which that member may
re-wrap but never write first: a steward or an accepted invitation supplies
it. Recipients must be live devices or identities of active members. Any member
may write envelopes for its own paired devices; owners and admins may write for
any member. Envelope writes and rotations need a fresh step-up: a password re-proof for
local sessions, a KySignOn confirmation of the exact request for SSO sessions. A container has no key until its first rotation (`containers.shared_generation`, the first keyed generation); until then it takes no content, name or envelope, and it is created without a name. Afterwards a write needs the writer's own identity to hold an envelope at the current generation. Both gates also need a live membership, and
the write transaction checks them again. Object saves also recheck the writer's
role there; comment and attachment writes recheck only the gate.

The web client seals and opens every container's content only with its container keys; no content key
derives from the login secret. A notebook gets its first key when it is created (team keys P5; a
notebook whose first key was never minted is read-only until its owner's next open mints it, and only
once the owner's identity is recoverable: a password copy or a recovery-code copy exists). A row opens
only with the key of its own generation, at or above the container's first keyed generation
(`sharedGeneration`); a missing, malformed or older generation gets no key, so it
fails closed. A member without the current key
cannot change anything there: pages, sections, groups, moves, deletes,
comments, attachments and conflict copies are disabled and their handlers refuse, so no
empty object is created. Edits already in progress when the key went missing
wait in the encrypted local queue at generation 0, sealed with a key derived from the identity (HKDF label `kynotes/waiting/v1`), are never
uploaded at that generation, and are resealed under the current key when keys arrive. Every content write and name change carries `X-Kynotes-Key-Scheme: shared-v2`; a tab from an older build is refused and told to reload. A container meta `PATCH` must carry
`keyGeneration` equal to the current generation; a missing, zero, old or future
value is refused inside the transaction with `409 already_exists`, so a stale
tab cannot seal a name under a retired key. The same transaction checks the
caller's live writer role and updates only at the request's `baseVersion`; a
stale base is `409 version_conflict`, so concurrent renames never overwrite
each other. Conflict listings report each
copy's `keyGeneration`. Owners and admins mint keys only through rotation;
envelope `PUT` may add a member to any shared generation that already has
envelopes (history for newcomers) and never mints one. Envelopes are sender-authenticated:
a browser accepts a key only from its own identity, from a current owner or
admin whose identity matches its pin, or, for a generation below the device's high-water mark, from a pinned
identity it took keys from in this notebook before. The first key per generation
wins, its SHA-256 is stored add-only on the device, and a different key for
that generation is a refused conflict. A key whose SHA-256 is stored may come from anybody pinned, at the mark too.

A pin says which key a person has, in every notebook. Whose word counts in one is a list of its own there
(`KeyState.holders`), because the role is only the server's word. Once a browser holds a key of a notebook, an owner
or admin who isn't on the list is treated as somebody it never saw: hosted asks whether that person manages the
notebook now, and separately for the fingerprint to be compared; a single-tenant browser names them with it. A
browser from before the list starts it with whoever's envelope opens to a key it already holds. Nobody proven is an
empty list, and the next owner or admin is asked about once. A pass that was rolled back or refused starts no list.

A browser also leaves a **sender note** for each envelope it accepted from somebody on that list, never about
anybody else: which public key sealed it, signed by its person's identity for exactly this container, generation, recipient, sender and envelope
(`PUT /containers/{id}/sender-notes`, `docs/PQC.md`). The server checks that signature, keeps the first note beside the
envelope (`key_envelopes.sender_note`) and shows it to that person alone. It needs no confirmation: a note gives nobody
a key. A browser that knows nothing of the notebook opens the noted envelopes with it, so it reads the notebook also
after whoever shared the keys has left; from the first envelope that opens this way, or from its own, it counts as
knowing the notebook, and other owners and admins are asked about. From then on a note opens its one envelope and
does nothing else: it pins nobody and puts nobody on the list. A browser that knows the notebook uses a note only
where the key inside is one it already accepted. The MCP bridge doesn't read notes yet.

Known limits. First contact still believes the server, so a browser that was deceived then may leave a note about a
false admin, which another new browser believes as it would have believed the server; one that knows the notebook never
does. Someone who hasn't opened the notebook since before whoever shared a key left has no note, and that key stays
closed for their next new browser. A key a browser never saw, from somebody who has left and isn't on its list, stays
closed there and isn't asked about. A list made from memory older than the list believes a pinned member who holds an
old key, if that member works together with a dishonest server. Whoever is on the list stays on it after losing the role, so a server that calls
them admin again is believed. An older generation without an accepted key stays closed; the notebook says how many pages
that concerns and whom to ask.

Pins are trust-on-first-use and
add-only: replacing one needs an explicit confirmation showing both
fingerprints, and a decline is remembered for the session, per member and key.
A pin write that conflicts with a pin another pass stored meanwhile writes
nothing and stops that pass before any envelope is uploaded. That high-water mark
is also the floor for what the server reports: a `keyGeneration` below it, or no
key at all once the device accepted one, pauses writes ("The server reported an
older key state for this notebook than this device has a key for"), so a server cannot
roll a notebook back to a generation older than a key the device holds. A generation the
server only reports is never remembered.

The browser keeps all of this (pins, confirmed keys, key states and the lists of who gave it keys) in a vault row of its
own under the account's user ID, not under the username: a new username loses none of it, and whoever gets the old
username finds nothing. What earlier versions kept under usernames counts at once and moves into that row with the next
write, in one transaction. If two such rows disagree, neither is believed: the member's key counts as changed and
unconfirmed, so the person is asked, and that notebook key is refused until "Forget this device". The identity key
itself stays under the username.

What a pass accepted is stored before anything of it is used: before a note leaves, a key is sealed for somebody or
the notebook opens. New pins, digests, mark and list are one write, which compares the stored mark and digests with
what the pass started from. If another tab learned more meanwhile, nothing is stored and the pass runs again from the
memory as it is now. Where storage takes nothing, the keys work in that tab alone, count there as known, and no note
is left; people met for the first time are then not accepted at all. A browser's open tabs tell each other a
generation only once its key is stored. Of a key a tab couldn't store the others learn only that the generations
before it are retired, and store that at once. A report above the high-water mark retires the
device's own generation: no new content, no invitation and no first key is sealed with it or an older
one again, also if the server goes back to it. What was written with them stays readable, so they are
still wrapped for current members. An owner's or admin's browser that holds it retired makes the
next key instead of sharing the old one, which opens writing for everybody. One wrong
number so costs the notebook a new key, at most one more per other open tab, never the notebook. A device with a
post-quantum identity accepts an envelope of the older kinds only below the mark, as history.
This applies to every container. Relabelling a notebook as personal or team changes nothing, because `kind` and `teamId` never decide keys. A team's first key is minted for every member with an identity; members without one are wrapped by a later sweep.

Content (pages, sections, groups, comments, attachment bytes and metadata, notebook names) is
sealed as `0x02 ‖ nonce(12) ‖ AES-256-GCM(subkey, nonce, plaintext, AAD)`, with
`subkey = HKDF-SHA256(containerKey, salt = containerID, info = "kynotes/content/v2", 32)`. The AAD
is four fields, each `uint16 big-endian length ‖ UTF-8 bytes`: `kynotes/content/v2`, the container
ID, the bound ID and the kind. Kinds and bound IDs: `object` (any page, section or group) bound to
its object ID, minted before anything is sealed; `comment` bound to the page it is on;
`attachment` and `attachment-meta` bound to the page the attachment was uploaded for (comment and
attachment IDs are minted by the server after sealing, and the client only lists and opens them
through that page); `container-meta` bound to the container itself. So a server cannot serve one
object's ciphertext as another's, a comment or attachment as a page or as a child of another
page, or a name as content. Share links keep their own random one-off key and are unchanged.

Content written before this format (v1: `nonce(12) ‖ AES-256-GCM` under per-label subkeys, no
AAD) stays readable until its notebook migrates; writes are always v2. A v1 blob's random first
byte may be `0x02`, so a reader tries v2 first and falls back to v1 only when allowed. Migration
runs in the client, since the server cannot decrypt: every save writes v2, and a writer (owner,
admin or editor holding the current key) runs a background pass after each notebook load. The pass
re-saves every object read as v1 through the normal versioned save (a conflict skips it, the next
load retries). Comments and attachments cannot be re-sealed in place (no update route,
server-minted IDs, page bodies cite attachment IDs), so a migrated page carries `legacy`: each v1
child that opens, by ID, mapped to the SHA-256 (lowercase hex) of its ciphertext as stored, with
attachment bytes downloaded and hashed by the client. A new page carries `legacy: {}`. A v1 child
opens only while its page has no `legacy` field and the notebook is not migrated, or when its
digest matches its pin; an attachment's metadata has its own pin (`att_…/meta`), so neither its
bytes nor its name and type can be swapped in from another attachment. Once every object is v2 and every page carries `legacy`, with nothing
unreadable, the pass writes the notebook's name as v2 with the marker `{"name": …, "objects": 2}`.
That write is the commit point: an interrupted pass leaves a readable mix that the next load
continues. New notebooks are named with the marker from the start.

A client that opens a v2 name carrying the marker refuses, for that notebook, v1 objects, v1 names
and unpinned v1 children, and pins that fact in its per-user, per-notebook key memory (the vault's
`keyStates`; the MCP bridge's `trust.json`). A server that later serves a name without the marker
is refused like a key rollback: the browser hides the name and says so, the bridge refuses every
tool. Viewers never migrate; they follow the marker. Residual risks: a server can still roll an
object back to an older v2 revision of the same object (no revision tracking), swap one page's own
comments, or attachments older than the digest below, among themselves (they are bound to the page, not to their own IDs), and show a pre-marker
copy of the name to a browser that never saw the marker; the migrating client pins whatever v1
children the server serves at migration time (trust on first use). An older client writing v1 after
the marker produces content every migrated client refuses.

Attachments use authenticated encryption. Deterministic/convergent
encryption is permitted for attachment deduplication. This intentionally leaks
equality of identical encrypted attachments; the tradeoff is documented in
the security model.

Attachments accept arbitrary binary bytes. Clients encrypt the content and all
attachment metadata, including filenames, MIME types, dimensions, and
plaintext sizes, before upload. The metadata also holds `ciphertextDigest`, the SHA-256 (lowercase
hex) of the sealed content, and a client that finds one refuses other bytes than those. Attachments
made before it have none and stay readable. The server sees only routing data and
ciphertext properties required for transport and storage.

Attachments are immutable and content-addressed by their encrypted digest.
Deduplication is scoped to a container. Uploads use resumable sessions and
expire after 15 minutes when incomplete, and 24 hours after they start however
active. An upload in progress holds its declared size against the quota of the
container's owner and team. Abandoned uploads remain visible to
the user until they expire. Attachments synchronize separately from notes and
are optional additions: a note saves even if its attachment upload fails or
never completes. Clients download attachments lazily. Image attachments must
include a client-generated preview, stored as a separately encrypted blob.

Attachment access inherits the permissions of the containing project. When a
note is deleted, all current and historical versions are deleted and their
attachment references are released; only attachments that note referenced and
nothing else links are deleted. An app that removes an attachment from a page names the version that no longer
shows it; while that is the page's current version and no conflict of it is open, the attachment is deleted
once nothing links it, otherwise nothing changes. Without a version only the link ends. Linking a deleted attachment again
brings it back, within the quota, until its file is gone. A blob is deleted when no note references
it and the garbage-collection retention period has elapsed. The sweep re-checks
references in the transaction that deletes the blob, and a save that reuses a
blob restarts its retention period. Garbage collection
is controlled globally and uses a configurable retention period. It may be
disabled, with unreferenced storage growth as the explicit trade-off.

### Device linking

A browser that does not hold the account's identity asks a trusted browser of the same account
for it. The server relays only public keys and one sealed bundle (`/api/v1/me/link-requests`,
migration `0024_device_linking.sql`). The newcomer first posts a commitment to its one-time
X-Wing/HybridSig key; the trusted browser claims the request with its own one-time key; the newcomer then
reveals its key, which must match the commitment. Both screens show a six-digit check code over the
account, the request and both keys. The newcomer confirms its code; the approver types the
code shown on the newcomer's screen, so a click cannot replace the comparison. The newcomer pins
the approver's key before it reveals its own, and a failed reveal ends the attempt. The commitment means a relay
cannot pick a key to fit the code after seeing the other one. Only then is the identity private key
sealed to the newcomer, after a fresh
step-up, and collected once (a CSRF-protected `POST …/collect` the newcomer polls). Requests are per user, single use, expire after ten minutes (checked in the step's transaction), need a
live session of that user on both sides, are rate-limited (creation with device pairing, collect polls
by `ratelimit.link_poll_per_minute`) and are audited, except collect misses.
Recovery, an administrator reset and the self-service reset delete the account's open link requests
in the same transaction.

The commitment is `SHA-256("kynotes/link-commit/v2" | newcomerKey)`. The check code is the first four
bytes (big-endian) of `SHA-256("kynotes/link-check/v2" | userID | requestID | approverKey |
newcomerKey)` mod 10^6, so it binds the account, the request and both one-time keys in order. This is
the published commit-then-reveal pattern for authenticating a key agreement with a short
authenticated string (SAS): Vaudenay, "Secure Communications over Insecure Channels Based on Short
Authenticated Strings", CRYPTO 2005, LNCS 3621, pp. 309-326 (doi:10.1007/11535218_19), §4 and
Appendix A (Diffie-Hellman over SAS-based cross-authentication), and ZRTP's hash commitment and SAS,
RFC 6189 §4.4.1.1 and §7. As in ZRTP, the party that commits (the newcomer, ZRTP's initiator) reveals
its key only after receiving the other's (the approver, ZRTP's responder), so an attacker gets one
guess per attempt: Vaudenay's Theorem 5 bounds a one-shot attack by 2^-k + ε for a k-bit SAS, and
RFC 6189 §7 makes the same point for a 16-bit SAS. Six digits give 10^6 ≈ 2^20 values, so relay
success without the user's help is about 2^-20 (10^-6) per attempt; across attempts it adds up
(Vaudenay's Lemma 6), which the three-live-requests cap, the rate limits and the visible failure of
each wrong code keep small. The code and commitment differ from those papers in detail: the code is a
hash of public values rather than Vaudenay's XOR of committed nonces or ZRTP's hash of the shared
secret, and the commitment is a plain hash (as in ZRTP), not the extractable or equivocable commitment
Vaudenay's proof assumes.

The v3 bundle uses HPKE base X-Wing and a HybridSig proof under the approver's
one-time key, whose complete public encoding the SAS covers. Both signatures
are verified before decryption. Info and AAD bind the account, request, identity
row and both complete public keys. `docs/PQC.md` defines the exact format and
sizes. Existing v1/v2 linking attempts restart after upgrade; historical
container envelopes remain readable independently of the linking transport.

### Device enrollment and revocation

Enrollment is initiated on the authenticated website. The web client creates
a QR code or deep link containing a short-lived, single-use pairing token. The
mobile client scans it, creates or exposes its device public key, and receives
only encrypted device-wrapped key envelopes.

The server derives device identity and fingerprints from the registered public
key rather than trusting client-provided identity fields.

Revoking a device marks it revoked and deletes its server-side key envelopes,
except the last copy of a notebook key: an envelope whose container and key
generation keep no other envelope that someone can open now, on a signed-in device that has
selected the notebook, of an active account that is an approved member, or for such an account's identity
while its private key can be recovered (password, recovery code or suite keyring; a
password reset takes the password's copy away first). In doubt an envelope does not
count, which only keeps more. That copy stays, so no change
of access destroys a key; only erasing the account, or a rotation that replaces
the key, removes it. Removing such a device answers 204 as any removal does, with
`X-Kynotes-Kept-Keys`: the notebooks a copy was kept for, also ones without content. Deselecting a
notebook on a device deletes and keeps the same way; the device can fetch a kept
copy only once the notebook is selected again. Disabling an account revokes
its devices and sessions and deletes no envelope. The client must delete local key
material and wipe local encrypted storage on the next successful connection. Local
memory and browser storage wiping are best effort.

Recovery uses an exported recovery code. Using recovery revokes all device
keys and all active web sessions, and removes the password copy of the user's identity key; the
identity, its envelopes and its recovery-code copy stay. The recovery code is single-use and must be
replaced after successful recovery. Existing devices must be enrolled again.

### Teams and revocation limits

Team content uses team-specific keys. Membership changes rotate keys for future
content and re-wrap them for the remaining members. Removed members cannot
decrypt new content after revocation. Removing a member, whether by a team
owner or admin or by a server administrator, revokes the team and child-workspace
memberships, advances their key generations, deletes the member's envelopes and
device selections there, and deletes the pending invitations that member issued.
A steward then rotates to a new key for the remaining members. An invitation may
carry envelopes for the invitee's identity; creating it then needs a local
password step-up; invitations from SSO sessions carry no envelopes. They are installed when the
invitation is accepted, only while the generation is unchanged and the inviter
is still an owner or admin of the live container. Accepting checks the invitation's invitee and expiry inside that transaction. Removing a member deletes pending invitations addressed to them, and accepting is audited. A member who was removed is admitted again by reactivating their revoked membership, with the new role and no keys. A team admin may remove another admin only when its own invitation admitted that admin's current membership; owners and server administrators may remove any non-owner. Invitation creation is rate-limited per account. Envelopes of expired invitations are deleted by the periodic garbage collection.

Previously downloaded plaintext cannot be recalled. This is an inherent limit
of end-to-end encryption and is treated as best-effort revocation.

Team roles are owner, admin, editor, commenter, and viewer. A member the server administrator added (`approved=0`) receives no envelope and is not required by rotation until a steward approves it; invitations admit approved members. It holds the `viewer` role meanwhile (`pending_role` keeps the role approval grants; migration `0027_pending_viewer.sql` triggers refuse any other pending state), so no write or delete reaches it either. The server
enforces membership and operation authorization without decrypting content.

Comment deletion is available to its author and the notebook's owners/admins, while they
remain approved members of its live notebook and page. `DELETE /api/v1/comments/{id}` needs
an everyday session and CSRF; application administrators receive no content authority.
Deletion atomically clears ciphertext and mentions, keeps a tombstone for authorized retries,
releases quota and records `comment.delete`. Removing a member retains their comments.

## 5. Storage architecture

Use SQLite for metadata and an encrypted filesystem blob store for content.
The instance owns one configurable data directory containing the database,
encrypted blobs, key envelopes, sessions, audit records, and configuration.

The directory can be copied locally with the server stopped. Sealed disaster-recovery
capsules snapshot the live SQLite handle and include effective deployment secrets,
recovery public key, configuration and blob inventory. `ky-primitives/recoveryclient`
owns sealing, pairing, destinations, retention and scheduling. The product validates
restored table counts, keys and inventory and revokes restored sessions, paired devices,
share links and pending invitations. Blob payloads
(note-version and attachment ciphertext) require separate mirroring and restoration.
A database-only restore does not establish that content is recoverable.

Comments and sealed share-link creation share a server-wide database admission budget (owner Q12).
After each complete write, under the SQLite immediate transaction, allocated non-free pages
must fit within 90% of `capsule.MaxExpandedBytes`; otherwise the whole write rolls back with
507 `storage_full`. Sealed share links use this gate (only sealed share links are created and
served). The reserve
leaves room for other records and capsule members; it does not replace the capsule's total
expanded-byte check. Backups warns at 80% and explains the admission ceiling. Comment deletion
releases its ciphertext immediately; revoked/expired share-link rows leave through GC.

The blob store should be content-addressed by the encrypted blob digest. This
supports deduplication, immutable versions, and garbage collection after
metadata deletion.

The server must not log plaintext, keys, recovery codes, pairing codes, or
full encrypted payloads. Logs may contain opaque IDs, operation types, and
timings.

## 6. Synchronization

All sync traffic uses HTTPS. The initial transport is ordinary request/response
API calls. Clients may use push notifications or short polling to learn that
changes are available, then pull ciphertext over HTTPS.

Each mutable object has a monotonically increasing server version. A client
save includes the version from which it was edited:

1. The server compares the supplied base version with the current version.
2. If they match, the encrypted update is stored as the next version.
3. If they differ, the update is rejected with a conflict response.
4. The rejected encrypted upload is preserved for manual client-side review.

There is no automatic merge. Clients can decrypt both versions and let the
user copy or replace content. This same rule applies to notes, folders,
Markdown task changes, and container metadata where practical.

Clients maintain local encrypted stores and indexes. Full-text search is
performed locally after decryption; the server does not search note content.

## 7. Collaboration and activity history

Collaboration supports invitations, membership management, roles, comments,
mentions, presence, notifications, and activity history after core sync.

Activity records contain server-visible routing fields such as container ID,
actor ID, event type, and timestamp. Event details are encrypted so only
authorized members can read them.

Presence is ephemeral and contains no note content. Notifications identify
the affected container or object without including plaintext.

## 8. Publishing

Public Sites are deferred. The initial release does not publish content or
expose plaintext through the server. A future publishing feature may let the
client decrypt selected content and explicitly upload a separate public export.

## 9. API boundaries

The API should be organized around these resource groups:

- Authentication and sessions.
- Device pairing, enrollment, listing, and revocation.
- Container and membership metadata.
- Key-envelope installation and retrieval.
- Encrypted object upload, download, version listing, and conflict retrieval.
- Attachment upload sessions, chunk upload, download, digest lookup, and
  garbage collection.
- Change notification and pull cursors.
- Team invitations, roles, comments, mentions, and activity records.
- Push registration and pull fallback.

Authenticated endpoints must distinguish web sessions from device credentials.
Operations that mint or destroy key envelopes require a web session and any
required step-up authentication, with one exception: a device from the hosted
native sign-in may make the first key of a notebook that only its person is in.
A device paired by QR code may retrieve only the envelope sealed for that device
and reads only its selected notebooks. A native device reads and writes the
content its person may, and retrieves the envelopes sealed for itself or for
that person's identity. Members, sharing, devices and accounts need a web session,
except that either kind of device can sign itself out (`POST /api/v1/devices/self/revoke`),
also while its organization or its person is paused.

## 10. Deployment and operations

The server runs in Docker behind a reverse proxy that terminates HTTPS.
Configuration is provided through environment variables or a mounted config
file. Secrets must not be stored in the content database.

Self-hosting requirements:

- One data directory for all durable state.
- Stop-before-copy backup procedure.
- Restore and integrity-check command.
- Configurable per-user and per-team quotas.
- Default 25 MB maximum attachment size.
- Audit records for authentication, device enrollment/revocation, sharing,
  recovery, the deletion of notebooks and comments, and administrative changes.
  Saving a page or writing a comment leaves no audit record, from the browser or
  a phone: there would be one every few seconds, and together they would record
  a person's working habits.
- Rate limits for login, pairing, uploads, and notifications.

Administrators use administrator accounts, which are separate from everyday accounts for good: they
manage users, quotas, teams, backups and audit access, hold no membership, identity, key or device,
and reach no content route.

## 11. Verification strategy

The Go server requires unit and integration tests for:

- Authentication and session revocation.
- Pairing-token expiry, single use, and rate limiting.
- Device enrollment and device revocation.
- Recovery-code use and global device/session revocation.
- Key-envelope authorization and container membership changes.
- Version checks and conflict preservation.
- Attachment size limits, digest deduplication, and encrypted blob storage.
- Sync cursors, retry behavior, and offline catch-up.
- Team role enforcement and key rotation metadata.
- Backup/restore integrity.

Clients require interoperability tests against the Go API, including QR
enrollment, encrypted object round trips, offline edits, rejected versions,
task front matter, resumable attachment uploads, lazy downloads, and cleanup.

Security tests must verify that server logs, API responses, SQLite records,
blobs, backups, and notifications contain no private plaintext or private
keys.

Capsule export is an admin/step-up/CSRF-protected POST, because snapshotting and sealing
are expensive audited operations. Read-only backup status remains GET. Failed runs count
toward the schedule interval; the pinned recovery client records attempts before preconditions.

## 12. Delivery phases

### Phase 1: secure core

Authentication, web sessions, device enrollment, encrypted workbooks,
folders, Markdown notes, attachments, versioned sync, offline pull/push, and
backup/restore.

### Phase 2: organization

Personal inboxes, personal workbooks, projects, task views, task metadata,
and push notifications.

### Phase 3: teams

Team membership, roles, encrypted sharing, key rotation, comments, mentions,
presence, activity history, and collaboration notifications.

### Later work

Templates, web clipping, richer media workflows, public
publishing, and desktop clients.

## Ciphertext mirror extension (Myslop #290)

`internal/mirror` uses the nested `github.com/Busnes-app/ky-primitives/offsite@v0.1.0`
module for file, S3, pinned SFTP and SMB transports. It streams all note-version and
attachment blobs, stores success acknowledgements in migration 0015, and fetches against
the restored database inventory. Credentials live in protected config and encrypted
capsules, never status/audits. Manual and scheduled capsule runs preserve independent
capsule/mirror results and pass snapshot inventory through possible concurrent GC.
`POST /api/v1/admin/backup/mirror` requires admin, step-up and CSRF; status includes
redacted mirror coverage. Offline mirror/fetch share the server directory lock.
No frozen crypto format, capsule v1 recipe, or product upload limit changes. Remote
history is retained; full restore is capsule, fetch-blobs, consistency-check, browser proof.

OIDC login admission is limited per client IP across route aliases. Pending transactions
are bounded with oldest-expiry eviction; capacity does not globally refuse new logins,
and eviction invalidates only that pending callback. CLI server mode rejects positional
commands after explicit subcommand dispatch, including the removed plaintext `backup` name.

IP-keyed rate limits resolve forwarded client identity only behind configured trusted
proxies, using the right-most untrusted X-Forwarded-For address. Untrusted senders and
malformed suffixes fall back to socket identity. Session-keyed limits remain user-keyed.

## SSO lifecycle extension (issue 13, first stage)

Migration 0016 binds users to issuer/subject and SSO browser sessions to
issuer/client/subject/sid and verified ID-token issuance time. The shared
`oidcverify@v0.7.0` verifier handles signed logout tokens at
`POST /api/v1/auth/oidc/backchannel-logout`. Durable replay admission, callback
fencing, scoped revocation and audit share one SQLite writer transaction.
Callbacks recheck their original five-minute deadline, active account and current
SSO configuration under that lock before committing a session and its audit.
Subject-wide logout preserves sessions issued after logout; exact sid logout
never widens to unrelated sessions. A token carrying both sid and subject also
covers older sid-less sessions for that subject, with the same issuance cutoff
and a mirrored callback fence. Session-aware issuers must supply a sid.
Verified tokens bypass the IP abuse bucket; malformed/unverifiable traffic alone
consumes it. Logout audits retain the JWT ID and actual session/device counts.
KyIdentity may say why in the token's `ky_reason` claim. `org_not_active` (the organisation was
suspended, scheduled for deletion, or lost this app) never revokes. The export-only sign-ins it names end as
expired at once, with a fence for those only, before anything is read and whatever the org's row says
(`auth.EndExportSignIns`): KyIdentity ends an export that way. For the others, in multi mode the server reads
the org directory before it answers, unless it already knows the org is stopped, and answers 503 when
it can't, so the logout is sent again. Deliveries that wait together share one read that began after
they arrived. The sign-ins are kept only if this server then refuses them already, because the org or
the person is off here. If both still look active, the person's own update is late or lost, and the
logout ends the sign-in it names as expired, with its fence. `sign_in_again` (KyIdentity was restored
from a backup) ends sessions and native devices as expired (`session_expired`), never as revoked. Without the claim, or with a value this server
doesn't know, the logout revokes, also a session an earlier `org_not_active` kept. In multi mode a stop
whose `org_id` is missing or not the account's own pauses nobody, in a logout or a directory update:
it revokes, audited as the mismatch it is.
Key failures retry a changed discovery JWKS URI, with discovery attempts bounded
to once per minute per configured issuer/client. Already-cancelled calls do not
start shared work. Admitted login/logout metadata verification detaches caller
cancellation under a 30-second budget, preserving cache fills on disconnect;
session issuance and logout revocation retain the original request context.

Device pairing tokens carry their authorizing session. Devices paired through
SSO require that parent session on every authenticated request, so logout,
expiry and configuration revocation cannot leave a derived credential active.
Existing linked-account credentials have no reliable origin and are revoked
once on upgrade; ciphertext and wrapped-key envelopes survive, and users re-pair
without replacing encryption keys. Independent local authentication remains
available. Issuer/client changes or disabling SSO revoke bound sessions and
commit their audit atomically. Identity lookup and trusted directory
linking are issuer-scoped.

This extends the frozen schema and pairing token with origin metadata; it does
not change client cryptography. See `docs/SSO.md` for the operator contract,
upgrade effects, replay response semantics and the implemented role/
reauthentication stages. Live deployment acceptance is still required.

## Versioned directory extension (issue 13, second stage)

Migration 0017 retains the highest applied revision and signed-body digest per
issuer/subject independently of the local user row. The signed bare SCIM User
receiver accepts `user.created`, `user.updated` and inactive `user.deleted`, with
`meta.version` formatted as `W/"N"` for a positive signed 64-bit integer. The
legacy unversioned envelope and batch resync are refused. Resync uses versioned
per-user events. Exact same-version/type/body retries return 200 without another
mutation; stale or conflicting revisions and reused event IDs return 422.

Inactive delivery disables a matching account and permanently revokes all its
current sessions/device credentials, including locally authenticated ones, in the
same transaction as revision, replay and audit (a native sign-in ends as expired, `storage.EndDevicesTx`:
only the disabled status itself tells a phone to erase). It preserves the user, ciphertext,
memberships and wrapped keys. Existing share links remain valid until expiry or
separate revocation; deactivation does not revoke them. An unknown inactive subject
needs only a tombstone.
An inactive update whose signed body has `ky_reason` `org_not_active` (this app was turned off for the
organisation, or for everyone) pauses the account instead (`users.status` `paused`,
`storage.AccountPaused`): it is refused wherever a disabled one is, as 403 `org_not_active`, and its
sessions, devices, role and due reminders stay. It writes no login-proof cutoff. The next active
update lifts it, and only that: until then an administrator can't change the account's role or status or
reset its password (409 `account_paused`), and its recovery code answers 403 `org_not_active`, unspent.
A replica older than this status reads it as disabled, so KyIdentity may send the reason only once every
replica knows it, and a rollback waits until nobody is paused (`docs/SSO.md`). `access_ended`, no reason, an unknown one, or a deletion revokes as above, also from
a pause. An account that is already disabled stays so.
SQL triggers prevent local activation or OIDC auto-provisioning through a retained
inactive tombstone. A higher active revision permits a fresh login; it never
clears credential revocation. Directory role sets explicitly replace the local account role; only the app role
`kynotes.admin` maps to admin, and every other set maps to user. Trusted directory
provisioning retains its explicit authority to link an unbound local username.

`POST /api/v1/sync/readback` authenticates a signed `user.readback` request whose
body names the subject. Signing the purpose and subject prevents cross-route or
cross-subject reuse because syncauth does not sign the URL. The audited response
reports actual local presence/activity and the last applied version from one
transaction; its audit identifies the probed subject and signed event ID. The
KySignOn suite sender currently reports readback unsupported;
this receiver endpoint requires a future sender adapter or signed operator probe.
See `docs/SSO.md` for wire fields, upgrade and acknowledgment limits. Client
cryptography and the implemented role/reauthentication stages and remaining live acceptance gates
are unchanged.

Directory deactivation also retains a per-identity login-proof cutoff. Session
admission rejects ID tokens issued at or before that cutoff even after a higher
active revision, preventing a pending callback from reviving access. Issuance
and disablement in the same second are conservatively ordered as disabled;
restart login in a later second. The cutoff and session admission serialize with
account/revision changes under SQLite's writer lock.

## Application-role extension (issue 13)

Migration 0018 adds `sessions.sso_app_admin`, removes legacy linked-account admin
roles without guessing provenance, and ends old SSO sessions once, with per-subject
upgrade audit. Unlinked local admins and ciphertext survive. OIDC validates the
plural roles array, ignores singular/global role, and never elevates an account
at auto-provision. `auth.SessionRole` intersects local account permission with the
verified OIDC ceiling for every SSO admin guard and session response. Local password
sessions use the local role. An explicit local grant can supply account permission
for OIDC-only deployments; otherwise versioned directory provisioning supplies it.

The fixed `kynotes.admin` role cannot collide with the sender's legacy SCIM global
admin/user fallback. Every role transition clears existing session/device credentials
and advances the persisted login-proof cutoff, in the same writer transaction as
role replacement, revision and attributed audit. Re-grants do not revive old proofs.
Readback includes the actual local role. Client encryption and workspace membership
roles are unaffected. See `docs/SSO.md` for setup, upgrade and the remaining fresh
OIDC authorization stage.

### SSO last-administrator recovery grant

Active directory-role demotion preserves the last active administrator's local
account grant, and migration 0018 preserves active linked grants when no unlinked
active administrator exists. These exceptions are audited as `admin_retained=true`.
Runtime retention revokes sessions/devices; the upgrade revokes old SSO sessions.
Neither bypasses the verified `kynotes.admin` OIDC session ceiling. Deactivation remains authoritative, including for the last admin.
Keep an unlinked local administrator available for recovery; see [SSO roles](docs/SSO.md#application-roles).

## Action-bound OIDC step-up

Backup/recovery step-up routes, local user creation and password reset require a one-use OIDC proof for SSO
sessions. A `user`-scope challenge (`sso_stepup.scope`, migration 0024) proves only the session's own
account, bound to the action and body (64 KiB, or 8 MiB for atomic envelope rotations/writes), with a fresh `auth_time`; it covers identity creation,
envelope writes, rotations and changing an administrator-set password on an SSO-linked account. A grant opens
only its own scope, and challenge creation is rate-limited per account. Migration 0019 binds the exact request digest to the original session;
fresh signed auth_time and ordinary assurance, identity and app-admin permission
are required. Issuance time is never substituted for authentication time. Creation,
verification, cancellation and consumption are audited atomically. Admission
rechecks parent-session and fresh-proof revocation and consumes before the operation;
a subsequent logout cannot undo an admitted operation. Local-password sessions keep
the existing password proof window. Other admin routes retain existing guards.
The browser retains the request only in memory while a separate sign-in window
completes the proof. See [SSO authorization](docs/SSO.md#fresh-authorization-for-backup-and-recovery-actions)
for freshness, expiry, cancellation, restart and live-acceptance limits.

### Durable local draft recovery and idempotent responses

Actual unsent caches are marked and queued atomically on recovery, even if another writer
advanced the server version. Ordinary older unmarked caches are retained as caches; only a
same-version plaintext mismatch proves an old unmarked copy is unsent. An older pending
or conflicted save does not suppress that comparison. Recovery compares the exact cache
copy and re-examines a replacement before choosing its displayed winner. Recovered pages stay
local/attention until acknowledged and become dirty after writer authority loads. Drains
require current writer membership before upload; read-only or unknown membership leaves
the draft local for a later permission change. A stable
sealed edit produces a stable object/base/generation/ciphertext-digest idempotency key.
Settlement compares the exact payload, generation, version and timestamp before changing
this account's cache or queue; a newer tab's copy is preserved. Server-held conflicts stay
marked and are not repeatedly sent; newer edits survive reload and conflict recovery.

The common page/section/group preparation reuses only bound v2 bytes; supported local v1
copies are converted once before upload. A re-seal atomically replaces both the owned queue
and its matching cache, preserving different newer bytes even at equal timestamps. Hashing
for the stable request key finishes before the final current-key/floor gate. Confirmed409
outcomes stop automatic sends of the exact rejected entry in memory even if its local
marker cannot be written; newer edits for that page remain eligible for recovery;
pre-send cache failure still shows the existing explicit no-local-copy warning.
Export reads/decrypts local copies without marking or queueing them; only notebook/sync
recovery activates those drafts for upload.

The server records the version each new idempotency key committed and rechecks replay inside
the immediate writer transaction. Replays acknowledge that version, including after a later
writer advanced the page. Old keys lack that provenance and keep the legacy fallback.


## Approved cleanup-capacity amendment (migration 0031)

Comment deletion and sealed-link revocation use preallocated, fixed-length audit
slots rather than allocating new indexed audit rows at cleanup. Source padding
preserves SQLite leaf-cell/overflow capacity while releasing comment ciphertext.
The audit read model merges completed slots with ordinary historical events.
Legacy migration is preflighted in a staged copy and refused safely when it
cannot fit the unchanged 90% backup admission budget. Trusted proxy request IDs
are bounded to128 bytes after CR/LF removal, with normal replacement beyond that.
Audit records are kept for good unless `audit.retention` is set; then they leave by age in small
batches, completed slots included (migration 0053), and the newest backup result stays.
The schema, physical-capacity argument, upgrade procedure and regression checks
are specified in [cleanup capacity](docs/CLEANUP-CAPACITY.md).

## Tenancy amendment, PR 1 (migration 0032)

KyNotes is being built for a multi-tenant hosted mode, specified in
`docs/superpowers/specs/2026-11-23-tenancy-design.md`. PR 1 changes no single-tenant
behaviour. Migration `0032_orgs.sql` adds `orgs` and `erased_subjects`, and an `org_id` on
every org-owned table: `users`, `containers`, `blobs`, `blob_containers`, `object_versions`,
`conflicts`, `attachments`, `upload_sessions` and `sealed_share_links`, defaulting to the
default org `00000000-0000-0000-0000-000000000001`. On `audit_events` the column is nullable,
with no default; existing rows are backfilled. Triggers refuse an unknown org, any change of
`org_id`, a row whose org differs from its parent's, and a customer audit row with no org.
At open, `ensureOrgs` records `server_settings.tenancy_mode='single'` and the default org; a
database recorded in another mode is refused before anything is written. `KYNOTES_TENANCY`
accepts only `single` (multi is refused until the spec's PR 6), and `KYNOTES_STAFF_ORG_ID`,
`KY_CELLS` and `KYNOTES_REGION` are refused in single mode. The single-tenant upgrade golden
(`internal/httpapi/testdata/tenancy-golden`) proves the API answers are unchanged.

## Tenancy amendment, PR 2 (PostgreSQL store)

Multi-tenant mode runs on PostgreSQL (tenancy spec N2); single-tenant stays on SQLite, and
this PR enables no PostgreSQL install (`KYNOTES_DB_DSN` is refused like the other multi-only
variables until the spec's PR 6). `storage.OpenPostgres` opens it through
`internal/storage/pgdialect`, a database/sql driver over pgx that translates the store's
SQLite-dialect SQL token by token. The original single PostgreSQL writer was replaced by
[org-scoped writers](docs/superpowers/specs/2026-11-30-kynotes-per-org-locks.md) (N3): one
org key for tenant invariants and an exclusive install gate for cross-org work. Its
schema is `internal/storage/postgres/0032_schema.sql`, SQLite's after migration 0032, keyed
`blobs(org_id, digest)` and without cleanup slots, row padding or `blob_replicas`. On
PostgreSQL a comment delete or sealed-link revoke is a plain update with an ordinary audit row,
and the database page budget admits every write (the org pool replaces it).

## Tenancy amendment, PR 3a (isolation between orgs)

Migration `0033_org_members.sql` (and its PostgreSQL counterpart) refuses a membership, an
accepted invitation, or a key, device-selection or invitation envelope whose account is in
another org than the container (N7). The handlers check first and answer as for a missing row:
accepting an invitation addressed to another org's account finds no invitation, and another
org's identity device is refused as an unknown device is. Every audit row names its org through
one SQL fragment (`storage.AuditOrgSQL`): the default org in single mode, as before; in multi
mode the actor's org, or none for staff and non-account actors. Single-tenant answers are
unchanged (the upgrade golden).

## Tenancy amendment, PR 3b (identity binding)

In multi mode only, sign-in requires the ID token's `org_id` to name an org that is mirrored,
active, enabled and in this region, refuses an erased subject and a known subject from another
org, creates a new account in the token's org, and grants `kynotes.admin` only from the staff org
(N6); an administrator account outside the staff org is no administrator. The directory webhook
applies only removals from a body whose `org_id` is missing or not the account's, creates no
account, and accepts `user.erased` for the account's own org (access ends, the subject can never
sign in again; its data is deleted in a later PR). A logout token naming another org still ends
the sessions and is audited. Single mode reads no org claim and answers as before.

## Tenancy amendment, PR 3c (multi-mode refusals)

In multi mode nobody uses a password, staff administrators included: login parameters, login,
password change, password step-up and recovery answer 404, as do first-run setup, the
administrator SSO save and pairing, and apply-setup. `KYNOTES_SSO_ISSUER`,
`KYNOTES_SSO_CLIENT_ID`, `KYNOTES_SSO_CLIENT_SECRET` and `KYNOTES_SSO_HMAC_SECRET`, which fix the
identity provider in multi mode, are refused in single mode. Single mode is unchanged.

## Tenancy amendment, PR 4a (the org mirror)

`internal/orgsync.Poller` mirrors KyIdentity's org directory (`/api/suite/orgs`, through
`ky-primitives/suitedir`) into `orgs`: one poll at a time, from a stored revision cursor, never
moving an org back to an older revision. A listing is written in portions of about 200 orgs, each in a
transaction of its own with the cursor behind it, so a poll that fails or is cut off keeps the portions it wrote,
leaves every other org as it was, and the next one goes on from there. In multi mode a
sign-in whose org is not yet mirrored waits up to 5 s for one poll; an org ID KyIdentity does not
list triggers at most one poll every 10 s. The poll's schedule runs on the elected worker, which a
later PR adds. Single mode never polls.

## Tenancy amendment, PR 4b (org status on every credential)

In multi mode an org that does not serve (not active, disabled, or homed in another region) is
refused at the next request: its sessions and QR-paired devices answer 401, a device from the native
sign-in answers 403 `org_not_active` (401 `device_revoked` would erase the app), its share links 404, its reminders are not sent and GC does not sweep its blobs. Nothing is deleted, and devices,
identities and envelopes are kept, so a resume needs no re-linking. When the org mirror sees an
org stop serving, the same transaction deletes its sessions and records a platform audit row.
Single mode is unchanged.

### The org feed's age

The org mirror is only as current as its last complete read. `server_settings` key
`org_feed_read_at` holds the database time of the last poll that read the feed to its end (an
empty listing counts; a failed poll, a portion before the last or a page cut short does not move it). It is one row shared by
every replica and read on the database clock, so a replica's clock step changes nothing. Open seeds
it once, so an upgrade does not lock anyone out before the first poll, but with a time just past the
hour below: orgs serve for the other 23 hours, and nothing is deleted before KyIdentity has answered. The jobs
that clean up or purge content for good, object GC and the purge of a deleted organisation, need a read within
the last hour (`storage.OrgDeleteFeedMaxAge`): an organisation stopped since keeps its objects (one that only switched this app off does not keep what
nothing refers to any more: an erasure finishes there too), and a later
listing can take a deletion back. The purge checks both in every transaction and before each stored file, and a
stopped one goes on after the next complete read. GC checks in the transaction that removes a file's record;
the file itself then goes without another check, since nothing can reach it any more and keeping it would only
leave an orphan. A deletion that is part of serving, such as a delivered reminder's, keeps the 24 hours. Known limit:
if the database's clock is set back, a read looks younger by as much, for both limits, until the next
complete one. Past
`storage.OrgFeedMaxAge` (24 h), with a stamp more than 5 minutes ahead of the database's clock (it
would stretch the 24 h; the next complete read lowers it), and during a restore replay, a customer org whose last answer
serves is pending, not stopped: its sessions, devices and share links answer 503 `unavailable` and
are kept, along with its keys, and work again after the next complete read. A confirmed stop
(suspended, disabled, another region) is still refused at once, however old the feed, and during a
replay too: its sessions and devices answer 403 `org_not_active` and are kept for its return. Only a
deleted org's end: its sessions are removed, and its phones answer `device_revoked` once its purge has begun (PR 4d). A restore marks every customer org `stale`: until the replay reads such an org it is
pending as well, unless it is disabled or in another region. A blob route
of the replicated profile checks the org again after its session check; an org that turned pending
in between gets the same 503 there, and an upload stays live for the retry. Sign-in to
such an org, and a cold-start sign-in whose poll fails, answers 503, not `org_not_active`. The
staff org and single mode never age.

## Tenancy amendment, PR 4c (export during deletion)

Migration 0034 adds `sessions.export_only`. In multi mode a sign-in whose ID token carries
`export_only` is admitted while its org is `deletion_scheduled`, and its session is marked. A
marked session reaches only the routes the browser export needs (`auth.ExportRoutes`: its own
session and sign-out, its identity, KyIdentity's key handoff and the recovery-code fetch, browser linking, and the notebook,
page and attachment reads); every other route answers `403 export_only`. When an org moves to
`deletion_scheduled` its export-only sessions go on; the others answer 403 `org_not_active`. The server
produces no plaintext: the export runs in the browser, as before. A browser that holds no key of the account
keeps none from such a sign-in: the subkey and the identity stay in the page's memory (`openMemoryVault`), so
a reload signs in again. One that already held the account's key keeps its rules.

A paused plan exports the same way (migration 0049, `orgs.export_revision`: the revision that said so, which counts only while it is the org's): KyIdentity lists the org as `suspended` with
`"export": true`, which it never sends for one blocked for abuse. `storage.OrgExports` admits an enabled org that is
`suspended` with it, or `deletion_scheduled`; the second also without it, for a KyIdentity older than the field, since a
newer one lists such a closed org as not enabled. Closing ends a running export with its next request: the page saves no file and says that access has ended. Phones get no
exception and keep their notes.

An org that is active again must not stay read-only. The poll that reads such a listing ends the org's export-only
sign-ins as expired, never as revoked (`orgsync.endExportSignIns`), and one that began before that listing is made as expired
(`auth.MintSSOSession`). The open page asks for its session every 15 seconds, sees 401, reloads and signs in again by itself.
Two pages wait for a click on "Sign in" instead (`stopExport`): one that has run an export, whose result a reload would take away, and
one in a browser that held no key of the account, where an ordinary sign-in would keep one. That tab remembers it
(`isBorrowed`), so neither a reload nor a sign-in that came back by itself opens anything there. A sign-in made as expired
leaves the loop marker in place.
The listing decides, not that the org serves here: while a pause isn't mirrored yet every new sign-in is export-only
too, and ending those would send the browser round in circles.

## Public links after the first payment

On the hosted service (multi mode) public links work from 7 days after the org's first payment, the same rule as KyDrive's:
a trial shares nothing with strangers. KyIdentity records a first payment once and never clears it. An org whose money goes back
is suspended (a chargeback) or due for deletion (a refunded cancellation), and either closes its links (PR 4b). `storage.PublicLinks` answers for making a
link, for opening one, and for `GET /api/v1/share-links/status`, from which the page says why before anybody tries. A refusal is
403 `public_links_off`. Members read the rule and the date; a stranger with a link reads only that the organization can't use
public links yet. Links that exist are kept, open once the rule is met unless they have expired, and can always be listed and
revoked. A paused org follows its own rules first: its links answer 404. Single mode never asks.

KyIdentity's org list says it: `external_send` (`none`, `ramp` or `plan`) and, once paid, `external_send_since`. Migration 0054
keeps the moment in `orgs.first_payment_at`, written once, never later than now, and never for the staff org. Anything
else, such as a missing field or an unknown value, is no payment. `orgs.payment_revision` is the revision the
state was last told with. An unpaid org whose own revision is ahead of it was listed by a KyIdentity without the fields, or taken by a
KyNotes from before 0054; while there is one, the elected worker reads the whole list again, at most once an hour
(`Poller.Payments`). So the order of updates heals itself within an hour, but until KyIdentity sends the
fields no org has a payment and links stay closed. KyNotes versions with and without 0054 can run side by side; one without
it doesn't ask, so the rule holds once the last of them has stopped. Going back needs nothing: an older version ignores the columns.

## Tenancy amendment, PR 4d (purging a deleted org)

`storage.PurgeDeletedOrgs` deletes every row of an org KyIdentity reports `deleted`, in
transactions of at most 500 rows, children before parents, behind a `platform.org_purge_started`
audit row that must be written first; it then sets `orgs.purged_at` and records
`platform.org_deleted` with the row counts. The org row stays as a tombstone. A purge killed
between batches finishes on its next run. It runs in multi mode only, on the elected worker.

`deleted` is final: no later listing changes it, except on a server restored from a backup, which asks
KyIdentity again. A scheduled deletion can be cancelled, so until the purge has begun no phone is told to
erase: a native device answers 403 `org_not_active`, a paired one, whose browser session is gone, a plain
401. The committed `platform.org_purge_started` row is the start. From then on every phone of the org,
native or paired, that shows its secret answers `device_revoked`.

The device rows go too, in the purge as in a member's Delete everything (below). In the same
transaction `ended_devices` (migration 0044) keeps, for each phone, native or paired, the hash of its
secret and the day of the deletion: no device, person or org. A phone that connects only afterwards is still
told `device_revoked` and erases its copy; a device whose row exists is judged by that row alone. The
elected worker deletes a record 100 days (`storage.EndedDeviceKeep`) after that day, which outlives every
native sign-in. A phone removed before its server kept such a record gets a plain 401.

A disabled or removed account's phones hear the same, in single mode too and whether the app signed in
itself or was paired by QR code: `users.status` is `disabled` (or `erased`, until its rows go), and the
phone shows its secret. A paused account, a stopped or unknown org and a status this version doesn't know
keep their own answers. A phone that was only unpaired, or whose account is enabled again, gets the plain
401: its person still has the account, so it keeps its copy and can be paired again.

A restored backup and a changed identity provider end sign-ins but take nobody's account away: native
devices answer `session_expired` then, and the app keeps its copy and asks for a new sign-in.

## Tenancy amendment, PR 4d-2 (Delete everything for a member)

In multi mode a `user.erased` event for the account's own org runs, in its transaction, the
account's erasure: access ends, the account is marked `erased`, its pending invitations go, each
notebook it owns that has another approved member passes to the longest-standing approved
admin, else editor, else any approved member (somebody disabled or deleted only if nobody else is
left), and it leaves every other notebook with the same
key rotation a removal makes. `storage.EraseMembers` then deletes, in resumable batches, the
notebooks it still owned alone, its comments, reminders, push subscriptions, sealed links and
pending uploads, and the account. Pages it wrote in notebooks others keep stay.

## Tenancy amendment, PR 4e (the org storage pool)

Multi mode checks net byte growth against a cached KyIdentity report-and-grant ceiling under the
org's writer lock. PostgreSQL-only `org_usage` triggers keep durable content totals; reservations,
previews and live sealed links are summed at admission. `org_pool` holds grant/report state and
uses a PostgreSQL sequence. A renewal reports usage plus a small flight reservation and caps
growth at that figure while the report is out, and only a matching validated response installs a new
grant. If none comes, the ceiling KyIdentity last answered counts again, for 24 hours after the report
it answered. Then, and before the first answer, growth waits: 503 with Retry-After, not 413. Stopped orgs release headroom. Deletes and converting an existing
upload reservation do not need a fresh grant; single mode bypasses pool checks. The elected
worker schedule and multi-mode startup belong to later phases. See the tenancy spec's PR 4e
as-built section for the wire and accounting contracts and executable checks.


## Tenancy amendment, PR 5a-1 (shared replica coordination)

Recorded PostgreSQL multi mode uses durable, database-clock rate limits and generation-bound
lockouts, both named by a hash whose random key changes daily and is in no backup (`replica_hash_keys`), one-use expiring PKCE rows and membership-filtered presence. Single-tenant SQLite
keeps the memory implementations, blob paths and physical cleanup layout. Failed shared-state
access denies admission (503, not a limit reached) and never creates a fresh memory allowance. Pending SSO rows bind
settings by hash without copying the issuer client or directory secret.

`worker.Run` elects through one pinned PostgreSQL session lock and cancels jobs when its
one-second connection probe fails. Requests pin no connection: uploads and saves use
leases in rows. A device's failed secrets are counted under a lock of that device and address alone, so a paired
phone's requests wait for nobody else's save.
Reminder sends additionally claim due rows for two minutes, with token-bound completion and
claim reset on reschedule. A crash after delivery can cause one duplicate after expiry.

PostgreSQL readiness adds a cached one-second database ping. Keyed configuration comparison
and atomic restore fencing are prepared, but their startup/restore adapters are not enabled.
Schedule wiring, environment-only shared keys, the full fingerprint field map, proxy drain,
blob interface/org prefixes/store identity and the object backend remain further boundaries.
`KYNOTES_TENANCY=multi` still refuses startup. No volume fallback or version pruning is added.


## Tenancy amendment, PR 5a-2 (replica adapter and blob seam)

`blobstore.Backend` exposes the existing six operations plus prefix purge, with an opaque
`Temporary` stream. The volume implementation and single-mode paths stay unchanged; volume
prefix purge is unsupported, and no hosted-volume selector is added. Validated org/blob/part
key builders prepare the object namespace. The store-identity protocol records one random
store ID, verifies its create-exclusive marker, and proves the prior replica's probe visible
before moving the pointer by compare-and-swap. Losing starters verify the winner's probe;
missing probes retry only when the pointer changed, up to three times. Control objects sit under
`<app>/cells/<recorded cell>/control/` (`blobstore.ControlPrefix`, owner D13), so deployments of
different cells share a bucket. Control-object I/O stays outside the writer transaction. Actual object operations bind only to the shared client
when it exists; no signing/client copy or speculative shared-S3 interface is introduced.

App preparation requires shared keys from environment, validates the VAPID P-256 encoding and
HTTPS metadata, and supplies the complete keyed fingerprint field map. Per-host bind/proxy
peers, local backup paths/retention and logging are excluded; object credentials are never
fingerprinted. The elected schedule adapter owns minute lifecycle/reminder/backup attempts,
configured GC cadence and per-tick pool reporting. Proxy drain withdraws readiness and cancels
work before five seconds of convergence, five seconds of HTTP drain and ten of worker drain.

These adapters are preparation for phase 6, not startup enablement. `storage.RunObjectGC` is the
primary-object GC (per org and digest, under the blob session lock, rows before object) and the
purge deletes the org's object prefix before it marks the tombstone purged; startup binds them
later. PostgreSQL backup/restore adapters are still prerequisites. Restore preserves permanent store
identity and clears ephemeral probe pointers so retired probe GC cannot strand a restored DB.
Tests cover key/path isolation, identity races/private-store refusal/crash recovery, environment
key/fingerprint boundaries, schedule ownership/cadence, drain and alternating-replica upload
retries on a shared test directory. S3 bucket evidence belongs to 5b. No version pruning.


### Tenancy erasure replay preparation

The elected minute adapter polls `/api/suite/erased` through ky-primitives' validated,
authenticated client after the org mirror. `httpapi.PollErased` fetches outside N3 and applies
one notice per short transaction: retain the subject/org fence, revoke access, transfer shared
notebooks through the webhook's erasure path, audit, and advance `erased_poll_revision`.
The transaction checks the cursor again; a replica whose fetched cursor is stale exits and
re-fetches next tick. A malformed/refused response applies nothing; an org-binding mismatch
cannot erase another org's account or advance past that notice. Earlier valid notices remain
committed if a later notice fails. Unknown subjects get only a fence. The existing worker
finishes content cleanup in batches. Single mode bypasses the entire feed.

Restore retains erasure fences and clears both suite cursors. PostgreSQL reset/replay tests
exercise re-erasure and an unlisted restored org staying stale. This prepares reconciliation;
it does not enable PostgreSQL backup transport or multi startup.

SSO account insertion and final session/step-up identity admission re-check the erasure fence
in their writer operation. `TestErasedFeedFenceRejectsRacingSessionMint` proves a callback
whose earlier lookup already ran cannot mint a session past a newer durable fence.


### PostgreSQL backup transport (multi mode)

`pg-backup` streams every table by COPY from one REPEATABLE READ snapshot into an archive
sealed in AES-256-GCM frames under an operator key file; the blob rows in it are the object
references of the same instant. `pg-restore` loads it into a just-created database in one
transaction (user triggers off, foreign keys on) with the restore fence below, plus a replay
gate: `OrgServes` refuses every customer org until the elected worker has read both suite
feeds from zero to empty. Objects are not copied; GC retention bounds how old a restorable
archive may be.

### Native PostgreSQL restored-target safety

`OpenPostgresCurrent` opens only an existing, exact-release schema without migrating or
rewriting tenancy. The offline `prepare-postgres-restore --confirm-restored` command reads
its target DSN from the protected environment and requires every replica stopped. In one
transaction `backup.PreparePostgresRestore` revokes credentials/links/pending invitations,
turns deposits off through recoveryclient's schedule API, resets tenancy coordination and
records a platform audit. Identity keys, recovery pairing, erasure fences and permanent
store ID remain. Failed schedule/audit/reset/cancellation rolls back the target. SQLite
capsule restore retains its behavior through the shared credential-revocation helper.
Native backup-byte transport, blob recovery and hosted startup remain separate prerequisites.


### Shared-object ciphertext I/O preparation

`blobstore.Objects` binds one resolved org to the exported ky-primitives S3 client. It stages
bounded private streams, validates declared length and ciphertext SHA-256, verifies existing
immutable keys before reuse, and exposes seekable verified downloads whose Close removes the
private file. Literal org keys own listing and explicit all-version key/org deletion. There
is no persistent cache, volume fallback or automatic pruning.

Numbered upload parts use the selected org/upload/index namespace. Identical retries reuse
bytes; a part is written once and goes only with its upload. Final assembly enforces part
sizes/order and the optional final digest, and retains live parts until the caller commits and
explicitly cleans them. A request holds the upload's turn and the digest's publish lease,
both rows that end by themselves, and no connection during its I/O; each short counter/claim transaction checks
them, and only a wrong size or digest or a lost part ends an upload. The sweeps hold the session locks. I/O occurs before N3. The prepared module
is not the full Backend/Temporary or route/worker adapter. Shared create-exclusive control PUT
and provider-age metadata, GC/orphan policy binding, provider proof and multi startup remain
unbuilt. It consumes the published shared library, never a private S3 implementation.

Object/part reads preserve exact stored wire bytes, including when the provider labels an
object with gzip metadata. The shared client's identity-encoding GET prevents transparent
HTTP decoding from changing ciphertext, lengths or hashes; an actual compressed-byte fixture
pins product-level GET/HEAD agreement. No provider metadata authorizes content transformation.


### Primary-object credentials and remaining erasure qualification

`app.newReplicaObjectClient` prepares the actual shared client without I/O from the already
validated endpoint/bucket/region and environment/_FILE credentials. The credential reader
rejects ambiguous forms, empty/multiline or over-64-KiB values and nonregular files, accepts
one trailing file LF/CRLF, and reports no credential or path in errors. Credentials stay out
of replica fields and persisted settings. This entry point remains separate from maintenance
and all startup paths; tests preserve the multi refusal and standalone golden.

N3 session-lock ownership and context cancellation do not establish the fate of a previously
issued remote PUT after lock loss. The selected fence is a time window: PUTs are bounded from
entry, a purge completes only after a prefix delete `LatePutWindow` past its fence, and an
age-gated orphan sweep removes late PUTs after GC or erasure. Provider qualification of the
window remains before readiness claims. The shared
conditional API does not choose a product ledger/protocol. Store controls/age and selected
provider proof, native-PG recovery transport and final assembly remain launch prerequisites.

### Host staff and replica maintenance preparation

A staff administrator's account is created at the first browser sign-in of an identity of the staff
organization that carries `kynotes.admin`, bound to issuer and subject, under the staff
organization's write lock; a user name in use is refused, never taken over. Multi mode refuses the
`user` command and a start with `BOOTSTRAP_ADMIN_PASS` or an everyday bootstrap variable.
Single-mode account creation remains unchanged.

`check-files` compares every `blobs` row of every org with the object store, page by page, and
exits nonzero when an object is missing or has another size. It writes nothing on either side.

A release build refuses `accept-replica-config`, `qualify-object-store`, `check-files` and multi-mode `user`
before they run (`config.MultiOnlyCommand`); `pg-backup`/`pg-restore` stay for single-tenant restores.

Explicit `accept-replica-config --confirm-stopped` reads deployment settings without local
key reads/minting, then derives the complete existing application fingerprint map. Normal
config loading still refuses multi. Acceptance requires the retained server salt (also the
sealed recovery-token key) and immutable mode/staff/region; changed field names and the new
fingerprint commit together. The operator stops every replica before this offline command.
No automatic mismatch acceptance, schema migration, backup transport or startup enablement.


### Fixed environment SSO preparation

`readReplicaInputs` validates the environment provider and shared keys. `sso.NewFixedStore`
holds that typed snapshot without a database handle: Reload preserves it and Save refuses.
The shared PG PKCE/state adapter remains independent of settings persistence, so a login can
begin on one replica and finish on another without copying client/directory secrets into SQL.
A different deployment snapshot invalidates the one-use state. Single mode keeps the original
mutable store. Production multi construction remains behind the unavailable startup path.

Final login/step-up, logout and signed-directory admission recognize the immutable snapshot
only when both the store's server-owned fixed marker and recorded multi mode agree. All
account/org/erasure/revocation/replay fences remain under the writer lock. Single mode and
mutable stores retain the database configuration recheck. Signed tests cover fixed directory
signatures, logout replay/in-flight-login fencing, and refusal to bypass single-mode settings.

### Staff surface preparation

In multi mode the staff-only users read requires `?org=`, audit defaults to platform rows
and may select one org, and the new org listing exposes mirror and storage-pool metadata.
Each metadata read rechecks the administrator inside its writer transaction, builds the
response, commits a platform `staff.read` audit and only then publishes it. Missing/duplicate
org selection, missing orgs or failed audit disclose no directory data. User/team writes and
team listing are absent in multi mode. Existing single-mode handlers and answers remain.
User/account usage reuses the quota accounting function; org usage uses the pool counter.

Only multi-mode user/session metadata adds `tenancy: "multi"`. The browser selects the
staff console from that server-owned flag, within the existing Busnes AppFrame and native
controls. Org/scope choices send explicit query values, metadata is validated on receipt,
and asynchronous results retain their scope so a late reply cannot appear under another org.
Customer account and SSO controls are read-only; the original single console is retained.
Backend authorization remains authoritative. Multi startup still refuses this preparation.
