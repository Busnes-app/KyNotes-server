# SSO sessions, logout and directory provisioning

KyNotes verifies ID tokens and logout tokens with `ky-primitives/oidcverify@v0.7.0`.
Accounts bind to the exact issuer and subject. A matching username alone never
allows an OIDC callback to take over an existing account.

## Configuration

Configure the issuer, client ID, client secret and callback URL in the existing
administrator SSO settings, or use KySignOn pairing. The suite installer sets them with
`apply-setup` (see `docs/INSTALLER.md`), which never overwrites existing settings. Register these HTTPS URLs
for the KyNotes client at the issuer (replace `notes.example.com`):

- Login callback: `https://notes.example.com/api/v1/auth/oidc/callback`
- Back-channel logout: `https://notes.example.com/api/v1/auth/oidc/backchannel-logout`

Sign-in starts at `GET /api/v1/auth/oidc/login` (aliases `/api/auth/oidc/login` and
`/auth/oidc/login`). It redirects (302) to the issuer with PKCE `S256`, or returns 503
`sso_disabled` when SSO is not configured. It is not registered at the issuer.
Starting sign-in has its own per-address bucket, `ratelimit.sso_start_per_minute` (default 300
a minute, IPv6 grouped by /64), sized so a whole office behind one NAT address can sign in
together; KySignOn checks and throttles the credentials. Each start stores one pending login
(5 minutes, 10 with a keyring). Per replica, one address may hold at most twice that rate
pending (then 429). At most 20,000 sign-ins are pending at once, per replica and, with several
replicas sharing PostgreSQL, across all of them together (then 503 with `Retry-After`); a pending
sign-in is never evicted, so a flood cannot push out other people's sign-ins.

Register the back-channel URI in KySignOn's client settings. KySignOn advertises
session support in discovery; KyNotes then requires a
nonempty `sid` in every verified ID token. Other OIDC providers that do not
advertise session support may use subject-wide logout.

KyIdentity can add a `ky_reason` claim to the logout token:

| `ky_reason` | KyNotes does |
|---|---|
| absent, or a value it doesn't know | revokes the sign-in; a phone app erases its copy, and on a multi-tenant server the browser removes its copy of the encryption key |
| `org_not_active` | revokes nothing. A sign-in that may only export always ends as expired, and none under way becomes one. For the others: if neither the organisation nor the person is known as inactive here, the sign-in ends as expired (401 `session_expired`), so an app keeps its data and asks for a new one. Otherwise it is kept: while the organisation isn't active, its people get 403 `org_not_active`; afterwards the same sign-ins work again. 503 with `Retry-After` if the organisation's status can't be read: send the logout again |
| `sign_in_again` | ends the sign-in as expired; an app keeps its data and asks for a new sign-in; on a multi-tenant server the browser removes its copy of the encryption key, which the next sign-in brings back |

`org_not_active` counts only when the token's `org_id` is the account's own organisation. With another
`org_id`, or none, the logout revokes, as any logout does.

A single-tenant server keeps no organisation status. There a logout with `org_not_active` goes by
the person alone, whom the directory update below pauses.

The receiver accepts only a POST with `application/x-www-form-urlencoded` and one
body field named `logout_token`. The request body is limited to 64 KiB. Browser
cookies, CSRF tokens and query-string tokens do not authorize this endpoint.
Only malformed or unverifiable requests consume a per-IP abuse bucket using
`LoginPerMinute`; excess failures return 429. Verified logout tokens bypass that
bucket, including bursts from an issuer sharing a proxy address with bad traffic.
Trusted-proxy settings still select the failure bucket.
Responses are `no-store`.

### Secret storage at rest

In single-tenant installs, the OIDC client secret (`sso_client_secret`) and directory
HMAC secret (`sso_hmac_secret`) stored in `server_settings` are sealed at rest with
AES-256-GCM under `secrets.server_salt_key` (`secrets/serversalt.key`, stored outside
the database). Each row uses a distinct HKDF-SHA256 subkey bound to its row name
(`kynotes-server:server_settings.value:<row key>`), so a sealed value copied between
rows or to another installation cannot open. Multi-tenant replicas supply SSO secrets
only through environment variables (`sso.NewFixedStore`) and do not store them in
`server_settings`.

New client and directory secrets containing Unicode control characters are rejected by
the admin API (`POST /api/v1/admin/sso`), KySignOn pairing (`POST /api/v1/admin/sso/pair`),
and `apply-setup`.

On startup, `app.Serve` opens the SSO store (`sso.OpenStore`) immediately after opening
the database—before backups, the admin socket, garbage collection, push workers, or
HTTP serving. One-time upgrade migration tracks completion in `server_settings` under
`sso_secrets_sealing_version` (currently `1`):

- **Before version `1` is recorded (decrypt-or-migrate):** any non-empty secret row that
  does not authenticate as valid ciphertext under `secrets.server_salt_key` and its row
  key—including a pre-upgrade plaintext secret that happens to begin with the internal
  prefix `\x1fsealed:v1:`—is sealed in one compare-and-set transaction alongside a
  crash-recovery marker (`sso_secrets_purge_pending`).
- **SQLite purge guarantee:** migration runs on a pinned connection with
  `PRAGMA secure_delete = ON`, seals both rows transactionally, checkpoints and truncates
  the WAL (`PRAGMA wal_checkpoint(TRUNCATE)`, verifying `busy=0` and a full checkpoint),
  runs `VACUUM` to rebuild the database without freelist or slack bytes, truncates the
  WAL again, atomically clears `sso_secrets_purge_pending` while writing
  `sso_secrets_sealing_version=1`, and performs a final WAL truncate. If a crash or
  blocked checkpoint interrupts the purge, the marker remains and the next startup retries
  the purge before serving.
- **PostgreSQL purge and residuals:** migration seals both rows transactionally and runs
  `VACUUM FULL server_settings` outside the transaction to rewrite the live table
  relation without dead MVCC plaintext tuples before clearing the marker and recording
  version `1`. Residual risk on PostgreSQL: unlinked OS filesystem blocks, PostgreSQL WAL
  segments/archives, and pre-migration backups (likewise pre-migration SQLite backups,
  filesystem snapshots, or storage-layer wear-leveling blocks) can still retain
  pre-migration plaintext bytes until overwritten, rotated, or expired. Rotate the client
  and directory secrets at the identity provider if pre-migration copies may have been
  exposed.
- **Failure behaviour:** any migration, sealing, checkpoint, `VACUUM`, or invalid/newer
  `sso_secrets_sealing_version` error aborts startup rather than serving with unpurged
  plaintext. Once version `1` is recorded, any unsealed plaintext row is rejected on
  reload (`OpenStore`/`Reload` fail and directory sync refuses it) rather than silently
  accepted or resealed. If `secrets.server_salt_key` is changed or lost, sealed rows fail
  AEAD authentication and load as unset with recovery pending (`RecoveryPending`); saving
  replacement or cleared settings securely deletes the invalid ciphertexts, checkpoints
  and truncates the WAL, and runs `VACUUM` on SQLite (or `VACUUM FULL server_settings` on
  PostgreSQL) before reporting success, using `sso_secrets_purge_pending` so an
  interrupted purge finishes on retry or next startup.

## Web sign-in

Hosted KyNotes sends signed-out browsers straight to Krotri Account. The
existing OIDC login stores a validated same-origin return path in the PKCE
transaction so a notebook link can reopen after the callback. A failed callback
or a repeated automatic attempt with a recent browser cookie shows **Try again**
instead of starting over. The marker expires after 60 seconds and is cleared on
successful sign-in. Public share links still open without a session; on the hosted service only from 7 days after
the organization's first payment.

Self-hosted KyNotes reads email domains from the configured KyIdentity issuer's
**Administration › Suite settings** using its existing SSO client credentials.
No new setting is needed when upgrading. If the list is empty, unreadable, or
not supported by the provider, KyNotes shows the username/password form with a
**Sign in with single sign-on** button. Password-only installs keep the password
form without that button.

To override KyIdentity, set `KYNOTES_SSO_EMAIL_DOMAINS` in the **server process
environment** and restart (for example, `KYNOTES_SSO_EMAIL_DOMAINS=example.org,example.net`).
A nonempty override replaces, rather than extends, the suite list. Enter exact
email domains; they are compared without case or a trailing dot, and do not
include subdomains. Unicode and Punycode spellings of the same accepted domain
match. KyNotes caches the resulting policy for up to one minute per replica.

With a policy, the email step (its own per-address bucket at
`ratelimit.sso_start_per_minute`) checks only the domain, never whether
an account exists. A match offers **Continue to single sign-on** and forwards
the email as an optional `login_hint`, plus **Use a password instead** for
local accounts. A nonmatching domain opens the password form, which still offers
manual SSO. Domain routing and the hint never determine account identity or access.

## Revocation behavior

The shared verifier requires `logout+jwt`, RS256, the configured issuer and
client audience, valid bounded timestamps, an event object, a JWT ID, and a
subject or session ID. A logout token cannot authenticate a login. Tokens with
`nonce` or `token_use`, including null values, are rejected.

KyNotes commits replay admission, callback fencing, session/device revocation
and `auth.sso_logout` audit together. An audit failure rolls everything back.
A session ID selects only that issuer/client/session; a supplied subject must
also match. When both are supplied, older sessions without a stored `sid` are
also revoked if their subject matches and they predate the logout. The mirrored
callback fence covers those sessions too; a sid-only token cannot widen scope.
A subject without a session ID ends that subject's SSO sessions
issued at or before the logout's `iat`. A later login remains usable; timestamps
in the same second are conservatively treated as preceding logout.

A valid unmatched logout succeeds with HTTP 200, including when logout arrives
before the callback creates a session. The durable fence then blocks that
pending callback. Replays return 400. Invalid requests return 400 (oversized
bodies return 413); persistence failures return 500 and can be retried. A sender
that lost the first success response may receive 400 for its already-applied
retry. The `auth.sso_logout` audit records the verified JWT ID in `object_id`
and `sessions=N,devices=N` in `reason_code`, including zero matches. Match that
JWT ID to resolve delivery ambiguity; the raw token is never stored in audit.

Replay records survive restart and are retained through both token validity and
the five-minute callback lifetime. Callback expiry is checked under the same
SQLite writer lock as logout, with cookies emitted only after session and login
audit commit. New logout requests prune expired replay records.

Key-resolution or signature failures trigger a discovery recheck and retry when
`jwks_uri` changed. Discovery refresh, including failed fetches, is limited to
once per minute per configured issuer/client, so junk tokens cannot cause a
fetch on every request. During that bounded interval a changed endpoint may need
a later delivery retry; existing verified keys remain usable. Already-cancelled
verification calls do not start shared metadata work. Admitted login/logout
verification uses a caller-independent 30-second budget (with the existing
10-second HTTP timeouts), so disconnects cannot consume discovery/JWKS cooldowns
without completing the fetch. Session issuance and logout revocation still use
the original request context.

Devices paired through SSO carry their authorizing local session ID. Their
credentials require that session to remain live, owned by the same user, and
unexpired. Logout and pending device enrollment serialize; a completed enrollment
cannot bypass a logout that commits afterward. Re-pairing the same public key
rotates its authentication secret and preserves existing wrapped-key envelopes.
Normal local logout, SSO configuration revocation and parent-session expiry also
end derived-device authorization. A device must re-pair after its parent login
ends. Local password sessions and devices independently paired through them
are unaffected by upstream SSO logout.

Changing the configured issuer/client or disabling SSO revokes existing bound
SSO sessions with an atomic `auth.sso_configuration` audit. The receiver still
accepts valid outstanding logout tokens while new SSO logins are disabled.
An issuer change never rebinds an existing linked user to the new issuer by name.

## Upgrade

Migration 0016 backfills each linked account's issuer from the existing SSO
configuration. Because older sessions and devices did not record their login
origin, it revokes **all existing sessions and device credentials belonging to
linked accounts**, including credentials originally obtained locally. Linked
users must sign in and pair devices again. A pre-upgrade pairing token without
an authorizing session cannot enroll a device for a linked account.

The migration preserves users, encrypted notes, ciphertext metadata and wrapped
keys, records `auth.sso_upgrade`, and does not repeat revocation on later starts.
Unlinked local accounts retain their credentials. Duplicate preexisting
issuer/subject identities fail the unique-index migration; resolve the duplicate
identity deliberately before retrying, without deleting encrypted user data.
If the old issuer setting is missing, linked users remain unbound to any new
issuer and cannot sign in through OIDC until their identity is reconciled.

## Versioned directory provisioning

Configure the paired-system callback as
`https://notes.example.com/api/v1/sync/events`. The `/api/sync/events` and
`/sync/events` aliases use the same verification and transaction. The paired
HMAC secret and a nonempty exact issuer must be configured. A new HMAC secret below 16 bytes
is refused by the settings form, KySignOn pairing (which needs an HTTPS issuer) and
`apply-setup`; one stored earlier is kept but verifies nothing until replaced
([key sizes](STRONG-CRYPTO.md)). Directory delivery
continues when interactive SSO is disabled, so pending revocations can finish.

Send POST with a bare SCIM User and the four `syncauth` headers:
`X-KySignOn-Signature`, `X-KySignOn-Timestamp`, `X-KySignOn-Event-Type`, and
`X-KySignOn-Event-ID`. The secret is never an Authorization credential.
The library authenticates body, timestamp, event type and ID within its five-minute
window. KySignOn emits this resource shape:

```json
{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"subject-id","externalId":"subject-id","userName":"alice","active":true,"roles":[],"meta":{"resourceType":"User","version":"W/\"12\""}}
```

The schema must be exactly the User schema, externalId must equal id, and active
must be an explicit boolean. IDs and usernames are bounded to 256 bytes with no
control/format characters or surrounding whitespace. Active users require a
username; inactive resources may omit it. Version is a canonical positive signed
64-bit integer weak ETag. Supported event types are `user.created`,
`user.updated`, `user.deleted` and `user.mfa_reset`; deletion must carry `active:false`.
Other events and unversioned legacy envelopes/batch
resyncs return 400. KySignOn resync sends individual versioned user events.
Extra profile fields are accepted. `roles` accepts string entries or SCIM objects
with a string `value`; only exact `kynotes.admin` requests local administration for
active accounts. Other names, absent roles and unfamiliar shapes request user
permission. Global `admin` and `user` never grant administration. Inactive events
ignore roles entirely. The last-active-admin retention exception is described under
Application roles below.

`user.mfa_reset` (an administrator reset the person's second factor) is checked like the others and
changes nothing but the stored version: it enables and disables nobody, whatever its `active` says,
and ends no sign-in. KyIdentity ends those with back-channel logouts of their own. Because it holds
everything behind a reset that was refused, one that is stale, conflicts, names another organisation or
concerns somebody the directory never sent here is answered 200 `status:ignored`, and a reset may
come again under the same event ID with a higher version.

A 200 `status:applied` acknowledges that the revision, signed-body digest, replay
record, account changes, credential revocation and `directory.apply` audit have
committed. Each apply audit retains the affected subject in `object_id`, with
revision, active state, mapped role and signed event ID in `reason_code`; later resource
updates and replay pruning do not erase that attribution. It does not acknowledge
client data erasure or live suite acceptance. A same-version, identical event type and body returns 200
`status:already_applied`, including a re-signed delivery with a new event ID;
it never repeats the mutation. This acknowledges historical application, not
current account state after a local administrator's later edit. The version
fence survives replay expiry, process restart and local account deletion.

Stale revisions, differing content at the same revision, reused event IDs with
changed contents (all but `user.mfa_reset`), and a configuration change during admission return 422.
The sender treats create/409 as successful, so 409 cannot express these failures.
When the database fails or is busy the event is rolled back and answered 503 `unavailable` with
`Retry-After`: send it again. The answer comes within 4 seconds of the request, waiting included.
500 `sync_failed` is left for one case, a commit whose result is unknown (the connection was lost
while it ran). Sending the event again is safe there too: it answers `already_applied` if the commit
took effect and applies the event if it did not. The sender may retain an uncertainty fence after
losing a response or seeing 500; follow its operator recovery process instead of assuming this
endpoint automatically clears that fence.

An active update whose username is taken here is not applied, code `username_conflict`, for a new person
and for a new name of a known one: 503 with `Retry-After` while the name belongs to another person of
the same issuer, whose new name may be on its way; 422 when it belongs to a local administrator, to an
account of another issuer or, for a known person's new name, to any local account, because no event can
change that: give one of the two another username, then send the event again.
`user.deleted` and `user.erased` free the person's username in the same transaction: their account keeps
only `removed:` and its own ID as its username, notebooks and administration pages show it as “Former member”, and
somebody new may sign in under the old name, also the same person with a new account. A disabling keeps
the username. Somebody who signs in under it before the deletion has arrived gets 403
`account_link_required`; it works afterwards. An account deleted before this version keeps its username.
Somebody disabled before their first sign-in has no account here: a sign-in gets 403 `account_disabled`,
and works once the directory has sent them as active again.
An erasure is final: a later event for an erased person is answered `applied` and changes nothing in their
account, and somebody erased before their first sign-in gets 403 `account_erased`. The worker looks every
minute for an erasure that an earlier version left unfinished, and finishes it (audit event
`directory.erase_resume`).
No username may begin with `removed:`: an active update with one gets 422 `username_conflict`, a sign-in 403.
A removal needs only the subject and a newer version. It succeeds whoever has the username it names, also
when it names one KyNotes can't store: somebody disabled then keeps the name they had here, and the
other account stays as it is. Exact replay means identical body bytes, including ignored profile
fields and formatting; a changed resource needs a higher version.

Disablement and deletion preserve the user row, ciphertext, memberships and
wrapped keys. They revoke all current sessions and device credentials, including
those originally obtained with a local password. Re-enabling requires a higher
active revision and fresh login/device pairing; it never revives those credentials.
While the account is disabled its phones are told `device_revoked` and erase their copies. One that was offline
until the account was enabled again keeps its copy: the app's own sign-in has ended as expired
(`session_expired`), a phone paired by QR code gets a plain 401.
Unknown inactive subjects retain a tombstone without creating a user.
An update with `"active": false` may carry `"ky_reason": "org_not_active"` in its signed body, when
KyNotes is turned off for the organisation or for everyone. The account is then paused: every request
answers 403 `org_not_active`, sign-in too, but nothing is revoked, and the next `"active": true`
brings the same sign-ins back. In a multi-tenant install that holds only when the body's `org_id` is the
account's own; otherwise the update revokes. `access_ended`, any other value or none revokes, also after a pause;
`user.deleted` and `user.erased` always do. During a pause an administrator can't change the
account's role or status or reset its password (409 `account_paused`), and the person's own recovery
code waits, unspent.

Turn KyNotes off for an organisation, or for everyone, only once every KyNotes replica runs a version
that knows the `paused` status, and let KyIdentity send `ky_reason` only after that. An older version
takes a paused person for a disabled one: it signs them out, and their phones erase their copies. For
the same reason, go back to an older version only while nobody is paused: turn KyNotes on again first
and check that this returns 0: `SELECT count(*) FROM users WHERE status='paused'`.

Local status edits and OIDC auto-provisioning cannot override an inactive tombstone.
Previously issued share links remain valid until expiry (30 days at most for a sealed link) or
until their owner revokes them under Settings → Share links;
directory deactivation does not revoke them. The links of a person KyIdentity deleted or erased expire with
that message, because nobody could take them back. These links continue to provide
server-mediated access to their ciphertext. Downloaded plaintext and client-held
keys cannot be recalled by the server.

Directory deactivation also retains a per-identity login-proof cutoff. Session
admission rejects ID tokens issued at or before that cutoff even after a higher
active revision, preventing a pending callback from reviving access. Issuance
and disablement in the same second are conservatively ordered as disabled;
restart login in a later second. The cutoff and session admission serialize with
account/revision changes under SQLite's writer lock.

### Directory readback

POST `/api/v1/sync/readback` with body `{"subject":"subject-id"}`, a fresh event
ID, and event type `user.readback`, signed using the same paired secret. Body and
purpose must be signed because syncauth does not bind method or URL. Mutation
signatures cannot authorize a readback and readback signatures cannot mutate users.

The no-store response reports `subject`, `present`, `active`, local account `role`, `accountKind` (`user`, `admin`, or empty when absent) and `version` from
one audited transaction. The `directory.readback` audit records the probed subject
in `object_id` and the signed event ID in `reason_code`. Version is empty when no versioned event has applied;
a deleted local account may report absent with a retained version. Missing and
inactive accounts never imply ciphertext deletion. Invalid signatures return 401,
malformed probes 400, and unavailable audit/storage 503 without an observation (500 when only the
result of the audit's commit is unknown).
Read-only probes may be repeated within their signature window. The current
KySignOn suite sender does **not** call this endpoint: its readback remains
unsupported until an adapter is added. A signed operator probe can inspect state;
no test fixture or probe automatically satisfies a live reconciliation gate.

### Directory upgrade

Migration 0017 preserves existing accounts and adds revision fences without
inventing old delivery revisions. Stop old/unversioned senders before upgrading;
then use the released versioned sender and reconcile current assignments. Old
signed envelopes are refused rather than permitted to bypass ordering. Never
reset the sender revision sequence or delete receiver fences to repair a retry.
Restoring an older receiver database also restores older fences: keep delivery
quiescent and use the suite's restore/reconciliation procedure before resuming.

## Application roles

KyNotes recognizes the fixed application role `kynotes.admin`. Configure this role
on the KySignOn app that owns the KyNotes OIDC client and provisioning connection,
and assign it explicitly to the intended users or groups. Link those connections
before configuring roles/assignments, as required by KySignOn's app registry.
Then resync users and sign in again. Turn off the app's legacy global `role` claim
after verifying the migration. A KySignOn global administrator receives no automatic
KyNotes administration. The distinct role name also prevents SCIM's legacy global
`admin` fallback from granting product access when upstream app roles are removed.

OIDC login reads the signed, issuer/client-bound `roles` array. Both string entries
and SCIM objects with a string `value` are recognized; only exact `kynotes.admin`
grants the session ceiling. Unrelated names, unfamiliar entries, missing roles and
wrong-shaped role data grant nothing. The old singular `role` claim is ignored.
Directory events use the same role interpretation; deactivation ignores roles entirely.

An identity carrying `kynotes.admin` is an administrator identity, and administrator
accounts cannot open notes. Automatic provisioning creates everyday accounts only, except on a
multi-tenant server, where the first browser sign-in of an identity of the staff organization with
that role creates its administrator account (`403 admin_username_taken` if an account already has
the user name). A token carrying `kynotes.admin` signs in only to an administrator account (`403
admin_account_not_provisioned` when no account is bound to the subject, `403
admin_role_on_everyday_account` when an everyday account is). An administrator account
signs in only with it (`403 admin_role_required`). Each refusal mints no session and is
audited `auth.sso_admin_refused`; a browser goes back to the sign-in page, which
says why. KyIdentity therefore holds two identities for a person who both administers and writes: only the administrator identity carries the role.

SSO administration requires **both** an administrator account with the grant and
`kynotes.admin` in that session's verified ID token. Directory provisioning creates an
administrator account when a subject's first event carries `kynotes.admin`; later events
grant or revoke the role on that account only. An everyday account never takes it
(`role_refused=everyday_account` in the apply audit, and nothing is revoked); a local
administrator can still edit an administrator account's grant using the existing
user-management route. An OIDC claim alone does not grant a local role. OIDC-only
installations therefore need an explicit local grant as well as the app-role claim.
Every admin request and the session response use the same intersection. Existing
ordinary SSO sessions cannot acquire admin rights from a later local role edit or
another login. Local password sessions use the local account role.

Versioned directory role changes normally replace the local role, revoke all existing
sessions/device credentials, and advance the login-proof cutoff in the same
transaction as the attributed audit. Role changes store that cutoff per issuer/subject
apart from directory revisions, so it also fences subjects directory sync never saw
(auto-provisioned accounts promoted by `apply-setup`); callback and step-up admission
check it under the writer lock. Both promotion and demotion require fresh
login/device pairing, and a later re-grant cannot revive a revoked credential or
pre-change callback. A stale token cannot overwrite newer directory permissions.
Readback reports the current local role, not a particular session's token ceiling.
An active-role demotion retains the last active administrator's local grant, with
`admin_retained=true` in the application audit. It still revokes credentials and
advances the proof cutoff. This recovery grant does not bypass the verified OIDC
role ceiling. Deactivation/deletion always disables the account, even the last admin;
disabled accounts never receive the retention exception.
Workspace/team membership roles and client encryption remain independent.

Migration 0018 removes existing linked-account administrator roles because their
origin may be the old global claim. If no unlinked active administrator exists, it
retains active linked local admin grants and records `admin_retained=true` in their
upgrade audits. It always revokes old SSO sessions once and audits each linked subject
with its previous role. Retention does not restore SSO administration without a new
verified `kynotes.admin` claim. Unlinked administrators and encrypted data stay intact. **Before upgrade, keep an unlinked local administrator
available** (the server CLI's `user add --username <name> --admin` creates an administrator account). After
upgrade, configure/assign `kynotes.admin`, request a new versioned resync and sign
in again. Replaying an old acknowledged revision does not reapply its roles. Do not
reuse an old receiver binary after migration; it does not enforce these controls.

### Upgrade to 0026 (account kinds)

Migration 0026 fixes each account's kind. An administrator that also held notes,
memberships or an identity becomes an everyday account with its notes intact and loses
the grant, even when no administrator remains. An SSO-linked one's sign-in is then
refused (`admin_role_on_everyday_account`) until KyIdentity moves `kynotes.admin` to a
separate administrator identity. When no active administrator account remains, start-up
logs `no_active_admin`; `kynotes-server user add --username <name> --admin` creates one.

## Fresh authorization for backup and recovery actions

The existing `RequireStepUp` routes (backup key pinning, pairing/unpairing,
schedule changes, export, mirror and restore drill) and the local
credential routes (user creation and password reset) require a fresh,
one-use OIDC proof for SSO sessions. Local-password sessions retain the existing
ten-minute password step-up. Other administrator routes retain their current
admin/CSRF requirements (manual backup deposit among them); this extension does not add step-up to every mutation. SSO sessions create device-only identities, write key envelopes and rotate keys after a user-scope confirmation; invitations they send carry no envelopes. The `identity.create` audit records `wrap=none,proof=sso:<challenge ID>` (local: `wrap=aes-256-gcm,proof=password`). While an administrator knows the account's password (`password_admin_known`), local password step-ups for these actions answer `409 password_change_required`, and the device-link relay refuses local sessions the same way. Changing that password (`POST /auth/password`) on an account with a KySignOn subject needs a user-scope KySignOn confirmation of the request from an SSO session; a local session gets `409 sso_sign_in_required` (no challenge: sign in with KySignOn and retry). So the administrator who set the password cannot lift the fence; only the identity provider's user can. A local-only account has no such proof: until its user changes the password, whoever set it acts as the user. Any password change revokes the account's other sessions and device credentials in the same transaction and audits the counts (`account.password_change`, `sessions_revoked=N,devices_revoked=N`), so the old password's sessions end with the takeback. If SSO is later unconfigured, an SSO-linked account cannot change an administrator-set password at all until an operator restores SSO or clears the account's SSO link (`sso_subject`). Recovery and an administrator password reset keep the identity (they remove only a password copy). An SSO user with no trusted browser restores it with the recovery code; with neither, the user's own reset in Settings replaces it (personal notebooks are lost). A reset of a device-only identity stays device-only, and so does the reset of any account linked to KySignOn, even from a local password session (`409 device_only_required` for a password copy; the browser re-sends it device-only). An administrator password reset also revokes the account's paired device credentials.

A challenge has a scope. `admin` (the routes above) needs verified `kynotes.admin`; `user` proves only the session's own account and gates the caller's own identity creation, envelope writes, rotations and password change (migration 0024). A grant opens only routes of its own scope, and its start, poll and cancel routes need a session, not an administrator. An SSO account gets a device-only identity on a click, and identity writes are compare-and-swap in the browser.

A blocked action returns `403 sso_step_up_required` and a challenge ID. The server
binds that challenge to the original local session and a SHA-256 digest of the
method, exact request URI, Content-Type and body (at most 64 KiB), storing no body.
Only one challenge may exist per session. Starting another action replaces an
unstarted one; once the user has opened a challenge in KySignOn (started or
verified, unexpired), a new action answers `409 step_up_pending` carrying that `challenge` ID (another
tab of the session may cancel it) and leaves it alone, so a background write cannot cancel a confirmation in progress. An
abandoned started challenge blocks new ones until the browser cancels it or it
expires. Pending challenges expire in five minutes. Minting a challenge (checked after
the pending refusal, which spends nothing) uses a
per-account `challenge` bucket at `ratelimit.login_per_minute` (`429
rate_limited` with `Retry-After`), which bounds the audit rows one account can write. The browser keeps the attempted
request only in memory and opens a native confirmation dialog. Continue opens
KySignOn in a separate window with its opener detached; cancellation burns the challenge, including a
callback that races cancellation. Reloading abandons the in-memory request.

`POST /api/v1/auth/oidc/step-up` takes `{ "challenge": "rea_..." }`, requires
a session and CSRF, and returns an authorization URL using PKCE, state, nonce,
`prompt=login`, `max_age=0`, and `acr_values=urn:kysignon:acr:password`. It uses the
same registered callback as ordinary login. The callback must arrive with the
original live local session, authenticate the same issuer/client/subject, and
include verified `kynotes.admin` for an admin challenge. It never creates or replaces a local session.

The signed integer `auth_time` must be at or after challenge creation (epoch-second
precision), no later than now or `iat`. Issuance time alone proves nothing.
Accepted assurance is `urn:kysignon:acr:password` with `pwd`, or
`urn:kysignon:acr:mfa` with `pwd`, `mfa`, and a recognized ordinary second factor
(`otp`, KySignOn push or WebAuthn). Recovery, missing/unknown assurance, malformed
methods, stale authentication and a changed account fail closed. Configure stronger
MFA requirements in the KySignOn app policy; the receiver requests password as the
minimum and accepts ordinary MFA when the issuer requires it.

The browser polls `GET /api/v1/auth/oidc/step-up/{id}` and retries the identical
request once with `X-Kynotes-Step-Up: <id>`. A verified grant expires after at most
one minute. Consumption checks the challenge's scope (and, for admin challenges, current admin permission), session lifetimes,
configuration and directory/logout fences, including logout of the fresh proof's
`sid`, then deletes the grant with an audit in the same writer transaction. One
concurrent request wins. The protected operation follows that committed admission;
a later logout cannot undo an already admitted operation. A failed operation needs
a new proof. `DELETE` requires the owning session and CSRF, and validates
the `rea_` ID format before database access. A well-formed absent, foreign-session or
repeated ID returns 204 without an audit write; only actual deletion is audited.

Migration 0019 adds the challenge table. Challenge creation, verification,
cancellation and consumption have atomic audits. Verification records the actual
`auth_time`, accepted `acr` and original session ID. Audit correlation uses the
middleware-established request ID, never an untrusted caller header. Restart loses pending PKCE state;
restart the action. Verified grants remain bounded by their persisted expiry and
parent-session revocation. Restoring a database revokes the parent sessions through
the existing restore procedure. Older receiver binaries do not enforce this policy.

Challenges carry a scope (migration `0024_device_linking.sql`, `sso_stepup.scope`). `admin`
challenges come from `RequireStepUp` routes and are unchanged. `user` challenges come from
`RequireUserActionStepUp` routes (identity creation, envelope writes, key rotations, device-link
approval): they prove the session's own account with the same fresh-login, PKCE, nonce, assurance
and action-binding rules, and need no `kynotes.admin`. A grant is consumed only by a route of its
own scope.

## Adoption boundary and verification

This completes the session/logout and versioned-directory implementation stages of
[issue 13](https://github.com/Busnes-app/kynotes-server/issues/13).
It does not complete KyNotes adoption of the KySignOn access lifecycle plan.
Application roles and action-bound OIDC reauthentication for the existing backup/recovery
step-up routes are implemented. Live acceptance remains outstanding.

`go test -race ./...` covers real signed TLS/JWKS login/logout, wrong scope and
invalid tokens, concurrent replay, restart, audit rollback, callback and device
enrollment races, configuration revocation, valid bursts after invalid traffic,
sid-less compatibility, audit counts, JWKS endpoint rotation, migration and
versioned directory ordering/data-preservation tests. `TestSSOStepUp*` adds proof freshness,
action binding, concurrent consumption, cancellation, revocation and audit failure
checks. Browser tests cover the identical one-use retry and cancellation. These are local fixtures.
Live KySignOn/KyNotes deployment, other suite products, external relying parties,
upstream-directory integration, role-aware consumers and the combined custodian
recovery run remain separate acceptance gates.
