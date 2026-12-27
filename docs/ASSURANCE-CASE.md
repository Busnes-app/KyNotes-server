# Assurance case

[README](../README.md) · [Security](../SECURITY.md) · [Design](../DESIGN.md#4-security-model)

This is the argument that KyNotes meets its security requirements: what it protects, from whom,
where the trust boundaries are, and why the design and the code hold at each one. The detailed
behaviour lives in [SECURITY.md](../SECURITY.md) and [DESIGN.md](../DESIGN.md); this page ties it
together and points at the evidence. Where a claim names code, the path is relative to the
repository root.

## What KyNotes must protect

KyNotes is a self-hosted, zero-knowledge notebook. Its security requirements:

1. **The server never needs plaintext.** Notes, attachments, container keys and private keys are
   encrypted and decrypted in the browser; the server stores ciphertext and routing metadata.
2. **Only the right person signs in as an account.** Passwords, recovery codes, sessions and
   device secrets cannot be guessed, replayed or recovered from the database.
3. **A user reaches only the containers they belong to**, with only their role's rights, and an
   administrator manages accounts without reading notes.
4. **Access ends when it should.** Device revocation, SSO logout, directory deactivation and role
   changes revoke credentials at once.
5. **The server cannot be pointed at arbitrary hosts** by a user.
6. **No secret or note content reaches a log.**

## Threat model

| Attacker | Can | Wants |
|---|---|---|
| Anonymous internet client | Send any request through the proxy | Take over an account, guess passwords, enumerate usernames |
| Signed-in user | Use their own session, devices and APIs | Read or change containers they are not a member of, reach admin functions |
| Removed team member | Hold content and keys downloaded earlier | Read content written after removal |
| Administrator account | Manage users and the service | Read notes (must not be able to) |
| Someone with a copy of the data directory or a capsule | Read the SQLite database and blobs | Recover passwords, sessions or note plaintext |
| Network attacker | Read and alter traffic | Steal sessions or keys |
| Someone who can write the hosted database (a leaked credential, a SQL bug) | Change member rows, roles and identity keys the server reports | Get a notebook key sealed to a key they hold |

Out of scope: a server operator who changes the code the browser runs (they control the client;
see [SECURITY.md](../SECURITY.md#trust-boundaries-and-limitations)), and content already
downloaded by a member before revocation.

**Hosted KyNotes (Krotri Notes).** On the hosted service busnes.app LLC is the operator, so the line above
means hosted users trust busnes.app LLC to serve honest page code. Krotri Verify (`Busnes-app/kyverify`) is
the planned check on that. Until it ships, hosted KyNotes is "encrypted, with an operator you
trust", and not zero-knowledge. What the hosted web app already enforces against a database
writer (owner decision D8):

- **No key goes to an unverified colleague.** A browser seals a notebook key only for a
  colleague whose fingerprint this user compared (a confirmed pin). A first-seen key is asked
  about first, and nothing is sent if the user declines (`KeyVerifier` and `confirmedPins` in
  `web/src/keyService.ts`, `keyService.test.ts` "hosted verification").
- **No new key from a steward this browser took none from in that notebook.** Once a browser holds a
  notebook's keys, a new owner or admin's key is confirmed the same way before it is used, also when they are
  known from another notebook (`strict` and `KeyState.holders` in
  `openKeyring`). What another browser of the same person signed about a sender counts only where this one knows
  nothing of the notebook, or already accepted that very key.
- **The PQ runtime is pinned.** The bundle carries the SHA-384 of `pq.wasm` and `wasm_exec.js`
  and loads no other bytes (`web/src/pq.ts`, `pq.test.ts`). Each build writes
  `kyverify-hashes.json`, the hashes of every served document, script, style, font and wasm
  file in KyVerify's SRI form. This stops a swapped asset, not a swapped bundle.
- **The MCP bridge is refused.** Its only credential is an everyday password, which hosted
  KyNotes never accepts ([MCP](MCP.md#hosted-kynotes)).

A first join still opens a notebook's keys with the "not verified" notice. A witnessed
key-transparency log (owner decision D7) will replace the comparison as the outside proof, and
`KeyVerifier` is where it plugs in.

## Trust boundaries

1. **Browser → KyNotes.** The browser holds the content keys. The server stores ciphertext,
   key envelopes and metadata ([DESIGN.md, Encryption](../DESIGN.md#encryption)). The server
   binary does not link private client sealing helpers (`internal/notecrypto` and
   `internal/teamkeys`); `TestNotLinkedIntoServer` checks this. The server uses public
   framing/validation from `internal/keyprotocol`. The browser runs shared Go PQ helpers
   as build-generated WASM; see [PQC](PQC.md).
2. **Proxy → KyNotes.** `X-Forwarded-For` counts only when `behind_proxy` is set and the peer is in
   the trusted proxies, read right to left (`resolvedClientIP` in `internal/httpapi/ratelimit.go`).
3. **KyNotes → push services.** Subscription endpoints must be `https` to one of five browser push
   hosts on the default port, with no redirects and a 5-second timeout
   (`internal/webpush/webpush.go`).
4. **KyNotes → blob mirror and KyRecovery.** Operator-configured; SFTP targets are pinned by host
   key and enforce RSA-2048 endpoint keys and maintained negotiation algorithms
   (`ky-primitives/offsite`, pinned in `go.mod`). S3 signing uses the shared module's AWS SDK
   SigV4 signer. SMB/NTLM is a separately selected legacy compatibility mode with the
   [documented credential and peer-authentication risks](DEPLOYMENT.md#smb-compatibility-choice).
   Capsules are sealed to the suite public key. The optional strong-key profile
   (`GODEBUG=fips140=on`, [STRONG-CRYPTO.md](STRONG-CRYPTO.md)) refuses SMB and plain-HTTP S3
   targets and limits every Go TLS client to strong certificate keys.
5. **KyNotes → identity provider.** ID and logout tokens are RS256 under JWKS RSA keys of at
   least 2048 bits, over HTTPS without redirects; a new directory HMAC secret below 16 bytes is
   refused. Key sizes at every boundary are listed in [STRONG-CRYPTO.md](STRONG-CRYPTO.md).
6. **KyNotes → its data directory.** Passwords, sessions and device secrets are stored only as
   hashes; content is ciphertext. Single-tenant SSO client and directory HMAC secrets in
   `server_settings` are sealed at rest with AES-256-GCM under `secrets.server_salt_key`
   (`secrets/serversalt.key`, HKDF-SHA256 per row key, `internal/sso/sso.go`), separating
   database access from key ownership. Startup migration (`sso.OpenStore`, before backups,
   admin socket, workers, or HTTP) tracks completion with `sso_secrets_sealing_version=1`,
   purges legacy plaintext from SQLite (`secure_delete`, verified `wal_checkpoint(TRUNCATE)`,
   `VACUUM`) or rewrites PostgreSQL `server_settings` (`VACUUM FULL`), aborts startup on
   migration or purge failure, and rejects unsealed rows after completion. Multi-tenant
   replicas keep SSO secrets in process environment only (`sso.NewFixedStore`).

## Secure design principles applied

- **Least privilege.** Administrator and everyday accounts are separate, and an administrator
  account is refused at the note APIs (`refuseSession` in `internal/auth/middleware.go`). The
  image runs as distroless `nonroot`.
- **Bounded database-held writes.** Comments and both share-link creation routes check the
  complete write transaction's allocated non-free pages against 90% of the capsule limit;
  exceeding it rolls back with `507 storage_full`. Capsule sealing retains its total bound.
  `TestDatabaseHeldWritesStopBeforeCapsuleCeiling` exercises rollback and competing writers.
- **Comment deletion authority.** Current approved authors and notebook owners/admins may
  delete comments in live notebooks/pages; application administrators have no content authority.
  Ciphertext removal, quota release, mention removal, sequence and audit commit atomically;
  authorized retries do not repeat them (`TestCommentDeletionAuthorityAuditAndRollback`).
- **Fail-safe defaults.** Forwarded headers are ignored unless the proxy is trusted. Push
  endpoints outside the known services are refused. Conflicts fail closed and keep the rejected
  ciphertext ([CONTRIBUTING.md](../CONTRIBUTING.md#security-requirements)).
- **Durable draft acknowledgment.** An unsent local copy is marked, account-scoped and
  recovered before being reported as saved. Settlement compares exact payloads; stable
  sealed retries and transactional idempotency acknowledge the originally committed
  version (`TestConcurrentSaveReplayMakesOneVersion`, `draft-durability.e2e.ts`).
- **Complete mediation.** Every request resolves its session from the database
  (`ResolveSession`), so a revoked session or deactivated account stops at the next request.
- **Economy of mechanism.** Pinned shared primitives; WebCrypto and the shared Go PQ WASM in the browser.
- **Separation of privilege.** Backup and recovery actions need step-up, except a manual
  deposit, which only seals to the already-pinned key (admin plus CSRF); SSO admin needs both the
  account role and the verified `kynotes.admin` claim ([SECURITY.md](../SECURITY.md)).
- **Open design.** Only published algorithms: Argon2id, PBKDF2-SHA256, HKDF-SHA256, AES-256-GCM,
  X-Wing (ML-KEM-768 + X25519) and ML-DSA-65 + Ed25519 for new key envelopes and linking;
  classical keys remain for historical reads only. Optional SMB uses the documented legacy NTLM
  mechanisms for interoperability; it is disabled unless explicitly selected. The code and
  this argument are public. Listing primitives does not establish expert review of every
  application protocol.
- **Psychological acceptability.** Each trade-off (equal-ciphertext attachment deduplication,
  reminder timing visible to the server) is written in [SECURITY.md](../SECURITY.md).

## Common weaknesses and how they are countered

| Weakness | Counter | Where |
|---|---|---|
| Password theft from the server | The browser derives the login secret with PBKDF2-SHA256 (600,000 iterations; every password write refuses fewer, and the browser signs in to an older account at no fewer than 100,000 only until it has upgraded that account and pinned it) and HKDF; the server stores that as Argon2id | `web/src/crypto.ts`, `internal/auth/hash.go`, `internal/httpapi/auth_routes.go` |
| Username enumeration | A synthetic login salt for unknown usernames | `SyntheticLoginSalt` in `internal/auth/derive.go` |
| Credential guessing | 3 failed logins lock for 15 minutes, 3 failed recoveries for 60; per-minute rate limits on login, pairing and uploads. Administrator-listed office networks skip only the per-address sign-in buckets, drawing on one shared budget of 300 a minute per bucket, never a lockout or per-account bucket; login and recovery reserve the lockout attempt before verification, so concurrent guesses cannot outrun it; ranges broader than /16 or /48 are refused | `internal/httpapi/auth_routes.go`, `internal/httpapi/ratelimit.go`, `internal/httpapi/exempt_networks.go` |
| Session theft or fixation | A fresh 32-byte `crypto/rand` token per sign-in, only its SHA-256 stored; `HttpOnly`, `SameSite=Lax`, `Secure` unless configured insecure; 24-hour sliding and 7-day hard expiry in single-tenant mode, capped at 8-hour sliding and 24-hour hard expiry (`MaxAge` 24 h), 1-hour absolute for `export_only` sessions, and 14-day idle / 30-day hard for native devices in hosted multi-tenant mode | `internal/auth/session.go`, `internal/auth/middleware.go` |
| CSRF | `SameSite=Lax` session cookie, plus a session-bound token: state-changing requests with a session cookie must send `X-CSRF-Token` equal to an HMAC-SHA256 of that session cookie under a server key derived from `secrets/pairing.key` (constant-time compare). The `csrf_token` cookie only tells the web app the value and is never trusted, so a token or cookie pair from another session, or one tossed in from a sibling origin, is refused. Requests without a session cookie (sign-in) carry no session to forge and are not CSRF-checked. The check runs in each handler, not in middleware | `CheckCSRF` in `internal/auth/csrf.go` |
| A page acting under a later sign-in | Every session has a mark (SHA-256 of a fixed prefix and the stored session ID); the web app sends the mark of the session it opened as `X-Kynotes-Session` on every write and on sign-out, and a cookie-session write naming another session is refused with `409 session_changed` before the handler runs, so a tab left open after another tab signed in can neither write nor sign out under the new sign-in. Requests without the header are checked as before (native clients; during a rolling update, a page whose start-up check reached an older server, until a later read of its own session gives it a mark) | `refuseChangedSession` in `internal/auth/middleware.go` |
| Device secret theft | Device secrets stored as SHA-256, compared in constant time, with a lockout per device and address | `internal/auth/middleware.go` |
| SSO client and directory secret disclosure from database copies | Single-tenant `sso_client_secret` and `sso_hmac_secret` sealed in `server_settings` with AES-256-GCM under per-row HKDF-SHA256 keys derived from `secrets.server_salt_key` (outside the database); Unicode control characters rejected on new inputs; startup migration (`sso.OpenStore`) tracks completion (`sso_secrets_sealing_version=1`), decrypt-or-migrates legacy rows (including any starting with `\x1fsealed:v1:`), purges legacy SQLite DB/WAL bytes (`secure_delete`, WAL truncate, `VACUUM`) or rewrites PostgreSQL `server_settings` (`VACUUM FULL`), aborts startup on failure, and rejects post-migration unsealed values; wrong-key or row-swapped blobs fail AEAD verification, load as unset with recovery pending, and are purged from SQLite/WAL (`secure_delete`, WAL truncate, `VACUUM`) or PostgreSQL (`VACUUM FULL`) on replacement save | `internal/sso/sso.go`, `internal/app/serve.go`, `internal/httpapi/admin_routes.go`, [SSO.md](SSO.md#secret-storage-at-rest) |
| Cross-site scripting | No `dangerouslySetInnerHTML` or `innerHTML` assignment in `web/src`; the web app's CSP has `script-src 'self'` and `frame-ancestors 'none'`; every other response gets `default-src 'none'` and `X-Frame-Options: DENY` | `internal/web/embed.go`, `SecurityHeaders` in `internal/httpapi/middleware.go` |
| SQL injection | `database/sql` with `?` parameters; the one concatenated statement joins a constant | `internal/storage/gc.go` |
| Command injection | The server starts no subprocess; `exec.Command` appears only in the test probe | `cmd/kynotes-probe` |
| Server-side request forgery | Push endpoints restricted to five hosts; other outbound targets are operator configuration | `internal/webpush/webpush.go` |
| Content disclosure or substitution by the server | Content sealed with AES-256-GCM under per-container keys, subkeys from HKDF-SHA256 bound to the container ID, and associated data binding each ciphertext to its object (or page) and kind; older unbound content refused once its notebook migrates; new keys wrapped with signed X-Wing envelopes bound to org/container/generation/devices; classical envelopes accepted only below the write generation after upgrade | `web/src/crypto.ts`, `internal/notecrypto/notecrypto.go`, [DESIGN.md](../DESIGN.md#encryption) |
| Secrets in logs | A logging contract that allows only opaque IDs and outcomes | [LOGGING.md](../LOGGING.md) |
| Vulnerable dependencies | Dependabot for Go, npm, Actions and the base image; `govulncheck` in CI | `.github/dependabot.yml`, `.github/workflows/ci.yml` |
| Supply-chain tampering | Actions pinned by commit; base images pinned by digest; release images attested and built only from a commit that passed CI; the binary rebuilds to the same bytes | [VERIFYING-RELEASES.md](VERIFYING-RELEASES.md) |

## Residual risk

Known limitations are listed, not hidden: the server sees routing metadata, sizes and timing;
removed members keep what they downloaded; deterministic attachment encryption reveals equal
ciphertexts; the server can roll an object back to its own older revision or swap one page's
comments and attachments among themselves; reminder push leaks reminder times to the server; and share links survive directory
deactivation until they expire, but not the deletion of their owner. Each is in
[SECURITY.md](../SECURITY.md#trust-boundaries-and-limitations). After upgrading an
existing database to sealed SSO secrets, `VACUUM FULL server_settings` on PostgreSQL
rewrites the live table relation, but unlinked OS filesystem blocks, PostgreSQL WAL
segments/archives, and pre-migration backups (as well as pre-migration SQLite backups or
storage-layer snapshots) can still retain pre-migration plaintext bytes until overwritten,
rotated, or expired ([SSO.md](SSO.md#secret-storage-at-rest)).

## Evidence

- **Tests:** `make test` runs every Go package under the race detector with
  `-count=1`, `-p 2` and a 20-minute per-package hang budget. CI partitions both the
  normal and strong-key profiles with complementary `-run=^Test[A-M]` and
  `-skip=^Test[A-M]` filters: each top-level test and its subtests runs once per
  profile, with examples and fuzz seeds in the second half. Real-password
  assertions and production password parameters are unchanged.
  Package tests cover every security-sensitive route, including
  `TestMutatingRequestWithoutCSRFHeaderIsRejected`, `TestCSRFTokenIsBoundToSession`,
  `TestCSRFTokenFromAnotherSessionIsRefused` and the route-level CSRF and step-up tests in
  `internal/httpapi`; SECURITY.md requires attack-path tests for security changes. CI runs the
  Go suite under the race detector, the web unit tests, and Playwright browser regressions on
  every push to `master` and pull request.
  `TestSFTPTransportPolicy` uses real protocol peers: pinned RSA-1024/2047 and SHA-1-only
  key exchange are refused before password authentication, failed uploads stay pending,
  and RSA-2048/Ed25519 peers still mirror and recover the original ciphertext.
  CI runs `make test` a second time under `GODEBUG=fips140=on` and checks that the strong-key
  Compose overlay changes nothing but that variable ([STRONG-CRYPTO.md](STRONG-CRYPTO.md#verification)).
  At-rest SSO secret sealing, decrypt-or-migrate upgrade (including legacy secrets carrying
  the sealed prefix), SQLite DB/WAL purge and blocked-checkpoint retry, old-key ciphertext
  purge on replacement (`TestReplacementPurgesOldKeyCiphertext`), PostgreSQL
  `VACUUM FULL` table rewrite, post-migration plaintext rejection, control-character input
  refusal, and startup failure abort are verified by `internal/sso/sealed_test.go`,
  `TestAdminSSOAndPairing`, `TestServeAbortsWhenSSOMigrationFails`, and
  `TestServePurgesLegacySSOSecretsBeforeServing`.
- **Replica coordination preparation:** `TestReplica*` covers independent PostgreSQL pools,
  atomic PKCE consumption and admission, wrong-org presence, generation-bound refunds,
  reminder claims/reschedules, session-loss cancellation, saturated request pools and atomic
  restore fencing. Shared-state failures deny admission. SQLite retains its memory paths and
  golden fixtures. The test-only runtime assembly below binds these mechanisms; production
  startup remains refused pending hosted qualification.
- **Replica adapter preparation:** blob-seam tests preserve volume bytes while rejecting org
  prefix purge; key builders separate org namespaces. Control-file identity tests exercise
  CAS races/private-store refusal without an S3 client copy. Environment/fingerprint tests
  forbid local key fallback and exclude per-host settings/object credentials. Schedule/drain
  and alternating-router upload tests prepare phase 6; they do not establish bucket readiness.
- **Static analysis:** CodeQL default setup (Go, JavaScript/TypeScript, Actions), `go vet`,
  `tsc` in strict mode, and `govulncheck`.
- **Dynamic analysis:** the race detector, four Go fuzz targets in CI (pairing token, auth
  secret, IDs, config), and a container probe against the built image.
- **Releases:** attested images and a repeatable binary ([VERIFYING-RELEASES.md](VERIFYING-RELEASES.md)).

This case is updated when a trust boundary or a security requirement changes. A pull request that
moves one must update this page in the same change.


### Cleanup capacity

Comment deletion and sealed-link revocation fund their audit payloads (immutable
until an optional `audit.retention` removes them by age) at admission, retain bounded source-row layout padding, and consume both changes
atomically. [Cleanup capacity](CLEANUP-CAPACITY.md) records the pinned SQLite
physical boundary, explicit coverage limits, safe legacy upgrade refusal and
executable before/after regressions. Restore verifies the new audit counts and
pending slots; independent review and current-head CI remain separate evidence.


Erasure replay preparation uses the shared KyIdentity suite client's authenticated, bounded
`Erased` parser rather than a private HTTP contract. `TestErasedFeed*` checks wrong-org and
malformed/refused responses, per-notice audit/cursor rollback, unknown-subject fences,
independent PostgreSQL pools and restore replay from zero. Single mode performs no feed I/O.
These tests do not establish an operational PostgreSQL backup transport or hosted readiness.

SSO account insertion and final session/step-up identity admission re-check the erasure fence
in their writer operation. `TestErasedFeedFenceRejectsRacingSessionMint` proves a callback
whose earlier lookup already ran cannot mint a session past a newer durable fence.


Native PostgreSQL restore preparation uses an exact-schema open without migrations and an
explicit offline target acknowledgement; the DSN stays out of argv and errors. Dedicated
PG tests check credential revocation, retained encryption identities/pins/fences/store ID,
schedule-off and audit/reset atomicity under schedule failure, audit failure and cancellation.
SQLite restore shares the same prior revocation operations. This is target-safety evidence,
not proof of native PostgreSQL backup recovery, object coverage or hosted readiness.


Shared-object preparation uses the actual exported S3 client with org-scoped literal keys.
Local verified-TLS wire tests cover bounded/hash-verified streams, private-file cleanup,
immutable-key/part reuse, corrupt/oversize/failure/cancel refusal, paginated canonical listings,
wrong-org/key/upload cleanup boundaries, gaps/part sizes/order/final digest and explicit staged
tail removal. Native independent PG pools prove one physical PUT/claim under the key lock and
continued N3 availability while the provider blocks. This is product-adapter boundary evidence,
not real-provider qualification or a complete object/GC/runtime implementation. Upstream
client gate clearance, exclusive controls, provider age and native recovery remain prerequisites.


Primary-object client preparation has a separate environment/_FILE credential boundary.
`TestReplicaObject*` covers bounded values/files, source ambiguity, nonregular/missing paths,
multiline/empty refusal and secret-safe errors/formatting. Construction writes no shared
settings or local store. The gated test runtime now calls that constructor. A late PUT after a lost PG lock is fenced
by time: `TestLatePutAfterPurgeIsErasedBeforeTheOrgIsMarkedPurged` lands a timed-out PUT after
the prefix delete and fails if the purge completes inside the window;
`TestOrphanSweepDeletesOnlyOldUnclaimedObjects` covers GC/erasure orphans. The provider's
honoring of the window is unqualified. Hosted provider/late-PUT and restore-coverage qualification gates remain explicit.

Host maintenance uses the exact existing PG schema and recorded staff org/region, with no
migration or local-key fallback. Tests require atomic account/audit creation, real password
verification and wrong-proof refusal, bounded secret input and redacted errors, and one-create
bootstrap across independent pools. Explicit config acceptance derives the complete application
field map; tests preserve the retained encryption key and fixed install bindings, roll back on
audit failure and verify the ordinary multi startup gate remains closed. Operator acknowledgement
that every replica is stopped is a maintenance precondition, not an automatic liveness proof.


The fixed environment SSO store has no database handle and refuses Save; concurrent Reload
and Save cannot replace its deployment snapshot. Signed issuer tests across independent PG
pools prove shared one-use login state, wrong-org and changed-settings refusal, and absence of
environment client/directory secrets in settings and PKCE payloads. The normal single store
and release startup gate retain their existing contracts; only the suite test build assembles it.

Final login/step-up, logout and signed-directory admission recognize the immutable snapshot
only when both the store's server-owned fixed marker and recorded multi mode agree. All
account/org/erasure/revocation/replay fences remain under the writer lock. Single mode and
mutable stores retain the database configuration recheck. Signed tests cover fixed directory
signatures, logout replay/in-flight-login fencing, and refusal to bypass single-mode settings.

Staff metadata preparation scopes users/audit reads to an explicit org and audits before
response publication. Tests recheck a concurrently revoked actor, refuse failed audits and
customer web mutations/content access, and compare logical usage. The staff browser performs
only read operations for accounts and SSO, validates returned metadata and suppresses stale
scope responses. Single-mode golden/UI regressions remain required; no hosted readiness is
claimed by the test-only runtime.


The test-only `Serve` runtime verifies immutable PG tenancy, the keyed shared fingerprint and
bucket identity before readiness, staff bootstrap or worker election. Request-owned org object
adapters keep upload/digest locks on a pinned connection and use verified PUT evidence in
short claims instead of remote HEAD under N3. Expiry fences parts before deletion. The runtime
integration test proves health, fixed SSO without persisted secrets, drift/bucket refusal and
readiness withdrawal/worker drain. `TestReplicaObjectRoutesUploadAndSaveOutsideWriterLock`
alternates two independent one-connection pools and permits another writer during each S3 call.
Release tests exercise direct `Serve` refusal as well as config loading. Native archive tests
prove sealed upload and attempt cadence; copies in the primary bucket are not independent
recovery. Provider request-age guarantees, cell assignment and post-restore blob coverage remain
unqualified; no production startup or hosted readiness claim changes.
