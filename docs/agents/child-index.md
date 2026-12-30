## Child DOX Index

- `internal/keyprotocol/AGENTS.md` — public identity/envelope wire validation; private crypto stays in `internal/teamkeys`.

- `docs/AGENTS.md` — mdBook manual, chapter ownership and documentation checks.
- `e2e/AGENTS.md` — build-gated Serve runtime integration and release refusal tests.

- `internal/worker/AGENTS.md` — PostgreSQL worker ownership, cancellation and takeover tests.

- `internal/blobstore/AGENTS.md` — blob stream seam, volume compatibility, org keys and shared-store identity.

- `internal/httpapi`: opaque routing ciphertext, role-gated mutations, and
  device-validated envelope writes are covered by the package integration
  tests; password/OIDC login, password change, step-up, recover, device, pairing, and upload
  endpoints use in-memory token buckets. Upload retries are byte-checked, and preview uploads remain
  content-addressed without creating an attachment row. Chunks read their body before taking the
  upload's turn (`takeUploadTurn`: `lockUpload` in memory, in multi mode a `storage.UploadTurn` row, 6 minutes at most),
  which finalize takes too; a request waits for it up to 10 seconds without a slot, then answers 503. Cancel takes it
  only if it is free. Each transaction of a turn begins with `turn.hold`. Only a wrong size or digest ends an upload; any other storage
  error is 503 with nothing changed (`writeUploadFault`, `TestAStorageFaultLeavesTheUploadPending`); chunk and finalize re-check an editor-or-higher role (`checkUploader`), the 24-hour
  session cap (`uploadLive`) and, in their transaction, that the upload is still pending
  (`checkPending`, 410; `TestAChunkOfAnEndedUploadIsNotCounted`, `TestCancelAndFinalizeTakeTurnsWithChunks`).
  Cancel and an over-quota finalize end only a pending upload and drop its file only when they did
  (`TestAFinishedUploadIsNeitherCancelledNorOverQuota`). A 404 there means no such upload, never a
  database error (`writeNoUpload`, 503): the browser takes it for the upload's end.
  Every content change passes `checkRole` (membership, role, live notebook; `checkPage` and
  `checkUploader` include it) inside the transaction that stores it, never only before it
  (`TestAMemberRemovedOrDemotedBeforeTheCommitWritesNothing`, PostgreSQL). Attachment reads need a live
  attachment and notebook (`TestADeletedAttachmentIsNoLongerServed`). `quotaExceeded` charges object
  saves, upload starts and finalizes to the target container's owner and team, counting live
  pending sessions. Admin settings/users,
  audit metadata, team membership, and encrypted comment reads/writes are
  session- and role-gated here.
- `internal/app` owns the `.kynotes.lock` data-directory lock (`storage.LockDirectory`: an `flock`
  held for the process lifetime; the file stays and is never copied or replaced, a dead holder never
  blocks; `TestDirectoryLock*`) and first-run
  bootstrap: only when no users exist, `BOOTSTRAP_ADMIN_USER`/`BOOTSTRAP_ADMIN_PASS` seed the administrator
  account and the optional `BOOTSTRAP_EVERYDAY_USER`/`BOOTSTRAP_EVERYDAY_PASS` the everyday account (different
  usernames, both flagged, one transaction); otherwise web `/setup` creates both accounts unflagged, given the one-time setup token
  (`httpapi.EnsureSetupToken`: `secrets/setup.token`, 0600, minted at start while no account exists, kept
  across restarts, startup logs a `setup_token` notice pointing to `secrets/setup.token` without the token value, deleted by setup and by any start that finds accounts;
  `TestSetupNeedsTheOneTimeToken`, `TestServeSetupTokenLogDoesNotLeakToken`; e2e `server.sh` seeds a known one), or use
  `user add [--admin | --everyday]` (default everyday, flagged). Start-up logs `no_active_admin` with the
  CLI remedy in the message when accounts exist but no active administrator account does (`WarnWithoutAdmin`,
  `TestServeWarnsWithoutAdmin`). The probe refuses an administrator account at login;
  maintenance backup refuses to copy a live data directory and restore runs an integrity
  check after replacement.
- Migration `0026_account_kinds.sql`: `users.account_kind` (`user`/`admin`, fixed) and
  `memberships.approved`; triggers refuse the admin grant on an everyday account and any membership,
  owned container, device or `user_identities` row (whose device must be the same everyday account's)
  for anything but an existing everyday account, on insert and re-point. Upgrade keeps mixed administrators' content and drops their grant. Every path
  that creates an administrator sets `account_kind='admin'`. Verify `TestAccountKinds*`,
  `TestMixedAdminsKeepTheirNotesAndDropAdmin`, `TestAdminCreatesATeamForAnEverydayOwner`.
- Account kinds in `internal/auth` (default-deny): `RequireSession`, `RequireEither`,
  `RequireSessionOrNative` (native devices: `verification.md`) and device credentials admit everyday
  accounts only (`403 admin_account`); `RequireAdmin`/`RequireStepUp` admit admin accounts only; `RequireAccount` (session, logout, logout-all, password change, step-ups) admits
  both; `RequireEveryday` serves only `GET /me/identity`. A password session on a password someone else
  set (`password_admin_known`) gets `409 password_change_required` everywhere but those account routes
  and the identity read. A new route needs a class: route functions register on `RouteMux`, `buildRoutes`
  records every pattern actually registered, and `internal/httpapi/account_kinds_test.go` fails on any
  pattern without a standard method or with a host (catch-alls `/`, `/api/`, `/api/v1/` excepted) and
  drives every other one, API or not, with both kinds and fenced sessions; public, account and device
  routes are listed there. Verify `TestEveryServedRouteIsClassified`, `TestEveryRouteRefusesTheOtherKind`,
  `TestEveryAccountRouteServesBothKindsUnfenced`, `TestPasswordChangeIsForcedAtFirstSignIn`,
  `TestAdminAccountsCannotPairDevices`, `TestKindGatesHoldWithoutTheTriggers`, `TestRefuseSessionKeepsKindsApart`.
- Session failures in `internal/auth`: only `auth.ErrSignedOut` (no cookie, a malformed or unknown
  token, a revoked, expired or disabled session; test with `auth.SignedOut`) is 401. Any other session or
  role lookup error is the store failing: every wrapper, `GET /auth/session` and admin intake answer
  `503 unavailable` with `Retry-After` (`auth.SessionUnavailable`) and never run the handler, so a browser
  keeps its key and queued edits. A step-up callback that hits it restarts sign-in. Logout and logout-all
  whose revocation does not commit answer 503 "not signed out yet" and leave the cookies alone; logout
  refuses (400, nothing ended) a request that also carries a device credential it would not end. Logout
  keeps its CSRF check: a page that lost `csrf_token` reads `GET /auth/session`, which re-issues it. Verify
  `TestSessionWrappersAnswer503WhenTheStoreFails`, `TestSessionWrappersKeep401WhenSignedOut`,
  `TestRequireAdminAnswers503WhenTheRoleLookupFails`, `TestSessionRouteAnswers503WhenTheRoleLookupFails`,
  `TestAdminIntakeAnswers503WhenTheStoreFails`, `TestSignOutDuringAnOutageKeepsTheSessionAndItsCookies`,
  `TestSSOStepUpCallbackRestartsWhenTheSessionLookupFails`, `TestSignOutRefusesADeviceCredentialItWouldNotEnd`,
  `TestSessionReadReissuesALostCSRFCookie`.
- Sessions ended on purpose (multi mode): every statement that ends browser sessions because KyIdentity logged it out, the person signed out everywhere,
  was disabled, removed or erased, or their organization deleted, first calls `storage.NoteEndedSessionsTx` in its transaction, with the same condition.
  Never for `org_not_active`, an expiry, an export-only sign-in that ends with its organization's stop, or a reset of a password, role or key.
  `auth.SayEnded` (around both `GET /auth/session` routes) looks only at the session its own cookies name, `kynotes_session` first, then
  `kynotes_last_session`, answers 401 `reason: "ended"` with the mark, and clears them, but only a check with `X-Kynotes-Start`
  (`TestOnlyAStartingPageIsToldThatItsSessionWasEnded`). The rows of sessions that ran out or were revoked stay
  `storage.EndedSessionsKept` (30 days) too, or a later end couldn't be noted: a query
  that counts or lists sessions checks both times (`storage.LiveSessionsTx`). Verify `TestALogoutCountsNoSessionThatRanOut`, `TestABrowserLearnsOnceThatItsSessionWasEnded`,
  `TestAnEndedSessionIsSpokenOfOnlyToItsBrowser`, `TestASingleTenantServerRecordsNoEndedSessions`, `TestEverySessionThatEndsIsNoted`.
- Session mark in `internal/auth`: `SessionMark(id)` (SHA-256 of `kynotes/session-mark/v1\x00` + the
  stored session ID, first 16 bytes as hex) names a session for its whole life, independent of the pairing
  secret; login, setup and `GET /auth/session` answer it as `sessionMark`. `refuseChangedSession` runs in
  `RequireAccount` (so every cookie wrapper and logout) and `RequireEither`: a non-GET/HEAD/OPTIONS request
  whose `X-Kynotes-Session` names another session gets `409 session_changed` before the handler; no
  header is checked as before. The mark is never logged or audited. Verify
  `TestEveryWrapperRefusesAWriteFromAnotherSessionsPage`, `TestEveryCookieWriteRefusesAnotherSessionsMark`
  (walks every unsafe cookie route), `TestSessionMarkSurvivesAPairingSecretChange`,
  `TestSignOutEndsOnlyTheSessionThePageNames`, `TestSetupAndSignInNameTheirSession`.
- Tenancy PR 1 (`docs/superpowers/specs/2026-11-23-tenancy-design.md`, DESIGN.md "Tenancy amendment"):
  migration `0032_orgs.sql` and `storage.ensureOrgs` (run by `Open` after migrating). Every org-owned
  table has `org_id`, defaulting to `storage.DefaultOrgID`; `audit_events.org_id` is nullable with no
  default, and every audit writer names the org (`storage.DefaultOrgID` in single mode). A new
  table must be classified in `internal/storage/orgs_test.go`; a new org-owned one gets the
  `_org_exists`, `_org_fixed` and, with a parent, `_org_parent` and `_org_parent_move` triggers. A
  column added to a cleanup source table must be written into existing rows by its migration
  (docs/CLEANUP-CAPACITY.md). Release builds refuse `KYNOTES_TENANCY=multi`; `KYNOTES_STAFF_ORG_ID`,
  `KY_CELLS` or `KYNOTES_REGION` in single mode also fail every config load (`tenancyEnv`); the multi-tenant gate reads the
  build-tagged constant `multiTenantBuild` (`internal/config/gate_release.go` `false`,
  `gate_kye2e.go` `true` only under `-tags kye2e`), and a `kye2e` build admits `multi` only with
  an `https` `KYNOTES_SSO_ISSUER` under `.test` (RFC 2606). The private hosted build, `-tags
  kyhosted` (`gate_hosted.go`, `HostedBuild`; ky-kubernetes `docs/HOSTED-BUILD.md`), refuses every
  `KYNOTES_TENANCY` but `multi` (unset included) in `tenancyEnv`, every issuer but exactly `https://`
  one of `hostedIssuerHosts` (`internal/config/hosted.go`), and in `MultiOnlyCommand` every command
  but the server and `hostedCommands`; both tags together do not compile. `scripts/check-test-build-tag.sh`
  (CI `checks`) keeps `kye2e` and `kyhosted` confined to the gate files, `internal/web/embed_{public,hosted}{,_test}.go`, `e2e/`, docs and guard scripts and
  forbids `-tags`/`GOFLAGS` in release paths; `scripts/check-release-image.sh` verifies `go
  version -m` and the release refusal on `kynotes-server:ci` before publish and in
  `release-image.yml` before push and on the pushed digest. Single-tenant API answers are pinned by
  `TestSingleTenantUpgradeGolden`: `testdata/tenancy-golden/legacy.*` is a database the release
  before tenancy wrote (`-update-legacy` runs only there), and `upgrade.txt` is every answer after
  upgrading it. Never regenerate `upgrade.txt` to make a change pass; `-update-golden` is only for an
  answer that is meant to change. Verify `TestEveryTableIsClassified`, `TestOrgOwnedTablesHaveOrgID`,
  `TestUpgradePutsEveryRowInTheDefaultOrg`, `TestOpenRefusesAnotherTenancyModeAndWritesNothing`,
  `TestOrgTriggersRefuseCrossOrgRows`, `TestTenancyEnvRefusesWhatThisReleaseCannotRun`,
  `TestReleaseBuildRefusesMultiTenant`, `go test -tags kye2e ./internal/config/...`, `TestHostedBuild*` (`-tags kyhosted`),
  `scripts/check-test-build-tag.sh` and the golden.
- Tenancy PR 2, the PostgreSQL store (DESIGN.md "Tenancy amendment, PR 2"). Handlers keep writing
  SQLite-dialect SQL; `internal/storage/pgdialect` (ported from KyIdentity's, keep the two in step)
  translates it: `?`/`?NNN` placeholders, renumbered so only the arguments a statement uses are
  bound, `INSERT OR IGNORE`, `X'..'`, `zeroblob`, `lower(hex(randomblob(N)))`, `LIKE`, and Go bools
  as 0/1. Anything else that differs is written portably at the call site: two-argument
  `max`/`min` as `CASE`, an `ON CONFLICT` target that is a key on both backends, no error caught
  and recovered inside a transaction (PostgreSQL aborts the transaction; use `ON CONFLICT DO
  NOTHING` and `RowsAffected`), and no placeholder compared both as text and as a number. Every
  SQLite migration needs `internal/storage/postgres/<same number>_*.sql`
  (`TestPostgresSchemaMatchesSQLite`). Mechanisms that exist only on SQLite branch on
  `storage.IsPostgres(db)`: `storage.CleanupFor(db)` for comment and sealed-link cleanup,
  `checkDatabaseBudget`. Opening PostgreSQL retries a refused or unroutable first connection for up to
  30 seconds (`pingUntilReachable`; a new pod's address can be refused until NetworkPolicy admits it) and
  returns any other error at once. Never send a setting as a startup parameter (`cfg.RuntimeParams`):
  PgBouncer drops it. `setSession` sets the limits after connecting, reads them back and refuses the
  connection otherwise (`ErrSession`); `openPostgresBound` adds `statement_timeout` for a serving replica
  only, and `migratePostgres` lifts the limits for its own connection, which it then drops. `BackupPostgres`
  lifts the statement limit for its transaction: a table's `COPY` is one statement. Every other scheduled job
  works in batches or under a limit of its own (`gcSliceLimit`); a new one must too. Verify
  `go test ./internal/storage/pgdialect`, `TestStartWaitsForAnotherMigration`,
  `TestBackupOutlastsTheStatementLimit` and
  `TestReplicaOpenVerifiesImmutableTenancy`. With `KYNOTES_TEST_DATABASE_URL` set (a UTF8, C-locale PostgreSQL),
  every `storage.Open(path)` in a test opens a schema named after the path; ci.yml `postgres` runs
  the store-using suites that way, without `internal/backup` and `cmd/kynotes-server` (capsules and
  offline commands work on the SQLite file) or `internal/mirror` (off in multi mode). A test about SQLite itself calls
  `storage.SkipOnPostgres` with the reason; httpapi tests write failure triggers with
  `refuseTrigger`/`dropTrigger`/`afterInsertRun`, order by insertion with `rowOrder` and read the
  catalog with `testTables`/`columnsQuery` (`internal/httpapi/backend_test.go`). Verify
  `TestPostgresSchemaMatchesSQLite`, `TestPostgresWritersAreSerialised`,
  `TestTranslate*`, `TestObjectReadSelectsTheVersion`, and the `postgres` CI job.
- PostgreSQL connection budget (`docs/DEPLOYMENT.md`): keep a single pool (`postgres_pool.go`).
  Budgeted API work, including database-backed rate limiting, borrows at most one connection
  per admitted request; pinned paths reuse their lease and step-up spends its token in its
  existing write transaction. Reserve three slots for worker election, serial jobs and probes,
  and require at least two request slots (`KYNOTES_DB_MAX_OPEN_CONNS >= 5`; HTTP admission also
  clamps `< 2` with a warning log). Keep client body reads out of database admission: buffer
  controls in separate public and verified-session lanes with short read deadlines (5 s fixed for
  anonymous; 5 s idle/no-progress extended on 16 KiB control / 64 KiB streamed progress, capped
  at `server.read_timeout`, and cleared once the body is read), release body slots before handler
  execution, cap each authenticated user strictly below total slots (`max(1, slots/2)`) across
  both body intake and API execution, size wait queues with `admissionQueueSizes` (replica-wide
  `10×slots` floored at `minAPIWaiters = 16`, per-user `2×slots` floored at `minPerUserWaiters = 8`,
  both capped) so 2-slot replicas queue a short burst instead of answering 503
  (`TestDatabaseAdmissionTwoSlotBurstWaitsAndFloodIsRefused`,
  `TestDatabaseAdmissionTwoSlotPerUserQueueBounded`, `TestDatabaseAdmissionBurstOfCheapReadsWaits`, `TestDatabaseAdmissionSustainedOverloadStillRefuses`), and yield on streamed uploads. SSO login, the back-channel logout's token check, a sign-in's wait for the organization list, the app list (`suiteCache`: one question per person at a time, 3 seconds, a failure remembered for 10; `TestSuiteCacheAsksOnceAndRemembers`, `TestSuiteAppsHoldNoSlotAndGiveUp`), callback, blob/object reads (`GET /objects/{id}`, `/conflicts/{id}`, `/attachments/{id}`, `/attachments/{id}/preview`), note saves (`PUT /objects/{id}`) and every storage call of an upload (`requestObjects.remote`) give their slots back across external/S3 I/O and WAN streaming (`yieldAdmission`) and retake them through the bounded queue when further DB work remains; replica object-store (`*requestObjects`) blob downloads also hold a separate bounded per-user (`maxPerUserBlobTransfers = 4`) and replica-wide transfer permit (`acquireBlobTransfer`) from `blobs.Open` through response completion so staged scratch copies stay bounded per user, while uploads have permits of their own (`acquireUploadTransfer`), so slow ones take no download's place (`TestSlowUploadsLeaveRoomForEverybody`), and local-volume backends apply no transfer cap (`TestNoStorageCallHoldsASlotOrAConnection`, `TestDatabaseAdmissionYieldsSlotsAcrossExternalCall`, `TestDatabaseAdmissionRetakeShedsUnderOverload`, `TestBlobReadYieldsDatabaseAdmission`, `TestReplicaAttachmentDownloadsBoundedByPerUserTransferPermit`, `TestLocalVolumeConcurrentDownloadsNoTransferCap`, `TestReplicaObjectSaveYieldsPoolAndAdmissionDuringS3Put`).
  Intake session checks are cached on the request context with a verification timestamp (`maxSessionCacheAge = 100 ms`, enforced in `ResolveSessionCached` and `CachedSessionUserID`) for safe read methods (`GET`, `HEAD`, `OPTIONS`) on non-admin routes that do not wait in admission; any request that queues in admission, any non-safe/mutating HTTP method (`POST`, `PUT`, `PATCH`, `DELETE`), and `RequireAdmin` always drop the pre-admission snapshot and re-query live revocation/user status after admission (`TestSingleSessionLookupPerHTTPRequest`, `TestDatabaseAdmissionRechecksRevokedAndDisabledSessions`, `TestResolveSessionCachedExpiresByAge`).
  Intake priority does not replace route authorization, and intake device checks read lockout
  state without reserving failures (`Lockout.Locked`). Verify `TestDatabaseAdmission*`,
  `TestCheckDevice*`, `TestReplicaObjectRoutesUploadAndSaveOutsideWriterLock` and
  `TestMultiServeConnectionBudget`.
- Tenancy PR 3a, isolation between orgs (DESIGN.md "Tenancy amendment, PR 3a"). N7: migration 0033's
  `*_org_match` triggers keep members, invitees and envelope devices in the container's org; they are a
  backstop, and handlers compare the org in their own query first so another org's ID answers as a
  missing one (`TestCrossOrgInviteeIsRefusedAsMissing`: without the handler check the trigger answers
  500). Audit writers bind the actor to `storage.AuditOrgSQL`, never a constant. `TestCrossOrgMatrix`
  (`internal/httpapi/cross_org_matrix_test.go`) seeds org B with one of everything and calls every route
  that names a row in its path, as org A's owner, editor and viewer, with B's ID and with a random one:
  answers must match bar `Date` and the request ID, and B's rows must not change. A new such route fails
  `TestEveryRouteIsInTheCrossOrgMatrix` until `matrixIDs` maps its parameter or `crossOrgExempt` gives a
  reason; a route that refuses `{}` before authorizing needs a valid body in `matrixBodies`.
- Tenancy PR 3b, identity binding (DESIGN.md "Tenancy amendment, PR 3b"). A rule that differs by mode
  reads the recorded mode in SQL (`server_settings` `tenancy_mode`, `staff_org_id`, `region`;
  `storage.TenancyOf` in Go); single mode must answer as before. Sign-in: `tenancyRefusal` in
  `sso_routes.go` (403 `org_required`, `org_not_active`, `account_erased`, and `org_mismatch` at the
  account lookup, each audited `auth.sso_refused reason=...`); N6 in `auth.SessionRole`'s SQL and in
  the callback (`claims.AppAdmin` only from the staff org). Directory webhook: `org_id` is read from the
  signed user body; in multi mode a body not naming the account's org applies removals only
  (`sso.webhook_org_mismatch`), no account is created, and `user.erased` for the account's org records
  `erased_subjects`. Logout: `auditLogoutOrg` reads the verified token's `org_id`. Verify
  `TestMultiModeSignInNeedsAServingOrgInThisRegion`, `TestAdministratorsAreStaffOnlyInMultiMode`,
  `TestMultiModeDirectoryKeepsAccountsInTheirOrg`, `TestMultiModeLogoutWithAnotherOrgStillEndsSessions`.
- Tenancy PR 3c, multi-mode refusals (N5). A route that sets up or configures a single-tenant install,
  or takes a password or a recovery code, is wrapped in `singleModeOnly` (404 in multi mode;
  `refuseSingleModeRoutes` in `NewRouter` answers it ahead of the size check, admission, rate limit, sign-in
  and database): `/setup`, `POST /admin/sso`, `/admin/sso/pair` (v1 and legacy `/api/...` aliases),
  apply-setup, login parameters, login, login-upgrade, password change, password step-up, recovery.
  A new password path or setup route needs the same; wrap the handler outermost, so the router finds it. `auth.resolveSession` ends a password session in multi mode.
  `/api/v1/admin/backup/` is 404 there, and `config.MultiOnlyCommand` refuses the capsule commands.
  A staff administrator's account is created only by `provisionStaffAdmin` (`sso_routes.go`), at the
  first browser sign-in, from the verified token's org (the staff org) and role, never from a name or
  address; the token decides, not the user name's form. `refuseSignIn` hands the sign-in page a
  reason code for `ssoKindMessages` only (`web/src/signIn.ts` explains each). Verify `TestMultiModeRefusesEveryPassword`, `TestMultiModeRefusesSingleModeRoutesFirst`,
  `TestMultiModeRefusesSetupAndSSOConfiguration`, `internal/httpapi/staff_signin_test.go`, `web/src/signIn.test.ts`.
- Tenancy PR 4a, the org mirror: `internal/orgsync` (`Poller.Poll` applies `suitedir.Client.Orgs` from the
  `server_settings` cursor `org_feed_revision` (`org_poll_revision` before migration 0049; a new column that the listing fills needs a new name again, or orgs already read stay without it; the payment state has `Poller.Payments` for that) in portions of `portionOrgs`, one transaction each with its own cursor, never splitting a revision, `WHERE excluded.revision>=orgs.revision`; a cut-off poll goes on behind its last portion, and one statement serves all orgs of a portion where nothing ends: `internal/orgsync/portions_test.go`, on PostgreSQL also from a distant one;
  `Poller.Await` is sign-in's single-flight wait, gated per org ID; the poll slot is a one-slot channel taken in a `select` on the caller's context, so no wait outlives its deadline). The router takes a `*orgsync.Poller`
  extra and passes it to `SSORoutes`; `tenancyRefusal` waits for it only when the token's org is not
  mirrored. Never delete an `orgs` row: a deleted org stays as a tombstone. Verify
  `go test ./internal/orgsync` and `TestMultiModeSignInWaitsForOnePollOfAnUnmirroredOrg`.
- Tenancy PR 4b, org status: `storage.OrgServes(col)` is the one SQL predicate for "this org may be
  served" (always in single mode). `ResolveSession`, `resolveDevice`, the public share-link reads, GC's
  sweep and `webpush.Fire` carry it; a new credential path or worker over customer rows must too.
  A stopped org keeps its sessions and devices, which answer 403 `org_not_active` (`auth.orgVerdict`,
  one rule for both), and `orgsync` audits `org.stopped`; only a deleted org's sessions are removed
  (`org.sessions_ended`). `device_revoked` makes a phone erase its copy, so a deleted org's phones, native or
  paired, answer it only once its purge has begun (`orgDeleted`: the committed fence, or `purged_at`); a restore or
  a provider change ends a native sign-in with `expires_at`, never `revoked_at`. In single mode too, every phone
  of a disabled account answers it (`accountEnded`), an unpaired one never
  (`TestAPhoneLearnsOnlyFromTheFinalPurge`, `TestARestoreOrAProviderChangeErasesNoPhone`, `TestADisabledAccountsPhonesErase`). The same 403 answers one person
  paused by the directory (`storage.AccountPaused`): `users.status='active'` stays the test for serving.
  Nothing but the signed update changes a paused account's access, password or keys (`admin_routes.go`,
  `auth/recover`; `TestAPasswordResetWaitsOutAPause`). An org whose purge begins, or is over, during an attachment
  request ends the credential there too (`errAccountEnded`); a missing row is never `org_not_active`.
  A stop pauses only accounts of the org it names (`logoutOrgOwn`, `TestAStopForAnotherOrgPausesNobody`), and one
  during an upload leaves the upload live (`writeOrgRefusal`).
  Verify `TestStoppedOrgIsRefusedOnEveryCredential`, `TestStoppedOrgsRemindersWait`,
  `TestGCWaitsWhileTheBlobsOrgIsStopped`, `TestPollEndsOnlyADeletedOrgsSessions`, `TestSuspendAndResumeThroughThePoll`,
  `TestAPausedPersonsRemindersWait`.
- The org feed's age: `OrgServes` also needs `storage.OrgFeedCurrent()` (`org_feed_read_at`, the DB
  time of the last complete `orgsync` read, within `OrgFeedMaxAge` and at most 5 minutes ahead of the
  DB clock, and no restore replay) for a
  customer org. `OrgPending`/`OrgExportPending` are the orgs that would serve but for that, and during
  a replay the enabled `stale` ones in a served cell (a restore marks every customer org `stale`); a
  stop stays a refusal during a replay (`TestARestoreReplayKeepsStopsRefused`). A session
  (`auth.ErrOrgUnknown`), device (`codeUnavailable`) or share link of one answers 503 and is kept;
  `tenancyRefusal` answers `errOrgUnknown` (browser 503 with `Retry-After`, native `restart_sign_in`)
  for one, and for an unmirrored org whose poll failed. Only `orgsync` stamps (in the transaction of the listing's last portion, or one
  standalone write for an empty listing), and only when the read reached the feed's end; `storage.Open` seeds the key once, a second
  past `OrgDeleteFeedMaxAge` (serving starts, nothing is deleted before the first poll:
  `TestAFirstStartDeletesNothingBeforeKyIdentityAnswers`), and never refreshes it. Workers keep `OrgServes`, so they wait. Object GC and the orphan sweep, the
  jobs that clean up content for good, carry `storage.OrgDeletes` instead, in the list and again in each delete's
  transaction: the same but for this app's switch (an erasure must finish while the app is off:
  `TestObjectGCFinishesAnErasureWhileTheAppIsOff`) and on a read within `OrgDeleteFeedMaxAge` (1 h), since KyIdentity may have stopped the
  org since (`TestObjectGCWaitsForARecentDirectoryRead`, `TestObjectGCChecksTheReadAgainAtTheDelete`). `PurgeOrg`
  needs that read and status `deleted` too. `deleted` is final: `orgsync` lets no later listing change it, only a
  restored `stale` org asks again. `checkPurgeable` runs in
  each of its transactions and before each stored file (`Objects.Purge`'s `may`); a stopped purge keeps its
  progress for the next run (`TestDeletedOrgsWaitForARecentDirectoryRead`, `TestPurgeStopsBetweenBatches`,
  `TestPurgeStopsBetweenStoredFiles`). Deletions that are part of serving (a delivered reminder) keep `OrgServes`. The replica blob backend (`replica_blobs.go`)
  rechecks the org through `orgAdmits`: pending is `auth.ErrOrgUnknown`, which every caller answers
  with `writeBlobError` or `writeTeamKeyError` (503, `Retry-After`) and which must never mark an
  upload failed; a stop is `auth.ErrOrgStopped` (403 `org_not_active`, the upload stays live too). Verify `TestTheFeedStampMovesOnlyOnACompleteRead`,
  `TestReplicasShareTheFeedStamp`, `TestAnOldFeedMakesServingOrgsPendingNotStopped`,
  `TestACompleteReadLowersAStampFromTheFuture`, `TestBlobRoutesWaitForAnOrgThatTurnsPendingMidRequest` (PostgreSQL),
  `TestAnOldOrgFeedWaitsAndKeepsEveryCredential`, `TestSignInWaitsWhileTheOrgCannotBeChecked`.
- Tenancy PR 4c, `export_only`: `auth.ExportRoutes` (patterns, matched on `r.Pattern`) is the whole
  surface an export-only session reaches; `refuseExportOnly` runs in `RequireAccount` and `RequireEither`,
  before any kind or handler check. Adding a route the browser export needs means adding it there;
  `TestExportOnlyAdmitsOnlyTheExportRoutes` drives every served session route and fails on a stale or
  missing entry. Such a session claims KyIdentity's key handoff like any other, but never the first-key
  allowance (`TestKeyringExportOnlySessionOnlyOpensItsKey`), so a new browser opens the key the account has,
  in memory only unless it held the account's key before (`openVaultFor` in `web/src/main.tsx`);
  the org admits it while `storage.exportStates` holds (`deletion_scheduled`, or `suspended` with `orgs.export_revision` = `orgs.revision`, KyIdentity's
  `export`; a server that doesn't know the column moves the revision on, which closes it), always with `enabled`; `Session.organizationStatus` picks the page's words (`exportOnlyText`);
  a listing that says the org serves ends these sign-ins as expired, and one that began before it (`orgsync.endExportSignIns`, `auth.MintSSOSession`,
  `TestPollEndsExportSignInsOfAnActiveOrg`, `TestAnActiveOrgEndsItsExportSignIns`), and the page, which looks every 15 s, signs in again by itself, or after a click where it ran an export or the browser held no key (`stopExport`, `isBorrowed`);
  an empty comment or attachment list is 404 to anybody but a member of an existing page's notebook (`objectListed`, `TestAnEmptyListOfAPageIsOnlyForItsMembers`);
  `Session.exportOnly` makes the whole page read-only (`writer`, `drainQueue`, `resumeUploads` in
  `web/src/main.tsx`; the browser check "people of an organization that is due for deletion …" and "a paused organization's people …"). The KySignOn confirmation routes (`/api/v1/auth/oidc/step-up*`) are on it, and a
  confirmation keeps the session's server-recorded `export_only` through verify and consume, so
  an SSO export session can fetch its recovery copy; the blob reads (`replica_blobs.go`) admit
  `storage.OrgExports` for an export_only session (KyNotes H4). Verify that test,
  `TestMultiModeSSOStepUpCreatesAnIdentityAndServesExport`, the export reads in
  `TestReplicaObjectRoutesUploadAndSaveOutsideWriterLock` (PostgreSQL), `TestExportOnlySessionSurvives`,
  `TestMultiModeExportOnlySignInDuringDeletion` `TestPollMirrorsExport` and `TestPollKeepsSessionsForDeletion`.
- Tenancy PR 4d, the purge: `storage.purgeSteps` (`internal/storage/purge.go`) is the deletion order,
  children first, one batched `DELETE ... WHERE key IN (SELECT key ... LIMIT purgeBatch)` per transaction.
  A new table with a foreign key to a purged table must join it (`TestPurgeOrderCoversEveryCascade` reads
  the backend's foreign keys). Verify `TestPurgeLeavesNoRowOfTheOrg` (no value of the deleted org left
  in any table, the other org untouched) and `TestPurgeKilledBetweenBatchesFinishesNextRun`.
  The purge takes the org's object-prefix delete (`storage.PurgeObjects`); without one, or if it
  fails, nothing is marked purged. Multi-mode blob GC is `storage.RunObjectGC`: candidates and the
  re-check are per `(org_id, digest)`, under `storage.BlobLockName`, rows commit before the object
  delete. The elected worker runs a pass as `RunObjectGCSlice` slices of about `gcSlice` (2 s),
  resuming from `object_gc_cursor` (JSON: the remaining due-blob queue and last org done).
  A one-minute hard limit cancels slow I/O or lock waits; that candidate/org waits for the next
  pass so later work can progress. The whole-pass wrapper returns slice errors. Per org it marks
  blobs under that org's write lock, never the install-wide one, and reads the org's claims in
  one query; only an unclaimed object is re-checked under its lock. Verify `TestObjectGC*` and
  `TestPurgeDeletesOnlyTheDeletedOrgsPrefix` on PostgreSQL; `KYNOTES_GC_SCALE=1` runs
  `TestObjectGCPassAtScale` (52k blobs, logs pass time and statements).
  Late-PUT fence: the purge's first run records `purge_fence:<org>` (database time) with the
  started audit; it deletes the prefix every run but marks purged only on a run at least
  `blobstore.LatePutWindow` later. `SweepOrphanObjects` (per org inside `RunObjectGCSlice`) deletes unclaimed
  objects over an hour old by provider time; each deletion re-reads the claim and that the org
  serves, under its session lock. The purge re-reads `deleted` before the prefix and at the mark. Verify
  `TestLatePutAfterPurge*` and `TestOrphanSweep*`.
- The `devices` step, a purge's and member erasure's, first records the batch's phones, native and paired,
  in `ended_devices` (`recordEndedDevices`, same transaction, both statements ordered by ID):
  secret hash and the day of the deletion (not of an earlier revocation), never an ID. `auth.lookupDevice` reads it only when the device row is missing;
  `SweepSharedState` deletes it after `EndedDeviceKeep`. Verify `TestDeletedPhonesLeaveOnlyAHashAndADay`,
  `TestAPurgeRecordsAPhoneSignedInMeanwhile`,
  `TestAPhoneLearnsItsAccountIsGoneAfterThePurge` and `TestSweepForgetsEndedDevicesAfterTheirTime` (PostgreSQL).
- Member erasure uses `CleanupFor(db).AdvanceSeq` and `TombstoneComment`, one fresh sequence per
  retained comment so paginated sync delivers every deletion. Directory erasure runs only in multi
  mode; single mode refuses `user.erased`. Verify `TestMultiModeDirectoryKeepsAccountsInTheirOrg`.
- Tenancy PR 4d-2, member erasure: `eraseMemberTx` (`internal/httpapi/erase.go`, in the `user.erased`
  transaction: status `erased`, pending invitations, ownership transfer, `removeMemberTx`) then
  `storage.EraseMembers` (finished once `auth_secret_hash` is empty, never by the username; `eraseSteps`, batched by member ID; a table holding a user ID with no
  foreign key, as `pairing_nonces`, needs its own step; comments in kept notebooks are tombstoned and
  the user row is scrubbed and kept, owner decision 12). Verify `TestEraseKeepsSharedNotebookAndDeletesSoleOnes`,
  `TestEraseSuccessorIsAnyApprovedMember`, `TestEraseMembersKilledBetweenBatchesFinishesNextRun`.
  Nothing may take an account out of status `erased` (`syncSingleUser` leaves it alone), or the job no longer finds it;
  `ResumeErasures` puts back what earlier versions let out. Verify `TestADeletedPersonsUsernameIsFree`,
  `TestAnInterruptedErasureIsResumed`, `TestSomebodyErasedBeforeTheirFirstSignIn`.
- Object I/O preparation (`internal/blobstore.Objects`) uses the exported shared S3 client,
  binds one resolved org, verifies bounded private ciphertext streams, reuses immutable keys,
  and stores numbered upload parts with explicit tail/post-commit cleanup. Independent single-
  connection PG pools demonstrate key-lock/claim ordering without N3 across network I/O.
  It does not yet implement the complete Backend/Temporary adapter or runtime selection.
  Preserve single volume behavior; exclusive marker creation/provider age metadata, GC,
  provider qualification and hosted startup remain prerequisites. See blobstore's child DOX.

- Fixed multi-mode SSO preparation: pass `readReplicaInputs`' validated `SSO` snapshot to
  `sso.NewFixedStore`; it has no DB handle, never reloads persisted settings and rejects Save.
  Shared PKCE state still belongs to the route's PG database. Only recorded multi mode
  plus this fixed-store marker uses the immutable snapshot at final login/step-up/logout/
  directory admission (a step-up consume inherits the marker its verify passed: KyNotes C1,
  `TestMultiModeSSOStepUpCreatesAnIdentityAndServesExport`); single and mutable stores retain their SQL configuration recheck. No environment client/directory
  secret enters settings or pending-state rows. The original `NewStore` stays mutable in single
  mode. Verify `TestFixed*`, signed two-pool callback/one-use/wrong-org/settings-mismatch cases,
  existing SSO/strong-key tests and golden. Runtime construction/startup remain gated.
- Host-only tenancy maintenance uses the exact existing PG schema without migrations.
  `user` is refused in multi mode, and a start with `BOOTSTRAP_ADMIN_PASS` or an everyday bootstrap
  variable set too (`refusePasswordBootstrap`); the single-mode paths retain their behavior.
  A release build refuses `accept-replica-config`, `qualify-object-store`, `check-files` and multi-mode `user`
  before they run (`config.MultiOnlyCommand`, owner 28 Nov); `pg-backup`/`pg-restore` stay for
  single-tenant restores (`docs/RESTORE.md`). Verify `TestReleaseBuildRefusesMultiOnlyCommands`,
  `TestE2EBuildRunsMultiOnlyCommands` and `scripts/check-release-image.sh`.
  `qualify-object-store` runs `blobstore.QualifyProvider` with the replica object environment and
  credential reader; verify `TestProviderQualificationOnVersionedS3` (CI `object-store`) and
  `TestQualifyObjectStoreRefusesIncompleteInput`. It proves no SigV4 request-age refusal.
  `check-files` (`internal/app/check_files.go`, `storage.CheckObjects`) lists files the store lacks by
  org ID and digest. It stays read-only (READ ONLY transactions, HEAD requests), holds one page of rows
  and fails on an incomplete run. Verify `TestCheckObjects*` (the versioned one in CI `object-store`)
  and `TestCheckFilesFailsOnAMissingFile`.
  `accept-replica-config --confirm-stopped` loads the complete app-owned field map through a
  separate read-only maintenance loader, requires the retained salt key and fixed mode/staff/
  region, and atomically audits changed names only. Stop every replica first. Release startup remains refused; the gated test runtime is described below. Maintenance
  never mints local keys or recovers bytes.
  Verify `TestUserCommandMakesNoAccountInMultiMode`, `TestReplicaMaintenance*`,
  `TestReplicaAccept*`, existing bootstrap/user/golden tests and both backend race profiles.

- Staff surface preparation in recorded multi mode: `GET /admin/users` requires one `org`
  query value and returns only that org's accounts/usage; `/admin/audit` defaults to platform
  rows and accepts one org. `staff.read` is a platform audit naming the selected org, committed
  before disclosure with an in-transaction `SessionRole` recheck. `/admin/orgs` is read-only
  mirror/pool/usage metadata. User/team web mutations and team listing are absent in multi mode;
  staff accounts remain host-managed and customer lifecycle remains KyIdentity's.
  Multi user/session responses alone add `user.tenancy="multi"`; single responses keep their
  exact shape. The web StaffConsole keeps one AppFrame navigation, native org/scope selectors,
  read-only account/SSO views and scope-bound asynchronous results. SingleAdminConsole remains
  the original surface. No UI choice grants access or changes the startup refusal.
  Verify `TestStaff*`, N6, route classification, quota regressions, cross-org matrix and golden;
  `staffAPI.test.ts` and `staff-console.e2e.ts` exercise parsing, scope changes and late responses.
- PostgreSQL backup transport (multi mode): `pg-backup --out` / `pg-restore --in --confirm-stopped`,
  DSN and key file (`KYNOTES_PG_BACKUP_KEY_FILE`, 64 hex) from the environment only.
  `storage.BackupPostgres` streams every table by COPY from one REPEATABLE READ snapshot, in
  foreign-key order, with row counts and sequences in a trailer; `backup` seals it in 1 MiB
  AES-256-GCM frames whose associated data binds salt, index and the final flag. Restore loads
  only into a just-created target, with user triggers off (usage counters must not count twice)
  and foreign keys on, then commits the restore fence in the same transaction.
  `storage.RestoreReplayKey` keeps every customer org unserved (`OrgServes`) until
  `httpapi.FinishRestoreReplay` sees both suite feeds empty past their cursors. Verify
  `TestPostgresArchive*`, `TestSealedArchiveRefusesEveryChange`, `TestPostgresBackupRestoresFencedAndGated`
  and `TestRestoreAfterPurgeReplaysBeforeServing`; a new table must be seeded in the round trip.
- Native PostgreSQL restored-target preparation: `prepare-postgres-restore --confirm-restored`
  reads `KYNOTES_DB_DSN` only from the environment, opens the exact existing schema without
  migrating and refuses recorded single mode. Stop every replica before targeting a separately
  restored database. `backup.PreparePostgresRestore` commits credential/link/invitation revocation,
  deposit schedule off through the shared recovery client, tenancy reset and platform audit together.
  Preserve encryption identities, deployment/recovery keys, erasure fences and permanent store ID.
  Failure leaves the transaction unchanged and forbids starting the target. The command does not
  recover native PG bytes, select a backup transport or enable multi startup. Existing SQLite
  restore uses the same credential helper with its prior behavior. Verify `TestPostgresCurrent*`,
  `TestPostgresRestore*`, capsule restore/cleanup regressions and the single-tenant golden.
  PostgreSQL CI runs the dedicated restore tests in backup/cmd; their other suites stay SQLite-only.
- Erased-feed reconciliation: `httpapi.PollErased` uses the shared authenticated
  `suitedir.Client.Erased` API on the elected minute schedule. Network fetches precede writer
  transactions; each notice commits its fence, access revocation, ownership transfer, audit
  and cursor together. Compare the cursor inside the transaction so a stale replica cannot
  replay or skip another worker's work. A mismatched account/fence org refuses that notice
  without advancing past it; unknown subjects retain a fence without a placeholder account.
  Webhook and feed share `eraseSubjectTx`. SSO provisioning and final session/step-up
  identity checks re-read erasure fences under the writer lock, closing a late-callback race.
  Single mode does not fetch or write anything.
  Restore clears both feed cursors; replay re-erases restored members before batched cleanup.
  Verify `TestErasedFeed*`, scheduler cadence/takeover, both backend suites and the golden.
- Tenancy PR 4e: `org_pool` is report/grant state; PostgreSQL-only `org_usage.bytes` is
  maintained by content triggers. Keep new charged content in both the counter and the full-sum
  regression. Pool checks run inside each growth transaction; upload finalization subtracts its
  live reservation. While KyIdentity answers no report, the ceiling it last answered
  (`org_pool.granted_bytes`, migration 0046) counts for `storage.PoolGrantOutage` (24 hours) after the
  report it answered, on the database's clock (`storage.PoolGrant`): preparing a report, or getting no
  answer, never touches it, a lower answer counts at once. A change of a serving org in KyIdentity's feed makes it
  report at once and drops the answer on its way (`askAgain`, `TestAChangedOrgWaitsForItsOwnAnswer`). A write that can't be judged now (no answer
  yet, one on its way, none for a day) is a `storage.PoolWait`, which `writeQuota` answers 503 `unavailable` with
  Retry-After; only a write over the ceiling, or an `unknown_org`, is 413. Every route that checks quota
  answers through `writeQuota`. Verify `TestPoolGrant*`, `TestPoolWaitsAnswer503`,
  `TestAnOutageLeavesTheLastCeiling`, `TestAnswersThatLeaveNoLastCeiling`,
  `TestALowerAnswerEndsTheLastCeilingAtOnce`, `TestALowerAnswerLostWithItsServerCountsAfterOneRound`, `web/e2e/storage-wait.e2e.ts`. The reporter caps the old grant at the reported figure (charge plus a flight
  reservation, `TestReportKeepsServingWithinTheReportedFigure`, `TestSaveDuringGrantRenewal`)
  instead of wiping it, rejects redirects and
  malformed replies, and treats stale responses as sequence resync only. Unchanged usage skips
  renewal until half TTL only while the ceiling exceeds all charged bytes (including pending
  reservations); exhausted grants retry once per minute, including after an org resumes. PostgreSQL's
  elected reporter selects due orgs by `org_usage.report_after`; migration 0037 invalidates that hint
  in the same transaction as charge, grant or org-state changes, migration 0041 clamps small upward
  `org_usage.bytes` edits to `attempted_at+60s` while ample headroom remains, and `Reporter.send` writes
  the next `report_after` in the grant-commit transaction so accepted grants do not re-trigger on the
  next 1 s tick (`TestReportSendSetsNextReportAfterWithoutLoop`). `Reporter.prepare` and `send`
  work on a batch of up to `reportBatch` orgs in one transaction under every org's lock, with a
  fixed number of statements per batch (`readPoolStates`, `storage.OrgsChargedBytesAt`, one
  `org_pool` insert or update, one `report_after` update); keep new per-org reads inside those
  statements (`TestReportStatementsGrowWithBatchesNotOrgs`, both backends). One org whose usage is
  past the wire limit, or that left the database, is left out of its batch and logged by its opaque
  `org_id` and a `reason_code` only (PostgreSQL looks again a minute later); when a later batch fails,
  the reports already prepared are still sent (`TestReportLeavesOutABrokenOrgAndKeepsFinishedChunks`). Batches
  never wait for an org (`storage.OrgTryWrite`): they write only the orgs whose keys were free, and
  their later locks give up after 100 ms. Each busy org is tried alone (`storage.OrgWriteWithin`, 250 ms),
  earliest grant expiry first, within `busyBudget` (2 s) a round shared by prepare and install; one
  still busy is logged `org_busy` (nothing written, stays due) or `grant_busy` (its answer is not
  installed; it keeps its reserved cap and reports again with a higher seq). Each transaction has one
  deadline over locks, statements and commit (`batchTxLimit` 1 s, or the org's wait); with a deadline,
  `lock_timeout` and `statement_timeout` follow what is left of it, and on PostgreSQL 17+ the server ends
  the whole transaction, COMMIT included, 500 ms past it (`transaction_timeout`). An answer that takes
  headroom away (`takesAway`) is never dropped: `lowerCap` lowers `org_pool.ceiling_bytes` and `granted_bytes` at once in one
  atomic statement without the org's key (it only lowers, only for the answered `seq`; never lock an
  `org_pool` row in a save, or it would wait), and the rest is kept in `Reporter.owed` (`revocation_busy`)
  and installed first each round (`TestAReducedGrantStopsGrowthBeforeTheNextRound`,
  `TestLowerCapOnlyLowersTheAnsweredReport`). It is owed before the cap is lowered, so an error there costs
  a round, not a minute, and no other org's report (`TestACapThatFailsToLowerIsTriedAgainNextRound`). `org_pool.answered_seq` (migration 0043) is the seq of the last installed answer: a row
  whose `seq` differs has an unanswered report, takes none of `nextReportAfter`'s shortcuts and, when
  attempted before this process started (`Reporter.since`), is due at once. Verify
  `TestReport*Busy*`, `TestReport*OutsideTheProtocol`, `TestBusyOrgsAreTriedEarliestExpiryFirst`,
  `TestBatchLockHold`, `TestReportLetsGoOfEveryKeyWhenTheTableIsHeld`, `TestReportEndsASlow*`,
  `TestAnAnswerThatTakesAGrantAwayIsInstalledAtTheNextRound`,
  `TestAReportLostWithItsProcessIsSentAgainAtOnceAfterARestart`, `TestAnUnansweredReportOutlivesItsProcess`,
  `TestTheServerEndsACommitPastItsDeadline`,
  `TestReportLeavesOutAnOrgWhoseChargeOverflows` (a charge past int64 is clamped per org in SQL and
  left out alone). `RunObjectMaintenance` deletes expired uploads and spent share links per org under
  its key, only trying it: a busy org is left for the next pass and a busy gate ends the deletes
  (`TestObjectMaintenanceDeletesSpentRowsUnderEachOrgsKey`, `TestObjectMaintenanceWaitsOnceForALockedInstall`). Keep the next upload/share expiry
  in the schedule even without a write; the worker reconciles on startup and every ten minutes.
  The hint only selects work, never admits growth. Verify `TestOrgUsage*`, `TestPool*`, `TestReport*`,
  `TestOrgMemberWritesLandInItsOrg`, the golden and both backend suites.

- Tenancy PR 5a-1: PostgreSQL `replica_logins`, `replica_rates`, `replica_lockouts` and
  `replica_presence` hold cross-replica security/presence state only in recorded multi mode;
  SQLite keeps its original memory paths and schema layout. Pending logins are hashed,
  one-use and expiring; `PutLogin` is one atomic insert (no writer gate, no scan, no eviction, never an
  upsert; the shared-state sweep removes expired rows) and stores no client address or hash of one; their settings hash never copies
  environment secrets into the payload. Lockout wrappers are per request (`Lockout.For`),
  with generation-bound success/refunds so a slow request cannot clear a newer window. A device's secret is
  compared first and judged by `Lockout.Attempt` (`storage.CountAttempt`): attempts of one device and address take
  their turn at a lock of their own (`storage.KeyWrite`), right and wrong alike, so a burst gets no more guesses than the
  limit; a right one writes nothing and nobody waits for another key or for the writer gate. An org has 2,000
  places for such counts, one device 50 and two in any case (`storage.DeviceCount`). A full share gives up its ended
  locks, else its smallest running count, never a live lock: nobody's guesses switch off another org's or device's count
  (`TestCountAttempt*`, `TestLockoutAttempt`).
  Rate and lockout rows are named by an HMAC under a random key of the day (`storage.stateKeys`, table `replica_hash_keys`):
  anything that can hold a client address is named that way, never by `StateHash`. A row is found under today's and
  yesterday's key, and each write moves it to today's, so a lock must stay shorter than a day. The sweep makes keys
  ahead, drops them after their second day, and drops counts that never locked with them. The table is UNLOGGED and
  `archiveTables` skips unlogged tables, so no backup holds the keys: keep both. A key read before midnight may be used
  after it: `AllowRate` spends only on its key's day and starts again otherwise, and `ReleaseLockout` goes by the
  row's generation. Verify `TestStateKey*`, `TestReleaseFollowsALockoutToItsNewName`, `TestRateSpendOverMidnight*`,
  `TestSweepRemovesOldStateKeysAndUnlockedCounts` and `TestBackupPostgresLeavesStateKeysOut`.
  Presence has an org-match backstop, current-membership writes and membership-filtered reads.
  Reminders claim for two minutes before sending and delete only their own token; rescheduling
  clears the claim. `SessionLock` pins a connection and is for
  workers only, whose heartbeats use their own idle lock connection. PostgreSQL
  `/readyz` adds a one-second cached ping; `/livez` stays independent of the database. Hosted (a router with the
  `orgsync.Poller`), its 200 adds `"tenancy_sync":"failing"` once no replica has read the org feed to its end for
  `storage.OrgFeedLateAfter` (`OrgFeedLate`: the one stamp all replicas share, the DB clock, never before this
  server has run that long). A restore's replay that still runs counts as failing too, so the monitoring may page
  during a restore. It stays 200, and the exact field is what the monitoring matches
  (`TestReadyzSaysWhenNoReplicaReadsTheOrgList`). Ping and question share the second the probe slot waits; a question without
  an answer keeps the last word for five minutes, then counts as failing (`internal/health/replica.go`, `TestLateQuestionWithoutAnAnswerKeepsTheLast`).
  `VerifyReplicaConfig` prepares keyed, value-free per-field startup comparison; the app
  enumerates shared fields, and startup invocation stays gated until phase 6. `ResetTenancyAfterRestore`
  is PG restore preparation: use the credential-revocation transaction, retain erased-subject
  fences, make customer orgs stale at revision zero, clear grants/cursors/ephemeral state.
  Single mode bypasses this helper; qualified outer aliases are required in `OrgServes` correlations.
  It does not enable a PG restore transport. Verify `TestReplica*`, `TestPostgresSchemaMatchesSQLite`,
  purge/erasure coverage, both backend suites and the unchanged single-tenant golden.
  Runtime construction of the object-GC/PG-backup adapters, primary object storage and phase-6
  startup invocation remain prerequisites; startup still refuses multi mode.

- Tenancy PR 5a-2: `blobstore.Backend` is the seven-operation seam; `Temporary` owns stream
  operations without exposing filesystem handles. All single-mode consumers still construct
  the volume store at the same paths; volume prefix purge is unsupported, never a hosted
  fallback. `BlobKey`/`UploadPartKey` validate org and key components at the storage boundary.
  `VerifySharedIdentity` runs the N15 marker/probe protocol with create-exclusive control-object
  callbacks; no S3 transport/client interface is copied. It performs no store I/O under N3 and
  advances the probe only after the named prior probe is readable. Retired-probe timestamps
  use database time; restore retains `blob_store_id` but clears ephemeral probe pointers and
  `blob_lineage`, so a restored copy mints a new lineage and refuses a store whose
  `control/lineage` names another (`ErrForeignLineage`, KyNotes H2). A recorded store whose
  `store-id` is gone while blobs are referenced is refused (`ErrStoreEmptied`, H3), and every
  refusal names its operation, control object and cause. `blob-identity status|adopt
  --confirm-cutover|--confirm-empty-bucket` (`internal/app/blob_identity.go`, docs/RESTORE.md)
  shows and repairs it; public builds refuse it (`MultiOnlyCommand`). The orphan sweep, GC,
  purge and archive deposits each call `CheckLineage` first. Verify
  `TestReplicaStoreIdentityRefusesARestoredLineage` and `...RefusesAnEmptiedStoreAndSaysWhy`.
  `app.readReplicaInputs` is environment-only preparation, with a base64 32-byte P-256 VAPID
  key and no local key mint. `replicaFields` excludes per-host settings and object credentials.
  `runReplicaSchedules` serializes pool reporting (first, every tick), minute jobs and one GC
  slice; attempts count even when destinations fail. No job may delay the pool report: a
  grant that lapses refuses every write in its org with 413 (Run 15, a 25-minute GC pass).
  Verify `TestReplicaGCPassNeverLetsAGrantExpire`. `drainReplica` withdraws readiness, cancels work, waits five
  seconds for proxies, drains HTTP for five and jobs for ten. The test-only runtime binds
  these entry points after immutable tenancy, configuration and bucket identity verification. Verify `TestReplica*`, `TestBackendSeam*`,
  `TestObjectKeys*`, `TestStoreIdentitySingleMode*`, both backend suites and the golden.

- Replica runtime (`internal/app/serve_replica.go`) is admitted only by the existing `kye2e`
  config gate and a reserved `.test` issuer. `Serve` checks that gate even with a directly built
  Config. Release startup still refuses multi. Single mode keeps the SQLite/volume/bootstrap/
  socket/backup/GC/push path. Multi takes environment keys, an immutable PG mode/staff/region,
  the complete keyed fingerprint and a bucket store-ID/probe (under
  `<app>/cells/<recorded cell>/control/`, owner D13) before binding HTTP or workers.
  It uses fixed SSO, staff-only bootstrap, per-request org object stores and elected schedules.
  Fixed SSO caches only the validated authorization endpoint for one minute; callback and logout
  keep their own discovery paths. Verify `TestLoginAuthorizationDiscovery`.
  Note saves and finalizes reserve a durable `replica_blob_publishes` lease via
  `storage.ReserveBlobPublish` (one non-pinned CTE under `pg_try_advisory_xact_lock`; while a deletion holds
  the digest's session lock they wait, without a slot), yield admission, and publish via conditional
  `PutVerified(..., assumeNew=true)`, or check the stored object when there is a `blobs` row or the key exists,
  without pinning a PostgreSQL connection across S3 I/O. An upload's turn is a row there too, under
  `upload/<id>` (`storage.TakeUploadTurn`, `TestReplicaUploadTurn`); both upload sweeps leave an upload alone while
  a request has its turn. A part is written once (`Objects.PutPart`, `PutIfAbsent`) and deleted only when its upload is
  over, so a storage call that arrives after its turn ran out changes nothing (`TestALateChunkChangesNothing`).
  An upload that lost a part ends with 410 (`endLostUpload`), and `PutVerified` replaces a stored file whose bytes
  are not what its key says. Orphan/GC deletion checks
  `replica_blob_publishes` under the digest session lock and skips leased keys, and `claimBlob`
  atomically consumes the lease (with `BlobPublishSafetyMargin` = 15m left) in the same per-org
  transaction that inserts `blobs` (`TestReplicaSameKeyPublishFencedAgainstConcurrentOrphanDeletion`,
  `TestReplicaPublishToClaimSurvivesConcurrentOrphanGC`).
  Finalize replays committed results after waiting for its turn; `claimBlob` uses verified PUT evidence, and refused remote writes wait for the orphan sweep.
  Object maintenance fences expired uploads before deleting parts outside N3; disabled blob GC
  still runs metadata maintenance. Native PG archives require the existing hex key-file format
  under `<app>/cells/<recorded cell>/platform/backups/` (`KYNOTES_PG_BACKUP_PREFIX` is refused); every
  object key starts with `KYNOTES_BLOB_S3_PREFIX` (default `kynotes`, one segment, spec "App prefix"); shared
  fingerprints bind the key identity. `backup.deposit_interval=0` disables that schedule. Archives go
  through their own principal (`KYNOTES_PG_BACKUP_S3_BUCKET`, `_ACCESS_KEY`, `_SECRET`; endpoint and
  region default to the blob store's), refused when its access key is the serving one; the runtime
  only creates archives and never lists or deletes them: retention is the backup bucket's lifecycle
  and object lock (Daybreak DB-H5, `TestReplicaBackupNeedsItsOwnPrincipal`). Attempts are shared
  across owners and audit records results.
  No capsule/local-directory mirror is offered in multi. This is E2E assembly, not hosted
  provider/cell/restore-coverage qualification. Verify `TestMultiServeRuntime` with the test tag
  and `TEST_POSTGRES_DSN`, `TestReplicaObjectRoutesUploadAndSaveOutsideWriterLock` with the PG
  test URL, native backup and immutable-open tests, both full race suites and build/image guards.

- Primary-object credential preparation (`internal/app/replica_objects.go`) reads only the
  selected environment/_FILE forms, rejects ambiguous/empty/multiline/oversized inputs and
  nonregular files, and reports setting names only. Credentials never enter replica fields,
  SQL, local key files or printable client state. Its concrete shared-client constructor does
  no I/O and is wired by the gated replica startup. Verify `TestReplicaObject*` in normal/FIPS profiles
  plus existing object/replica/golden tests. See the tenancy plan for remaining erasure gates.

- `internal/storage/migrations/0008_frozen_contract_columns.sql` exposes the
  frozen audit and idempotency-key schema on databases created by the earlier
  implementation migrations.
- `cmd/kynotes-probe` is the live 14-step client interoperability acceptance path: same session,
  identity, rotation, pairing, envelope, sync, upload and GC contracts as external clients. It
  unwraps or creates a password-wrapped identity (`teamkeys.UserKEK`/`SealIdentity`/`OpenIdentity`),
  stops on one without a password copy, and keys its notebook by a first rotation (generation 2).
  Its X-Wing/HybridSig device key is random, persisted 0600 (`-device-key`, default under the user cache dir
  per server URL and username), never derived from `authSecret`; the device is revoked every run.
  An operator-set password (`password_change_required` on identity create, before pairing) is
  changed to a random one through `POST /api/v1/auth/password` and set back to `-password` after
  the device is revoked, re-wrapping the identity each time; re-runs skip it. The temporary
  password sits beside the device key (`.takeover`, 0600) until restored; the next run restores it.
- `web/` is the browser client; keep plaintext in browser memory only, send
  CSRF headers on mutations, and run its `npm test` plus `npm run build` checks; team notebooks use
  shared container keys (`keyring.ts`). It needs WebCrypto (HTTPS or localhost) and shows `NEEDS_HTTPS`
  otherwise: no hand-rolled cipher, KDF or `Math.random` fallback; sync SHA-256/HKDF come from
  `@noble/hashes`. Content is sealed v2, bound by AAD to container, object (or page) and kind; v1 is
  read only until a notebook migrates (see Content v2 migration below). Login iterations below `LOGIN_ITERATIONS` (600 000) are refused, except that an account this browser has
  not pinned may sign in at `LEGACY_LOGIN_ITERATIONS` (the server's 100 000) once: login then re-derives at 600 000
  and swaps the verifier and password copy through `POST /auth/login-upgrade` (`loginUpgrade.ts`), and a sign-in
  at 600 000 pins the username in `localStorage`. Verify `loginUpgrade.test.ts`, `TestLoginUpgradeReplacesALegacyVerifierOnce`.
- `web/` also contains the encrypted local save queue, client-only search,
  contextual resurfacing, graph projections, and a lazy-loaded canvas page (`CanvasPage.tsx`): positioned BlockNote boxes and
  `perfect-freehand` ink in the `kynotes.canvas.v1` body (`document.ts` parses and caps it,
  `canvas.ts` holds pure edits). Legacy bodies open as one box and are not rewritten until
  edited. Pages reflow to a text column at <=800px and never persist a phone-fitted width.
  `knowledge.ts` caches text/task projections per note object, so note objects must be
  replaced, never mutated. Verify `document.test.ts`, `canvas.test.ts`, `knowledge.test.ts`,
  and `ink.test.ts`.
  Encrypted section anchors for comments remain. Attachment payloads and metadata are encrypted in the
  browser, and pending chunked uploads are persisted in the IndexedDB vault for
  reload recovery, with visible progress, retry, and cancel controls. One the server ended (`uploadOver`:
  404, 410, or a status that is neither pending nor finalized) goes up once more from the kept ciphertext
  as a new upload; a refusal (`uploadRefusal`) says why and waits for Retry, and only the rest is
  retried every 15 seconds. After `putUpload` a job changes only through `replaceUpload`, so a cancelled
  one never comes back. A row whose upload another tab finished, replaced or cancelled goes
  (`liveUploadRows`, on each pass). Verify `drain.test.ts`, `storage.test.ts`, `web/e2e/attachment-retry.e2e.ts`. Inline
  images use encrypted attachment payloads and attachment-backed image blocks.
  BlockNote resolves each `attachment://` URL once, so `resolveFileUrl` waits for the open
  page's attachment list (`pageAttachments`, reset on page open, settled when the list loads or
  the page closes) and sees inline uploads at once. Verify `web/e2e/inline-image.e2e.ts`.
  The document loader converts the prior encrypted Tiptap JSON envelope to
  BlockNote blocks on read so existing formatting survives editor remounts.
  The workspace surface
  labels notebooks explicitly, and the administrator console (`components/AdminConsole.tsx`) uses tabbed
  server, users, teams, and audit sections. The save queue is kept in the
  existing IndexedDB vault, drains on startup/online recovery and every 15
  seconds, and uses a ciphertext-only BroadcastChannel hint for other tabs. The drain runs in
  the same `chained` queue as live saves and structure writes; a landed save clears only the
  queued copy this tab wrote (`clearQueuedSave` compares `updatedAt`). A page in conflict is not
  autosaved; its edits reach the server as conflict copies on leave/hide or "Keep the other
  version". A load reports objects it could not read (`unreadableNotice`). Verify
  `workspaceWiring.test.ts` (save queue wiring) and `storage.test.ts`.
- `web/` presents containers as notebooks with colored section tabs (`folder` objects) and
  manually ordered pages. Placement lives in each page's encrypted payload
  (`pages.ts`, `order.ts`); decrypted payloads pass `parseObjectPayload` before use.
  Deep links use `#/<container>/<section|quick>/<page>`. The in-memory page list is the
  newest local copy: edits and placement patch it, saves carry only the version forward
  (`notes.ts`), and moves write from it, except that another tab's cached draft at an equal or
  newer version wins (`newestCopy`). Cache writes run in call order. Leaving the open page
  goes through `flushOpenPage`, which re-saves until the open page matches what was sent
  (`flushUntilStable`, at most 5 rounds); otherwise the page stays open and dirty, the error
  says why, and a refused hash navigation restores the URL with `replaceState`. An address that changes
  within the notebook still loading (`lateHash`) is followed once the load is done, before the
  app writes its own; a later pick drops it. The app writes its address over another notebook address
  only when it has read that one (`seenHash`): one whose `hashchange` is still queued is newer. The
  `hashchange` of its own write opens nothing (`ownAddresses`), since another notebook may be picked before it arrives. Any
  new code that writes a notebook address goes through `writeHash`, or sets `seenHash` after a `replaceState`
  (`web/e2e/notebook-load.e2e.ts`). With no address the first notebook of `GET /api/v1/containers` opens, which lists oldest first. A notebook switch clears
  the previous notebook's state, drops superseded loads and reapplies versions saved during
  the read (`carryAll` for pages, `carryVersions` for sections and groups; `writeObject`
  records every write made during a load). Verify `order.test.ts`, `pages.test.ts`, and `notes.test.ts`.
- `web/` subpages: `outline.ts` derives display levels from each page's `level` without
  writing (legacy pages open with no PUT); indent and outdent use Ctrl+Alt+] / Ctrl+Alt+[
  (not Tab, by recorded ruling) or the editor's Indent/Outdent buttons, and reveal the page's collapsed ancestors.
  Pages never nest under a page from a different stored section, so Quick Notes orphans start at
  level 0. Rows carry visually hidden subpage-level and collapsed/expanded text.
  A parent moves with its block (drag, Alt+Arrow, section change), all through `moveChain`,
  with levels clamped at the target. Collapse state is browser-local per user and notebook.
- `web/` section groups are `folder` objects of type `group`; `groupParents` resolves the
  `group` fields (missing parent, cycle or over-depth falls back to the root). Group tabs nest
  under a breadcrumb (`aria-current="location"`; the open section tab keeps `page`). Deleting a
  group reparents its children first and stops before the delete on any failed write. An
  open group without sections shows no page list and disables new pages. "Move to section"
  labels sections with their group path (`sectionTargets`). Verify `outline.test.ts`.
- `web/` notebook export (`exportNotebook.ts`, `zip.ts`, `exportReasons.ts`, docs/EXPORT.md `kynotes.export.v2`): the browser reads the
  notebook through `readContainerObjects` and attachments with `readKeysFor`, converts pages with BlockNote's
  `blocksToMarkdownLossy` (lazy-loaded) and downloads a stored zip; it sends nothing. Names pass `safeName`
  (no path escapes or clashes); unreadable items are named with a reason (`Missing`), never fatal and never dropped without a word. `exportAll` runs the key pass of each
  listed notebook with an empty `only` (it may ask to compare a key, and writes none) and fills one `zipFile`, one folder each; one file, since browsers block a
  page's second download without a word. Verify `exportNotebook.test.ts`,
  `zip.test.ts` and `web/e2e/export.e2e.ts` (real browser: GET-only requests, zip read back).
- `web/` exposes a client-only work queue for open checklist items across
  personal notebooks; task parsing remains browser-side because the server
  never sees plaintext. Inbox folders still require the planned folder-object
  client path. Items carry plain-word dates in their text (`taskDates.ts`: `due:YYYY-MM-DD`,
  `repeat:daily|weekly|monthly|yearly|every-N-days|every-N-weeks`, `remind:YYYY-MM-DDTHH:MM`, local
  time; invalid tokens stay text) and the queue groups them Overdue / Today / Upcoming (7 days) /
  Later / No date. Ticking a `repeat:` checklist item adds the next unchecked occurrence after it and
  drops `repeat:` from the done one in the same edit (`recurrenceEdits`, applied in
  `BlockNoteEditor.tsx`), so a re-check or reload never repeats it. Reminders (`reminders.tsx`) are
  in-tab notifications only, opt-in from Settings, saying "A task is due" unless task text is turned
  on; reminders passed before the tab opened fire nothing and show as missed. Reminder preferences are
  per account (`readReminderPrefs(userID)`). Verify `taskDates.test.ts` and `web/e2e/task-dates.e2e.ts`.
- Reminder push (opt-in): `push:yes` beside `remind:`
  opts a task in; the Settings checkbox "Also remind me when KyNotes is closed" registers `web/public/sw.js`
  (shows a fixed "A reminder is due", opens `/#/`; no cache, fetch or storage; `/sw.js` is on the router
  allowlist) and PUTs the endpoint. Ids are `reminderID` (`reminderPush.ts`, HMAC under `reminderIDKey` in
  `keyring.ts`, not a content key); `main.tsx` reconciles `{id, at}` only after a work-queue load that read
  every personal notebook and object (`planReconcile` does nothing on a partial load), deletes before puts.
  Sign-out drops the browser's subscription; an account with push off drops one another account left.
  Server: `internal/httpapi/reminder_routes.go` (everyday session, CSRF, caps 10/500, `409 already_exists`; an
  endpoint moves to another account only with its keys, of which a hash is kept, else `409 subscription_in_use`),
  `internal/webpush` (endpoint allowlist `ParseEndpoint` checked at PUT and before every send; VAPID key
  `secrets/vapid.key`; `Fire` once a minute from `internal/app`, drained before SQLite closes). A
  subscription belongs to its sign-in (migration 0045): the PUT rechecks the session in its transaction and
  binds the row to it, `ends_at` is 30 days after the sign-in, and whatever ends an account's sign-ins calls
  `storage.EndPushTx` in the same transaction; a new such path must too (`push_sign_in_test.go`), as the org poll
  does for a deleted org. `pushUser` asks again right before each send. Never send a
  payload or log/audit an endpoint URL. Verify `TestReminder*`, `TestSubscriptionsRefuse*`,
  `TestServiceWorkerReachesEmbeddedFile`, `TestReminderRowsAreEverydayOnly`, `go test ./internal/webpush`,
  `npm test` (reminderPush, taskDates) and `web/e2e/task-dates.e2e.ts` (push subscribe is stubbed there).
- `web/` shows server commit receipts as a short `Last Committed Ns ago` toast
  that expires after 15 seconds.
- `web/` keeps a vault record per account in IndexedDB (`openVault`) holding the identity, pins and
  key memory, never a login secret: nothing on the device can sign in or step up. IndexedDB v7
  drops the `authSecret` earlier builds kept. A reopened password session holds no login secret in
  memory; its first step-up asks for the password (`stepUpAsking`) and background key passes defer
  rather than ask (`workspaceWiring.test.ts`). "Forget this device" clears the record. Pins, verified keys and
  key memory have a row of their own under the user ID (`memoryRow`, `updateMemory`), never the username; loose
  parts of earlier versions are merged by `memoryOf`, a disagreement is `DISPUTED` and never confirmed silently. The
  database version stays 7. Verify `storage.test.ts` and the username test in `shared-notebook.hosted.ts`. KySignOn
  sessions are never asked for a password; a refused password lets no one in.
- `web/` surfaces server-confirmed save times and treats `version_conflict`
  responses separately from offline failures, preserving the encrypted local
  draft without endlessly retrying a stale version. Server-kept conflicting
  versions are recovered as `(conflicting copy)` pages next to the original, one
  per distinct text (text equal to the server is resolved without a copy); the original
  reloads to the server version and a conflict is resolved only after its copy saves.
- `internal/httpapi` change feeds and listings answer 500 on any unreadable row rather than
  omit it, `hasMore` reads one row past the page, and conflict resolve takes a fresh
  `change_seq`. Verify `TestChangesNeverSkipAnUnreadableRow`, `TestResolvedConflictReachesSync`,
  `TestConflictSaveThatFailsToCommitIsNotAConflict`, `TestListingsFailRatherThanDropARow`.
- `internal/httpapi` commit receipts are deterministic SHA-256 commitments over
  opaque object/version metadata and ciphertext digest; share links store only
  token hashes and serve ciphertext without the URL-fragment decryption key.
  Browser-sealed links use a dedicated random content key and never reuse the
  authentication or workspace key.
- `internal/httpapi` exposes authenticated object attachment listings; the web
  client encrypts attachment bytes and metadata before chunked upload and
  decrypts them only for the current browser session.
- Blob writes go through `claimBlob` (clears the GC mark, confirms the file in the write
  transaction); `storage.sweepBlob` re-checks and deletes file then row in one transaction.
  A note delete tombstones only attachments it referenced; linking refuses deleted attachments
  and notes; re-uploading a deleted attachment revives it. Verify `TestGCSweep*`, `TestGCKeeps*`,
  `TestGCDeletesUnreferencedBlobAndItsExpiredTombstones` and `blob_lifecycle_test.go`.
- `internal/httpapi` presence is TTL-only in memory and membership-gated;
  notifications expose mention metadata only and use the existing 90-second
  foreground refresh cadence in the browser. The web client sends the user IDs of
  the members a comment names as `@username` (`web/src/mentions.ts`); a mention of
  anyone who is not a current member refuses the comment (`400`,
  `TestCommentMentionsOnlyMembers`).
- `POST /api/v1/admin/teams {"ownerUserId"}` (admin step-up) is the explicit admin team-creation path; the
  team belongs to that active everyday account (the administrator gets no membership) and records
  `admin.team.create` (object = owner). It takes no name; the owner's browser seals one after the first
  key. `GET /admin/teams` carries no name ciphertext. The admin member add (step-up) takes an active everyday
  account as `editor`, `commenter` or `viewer` only. `POST /admin/users` takes `accountKind`; `PATCH` refuses
  the grant on an everyday account (`409 account_kind_mismatch`); disabling an account calls
  `revokeForRoleChange` in the same transaction, so re-enabling revives no session, device or earlier
  single sign-on proof, even with the same role (`TestDisablingAnAccountEndsItsSessions`,
  `TestReEnablingAnSSOAccountRefusesAProofFromBeforeItWasDisabled`). Any role change (raise or lower; only
  an administrator account's role can change, never one's own) calls `revokeForRoleChange` in the same
  transaction: its sessions and paired devices end, and a single sign-on account's earlier login proofs are
  cut off (`sso_login_cutoffs`; a local account has none to cut). It deletes no envelope (old ones of
  revoked devices may remain), so a role change takes nobody's access to notes. The edit's audit row
  (`admin.user.update`) commits in the same transaction, or nothing does
  (`TestAnAccountEditRollsBackWhenItsAuditCannotBeWritten`). An edit that keeps the role keeps the sessions
  (`TestLoweringAndRaisingARoleEndsTheOldSession`, `TestRaisingARoleEndsTheOldSessionAndCutsOffSSOProofs`,
  `TestAnEditThatKeepsTheRoleKeepsTheSession`, `TestARoleChangeRollsBackWhenItsSessionsCannotEnd`).
  A native sign-in ends as expired in both (`storage.EndDevicesTx`), also when KyIdentity's logout for the disabled
  person follows: `device_revoked` lasts as long as the account is disabled, and a phone that was offline until it
  is enabled again keeps its copy (`TestADisabledAccountsPhonesErase`). A removed device, a person's own
  sign-out and the password and identity resets write `revoked_at`, on a native one too.
  Disabling takes access, not keys, and deletes no envelope
  (`TestDisablingAnAccountKeepsItsNotebookKeys`). Removing a device, an administrator password
  reset, account recovery and an identity reset delete the revoked devices' envelopes through
  `deleteEnvelopesKeepingLastTx` (`internal/httpapi/key_copies.go`), which keeps any that is the last
  copy of its container's key generation outside those the change takes away (for the identity reset,
  the old identity too). Another copy counts only while someone can open it (`otherCopySQL`: device not
  revoked, still signed in and, unless it is an identity, with the container selected, account active,
  membership current and approved; an identity only while the server holds a copy of its private key that can be
  recovered, under the password, the recovery code or the suite keyring, so a password reset and an
  account recovery strip the password's copy before they count
  (`TestAnIdentityCountsOnlyWhileItsKeyCanBeRecovered`); a native device not while it still has limits
  stored from before they were shortened, which `effectiveNativeLimits` cuts at its next use; in multi-tenant mode a paired device that is not native only with a live session, checked more
  strictly than `sessionBounds`;
  `TestACopyNobodyCanOpenKeepsTheLastKey`, `TestAPersonalNotebookCountsTheOwnersOtherDevice`). Removing a device always answers 204 (installed clients
  expect it); one that kept a copy adds `X-Kynotes-Kept-Keys: N`, the notebooks a copy was
  kept for, also ones without content (a newer key generation may still open elsewhere), audited
  `keys_kept=N`. Every caller holds a writer lock from its transaction's start, before the check
  reads: device removal and the identity reset `requestOrgTx` (the account's org lock), the
  administrator password reset and account recovery `dbTx` (the exclusive install lock). A
  notebook, its members and the devices its keys are wrapped to are all in one org (migration 0033), so
  two removals, by two members too, never both see the other's copy as live (`TestRemovingTheOnlyDeviceKeepsTheLastKeyAndSaysSo`,
  `TestTwoRemovalsAtOnceKeepTheLastCopy`, `TestResetAndRecoveryKeepTheLastCopyOfAKey`,
  `TestIdentityResetReplacesTheIdentityAndEveryKeyItHeld`). Verify `TestAdminUserRoutesKeepKindsApart`,
  `TestAdminTeamAccessNeedsStepUpAndListsNoNames`.
- Steward approval: administrator-added members have `memberships.approved=0` and the `viewer` role, the requested
  role in `pending_role` (`0027_pending_viewer.sql` triggers keep the three consistent), so no write or delete reaches
  them; attach, detach and conflict resolve need owner, admin or editor (`TestOnlyWritersAttachDetachAndResolve`) (child workspaces copy it;
  readmission resets it) and get no envelope, are not required by rotation and retire nothing on a key reset
  until an approved owner or admin of the team calls `POST /containers/{id}/members/{userID}/approve`
  (audit `container.member_approve`). The members list reports `approved`; the browser's `planSweep` skips
  unapproved members and stewards see an approve banner. Verify `TestAdminAddedMembersWaitForApproval`,
  `TestInvitedMembersAreApproved`, `keyring.test.ts` and `workspaceWiring.test.ts`.
- Web sign-in modes and domain configuration: see `docs/SSO.md#web-sign-in` before changing
  `sso-config`, `sign-in-route` or browser OIDC redirects. Verify `TestHostedBrowserSSO*`,
  `TestSingleSignIn*` (including KyIdentity policy and no-config upgrade) and `web/e2e/sso-signin.e2e.ts`.
- SSO account kinds (`ssoKindRefusal`): `kynotes.admin` signs in only to an administrator account and an
  administrator account only with it (`403 admin_account_not_provisioned`, `admin_role_on_everyday_account`,
  `admin_role_required`, audited `auth.sso_admin_refused`); automatic provisioning creates everyday accounts
  only. Directory sync decides the kind at creation and later moves only the grant (an everyday account's is
  refused, `role_refused=everyday_account`); readback reports `accountKind`; `apply-setup` reports `conflict`
  for an identity bound to an everyday account. Verify `TestSSOKindsFollowTheToken`,
  `TestDirectoryNeverGrantsAdminToEverydayAccounts`, `TestDecideAdmin`, `TestApplyAdminNeverPromotesAnEverydayAccount`.
- Web account kinds: `/setup` takes both accounts (`setup.ts` compares them; the server never sees either
  password); `App` routes a `passwordChangeRequired` session to `ChoosePassword` and an administrator session
  to `components/AdminConsole.tsx` before the workspace. The console imports no key, vault, notebook or content
  crypto module and keeps no vault record (`adminSeparation.test.ts`); the workspace has no admin view.
- Team workspaces are child containers linked by `team_id`; their membership
  is copied from the parent team and membership changes propagate to children.
- Device notebook selection (`PUT /api/v1/devices/{id}/containers`) requires a user session with CSRF
  (device credentials get 401) and atomically removes `key_envelopes` for containers no longer selected
  by that device, except the last copy of a notebook key, which it keeps and counts in
  `X-Kynotes-Kept-Keys` as a device removal does (`deleteDeselectedKeepingLastTx`; under `requestOrgTx`; not audited).
  Selecting the notebook again makes the kept copy readable. Device reads of containers, changes, objects, envelopes (`GET /api/v1/containers/{id}/envelopes`),
  and conflicts (`GET /api/v1/objects/{id}/conflicts`, `GET /api/v1/conflicts/{id}`) enforce `device_containers`
  and answer 404 outside the device's selection. Verify `TestDeviceContainerSelectionIsEnforced`,
  `TestDeselectingANotebookKeepsTheLastKeyAndSaysSo`, `TestTwoDeselectionsAtOnceKeepTheLastCopy`.
- `internal/storage/migrations/0011_sealed_share_links.sql` stores browser-sealed
  share-link ciphertext (only sealed share links are created and served; `POST /api/v1/share-links`
  and public `GET /api/v1/share-links/{token}`). `0029_share_link_owner.sql` gives each an
  owner: creation is audited, in its own hourly bucket (`share`, at `invitation_per_hour`), refused
  past 30 days (`MaxShareLinkLifetime`) or over the owner's quota (`userQuotaExceeded` counts live link
  bytes); `GET /api/v1/share-links` lists the caller's live links and `DELETE /api/v1/share-links/{id}`
  revokes one (owner only, audited; Settings → Share links, `components/ShareLinks.tsx`); GC deletes
  expired and revoked rows. Verify `TestSealedShareLinksAreOwnedCappedChargedAndRevocable`. The server never
  learns which page a link shares: Share keeps `{title, notebook}` in this browser only (`shareLabels.ts`, sealed
  with the notebook's key like the cached pages, `share-label` content kind), so its row names the page and other
  rows say "Made on another device" (`shareLabels.test.ts`, `e2e/council-pass4.e2e.ts`).
  In multi mode links work only from 7 days after the org's first payment: `storage.PublicLinks` is the one rule, asked when
  a link is made, when one is opened and by `GET /api/v1/share-links/status` (the notice in Settings → Share links); refused is
  403 `public_links_off`, whose words name the payment to members and never to a stranger. Listing and revoking don't ask, and the
  links are kept. `orgs.first_payment_at` (migration 0054) comes from the org list's `external_send` and
  `external_send_since`, never from `quotas`, and is written once (`internal/orgsync/payments.go`); no answer is no payment.
  Verify `TestPublicLinksWaitForTheFirstPayment`, `TestPollTakesTheFirstPayment`, `TestPaymentsFindsWhatAPollCouldNotTake` and the
  browser check "public links work seven days after an organization's first payment …".
- `internal/storage/migrations/0012_sso.sql` adds `sso_subject` to users for KySignOn
  and OpenID Connect single sign-on integration.
- `internal/sso` and `internal/httpapi` handle OpenID Connect PKCE authentication,
  automated account provisioning, KySignOn system pairing (`POST /api/v1/admin/sso/pair`),
  and directory synchronization webhooks (`POST /api/v1/sync/events`). ID tokens use
  `oidcverify` with issuer/audience/nonce binding and a one-use server-side PKCE transaction.
  Login never adopts an existing username; trusted directory sync can link an unbound
  local account but refuses a conflicting issuer/subject. `syncauth` verifies every webhook
  alias; migration `0017_sso_directory.sql` commits replay admission and durable
  issuer/subject revisions with account changes, credential revocation and audit.
  Apply audits retain the subject in object_id and revision/activity/event ID in
  reason_code independently of subsequent revisions or replay pruning (including
  the mapped app role).
  Bare versioned SCIM replaces the legacy envelope; inactive delivery preserves
  accounts and keys, and SQL guards prevent activation through an inactive fence.
  A retained login-proof cutoff blocks pre-disable callbacks after re-enablement;
  session admission checks verified issuance time under the writer lock.
  Identical retries acknowledge without reapplying; stale/conflicting writes return
  422 because the sender treats create/409 as success. Signed `user.readback`
  binds purpose and subject in the body and audits the subject/event ID; sender
  automation remains unsupported. Database errors return 503 with `Retry-After`, within 4 s of the
  request's arrival (`directoryDeadline`, outside admission; 500 ms are kept for the commit); 500 only
  for a commit whose result is unknown (`storage.CommitRefused`), since KyIdentity then holds the
  person's later messages. Verify `TestDirectoryEvent*`, `TestDirectoryTimeIncludesTheWaitForAPlace`;
  an active update whose username is taken gets `username_conflict`, 503 while another event may free the name
  and 422 when none can. A removal depends on nothing in the event but the subject and the version: it is
  applied whoever has the name it brings, and when that name can't be stored; keep it so for every new field
  (a deletion or an erasure also sets the row's username to `storage.RemovedPrefix` and its ID, since the directory gives the name to the
  next person at once; whatever writes a username somebody chose asks `storage.ReservedUsername` first
  (`TestTheNameOfADeletedAccountIsReserved`); show it only through `shownNameSQL`, "Former member"; `TestADeletedPersonsUsernameIsFree`,
  `TestDirectoryRemovalOfAStrangerWithATakenUsername`, `TestDirectoryUpdateOfAKnownPersonWithATakenUsername`,
  `TestDirectoryUpdateWhoseUsernameIsTakenMeanwhile`, `TestDirectoryNeverAdoptsTheLocalAdministratorByUsername`);
  only a successful probe proving changed settings returns 422. `user.mfa_reset` moves only the
  stored version and is never refused for its version, event ID or organisation (`ignored`), as
  KyIdentity holds everything behind a refused one; its logouts end the sign-ins. Verify `TestAnMFAReset*`. Deactivation
  revokes sessions/device credentials, except with `ky_reason` `org_not_active`, which pauses
  (`directoryUser.pauses`, `TestADirectoryUpdatePausesOrEndsAPerson`); existing share links retain their expiry. A deletion or an
  erasure expires them at once (`endShareLinksTx`), also when KyIdentity's list or a resumed erasure brings it
  (`TestADeletedPersonsUsernameIsFree`, `TestTheErasedListEndsShareLinks`, `TestAnInterruptedErasureIsResumed`).
  `docs/SSO.md` owns the
  wire/upgrade contract; verify `TestDirectory*`. Tests cover real TLS/JWKS signatures,
  forged claims, metadata tampering, concurrent/restarted replay, and rollback.
- Migration `0016_sso_logout.sql` binds users by issuer/subject and SSO sessions
  by issuer/client/subject/sid/issued-at. The canonical back-channel logout POST
  uses `oidcverify@v0.7.0`; replay admission, pending-callback fences, session/device
  revocation and audit commit together. `ky_reason` `org_not_active` first ends the export_only sign-ins it names
  (`auth.EndExportSignIns`, a fence of its own under `exportFence`, `TestALogoutForAStoppedOrgEndsItsExportSignIns`), then waits for
  `orgsync.Poller.Refresh`, then keeps the sign-ins if the org or the person is off here, else expires
  them (`logoutAlreadyRefused`, `TestAStopNotKnownHereExpiresTheSignIn`); `sign_in_again` expires instead of revoking (`org_pause_test.go`).
  Audit names the JWT ID and counts sessions
  and devices actually revoked. Verified tokens bypass IP abuse throttling; only
  malformed/unverifiable requests consume that bucket. Logout with both sid/sub
  covers matching older sid-less sessions and callbacks. Key failures recheck a
  changed JWKS URI with discovery refresh limited to once per minute per client.
  Already-cancelled verification does no shared work; admitted login/logout
  metadata verification has a detached 30-second budget so caller disconnects
  cannot poison discovery/JWKS cooldowns. Session mutations retain request context.
  Callback admission rechecks account,
  configuration and original deadline under the writer lock. SSO-derived device
  credentials require a live parent session on every request. Upgrade revokes
  untraceable linked-account credentials once and preserves encrypted data.
  `docs/SSO.md` owns setup, migration and staged-adoption limitations. Verify with
  `TestSSOLogout*`, `TestSSOLoginRequiresAtomicAuditAndSessionIdentity`,
  `TestSSOConfigurationRevocationIsAtomic` and
  `TestSSOUpgradeRevokesOnlyUntraceableCredentials`.
- `internal/backup/AGENTS.md` owns sealed capsule collection, service operations,
  token compatibility and authenticated restore checks. Cross-server workspace migration
  remains deferred to v2.
- `internal/web` embeds the production `web/dist` bundle into the server image;
  update the checked-in embed after frontend bundle changes. Finish the build/sync before starting Go checks: Go snapshots embedded filenames at invocation. The embed test rejects
  merge-conflict markers so generated chunks are never hand-merged into a broken bundle.
  After `npm run build --prefix web`, synchronize the complete generated asset sets
  into `internal/web/dist` and `internal/web/hosted/dist`; CI runs frontend tests/build and `diff -qr` on both pairs
  to reject missing, stale or extra assets. The app CSP (`embed.go`) allows `img-src 'self' data: blob:` so decrypted images render.
- `kynotes-server healthcheck [--config PATH] [--url URL]` is the container HEALTHCHECK
  (distroless has no curl): GET `/healthz` on the configured bind port, 3 s timeout, exit 0
  only on 200, loopback hosts only, no redirects. It reads only the bind (`config.Bind`): no
  secrets, no writes (`TestHealthcheckWritesNothing`). Readiness turns false when shutdown starts;
  `Serve` waits up to `shutdown_grace` for a running GC pass before SQLite closes
  (`TestShutdownWaitsForRunningGC`). The reported version is
  `appversion.String()`: `-ldflags "-X …/internal/appversion.release=..."` overrides
  `internal/appversion/VERSION`; the Dockerfile takes `ARG VERSION` (CI passes the commit SHA).
- Verification for server changes: `go test -race ./...`, `go vet ./...`, and
  `gofmt -l .`.
- `internal/httpapi` serves public `GET /healthz` as cached `ky.health/1`: startup
  readiness and SQLite ping determine 200/503; the response exposes fixed check
  names and statuses only. `GET /livez` keeps the alive-only 200 response, and
  `/readyz` keeps its existing startup-readiness response (replicas: above). A router without a
  database checks startup only. Unlabelled routes, including probes, bypass
  session resolution in the rate-limit middleware even when sent a cookie.
- Backups use `ky-primitives/recoveryclient` through `internal/backup`; HTTP admin,
  CSRF and step-up checks gate mutations, and export requires an audit write. The CLI
  owns the same data-directory lock as the server, except `deposit`/`backup-drill`, which
  go through `admin.sock` when the server runs; `restore --in --to` is the only
  custodian-share/capsule-open entry point; in one transaction it revokes restored sessions and their browser push,
  paired devices (identities stay), share links and sealed share links, and deletes pending
  invitations. Legacy local plaintext commands are `copy-data-dir` (`--out` absent or empty and
  outside the data directory; opens the database unmigrated, so a pre-upgrade copy keeps its schema,
  `TestCopyDataDirDoesNotMigrate`) and `restore-data-dir` (reads only `data_dir` from the config, so an
  empty volume needs no `--force`, `TestRestoreDataDirIntoAnEmptyVolume`; `--in` needs `kynotes.sqlite` and both
  `secrets/*.key`; stages beside the data, integrity-checks, swaps entries by rename and keeps the
  old ones in `.restore-previous-*`; `--revoke-credentials` applies the capsule-restore revocation
  (`revokeRestoredCredentials`) to the staged copy, off by default; `TestRestoreDataDir*`). Capsules
  carry `secrets/vapid.key` when the server has one, and `Checks` still accepts the older member list
  (`TestCapsuleCarriesTheVAPIDKeyAndOldCapsulesStillRestore`). Every offline command that opens the
  database takes the lock (`openLocked`; `TestOfflineCommandsTakeTheDirectoryLock`) except
  `gc --now`, which the probe runs beside the live server (`ponytail:` in `gcCommand`); it refuses
  an unparsable or negative `--retention`. Capsules exclude all
  blob bytes, including note versions; full recovery needs the separate blob store.
  See `docs/RESTORE.md` and `docs/DEPLOYMENT.md`. The scheduler polls each minute,
  counts from last attempt and drains active work before SQLite closes.
- Passwords and recovery codes are Argon2id PHC strings via `ky-primitives/password`
  (scrypt verifiers are refused); login secrets derive through `ky-primitives/derive`
  with label `kynotes/auth/v1`; recovery codes come from `ky-primitives/recoverycode`
  and are minted by the server (`user add` prints one; `POST /api/v1/auth/recover`
  returns the replacement, spending the code only if its hash is unchanged inside the write:
  `TestRecoveryCodeIsSpentOnceUnderRace`); key files under `<data>/secrets` load through
  `ky-primitives/keyfile` and an undecodable file is a startup error. Password and derive
  admission-control failures surface as `auth.ErrBusy` and answer 503, never a lockout strike.
  The login dummy verifier retries a failed mint; it must never cache or use an empty hash.
- Backup/recovery mutations, `POST /api/v1/admin/users`, `PATCH /api/v1/admin/users/{id}`,
  `POST /api/v1/admin/users/{id}/password` and the SSO settings mutations (`POST /admin/sso`,
  `/admin/sso/pair`, verify `TestAdminSSOAndPairing`) use `auth.RequireStepUp`, so a stolen admin
  cookie cannot mint local credentials. The SSO client and directory HMAC secrets are write-only:
  admin responses carry only `clientSecretSet`/`hmacSecretSet` (`ssoView`); an empty field on save keeps
  the stored secret only for the same issuer (and client, for the client secret), otherwise a new one or
  `clearClientSecret`/`clearHmacSecret` is required (`mergeSSOSecrets`). In single mode, `server_settings.sso_client_secret`
  and `sso_hmac_secret` are sealed at rest with AES-256-GCM (`recoveryclient.NewAESGCMSealer`, prefix `\x1fsealed:v1:`)
  under `secrets.server_salt_key` (`secrets/serversalt.key`), with per-row HKDF-SHA256 label
  `kynotes-server:server_settings.value:<row key>` so blobs cannot swap rows or open under another key (multi-tenant
  replicas keep SSO secrets in env-fixed `sso.NewFixedStore` and never write them to `server_settings`). New secrets
  containing Unicode control characters are refused by `sso.Store.Save`, `POST /admin/sso`, `POST /admin/sso/pair`
  and `apply-setup` (`sso.ErrSecretControlChar`). `app.Serve` calls `sso.OpenStore` immediately after `storage.Open`
  (before backups, admin socket, GC, push or HTTP) and aborts startup on any migration, purge or version error.
  `sso_secrets_sealing_version=1` marks completion: before it, each non-empty secret is decrypt-or-migrated (only
  values that validly authenticate under this key and row are kept; anything else, including legacy plaintext beginning
  with `\x1fsealed:v1:`, is sealed in one CAS transaction with `sso_secrets_purge_pending=1`). SQLite purges legacy
  bytes via `PRAGMA secure_delete = ON`, `PRAGMA wal_checkpoint(TRUNCATE)` (requiring `busy=0` and full checkpoint),
  `VACUUM`, `PRAGMA wal_checkpoint(TRUNCATE)`, atomic clear of `sso_secrets_purge_pending` + write of
  `sso_secrets_sealing_version=1`, and a final `PRAGMA wal_checkpoint(TRUNCATE)`; a crash or blocked checkpoint retries
  on the next start. PostgreSQL seals transactionally and runs `VACUUM FULL server_settings` (`storage.AtomicWrite`)
  before clearing the marker and recording version `1` (residual: unlinked OS blocks, PG WAL segments/archives and
  pre-migration backups until overwritten, rotated or expired). Once version `1` is recorded, any unsealed value fails
  `OpenStore`/`Reload` (`sso.ErrUnsealedSecret`) and `HMACMatches`, while a ciphertext failing AEAD verification loads
  as unset with `RecoveryPending() == true`, and saving replacement/cleared secrets securely deletes the invalid
  ciphertext, checkpoints/truncates the WAL, and runs `VACUUM` on SQLite (or `VACUUM FULL server_settings` on
  PostgreSQL) with `sso_secrets_purge_pending` before reporting success. Verify `internal/sso/sealed_test.go`
  (including `TestReplacementPurgesOldKeyCiphertext`), `TestServeAbortsWhenSSOMigrationFails`
  and `TestServePurgesLegacySSOSecretsBeforeServing`. Database, transport and remote
  errors reach clients only as fixed messages; `writeLogged` logs the detail (OIDC login/callback,
  KySignOn pairing: status code only). Verify `TestDatabaseErrorsNeverReachTheClient`,
  `TestProviderErrorsNeverReachTheClient`, `TestMergeSSOSecretsKeepsOnlyForTheSameTarget`. Local sessions re-prove their
  derived login secret at `POST /api/v1/auth/step-up` for `auth.StepUpWindow`.
  SSO sessions require a single-use challenge bound to session/method/URI/content-type/body,
  with fresh signed auth_time and ordinary assurance through the existing PKCE callback.
  Migration 0019 stores one expiring challenge per session; a started one is never replaced (`409 step_up_pending`),
  and minting uses a per-account `challenge` bucket at the login rate; creation, verification,
  cancellation and consumption are audited atomically. Challenges are `admin` or `user` scope
  (`sso_stepup.scope`, 0024); a grant opens only its own scope. Cancellation requires the owning session and CSRF,
  validates the rea ID before SQL, and audits only an owned row actually deleted;
  absent/foreign/repeated valid IDs are unaudited 204 no-ops. Grant admission rechecks local
  admin/token ceiling, session/configuration and directory/logout fences, including the
  proof sid. The operation follows committed admission. `web/src/reauth.ts` keeps the
  request in memory, uses a native dialog/sign-in window, and cancels abandoned challenges;
  `actionFetch` retries JSON and capsule requests once. No SSO callback replaces the session.
  Other admin routes keep their existing guards. `docs/SSO.md` owns the protocol and limits.
  Verify `TestSSOStepUp*`, `web/src/reauth.test.ts`, npm test/build, and the real browser dialog.

- `internal/mirror/AGENTS.md` owns streaming ciphertext replication and recovery over
  the immutable `ky-primitives/offsite` version in `go.mod`, including its strong SFTP
  key/algorithm policy and documented explicit SMB/NTLM interoperability choice.
  Migration `0015_blob_replicas.sql` tracks the single
  destination identity; credentials remain in deployment configuration and sealed capsules.
  Admin mirror status/actions share backup authorization. Capsule-triggered runs use
  snapshot inventory; restore fetch uses the restored database regardless of replica rows.
- Admin settings grid content must allow shrinking (`min-width: 0`); backup inputs
  stay within their card. Verify the backup surface at 390px and desktop after layout edits.

- SSO start capacity (office NAT): only pure starts/redirects (the OIDC login aliases,
  `sign-in-route` as `sso-route`, the Android native start) use `ratelimit.sso_start_per_minute`
  (`KYNOTES_RATELIMIT_SSO_START_PER_MINUTE`, default 300, per IPv6 /64); KyIdentity checks and
  throttles credentials. Anything that binds or registers stays tight: the keyring-binding claim at
  `login_per_minute` per account (a native device, sessionless, meets the start rate per address in
  the middleware and `login_per_minute` per device account in its handler), the Android exchange at
  `nativeExchangePerMinute` (20) per leaf prefix plus `login_per_minute` per account. Password login,
  login-params, recovery and step-up keep `login_per_minute`. The OIDC callback has no per-address
  bucket: without a live one-time state it stores nothing.
  Bound what a flood stores, not users, and never evict a sign-in in flight: `ssoTransactions` counts
  pending sign-ins in memory per replica, keyed by a ky-primitives `iphash` token (keyed, rotating
  every 24 h, never persisted; a rotation restarts an address's count). An address at
  `ssoPendingPerClient` (2 x the SSO rate) gets 429; a replica at `ssoPendingMax` (20,000) refuses new
  starts with 503 + `Retry-After`. In shared mode `PutLogin` applies the same 20,000 install-wide
  (`storage.LoginStateMax`, a conditional insert counting at most that many live index entries, no
  writer gate; racing inserts may overshoot by those in flight, `ponytail:`), and the start bucket is
  shared, so an address spread over replicas is held to its shared start rate; its pending cap itself
  stays per replica (`ponytail:`). `replica_logins` holds no address or address hash; native flows keep their per-prefix
  row quotas. Expired or consumed callbacks fail closed. Verify `TestSSOStartAdmitsAnOfficeBehindOneAddress`,
  `TestSignInRouteUsesTheSSOBudget`, `TestSSOLoginSurvivesPendingFlood`, `TestSSOTransactionExpiryAndCapacity`,
  `TestSSOPendingFullRefusesAndKeepsInFlight`, `TestSSOPendingPayloadHoldsNoAddress`, `TestNativeStartRateLimit`,
  `TestNativeExchangeAndBindingArePerAccountTight` and `TestReplicaLoginOneUseExpiryAndFloodEviction`.
  Sign-in never waits for the install-wide writer gate to store or spend its state (Run 21u, 20 Dec
  2026: a >4.6 s global holder turned PutLogin into 5 s 503s). Only a pending-state store failure at
  the start, before anything is consumed, is retryable: 503 `unavailable`, `Retry-After: 1`
  (`writeSignInBusy`, logged); the store keeps its 5 s budget, which now holds no lock wait. Every
  failure after the one-use state is spent (a failed take, which may have committed, or a
  provision/mint/keyring-binding write that hits `lock_timeout`, `storage.WriteBusy`) is terminal
  (`writeSignInRestart`; two first sign-ins of one person share the account, `TestSimultaneousFirstSignIns`): clear the state cookie and answer 400 `invalid_state` "start sign-in
  again", no-store, no `Retry-After`, never 500. Verify `TestPostgresPendingLoginIgnoresInstallWriter`,
  `TestPostgresPendingLoginInstallCap`, `TestPostgresWriteBusyClassifiesLockTimeout`,
  `TestReplicaSSOSignInWhileInstallWriterHeld`, `TestReplicaSSOPendingCapIsInstallWide` and
  `TestReplicaSSOTakeFailureIsTerminal`.
  A callback whose state is spent or not this browser's (missing state cookie, other state, no
  pending login) is a replay: Back, a bookmark or a restored tab. A browser page load
  (`Sec-Fetch-Mode: navigate`, else `Accept: text/html`) gets 303, no-store, to `/` when it holds a
  valid session (`auth.CheckSession`, not extended) and to `/?sso_failed=1` otherwise
  (`writeSpentCallback`); it never depends on the `web-` state marker and never echoes the query.
  Neither target is a sign-in route and the retry screen starts nothing by itself, so it cannot
  loop. Other callers keep 400 `invalid_state`. Verify
  `TestReplayedCallbackSendsBrowserToAppOrRetryScreen` and `web/e2e/sso-signin.e2e.ts` ("cannot loop").
- CLI server mode accepts flags only. Removed `backup` names `copy-data-dir`/`deposit`
  in its error; unknown commands and trailing positional arguments exit before loading
  configuration or starting the server. `TestUnknownSubcommandIsRejected` covers dispatch.
  `apply-setup` is the one subcommand that needs the server running: it talks to it over
  `<data_dir>/admin.sock`.

- All IP-keyed rate limits honor X-Forwarded-For only with behind_proxy enabled and
  a trusted immediate peer. Walk the chain from the right to the first untrusted IP;
  malformed suffixes fall back to the socket peer. Preserve IPv6 /64 grouping and
  existing authenticated-user bucket overrides. Verify direct/proxied flood isolation
  and spoofed/malformed/multiple-header cases in the HTTP API tests. The rate limiter
  records that address with `auth.WithClientIP`; every lockout keys on `auth.ClientIP`
  (`TestLoginLockoutKeysOnTrustedForwardedClient`). A full lockout table drops all but
  live locks before shedding a new key (`TestLockoutFloodOfCountsAdmitsFreshKey`).
  A limit or lockout the database can't count is not one reached: `limiter.allow` returns the error and
  `Lockout.Err` tells it apart, and both, like a failed account lookup on a password route, answer
  `writeUnavailable` (503, `Retry-After`) with the reserved attempt handed back, never 429 or 401
  (`TestAnOutageIsNoWrongPassword`, `TestALimitThatCantBeCountedIsNotReached`).
- Office networks (`internal/httpapi/exempt_networks.go`, ky-primitives `netallow`): `ratelimit.exempt_networks`
  (`KYNOTES_RATELIMIT_EXEMPT_NETWORKS`, refused at startup when invalid, too broad or loopback) plus the
  `server_settings` key `rate_limit_exempt_networks` (GET admin, PUT step-up + CSRF at
  `/api/v1/admin/rate-limit-networks`; validated first, setting and `admin.rate_limit_networks` audit in one
  transaction, then the live list swaps). A stored list that no longer parses is dropped at startup. The match
  is `resolvedClientIP`'s exact address. Only the per-IP `login`, `oidc`, `sso-route` and sessionless `auth` buckets skip;
  lockouts, session-keyed buckets, `challenge`, the back-channel logout throttle and device lockouts never do.
  Skipping draws on one shared `officeBudget` bucket per label (300 a minute; at 60 minutes, the longest
  cooldown, that stays under the 50,000-key lockout tables, so office churn cannot evict live counters); once
  spent, office requests meet their per-IP bucket again, and only a skip is counted. Login and recovery
  reserve their lockout attempt with `Lockout.Reserve` before the lookup and verification and hand it back
  with `Release` on 503/500 (`Success` on success), so concurrent guesses cannot outrun the lockout.
  Empty by default. The Server section's Office networks card (`components/OfficeNetworks.tsx`) shows the refusal
  verbatim. Verify `TestExemptNetwork*`, `TestForgedForwardedForCannotClaimAnExemptNetwork`,
  `TestOfficeBudgetFallsBackToThePerIPLimit`, `TestConcurrentOfficeGuessesCannotOutrunTheLockout`,
  `TestLockoutReserveAndRelease`, `TestAdminSetsExemptNetworks`, `TestExemptNetworksAreAdminOnly`, `TestRateLimitExemptNetworksAreValidatedAtStartup`,
  `OfficeNetworks.test.tsx` and `web/e2e/admin-separation.e2e.ts`.

- Migration `0018_sso_app_roles.sql` removes unproven linked-account admin roles,
  except active local grants when no unlinked active admin exists; retention is audited.
  It revokes old SSO sessions once and audits each affected identity. Keep an unlinked
  local administrator through upgrade; resync explicit `kynotes.admin` assignments.
  OIDC ignores singular/global role claims and stores a verified app-admin ceiling
  on each session. `auth.SessionRole` is shared by admin guards and session responses;
  SSO admin needs both that ceiling and an administrator account with the grant. Directory roles
  map only exact `kynotes.admin` from strings or SCIM value objects to admin;
  unrelated/missing/malformed role data grants nothing and never blocks deactivation; it blocks an
  administrator account's login (`admin_role_required`).
  Active demotion retains the last active admin's local grant with `admin_retained=true`
  in the audit, but still revokes credentials and requires the OIDC ceiling. Inactive
  events always disable/revoke, and never preserve an active administrator.
  Changes revoke sessions/devices and advance the callback cutoff atomically with
  audit. `revokeForRoleChange` (directory and apply-setup grants) upserts the cutoff into
  `sso_login_cutoffs` (migration 0020), independent of directory state, so auto-provisioned
  subjects are fenced too; `checkSSOIdentityTx` enforces it with the directory cutoff. Both cutoffs
  are on this server's clock, so they refuse a proof whose sign-in this server began at or before
  them (`SSOIdentity.Started`: the browser transaction's `Opened`, the native flow's `created_at`,
  the step-up row's `created_at`) as well as one the issuer stamped at or before them: an issuer
  clock running ahead carries no earlier proof past a cutoff, and a sign-in begun after it works from
  the cutoff's next second (cutoffs are whole seconds; one begun in the same second is refused). A flow an older replica began has no start time and is fenced by the token's `iat` only.
  Verify `TestACutoffRefusesASignInBegunBeforeItWhateverTheIssuersClock`.
  Readback includes the local role. Verify `TestSSOAppRoles*`,
  `TestDirectoryAppRoleShapes`, `TestDirectoryDeactivationIgnoresRoles`,
  `TestDirectoryRetainsLastActiveAdminGrant`, `TestSSOAppRoleUpgradeDoesNotPreserveGlobalAdmin`
  and existing directory race/rollback checks. OIDC step-up uses the separate
  action-bound proof path above; local password step-up never authorizes an SSO action.

- `internal/reqid` carries only the middleware-established request ID through context.
  `httpapi.RequestID` and SSO step-up start/consume audits read it without falling back
  to raw headers. Verify `TestSSOStepUpAuditUsesTrustedRequestID` and request-ID contracts.
  The SSO sign-in popup clears its own opener before navigation while retaining the
  parent's handle for polling/cleanup; `web/src/reauth.test.ts` checks that ordering.

- Product PNGs (`/favicon.png`, `/app-icon.png`, `/app-icon-192.png`, `/app-icon-512.png`) must pass the router allowlist to reach the embedded files. `TestProductIconsReachEmbeddedFiles` checks the public response type and dimensions.

- `internal/applysetup` owns the apply-setup contract: bundle (secrets only by file path,
  unknown fields rejected), socket request, create/present/conflict decisions, report and
  exit codes 0/3/2/1 (precedence invalid > failed > conflict). `internal/httpapi/apply_setup.go`
  applies SSO through the router's shared `sso.Store` after a discovery probe (issuer
  transport/5xx/429 is `failed`, `sso.ErrIssuerUnavailable`; a bad document is `invalid`), and admins
  bound by issuer+subject (never by username; a grant revokes credentials through
  `revokeForRoleChange`). `backup.Service.ApplySetup` compares env-fixed dir/keep, sets the
  interval only when unset and claims a pairing only when unpaired. `internal/app` owns
  `admin.sock`: 0600, peer uid or root, created after the data-dir lock, never a network
  listener; shutdown calls `backup.Service.Stop`, which cancels the claim or deposit a running
  apply is in, drains it for up to `backupDrain` (10s) so its outcome is recorded before
  SQLite closes, then removes the socket (compose `stop_grace_period: 2m` covers the four
  sequential `shutdown_grace` drains plus that one; `TestComposeGraceCoversShutdown`). One audit row per change (actor `system`, request `apply-setup`). The same
  socket serves `POST /v1/deposit` and `/v1/backup-drill` through `backup.Service.Run`/`Drill`
  (actor `system`, request `admin-socket`), one operation at a time with the same drain;
  answers are `{"result","error_code"}` and the CLI exits 1 on any error code.
  `docs/INSTALLER.md` is the installer contract. Verify `go test ./internal/applysetup`,
  `TestApply*`, `TestSetupHandler*`, `TestAdminSocket*`, `TestServeOwnsAdminSocketLifecycle`,
  `TestApplySetupTwiceEndToEnd`, `TestDepositAndDrillOfflineAndLive` and
  `scripts/apply-setup-container-check.sh`.
  `--capabilities` reads no configuration. `--check` uses socket `/v1/check-setup`
  (`checkSetup`, `backup.Service.CheckSetup`): read-only, admin presence means
  `account_kind='admin'`. `--stage` and `--import-client` run without the server through
  `config.LoadExisting` (never creates keys or data) and write only under
  `<data_dir>/installer/` with no-clobber private files. Setup files go through
  `openSetupParent` (descriptor walk, no symlinks, owner/mode checks). Verify
  `TestApplySetupCapabilities*`, `TestSetupInspection*`, `go test ./internal/applysetup`.
  `GET /api/v1/installer/network` is public in `account_kinds_test.go` and shares
  `resolvedClientIP` with the rate limiter. Trusted proxy entries are CIDRs or bare IPs (one address),
  trimmed; any other entry fails startup (`config.ParseTrustedProxy`, `TestTrustedProxyEntries`).
  Compose leaves `TRUSTED_PROXY_CIDRS` empty, which
  keeps the loopback-only default (`TestEmptyTrustedProxyCIDRsTrustsNoProxy`,
  `TestDefaultTrustIgnoresForwardedForFromPrivatePeer`). Both handovers report
  `blobTargetConfigured` from `backup.blob_target.url` (`TestSetupHandoverReportsBlobTarget`).
  `X-Forwarded-Proto`/`X-Forwarded-Host` count only from a trusted peer (`forwardedFromProxy`,
  `requestScheme`, `requestHost`), shared by SSO login, KySignOn pairing and the installer
  network check. Verify `TestSSOForwardedHeadersNeedTrustedProxy`.
- Team keys P1: `internal/httpapi/identity_routes.go` serves `GET`/`PUT /api/v1/me/identity`
  (create-only, `auth.RequireUserActionStepUp`: a local password step-up creates `aes-256-gcm`, an SSO KySignOn confirmation creates device-only `wrap_alg='none'`). `GET`
  is public-only; the wrapped key rides only in local login/step-up bodies. The identity is a
  `devices` row with `platform='identity'` and an unusable `secret_hash` (migration 0021,
  `user_identities`); device auth, device list/revoke/selection, directory deactivation and role
  changes, register and the save gate exclude it. Password change must carry `identityDeviceId`
  and `wrappedIdentityKey` when a password-wrapped one exists (`409 identity_rewrap_required`), clears every session's
  step-up and shares the step-up lockout; recovery and admin reset remove only its password copy (audit `identity.password_wrap.delete`), and admin reset revokes paired device credentials in the same transaction.
  `PUT` and password change recheck inside their write transaction (`auth.RecheckUserStepUpTx`,
  `auth.RecheckSessionTx`, `TestRecheckTxSeesCommitsAfterMiddleware`): a session revoked (401)
  or a password/step-up changed (403 for `PUT`) after the middleware writes nothing.
  Login (`auth.MintPasswordSession`) and step-up mint the session or set `stepup_at` and load the
  wrapped identity in one transaction bound to the hash they verified; a change in between gets
  401, no cookie, no step-up and no wrapped key (`Test*RejectsConcurrentPasswordChange`).
  `users.password_admin_known` (admin create/reset, bootstrap, `user add`; cleared by own change or
  recovery) fences the session (account kinds bullet) and, inside identity actions, makes `PUT` and every local identity-action step-up (`auth.RecheckUserStepUpTx`: envelope `PUT`, rotation,
  invitation keys) answer `409 password_change_required`; the browser then creates the identity
  after the user's own password change. Any new path that sets a password for someone else must
  set the flag. `/setup` accepts only `authSecret`. A password change needs no content warning
  (`web/src/passwordChange.ts`).
  `web/src/teamKeys.ts` and `internal/teamkeys/pq.go` implement v4 X-Wing HPKE base
  (0x647A) with ML-DSA-65 + Ed25519 sender signatures. Both signature halves are required.
  `docs/PQC.md` owns exact formats, org/container/generation bindings, identity upgrade,
  WASM/CSP/build contracts and compatibility. Stored v2/v3 readers remain, with CIRCL and
  hpke-js needed by v3; production writes accept only v4. The explicit Settings upgrade
  keeps old envelope rows and the classical read key, rotates future generations and
  replaces password/recovery copies atomically. Pending legacy members block key sharing.
  Browser tests execute the real build-generated shared Go WASM; binaries stay ignored.
  `web/src/identity.ts` creates the identity silently after a local password login
  or `/setup`, never replaces one it cannot open, and caches it in the IndexedDB vault
  ("Forget this device" clears it). SSO sessions create device-only identities (P3c).
  `internal/teamkeys` regenerates `testdata/protocol/envelope_vectors.json` (`-update`; v2 `envelopes`
  are frozen, historical v3 `hpkeEnvelopes` are sealed through circl with a fixed ephemeral seed);
  `web/src/teamKeys.test.ts` reproduces the historical v3 bytes and opens both. Verify `TestIdentity*`, `TestUserActionStepUpRefusesUngrantedSSOSession`,
  `TestRegisterCannotClaimIdentity`, `TestPasswordChangeRewrapsIdentityAtomically`,
  `TestRecoveryAndAdminResetKeepIdentity`, `TestAdminKnownPasswordGatesIdentityUntilOwnChange`,
  `TestDirectoryRevocationsSpareIdentity`, `TestPasswordChangeSharesStepUpLockout`,
  `TestUserAddFlagsOperatorKnownPassword`, `TestEnvelopeVectors` and `npm test` (which also keeps
  `*ForVector` exports out of non-test sources).
- Team keys P2: `internal/httpapi/teamkeys_routes.go` owns the shared-key rules. `insertEnvelopeTx`
  makes envelopes insert-only per container/generation/recipient; a member's own identity envelope
  is re-wrap only (stewards or an accepted invitation write it first). Members wrap for their own
  devices, stewards for any member; recipients must be live devices or identities of active members.
  `PUT .../envelopes` and `POST .../key-rotations` use `auth.RequireUserActionStepUp` plus
  `RecheckUserActionTx` (SSO stewards confirm each request with KySignOn; invitation envelopes stay local-password).
  `PUT .../sender-notes` (`putSenderNotes`, at most `maxSenderNotes`) needs no step-up: it keeps who sealed the caller's
  own identity envelopes (`key_envelopes.sender_note`, migration 0048), each note signed by that identity for exactly that
  envelope, once (a generation named twice is refused, an envelope with a note isn't checked again); it never changes an
  envelope or a note, and `GET .../envelopes` shows a note to its person only. A
  re-wrap clears it. Verify `sender_notes_test.go`. Rotation compares and increments `key_generation`, sets
  `containers.shared_generation` (migration 0022) once, and requires the caller and every active
  member identity. `checkWriteGate` serves object saves, comment create and attachment
  finalize, before streaming and inside the transaction (object saves also recheck role there):
  live membership, `shared-v2`, a key (`shared_generation > 0`), the current generation, then the
  writer's own identity envelope; `checkContainerKeyed` (member, `shared-v2`, a key) gates upload start,
  chunks and preview finalize, and container creation takes no name. `removeMemberTx` serves owner/admin and server-admin
  removal (children revoked, generations bumped, envelopes, selections and the removed user's
  pending invitations deleted, audited in the same transaction). Invitations may carry identity
  envelopes (`invitation_envelopes`, moved on accept only at their generation and only while the
  inviter is still a steward); creating one with envelopes needs `auth.HasUserStepUp` plus
  `RecheckUserStepUpTx`, while accept only moves envelopes authorized at insertion. `GET /users/{id}/identity`
  answers self, live co-members and an inviting steward (with the `orgId` all three share), else a uniform 404;
  `object_versions.author_user_id` is written, not yet read. Shared 409 `already_exists` covers
  moved generations, duplicates and incomplete rotations. The probe seals and opens a real envelope with `internal/teamkeys`
  (never linked into the server). Verify `TestEnvelope*`, `TestKeyRotation*`,
  `TestOwnIdentityWriteIsRewrapOnly`, `TestConcurrentRotationsCannotSplitAGeneration`,
  `TestUnkeyedContainerRefusesEveryWrite`, `TestUnkeyedContainerTakesNoInvitationEnvelope`,
  `TestEveryWriteNeedsTheCurrentKeyScheme`, `TestContainerCreationTakesNoName`,
  `TestNewContentRefusedUntilRotationEnvelopesExist`,
  `TestSaveRacing*`, `TestAdminMemberRemovalRotatesLikeOwnerRemoval`,
  `TestRemovedMemberCannotWriteAnywhereInTheTeam`, `TestCollaboratorRemovalRulesAndAcceptOutcomes`,
  `TestInvitation*`, `TestUserIdentityVisibility`,
  `TestOpenEnvelopeAgreesWithVectors`, `TestOpenLegacyEnvelopeVectors`, `TestSenderAuthentication`,
  `TestEnvelopeWriteAcceptsOnlyPQFormat`, `TestStoredV2RowsStillOpen` and the probe.
- Team keys P3a (web): `web/src/keyring.ts` (pure: envelopes → generation keys, write key, exact-generation
  read key, steward sweep plan), `web/src/keyService.ts` (one sweep against an injected API: mint via
  rotation, backfill wraps, one retry on 409 or when the outbound gate refuses) and `web/src/pins.ts` (add-only TOFU pins in the vault
  under the user ID, local fingerprints; trust rules in the next bullet). Hosted (`tenancy` multi, owner D8): the
  caller's `KeyVerifier` (`confirmedPins` over `storage.getVerified`, the keys the user confirmed) must
  vouch for every recipient before `sealAll`/`inviteWithKeys` seal (`UnverifiedRecipientError`), and
  `openKeyring({strict})` refuses a steward once `known.mark > 0` who is unpinned or not among the notebook's
  `KeyState.holders`; both go to the confirm
  prompt (`PinChange.pinned` undefined for first contact, `PinChange.holder` for one pinned elsewhere). Only a yes to a
  sender makes a holder, never one to a recipient. The D7 KT proof is a second verifier. Single
  mode passes no verifier (unchanged). The session's `tenancy: multi` comes from the process's
  `KYNOTES_TENANCY` or the recorded mode (`hostedClient`), so a database writer cannot drop the
  rules (`TestSessionReportsHostedFromTheProcessNotOnlyTheDatabase`). `web/src/pq.ts` loads `pq.wasm`/`wasm_exec.js` only at the
  SHA-384 the build pins (`__PQ_ASSETS__`, `vite.config.ts`), and each build writes
  `kyverify-hashes.json` (KyVerify SRI form). Verify `keyService.test.ts` "hosted …" and `pq.test.ts`. Trust prompts and key notices name people
  only through `displayName(username, userId)`: one sanitized line, `<userId> · <name>`, ID first so a name
  cannot pose as it, name capped at 64 characters. "Share keys" is such a trust decision too
  (a fingerprint compared once counts in every notebook): `shareNotice`, `shareElsewhere` and `compareNotice` name people that way,
  and only what asks for no trust uses the name without it: `waitingNotice` (whom to wait for) the bare `shortName`, the list of people and `resetNotice` `personLabel` (the ID only where two there have the same name, or one has letters beyond the usual Latin ones); the removal question names the ID.
  A notebook whose name this browser can't show is called by `namelessLabel` ("Waiting for access", "Unnamed notebook", "Locked notebook"); only trust prompts tell nameless ones apart by a code. Reads: `readKeys` opens a row only with
  the container key of its own generation at or above the first keyed generation (`sharedGeneration`); below it,
  in an unkeyed container or with a malformed generation it gives no key. `ownCopyKeys` adds the identity's
  waiting key for this browser's own generation-0 copies only. `KeyRef` is branded and minted only in
  `keyring.ts` (`asContentKey`); `contentKeys.test.ts` fails if any other file mints or casts one, or if
  `authSecret` meets content crypto. `writeKey(container, ring, floor)` has no write key for an unkeyed
  container, so the `outbound.ts` gate refuses it; local copies wait under `waitingKey(identity)` (HKDF
  `kynotes/waiting/v1`) or are not kept; `planSweep` mints a first key for every keyed member only when
  the caller's identity is `recoverable` (plan `unrecoverable` otherwise; re-mints never wait).
  Notebooks are created only through `createNamed` (`observe.ts` `createKeyed`: one that
  got no key is deleted through `DELETE /api/v1/containers/{id}/blank`, which refuses anything but a blank notebook with 409
  `not_blank` whoever asks (`TestTheCleanUpOfAFailedCreationDeletesOnlyABlankNotebook`), and `unkeyed` says why where it can;
  one that has its key stays, listed without its name. A page that is reloaded or closed meanwhile sends the same clean-up on `pagehide`, and no list shows a notebook in the making (`unfinished`). Never the ordinary delete: that takes along what somebody wrote meanwhile). Waiting copy follows the member list, never `kind`
  (`web/src/keyNotices.ts`).   `web/src/components/RecoveryCode.tsx` is the only UI that shows, uploads, restores or resets a recovery
  code: shown once (print or download on a click, never the clipboard, URL or storage), type-back of a
  random group, autofill opt-outs on every code field, restore beside "Link this browser", and a reset
  that lists its losses, offers the unsent-edit export, needs RESET typed and, for password sessions,
  the password (step-up and new password copy). Verify `RecoveryCode.test.tsx` and `workspaceWiring.test.ts`.
  `main.tsx` writes containers only with the current key; with
  keys missing every mutation handler returns on `readOnlyForKeys()` and its control is disabled (no empty
  objects), and in-progress edits queue at generation 0, resealed on arrival, never uploaded at 0. The
  drain uploads an entry only through `readyToSend` (`web/src/drain.ts`): as is only when sealed for the
  current `writeKeyFor` generation, otherwise re-sealed from its own
  generation's key first, or kept queued while no write key exists. Everything that leaves with a
  container key (object saves, attachment start/chunks/finalize, comments, container names, envelopes, first
  and next keys, invitations) goes through the `web/src/outbound.ts` gate. Its API functions take the gate as
  their first argument, and `actionFetch` asks it right before each send, also after a confirmation: what is
  sealed must be at the workspace's `writeKeyFor` generation, and envelopes may go only to a server not behind
  the floor, for a generation not retired; the floor there is `floorOf` raised to what storage holds. An
  invitation it refuses goes out without keys ("moved"). `outbound.test.ts` lists these functions and fails
  when a new one isn't among them, has no gate or is called from elsewhere. A link bundle carries the identity
  key, no container key, and has its own confirmation. Pending attachments pass `attachmentStep`
  (wait or reseal payload and metadata) before the first chunk; queue
  replacements go through `replaceQueuedSave` (compare-and-set). `api.ts`
  `serverGeneration` turns malformed server generations into `undefined`. The first mint re-seals the shown name and says so.
  Rollback rule: the floor is what accepted keys prove (`provenFloor` of `KeyState.mark`); generations a
  server only reports are never stored or merged into it, but a higher one retires this device's own
  (`reportedTo` in `floors.ts`, against the higher of the stored mark and what this tab holds or was told;
  `observe.ts` raises the stored floor first, and records it also when another tab retired it): no new
  content, no invitation and no first key is sealed with it or an older one, and `planSweep` mints the next
  key; older generations are still wrapped for current members, for reading. A retired generation counts at
  mark 0 too. The highest report above what a tab knew also retires the first lower key another tab names after
  it, or the first key this tab knows at all, once. `storage.ts` keeps retirements beside the key states (`retirements`), where a tab of the version
  before leaves them alone, writes `generation` (retired + 1) in the state for it, and takes the mark of a
  state whose `generation` is higher as retired once per number (`used`; without a mark the number waits for the first); `keyTabs.test.ts` runs the orders
  of two tabs, the vault and older saves; `writeKey`/`readKeys` require that floor and
  `guardContainer` applies it, `main.tsx` passes it only through `floorFor`, a thin lookup for every
  container (no loaded floor, no key; `ensureFloor` before first use; every server container read
  passes the observer (`web/src/observe.ts`: list, current, create, admin team list/create), which
  loads the stored floor into memory before the row is used, and `observe.test.ts` fails if
  `main.tsx` imports a raw container fetcher; the in-memory floor is one tab-wide store
  (`web/src/floors.ts`, add-only, cleared on sign-out) that every component and key decision reads at
  decision time, with no per-component floor map; each raise is broadcast on the `kynotes-floors-2`
  BroadcastChannel (`{userID, containerID, shared, generation, retired}`, no secret; `generation` only once its key is
  stored (`told`), else `alone`, which is nobody's floor and only decides what a higher report retires) and other tabs merge it add-only
  (and on `kynotes-floors`, as a generation marked `relayed`, for tabs of the version before; what such a tab
  says there itself counts as a server's report, once per number, never as a floor)
  into a floor they already hold after validating the ID pattern and non-negative safe integers; what is news to
  them about retired generations they store at once (`setFloorKeeper`, `keepNews`; never a mark, which needs its digest), a
  message names the account and another account's is ignored, and `observe.ts` stores at each listing what the tab
  knows retired above storage; and `syncContainerKeys` passes it through `onFloor` before any
  envelope fetch and right after each save, with whether it worked; `PinStore.keepPass` (`storeKeyPass`) saves pins and
  key memory in one write before a note is sent, a key sealed or returned, compares the stored mark and digests with
  what the pass started from, and on `moved` the pass runs again (at most twice); held keys and the floor count as
  known in `openKeyring`; the post-mint ring opens from the accepted
  rows, never a re-fetch, so a pass that later throws still pauses writes), and a lower report is plan
  `rollback`: writes paused. `kind`/`teamId` are server claims for layout only and
  decide no key; every notebook gets a key pass. `keyring.test.ts` fails if a key module reads them.
  `storePins` is atomic and returns `{ ok: false, conflicts }` for a member pinned to another key; the
  pass then stops before upload (plan `untrusted`). A pass that stops on a pin it could not keep
  (declined, unsaved or conflicting) re-opens against the stored pins (`persistedOnly`) and returns, and
  saves key memory from, only that; if a first-contact pin is still unstored it returns only held keys
  matching the stored digests and re-saves the prior key memory, so a refused
  sender's key is never adopted or remembered and `keyStateSaved` reports that save.
  Server: containers report `sharedGeneration`; every content write and name change needs
  `X-Kynotes-Key-Scheme: shared-v2` (409 otherwise); meta `PATCH` must carry the current `keyGeneration` and checks role
  and `baseVersion` in its transaction; conflict
  listings report `keyGeneration`; envelope `PUT` backfills existing shared generations and never mints
  (`putGenerationTx`). Verify `TestSharedContainerRefusesStaleClientWrites`,
  `TestStewardBackfillsSharedHistoryOnly`, `TestSharedGenerationIsMintedOnlyByRotation`,
  `TestContainersReportSharedGeneration`, `TestSharedNameNeedsCurrentGeneration`,
  `TestConflictListingReportsKeyGeneration`, `TestConcurrentRenamesFromOneBaseOneWins`,
  `TestMetaPatchRechecksInsideTheTransaction` and `npm test` (keyring, keyService, pins, crypto, storage,
  passwordChange).
  `npm run e2e --prefix web` (`web/e2e/team-keys.e2e.ts`) runs owner, editor and newcomer in three
  Chromium contexts, plus one where another account signs in over an opened invitation link and one
  second browser of the editor's account, against
  `web/e2e/server.sh` (throwaway `/tmp` data on `127.0.0.1:18080`, login limit raised because every
  person shares one loopback IP; serves the embedded bundle: build and sync `internal/web/dist` first).
  It checks server bytes: shared rows open
  with the container key, a newcomer gets history, removal re-mints at once
  (generation N+2 holds envelopes for the remaining members only, before anyone writes), and a
  write without the key-scheme header gets 409. P3b steps: an invitation sealed for the invitee opens
  the team before any owner opens it again, refuses another account and a pre-removal invitation, a link
  pasted into an open tab joins, a re-invited member waits and asks, a declined changed key is never
  sealed, re-trust in Settings, unsent edits export and discard, and a click during the automatic load
  (held at its last request) leaves the list loaded when it stops being busy. P3c steps: newcomer Cancel,
  either side leaving Settings, and approver "Codes differ" each delete the request (collect answers 404);
  a reload mid-attempt sends a keepalive cancel, so the request is gone (collect answers 404); a relay
  swapping the approver key (rewritten collect) keeps Approve disabled with the newcomer's code typed and
  sends nothing; the honest link needs the typed code, keeps the collected bundle unopened until the
  newcomer's "Codes match", stores the same identity sealed and non-extractable, refuses a second collect,
  opens the team with one fingerprint; a cache that refuses writes still sends with the no-local-copy text;
  Forget asks with its exact text and empties the vault. P5 steps: an administrator reset keeps the key and
  the user's own reset (typed RESET, password step-up, its response lost after commit) replaces it, after
  which the old key opens no re-shared envelope; a new personal notebook is keyed at creation and no request
  body opens with the login key; a login-key page a server slips in never shows; a recovery code's type-back
  group changes when it is shown again; a waiting-key edit survives a password change and is sent; a fresh
  browser restores with the code (typo refused before any request, wrong code and a copy for another key
  refused, no link request, code in no storage or URL); a v5 local database is dropped at v6. No browser
  ever requests a `/legacy` path. Every browser dialog must
  be expected by the test; expected confirms are matched on their text.
  `KYNOTES_E2E_URL` points it at a running server; only ever a throwaway one.
- Team keys P3a client trust (`web/src/keyring.ts`, `web/src/pins.ts`): envelopes are sender-authenticated
  v4, or stored v2/v3 (`docs/PQC.md`); `openKeyring` and `sealFor` are async (PQ crypto runs on the shared WASM); `openKeyring` accepts a key only from this identity or a current
  owner/admin whose key matches its pin (first contact pins and is surfaced, mismatch refused), or,
  below this device's vault high-water mark (`getKeyState`/`storeKeyState`, never from the server), a pinned
  identity among this notebook's `KeyState.holders` (whose keys it took here; add-only, beside the key states in the vault so
  an older version keeps them; `undefined` is started once by `provenHolders`, from whose envelopes open to a stored key, never from roles; `[]` never; a refused or rolled-back pass stores none) or one that brings a key
  whose digest is stored; the first key per generation wins, across reloads via stored key
  digests (`conflicts`); a pass whose pins were kept then notes who sealed each key it accepted from somebody else
  (`OpenedKeyring.senders`, `KeyAPI.noteSenders`; best effort, never on a rollback), so a new browser opens it after the
  sender left. A note counts only in a browser without a mark here, or for a key whose digest is stored; never let one
  raise what a browser that knows the notebook trusts; pins are only added (`storePins` merges) or replaced with a
  `PinConfirmation` (`storeConfirmedPin`);
  `sealFor` pins first-seen recipients and throws `FingerprintChangedError` until
  `confirmFingerprintChange`; `readKeys` opens rows at or above `sharedGeneration` only with their own
  generation's CK. Callers persist returned pins with `storePins` and tell the user when it returns
  false. Verify `npm test` (`keyring`, `pins`, `teamKeys` suites) and `go test ./internal/teamkeys`.
- Team keys P3b: invitations and membership keys. Server: `POST /api/v1/invitations/{id}/accept` reads
  the invitation (token, invitee, pending, unexpired, inviter still a steward) inside its transaction and
  audits `container.member_accept`; a refused accept or server-admin add is audited after its rolled-back
  transaction (`auditRefusal`: outcome `denied`, or `failure` for a 500, reason = the response code only);
  `admitMemberTx` (accept and the server-admin add route, which answers
  400/404/409/500 distinctly) reactivates rows a removal revoked, restores no keys and records
  `memberships.invited_by` (migration `0023_membership_inviter.sql`; older rows are empty and fail closed;
  child workspaces copy it); a team admin removes another admin only when it invited that membership;
  removal deletes the member's pending invitations, child workspaces included; `ratelimit.invitation_per_hour`
  limits invitation creation per account, and accepts per account in a separate bucket at the same rate
  (invalid or negative is a startup error); `storage.RunGC` deletes
  envelopes of expired invitations; the container list is 500, never a partial 200. Web: one-time links
  `#/invite/<id>/<token>` (`web/src/invitations.ts`) are stashed in session storage (in memory for the page
  load when storage is refused) and cleared from the address bar, also in an open tab; the token goes only
  in the accept body; a failed accept drops the invitation only on 404 `not_found`, 409 `already_exists` or
  410 and otherwise (any 403 included) keeps it for a retry; `replaceState` clears only this
  tab's history. `inviteWithKeys` (`keyService.ts`) seals only the chosen team's current key (never
  children picked by `teamId`), gated by `keysAllowed` against this device's loaded floor and an accepted
  key matching the stored digest, for a visible invitee; a changed pin needs confirmation (stored
  compare-and-swap against the pin the dialog showed, as in the sweep and re-trust) and a first-seen
  pin goes through `storePins` (a conflict sends no keys) before the step-up; anything else sends a keyless
  invitation with copy saying why; re-invited members receive history like any newcomer;
  `memberKeyStatus` labels member rows (informational). Settings colleague keys (`components/PinnedKeys.tsx`,
  names via `displayName`, re-trust re-fetches the key and stores it compare-and-swap against the "Was" pin,
  only via `confirmFingerprintChange` → `storeConfirmedPin`; each pin shows ky-primitives' shared v1 safety number,
  `pins.ts` `safetyNumber` = `pqwasm.ktSafetyNumber("kynotes", SHA-256 of both identity keys)`, vectors in `pins.test.ts`,
  and Verified only for a stored verified key equal to the pin; "Mark as verified" takes the same re-trust path for the
  pinned key) and unsent edits (`components/UnsentEdits.tsx`,
  `stuckEdits.ts`): edits are bound to the account; the note cache and save queue are keyed by
  `[owner, id]` (IndexedDB v6 cleared older rows once), so no save, replace, clear or
  read touches another account's entry; every entry carries its owner, and Unsent edits lists this
  account's edits for notebooks it lost and those sealed under a previous key (export, discard). Export is plaintext and marked unencrypted, the drain uploads only this account's edits. `loadGate.ts` lets only the
  newest notebook load finish. Verify `TestAcceptChecksExpiryAndInviteeInsideItsTransaction`,
  `TestRemovedMemberIsReadmittedByReactivation`, `TestTeamAdminRemovesOnlyAdminsItInvited`,
  `TestRemovalVoidsPendingInvitationsToTheRemovedMember`, `TestAcceptAndAdminAddAreAudited`,
  `TestRefusedAcceptAndAdminAddAreAuditedWithTheResponseCodeOnly`,
  `TestAdminAddMapsOnlyConflictsTo409`, `TestContainerListFailsRatherThanReturningPartialList`,
  `TestInvitationCreationIsRateLimitedPerCaller`, `TestRetryAfterFollowsRefillInterval`,
  `TestGCDeletesEnvelopesOfExpiredInvitations`, `npm test` (keyring, keyService, pins, invitations,
  stuckEdits, loadGate) and `npm run e2e --prefix web`.
- Team keys P3c: device linking and SSO identities. Server: `auth.RequireUserActionStepUp` (local password
  step-up, or a `user`-scope KySignOn grant bound to action and body, single use, fresh `auth_time`;
  `sso_stepup.scope`, migration `0024_device_linking.sql`) gates `PUT /me/identity` (SSO sessions create
  device-only `wrap_alg='none'` identities; a password never unlocks or re-wraps them), envelope `PUT` and
  key rotations. Step-up start, poll and cancel need a session, not an admin; challenge creation has a
  per-account `challenge` bucket; the 409 codes are `step_up_pending` (with the challenge ID),
  `sso_step_up_required`, `sso_sign_in_required` and `password_change_required`; the action body is capped at 64 KiB (8 MiB for atomic container envelope writes/rotations)
  (`413 payload_too_large`, JSON). `password_admin_known` refuses every local action step-up and the link steps create, claim, reveal, approve and
  collect (list and cancel accept it); on an SSO-linked account `POST /auth/password` then needs a fresh KySignOn
  confirmation. Every password change revokes the account's other sessions and non-identity device credentials in
  its transaction (audit `sessions_revoked=N,devices_revoked=N`). `internal/httpapi/link_routes.go` relays
  `/api/v1/me/link-requests` (seven routes: create with a commitment, list, claim, reveal, approve after
  step-up, collect, cancel). Collect is `POST …/collect` with CSRF and `no-store`, once; the relay holds
  ciphertext only; per user, 10-minute TTL checked in the transaction, 3 live, both sessions live,
  session-only, audited `identity.link.*` (collect misses are not audited), GC'd, deleted with the identity.
  Rate limits: own `link` bucket at `pairing_per_hour`, `link-step` at `login_per_minute`, collect at
  `ratelimit.link_poll_per_minute` (default 60; the newcomer polls every 4 s, so the 3 live requests make 45 a
  minute).
  Web: `linking.ts` uses v3 X-Wing HPKE base plus a HybridSig sender proof. The
  commitment and six-digit check code cover both complete one-time public encodings;
  `linking.test.ts` flips every byte of both fixed X-Wing key fixtures. Both signatures
  are verified before opening. Historical linking v1/v2 attempts restart; stored
  container v2/v3 envelopes remain readable. Exact formats and builds: `docs/PQC.md`.
   `linkFlow.ts` (newcomer pins the approver
  key before revealing, a failed reveal ends the attempt, no auto-retry with a new key; `awaitLinkBundle` keeps the
  attempt through a 429 or network error and backs off to 30 s, ending on a 404 or a streak past the TTL; a create
  404 is `LinkNoIdentityError`; the approver types the newcomer's code,
  NFKC with spaces ignored, there is no "Codes match" on the approver; the newcomer opens a bundle only after its
  own confirmation and only for the listed identity), `outbound.ts` `sendLinkBundle` and `collectLinkBundle`
  (only with a typed confirmation, only while the attempt's one-time key is live), `api.ts` `cancelSSOStepUp`
  (cancels an open confirmation, also after `step_up_pending`), `storage.ts` (identity under a non-extractable
  device key in the vault record, labels "wrapped"/"plain"; not at-rest protection; plain HTTP unwrapped with a
  Settings warning; no IndexedDB, no identity; compare-and-swap writes), `identity.ts` (`settlePasswordIdentity` stores compare-and-swap against the copy read first; `settleSSOIdentity`
  keeps a pending key before the PUT and never overwrites a held identity without "Replace"; `currentCopy` uses
  the vault copy only while the server lists it), `keyService.ts` `KySync.deferred` (SSO stewards share on a
  "Share keys" click), `components/DeviceLink.tsx` (a row another tab claimed shows "Being approved in another tab", no Approve), the Forget-this-device confirmation (the encrypted save
  queue stays), the SSO set-up banners, and N1: a failed local cache write still sends the edit, with copy that
  says the browser could not keep its copy. The P3a limit "SSO users block sharing" is gone. Verify `TestSSOUserStepUp*`,
  `TestSSOStepUpScopeIsBoundToTheGrant`, `TestSSOSessionCreatesDeviceOnlyIdentity`,
  `TestDeviceOnlyIdentityIsNeverWrappedByAPassword`, `TestSSOStewardSharesKeysAfterActionStepUp`,
  `TestSSOGrantIsRecheckedInTheWriteTransaction`, `TestAdminKnownPasswordChangeNeedsKySignOn`,
  `TestBackgroundChallengeLeavesAStartedConfirmationAlone`, `TestSSOChallengeCreationIsRateLimitedPerAccount`,
  `TestLink*`, `TestSSOAccountLinksASecondBrowser`, `TestGCDeletesExpiredLinkRequests`,
  `TestLinkPollLimitEnvAndValidation`, `go test ./internal/teamkeys`, `npm test` (linking, linkFlow, storage,
  identity, keyService, outbound, DeviceLink) and `npm run e2e --prefix web`.

- Team keys P5: personal keys and the recovery code. Every notebook is keyed at creation (`main.tsx`
  `createNamed`; an administrator-created team is keyed and named by its everyday owner); one whose first key was never minted is read-only
  until its owner's next open mints it; `planSweep` has no `blocked` plan and refuses a first key while the caller's
  identity is not `recoverable` (password or recovery-code copy); no key module reads `kind` or `teamId`
  (structure test). Waiting edits seal with `waitingKey` (HKDF `kynotes/waiting/v1` over the identity).
  Server: migration `0025_identity_recovery.sql`; `PUT /api/v1/me/identity/recovery` (compare-and-swap on
  `recoveryId`, idempotent for an identical copy, user-action step-up) and `POST …/recovery/fetch`
  (step-up, `no-store`, audited, one 404 for no identity and no copy). Both and `PUT /me/identity` share the
  `recovery` bucket at `pairing_per_hour` (`ponytail:` in `ratelimit.go`), as does `PUT …/identity/keyring` (hosted: verification.md, "Hosted keyring"). `PUT /me/identity` with
  `replace` and `expectedDeviceId` is the self-service reset: one transaction swaps the identity, its
  recovery copy and (password users) its password copy, revokes other sessions and paired devices with
  their envelopes, advances `key_generation` in every keyed container where the user is an approved member (`retireKeysTx`,
  as a removal; stewards mint the next key), refuses the old key and audits `identity.reset`
  (`containers_retired=N`), at most `identityResetsPerDay` (3) a rolling day (`429`), counted in `users.key_resets` (the newest three times; no
  rule reads audit records); members lists give stewards `keyResetAt`, the last of them; a minting sweep also wraps history in that pass. Verify `TestIdentityReset*`,
  `TestStewardsSeeWhoResetTheirKey`, keyService and keyNotices tests. Recovery and administrator resets keep
  the identity and remove only its password copy; the user's own password change re-adds it when
  `GET /me/identity` says `passwordCopy:"addable"` (never for KySignOn-linked accounts). Web:
  `recovery.ts` (128-bit Crockford code, 10-bit checksum, PBKDF2-SHA256 600000 over a labelled salt with
  client-side constants, AAD user and public key; `testdata/protocol/recovery_vectors.json` from
  `internal/teamkeys`), upload only after `confirmRecoverySaved` (a random type-back group, fresh each time
  the code is shown; `components/RecoveryCode.tsx` only), restore checks the checksum first and never
  overwrites another key, reset needs the typed phrase and retries with the same key after a lost response.
  A KySignOn-linked account's reset is device-only from any session (`409 device_only_required`; the
  browser re-sends it). The browser notes a reset's new key before sending (`resetSent`) and explains a
  committed reset whose answer never arrived; edits waiting under the replaced key are marked `previousKey`,
  never sent, and listed under Unsent edits. A notebook's creator (still its owner or admin) deletes it
  without the recent-sign-in window only while it was never keyed or named and holds nothing (spec P5 item 24).
  Add person, Remove and Create team notebook show only to stewards (member role from the server).
  Hosted has no administrator who creates teams, so there every member starts one with New team notebook
  (`newTeam` in `main.tsx`: `createNamed` with kind `team`, then the invitation of the first person; a
  closed step leaves a named notebook with one member and a banner with Add person). Self-hosted keeps the
  administrator's way. `invite` asks for the person in `choosePerson` (`web/src/choosePerson.ts`; self-hosted by user ID only) and shows the link in `showToSend` (`web/src/sendLink.ts`),
  which says what happens next and, for an invitation that carries keys, asks to compare the fingerprint first. Hosted, `choosePerson` takes a name or address,
  looked up through `GET /api/v1/suite/people?q=` (`suite_routes.go`, everyday sessions, 60 a minute per account), or a user ID.
  The server asks KyIdentity as the session's own subject, so KyIdentity decides whom the caller may find, and adds
  the account of each (same issuer, same org, everyday, active); without one the person is named but can't be chosen,
  and an administrator's account or another org's is left out. A username is never in the answer: it may be the address somebody
  signs in with. The call to KyIdentity holds no database slot. It answers 503 when KyIdentity can't, never an empty list,
  and logs no search. Verify `TestSuitePeople`, `TestSuitePeopleOfAPausedOrganization`, the browser check "members of one organization share a notebook …". An owner whose browser would set up the new key itself is told so
  (`STEWARD_DEFERRED`), with the button in the same notice, never sent to another owner, and a browser that
  holds none of a shared notebook's keys shows only the read-only notice. `readContainerObjects` counts what only
  waits for a key (`keyMissing`) apart from what is damaged; the damaged part is reported in every state.
  Sharing keys after somebody joined stays the steward's own step under single sign-on (fingerprint
  comparison, then the account confirmation); no background pass does it. The page only makes it easy to see:
  the open notebook names who waits (`KeySync.waiting`, the people the step gives keys to), `sharesDue` names the first one waiting in another notebook, and
  `refreshKeysSoon` looks every 15 seconds while this browser waits for keys, or for an hour after it invited
  somebody who isn't there yet (else 90 seconds, and on return to the tab, `passDue`). A look is one request; the key pass follows only when this
  browser's own envelopes changed (`ownEnvelopes`) or an invited person is there (looked for until a pass has worked, `passForJoined`), and never without an identity here, on a rollback or
  once the server says the notebook is gone (`awaitsKeys`, `goneNotebook`). Before a notebook's first key everybody waits but its steward. One background pass runs at a time (`passLane`).
  The click shares with the people named beside the button only (`Caller.only`; somebody new defers it and is named first). "Approve and share keys" is
  for the person approved under single sign-on (a password session's passes share with everybody by themselves), in every notebook of the team as the server lists them
  then; where they got no key is said once, with the notebooks' names (`reloadTeamMembers`, `leftWithout`, `approvedWithout`); one refused fingerprint ends the round (`passEach` "stop"). A notebook made inside a team asks first,
  naming everybody who gets its key (`newTeamNotebook`); with anybody else among its members it is not created, and the question comes again with the new names (`createFor`), also when somebody joined during the account confirmation (400 `invalid_request` to a new key: `syncContainerKeys` reads the people again). The click ends when another
  notebook is opened: asked again before each dialog, and by the `outbound.ts` gate before and after the account confirmation (`SupersededError`; `actionFetch` then gives the confirmation back, but asks and gives back nothing once a sign-out began).
  What a pass says is one function (`passNotices`): everybody the button beside it gives keys to is named. Older keys that a mint could not hand on stay on offer (`KeySync.deferred`).
  The dialogs name the notebook. "Compare fingerprints" shares nothing unless its label says so (`compareLabel`); a declined key stays
  behind that button, in every notebook, until the person compares it again.
  The first keys of a notebook open it in place (`openUnlocked`): this one only, from Settings too. Where only its name was missing, only that is read again (`openName`).
  A queued edit or upload of a notebook this browser has no key for looks at its own envelopes only, under single sign-on, instead of running a full pass (`passToSend`),
  but only once a pass has opened what is there (`openedOwn`): after one that stopped, or failed to open the current key, the next is a full pass again. `ownSeen` also holds what a look has seen, so it never decides this.
  From the start of a sign-out, or once the workspace is closed, a key pass asks, stores, raises and sends nothing, also with an answer that arrives later (`over`, `whileThere.ts`); an edit refused then stays sealed in this browser.
  Envelopes sealed by an owner who is gone open only below this browser's mark, so the next owner reads the
  older pages after their own "Set up keys". Verify `bash e2e/check-browsers.sh`.
  A replaced code stays valid in database backups; only a reset cuts it off. Awaiting Yoshi: D-P5-1
  (resets keep the identity), D-P5-2 (the stricter never-password-wrap-after-reset option, not built),
  and P3c (1) raw identity on plain HTTP (P5 adds restored identities), (3) the device-key layer and
  (4) IdP-operator powers (P5 adds replacing the recovery code and resetting an SSO account's identity).
  Known limits are in spec §7 "P5 as built". Verify `TestIdentityRecovery*`, `TestIdentityReset*`,
  `TestRecoveryAndAdminResetKeepIdentity`, `TestPasswordChangeReadds*`, `TestSSOAccountSetsAndFetches*`,
  `TestSSOResetStaysDeviceOnly`, `TestLinkedAccountResetIsDeviceOnlyFromALocalSession`,
  `TestNonStewardsCannotManageMembersOrCreateTeamNotebooks`, `TestCreatorDeletesABlankNotebookWithoutARecentSignIn`,
  `TestAdminPasswordResetRevokesPairedDevices`, `go test ./internal/teamkeys`, `npm test` (recovery, identity,
  keyring, keyService, drain, contentKeys, workspaceWiring, keyNotices, RecoveryCode, storage, stuckEdits) and
  `npm run e2e --prefix web`.
- Team keys, legacy key removed (2026-10-08, spec §9): no content key derives from `authSecret`. Server: a
  container takes content, names, envelopes, invitation envelopes and uploads only once it has a key
  (`checkWriteGate`, `checkContainerKeyed`, meta `PATCH`, `putGenerationTx`), creation takes no name, and
  every write carries `X-Kynotes-Key-Scheme: shared-v2`; `GET /containers/{id}/legacy` and
  `PUT /comments/{id}` are gone (`TestRemovedLegacyRoutesStayGone`); no migration. Web: IndexedDB v6 drops
  the earlier cache, queue and uploads once; `readKeys`/`ownCopyKeys` are the only key choices;
  `contentKeys.test.ts` guards the brand. Probe:
  password-wrapped identity (`teamkeys.UserKEK`/`SealIdentity`/`OpenIdentity`), notebook keyed at creation.
  Verify `TestUnkeyedContainerRefusesEveryWrite`, `TestEveryWriteNeedsTheCurrentKeyScheme`,
  `TestContainerCreationTakesNoName`, `TestIdentityWrapAgreesWithVectors`, `npm test` (contentKeys,
  keyring, drain, storage, stuckEdits, workspaceWiring) and `npm run e2e --prefix web`.
- `internal/notecrypto` is the Go port of `web/src/crypto.ts` content sealing (objects, container
  names, attachment metadata and bytes) for the MCP bridge. Writes are content v2: `0x02 ‖ nonce(12) ‖ AES-256-GCM`, subkey `HKDF-SHA256(containerKey, salt =
  containerID, info = "kynotes/content/v2")`, AAD binding container, bound ID (the object; the page for
  comments and attachments; the container for its name) and kind. Seal* take the bound ID; Open* take it
  and whether v1 (unbound, per-label subkeys, no AAD) may be read; `OpenContainerName` also reports the
  migration marker (`objects: 2`, v2 only). `Payload.Legacy` (a page's v1-child pins) round-trips:
  `{}` is written, absent is not. `OpenObject` narrows like `parseObjectPayload`. Change it only
  together with `crypto.ts`. `go test ./internal/notecrypto -run TestPayloadVectors -update` regenerates
  `testdata/protocol/payload_vectors.json` (v1 vectors for the read path, v2 for every kind with its
  AAD); `web/src/payloadVectors.test.ts` opens it and reseals the v2 vectors byte-identically (nonce
  stubbed, no `*ForVector` export). `TestNotLinkedIntoServer` keeps it, `internal/teamkeys`,
  `cmd/kynotes-mcp` and the MCP go-sdk out of `cmd/kynotes-server`. Verify `go test ./internal/notecrypto`
  (`TestSwappedObjectIsRejected`, `TestCrossKindSwapIsRejected`, `TestV1OnlyBeforeTheMarker`,
  `TestLegacyPins`, `TestV2VectorsOpen`) and `npm test` (payloadVectors).
- Content v2 migration (web): every save seals v2 bound to its object; a writer's notebook load queues
  one background pass (`web/src/migrate.ts` `migrateNotebook`, run by `main.tsx` `migrateOpen` after the
  load renders) that re-saves v1 objects through `writeObject`/`updateStructure`/`pinPage` (the
  `chained` queue) and pins each page's v1 children (`childPins`: SHA-256 of the stored ciphertext,
  attachment bytes downloaded) in its `legacy`; only then the name is rewritten v2 with `objects: 2`.
  While any page has an unresolved conflict that opens only as v1 (`legacyConflict`), the pass writes
  no marker, answers `conflicts` and the notebook says to keep those versions as copies first (Q3).
  The marker is pinned per user and notebook in the vault (`KeyState.objects`, add-only); after it,
  server copies open v2 only (`readContainerObjects`), children need a pin (`legacyChildOpens`) and a
  name without the marker is refused (`OLDER_META`). Local copies (cache, queue, pending uploads) may
  be v1 and are re-sealed v2 before upload (`readyToSend`, `attachmentStep`). New notebooks are named
  with the marker. Verify `npm test` (crypto, migrate, drain, pages, notes, storage, payloadVectors,
  workspaceWiring "content v2 refusal point") and `npm run e2e --prefix web` (`web/e2e/migration.e2e.ts`:
  an older notebook migrates in a second browser, then an unpinned v1 comment, an injected v1 page
  and an older name are refused).
- `cmd/kynotes-mcp` is the local stdio MCP bridge (`docs/MCP.md`, go-sdk `v1.8.0`, allowlisted for it
  only): one notebook (`--notebook`), signed in as the agent's own everyday account with its
  password-wrapped identity; no device pairing, no stored session, re-login once on 401. Key trust
  ports `openKeyring` without sender notes (own identity, or a current owner/admin matching its TOFU pin; history of the notebook's
  `holders` below the mark; a new holder is logged with the fingerprint, older generations without a key once; first key per generation wins); a changed pin stops the bridge, a lower reported
  generation (`keyState.raise`) refuses every tool. State dir `0700`: `trust.json` (pins, floor,
  digests) and `audit.jsonl` (tool, page IDs, outcome, code; never titles or text), both `0600`.
  Tools: `list_pages`, `read_page`, `search`; `create_page`, `append_to_page` only for owner/admin/editor
  without `--read-only`. Writes seal with the current generation, add paragraph and checklist blocks
  only, and resolve their own `version_conflict` (one re-read). 60 calls a minute. Verify
  `go test ./cmd/kynotes-mcp` (`TestBridgeEndToEnd` drives a real router through the SDK;
  `TestHostedRefusesTheBridge`: multi mode signs it in nowhere, until the D16 paired device) and
  `TestNotLinkedIntoServer`. Pages are sealed v2 (new pages with `legacy: {}`, edits keep `legacy`);
  v1 objects are read only until the notebook's name (from the containers listing) carries the
  migration marker, which `trust.json` then pins per notebook (`objects: 2`); a name without it
  afterwards is `errOlderMeta` for every tool (`TestBridgeFollowsTheMigrationMarker`).
