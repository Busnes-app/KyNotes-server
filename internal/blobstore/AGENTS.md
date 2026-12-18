# Blob storage

## Purpose

Own opaque blob streams, single-volume compatibility and the tenancy blob seam.

## Ownership

- `Backend`/`Temporary` are the product's storage seam; they do not expose filesystem handles.
- `Objects` owns the prepared per-org permanent ciphertext and numbered upload-part I/O
  through the exported shared S3 client. The gated `internal/httpapi/replica_blobs.go` adapter
  owns request binding, temporary bodies, shared parts and pinned claim transactions.
  `storage.RunObjectGCSlice` and the purge's prefix step call it from the elected worker.
- `Store`/`Temp` retain the single-tenant volume implementation and paths.
- Key helpers own validation of org/blob/part path components.
- `VerifySharedIdentity` owns N15 control-file identity/probe decisions; the real object adapter
  binds its read/create-exclusive callbacks only through the shared primary-object client
  in `internal/app/serve_replica.go`, before readiness or worker election, under
  `ControlPrefix` (`<app>/cells/<recorded cell>/control/`, owner D13): each cell's install has
  its own store ID, so cells can share a bucket. Moving it is a layout change: an install that
  recorded `blob_probe` under the old `<app>/control/` refuses to start (fail-closed) until its
  control rows are reset. Only test cells existed when it moved.

## Local Contracts

- Single mode always constructs the volume store; volume prefix purge is unsupported.
- No hosted-volume fallback, private S3 signing/client copy or speculative shared-client interface.
- Conditional control-object creation must publish complete contents atomically and return
  `fs.ErrExist` for an existing key. Marker/probe I/O never runs under the global writer lock.
- A refused replica never advances `blob_probe`; a CAS loser must read the winner's probe.
- Retry a missing probe only when the database pointer changed, at most three times.
- Retired-probe metadata uses database time. Never remove a current probe or one retired under
  an hour ago; actual object cleanup remains with the primary backend/worker adapter.
- Restore retains `blob_store_id` and clears ephemeral probe pointers and `blob_lineage`.
- `control/lineage` holds the database lineage (`LineageKey`). A different one is
  `ErrForeignLineage`; only `blob-identity adopt --confirm-cutover` replaces it (conditional PUT), minting the
  lineage a restore cleared once the `store-id` matches.
  `CheckLineage` gates every destructive run. A missing `store-id` with a recorded store and
  referenced blobs is `ErrStoreEmptied`; it never re-marks the location.
- Refusals wrap `ErrStoreIdentity` with the operation, control object and cause.
- The local control-file test fixture is not a production shared-volume backend.
- `Objects` callers authorize/bind the org before construction. Hold the org/digest session
  lock through PUT/claim or reference-drop/DELETE, and the upload lock through part/counter
  updates; brand-new immutable ciphertext streams may publish via `PutVerified(..., assumeNew=true)`
  (`If-None-Match: *`) after `storage.ReserveBlobPublish` atomically acquires a durable
  `replica_blob_publishes` lease under `pg_try_advisory_xact_lock`, falling back to the digest
  session lock whenever a `blobs` row, existing key, or active deletion lock is present. Orphan and
  unreferenced GC skip any digest with an unexpired publish lease, and `claimBlob` atomically
  consumes the lease (requiring `BlobPublishSafetyMargin` = 15m left of the 45m lease TTL) in the
  same per-org transaction that inserts `blobs`. Object I/O never holds N3; one pinned connection
  serves each short claim transaction when locked.
- Treat object/part GET bytes as opaque even with provider Content-Encoding metadata. The
  shared client must request identity encoding so GET/HEAD lengths and ciphertext hashes agree.
- Bound transfers by configured maximum and declared size. Hash permanent ciphertext before
  publishing seekable bytes; every private file is 0600 and removed on Close/error. No persistent
  content cache or storage fallback. Identical writes reuse verified bytes; parts remain live
  until explicit post-commit/cancel/expiry cleanup. Tail removal validates every index first.
- Delete/Purge/part cleanup are explicit unreferenced-key/org erasure, including physical
  versions/markers. Under `MarkerErasure` (hosted default, `KYNOTES_BLOB_S3_ERASURE`) they only
  write plain delete markers, never a `versionId`; the bucket lifecycle expires noncurrent
  versions, and a prefix is done when a listing shows nothing current. Marker erasure hides the
  object from normal reads, but anyone holding the bucket's admin key can still read its earlier
  versions until the lifecycle rule expires them. The hosted KyNotes key has no version-read
  action, so it cannot; no hosted runtime path lists or reads versions (only
  `QualifyProvider` does, run with the admin key). No scheduled version pruning. `Stored` feeds
  storage's orphan sweep, which deletes only with
  provider age proof (zero `LastModified` never deletes); store-ID creation still requires the
  shared client's create-exclusive operation.
- Late-PUT fence: `Put`/`PutPart` bound the whole call by `putDeadline` from entry. Callers
  pass already-received bytes and admit the org under the session lock just before the call.
  `LatePutWindow` (deadline plus SigV4's 15-minute request age) is how long the purge waits
  after its fence; widening the deadline means widening the window.
- New shared-client dependencies must point to its reviewed upstream implementation, with no
  copied signing/transport or invented client contract. Provider qualification is separate from
  the local TLS S3 wire fixture.
- Every key helper takes the app prefix first (`ValidAppPrefix`: one segment, no slash, no
  `..`), so a list, purge or sweep can never address keys outside `<app>/`. Keep
  `TestPurgeLeavesAnotherAppsObjectsInASharedBucket` (fixture and CI `object-store`) passing.
- `QualifyProvider` (CLI `qualify-object-store`) proves on a throwaway `<app>/qualify/<random>/`
  prefix, removed on every exit: signatures verified, If-None-Match: * refused and not
  replacing, LastModified present within `MaxProviderSkew`, prefix erasure leaving no version
  or marker. Versioning is reported, not required. Each check has a lying-proxy case in
  `TestProviderQualificationOnVersionedS3` (CI `object-store` job, SeaweedFS, both profiles);
  keep one per check. SigV4 request-age refusal is not proven: the shared client has no clock option.

## Work Guidance

- Keep the existing ciphertext hashing, size checks, seekable reads and abort behavior.
- Bind org keys only from verified/resolved org identities, never from an arbitrary request field.

## Verification

- `go test -race -count=1 ./internal/blobstore`
- `TestObjectGC*`/`TestPurgeDeletesOnlyTheDeletedOrgsPrefix` drive storage's GC and purge through
  the real shared client on PostgreSQL. `TestLatePutAfterPurgeIsErasedBeforeTheOrgIsMarkedPurged`
  and `TestOrphanSweepDeletesOnlyOldUnclaimedObjects` prove the late-PUT fence.
- `TestMarkerErasure*` (versioned fixture refusing version deletes) and, in CI `object-store`,
  `TestMarkerErasureHostedPolicy` (MinIO with the hosted app policy) pin marker erasure; the
  latter also checks that after a purge only the admin key can list or read the earlier versions.
- `TestObjects*`/`TestObjectParts*` use the actual shared client and a local verified TLS fixture.
- PostgreSQL CI runs `TestReplicaStoreIdentity*` against isolated schemas.
- `go test -tags kye2e ./e2e` with a PostgreSQL URL: `TestTwoCellsShareABucket` (D13).
- The full HTTPAPI suite and `TestSingleTenantUpgradeGolden` pin existing behavior.

## Child DOX Index

None.
