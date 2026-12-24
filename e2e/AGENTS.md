# Runtime integration tests

## Purpose

Verify the environment-gated application startup and release refusal through exported APIs.

## Ownership

- `serve_runtime_test.go` drives `app.Serve` with the suite test build, native PostgreSQL and a verified TLS S3 wire fixture.
- `hosted_browser_test.go` starts that instance with a KyIdentity of its own (sign-in with key handoff, step-up, organizations) and runs `web/e2e/*.hosted.ts` in Chromium against it. Its authorization answers on a loopback port, to which the browser's requests for the issuer are routed. `/erase?as=<name>.<org>` there sends KyNotes the signed event that this person was erased. Its people search knows the persons that file names, and `bea`, who never signs in.
- `serve_release_test.go` proves direct `Serve` callers cannot bypass the release build gate.

## Local Contracts

- Use isolated schemas with cleanup. `TEST_POSTGRES_DSN` selects PostgreSQL; `KYNOTES_TEST_DATABASE_URL` is accepted for the existing CI backend profile. Skip when neither is set.
- Keep the test build tag inside this directory and the existing config gate allowlist.
- Throwaway instances explicitly disable both push relays. TLS fixtures prove product wiring, not hosted provider qualification.
- Stop and drain every instance before dropping its schema or restoring the test transport.

## Work Guidance

## Verification

- `go test -race ./e2e`
- `bash e2e/check-runtime.sh` with a PostgreSQL test URL (also used by CI). The budget test tags the serving pool's sessions so `pg_stat_activity` excludes the observer, and holds the login-rate row to occupy request slots. Login-rate writes bypass the advisory gate.
- `bash e2e/check-browsers.sh [playwright arguments]` with a PostgreSQL test URL, `web/node_modules`, Playwright's Chromium and a current `internal/web/dist` (also used by CI). Without it `TestSharedNotebookInBrowsers` skips.

## Child DOX Index

None.
