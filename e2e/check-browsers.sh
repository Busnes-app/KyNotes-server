#!/usr/bin/env bash
# Browser checks against a multi-tenant server: needs PostgreSQL, web/node_modules and Playwright's Chromium.
# Arguments go to `playwright test`.
set -euo pipefail
: "${TEST_POSTGRES_DSN:-${KYNOTES_TEST_DATABASE_URL:?set a PostgreSQL test URL}}"
KYNOTES_BROWSER_E2E=1 KYNOTES_BROWSER_E2E_ARGS="$*" go test -count=1 -timeout 10m -tags kye2e -run '^TestSharedNotebookInBrowsers$' ./e2e -v
