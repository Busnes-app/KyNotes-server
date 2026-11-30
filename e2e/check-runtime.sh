#!/usr/bin/env bash
set -euo pipefail
: "${TEST_POSTGRES_DSN:-${KYNOTES_TEST_DATABASE_URL:?set a PostgreSQL test URL}}"
go test -race -count=1 -timeout 5m -p 2 -tags kye2e ./e2e -v
