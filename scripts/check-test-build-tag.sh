#!/usr/bin/env bash
# The suite end-to-end build tag (kye2e) and the private hosted build tag (kyhosted) open
# multi-tenant startup, so they may appear only in the gate files, e2e/, docs and these checks,
# and no release path may pass build tags at all
# (KyCalendar docs/superpowers/specs/2026-11-24-multi-tenant-e2e-design.md, Mechanism).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
tag=kye2e
fail=0

stray=$(git grep -l -i -e "$tag" -e kyhosted -- . \
  ':!internal/config/gate_release.go' ':!internal/config/gate_kye2e.go' ':!internal/config/gate_hosted.go' \
  ':!internal/config/gate_release_test.go' ':!internal/config/gate_kye2e_test.go' ':!internal/config/gate_hosted_test.go' \
  ':!internal/web/embed_public.go' ':!internal/web/embed_public_test.go' ':!internal/web/embed_hosted.go' ':!internal/web/embed_hosted_test.go' \
  ':!e2e/' ':!*.md' ':!scripts/check-test-build-tag.sh' ':!scripts/check-release-image.sh' || true)
if [ -n "$stray" ]; then
  echo "::error::the $tag or kyhosted build tag appears outside the gate files and e2e/:" >&2
  echo "$stray" >&2
  fail=1
fi

# A -tags (or GOFLAGS) in a release path would let a release build pass the tag without editing
# a gate file. git describe --tags is the only other use of the word there.
mapfile -t release < <(git ls-files -- Makefile 'Dockerfile*' '*/Dockerfile*' 'docker-compose*.yml' \
  .github/workflows/ci.yml .github/workflows/release-image.yml .github/workflows/dependency-release.yml | grep -v '^e2e/')
if found=$(grep -n -H -E -- '(^|[^[:alnum:]_])-{1,2}tags([=[:space:]"]|$)|GOFLAGS' "${release[@]}" | grep -v 'git describe'); then
  echo "::error::a release path passes build tags:" >&2
  echo "$found" >&2
  fail=1
fi

# The three gate files exist and say what they must.
{ grep -qx '//go:build !kye2e && !kyhosted' internal/config/gate_release.go && grep -qx 'const multiTenantBuild = false' internal/config/gate_release.go &&
  grep -qx 'const HostedBuild = false' internal/config/gate_release.go; } ||
  { echo "::error::internal/config/gate_release.go must be //go:build !kye2e && !kyhosted with both constants false" >&2; fail=1; }
{ grep -qx '//go:build kye2e && !kyhosted' internal/config/gate_kye2e.go && grep -qx 'const multiTenantBuild = true' internal/config/gate_kye2e.go &&
  grep -qx 'const HostedBuild = false' internal/config/gate_kye2e.go; } ||
  { echo "::error::internal/config/gate_kye2e.go must be //go:build kye2e && !kyhosted with multiTenantBuild = true, HostedBuild = false" >&2; fail=1; }
{ grep -qx '//go:build kyhosted && !kye2e' internal/config/gate_hosted.go && grep -qx 'const multiTenantBuild = true' internal/config/gate_hosted.go &&
  grep -qx 'const HostedBuild = true' internal/config/gate_hosted.go; } ||
  { echo "::error::internal/config/gate_hosted.go must be //go:build kyhosted && !kye2e with both constants true" >&2; fail=1; }
[ "$fail" -eq 0 ] || exit 1

# The untagged build refuses multi; the tagged test build compiles and opens the gate only under
# a .test issuer; the hosted build runs only multi, only with its own issuers; both tags together
# do not compile.
go vet -tags "$tag" ./internal/config/... ./cmd/...
go vet -tags kyhosted ./...
go test -count=1 ./internal/config/...
go test -count=1 -tags "$tag" ./internal/config/...
go test -count=1 -tags kyhosted -run '^TestHostedBuild' ./internal/config/ ./internal/web/
if out=$(go build -tags "$tag",kyhosted ./internal/config/ 2>&1); then
  echo "::error::kye2e and kyhosted together compiled; they must not" >&2; exit 1
fi
grep -q 'undefined: multiTenantBuild' <<<"$out" || { echo "::error::kye2e,kyhosted failed for another reason:" >&2; echo "$out" >&2; exit 1; }
