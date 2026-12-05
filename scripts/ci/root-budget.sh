#!/bin/sh
# Fails when the repository root grows past its ceilings.
set -eu
cd "$(git rev-parse --show-toplevel)"
if [ -z "${ROOT_MAX_GO:-}" ] || [ -z "${ROOT_MAX_OTHER:-}" ]; then
	. ./.github/ci/root-budget.env
fi
files=$(git ls-files | grep -v / || true)
go=$(printf '%s\n' "$files" | grep -c '\.go$' || true)
other=$(printf '%s\n' "$files" | grep -v '\.go$' | grep -c . || true)
echo "root: $go Go files (max $ROOT_MAX_GO), $other other files (max $ROOT_MAX_OTHER)"
rc=0
[ "$go" -le "$ROOT_MAX_GO" ] || { echo "too many root Go files, see docs/REPO-LAYOUT.md"; rc=1; }
[ "$other" -le "$ROOT_MAX_OTHER" ] || { echo "too many root non-Go files, see docs/REPO-LAYOUT.md"; rc=1; }
exit $rc
