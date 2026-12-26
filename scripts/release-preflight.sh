#!/usr/bin/env bash
# Run before a release tag can be created: a Go module is published by its tag, so it must build as
# a consumer would get it.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off

# Modules that are tagged, and so must carry no local replace.
published="."
for d in storage/sqlite mcpresource audit/sinks/otlp; do published="$published $d"; done
failed=0

while read -r mod; do
	dir=$(dirname "$mod")
	case "$dir" in
	examples/* | */examples/* | integration/*) continue ;;
	*) ;;
	esac
	echo "== $dir"
	(cd "$dir" && go build ./... && go vet ./...) || {
		echo "preflight: $dir does not build"
		failed=1
	}
	case " $published " in
	*" $dir "*)
		if (cd "$dir" && go mod edit -json | jq -e '.Replace // [] | any(.New.Version == null)' >/dev/null); then
			echo "preflight: $dir has a local replace, consumers cannot build it"
			failed=1
		fi
		(cd "$dir" && go mod verify >/dev/null && go mod tidy -diff) || {
			echo "preflight: $dir go.mod or go.sum is not tidy"
			failed=1
		}
		;;
	esac
done < <(git ls-files 'go.mod' '*/go.mod' | sed 's|^go.mod$|./go.mod|')

exit "$failed"
