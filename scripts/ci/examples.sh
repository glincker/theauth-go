#!/bin/sh
# Builds, vets and tests every example module on its own: the root `go test ./...` skips nested modules.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 1
export GOWORK=off
mods=$(git ls-files 'examples/*go.mod')
[ -n "$mods" ] || { echo "no example modules found" >&2; exit 1; }
failed=""
for mod in $mods; do
	dir=$(dirname "$mod")
	echo "== $dir"
	if (cd "$dir" && go build -o /dev/null ./... && go vet ./... && go test -count=1 -timeout=300s ./...); then
		echo "PASS $dir"
	else
		echo "FAIL $dir"
		failed="$failed $dir"
	fi
done
if [ -n "$failed" ]; then
	echo "failed:$failed" >&2
	exit 1
fi
