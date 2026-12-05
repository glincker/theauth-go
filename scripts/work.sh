#!/bin/sh
# Writes an untracked go.work for editing several modules at once. CI and releases do not need it.
set -eu
cd "$(git rev-parse --show-toplevel)"
go_version=$(awk '$1=="go"{print $2; exit}' go.mod)
rm -f go.work go.work.sum
GOWORK=off go work init
go work edit -go="$go_version" -toolchain=none
# visitorsignal stays out so it does not widen the root module's vulnerability scope.
git ls-files 'go.mod' '*/go.mod' | grep -v '^visitorsignal/' | while read -r mod; do
	go work use "$(dirname "$mod")"
done
echo "wrote go.work"
