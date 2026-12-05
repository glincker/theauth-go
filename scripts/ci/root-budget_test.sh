#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q .
mkdir sub
touch a.go b_test.go README.md sub/c.go
git add -A
ROOT_MAX_GO=2 ROOT_MAX_OTHER=1 sh "$here/root-budget.sh"
if ROOT_MAX_GO=1 ROOT_MAX_OTHER=1 sh "$here/root-budget.sh"; then
	echo "FAIL: go ceiling not enforced"; exit 1
fi
if ROOT_MAX_GO=2 ROOT_MAX_OTHER=0 sh "$here/root-budget.sh"; then
	echo "FAIL: other ceiling not enforced"; exit 1
fi
echo "ok root-budget"
