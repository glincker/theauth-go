#!/usr/bin/env bash
# Runs the OpenID Foundation conformance suite locally in Docker against conformance/oidf/provider.
# The results are self-run. They are not a certification.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
export OIDF_TAG="${OIDF_TAG:-release-v5.3.5}"
export PKCE_SHIM="${PKCE_SHIM:-false}"
export OIDF_WORK="${OIDF_WORK:-${TMPDIR:-/tmp}/theauth-oidf}"
plans="${OIDF_PLANS:-config basic}"
project="${OIDF_PROJECT:-theauth-oidf}"

mkdir -p "$OIDF_WORK/out"
if [ ! -d "$OIDF_WORK/suite/.git" ]; then
  git clone -q --depth 1 --branch "$OIDF_TAG" https://gitlab.com/openid/conformance-suite.git "$OIDF_WORK/suite"
fi

compose() { docker compose -p "$project" -f "$root/conformance/oidf/docker-compose.yml" --profile run "$@"; }

cleanup() {
  compose logs --no-color op >"$OIDF_WORK/out/provider.log" 2>&1 || true
  compose logs --no-color --tail 2000 server >"$OIDF_WORK/out/server.log" 2>&1 || true
  [ "${OIDF_KEEP:-0}" = 1 ] || compose down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

arch="$(docker version --format '{{.Server.Arch}}')"
(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOWORK=off go build -o "$OIDF_WORK/out/provider" ./conformance/oidf/provider)
rm -f "$OIDF_WORK/out/oidf.json"
compose up -d --force-recreate mongodb server nginx op

args=()
for p in $plans; do
  case "$p" in
    config) args+=("oidcc-config-certification-test-plan" /out/oidf.json) ;;
    basic) args+=("oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]" /out/oidf.json) ;;
    *) echo "unknown plan: $p" >&2; exit 2 ;;
  esac
done

mode=strict
[ "$PKCE_SHIM" = true ] && mode=shim
cp "$root/conformance/oidf/verdict.py" "$OIDF_WORK/out/"
rm -f "$OIDF_WORK/out/baseline.json"
if [ -f "$root/conformance/oidf/baseline-$mode.json" ]; then
  cp "$root/conformance/oidf/baseline-$mode.json" "$OIDF_WORK/out/baseline.json"
fi

# The suite takes a while to boot; wait until its API answers before launching plans.
compose run --rm -T -e PLANS="$plans" runner sh -c '
  pip install -q --disable-pip-version-check --root-user-action=ignore httpx==0.28.1 pyparsing==3.2.3 || exit 1
  python3 - <<"PY"
import ssl, sys, time, urllib.request
ctx = ssl._create_unverified_context()
for _ in range(90):
    try:
        urllib.request.urlopen("https://localhost.emobix.co.uk:8443/api/runner/available", context=ctx, timeout=5)
        sys.exit(0)
    except Exception:
        time.sleep(5)
sys.exit("conformance suite did not start")
PY
  [ -s /out/oidf.json ] || { echo "provider did not write its config" >&2; exit 1; }
  { python3 scripts/run-test-plan.py --no-parallel --export-dir /out "$@" 2>&1; echo "runner exit $?"; } | tee /out/run.log
  # With a baseline the verdict decides; without one the run is a report and the runner decides.
  if [ -f /out/baseline.json ]; then
    exec python3 /out/verdict.py /out/run.log /out/baseline.json $PLANS
  fi
  python3 /out/verdict.py /out/run.log /dev/null || true
  grep -q "^runner exit 0$" /out/run.log
' runner "${args[@]}"
