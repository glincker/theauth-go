#!/usr/bin/env bash
# Runs the SAML interop tests against a throwaway Keycloak in Docker, bound to loopback only.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
image="${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.4}"
port="${KEYCLOAK_PORT:-58180}"
name="${KEYCLOAK_CONTAINER:-theauth-interop-keycloak}"
password="$(openssl rand -hex 16)"

trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" --memory 1g -p "127.0.0.1:$port:8080" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$password" \
  "$image" start-dev >/dev/null

for _ in $(seq 1 90); do
  curl -fsS -o /dev/null "http://localhost:$port/realms/master" 2>/dev/null && ready=1 && break
  sleep 4
done
if [ "${ready:-0}" != 1 ]; then
  docker logs --tail 40 "$name" >&2
  exit 1
fi

cd "$root"
KEYCLOAK_URL="http://localhost:$port" KEYCLOAK_ADMIN_PASSWORD="$password" \
  GOWORK=off go test -tags keycloak -count=1 -v ./integration/keycloak/ "$@" || {
  echo "--- keycloak warnings ---" >&2
  docker logs "$name" 2>&1 | grep -E "WARN|ERROR" | tail -20 >&2
  exit 1
}
