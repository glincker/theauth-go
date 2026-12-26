#!/usr/bin/env bash
# Offline rehearsal of the release: goreleaser snapshot, real SBOM, and the exact
# cosign args from .github/goreleaser.yml signed with a throwaway key. Publishes nothing.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
config=.github/goreleaser.yml
for tool in goreleaser cosign syft jq; do
  command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
real_cosign="$(command -v cosign)"
export COSIGN_PASSWORD=""

"$real_cosign" generate-key-pair --output-key-prefix "$work/smoke" >/dev/null 2>&1
# No Fulcio, Rekor or TSA services, so signing needs no OIDC token and logs nothing.
"$real_cosign" signing-config create --out "$work/signing-config.json" >/dev/null

# Only key and offline options are injected; every configured arg passes through.
mkdir "$work/bin"
cat >"$work/bin/cosign" <<SHIM
#!/usr/bin/env bash
if [ "\${1:-}" = "sign-blob" ]; then
  shift
  exec "$real_cosign" sign-blob --key "$work/smoke.key" --signing-config "$work/signing-config.json" "\$@"
fi
exec "$real_cosign" "\$@"
SHIM
chmod +x "$work/bin/cosign"

goreleaser check --config "$config"
# before hooks (go mod tidy, go test) are covered by ci.yml.
# Submodule tags (name/vX) are not versions of the root module.
GORELEASER_CURRENT_TAG="$(git describe --tags --match 'v[0-9]*' --abbrev=0)"
export GORELEASER_CURRENT_TAG

PATH="$work/bin:$PATH" goreleaser release --config "$config" --snapshot --clean --skip=before

verify() {
  "$real_cosign" verify-blob --key "$work/smoke.pub" --insecure-ignore-tlog=true \
    --bundle "$1.sigstore.json" "$1"
}

shopt -s nullglob
# Same globs as the attestation step in release.yml.
archives=(dist/theauth-go-*.tar.gz)
sboms=(dist/theauth-go-*.sbom.json)
[ "${#archives[@]}" -eq 1 ] || { echo "expected 1 source archive, got ${#archives[@]}" >&2; exit 1; }
[ "${#sboms[@]}" -eq 1 ] || { echo "expected 1 SBOM, got ${#sboms[@]}" >&2; exit 1; }
jq -e '.bomFormat == "CycloneDX" and (.components | length > 0)' "${sboms[0]}" >/dev/null ||
  { echo "SBOM is not a populated CycloneDX document" >&2; exit 1; }

for artifact in dist/checksums.txt "${archives[0]}" "${sboms[0]}"; do
  [ -s "$artifact.sigstore.json" ] || { echo "no bundle for $artifact" >&2; exit 1; }
  verify "$artifact"
done

echo tampered >"$work/tampered"
cp dist/checksums.txt.sigstore.json "$work/tampered.sigstore.json"
if verify "$work/tampered" >/dev/null 2>&1; then
  echo "tampered file passed verification" >&2
  exit 1
fi

if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
(cd dist && "${sum[@]}" -c checksums.txt)

# The release notes footer must name a bundle file that the build really produces.
footer_suffix="$(sed -n 's/.*--bundle theauth-go-{{ \.Tag }}\([^ ]*\).*/\1/p' "$config")"
[ -n "$footer_suffix" ] && [ -f "${archives[0]%.tar.gz}$footer_suffix" ] ||
  { echo "release footer names a bundle that was not produced: '$footer_suffix'" >&2; exit 1; }

echo "release smoke test passed"
