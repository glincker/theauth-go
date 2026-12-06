# Install and packages

Moved from the README. Install steps, release verification and the package index.

```bash
go get github.com/glincker/theauth-go/v2
# optional, embedded SQLite backend. Pin both: sqlite v0.3.0 does not compile with v2.12.0 to v2.14.0
go get github.com/glincker/theauth-go/v2@v2.14.0 github.com/glincker/theauth-go/storage/sqlite@v0.3.1-0.20261205234015-dd7c315cc459
```

The module path ends in `/v2`. The first resolvable v2 tag is `v2.6.0`, and the old path without `/v2` is frozen at `v1.0.0`. See [Migrating to /v2](https://docs.theauth.dev/go/migrations/to-v2-module-path).

## Verify releases

Signed assets exist for some releases only. v2.8.0, v2.9.0 and v2.14.0 carry the full set (signatures, certificates, CycloneDX SBOM, build provenance). v2.6.0 to v2.7.1 have assets without the full certificate set. The release workflow failed for v2.10.0 to v2.13.0, so those releases have no assets; the Go toolchain still verifies module checksums against the checksum database for public modules.

Signed assets are signed keyless with cosign through GitHub Actions OIDC. The files to download depend on the release.

### v2.14.0 and later

Each asset has one Sigstore bundle named `<asset>.sigstore.json`. Download `checksums.txt`, `checksums.txt.sigstore.json` and the assets you want, then verify with cosign v3 (replace `v2.14.0` with your tag):

```bash
cosign verify-blob \
  --certificate-identity "https://github.com/glincker/theauth-go/.github/workflows/release.yml@refs/tags/v2.14.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --bundle checksums.txt.sigstore.json checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

`theauth-go-v*.tar.gz` and its `.sbom.json` verify the same way with their own bundle. Check provenance with `gh attestation verify theauth-go-v2.14.0.tar.gz --repo glincker/theauth-go`.

### v2.8.0 and v2.9.0

These releases ship separate `.sig` and `.cert` files. Download `checksums.txt`, `checksums.txt.sig` and `checksums.txt.cert`, then verify (cosign v3 prints a deprecation warning for these flags):

```bash
cosign verify-blob \
  --certificate-identity "https://github.com/glincker/theauth-go/.github/workflows/release.yml@refs/tags/v2.8.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --signature checksums.txt.sig --certificate checksums.txt.cert checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

Each `theauth-go-v*.tar.gz` and its `.sbom.json` also ship with `.sig` and `.cert` files that verify the same way. Check provenance with `gh attestation verify theauth-go-v2.9.0.tar.gz --repo glincker/theauth-go`.

## Packages

One Go module at the root plus three nested modules (`mcpresource`, `storage/sqlite`, `audit/sinks/otlp`) that carry their own dependencies. Everything else is a package inside the root module. Full index on [pkg.go.dev](https://pkg.go.dev/github.com/glincker/theauth-go/v2).

| Group | Packages |
|---|---|
| Core | `theauth-go/v2` (server, sessions, OAuth 2.1 authorization server, agent identity, MCP authorization), `admin`, `crypto`, `email`, [`policy`](https://docs.theauth.dev/go/guides/policy-engine), [`clientauth`](https://docs.theauth.dev/go/guides/cli-login) (device login for Go CLIs), [`otp`](./otp.md), `openapi`, [`mcpresource`](https://docs.theauth.dev/go/concepts/resource-server) (separate module) |
| Storage | `storage`, `storage/memory`, `storage/postgres`, `storage/mysql`, `storage/sqlite` (separate module), [`storagetest`](https://docs.theauth.dev/go/guides/custom-storage-backend) |
| Audit sinks | `audit/sinks/splunkhec`, `audit/sinks/webhook`, `audit/sinks/otlp` (separate module) |
| Gin adapter | [`adapters/gin`](../adapters/gin) (separate module): native `Authn`, `RequireAuth`, `RequireAbility`, accessors and `Mount` |
| Echo adapter | [`adapters/echo`](../adapters/echo) (separate module): the same set for Echo v4 |
| Fiber adapter | [`adapters/fiber`](../adapters/fiber) (separate module): the same set for Fiber v2 through its net/http adaptor (responses are buffered) |
| Providers | `provider/` apple, bitbucket, discord, facebook, github, gitlab, google, linkedin, microsoft, slack, twitch, x, oidc, and [`generic`](./provider-catalog.md) for 16 more (Spotify, Dropbox, Zoom, Kakao, Naver, Patreon, Box, Salesforce, Figma, Codeberg, Linear, PayPal, Kick, Hugging Face, Vercel, Yandex) |
| Commands | [`theauth-go`](./cli.md) (secrets, OpenAPI), [`theauth-doctor`](https://docs.theauth.dev/go/guides/security-doctor) (security doctor), [`theauth-migrate`](https://docs.theauth.dev/go/migrations/migration-guide) (Auth0 and Cognito import) |

## Modules on pkg.go.dev

| Module | Go | Reference |
|---|---|---|
| `github.com/glincker/theauth-go/v2` | 1.26 | [pkg.go.dev](https://pkg.go.dev/github.com/glincker/theauth-go/v2) |
| `github.com/glincker/theauth-go/mcpresource` | 1.26 | [pkg.go.dev](https://pkg.go.dev/github.com/glincker/theauth-go/mcpresource) |
| `github.com/glincker/theauth-go/storage/sqlite` | 1.26 | [pkg.go.dev](https://pkg.go.dev/github.com/glincker/theauth-go/storage/sqlite) |
| `github.com/glincker/theauth-go/adapters/gin` | 1.26 | [pkg.go.dev](https://pkg.go.dev/github.com/glincker/theauth-go/adapters/gin) |
| `github.com/glincker/theauth-go/adapters/echo` | 1.26 | [pkg.go.dev](https://pkg.go.dev/github.com/glincker/theauth-go/adapters/echo) |
| `github.com/glincker/theauth-go/adapters/fiber` | 1.26 | [pkg.go.dev](https://pkg.go.dev/github.com/glincker/theauth-go/adapters/fiber) |

The TypeScript packages are listed in the [theAuth README](https://github.com/glincker/theauth#packages).
