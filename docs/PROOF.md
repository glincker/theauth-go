# Verify it yourself

theauth-go is young. The first commit is dated 2026-06-20. Stars and years of use are not something we can lean on, so this page lists things you can check with a command or a link. Where a number comes from a command, the command is next to it.

Counts were taken on 2026-12-03 at commit `592696a`. They will drift, so rerun the commands.

## What is measured, and how to reproduce it

```bash
git clone https://github.com/glincker/theauth-go && cd theauth-go

# Go modules (root, nested libraries, adapters and examples)
find . -name go.mod | wc -l                                  # 29

# Test files and non-test Go files
find . -name '*_test.go' | wc -l                             # 453
find . -name '*.go' ! -name '*_test.go' | wc -l              # 678

# Directories that hold Go files, and how many of those have tests
find . -name '*.go' | xargs -n1 dirname | sort -u | wc -l    # 170
find . -name '*_test.go' | xargs -n1 dirname | sort -u | wc -l  # 106

# Packages in the root module only
go list ./... | wc -l                                        # 140
```

Of the 29 modules, 20 are under `examples/`. The rest are the root module, `mcpresource`, `storage/sqlite`, `audit/sinks/otlp`, `visitorsignal`, `integration/mcp-interop` and the three framework adapters.

These counts show size and test presence. They say nothing about test quality or coverage. We have not published a coverage figure on this page; see the Codecov report at https://codecov.io/gh/glincker/theauth-go.

## Supply chain

Releases are built by the `release` workflow (`.github/workflows/release.yml`), which failed for v2.10.0 to v2.13.0. Those releases have no assets. v2.14.0 has six: a source archive, its SBOM, checksums and a Sigstore bundle for each. On 2026-12-05 `shasum -a 256 --ignore-missing -c checksums.txt`, `cosign verify-blob` on the checksums bundle and `gh attestation verify theauth-go-v2.14.0.tar.gz --repo glincker/theauth-go` all passed.

- Signing, SBOM and provenance: v2.8.0, v2.9.0 and v2.14.0 carry cosign signatures, a CycloneDX SBOM and a GitHub build provenance attestation. Steps are under [Verify releases](./INSTALL.md#verify-releases).
- Scorecard: the `scorecard` workflow runs weekly. Current results are at <https://scorecard.dev/viewer/?uri=github.com/glincker/theauth-go>.
- Code scanning: the `codeql` workflow runs weekly and on changes.
- Dependencies: the `govulncheck` workflow runs weekly, and `dependency-review` runs on pull requests.

List the workflows yourself with `ls .github/workflows`.

## Quick start run

Run on 2026-12-05, macOS arm64, Go 1.27.4, on a developer machine with a warm module cache (not a clean machine). Sources: branch `release/dpop-replay-2026-12-05` on top of commit `afb10f8d`, with the scaffold changes uncommitted.

What published versions do:

| Command | Result |
|---|---|
| `go run github.com/glincker/theauth-go/v2/cmd/theauth-go@latest init --dir myapp` (resolves v2.14.0) | Fails: "The go.mod file for the module providing named packages contains one or more replace directives" |
| The same with `@v2.13.0`, then the README commands | Works. Protected route `/auth/me`. No `--framework`, no `--storage sqlite` |
| `go get .../v2@v2.14.0 .../storage/sqlite@v0.3.0` and build | Does not compile (also fails with v2.12.0 and v2.13.0) |
| `go get .../v2@v2.14.0 .../storage/sqlite@v0.2.0` and build | Does not compile |
| `go get .../v2@v2.13.0 .../storage/sqlite@v0.2.0` and build | Compiles |
| `go get .../v2@v2.14.0 .../storage/sqlite@v0.3.1-0.20261205234015-dd7c315cc459` and build | Compiles |

The run, with the CLI built from the source tree (`go build -o theauth-go ./cmd/theauth-go`), once with default storage and once with `--storage sqlite`:

```bash
theauth-go init --dir myapp            # or: theauth-go init --dir myapp --storage sqlite
cd myapp && go mod init myapp
# the go get line init printed. Default storage:
go get github.com/glincker/theauth-go/v2@latest && go mod tidy
# SQLite:
go get github.com/glincker/theauth-go/v2@v2.14.0 github.com/glincker/theauth-go/storage/sqlite@v0.3.1-0.20261205234015-dd7c315cc459 && go mod tidy
cp .env.example .env && set -a && . ./.env && set +a
go run .

BODY='{"email":"you@example.com","password":"twelve-chars-min"}'
curl localhost:8080/me
curl -X POST localhost:8080/auth/email-password/signup -H 'Content-Type: application/json' -d "$BODY"
curl -c jar -X POST localhost:8080/auth/email-password/signup -H 'Content-Type: application/json' -H "X-Setup-Token: $THEAUTH_SETUP_TOKEN" -d "$BODY"
curl -b jar localhost:8080/me
curl -b jar localhost:8080/auth/me
curl -X POST localhost:8080/auth/magic-link -H 'Content-Type: application/json' -d '{"email":"you@example.com"}'
# stop the server, start it again
curl -c jar2 -X POST localhost:8080/auth/email-password/signin -H 'Content-Type: application/json' -d "$BODY"
curl -b jar2 localhost:8080/me
```

| Request | Default (memory) | SQLite |
|---|---|---|
| `GET /me` without a cookie | 401 `auth.unauthenticated` | 401 |
| Sign-up without the setup token | 403 `setup_token_invalid` | 403 |
| Sign-up with the setup token | 201 `{"ok":true}` | 201 |
| `GET /me` with the cookie | 200 `hello you@example.com` | 200, same |
| `GET /auth/me` with the cookie | 200, the user as JSON | 200 |
| Magic link request | 200 `{"sent":true}`, link in the server log | same |
| After a restart: password sign-in | 401 `invalid_credentials` (memory is empty) | 200 |
| After a restart: `GET /me` | 401 | 200 `hello you@example.com` |

Scaffolds generated into empty directories and built against published modules, with no `replace`, using the printed `go get` line: stdlib with SQLite, chi with memory, gin with SQLite, echo with memory, fiber with Postgres. All five compiled, and so did fiber with memory. The chi, gin (SQLite), echo and fiber (memory) binaries were then run: `GET /me` returned 401 without a cookie, sign-up with the setup token 201, and `GET /me` with the cookie 200. The other combinations of the five frameworks and four storage options were not built against published modules. `cmd/theauth-go` tests check that all 20 are gofmt clean and compile stdlib and chi with memory, Postgres and MySQL against the source tree.

## Performance

We quote [docs/SCALE.md](SCALE.md) and [docs/BENCHMARKS.md](BENCHMARKS.md) and nothing else.

- Session lookup, measured at the storage layer on an Apple M4 Max with `BenchmarkSessionLookup`: one joined query took 30 us, against 58 to 67 us for the earlier two-query path.
- SCALE.md says the load test is reproducible with `scripts/loadtest.sh`.
- HTTP throughput is intentionally not published. SCALE.md explains that the server, load generator and database shared one busy laptop, so request rates varied too much to print a number. Run the script on a quiet machine and use your own result.
- BENCHMARKS.md describes a curated benchmark list with a regression gate, default threshold 25 percent. The `bench` workflow runs it weekly and on manual dispatch, not on every pull request.
- There is no head-to-head benchmark against other libraries, so we make no "faster than" claim.

## In production

theauth-go is used in the maintainer's own product. We make no claim about scale.

- Levelrail imports `github.com/glincker/theauth-go/v2` in `internal/authengine/`, and its `go.mod` pins `v2.13.0` (checked 2026-12-03).

It is a project of the same maintainer, so treat this as dogfooding, not independent adoption.

## Stability policy

The compatibility rules and the stable and experimental lists are in [STABILITY.md](./STABILITY.md). The README [Status](../README.md#status) table gives the same labels by feature area. Changes that affect behavior go in [CHANGELOG.md](../CHANGELOG.md) with upgrade notes.

## Limits and non-goals

- Age. The repo is about four months old. Expect fewer deployed configurations, fewer third-party write-ups and fewer answered questions than older libraries have.
- Maintainers. theauth-go is maintained by GLINR STUDIOS. [MAINTAINERS.md](../.github/MAINTAINERS.md) names no individuals, so plan for a small team and check [GOVERNANCE.md](../.github/GOVERNANCE.md) and recent commit history for yourself.
- Experimental packages. Per the stability policy, these may change in a minor release: `storage/sqlite`, `clientauth`, `policy`, the agent identity and revocation APIs, `Doctor`, `Config.ProviderResolver` and the newer optional storage capabilities.
- Storage backends differ in which features they support. The table is in [docs/STORAGE.md](./STORAGE.md). The MySQL gate for newer features is still off in CI.
- No hosted service and no hosted login UI. It is a library you run yourself.
- Not independently reviewed. This page shows what we publish and what you can reproduce. It is not a third-party assessment.

If a claim here does not hold when you run the command, please open an issue.
