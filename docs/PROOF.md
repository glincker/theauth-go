# Verify it yourself

This page lists things you can check with a command or a link. Where a number comes from a command, the command is next to it.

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

These counts show size and test presence. They say nothing about test quality or coverage. Codecov reported 50.58 percent line coverage for the default branch on 2026-12-05 (https://codecov.io/gh/glincker/theauth-go).

## Supply chain

Releases are built by the `release` workflow (`.github/workflows/release.yml`). v2.14.0 has six assets: a source archive, its SBOM, checksums and a Sigstore bundle for each. On 2026-12-05 `shasum -a 256 --ignore-missing -c checksums.txt`, `cosign verify-blob` on the checksums bundle and `gh attestation verify theauth-go-v2.14.0.tar.gz --repo glincker/theauth-go` all passed.

- Signing, SBOM and provenance: v2.8.0, v2.9.0 and v2.14.0 carry cosign signatures, a CycloneDX SBOM and a GitHub build provenance attestation. Steps are under [Verify releases](./INSTALL.md#verify-releases).
- Scorecard: the `scorecard` workflow runs weekly. Current results are at <https://scorecard.dev/viewer/?uri=github.com/glincker/theauth-go>.
- Code scanning: the `codeql` workflow runs weekly and on changes.
- Dependencies: the `govulncheck` workflow runs weekly, and `dependency-review` runs on pull requests.

List the workflows yourself with `ls .github/workflows`.

## Quick start run

Run on 2026-12-05, macOS arm64, Go 1.27.4, on a developer machine with a warm module cache (not a clean machine).

| Command | Result |
|---|---|
| `go run github.com/glincker/theauth-go/v2/cmd/theauth-go@v2.13.0 init --dir myapp`, then the README commands | Works. Protected route `/auth/me` |
| `go get .../v2@v2.14.0 .../storage/sqlite@v0.3.1-0.20261205234015-dd7c315cc459` and build | Compiles |
| `go get .../v2@v2.13.0 .../storage/sqlite@v0.2.0` and build | Compiles |

## Performance

We quote [docs/SCALE.md](SCALE.md) and [docs/BENCHMARKS.md](BENCHMARKS.md) and nothing else.

- Session lookup, measured at the storage layer on an Apple M4 Max with `BenchmarkSessionLookup`: one joined query took 30 us, against 58 to 67 us for the earlier two-query path.
- SCALE.md says the load test is reproducible with `scripts/loadtest.sh`.
- HTTP throughput is intentionally not published. SCALE.md explains that the server, load generator and database shared one busy laptop, so request rates varied too much to print a number. Run the script on a quiet machine and use your own result.
- BENCHMARKS.md describes a curated benchmark list with a regression gate, default threshold 25 percent. The `bench` workflow runs it weekly and on manual dispatch, not on every pull request.
- There is no head-to-head benchmark against other libraries, so we make no "faster than" claim.

## In production

Levelrail, our self-hosted deployment platform, runs its sign-in on theauth-go.

- Levelrail imports `github.com/glincker/theauth-go/v2` in `internal/authengine/`, and its `go.mod` pins `v2.13.0` (checked 2026-12-03).

## Stability policy

The compatibility rules and the stable and experimental lists are in [STABILITY.md](./STABILITY.md). The README [Status](../README.md#status) table gives the same labels by feature area. Changes that affect behavior go in [CHANGELOG.md](../CHANGELOG.md) with upgrade notes.

## Scope and non-goals

- Experimental packages. Per the stability policy, these may change in a minor release: `storage/sqlite`, `clientauth`, `policy`, the agent identity and revocation APIs, `Doctor`, `Config.ProviderResolver` and the newer optional storage capabilities.
- Storage backends differ in which features they support. The table is in [docs/STORAGE.md](./STORAGE.md). The MySQL gate for newer features is still off in CI.
- No hosted service and no hosted login UI. It is a library you run yourself.

If a claim here does not hold when you run the command, please open an issue.
