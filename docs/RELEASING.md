# Releasing theauth-go

This document describes the release process for maintainers. What a release
may change is in the [stability and versioning policy](STABILITY.md).

## Cadence

Minor releases are monthly and are cut from the open release branch once it is
merged. Patch releases ship when a fix needs one. Security fixes ship as soon as
they are ready. Release notes list experimental changes separately.

## Module path and sub-module tagging

The root module path is `github.com/glincker/theauth-go/v2` (one `go.mod` at the
repository root, no `v2` directory). Go requires the `/v2` suffix for major
version 2 and above, so tags `v2.0.0` to `v2.5.0` were never resolvable. The
first resolvable tag is `v2.6.0`.

The sub-modules `storage/sqlite`, `mcpresource`, `audit/sinks/otlp` keep
unversioned paths (major version 0 or 1 needs no suffix) and are tagged with a
directory prefix. Examples are never tagged. In the repository they require the
root through a `replace` to the repository root, so they build without any tag.
`go.work` is not tracked: `sh scripts/work.sh` writes one for editing several
modules at once.

`visitorsignal` and `adapters/{echo,fiber,gin}` have their own `go.mod` and no
tag yet. Their first tags are releases and need the owner's approval. A library
sub-module stays at `v0.x` while experimental and moves to `v1.0.0` when it
graduates ([graduation](STABILITY.md#graduation)).

### Retracting v2.0.0-alpha.1 to v2.5.0

These versions cannot be downloaded under the `/v2` path. The root
[`go.mod`](../go.mod) carries `retract [v2.0.0-alpha.1, v2.5.0]`. A retraction takes effect only once a higher version that
contains it is tagged, and retracted versions then drop out of
`go list -m -versions` unless `-retracted` is passed
([Go modules reference](https://go.dev/ref/mod#go-mod-file-retract), read
2026-12-05).

Tag in this order, from an up to date checkout of the default branch:

```bash
git fetch origin
git tag -l 'mcpresource/*' 'storage/*' 'audit/*'   # check the next number first

# 1. root module (signed, annotated)
git tag -s v2.6.0 -m "v2.6.0"
git push origin v2.6.0

# 2. wait for proxy.golang.org to serve it
GOWORK=off GOPROXY=https://proxy.golang.org go list -m github.com/glincker/theauth-go/v2@v2.6.0

# 3. per sub-module: replace the placeholder require, tidy, commit
for d in storage/sqlite audit/sinks/otlp; do
  (cd "$d" && GOWORK=off go mod edit -dropreplace=github.com/glincker/theauth-go/v2 \
     -require=github.com/glincker/theauth-go/v2@v2.6.0 && GOWORK=off go mod tidy)
done
git commit -am "chore: pin sub-modules to theauth-go v2.6.0"
# merge that commit through a PR, then tag the merged commit:

# 4. sub-module tags (mcpresource has no root dependency, tag it any time)
git tag -s storage/sqlite/v0.1.0 -m "storage/sqlite v0.1.0"
git tag -s audit/sinks/otlp/v0.1.0 -m "audit/sinks/otlp v0.1.0"
git tag -s mcpresource/v0.1.0 -m "mcpresource v0.1.0"
git push origin storage/sqlite/v0.1.0 audit/sinks/otlp/v0.1.0 mcpresource/v0.1.0
```

Use the next free version for each prefix if earlier tags exist. After
`mcpresource` is tagged, bump the root `go.mod` require of it from the
pseudo-version to the tag in the next root release.

`audit/sinks/otlp` has no `replace` directive today and builds with
`GOWORK=off` from the proxy. Keep the `replace` in examples.

### How consumers install

```bash
go get github.com/glincker/theauth-go/v2
go get github.com/glincker/theauth-go/storage/sqlite   # optional
go get github.com/glincker/theauth-go/mcpresource      # optional
```

Warning: anyone on the old path (including pseudo-versions of
`github.com/glincker/theauth-go`) must change their imports to the `/v2` path.
The old path stays frozen at v1.0.0. See https://docs.theauth.dev/go/migrations/to-v2-module-path.

## Automated release PRs (release-please)

`release-please` keeps one open PR that proposes the next version from the conventional commit titles on `main`.
It is a convenience on top of the flow below, not a replacement for it:

- It bumps [`.github/release-please/manifest.json`](../.github/release-please/manifest.json) and nothing else. `CHANGELOG.md` stays hand curated (`skip-changelog`),
  so add the dated `## [X.Y.Z]` section, with `### Upgrade notes` first, to the release PR branch before merging.
- Merging the release PR creates the `vX.Y.Z` tag and the GitHub release, and the tag push starts `release.yml`.
- The tag it creates is not a locally signed tag. If you want a signed or annotated tag from your own key, skip the
  release PR and use step 3 below. Both paths end in the same `release.yml` run.
- Do not use `!` or a `BREAKING CHANGE` footer. A major bump needs the module path to move to `/v3`, which is a
  deliberate migration. The nested modules (`mcpresource`, `storage/sqlite`, `audit/sinks/otlp`) are tagged by hand.

### Nested modules that carry a `replace`

`storage/sqlite` and the `adapters/*` modules require the root module. While a root release that contains the symbols they use is not tagged yet, each carries `replace github.com/glincker/theauth-go/v2 => ../..` so the module builds and `govulncheck` runs without a workspace, the way the examples do. Before tagging one of these modules:

1. Tag and publish the root module first, and wait for the proxy to serve it.
2. In the nested module, remove the `replace` line and set the `require` to the new root version.
3. Run `GOWORK=off go build ./... && GOWORK=off go test ./...` inside the module, then tag it.

If you skip step 2, consumers on an older root version cannot compile the module.

## Release checklist

Order matters because sub-modules can only pin the root after the proxy serves it.

- [ ] CHANGELOG.md has a dated `## [X.Y.Z]` section with `### Upgrade notes` first, and compare links at the bottom.
- [ ] `docs/release-notes-vX.Y.Z.md` matches the changelog.
- [ ] `GOWORK=off go build ./... && go test ./...` pass on the default branch.
- [ ] Tag the root module (`vX.Y.Z`) and push it; wait for the release workflow.
- [ ] `go list -m github.com/glincker/theauth-go/v2@vX.Y.Z` resolves through proxy.golang.org.
- [ ] Pin sub-modules to the root tag, merge that PR, then tag sub-modules on the merged commit.
- [ ] Verify cosign signatures and the provenance attestation (steps 5 and 6 below).
- [ ] Publish the release notes and announce.

## Signing status

Releases v2.10.0 to v2.13.0 have no signed assets, SBOM or provenance attestation, because the release workflow failed at the goreleaser step. The signing configuration has since been repaired and is rehearsed offline by the `release-check` workflow. No tag has been released with it yet, so check the assets of the next release (steps 5 and 6) before announcing it.

## Prerequisites

- Write access to `glincker/theauth-go` on GitHub
- `git` configured with GPG or SSH signing (annotated tags are signed by convention)
- `gh` CLI authenticated

## Step-by-step

### 1. Update CHANGELOG.md

Move all entries from the `## [Unreleased]` section into a new versioned
section following Keep-a-Changelog format:

```markdown
## [X.Y.Z] - YYYY-MM-DD

### Added
- ...

### Fixed
- ...
```

Leave the `## [Unreleased]` heading in place (empty) for the next cycle.

### 2. Open a PR for the changelog update

```bash
git checkout -b chore/release-vX.Y.Z
git add CHANGELOG.md
git commit -m "chore(release): prepare vX.Y.Z"
git push origin chore/release-vX.Y.Z
gh pr create --title "chore(release): prepare vX.Y.Z" --body "Moves Unreleased entries to vX.Y.Z section."
```

Merge the PR to main after review.

### 3. Tag the release

After the PR is merged, pull main and create an annotated tag:

```bash
git checkout main && git pull origin main
git tag -a vX.Y.Z -m "theauth-go vX.Y.Z"
git push origin vX.Y.Z
```

This tag push triggers `.github/workflows/release.yml` automatically.

### 4. What the workflow does

The release workflow runs goreleaser, which:

1. Runs `go mod tidy` and `go test ./...` as a gate. The release fails if
   either step fails.
2. Creates a source archive `theauth-go-vX.Y.Z.tar.gz`.
3. Generates a CycloneDX SBOM via `syft`: `theauth-go-vX.Y.Z.tar.gz.sbom.json`.
4. Signs all artifacts with `cosign` keyless signing (Sigstore OIDC via
   GitHub Actions identity). Produces one `.sigstore.json` bundle for each
   artifact. The `release-check` workflow exercises this step with a throwaway
   key on pull requests that touch the release config.
5. Creates a GitHub Release with all artifacts attached.
6. Generates a build provenance attestation (SLSA provenance format) via
   `actions/attest-build-provenance` for the source archive and SBOM.

### 5. Verify the release (smoke-test)

```bash
# Download assets from the release
gh release download vX.Y.Z --repo glincker/theauth-go --dir /tmp/release-check

# Verify the SBOM signature
cosign verify-blob \
  --certificate-identity "https://github.com/glincker/theauth-go/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --bundle /tmp/release-check/theauth-go-vX.Y.Z.tar.gz.sbom.json.sigstore.json \
  /tmp/release-check/theauth-go-vX.Y.Z.tar.gz.sbom.json

# Verify the source archive signature
cosign verify-blob \
  --certificate-identity "https://github.com/glincker/theauth-go/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --bundle /tmp/release-check/theauth-go-vX.Y.Z.tar.gz.sigstore.json \
  /tmp/release-check/theauth-go-vX.Y.Z.tar.gz
```

Both commands should print `Verified OK`.

### 6. Verify build provenance

The attestation is stored in the repository's GitHub attestations, not as a
release asset. It is produced by a regular workflow job, which corresponds to
SLSA Build Level 2, not Level 3. Use `gh attestation verify` to check it:

```bash
gh attestation verify /tmp/release-check/theauth-go-vX.Y.Z.tar.gz \
  --repo glincker/theauth-go
```

### 7. Post-release

- Announce in GitHub Discussions if the release has significant changes.
- Update https://docs.theauth.dev/go/migrations/migration-guide if there are any breaking changes.
- If a Slack webhook is configured (`SLACK_WEBHOOK_URL` repository secret),
  the workflow posts a notification automatically.

## Pre-release tags

Tags with `-alpha`, `-beta`, or `-rc` suffixes (e.g. `v2.4.0-rc.1`) are
published as pre-releases automatically (`prerelease: auto` in
[`.github/goreleaser.yml`](../.github/goreleaser.yml)). Follow the same tag procedure; GitHub marks the release
as a pre-release.

## Rollback

If a bad release is published:

1. Do not delete or move the tag. The module proxy may keep serving the version,
   and a changed tag no longer matches the recorded checksum.
2. Fix the issue and release a higher patch version.
3. Add a `retract vX.Y.Z // reason` line to `go.mod` in that release, so `go get`
   stops selecting the bad one
   ([Go modules reference](https://go.dev/ref/mod#go-mod-file-retract), read
   2026-12-05).
4. Edit the GitHub release notes to point at the fixed version.
