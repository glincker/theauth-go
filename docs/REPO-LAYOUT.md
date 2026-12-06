# Repository layout

The module root is the public face of the library. Feature code belongs in
`internal/<feature>` packages and the root exposes what consumers use. Every
exported name in the root stays there for the life of v2
([stability policy](STABILITY.md#what-may-change-in-v2)).

## Rules

- A root file holds `(*TheAuth)` methods, aliases, re-exported values and
  adapters, because Go methods must live in the receiver's package. New feature
  logic goes in `internal/<feature>`.
- A type defined at the root stays defined at the root. An existing alias keeps
  its internal target.
- Internal packages do not import the root. The root passes narrow interfaces in,
  such as `apitokens.Host`, through an unexported adapter type. The exception is
  [`internal/theauthtest`](../internal/theauthtest/theauthtest.go), a test helper.
- Names that adapters or callers use stay at the root as type aliases or
  re-exported values, so `errors.Is` and type assertions keep working.
- Black-box tests live in `integration/`. White-box tests live with the code they
  test. Test-only access to unexported root behavior goes through
  `internal/testhooks`, registered in `theauth.go`, so no public API is added.
- Moving root logic into `internal/` is its own change, never part of an
  unrelated one.

## Root budget

The target is at most 20 Go files in the root, tests included, and 9 other files.
The ceilings in [`.github/ci/root-budget.env`](../.github/ci/root-budget.env) match the
current counts (18 and 9) and only go down, in the commit that removes files. The one
exception is `context7.json`, which Context7 reads from the root only. The `lint`
job in [`ci.yml`](../.github/workflows/ci.yml) runs
[`root-budget.sh`](../scripts/ci/root-budget.sh), which counts tracked files:

```bash
git ls-files | grep -v / | grep -c '\.go$'
git ls-files | grep -v / | grep -vc '\.go$'
```

Add to the file that already covers the theme and do not add a root file.

## Target Go files

| Target file | What it holds |
| --- | --- |
| `doc.go`, `theauth.go`, `wiring.go` | Package docs, `TheAuth`, construction |
| `config.go` | Configuration, including lifecycle settings |
| `lifecycle.go` | Lifecycle, including storage and passkey lifecycle |
| `models.go` | Model aliases, including device attestation and provider tokens |
| `errors.go` | Errors and the error responder |
| `storage.go` | `Storage` and the optional capability interfaces |
| `handlers.go`, `mounts.go`, `middleware.go` | HTTP surface, including the AuthZEN mount |
| `sessions.go` | Sessions, including persistent sessions |
| `account.go` | Email change, data export, connected apps, sign-in notices, captcha |
| `enterprise.go` | RBAC and organizations facade, SSO domains, shared signals |
| `apitokens.go` | API tokens, token vault, tool approvals, agent policy, admission, GitHub Actions |
| `observability.go`, `forwarders.go` | Observability and thin method forwarders |
| `example_test.go` | All root `Example` functions |

Public package directories cannot move within v2, because each one is an import
path.

## Move map (history)

The v2.6.0 restructure and the later root cleanup moved these files. Some of the new homes
have changed since.

| Old root files | New home |
| --- | --- |
| 30 black-box `*_test.go` files, `testdata/` | `integration/` (package `integration`) |
| `export_test.go`, `apitoken_export_test.go` | `integration/internal/testutil` over `internal/testhooks` |
| `models_test.go` | `internal/models` |
| `apitoken_*.go`, `device*.go`, `agent_identity.go`, `principal_resolve.go` | `internal/apitokens` (service, device grant, routes, middleware, principal); `RegisterAgent` in `internal/agent`; root facade `apitokens.go` |
| `revocation.go` | `internal/revocation` (bus, target, watcher); root facade `revocation.go` |
| `doctor.go`, `doctor_checks.go`, `doctor_handler.go`, `doctor_internal_test.go` | `internal/doctor` (pure checks over `Input`); root facade `doctor.go` gathers the input |
| `import.go` | `internal/importer`; root facade `import.go` |
| `bootstrap.go`, `hardening.go` | `internal/bootstrap`; config pieces in `config.go`; methods in `forwarders.go` |
| `middleware_ratelimit.go`, `http_security.go` | `internal/ratelimit`, `internal/httpsec`; wrappers merged into `middleware.go` |
| `authevents.go`, `observability.go` redaction | `internal/authevents`, `internal/audit/redact.go` |
| RBAC catalog in `enterprise.go` | `internal/rbac/catalog.go` |
| `errors_hardening.go`, `storage_hardening.go` | merged into `errors.go`, `storage_caps.go` |
| `domains.go` | merged into `models.go` |
| `as.go` | `config.go` |
| `handlers_sessions.go`, `service_sessions.go` | `sessions.go` |
| `handlers_admin.go`, `handlers_domains.go` | `mounts.go` |
| `storage_sessions.go`, `storage_unsupported.go` | `storage.go` (capability interfaces); stub types in `internal/storagestub` |
| `config_as.go`, `config_oauth.go`, `config_security.go` | `config.go` |
| `storage_caps*.go`, `import.go` | `storage.go` |
| `testhooks.go` | `theauth.go` |
| `services.go` | `forwarders.go` |
| `revocation.go` | `apitokens.go` |
| `authevents.go`, `doctor.go` | `observability.go` |
| `storage_caps_unsupported.go` | `internal/storagestub` |
| `sqlc.yaml` | `storage/postgres/sqlc.yaml` |
| `lifecycle_config.go` | `config.go` |
| `storage_lifecycle.go`, `passkey_lifecycle.go` | `lifecycle.go` |
| `device_attestation.go`, `provider_token.go` | `models.go` |
| `errorresponder.go` | `errors.go` |
| the five `*_storage.go` capability files | `storage.go` |
| `authzen_mount.go` | `mounts.go` |
| `token_vault.go`, `tool_approvals.go`, `agent_policy.go`, `admission.go`, `github_actions.go` | `apitokens.go` |
| `shared_signals.go` | `enterprise.go` |
| `persistent_intent.go`, `persistent_sessions_http.go` | `persistent_sessions.go` |
| `email_change_http.go`, `email_change_undo.go` | `email_change.go` |
| `data_export_sections.go`, `data_export_http.go` | `data_export.go` |
| `sso_domains_http.go` | `sso_domains.go` |
| `persistent_sessions.go` | logic in `internal/persist` (`web.go`); facade in `sessions.go` |
| `email_change.go` | logic in `internal/emailchange` (`service.go`); facade in `account.go` |
| `data_export.go` | assembly, audit merge and route in `internal/dataexport`; section types and facade in `account.go` |
| `connected_apps.go` | `internal/connectedapps`; facade in `account.go` |
| `signin_notices.go`, `signin_notices_internal_test.go` | `internal/signinnotice` (`service.go`, `service_test.go`); facade in `account.go` |
| `captcha.go` | `internal/captcha` (`guard.go`); facade in `account.go` |
| `sso_domains.go` | settings and routes in `internal/ssodomain` (`feature.go`); facade in `enterprise.go` |
| eight `example_*_test.go`, `integration/examples_test.go`, `integration/examples_mcp_agent_test.go` | `example_test.go` |
| `.goreleaser.yml`, `release-please-config.json`, `.release-please-manifest.json` | `.github/goreleaser.yml`, `.github/release-please/` |
| `GOVERNANCE.md`, `MAINTAINERS.md` | `.github/` |
| `.githooks/`, `benchgate/` | `scripts/githooks/`, `scripts/bench/` |
| `go.work`, `go.work.sum` | untracked, written by `scripts/work.sh` |
