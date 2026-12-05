# Docs

The Go library documentation lives at <https://docs.theauth.dev/go>.

Its source is in the [glincker/theauth](https://github.com/glincker/theauth) repository under `docs/go/`. To fix or add a page, open a pull request there, not here. The MkDocs site that used to be built from `docs-site/` has been retired.

Files kept in this directory are internal or repo-level references that code, tests or release tooling use: `AGENTS.md`, `BENCHMARKS.md`, `RELEASING.md`, `REPO-LAYOUT.md`, `STABILITY.md`, `SECURITY.md`, `SECURITY-DOCTOR.md` (read by `integration/doctor_test.go`), `positioning.md` and `release-notes-v2.6.0.md`.

Feature guides for the OAuth server, agents and shared state are kept here until they move to the docs site.

Running it:

- [dev-mode.md](dev-mode.md): `go run .../cmd/theauth-dev@latest` starts a seeded in-memory server and walks through an agent, a delegation, an allowed and a denied tool call, and a verified audit chain.
- [mcpresource-step-up.md](mcpresource-step-up.md): step-up (RFC 9470) and sender constrained tokens (DPoP RFC 9449, mTLS RFC 8705) on the Go resource server.
- [mcp-oauth-sqlite.md](mcp-oauth-sqlite.md): the OAuth 2.1 authorization server on SQLite for an MCP server, including mounting under a path prefix and revocation with `mcpresource`.
- [approvals.md](approvals.md): HTTP inbox to list, approve and deny agent tool approvals with four-eyes and audit.
- [storage-capabilities.md](storage-capabilities.md): which capability interfaces each backend (memory, SQLite, Postgres, MySQL) implements, with migration numbers.
- [pluggable-stores.md](pluggable-stores.md): shared rate limits, replay cache and document cache across replicas.

Sessions:

- [persistent-sessions.md](persistent-sessions.md): opt-in "keep me signed in" with rotating remember tokens, with a [migration guide](MIGRATING-TO-PERSISTENT-SESSIONS.md) for existing apps.
- [signin-notices.md](signin-notices.md): opt-in new device and security change notices with a "this was not me" link.
- [passkey-signals.md](passkey-signals.md): WebAuthn Signal API data and opt-in conditional create (automatic passkey upgrade).

Accounts:

- [email-change.md](email-change.md): opt-in self serve email change with verification of the new address and an undo link.
- [data-export.md](data-export.md): opt-in download of a user's data, without secrets or other people's data, and what it leaves out.

Single sign-on:

- [sso-domains.md](sso-domains.md): opt-in DNS ownership proof for SAML connection domains and home realm discovery.

Authorization decisions:

- [captcha.md](captcha.md): opt-in captcha check (Turnstile, hCaptcha, reCAPTCHA v3 or your own) on sign-up, sign-in, magic link and forgot password.
- [authzen.md](authzen.md): opt-in OpenID AuthZEN 1.0 decision point (evaluation, batch and metadata endpoints) over the policy engine or your own.

Authorization server:

- [connected-apps.md](connected-apps.md): opt-in listing and revocation of the OAuth clients a user authorized.
- [oauth-consent.md](oauth-consent.md), [session-auth-methods.md](session-auth-methods.md), [access-token-policy.md](access-token-policy.md), [rich-authorization-requests.md](rich-authorization-requests.md), [oauth-endpoint-limits.md](oauth-endpoint-limits.md), [mcp-metadata-paths.md](mcp-metadata-paths.md), [client-compat.md](client-compat.md), [oidc-provider.md](oidc-provider.md), [id-jag.md](id-jag.md), [device-authorization.md](device-authorization.md), [registration-tokens.md](registration-tokens.md), [device-tokens.md](device-tokens.md), [device-attestation.md](device-attestation.md), [mqtt-auth.md](mqtt-auth.md), [iot-device-client.md](iot-device-client.md), [token-vault.md](token-vault.md) and [admission.md](admission.md).

Agents and audit:

- [ai-assistants.md](ai-assistants.md).
- [agent-expiry.md](agent-expiry.md), [agent-policies.md](agent-policies.md) and [policy-shrink.md](policy-shrink.md).
- [shared-signals.md](shared-signals.md).
- [audit-query.md](audit-query.md) and [audit-provenance.md](audit-provenance.md) (input provenance, rotating pseudonyms).

Evaluating: [RFC-CONFORMANCE.md](RFC-CONFORMANCE.md), [COMPARISON.md](COMPARISON.md), [WHEN-NOT-TO-USE.md](WHEN-NOT-TO-USE.md), [PROOF.md](PROOF.md) and [THREAT-MODEL.md](THREAT-MODEL.md).

Other guides: [otp.md](otp.md), [enumeration-safe-passwordless.md](enumeration-safe-passwordless.md), [passkey-attestation.md](passkey-attestation.md), [hooks.md](hooks.md), [create-user.md](create-user.md), [provider-catalog.md](provider-catalog.md), [cli.md](cli.md) and [MIGRATING-FROM-KEYCLOAK.md](MIGRATING-FROM-KEYCLOAK.md).

## Development hooks

Tracked git hooks live in `scripts/githooks/`. Install them once per clone with `sh scripts/install-hooks.sh`.

| Hook | What it checks |
| --- | --- |
| `pre-commit` | gofmt on staged Go files, and no em or en dashes in added lines |
| `commit-msg` | no dashes in the subject, no AI attribution trailers |
| `pre-push` | `golangci-lint --new-from-rev=origin/main`, a `GOWORK=off` build and vet of every touched module, and `govulncheck` per touched module |

The `pre-push` hook mirrors CI so lint, nested module builds and dependency vulnerabilities fail on your machine first. Third-party module findings fail the push. Standard library findings only warn, because they follow your local Go version, so keep the toolchain current. Bypass in an emergency with `THEAUTH_SKIP_HOOKS=1 git push`.
