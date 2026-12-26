# Stability and versioning policy

This file is the policy for `github.com/glincker/theauth-go/v2` and the modules in this repository. It covers what may change, how deprecation works, what experimental means, how a feature graduates and how releases are numbered.

The stable surface below was copied from the docs site source, [`docs/go/reference/stability.mdx` in glincker/theauth at `1895c18e`](https://github.com/glincker/theauth/blob/1895c18e/docs/go/reference/stability.mdx) (read 2026-12-05). Where that page and this file differ, this file applies.

## Labels

| Label | Meaning |
| --- | --- |
| Stable | Covered by the compatibility rules below |
| Beta | Covered by the same rules, with known behavior or interoperability gaps |
| Experimental | May change in a minor release |

Anything not listed here as Stable or Beta is Experimental. The [README status table](../README.md#status) gives the same labels by feature area.

## One major version

v2 is the only major version. The module path in [`go.mod`](../go.mod) ends in `/v2` and stays that way. Layout, naming and style are not reasons for a v3.

A v3 is allowed only when all of these are true and written down in a decision record before any code:

1. A security fix cannot ship without breaking a stable signature.
2. An additive alternative plus a deprecation was tried, and the record says why it is not enough.
3. The project owner approves.

## What may change in v2

In stable and beta APIs, no exported identifier is removed, renamed or given an incompatible type. Changes are additions:

- new functions and new methods on concrete types such as `*TheAuth`
- new optional `Config` fields whose zero value keeps the old behavior
- new error values and error codes (do not switch over them exhaustively)
- new audit event actions; existing actions keep their name and target shape
- new `Stats` fields; existing counters keep their name and meaning
- bug fixes and performance work that keep documented behavior

Three more rules protect people who implement or embed these APIs:

- An exported interface that users implement gets no new methods. New storage operations go in a separate optional interface that the library detects with a type assertion. `TestStorageMethodSetFrozen` in [`integration/storage_caps_test.go`](../integration/storage_caps_test.go) holds the `Storage` method set fixed.
- A type defined in the root package is not turned into an alias of an internal type, and an existing alias is not pointed at a different internal package. Both change the type's identity.
- Postgres and MySQL migrations are append-only. A column rename ships as a new migration that adds the new column, with removal in a later release. The audit log is append-only: the audit methods in [`storage.go`](../storage.go) insert and query, and offer no update or delete.

No CI job compares the exported API with the last release yet. Until one exists in [`.github/workflows`](../.github/workflows), reviewers check this by hand.

## Deprecation

- The old symbol gets a `// Deprecated: use X.` doc comment.
- The replacement ships in the same release.
- The CHANGELOG lists both.
- A deprecated symbol is kept for the life of v2.

This replaces the earlier docs site wording, which announced deprecations one minor version before removal.

## Experimental APIs

- A new exported API is experimental, including one added to a stable package, unless the pull request records the owner's approval to ship it as stable.
- New experimental symbols carry an `Experimental:` doc comment, as `PersistentSessionsConfig` in [`sessions.go`](../sessions.go) does. Some older ones are listed only in this file.
- An experimental API may change in a minor release. The CHANGELOG entry says "Changed (experimental)". Where it is cheap, the old name stays as a deprecated alias, which is then kept like any deprecated symbol.

## Graduation

Features graduate one at a time. All of these are required, followed by the owner's approval:

1. The API has not changed for at least two minor releases.
2. Every exported function has tests, and every parser of untrusted input (tokens, headers, JSON from the network) has a fuzz target.
3. Where an RFC or other specification applies, named tests cover its test vectors and its MUST rules. A test file that only mentions an RFC number does not count.
4. Where a second implementation exists, a CI job tests against it, as [`keycloak-interop.yml`](../.github/workflows/keycloak-interop.yml) and [`oidf-conformance.yml`](../.github/workflows/oidf-conformance.yml) do.
5. There is a runnable example with a test, and a documentation page.
6. Someone other than the author has done a security review of the whole package, not only the latest diff.

Graduating moves the entry in this file to Stable or Beta. A label does not move up without this.

## Stable surface

### Packages

| Package (under `github.com/glincker/theauth-go`) | Note |
| --- | --- |
| `/v2` | Root package, minus the experimental symbols below |
| `/v2/crypto`, `/v2/email`, `/v2/admin` | |
| `/v2/provider` and `/v2/provider/{apple,bitbucket,discord,facebook,github,gitlab,google,linkedin,microsoft,slack,twitch,x}` | |
| `/v2/provider/oidc` | Listed on the docs site as an additive package |
| `/v2/storage`, `/v2/storage/memory` | |
| `/v2/storage/postgres` | Beta until it graduates |
| `/v2/storage/mysql` | Beta, per the README status table |
| `/v2/audit/sinks/splunkhec`, `/v2/audit/sinks/webhook` | |

SAML SSO, SCIM, organizations and RBAC are Beta: the API is listed stable and there is no published identity provider interop matrix.

### Root package symbols

- Core types: `TheAuth`, `Config`, `Storage`, `Provider`, `ProviderToken`, `ProviderUser`, `User`, `Session`, `MagicLink`, `PasswordResetToken`, `OAuthAccount`, `WebAuthnCredential`, `TOTPSecret`, `RecoveryCode`, `SAMLConnection`, `SAMLIdentity`, `SAMLAttributeMap`, `SCIMToken`, `Organization`, `OrganizationMember`, `Group`, `SCIMUserFilter`, `SCIMGroupFilter`, `EnrollTOTPResult`, `SigninStep`, `TheAuthError`, `ULID`, `Role`, `Permission`, `UserRole`, `AuditEvent`, `TargetRef`, `AuditQuery`, `AuditMetadata`, `Stats`.
- Config types: `WebAuthnConfig`, `TOTPConfig`, `OrganizationsConfig`, `SAMLConfig`, `SCIMConfig`, `RBACConfig`, `RoleSeed`, `AuditConfig`, `AdminConfig`.
- Lifecycle: `New`, `NewError`, and `Start`, `Close`, `Mount`, `Stats`, `Handler` on `*TheAuth`; `Config.PathPrefix`.
- Sign-in flows: the passkey, TOTP, recovery code and pending 2FA methods, and the flows reachable through the routes that `Mount` registers.
- RBAC, audit and middleware methods, with their permission constants, error values, error codes and context helpers.
- Storage capability interfaces that `Storage` is composed of (`UserStorage` through `AuditStorage`), `Config.CoreStorage` and `ErrStorageMissingCapability`.
- The v2.0 authorization server, agent, delegation and account types, methods, errors, permissions and routes listed on the docs site page above, subject to the experimental list below.
- Auth hardening, agent accountability and audit chain additions listed on that page, subject to the experimental list below.
- API tokens: `Config.APITokens`, `APITokensConfig`, `DeviceConfig`, `APIToken`, `DeviceCode`, `Principal`, `RequireAbility` and the `/auth/tokens` and `/auth/device/*` routes. The API token and device flow storage interfaces behind them stay experimental until a graduation pass (below).

## Experimental surface

### Packages

| Package (under `github.com/glincker/theauth-go`) | Note |
| --- | --- |
| `/storage/sqlite` | Separate module |
| `/mcpresource` | Separate module, experimental until `v1.0.0` |
| `/audit/sinks/otlp` | Separate module, experimental until `v1.0.0` |
| `/v2/clientauth`, `/v2/policy` | |
| `/v2/tokenvault`, `/v2/approvals`, `/v2/agentpolicy`, `/v2/otp` | |
| `/v2/audit/checkpoint` | |
| `/v2/signals`, `/v2/kv`, `/v2/iot/...` | Including their subpackages |
| `/visitorsignal` | Separate module |
| `/adapters/{echo,fiber,gin}` | Separate modules |
| `/v2/authzen`, `/v2/openapi`, `/v2/provider/generic`, `/v2/storagetest`, subpackages of `/v2/policy` | Not listed as stable anywhere |
| `/v2/cmd/...`, `/v2/storage/postgres/sqlc`, `/v2/conformance/...` | Tools and generated code, not a library API |

`examples/` and `internal/` are not public API.

### Root package symbols and features

- Agent identity and revocation: `MintAgentToken`, `RegisterAgent`, `APIToken.Kind`, `APIToken.AgentName`, `APIToken.DelegatedBy`, `Principal.ActorChain`, `RevocationBus` and the revocation watcher helpers.
- `Doctor`, `cmd/theauth-doctor` and the doctor finding IDs.
- `Config.ProviderResolver`, `InvalidateProvider`, `ListProviders`.
- Optional storage capabilities: `SessionManagementStorage`, `SessionLinkStorage`, `DeviceCodeLister`, `LoginThrottleCASStore`, `APITokenStorage`, `DeviceCodeStorage`, `TOTPReplayStorage`, `UserCountStorage`, and capability interfaces added since.
- Persistent sessions: `Config.PersistentSessions`, `PersistentSessionStorage` and related symbols.
- Social login redirect control: `OAuthConfig.RedirectURI`, `OAuthConfig.RedirectURIAllowedHosts`, `OAuthConfig.AllowInsecureRedirectURI`, `OAuthStart`, `OAuthCallback`, `OAuthStartResult`, `OAuthCallbackResult`.
- Authorization server extensions: OpenID Provider features, the OAuth device grant, DPoP, CIMD, PAR, JAR, CIBA, RAR and ID-JAG. This includes `CIMDConfig.AllowPrivateNetworks` and `CIMDConfig.DenyHost`.
- `SAMLConfig.AllowedRelayStates`, `SAMLConfig.DisableBrowserBinding` and `SAMLConfig.LoginRateLimitPerMinute`.
- `Config.RequireRecentAuthForFactorChanges` and `ClientCompat.AllowScopesOutsideRegistration`.
- `Config.ProviderResolverEmailTrust`, `Config.AllowLinkSessionCredentialChanges`, `ErrPasswordAlreadySet` and `DeviceAuthorizationConfig.AllowSelfRegisteredClients`.
- `Config.TrustAssertedEmails`, `SAMLConnection.AllowIDPInitiated`, `SAMLConnectionInput.AllowIDPInitiated`, `AgentStatusGuardStorage` and `UserEmailVerificationStorage`.
- Imports: `ImportAPIToken`, the legacy token and bcrypt options, `sqlite.NewTx` and the `Import*To` helpers.
- Root symbols added after v2.6.0 that are not in the stable list, for example email change, data export, sign-in notices, connected apps, captcha and SSO domains.

## Versions and releases

- Minor releases are monthly. Patch releases ship when a fix needs one. Security fixes ship as soon as they are ready.
- Only the latest v2 minor is promised security fixes ([security policy](../.github/SECURITY.md#supported-versions)).
- Experimental changes are listed separately in the release notes.
- `v2.0.0-alpha.1` to `v2.5.0` cannot be downloaded, because their `go.mod` lacks the `/v2` suffix. The first usable v2 tag is `v2.6.0` ([RELEASING.md](RELEASING.md#module-path-and-sub-module-tagging)). [`go.mod`](../go.mod) retracts that range, which takes effect with the next tagged release.
- Library modules in subdirectories have their own version numbers and tags. While experimental they stay at `v0.x`, and one that graduates moves to `v1.0.0`. From v1 on they follow the no new major rule too. `mcpresource` and `audit/sinks/otlp` are experimental until their `v1.0.0`.

Release steps are in [RELEASING.md](RELEASING.md).
