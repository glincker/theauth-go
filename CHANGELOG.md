# Changelog

All notable changes to theauth-go are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/) from v1.0 forward.

## [Unreleased]

### Changed

- `storage/sqlite` requires the tagged `v2.15.1` root module and `mcpresource/v0.3.0`, with no `replace` directive. The root module requires `mcpresource/v0.3.0`.
- `audit/sinks/otlp`, `examples/echo-app` and `examples/gin-app` require `golang.org/x/net` v0.64.0, which fixes [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051).

## [2.15.1] - 2026-12-26

Security hardening release. The [release notes](https://github.com/glincker/theauth-go/releases/tag/v2.15.1) group these by area. The v2 Go API changes are additions only.

### Changed behavior (read before upgrading)

- MySQL: run migration `0053_exact_identity_collation`. Email, provider user id and SPIFFE id columns now compare byte for byte. It needs MySQL 8.0.17 or later, lowercases any stored `users.email` with upper case letters, and copies each altered table while blocking writes. Read [the 0053 notes](docs/STORAGE.md#upgrading-mysql-to-migration-0053) and run the duplicate pre-check first.
- Without a `ConsentHandler`, anonymously registered and CIMD clients get `access_denied`. Set a `ConsentHandler`, or `AllowUnconsentedClients` if every user may safely grant any client.
- CIBA requests enforce the client's registered scope list with no opt-out, and the client must have the CIBA grant type.
- A `client_id` sent on the jwt-bearer grant is authenticated, so a confidential client must also send its secret or assertion.
- Access tokens with a different issuer are rejected.
- When a mailbox is first proven (magic link, password reset or verified OAuth sign-in) from a browser without that account's session, an unverified account loses its password, passkeys, TOTP, linked providers, API tokens and sessions. `KeepCredentialsOnEmailVerification` opts out. A magic link that would remove credentials shows a confirm page first, if your store implements `MagicLinkPeekStorage` (Postgres, MySQL and memory do; `storage/sqlite` v0.3.0 does not).
- Users with TOTP get a `pending_2fa` session after OAuth sign-in, and the redirect carries `step=totp_required`. `SkipTOTPForFederatedSignin` opts out.
- SP-initiated SAML login is tied to the browser that started it with a `__Host-` cookie, so it needs HTTPS. If you start logins with `BeginSAMLLogin`, set `SAMLConfig.DisableBrowserBinding`.
- SAML sign-in to an existing account with a verified email needs the organization to hold a verified SSO domain claim (`Config.SSODomains`). `Config.TrustAssertedEmails` opts out. SCIM follows the same rule for adopting an account by email, changing a sign-in email and disabling a whole account.
- Merging accounts needs a recently authenticated session for both (`secondarySessionToken`).
- OTP adds a lockout counted across codes (`MaxTotalAttempts`, `AttemptWindow`).
- Approval hashes cover every argument key. Reopen pending approvals whose arguments use `approvalId`, `inputProvenance` or a key starting with `theauth`.
- When the caller IP is unknown or unparseable, IP conditions no longer let an allow statement match. Deny and escalate statements still apply.
- Offline device evaluation denies a permission with `allowedArgPatterns` when no arguments are passed. Pass an empty map, or use `DecideOfflineWith`.
- MQTT: with Mosquitto the username must equal the device id. A client id that collides with another device's id is refused. With `AllowAnyClientID`, the EMQX `/authz` route needs the `device_id` attribute.
- `RotateSession` keeps the `CredentialID` of a credential-bound session, and a rotated credential-bound or session link session expires no later than the old one. Rotating an expired one returns `ErrSessionExpired`.
- Linking, unlinking and merging identities refuse an expired session with `ErrStepUpRequired`.
- `POST /account/identities/password` only adds a first password, and needs a recent sign-in: an account that has one gets `409 identity.password_already_set` (`ErrPasswordAlreadySet`, use `/auth/password/change`), and an older session gets `403`.
- A provider returned by `Config.ProviderResolver` is not trusted for email unless `Config.ProviderResolverEmailTrust` answers true for that provider and address. Without it the provider does not sign in to an existing account by email, its accounts are left unverified, and its addresses do not satisfy the `allowed_domains` or `invite` signup policy. When the function is set and answers false, no new account is created either. When it is not set, a startup warning is logged. `OnOAuthConflict` is still called on an email match.
  - An invited or imported user cannot make their first sign-in through such a provider.
  - A magic link for an account such a provider created verifies the address and removes the provider link and existing sessions. Later sign-ins through that provider are refused.
- A social or OIDC sign-in that would create an account without an email address is refused with `the provider returned no email address`.
- The OAuth device grant answers `unauthorized_client` to anonymously registered and CIMD clients, including for device codes issued before the upgrade. `DeviceAuthorizationConfig.AllowSelfRegisteredClients` allows them. `ConsentMaxGrantTTL` now caps device grants too.
- `POST /auth/device/approve` accepts `approve`, `deny` or `info` as `action`, and an empty or missing action still approves. Anything else is a `400`.
- A session bound to a `CredentialID`, or from a session link and not stepped up since, gets `403 auth.interactive_session_required` when creating an API token, approving an API token device login, adding or removing TOTP, recovery codes or passkeys, calling `POST /account/agents` and `POST /account/delegations`, using any `/account/identities` mutation or its OAuth callback, writing SAML connections or SCIM tokens, using any admin API write (users, sessions, roles, SSO domains, agents, delegations, registration and device join tokens, revocations included), creating an organization, adding or removing a member, requesting an email change or cancelling its undo, or deleting the account. The Go methods `LinkOAuthProviderBySession` and `UnlinkOAuthProvider` return `ErrStepUpRequired`, and `RequestEmailChange` and `CancelEmailChangeUndo` return `CodeReauthRequired`, for the same sessions. Unlike a session link, a credential-bound session stays refused after a step-up. It cannot approve an OAuth device code (`403 login_required`), and `/oauth/authorize` asks it to sign in (`login_required` with `prompt=none`). A login page reached with `reauth=1` must make the user sign in again. `Config.AllowLinkSessionCredentialChanges` restores the previous behavior.
- Client registration refuses `logo_uri`, `policy_uri` and `tos_uri` values that are not `http` or `https` URLs, and `ConsentHandler` receives an empty string for any stored one.
- Per IP limits and login backoff count an IPv6 `/64` as one client (`THEAUTH_IPV6_KEY_BITS`, default 64, 128 for the full address). Existing IPv6 counters start again on upgrade.
- The admin invite and `ImportUser` store the normalized address and refuse values that are not an email address, so some rows accepted before now fail to import. `ImportUser` applies `Config.EmailNFKC` and `ImportUserTo` does not. Stored addresses are not rewritten. SCIM PATCH trims `userName`.
- `GrantDelegation` and the delegation routes refuse an `expiresAt` that is not in the future, including the zero time. Omit the field for no expiry.
- A startup warning is logged when SAML is on without `Config.SSODomains.RequireVerified`.
- The `single-binary-sqlite` approval page shows the requesting device and abilities before Approve.
- SCIM answers `403` to a profile change (name or external id) for a user shared between organizations.
- SAML login and the ACS each have their own per IP limit (`SAMLConfig.LoginRateLimitPerMinute`, default 120 for each). Neither they nor the metadata route use `Config.RateLimitPerIP`.
- A full in-memory SAML request tracker evicts an older pending request and accepts the new one.
- RSA keys outside 2048 to `THEAUTH_RSA_MAX_BITS` (default 8192) are refused for passkeys, SPIFFE certificate chains and SAML IdP certificates. A SAML connection with an unreadable certificate can no longer be saved. Existing SAML IdP certificates, passkeys, DPoP keys and client keys outside that range stop working on upgrade.
- The JWKS of a client or of a trusted JWT issuer may hold at most 20 keys (`THEAUTH_JWKS_MAX_KEYS`). A larger set is refused as a whole.
- `/oauth/authorize` and PAR now return `invalid_scope` when a client asks for a scope it did not register. Before upgrading, check that each client's stored `scope` lists what it requests. Clients with no stored scope are unaffected, and the OIDC scopes `openid`, `profile` and `email` are exempt. `ClientCompat.AllowScopesOutsideRegistration` restores the previous behavior. Refresh tokens issued earlier keep their granted scope. A CIMD client takes its scope from its metadata document, so only the global opt-out applies to it, and a client that asks for more scope incrementally needs that scope registered first.
- A client registered with a scoped registration token and no `scope` field is stored with the token's scopes. Clients registered that way earlier have no stored scope and stay unrestricted, so review them.
- A disabled user gets no new tokens from the authorization code, refresh, device, CIBA or jwt-bearer grants, and the user's API tokens, including one from a pending device login, stop working.
- Agents owned by a disabled user get no tokens from any grant, and tokens naming them, as subject or actor, introspect as inactive. Organization-owned agents are not affected.
- With `Config.ConnectedApps`, `DisableUser` also revokes every connected app, so users consent again after `EnableUser`. Without it, OAuth refresh tokens work again after `EnableUser`.
- ID-JAG issuance to an agent client requires a live agent and passes its mint policy and rate limit.
- A session from a session link no longer counts as recent authentication, so it needs a step-up where one is required.
- ID-JAG issuance refuses a delegated subject token (one with `act` or `delegation_grant_id`) and a disabled or missing user.
- Clients in `DPoP.RequireDPoPForClients` must send a proof on the client credentials and jwt-bearer grants, and receive DPoP-bound tokens there.

### Added

- `Config.RequireRecentAuthForFactorChanges` (experimental, off by default) requires recent authentication to enroll or disable TOTP, regenerate recovery codes, and register or delete a passkey.

### Fixed

- Sign-in: tighter checks on linking, moving and recovering accounts, and Apple ID token issuer, audience and expiry checks.
- OAuth: client, consent, scope, DPoP and token exchange rules are applied more consistently across grants.
- Offboarding: disable and SCIM deprovisioning end more of a user's access, including owned agents.
- Limits: key sizes, request sizes, pending SAML logins and caches are bounded. See [size limits](docs/oauth-endpoint-limits.md#size-limits).

## [2.15.0] - 2026-12-13

### Changed behavior (read before upgrading)

- SAML connections refuse IdP-initiated sign-in unless `AllowIDPInitiated` is set. Existing connections are off after the migration (SQLite 0048, Postgres 0051, MySQL 0052). If your users start from the identity provider's dashboard, enable it per connection. The connection update replaces the whole record, so send `allowIdpInitiated` on every update. Custom stores must persist the field before it can be enabled.
- An email asserted by a SAML IdP or a SCIM token is marked verified only when a connection of that organization holds a verified SSO domain claim on it (`Config.SSODomains`). A SCIM email change follows the same rule, and a custom store needs `UserEmailVerificationStorage` before SCIM can move a verified account to an unproven address. Existing accounts are not rewritten.
- While `Config.SAML` or `Config.SCIM` is set, social sign-in no longer links by email into an account whose address was never verified. A magic link verifies it. `Config.TrustAssertedEmails` restores the previous behavior for this and the item above.
- SCIM deprovisioning blocks sign-in without `Config.AccountState`, using the same disable as `DisableUser`; `EnableUser` lifts it, and provisioning the user again does not. SCIM also turns on the other account state checks, so an email change undo forces a password reset. A store without `AccountStateStorage` now gets an error response when the last organization deprovisions a user.
- SCIM deprovisioning refuses to remove the last owner of an organization (409), and removes the user from that organization's SCIM groups.
- `MintAgentToken` and agent tokens with an `AgentID` require a registered, active, unexpired agent that the user owns or whose organization the user belongs to. The token expires no later than the agent.
- Token exchange rechecks the subject user and the subject token's delegation grant. A grant with an organization works only while that organization owns the agent and the user is a member. `JWTBearerConfig.MaxActorChainDepth` can lower the exchange chain depth but no longer raise it above `AgentConfig.MaxChainDepth`.
- A revoked agent cannot be suspended or resumed. Custom stores need `AgentStatusGuardStorage` to resume a suspended agent.
- MySQL: run migration 0051. It revokes duplicate live delegation grants, keeping the newest.

### Added

- `theauth-go init` takes `--storage sqlite` and `--framework stdlib|chi|gin|echo|fiber`. Every scaffold guards `GET /me`, and the printed `go get` line pins versions that build together.
- `skills/theauth-go/SKILL.md`, a copy of `llms.txt` for agent tools, and `context7.json`.

### Fixed

- The MySQL `.env.example` quotes the DSN, so a shell can load the file.

### Changed

- Repository layout: root files are merged and account features moved into `internal/`; the exported API is unchanged. Examples are consolidated and the single provider OAuth examples are removed. Git hooks moved to `scripts/githooks/`, so rerun `sh scripts/install-hooks.sh` in existing clones.
- The stability and versioning policy lives in `docs/STABILITY.md`, and `docs/RFC-CONFORMANCE.md` maps RFCs to tests.

## [2.14.1] - 2026-12-06

Fixes [GHSA-9gjw-wfgx-whh3](https://github.com/glincker/theauth-go/security/advisories/GHSA-9gjw-wfgx-whh3) (high): organization admin actions were not scoped to the organization or the caller's rights. Affects v2.6.0 to v2.14.0.

### Changed behavior (read before upgrading)

- Permission checks (`HasPermission`, `RequirePermission`) now require the user to be a member of the organization. Add the member before granting a role, or the check returns false. super_admins are exempt.
- `UpdateSAMLConnection` returns `ErrNotFound` when the organization in the input differs from the stored one. Custom stores that implement `SAMLConnectionOrgStorage` or `SCIMTokenOrgStorage` get the scoped update and revoke.
- `RemoveOrganizationMember` also revokes the member's organization roles and clears their active organization on sessions.
- Introspection reports a token inactive when the subject user no longer exists. Custom stores must return a zero account state, not `ErrNotFound`, for a user without a state row.
- The admin API applies the caller's own permissions as a ceiling to invites, role changes, removals and forced password resets. Owners and super_admins are exempt. Only a super_admin can change or remove a super_admin.
- Admin API callers can revoke a role, delete it or remove its permissions only when they hold every permission involved.

## [2.14.0] - 2026-12-05

### Dependencies

- `crewjam/saml` 0.6.3, `go-webauthn/webauthn` 0.17.4, `golang-jwt/jwt` 5.4.0, `fxamacker/cbor` 2.10.0, `golang.org/x/crypto` 0.59.0 and other minor and patch updates. `golang-jwt` 5.4.0 rejects tokens with line breaks in a segment, treats `exp` 0 as expired and rejects an `aud` of the wrong type.
- SAML responses are matched against the request id they carry before the one time replay check, as `crewjam/saml` 0.6 requires.

### Breaking changes

- **Attaching an existing account over HTTP is refused by default.** `POST {PathPrefix}/orgs/{id}/members` and the admin invite route answer `403` for an existing account that is not already a member unless the new `OrganizationsConfig.AuthorizeMemberAttach` hook approves it (the admin route also allows `super_admin`). Go calls such as `AddOrganizationMember` are not gated. Inviting a current member no longer resets their membership role.
- Only an owner can grant or remove the owner role over HTTP.
- SAML sign-in links an existing account by email only when that account is a member of the connection's organization and of no other. Add existing users as members when you connect a new organization. A linked SAML identity requires current membership.
- SCIM answers `403` to an email change for a user shared between organizations, and `409` to a request for an account it does not manage.
- SAML AuthnRequests are signed. An identity provider that verifies signatures needs the current service provider certificate.
- Pushed authorization requests authenticate the client, `/oauth/authorize` needs `client_id` beside `request_uri`, and oversized pushes answer `413`.
- Passkey registration sends the user's existing credential ids as `excludeCredentials`.
- `toolguard.HashApprovalAction` returns an error for text that is not valid UTF-8, and callers must not treat an error as a match. Digests of valid text are unchanged. A pending approval bound to other text has to be requested again.

### Security

Upgrade is recommended. Details follow in a separate notice.

- Tightened which accounts organization SAML and SCIM can act on.
- Tightened organization member, owner role, admin role and admin session routes to the organization in the path.
- The pushed authorization request endpoint authenticates the client the way the token endpoint does.
- Approval hashing requires valid UTF-8.
- Tightened re-authentication on `/oauth/authorize` (`prompt=login`, `max_age`) and replay protection for JWT assertions.
- Creating an OAuth client clears authorization codes and refresh tokens already stored under its client id. Import clients before their grants. New contract test `storagetest.RunClientIDReuse`.
- The pushed authorization request endpoint applies the per IP rate limit ahead of reading the body.
- Stricter request checks and data minimisation for user data export, sign-in notices, connected apps, client metadata lookups and the AuthZEN decision point.
- Fixed a data race on concurrent first reads in the memory store.
- Hardened cache invalidation in `iot/mqttauth` and the authorization server.

### Added

- User data export, opt in through `Config.DataExport` (`DataExportConfig`: `RecentAuth`, `AuditLimit`, `RateLimitPerUser`, `Extra`, `Sections`): `ExportUserData` and `GET {PathPrefix}/me/export` (session only, recent authentication, 3 per user per hour by default, sent as an attachment with `Cache-Control: no-store`) return profile, identities, sessions, remembered and trusted devices, passkeys, TOTP state, API token metadata, organizations and roles, connected apps, known devices and sign-in reports, a pending email change, agents, delegations, audit events about the user and application data, without secrets, hashes, key material or other users' data. Sections the storage cannot list are `{"unavailable": true}`. New optional storage capabilities `SAMLIdentityListStorage`, `KnownDeviceListStorage` and `EmailChangeListStorage` (memory, SQLite, Postgres, MySQL, no migration, contract suite `storagetest.RunDataExport`) and the audit action `user.data_exported`. See [docs/data-export.md](docs/data-export.md).
- SSO domain ownership verification and home realm discovery, opt in through `Config.SSODomains` (`SSODomainsConfig`): SAML connections claim email domains with `AddSSODomain`, prove them with a DNS TXT record through `VerifySSODomain`, and list or release them with `ListSSODomains` and `RemoveSSODomain`. A domain has at most one verified holder, and a connection at most `MaxDomainsPerConnection` claims (default 50, `ErrSSODomainLimit`). `SSOConnectionForEmail` and `POST {PathPrefix}/sso/discover` route an address to the connection that proved its domain (unproven claims never route); `RequireVerified` refuses SAML sign-ins outside proven domains, checking both the asserted address and the address of an already linked account (`ErrSSODomainUnverified`); `RecheckSSODomains` removes verification after `GraceFailures` rechecks that find no matching record (failed lookups do not count), and verifying a held domain releases a holder whose record is gone. Admin routes under `/admin/v1/organizations/{orgID}/saml/connections/{connectionID}/domains`, audit events `sso.domain_added`, `sso.domain_verified`, `sso.domain_verification_failed`, `sso.domain_removed` and `sso.domain_unverified`, doctor id `sso_domains.unverified_routing` (high while `RequireVerified` is off), and the optional `SSODomainStorage` capability (memory, SQLite 0047, Postgres 0044, MySQL 0045, `storagetest.RunSSODomains`). See `docs/sso-domains.md`.
- Captcha check, opt in through `Config.Captcha` (`CaptchaConfig`, `CaptchaVerifier`, `CaptchaInput`) with built in `NewTurnstileVerifier`, `NewHCaptchaVerifier` and `NewRecaptchaVerifier`. Password sign-up, sign-in, magic link request and forgot password answer `400` `captcha_required` or `captcha_failed` without a good token (header `X-Captcha-Token` or body `captchaToken`), audit `captcha.failed`, refuse when the provider cannot be reached unless `FailOpen` (a provider 429 is always a rejection, and every bypass is logged at error level), and the doctor reports `captcha.fail_open` and `captcha.no_hostname`. See `docs/captcha.md`.
- AuthZEN decision point hardening: `MountConfig.EntryBudgetPerCaller` (default `DefaultEntryBudgetPerCaller`, 6000 evaluation entries per caller, keyed by kind, client id and id (kind and owner id only for API token callers, so minting tokens buys no budget), per minute, per process), `Config.MaxMembers` (default `DefaultMaxMembers`, 64 members of `context` and of each `properties` object) and the doctor finding `authzen.no_authorize` (`TheAuth.RecordAuthZENNoAuthorize`). A batch maps shared objects once and `StoredPolicies` loads once per distinct subject list.
- Passkey lifecycle for the WebAuthn Signal API and conditional create. Opt in `WebAuthnConfig.SignalUnknownCredentials`: a passkey login with a credential id the server does not store answers the same `401` with `{"code":"passkey_unknown","rpId","credentialId"}` (`ErrPasskeyUnknown`). Leave it off when other deployments share the RP ID; the doctor reports `webauthn.unknown_signal_shared_rpid` when it is on and the RP ID is a parent of the `BaseURL` host. New `GET {PathPrefix}/webauthn/signals` and `PasskeySignals` return `PasskeySignals`; opt in `WebAuthnConfig.SignalsInResponses` returns it from passkey delete and rename. Opt in `WebAuthnConfig.AllowConditionalCreate` with `ConditionalCreateWindow` (default 5 minutes) accepts a registration without user presence only for a ceremony begun with `mediation` `conditional` shortly after a password sign-in in the same session, also through `BeginConditionalPasskeyRegistration` and `FinishConditionalPasskeyRegistration`; error codes `conditional_create_disabled` and `conditional_create_not_allowed`. No storage changes. See [docs/passkey-signals.md](docs/passkey-signals.md).
- Self serve email change, opt in through `Config.EmailChange` (`EmailChangeConfig`): `RequestEmailChange`, `ConfirmEmailChange` and `UndoEmailChange`, with `POST {PathPrefix}/email/change` and the `GET` and `POST` pairs `/email/change/confirm` and `/email/change/undo`. A request needs recent authentication and answers the same whether the new address is taken. The confirm link dies with the session that asked for it, and account recovery drops the pending change. Confirming ends every session, remembered and trusted device, magic link and reset token, and mails a previous address that was verified an undo link that works for 72 hours by default and reserves that address against new signups, SAML provisioning and `CreateUser`. Opt in `AllowUndoCancel` (default off) adds `CancelEmailChangeUndo` (otherwise `ErrEmailChangeUndoCancelDisabled`) and `POST {PathPrefix}/email/change/undo/cancel`, and every address whose undo link is cancelled is mailed. An undo restores the previous verified state and removes passkeys, TOTP, recovery codes, linked identities, API tokens and connected apps added since the request. SAML and SCIM managed users are refused by default. New optional storage capability `EmailChangeStorage` (SQLite 0046, Postgres 0043, MySQL 0044, contract suite `storagetest.RunEmailChange`), audit actions `user.email_change_requested`, `user.email_changed`, `user.email_change_undone`, `user.email_change_undo_blocked`, `user.email_change_undo_cancelled` and `user.email_change_delivery_failed`, the RISC `identifier-changed` event (`signals.EventIdentifierChanged`, `TransmitterConfig.ExtraEvents`, delivered only to streams that request it) and doctor findings `email_change.no_delivery` and `email_change.no_forced_reset`. See [docs/email-change.md](docs/email-change.md).
- Connected apps, opt in through `Config.ConnectedApps` (`ConnectedAppsConfig`): users list the OAuth clients of the authorization server that hold a live refresh token for them and revoke one, through `ListConnectedApps`, `RevokeConnectedApp` (`ErrConnectedAppNotFound`) or `GET` and `DELETE {PathPrefix}/account/connected-apps`. Revoking writes a watermark first, deletes pending codes, revokes refresh families and, with `AccessTokenRevocation`, denylists live access tokens; older codes, device and CIBA approvals, subject tokens and jwt-bearer assertions are refused afterwards and introspection reports the tokens inactive. Adds the `ConnectedAppStorage` capability (memory, SQLite migration 0044, Postgres 0041, MySQL 0042, table `oauth_grant_revocations`) with `storagetest.RunConnectedApps`, the audit action `oauth.connected_app.revoked`, error codes `connected_app_not_found`, `connected_apps_unavailable` and `session_required`, and doctor ids `connected_apps.no_consent_handler` and `connected_apps.access_tokens_expire`. `storage/sqlite` `SweepResult` gains `GrantRevocations`. See [docs/connected-apps.md](docs/connected-apps.md).
- AuthZEN decision point, opt in through the new `authzen` package: the OpenID Authorization API 1.0 Access Evaluation (`POST /access/v1/evaluation`), Access Evaluations (`POST /access/v1/evaluations`, with `execute_all`, `deny_on_first_deny` and `permit_on_first_permit`) and metadata (`GET /.well-known/authzen-configuration`) endpoints. Callers must authenticate (`APITokenAuth`, `AccessTokenAuth` or your own). Includes the `Decider` interface, `PolicyDecider` over the `policy` package, `Mount` for a theauth instance (audit event `authzen.evaluation`, which is decision class for `AuditConfig.FailClosed` under the new default prefix `authzen.`, and a per IP rate limit), `(*TheAuth).RecordAuthZENMount`, doctor id `authzen.no_rate_limit` and shared vectors in `conformance/authzen/`. The search APIs are not served. See [docs/authzen.md](docs/authzen.md).
- Sign-in and security notices, opt in through `Config.SigninNotices` (`SigninNoticesConfig`). A completed sign-in from a browser the user has not used, and password, TOTP and passkey changes, send a `SigninNotice` through `Notify` or the configured `EmailSender`. Sign-in notices carry a single use "this was not me" link: `GET {PathPrefix}/signin-notices/report` confirms, `POST` signs the user out everywhere, revokes trusted devices and calls `LifecycleHooks.OnReportedNotMe`; the revocations run again right after the link is spent so a request already in flight cannot leave a session behind. Opt in `ReportRevokesAPITokens` and `ReportRevokesConnectedApps` also revoke the user's API tokens and connected apps, reported in `SigninReport.APITokensRevoked` and `ConnectedAppsRevoked`. Request facts are only put in notices when the context positively identifies the user (signed in user, `AuditMetadata.ActorUserID` or a mailed reset token), `DeviceIDsPerCookie` is at most 10, and `Close` waits for sends that outlived `SendTimeout`, for at most `SigninNoticesConfig.CloseTimeout` (default 30 seconds). Includes `NotifySecurityEvent`, the `SigninNotice`, `SigninReport` and `SigninNoticeKind` types, the `KnownDeviceStorage` capability (memory, SQLite migration 0045, Postgres 0042, MySQL 0043) with `storagetest.RunKnownDevices`, `SweepResult.SigninReports` on SQLite, audit events `signin.notice_sent`, `signin.notice_failed` and `signin.reported_not_me`, error code `report_link_invalid` and doctor id `signin_notices.no_delivery`. See [docs/signin-notices.md](docs/signin-notices.md).
- Connected apps also provides `RevokeAllConnectedApps`, parallel metadata lookups (`MetadataLookupTimeout`, `MetadataConcurrency`), per route rate limits (`ListRateLimitPerIP`, `RevokeRateLimitPerUser`), a `MaxClientIDLength` limit (default 1024), the doctor id `connected_apps.no_clock_skew` and `ConnectedAppStorage.UserOAuthGrantEvidence`. jwt-bearer and ID-JAG tokens carry the stored client id, and with the feature on a jwt-bearer request needs a `client_id`.
- A local OpenID conformance run against an example provider and SAML interop tests against Keycloak, with their own workflows.
- Persistent sessions ("keep me signed in"), opt in through `Config.PersistentSessions` (`PersistentSessionsConfig`). A sign-in that asks for it gets a rotating remember cookie that `POST {PathPrefix}/session/refresh`, `RefreshSession` or `RefreshFromRequest` trades for a new session; a reused token ends the device. Includes `WithRemember`, `WithRememberMethod`, `RememberFromContext`, `SetRememberCookie`, the `Eligible`, `Limits`, `Check` and `OnReuse` hooks, `SetPersistentSessionLimits`, device management (`ListSessionFamilies`, `RenameSessionFamily`, `RevokeSessionFamily`, `RevokeOtherSessionFamilies`, `ForgetSessionFamily`, `RevokeSessionFamilyBySession` and the `/session-families` routes), the `PersistentSessionStorage` capability with `storagetest.RunPersistentSessions`, error codes `session_expired`, `remember_invalid`, `remember_expired`, `remember_reused`, `refresh_denied` and `refresh_unavailable`, and doctor ids `persistent.lifetime_long` and `persistent.idle_missing`. See [docs/persistent-sessions.md](docs/persistent-sessions.md).
- Verified attestation claims are stored on the device: `Device.AttestationClaims` (SQLite 0042, Postgres 0039, MySQL 0040), set at enrollment and read through `theauth.DeviceAttestationFacts` / `attest.FactsFromClaims` into the policy facts `SecurityLevel`, `BootState` and `AppIDs`. `device.Constraints.Attestation` (`device.NewAttestationConstraint`) and `device.Claims.Attestation` (the signed `att` claim) make offline bundles decide permissions that need a hardware attested device, with the same rules, refusal texts and code `attestation_required` as the TypeScript SDK (258 shared decision cases and 38 facts vectors generated from TypeScript). See `docs/device-attestation.md`.
- Apple App Attest assertions and receipts: `attest.VerifyAppleAssertion`, `attest.VerifyAppleReceipt` (with `AppleReceiptRoots`), the `attestedPublicKey` claim, `TheAuth.VerifyDeviceAppAssertion` and the optional `DeviceAppAttestStorage` capability (one conditional update per counter advance, implemented by memory, SQLite, Postgres and MySQL, 12 way race in `storagetest.RunDeviceIdentity`). Tested on real recordings (veehaitch/devicecheck-appattest and block/buzz, Apache License 2.0) and 75 vectors generated from the TypeScript verifiers.
- TPM 2.0 credential activation and TPM2_Certify: `attest.MakeCredential`, `attest.NewTPM2CertifyVerifier`, `attest.DeriveActivationSecret`, route `POST /oauth/devices/tpm-activation` and `Input.ActivationKey`. The credential blobs were accepted by TPM2_ActivateCredential on a software TPM (swtpm) for RSA and ECC endorsement keys, and are reproduced byte for byte from pinned randomness. Scripts in `docs-local/tpm2`.
- `theauth-go device attest android|apple|tpm|tpm-certify|apple-assertion|apple-receipt`, the Go twin of `theauth device attest`.
- `iot/fleet`: the Go twin of the TypeScript device conformance kit. A fleet of simulated devices (enroll, token, bundle, snapshot, offline, clock skew, rollback, suspend, revoke) against the real Go authorization server with a virtual clock; `go run ./iot/fleet/cmd/fleetbench 1000` runs 1000 devices (12,163 checks). See `docs/device-fleet-kit.md`.
- Certificate bound device tokens (RFC 8705): `TheAuth.IssueDeviceCertToken` mints a short lived access token with `cnf` `x5t#S256` for an active device, through the same token path as the device assertion grant (resource and scope checks, per device rate limit, `OnTokenIssued`, a `device.token_minted` audit row with `mtls_bound`). `spiffe.Bridge.IssueToken` exchanges a verified X.509-SVID for it, so only the matching certificate can use the token against `mcpresource`. A JWT-SVID returns `spiffe.ErrNoKeyBinding`. Tested end to end over real TLS. See `docs/spiffe-bridge.md`.
- MySQL migration 0039 adds the two tool approval indexes (admin list and overdue sweep) that SQLite 0041 and Postgres 0038 already had. On MySQL 8.4 with 500,000 approvals the admin list went from 168 ms to 0.56 ms and the sweep from 249 ms to 0.04 ms in `EXPLAIN ANALYZE`. The storage contract suite, including the 24 way approval double spend, passes on MySQL 8.4. See `docs/performance.md`.
- TinyGo support for `iot/device` is now checked, not assumed: `tinygo test ./iot/device` passes, the new `iot/device/internal/tinygocheck` smoke program builds for `pico`, `pca10056`, `feather-m4` (with the tag below) and `wasip1`, and runs under WASI. The build tag `theauth_noecdsa` removes every ECDSA path (Ed25519 only) and cuts about 90 kB of RAM and 270 kB of flash on RP2040 and nRF52840. Exact sizes and what does not fit are in `docs/iot-device-client.md`.
- Revocation snapshots over MQTT: `iot/mqttauth/revocationmqtt` has `Publisher` (retained, QoS 1, `Run` to refresh on a timer) and `Receiver` (`Receive` for the first verified snapshot, `Watch` with reconnect and rollback protection), on a small MQTT 3.1.1 client in the standard library. Every message is verified with `device.VerifyRevocations`, so the broker only carries it. Tested against an in-process broker and a real Mosquitto 2.1.2 with a password file and ACL. See `docs/mqtt-auth.md`.
- Device hardware attestation, a port of the TypeScript verifiers (`iot/attest`, standard library only, no new module dependency): `NewAndroidKeyVerifier` (Android Key Attestation with a bundled Google root list and `GoogleRevocationList`), `NewAppleAppAttestVerifier` (Apple App Attest with the bundled Apple root) and `NewTPM2QuoteVerifier` (TPM 2.0 quotes, RSASSA and ECDSA). Same option names, refusal texts and claims as TypeScript, nonce required, and every failure refuses. A shared vector file generated from the TypeScript code (131 cases over real Google, Apple and Compute Engine vTPM fixtures, including Google's invalid EC StrongBox chain and tampered copies) is replayed in the tests. Enrollment hook: `DeviceTokensConfig.Attestation` (`DeviceAttestationConfig{Required, Verify}`) checks `attestation_evidence` after the proof of possession and before the join token is spent, the challenge response gains `nonce` (the challenge `jti`) to bind into the evidence, refusals are `attestation_required` and `attestation_failed: <reason>` (`ErrDeviceAttestationRequired`, `ErrDeviceAttestationFailed`, `*DeviceAttestationError`), and verified claims go into the `device.enrolled` audit event. Evidence sent to a server with no `Attestation` config is refused. See `docs/device-attestation.md`.
- Path aware resource matching reaches the policy engine and the delegation subset check: `agentpolicy.Config.ResourceMatching` (`pathmatch.Path`, default unchanged) and `pathmatch.PermissionSubset`, `ResourceSubset`, `ResourcesOverlap`, `LegacyContains`, ports of the TypeScript `isPermissionSubset`, `isResourceSubset` and `resourcesOverlap`. Shared vectors generated from the TypeScript code (4900 resource pairs in four tables plus 34 permission cases) are replayed in both modes, and a test pins that a shorter exact prefix parent never covers a child. See `docs/agent-policies.md`.
- Replica wide device cache purge over more stores: `mysql.PurgeBroadcaster` (table `theauth_device_purge_events`, migration 0038, polled, purge everything after a failed poll) and `redispurge.Broadcaster` (`iot/mqttauth/redispurge`, PUBLISH and SUBSCRIBE over a stdlib RESP2 client with AUTH and TLS, purge everything after a reconnect). See `docs/mqtt-auth.md`.
- Quorum (two person) approvals for agent tool calls: `toolguard.WithApprovalQuorum` makes a request need N distinct approvers (1 to `MaxRequiredApprovals`, default 1, so nothing changes unless you ask). Approvers must differ from the requester (`Call.OpenedBy`), from the agent and from each other (`ErrRequesterCannotApprove`, `ErrDuplicateApprover`), one denial vetoes, expiry covers the whole quorum, and the argument bound hash and single spend are unchanged (`Spend` answers `approval_pending` until the last approver). Each approval writes its own `tool_approval.approved` audit row with the quorum progress and sends `approval.vote`; the webhook payload adds `requiredApprovals` and `approvalsReceived`. The approvals inbox answers `status: "pending"` with progress until the last approver and refuses the requester whatever `AllowSelfApproval` says. New optional `theauth.ToolApprovalQuorumStorage` (`VoteToolApproval`, two conditional statements with a primary key on (approval_id, approver)) on every built in store, `ToolApproval.RequiredApprovals` and `Approvers`, and migrations SQLite 0040, Postgres 0037, MySQL 0037 (additive). `ApproveToolApproval` refuses a quorum request. New `storagetest.RunToolApprovalQuorum`. See `docs/approvals.md`.

### Changed

- The minimum supported Go version is now 1.26 for the root module, `mcpresource` and CI. Go 1.25 is out of upstream support and current `golang.org/x/*` releases require 1.26.
- Faster hot paths with the same decisions, measured on one busy laptop (see `docs/performance.md` for method, noise and every number). Path matching (`pathmatch.MatchColon`, `MatchPath`) and the delegation subset check no longer allocate (colon match 70 to 24 ns, `PermissionSubset` 1.9 us to 0.46 us), `policy.Evaluator.Evaluate` allocates less, `agentpolicy.Engine.Decide` encodes its static policies once (25 to 19 allocations per call), and `toolguard.HashApprovalAction` writes the canonical JSON in one pass for plain argument values (2.1 us to 0.28 us, 52 to 2 allocations, same digest, the old path stays as the fallback and the reference). In `iot/mqttauth`, `MemoryStore` looks devices up through maps instead of sorting and scanning (about 1.1 ms to 150 ns at 10,000 devices), the decision and device cache is split into 16 read write locked shards and the counters no longer take a mutex per increment (parallel cache lookups 389 to 46 ns), topic matching and rule authorization allocate nothing on the common path (rule check 1.2 us to 0.17 us), and `SQLStore` reads a device and its certificate fingerprints in one round trip. Cache lifetimes and purge behavior are unchanged, and no security check was relaxed. New benchmarks cover `policy`, `pathmatch`, `agentpolicy`, `toolguard`, `mcpresource` (bearer, DPoP, revocation) and `iot/mqttauth`, and `toolguard` now replays the shared approval hash vectors in Go (`testdata/approval-hash-vectors.json`).
- Two indexes for the tool approval table, added after `EXPLAIN` showed scans: a partial index of undecided approvals for the overdue sweep and one on `created_at` for the admin list (migrations SQLite 0041, Postgres 0038; MySQL has no partial indexes and is unchanged). At 500,000 approvals the SQLite admin list went from 552 ms to 0.12 ms and the Postgres one from 56 ms to 0.04 ms, and the sweep from 1.7 ms and 3.3 ms to 0.04 ms.
- Two queries now state the condition of their partial index so the planner can use it: the SQLite refresh token family lookup used on authorization code replay (18.5 ms to 0.03 ms at 200,000 rows) and the `iot/mqttauth` subject lookup (317 us to 17 us at 10,000 devices). `storage/sqlite` gains `TestHotQueryPlans`, which fails when one of the hot lookups starts to scan.

### Fixed

- SAML AuthnRequests on the redirect binding are signed with RSA-SHA256, as the service provider metadata announces.
- Client ID Metadata Document clients can authorize on Postgres and MySQL (migration 0050). MySQL stores client ids up to 1024 characters, and its migrator holds one connection for the whole run.
- Pushed authorization requests follow RFC 9126 more closely: `request_uri` inside a push or a request object is refused, `require_pushed_authorization_requests` is honoured per client, and a signed out user returns from login to the same pushed request within `PARConfig.LoginResumeTTL` of the push (default 10 minutes). A client assertion may name the token endpoint, the issuer or the pushed request endpoint as audience. MySQL gains pushed request storage (migration 0047).
- `/oauth/authorize` accepts form posted requests, and a request object sent to a server without JAR answers `request_not_supported`.
- `prompt=login` is honoured and `max_age=0` can be satisfied by a new sign-in within `AuthorizationServerConfig.ReauthTTL` (default 10 minutes).
- The introspection cache holds only active answers, is bounded by `AuthorizationServerConfig.IntrospectionCacheMaxEntries` (default 10000, negative disables) and rechecks `exp` on every hit.
- Postgres `CreateUser` stores `external_id`, `given_name`, `family_name` and `display_name`, and user lookups return them. Existing rows stay empty until the directory sends them again.
- The device assertion grant refused a device whose clock ran even one second fast (`invalid_grant`) because `Config.ClockSkew` defaults to zero. It now tolerates 30 seconds when the skew is zero, like the TypeScript device module.
- `iot/device` rate limit refusal text now reads `Rate limit exceeded: used/max calls per hour` like the TypeScript evaluator (found by the shared attestation policy vectors).

### Upgrade notes

- New migrations in this release: SQLite `0044_oauth_grant_revocations`, `0045_signin_notices`, `0046_email_changes`, `0047_sso_domains`; Postgres `0041_oauth_grant_revocations`, `0042_signin_notices`, `0043_email_changes`, `0044_sso_domains`, `0050_unregistered_client_grants`; MySQL `0042_oauth_grant_revocations`, `0043_signin_notices`, `0044_email_changes`, `0045_sso_domains`, `0047_pushed_authorization_requests`, `0050_unregistered_client_grants`.
- Migration `0050` drops the client foreign keys on codes and refresh tokens. On MySQL it rewrites the `client_id` columns, which locks large token tables. On Postgres it builds an index on `oauth_refresh_tokens(client_id)` that blocks writes; on a large table run `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_oauth_refresh_tokens_client ON oauth_refresh_tokens(client_id);` ahead of the upgrade.
- Every new feature is opt in. Custom storage adapters implement the capability for each feature they enable and run the matching `storagetest` suite. See [docs/storage-capabilities.md](docs/storage-capabilities.md).
- Persistent sessions: nothing changes unless `Config.PersistentSessions` is set. To enable it, run the new migration for your store (SQLite `0043_session_families`, Postgres `0040_session_families`, MySQL `0041_session_families`), implement `PersistentSessionStorage` if you have your own adapter (`storagetest.RunPersistentSessions` checks it), and set a `Secret` of at least 32 bytes shared by all instances. On the client, handle a 401 with code `session_expired` by calling `POST {PathPrefix}/session/refresh` once, then retry the request once. New error codes: `session_expired`, `remember_invalid`, `remember_expired`, `remember_reused`, `refresh_denied`, `refresh_unavailable`. New doctor ids: `persistent.lifetime_long`, `persistent.idle_missing`. Guide: [docs/MIGRATING-TO-PERSISTENT-SESSIONS.md](docs/MIGRATING-TO-PERSISTENT-SESSIONS.md).

## [2.13.0] - 2026-10-31

No entries were written in this file for this release. See the [release notes](https://github.com/glincker/theauth-go/releases/tag/v2.13.0).

## [2.12.1] - 2026-10-31

No entries were written in this file for this release. See the [release notes](https://github.com/glincker/theauth-go/releases/tag/v2.12.1).

## [2.12.0] - 2026-10-18

No entries were written in this file for this release. See the [release notes](https://github.com/glincker/theauth-go/releases/tag/v2.12.0).

## [2.11.0] - 2026-10-17

### Added

- Required claim matchers for jwt-bearer trusted issuers: `TrustedJWTIssuer.RequiredClaims []ClaimMatcher` (`Equals`, `OneOf`, anchored `*` glob `Pattern`, or `Present`; exactly one per matcher, validated at `New` with `ErrInvalidClaimMatcher`) must all pass on the signature-verified assertion. Missing claims fail closed, values are not coerced, matching is case sensitive, and string arrays match on any element. A denial is `invalid_grant` with no claim data plus a `jwt_bearer.claims_denied` audit event naming the issuer, failed claim names and the agent. New `TrustedJWTIssuer.Audience`, and `GitHubActionsIssuer` for GitHub Actions OIDC (refuses to build without a repository or owner, since an unrestricted GitHub issuer lets any repository mint tokens). Also fixes `JWTBearerConfig` defaults (`AssertionMaxAge`, default algorithms) not reaching the server when omitted, and a data race in the in-memory JTI store. See `docs/github-actions-oidc.md` and `examples/github-actions-oidc`.
- `mcpresource.WithOpaqueTokens()`: the resource server middleware accepts opaque access tokens by introspecting any token that is not JWT shaped (needs `WithIntrospection`; without it opaque tokens are refused and `Diagnostics()` warns `opaque-no-introspection`). Same audience, expiry and scope behavior as JWTs, refresh tokens refused, DPoP through `cnf.jkt`, results cached by SHA-256 of the token (bounded, honors the AS max-age). Also corrects the `Diagnostics()` text and package docs about when introspection is used. See `docs/mcp-oauth-sqlite.md`.
- Sessions record how they authenticated: `Session.AuthMethods` (RFC 8176 values: `pwd`, `otp`, `hwk`, `mfa`, plus `email`, `fed` and `sso` for magic link, social OAuth and SAML) and `Session.AuthTime` are set at sign-in and appended, atomically, when a TOTP or recovery code second factor or a step-up completes (`pwd` becomes `pwd`, `otp`, `mfa` with a later `AuthTime`). The authorization server takes `amr`, `acr` and `auth_time` from the record (`SessionAMR` still overrides); sessions without one keep the old `["pwd"]` default. New `Session.HasMethod`, `HasAnyMethod`, `HasAllMethods`, `TheAuth.RecordSessionAuth` and the optional `SessionAuthStorage` capability (memory, Postgres migration 0030, MySQL 0029, SQLite 0034; additive nullable columns). New `storagetest.RunSessionAuthMethods`. See `docs/session-auth-methods.md`.
- Agent policies and rate limits: `AgentConfig.PolicyEngine` (built with the new `agentpolicy` package from your IAM documents, fleet wide or through a per agent `Resolver` or `ResolverV2`) evaluates every agent token mint (client credentials, token exchange, jwt-bearer for agent clients). `Config.Mode` is explicit: `AllowList` (default; a policy set with no allow statement is an error, `ErrNoAllowStatement`) or `DenyList` (only Deny and Escalate restrict, still capped by registered scopes, the resource catalog and the delegation). An explicit Deny fails the mint with `access_denied` naming the action (no policy text), unpermitted scopes are narrowed away, the policy ids and hash are recorded in the `agent_policy` token claim and the audit events. A resolver or policy failure fails closed (`temporarily_unavailable`), is audited as `agent.policy_resolver_failed` and counted in `theauth_agent_policy_resolver_errors_total`, and never touches sessions, login or API tokens. `AgentConfig.RateLimit{Requests, Per, Burst}` is a bounded per agent budget answered with `429` and `Retry-After`, and `ResolverV2` can return a per agent limit that overrides it. `TheAuth.AuthorizeAgent` and `CheckAgentRate` ask the same questions at call time, and `toolguard.Guard.Limit` hooks the budget into the tool guard. No policy or limit keeps today's behavior. See `docs/agent-policies.md` and `examples/agent-policy`.
- Host-owned OAuth consent: `AuthorizationServerConfig.ConsentHandler` runs after the user is authenticated and the authorize request is valid, and returns `ConsentApprove` (narrowed `GrantedScopes`, `ExpiresAt` or `MaxTTL`, clamped by `ConsentMaxGrantTTL`), `ConsentDeny` (`access_denied` with state) or `ConsentInteract` (redirect to the host's page with a signed, single use `consent_ticket`, resumed through `TheAuth.CompleteConsent`). `ConsentRequest.Client` carries the name, logo and metadata source (registered or CIMD) with a `Verified` flag. Scopes can only be narrowed; the grant expiry caps access and refresh tokens. No handler keeps today's auto approve. See `docs/oauth-consent.md` and `examples/oauth-consent`.
- `storage/sqlite`: OAuth 2.1 authorization server storage (migrations 0020 to 0029). Clients (with token policy and OIDC metadata), single use authorization codes, rotating refresh tokens with family and code replay revocation, the access token denylist, JWKS keys with atomic rotation (one current key per algorithm), pushed authorization requests, opaque access tokens, device authorizations and registration tokens. Consume and rotate steps are single conditional statements, so exactly one concurrent caller wins. New `storagetest.RunOAuthServerCore` and `storagetest.RunPushedRequests` suites also run against `storage/memory`.
- `storage/sqlite`: `CIBAStorage` (RFC 9509 backchannel requests, migration 0033, table `theauth_backchannel_requests`). Approve and deny are one conditional UPDATE on a pending row, so a request is decided exactly once (`ErrBackchannelStateConflict` for the loser); `RedeemBackchannelRequest` moves an approved request to consumed for exactly one caller, and `ExpireBackchannelRequests` sweeps stale pending rows. New `storagetest.RunCIBA` suite also runs against `storage/memory`.
- CIBA tokens are now served once (security fix): the first successful poll of an approved `auth_req_id` atomically marks it consumed and returns the tokens, and every later or concurrent poll gets `invalid_grant`. New optional `theauth.BackchannelRedeemer` storage capability (`RedeemBackchannelRequest`, status `BackchannelStatusConsumed`) implemented by memory, Postgres and SQLite as one conditional update; storages without it fall back to an in-process lock, so multi node deployments need a storage with the redeemer. New `storagetest.RunCIBARedeem` suite.
- `audit/checkpoint`: signed audit checkpoints, RFC 6962 Merkle inclusion and consistency proofs, and portable receipts, wire compatible with the TypeScript SDK. `CreateCheckpoint`, `VerifyCheckpoint` (Ed25519 only, key sets for rotation, alg and keyId confusion rejected), `CreateInclusionProof` / `VerifyInclusionProof`, `CreateConsistencyProof` / `VerifyConsistencyProof`, `CreateReceipt` (salted field commitments, selective reveal) and `VerifyReceipt`, plus an in memory `Store`. `EventSource` builds leaves from the chained rows of the sqlite, postgres and mysql stores. A receipt made by the TypeScript SDK verifies in Go and the reverse; fixtures under `audit/checkpoint/testdata`. See `examples/audit-receipts-go`.
- `policy/shrink`: least privilege for agent policies. `AnalyzeUsage` compares an agent's allow grants and active delegation grants with its recorded decisions, `SuggestShrink` proposes a smaller deterministic set (`Generalize` is off by default and never widens past an existing grant), and `VerifyShrink` / `PreviewPolicyChange` replay recorded decisions to report what a change would newly deny or newly allow. Rows are paged with a keyset cursor; `RowSource` and `GrantSource` are small interfaces with adapters over the audit and delegation stores (`AuditRows`, `StorageGrants`). See `docs/policy-shrink.md` and `examples/policy-shrink`.
- Taint aware tool guard: `policy.TaintRule` (`Evaluator.Taint`, `Request.Provenance`, `Decision.Taint`) restricts which provenance labels (`user`, `untrusted_web`, `tool_output:*`, trailing `*` wildcard) may reach a tool, per argument or per call, with effect escalate (default, reuses the single use approval flow) or deny (`toolguard.ErrTaintViolation`, also `ErrDenied`). `toolguard.Call.Provenance`, `Labels`, `DeriveLabels`, `MergeProvenance` and `ProvenanceTracker` (`Guard.Tracker`) carry labels from one tool's output into the next call's arguments. With `Guard.Audit` set (for example `(*TheAuth).EmitAudit`), a labeled call writes its labels and the verdict into the audit record's input provenance; unlabeled calls behave as before. See `examples/taint-guard-go`.
- `ToolApprovalStorage` capability and `toolguard.NewStorageApprovals`: single use tool approvals that hold across nodes, with memory, SQLite, Postgres and MySQL implementations (migrations sqlite 0019, postgres 0029, mysql 0028, table `theauth_tool_approvals`). Consume is one conditional UPDATE, so exactly one caller wins.
- `policy/toolguard`: framework agnostic guard for agent tool calls. `Guard.Authorize` and the generic `Tool` wrapper run the policy `Evaluator` before a tool and return `*DeniedError` (`ErrDenied`), `*ApprovalRequiredError` (`ErrApprovalRequired`, with tier, requirement and approval id) or an `ErrGuardFailed` wrap; the tool never runs unless the decision is allow. Pass an approved request with `WithApprovalID`: the `Approvals` interface spends it once, bound to the same agent, action and resource, and it never overrides a deny or a step up requirement. `MemoryApprovals` is an in-process store. See `examples/agent-tool-guard`.
- `storage/sqlite` implements `OrganizationStorage`, `SAMLStorage`, `SCIMStorage` and `RBACStorage`, so a host on SQLite can enable `Config.Organizations`, `Config.SAML`, `Config.SCIM` and RBAC natively. Per-organization session pointers, cascade deletes, case-folded unique slugs, partial unique indexes for group external IDs and system role names, and SCIM tokens stored as sha256 hashes only match the Postgres adapter. `SweepExpired` now also removes expired trusted devices, session links, device codes and device join tokens (`SweepResult` gains four fields). `storagetest.RunEnterprise` covers organizations, SAML, SCIM and organization-scoped RBAC; `storagetest.RunEnterpriseConstraints` checks the schema-level rules a relational adapter must enforce; `storagetest.Run` includes `RunEnterprise`.
- Storage migrations: SQLite `0013_organizations`, `0014_saml` (needs 0013), `0015_scim` (needs 0013) and `0016_rbac` (needs 0013). Run 0013 before `Config.Organizations`, 0014 before `Config.SAML`, 0015 before `Config.SCIM` and 0016 before RBAC. A database without them keeps working for everything else: session reads treat a missing 0013 as no active organization.
- Tri-state policy decisions in `policy`: `Effect` gains `Escalate`, `Statement` gains `Tier` and `Require`, and `Decision` gains `Escalation` (`Tier`, `Requirement`, `Reason`). `Request` and `Resource` take `Amount`, `Currency`, `DataClass` and `Irreversible`, and `Evaluator.Risk` (`[]RiskTier`) maps them to a tier that requires approval or step-up. `Evaluator.Classify` returns the matching tier. `Allowed` is true only for allow. `RequirePolicy` answers 403 `policy.escalation_required` for approval and 401 `auth.step_up_required` for step-up, the same shapes the core middleware already uses.
- Audit decision records: `AuditEvent` gains `SubjectID`, `ActorID`, `PolicyVersion`, `ApproverID`, `DelegationChain` and `InputProvenance`, plus `PrevHash` and `Hash`. The SQLite store chains events per organization over keyed pseudonyms of the ids, so deleting a user blanks the raw ids without breaking verification. `(*TheAuth).VerifyAuditChain` returns `AuditChainResult` (`Supported`, `OK`, `Checked`, `Unchained`, `Erased`, `FirstBreak`). Memory returns `Supported: false` with `ErrAuditChainUnsupported`; SQLite, Postgres and MySQL chain. Migrations: SQLite `0017_audit_accountability`, Postgres `0028_audit_accountability`, MySQL `0027_audit_accountability`.
- Audit hash chain on Postgres and MySQL: both stores now chain audit events with the same hash input, pseudonym keying (`theauth_audit_secrets`) and per-organization chain key as SQLite, so `VerifyAuditChain` verifies identically on all three and `ChainSupported()` is true. Appends are serialized per chain by a row lock on `theauth_audit_chain_heads` inside the batch transaction. Accountability fields move from the `_accountability` metadata key to native columns; rows written before the migration stay unchained and are never rewritten. `DeleteUserCascade` blanks the raw ids without breaking verification. Migrations: Postgres `0028_audit_accountability`, MySQL `0027_audit_accountability`. The shared contract test `storagetest.RunAuditChain` runs against SQLite, Postgres and MySQL.
- Dropped audit events are no longer silent: the writer emits an `audit.events_dropped` event with the counts and the drop window, and increments `theauth_audit_gap_markers_total`. `AuditConfig.FailClosed` and `AuditConfig.DecisionActionPrefixes` make `(*TheAuth).EmitDecision` return `ErrAuditUnavailable` when a decision event is dropped. `Emit` is unchanged and nothing blocks by default.
- `AuthorizationServerConfig.SubjectActiveCacheTTL`: how long a positive "agent or user still active" lookup is reused during introspection. Default 1 second, capped at 2 seconds, negative disables it. Revocation events clear the entry at once.
- `RevocationOrgMember`: a revocation kind for a user who lost one organization, emitted by org scoped SCIM deactivation.

### Fixed

- SCIM user deactivation (`PATCH active=false`) and `DELETE /scim/v2/Users/{id}` now revoke the user's sessions before removing the organization membership: every session when it was their last organization (or sessions cannot be listed), otherwise only the sessions active in that organization. They previously removed the membership only, so an existing session stayed live. A revocation failure answers 500 and leaves the membership so the IdP retries.
- SCIM deactivation and `DELETE /scim/v2/Users/{id}` of a user's last organization now also disable the user, revoke their API tokens and publish a revocation event, so `WatchRevocation` streams are cut. Deactivating one of several organizations publishes an org scoped event and leaves the user's other organizations alone. A failed membership delete now returns 500 instead of being ignored.
- Introspection now checks agent status and the user's disabled state on a cache hit. Agent self tokens and user subject tokens could previously stay active for up to the introspection cache TTL after a revoke or disable.
- `ratelimit.NewWith` no longer divides by zero or panics in `time.NewTicker` on non positive arguments: `perMinute` falls back to 60, `evictAfter` to 10 minutes and `tickerEvery` to 1 minute. The GC loop now scans under a read lock and deletes stale keys under a short write lock, so `Allow` is no longer stalled by a large map.
- MySQL `UpdateSessionAuthLevel`, `SetSessionActiveOrganization` and `RevokeSession` no longer return `ErrNotFound` when the row exists but the value did not change (MySQL reports changed rows, not matched rows). A zero row count is now confirmed with an existence check, matching the Postgres and SQLite stores.
- Audit `Stop` no longer returns while a storage write is still in flight: after `DrainTimeout` it keeps waiting for the current flush, bounded by the 30 second flush timeout, and events it still could not write are added to the `Dropped` counter and logged at warn level. Audit sinks now run one worker per sink behind a bounded queue (16 batches) instead of one goroutine per batch; a full queue drops that batch for that sink and counts it in `SinkFailed`.
- The MySQL audit chain insert now backs off (10 ms doubling, at most 5 retries) between deadlock retries and stops as soon as the context is cancelled.
- `RevokeDelegation` no longer emits a duplicate `delegation.revoked` event when two callers race: the storage update is conditional on `revoked_at IS NULL` (the memory store now matches Postgres and MySQL), and a lost race is treated as already revoked. The delegation service also returns the not configured error instead of panicking on a nil storage, resource lookup or hooks.
- RFC 7009 revocation keeps answering 200, but errors it used to discard (refresh family revoke, jti denylist write, opaque token revoke, refresh token lookup other than not found) and the agent last active update during token minting are now logged at warn level.

### Security

- Suspending or revoking an agent cascades to its delegation grants and API tokens.
- Agent API tokens record the agent id, so that cascade matches the exact agent (SQLite `0018_api_token_agent_id`, Postgres `0027_api_token_agent_id`, MySQL `0026_api_token_agent_id`).

### Upgrade notes

- **Apply the new storage migrations before you deploy.** Postgres `0027_api_token_agent_id` and `0028_audit_accountability`, MySQL `0026_api_token_agent_id` and `0027_audit_accountability`, SQLite `0017_audit_accountability` and `0018_api_token_agent_id`. If your service calls `Migrate` at startup they apply on their own. If you manage the schema yourself, run them first: on Postgres and MySQL the API token and audit queries name the new columns, so token reads and writes and audit inserts fail until the migrations have run. SQLite reads fall back to the old shape when the audit migration is missing; Postgres and MySQL do not.
- Pass `AgentID` in `MintAgentTokenInput` when you mint agent tokens. Tokens minted without it keep working, and the suspend and revoke cascade still finds them by agent name and owner, but only an exact agent id avoids touching a same named agent's tokens.

## [2.10.0] - 2026-10-14

### Added

- Constrained device identity (`AuthorizationServerConfig.DeviceTokens`): admin-minted single-use join tokens (`CreateDeviceJoinToken`), enrollment with a signed nonce challenge at `POST /oauth/devices/challenge` and `/oauth/devices/enroll`, and the RFC 7523 jwt-bearer grant for registered devices. Device tokens are short lived (default 10 minutes, `DeviceTokensConfig.AccessTokenTTL`), carry no refresh token, use the SPIFFE ID as `sub` when set, and are DPoP bound when the request has a proof. `RevokeDevice` makes assertions fail and introspection report issued tokens inactive. Admin routes under `/admin/v1/organizations/{orgID}/devices`. Needs the new `DeviceIdentityStorage` capability (memory, SQLite, Postgres and MySQL; migration 0024 on Postgres and MySQL, 0011 on SQLite). `storagetest.RunDeviceIdentity` is the contract suite. See `docs/device-tokens.md`.
- `AuthorizationServer.ClientCompat` (`ClientCompatConfig`): opt-in switches for real-world MCP clients. `OptionalResource` defaults an absent `resource` to the sole configured resource (authorize, PAR, code and refresh token, jwt-bearer). `PathAudience` matches a requested sub-path to a configured resource and always issues the canonical `aud`. `DropUnknownScopes` drops scopes outside the catalog and client registration and returns the granted scope. `LoopbackAnyPort` (with `LoopbackAllowLocalhost`) matches loopback redirect URIs ignoring the port. All default to false. See `docs/client-compat.md`.
- `CIMDConfig.HonorCacheControl`: opt-in `Cache-Control` max-age handling for CIMD documents, bounded by `cimd.MinCacheTTL` and `CIMDConfig.CacheTTL`.
- CIMD documents accept `jwks` and `jwks_uri`, which are copied onto the resolved client for `private_key_jwt` authentication.
- Client metadata fixtures and end-to-end tests shaped like Claude Desktop, Cursor and ChatGPT under `internal/as/testdata/clientcompat`.
- `mcpresource`: `Validator.RequireScope` (RFC 6750 `insufficient_scope`) and `Validator.RequireStepUp` with `StepUp{ACRValues, MaxAge}` and `StepUp.Satisfied` (RFC 9470 `insufficient_user_authentication`). A zero `MaxAge` means no age requirement.
- `mcpresource` now verifies ES256 and RS256 access tokens besides EdDSA (RSA keys under 2048 bits rejected, key type must match `alg`) and accepts `aud` as a string or an array.
- `mcpresource`: `Denial`, `StepUpHint` and `WriteDenial` for structured 401 and 403 JSON bodies.
- `mcpresource`: `SecuritySchemes`, `ToolSecurity`, `PublicToolSecurity` and `ToolSecurityInfo.Apply` for advisory `securitySchemes` metadata in MCP `tools/list`.
- `mcpresource`: `NewURLElicitation` and `URLElicitationRequiredError` (JSON-RPC code -32042) for MCP URL mode elicitation.
- `mcpresource`: `Principal.AuthorizationDetails()` (RFC 9396), `Principal.Audiences`, `ACR`, `AMR` and `AuthTime`.
- Guide: [Protect MCP tools](https://docs.theauth.dev/go/guides/protect-mcp-tools).
- Forced password change: `(*TheAuth).SetMustChangePassword`, `ResetPasswordAdmin(..., RequirePasswordChange())`, and `ImportedUser.MustChangePassword` flag an account so every sign-in path (password, magic link, OAuth, passkey, SAML, session link, TOTP step) is refused with `CodePasswordChangeRequired` (HTTP 403) until a password reset or change completes. The theauth-migrate applier now carries `RequiresPasswordReset` through as the flag (`ApplyResult.MustChangeFlagged`). Opt in with `Config.AccountState`; needs the new `AccountStateStorage` capability.
- Account disable: `DisableUser` / `EnableUser` block sign-in, revoke sessions and API tokens, and answer `CodeAccountDisabled`.
- Account deletion: `DeleteUser` and self-service `DELETE /account` (`Config.AccountDeletion`, gated by `RequireRecentAuth`) cascade over sessions, tokens, linked identities, passkeys, TOTP, API tokens, trusted devices, organization memberships and role grants, keep audit rows with the actor cleared, refuse to delete the last owner of an organization (`ErrLastOwner`), emit `account.deleted`, and fire the new observe-only `LifecycleHooks.OnAccountDeleted`. Needs the new `AccountDeleteStorage` capability.
- Admin API: `PATCH /admin/v1/organizations/{orgID}/users/{userID}` accepts `mustChangePassword` and `disabled`, and `DELETE .../users/{userID}/account` deletes the account. Disable and delete require the `super_admin` role.
- `(*TheAuth).GetProviderToken(ctx, userID, provider)` returns a usable upstream access token: it decrypts the stored token, refreshes an expired one with the stored refresh token (one upstream call per user and provider at a time), persists the rotated tokens, and returns `ErrProviderRefreshUnsupported`, `ErrProviderGrantRevoked` or `ErrProviderNotLinked`. Providers opt in through the new `RefreshProvider` interface, implemented by the google, microsoft, github, generic and oidc providers. `google.Config.Offline` requests a refresh token.
- `Config.SessionPolicy` (`SessionPolicy.MaxConcurrentSessions`, `SessionEvictOldest` or `SessionReject`): caps concurrent full sessions per user at sign-in and at the TOTP step. Reject answers `CodeSessionLimit` (HTTP 409).
- `Config.TrustedDevices`: remember-this-device for TOTP. `{"rememberDevice": true}` on `/auth/totp/verify` or `/auth/totp/recovery` sets a signed, hashed-at-rest cookie that skips the TOTP prompt on later password sign-ins for `TTL` (default 30 days). Revoked on password change, on TOTP removal and through `GET/DELETE /auth/trusted-devices`, `ListTrustedDevices`, `RevokeTrustedDevice` and `RevokeTrustedDevices`. Needs the new `TrustedDeviceStorage` capability.
- Storage migrations: Postgres and MySQL `0022_account_lifecycle`, SQLite `0010_account_lifecycle`. Run them before enabling `AccountState` or `TrustedDevices`. `storagetest.RunAccountLifecycle` is the contract suite for the three new optional capabilities.
- Authorization server authentication context: authorization codes and refresh token families record `auth_time`, `acr` and `amr` from the authorizing session, and JWT access tokens, opaque token claims and introspection responses carry them. A refresh carries the original values forward and never advances `auth_time`. `AuthorizationServerConfig.ACRValues` maps an `amr` method set (for example `"otp+pwd"`) to an acr string, with the documented defaults `urn:theauth:acr:1fa` and `urn:theauth:acr:mfa`; configured values are advertised as `acr_values_supported`. `AuthorizationServerConfig.SessionAMR` supplies the session's methods (default `["pwd"]`, since sessions do not record the sign-in method). This lets `mcpresource.RequireStepUp` be satisfied by our own tokens.
- `/oauth/authorize` honors `max_age` and `acr_values` (also through PAR and JAR) and `prompt=none`: a session older than `max_age` or below the requested acr is sent to `LoginURL` with `reauth=1`, `max_age` and `acr_values` hints, or answered `login_required` for `prompt=none`. `AuthorizeRequest.MaxAge`, `ACRValues`, `Prompt`, `WithAuthContext`, `AuthContext` and `IsReauthRequired` expose the same for direct `StartAuthorize` callers.
- `ClientCompat.OptionalResource` and `PathAudience` now also apply to the client_credentials grant, token exchange (RFC 8693) resource and audience checks, and ID-JAG redemption at the jwt-bearer grant.
- `CIMDConfig.AllowedRedirectSchemes`: opt-in list of private-use redirect schemes (for example `cursor`) accepted in CIMD documents in addition to https, loopback and reverse-DNS schemes. Entries are validated at `New` (lowercase, never `http`, `https`, `javascript`, `data` or `file`). Default empty keeps today's behavior.
- Storage migrations: Postgres and MySQL `0023_as_auth_context` add `auth_time`, `acr` and `amr` to `oauth_authorization_codes` and `oauth_refresh_tokens`. Run before deploying; existing rows read as no authentication context.
- `Config.ErrorResponder`: one function `func(w, r, status, code, message)` that writes every error response from the root middleware (`Authn`, `RequireAuth`, `RequirePendingOrFull`, `RequirePermission`, `RequireAbility`, `RequireRecentAuth`, the rate limiters and the CSRF origin check). Nil keeps the current RFC 7807 and `{"code","message"}` bodies byte for byte; 401 responses keep their `WWW-Authenticate` header either way.
- New nested modules `adapters/gin`, `adapters/echo` and `adapters/fiber`: native `Authn`, `RequireAuth` and `RequireAbility` middleware, `User`, `Session` and `Principal` accessors and a `Mount` helper under a prefix. Fiber goes through its net/http adaptor, so responses from `Mount` and the middleware are buffered (no SSE).
- `provider/oidc`: `{tenantid}` template issuers and Entra `common`, `organizations` and `consumers` are validated against the token's `tid` claim (`Config.AllowedTenants` limits tenants); `Config.AdditionalAudiences` accepts extra `aud` values with the `azp` rule unchanged; `Config.Claims` (`ClaimMapping`) overrides profile claims; presets `oidc.Entra`, `Okta`, `Keycloak`, `Authentik` and `Auth0` fill in discovery URL, scopes and claim mapping; failures are `*oidc.Error` with `Provider`, `Stage` and `Status` and carry no secrets.
- `provider/generic`: six more catalog providers, `linear`, `paypal`, `kick`, `huggingface`, `vercel` and `yandex` (16 in total). `Spec` gains `UserBody` (JSON request body for GraphQL profile endpoints), `UserAuthScheme` (for example `OAuth`), `NoPKCE` and `Fields.AvatarURLFormat`; all default to the old behavior. A token or refresh response whose `scope` is an array (Linear) no longer fails the exchange.
- `provider/oidc`: `oidc.Cognito(region, userPoolID, clientID, clientSecret)` preset for Amazon Cognito user pools.

### Fixed

- An OAuth sign-in that returns no refresh token (Google after the first consent) no longer overwrites the stored refresh token with an empty one.
- JWT client authentication and the jwt-bearer grant now accept the fixed-length R||S ECDSA signatures that RFC 7518 requires for ES256 and ES384. They previously verified only ASN.1 DER, which standard JOSE libraries do not emit. DER is still accepted.

### Security

- Client ID Metadata Documents are limited to the supported `token_endpoint_auth_method` values.

## [2.9.0] - 2026-10-10

### Added

- `LifecycleHooks.OnHookError(ctx, hook, err)`: called when an observe-only hook returns an error or panics, in addition to the existing slog line, so hosts can alert instead of only logging. Nil keeps today's behavior.
- `examples/hooks` and `docs/hooks.md`: a runnable demo and a reference for every lifecycle hook, including the observe-only contract.

### Fixed

- `OnSignin` now fires for passkey login, SAML login, and the TOTP or recovery-code step that completes a password sign-in held at pending_2fa. Previously it fired only for password, magic link and OAuth callback, and its documentation claimed the TOTP step already fired it.

### Changed

- Documentation: `OnSignup`, `OnSignin`, `OnPasswordChange`, `OnMFAEnabled` and `OnOrgSwitch` are documented as observe-only. They run after the action committed, so they cannot veto it.

### Security

- `golang.org/x/text` v0.40.0 to v0.41.0 in the root module (GO-2026-6629, reported as reachable by `govulncheck`).
- `golang.org/x/net` v0.59.0 to v0.60.0 in `audit/sinks/otlp` (GO-2026-6617, 6612, 6611, 6610 and 6603).
- `govulncheck` and dependency review now run in CI, and every example module builds standalone under `GOWORK=off`.

## [2.8.0] - 2026-10-09

### Added

- `crypto.SetHashConcurrency` and `crypto.DefaultHashConcurrency`: Argon2id hashing and verification now run behind a bound (default NumCPU divided by the Argon2id thread count) so a burst of sign-ins no longer multiplies memory. Measured before the bound: 128 concurrent sign-ins used 7.5 GB RSS. See `docs/SCALE.md`.
- `cmd/theauth-migrate` with a Keycloak reader and applier: users, PBKDF2 credentials and federated identities move over, and the first login upgrades the hash to Argon2id. See `docs/MIGRATING-FROM-KEYCLOAK.md`.
- `cmd/theauth-loadtest`, a load-test harness, and `docs/BENCHMARKS.md` with the method for reproducing numbers.
- Per-client access token policy: `access_token_signed_response_alg` (EdDSA, ES256, RS256) and `access_token_format` (`jwt` or `opaque`), enabled with `AuthorizationServer.TokenPolicy`. See `docs/access-token-policy.md`.
- Rich Authorization Requests (RFC 9396): `AuthorizationServer.RAR`, `authorization_details` on authorize, PAR, JAR and the token endpoint, token and introspection claims, narrowing on refresh, `authorization_details_types` client metadata. See `docs/rich-authorization-requests.md`.
- ID-JAG: `AuthorizationServer.IDJAG` issues assertions through token exchange and redeems them at the jwt-bearer grant. See `docs/id-jag.md`.
- `theauth.OpaqueTokenStorage` (memory, Postgres, MySQL) and `storagetest.RunOpaqueTokens`.

### Changed

- Session lookup resolves the session and its user in one query instead of two.

### Upgrade notes

- **Run migration `0021_token_policy_rar`** on Postgres and MySQL. It adds three columns to `oauth_clients`, one `authorization_details` column each to `oauth_authorization_codes` and `oauth_refresh_tokens`, and the `oauth_opaque_access_tokens` table. Custom adapters should persist `OAuthClient.AccessTokenFormat`, `AccessTokenSignedResponseAlg`, `AuthorizationDetailsTypes`, and `AuthorizationDetails` on codes and refresh tokens.
- `AuthorizationServer.SigningAlg` now accepts `ES256` and `RS256` besides `EdDSA`. `Service.CurrentSigningKey` returns a `crypto.Signer` instead of `ed25519.PrivateKey` (internal package).

- **Authorization codes are hashed at rest.** Migration `0019_as_security_hardening` deletes any plaintext code still stored (codes live 60 seconds, so in-flight authorizations must be restarted). Custom storage adapters are unaffected: the service hashes before calling storage.
- **Run the new migration.** `0019` adds `dpop_jkt` and `auth_code_hash` to `oauth_refresh_tokens` and creates `oauth_revoked_jtis` (postgres and mysql). Custom adapters should persist `RefreshToken.DPoPJKT` and `RefreshToken.AuthCodeHash`, and may implement `RevokeRefreshTokensByAuthCode`, `DenyAccessToken` and `IsAccessTokenDenied`.
- **DPoP `htu` comes from the issuer.** The token endpoint no longer reads `X-Forwarded-Proto` or `X-Forwarded-Host`; clients must sign proofs for `<issuer>/oauth/token`.
- **Refresh tokens issued with a DPoP proof now require a matching proof on refresh.**
- **`mcpresource` and `internal/jwt` require `typ: at+jwt`.** Use `mcpresource.WithAllowMissingTyp()` for an authorization server that omits it.
- **Webhook audit signatures changed.** The MAC now covers `"<timestamp>." + body` and a new `X-CloudEvents-Timestamp` header is sent. Receivers should call `webhook.Verify`.
- **`registration_endpoint` is advertised only when DCR is enabled** (`RegistrationTokens` or `AllowAnonymousRegistration`).
- **CIMD default body cap is 5 KiB** (was 64 KiB) and `client_id` URLs must have a path.
- **`SecureCookie` defaults to true when `BaseURL` is https.**
- `PasswordPolicy.OnLegacyHashAccepted` also fires when an Argon2id hash with weaker parameters is upgraded on login.

### Security

- Refresh tokens are sender-constrained for DPoP-bound grants (RFC 9449 section 8); no downgrade to Bearer, and a failed proof does not consume the token.
- Token exchange propagates `cnf` and requires a matching proof for DPoP-bound subject tokens, and rejects revoked subject tokens when the denylist is on.
- `/oauth/revoke` enforces client ownership (RFC 7009). New opt-in `AccessTokenRevocation` adds a store-backed `jti` denylist for access tokens.
- Replaying an authorization code revokes the tokens already issued from it (RFC 6749 section 4.1.2).
- Redirect URI allowlist (https, loopback http, reverse-DNS native schemes) for DCR and CIMD; `javascript:` and `data:` are refused. Server faults on OAuth endpoints no longer echo internal error text.
- CIMD: 5 KiB default cap, single-flight fetches, negative cache (`NegativeCacheTTL`). Metadata advertises `client_id_metadata_document_supported`; authorization responses carry `iss` (RFC 9207). DCR is documented as legacy.
- In-memory `RevokeRefreshToken` is conditional like the SQL backends; concurrent rotation of one token is treated as reuse.
- Webhook audit sink: timestamped signature plus `webhook.Verify` with a replay window.
- `mcpresource`: JWKS max-stale bound (`WithJWKSMaxStale`, default 1 hour).
- Argon2id hashes below the current cost are rehashed on login.
- `docs/THREAT-MODEL.md` restored for the authorization server and corrected: codes were not hashed before this release.

- **`X-Forwarded-For` is now read from the right.** For a request from a `TrustedProxies` peer, the client address is the first entry, walking right to left, that is not itself a trusted proxy. Before, the leftmost entry was used, which a client could forge. If your chain has more than one proxy hop, list every hop in `TrustedProxies`.
- **OAuth endpoints are rate limited by default** when `AuthorizationServer` is set: 120 requests per IP per minute across `/oauth/token`, `/oauth/revoke`, `/oauth/introspect`, `/oauth/par`, `/oauth/bc-authorize` and `/oauth/device_authorization`, 300 secret-bearing requests per client per minute, and at most 8 concurrent Argon2id client-secret verifications (over the cap: `503 temporarily_unavailable`). Tune or disable with `AuthorizationServerConfig.RateLimits`.
- Postgres and MySQL gain migration `0020` (device authorizations, registration tokens). `Migrate` applies it.

### Added

- `Config.Stores` and the `kv` package: `RateLimiter`, `ReplayCache` and `Cache` interfaces with memory (default), SQL (`kv/sqlkv`, Postgres, MySQL, SQLite) and Redis (`kv/redis`, driver-free) adapters, and the `kv/kvtest` contract suite. Wired into `RateLimitByIP`, `RateLimitByEmail`, the OAuth endpoint limits, DPoP `jti` replay and the CIMD cache.
- RFC 8628 device authorization grant on the authorization server: `POST /oauth/device_authorization`, the `device_code` grant, a themable user-code page with a JSON API at `/oauth/device`, `slow_down`, expiry, attempt limits, HMAC-hashed codes at rest, metadata advertisement. `AuthorizationServerConfig.DeviceAuthorization`, `DeviceAuthorizationStorage`, `storagetest.RunDeviceAuthorizations`. Memory, Postgres and MySQL.
- Registration tokens (initial access tokens) for `POST /oauth/register`: one-time or limited use, scoped, expiring, hashed at rest, `CreateRegistrationToken`/`ListRegistrationTokens`/`RevokeRegistrationToken`, an org-scoped admin API, audit events. `RegistrationTokenStorage`, `storagetest.RunRegistrationTokens`.
- `AuthorizationServerConfig.RateLimits` (`ASRateLimits`).
- `examples/cli-device-login`: a stdlib-only CLI and a demo server.
- `otp` package: email and SMS one-time codes with a pluggable `Sender` (`EmailSender`, `TwilioSender`, `SenderFunc`), resend cooldown, attempt limit, lockout, HMAC-at-rest codes and constant-time comparison. State lives in a `kv.Cache`.
- `provider/generic`: table-driven OAuth provider factory with 10 built-in providers (Spotify, Dropbox, Zoom, Kakao, Naver, Patreon, Box, Salesforce, Figma, Codeberg) and custom `Spec` support.
- `provider/oidc`: `Config.DiscoveryURL`, `Config.Endpoints` and `Config.DisableDiscovery` for IdPs with non-standard discovery.
- `openapi` package (`openapi.Generate`) and the `cmd/theauth-go` CLI with `secret` and `openapi` commands.

### Fixed

- A malformed form body on the rate-limited OAuth endpoints still returns `invalid_request`.

## [2.7.1] - 2026-10-07

### Upgrade notes

Read these before upgrading from v2.7.0. They only affect JWKS fetching for `private_key_jwt` client authentication and trusted JWT issuers.

- **JWKS URLs must use `https`.** Plain `http` is refused unless `JWTBearerConfig.AllowPrivateJWKSNetworks` is set.
- **JWKS hosts that resolve to loopback, private, link-local, CGNAT or cloud metadata addresses are refused.** Local development and tests that serve a JWKS from `localhost` need `AllowPrivateJWKSNetworks: true`, or an injected `JWKSHTTPClient`.
- **Redirects are not followed.** A JWKS URL must serve the document directly.
- **Rotated keys are picked up after the cache TTL** (`JWKSCacheTTL`, default 5 minutes) instead of never.
- **CIMD fetch errors now start with `safehttp:` instead of `cimd:`.** The error value is unchanged, so `errors.Is` still works.

### Security

- JWKS fetching for `private_key_jwt` client `jwks_uri` and `TrustedJWTIssuer.JWKSURL` is now SSRF-guarded. The fetch refuses loopback, private, link-local, cloud metadata and other non-public addresses at dial time (rebinding-safe), does not follow redirects, uses no proxy, times out (default 5s), requires a 200 status and caps the body at 512 KiB. Behavior change: JWKS URLs must be `https`, and a JWKS host that resolves to a non-public address is now refused. For local development only, set `JWTBearerConfig.AllowPrivateJWKSNetworks` to permit both `http` and private addresses.
- The in-process JWKS cache now expires entries (`JWTBearerConfig.JWKSCacheTTL`, default 5 minutes) so rotated keys are picked up, is bounded (`JWKSCacheMaxEntries`, default 256) and never caches failed fetches. New optional `JWKSFetchTimeout` and `JWKSHTTPClient` (test injection) options.
- The address guard now lives in a shared `internal/safehttp` package used by both CIMD and JWKS fetching.

## [2.7.0] - 2026-10-05

### Added

- `OAuthConfig.RedirectURI`, `RedirectURIAllowedHosts` and `AllowInsecureRedirectURI` to override and validate the OAuth redirect URI, plus `(*TheAuth).OAuthStart` and `OAuthCallback` for apps hosting their own routes.
- `WebAuthnConfig.UserHandleResolver`: lets imported passkeys whose authenticator holds a foreign user handle sign in; the credential's stored owner stays authoritative and the resolver must agree with it.

### Changed

- Default logs no longer contain email addresses (password signin/signup/reset, magic link, `email.Noop`); lines carry `user_id` or a 12-hex `email_ref` hash instead.

### Fixed

- `PasswordPolicy.OnLegacyHashAccepted` is now invoked (in a goroutine, after the new Argon2id hash is persisted) on signin and step-up; it was declared but never called.
- `ResetPasswordAdmin` now also clears the email's per-IP login backoff entries (new optional `LoginThrottleEntryDeleter` store capability; implemented by the memory, sqlite, postgres and mysql stores).

## [2.6.0] - 2026-10-05

### Upgrade notes

Read these before upgrading from v2.5.x. None changes the Go API of an
existing call, but each changes runtime behavior.

- **Module path is now `github.com/glincker/theauth-go/v2`; update imports.**
  The v2.x tags were never resolvable by the Go toolchain because the module
  path lacked the `/v2` suffix, so `go get github.com/glincker/theauth-go`
  returned v1.0.0. Breaking for import paths only: the API is unchanged. See
  [Migrating to /v2](https://docs.theauth.dev/go/migrations/to-v2-module-path).
  The `storage/sqlite`, `mcpresource` and `audit/sinks/otlp` modules keep their
  paths and now require the v2 root.
- **Login throttle is on by default.** Password signin is gated by per
  (client IP, normalized email) backoff and a per-user lockout. Refusals return
  429 with `Retry-After` and code `rate_limited` or `account_locked`. Tune or
  disable with `Config.LoginThrottle`.
- **JSON error bodies.** Handlers that returned plain-text `http.Error` bodies
  now return `{"code","message"}` JSON with a stable code (`bad_request`,
  `unauthorized`, `forbidden`, `not_found`, `conflict`, `rate_limited`,
  `internal_error`). Status codes are unchanged. Clients that string-matched the
  old plain-text body must switch to the `code` field. The OAuth provider and
  authorization server handlers are not yet converted.
- **TOTP verify and recovery routes rotate the session cookie.** They set a new
  cookie and revoke the pending token, so clients must keep the cookie from the
  response.
- **The OAuth state cookie value no longer equals the `state` parameter.** The
  `theauth_oauth_state` cookie carries a separate browser-binding secret; code
  that read or compared the two values must stop.
- **OAuth callback refuses an email matching an existing account** unless the
  provider marks the email verified. Provider emails are lower-cased and
  trimmed before lookup.
- **An https `BaseURL` now yields Secure cookies**, even with
  `SecureCookie: false`. Secure is set per request for https `BaseURL`, TLS
  connections, or a `TrustedProxies` peer sending `X-Forwarded-Proto: https`.
- **`EncryptionKey` is required when a `ProviderResolver` is set.**
- **Device-request routes are restricted to the root ability by default.**
  `GET /auth/device/requests` and the approve/deny by ID routes need a session
  holding `APITokensConfig.DeviceRequestsAbility` (empty means root), or set
  `DeviceRequestsAnySignedInUser`. Others get 403 `auth.forbidden`.
- **Closed signup needs `UserCountStorage`.** `Config.Bootstrap` and closed
  signup require the optional capability on your storage adapter.
- **`PasswordPolicy.AllowLegacyBcrypt` is now honored** at signin, step-up and
  password change. With it off, a bcrypt hash returns invalid credentials
  instead of a 500.
- **CIMD client-metadata fetches refuse non-public addresses.** Loopback,
  private, link-local (including cloud metadata), CGNAT and similar ranges are
  blocked at dial time, redirects are never followed and no proxy is used. A
  localhost CIMD setup now needs `CIMDConfig.AllowPrivateNetworks` (a dev
  opt-in); `CIMDConfig.DenyHost` adds a host deny hook.
- **Authorization error responses and SAML `RelayState` are restricted.**
  Authorization errors redirect only when `redirect_uri` exactly matches a
  registered URI. SAML `RelayState` must be a same-site path, the configured
  post-login URL or an entry in `SAMLConfig.AllowedRelayStates`; anything else
  falls back to the default.
- **The repository layout changed; no exported name was removed.** The module
  root now holds 15 Go files (it held 80), feature code lives in `internal/`
  packages and black-box tests live in `integration/`. Exported root names are
  kept through aliases, so imports and calls are unaffected, but `%T` and
  `reflect` print the aliased type, `go test` on the root package no longer
  runs the integration suite (use `./...`), and `sqlc.yaml` moved. Details under
  Changed.
- Other changes worth a look: cookie-authenticated mutating requests with a
  foreign `Origin` now get 403 (`Config.TrustedOrigins`,
  `Config.DisableCSRFProtection`); passwords over `MaxBytes` (default 72) return
  400 `weak_password`; WebAuthn credentials gain `backup_eligible` and
  `backup_state` columns (migration 0017); Postgres and MySQL add migration
  0018; SQLite adds migrations 0006 to 0008.

### Added

Module path and HTTP embedding

- **`Config.PathPrefix`.** Serve the auth routes under a custom prefix (default
  `/auth`, validated) with no `http.StripPrefix`. OAuth redirect URIs, magic and
  reset links, the WebAuthn challenge cookie path and the authorization server
  login URL follow it. `clientauth` takes the same prefix via `AuthPath`.
- **`(*TheAuth).Handler()`.** Returns an `http.Handler` serving every route
  `Mount` registers, so `net/http` ServeMux users need no chi import.
  `examples/stdlib-app` now uses it.

Storage

- **Storage capability interfaces and `Config.CoreStorage`.** `Storage` is now
  the embedding of small capability interfaces (`UserStorage`,
  `SessionStorage`, `MagicLinkStorage`, `PasswordStorage`,
  `OAuthAccountStorage`, `WebAuthnStorage`, `TOTPStorage`,
  `OrganizationStorage`, `SAMLStorage`, `SCIMStorage`, `RBACStorage`,
  `AuditStorage`) with an identical method set, so existing adapters and
  callers compile unchanged. `Config.CoreStorage` accepts an adapter that
  implements only users, sessions, magic links and passwords; `New` returns
  the new `ErrStorageMissingCapability`, naming the feature and capability,
  when an enabled feature needs more. `storagetest` gains `RunCore`,
  `RunWebAuthn`, `RunTOTP`, `RunAudit`, `RunRBAC` and `RunOAuthServer`;
  `storagetest.Run` still runs everything.
- **`storage/sqlite` adapter (separate module).** Pure Go (`modernc.org/sqlite`)
  storage for `CoreStorage` plus the OAuthAccount, WebAuthn, TOTP and Audit
  capabilities. `New(db)` wraps a caller-owned `*sql.DB` and refuses a database
  with foreign keys off. `Migrations()` exports numbered forward-only `.sql`
  files for a host migrator, `Migrate` is an optional standalone runner with its
  own version table, and `WithTablePrefix` keeps the tables clear of host ones.
  `SweepExpired` is a method for a host ticker. Passes `storagetest.RunCore`,
  `RunWebAuthn`, `RunTOTP` and `RunAudit` against a temp-file WAL database,
  including concurrent access. Organizations, SAML, SCIM and RBAC are not
  implemented and return `ErrStorageMissingCapability`.
- **SQLite capability parity.** `storage/sqlite` now also implements
  `APITokenStorage`, `DeviceCodeStorage`, `SessionManagementStorage`,
  `SessionLinkStorage`, `TOTPReplayStorage`, `UserCountStorage`,
  `WebAuthnRenameStorage` and `RecoveryCodeStorage`, with atomic single-use
  claims for device codes and session links. Migrations 0006 to 0008.
- **Postgres and MySQL capability parity.** Both adapters now implement
  `APITokenStorage`, `DeviceCodeStorage`, `SessionManagementStorage`,
  `SessionLinkStorage`, `TOTPReplayStorage`, `UserCountStorage` and a shared
  `Store.ThrottleStore` (`LoginThrottleCASStore`), so tokens, device login,
  session management and closed signup work on them. Migration 0018 in each
  adapter; atomic single-use claims. MySQL `CreateUser` now defaults zero
  `CreatedAt` and `UpdatedAt` instead of failing.
- **Shared login throttle for SQLite.** `Store.ThrottleStore` persists
  throttle counters. New optional `LoginThrottleCASStore` lets the limiter
  retry on conflict across processes instead of last-writer-wins.
- **`Storage.UpdateWebAuthnBackupFlags`.** New storage method backing the
  login-time reconciliation write for legacy WebAuthn credentials. Implemented
  across the Postgres, MySQL, and in-memory backends and covered by the shared
  `storagetest` conformance suite.

OAuth and OIDC

- **`Config.OAuth` (`OAuthConfig`).** Pluggable `OAuthStateStore` (in-memory
  default with expiry sweep), `StateTTL`, a `return_to` allow-list, and a
  signup policy (`open` default, `closed`, `allowed_domains`, `invite`). The
  default stays open so v2 callers are unchanged.
- **`provider/oidc`.** Generic OIDC provider with issuer discovery, PKCE,
  nonce and full ID token verification. New optional `NonceProvider`
  interface; `ProviderToken.IDToken` field.
- **`Config.ProviderResolver`.** Resolve OAuth/OIDC providers per request for
  runtime add, edit and remove, with `ProviderResolverFirst`,
  `ProviderResolverTTL`, `(*TheAuth).InvalidateProvider` and `ListProviders`.
  Names are validated and resolver errors fail closed.

Sessions, step-up and MFA

- **End-user session management.** `GET /auth/sessions`,
  `DELETE /auth/sessions/{id}`, `POST /auth/sessions/revoke-others` and
  `POST /auth/password/change`, backed by the new optional
  `SessionManagementStorage` capability. `Config.SessionIdleTimeout` and
  `Config.SessionTouchInterval` add idle expiry with throttled last-seen
  writes; `Session` gains `LastSeenAt`, `ElevatedUntil` and `CredentialID`.
  The admin session list is now real instead of empty. See `docs/SESSIONS.md`.
- **Step-up re-auth.** `POST /auth/step-up` (password, TOTP or passkey),
  `RequireRecentAuth(maxAge)` and `WatchSession` /
  `WatchSessionMiddleware` for re-checking long-lived streams.
- **Programmatic session links.** `Config.SessionLinks`, `MintSessionLink`,
  `ConsumeSessionLink`, `POST /auth/session-link/consume` and the optional
  `SessionLinkStorage` capability. Sessions tied to an upstream credential are
  re-checked through `CredentialChecker` on every use, and
  `RevokeSessionsByCredential` cuts them at once.
- `storagetest.RunSessionManagement` contract suite; the memory adapter
  implements both new capabilities.
- **Passkey policy.** `WebAuthnConfig.RequireUserVerification` and
  `CloneWarning` (`reject` default, `flag`). RP ID stays config-only.
- **MFA endpoints.** `GET /auth/totp`, `POST /auth/totp/recovery-codes`,
  `PATCH /auth/webauthn/credentials/{id}`; `DELETE /auth/totp` is covered for
  both slash forms. New optional storage capabilities
  `WebAuthnRenameStorage` and `RecoveryCodeStorage` (memory, Postgres, MySQL)
  with `storagetest.RunMFACaps`.
- **Revocation watcher.** `RevocationBus` (in-process default, pluggable for
  Postgres NOTIFY or Redis), `SubscribeRevocations`, `NotifyOwnerDisabled`,
  `WatchRevocation` and `WatchRevocationMiddleware` cancel long-lived
  requests within seconds of a session, token, agent, credential or
  delegation revoke. Reuses `WatchSession` for session polling.

API tokens, device grant, agents and CLI login

- **Scoped API tokens and the RFC 8628 device grant.** New `Config.APITokens`
  (backed by the optional `APITokenStorage` and `DeviceCodeStorage`
  capabilities; the `Storage` method set is unchanged). Tokens are opaque,
  shown once, stored only as a SHA-256 hash, carry caller-defined abilities
  plus a reserved exclusive `root`, always expire, and record `last_used_at`.
  Every token has an owner (a user or a service account); a user lists and
  revokes only their own tokens, an admin can manage all. Tokens stop working
  when the owner is deleted or reported inactive, and abilities are clamped to
  the owner's current abilities on every request. `RequireAbility(name)`
  accepts a session or a bearer token. Routes: `/auth/tokens` (POST, GET,
  DELETE), `/auth/device/code`, `/auth/device/token`, `/auth/device/approve`.
  The device grant enforces `slow_down`, expiry, per-approver user code
  attempt limits and an atomic compare-and-set redeem, and caps minted token
  abilities to the approver (root only when requested and held). Memory
  implementation plus `storagetest.RunAPITokens` and `RunDeviceCodes`. See
  [API tokens and device login](https://docs.theauth.dev/go/guides/api-tokens).
- **Legacy API token acceptance.** `APITokensConfig.AcceptUnprefixed` accepts
  unprefixed bearer tokens by SHA-256 hash, and `ImportAPIToken` inserts an
  existing token record by hash without seeing the secret.
- **Token self-service routes.** `GET /auth/tokens/current` describes the
  presented API bearer token and `DELETE /auth/tokens/current` revokes it, so
  `clientauth` `Whoami` and `Logout` work against a real server. Bearer-only,
  own record only, no secret or hash in responses.
- **Device pending list.** `GET /auth/device/requests` lists pending device
  requests (no codes or hashes) and `POST /auth/device/requests/{id}/approve|deny`
  decides one by ID, session only, with the same capping and atomicity as the
  user code route. New optional `DeviceCodeLister` storage extension for memory,
  SQLite, Postgres and MySQL, plus `ListDeviceRequests` and
  `DecideDeviceRequestByID`. Restricted by default (see Upgrade notes); the
  by-code route is unchanged.
- **`clientauth` package.** Client side of the device grant for host CLIs:
  `DeviceLogin` (polling with `slow_down`, denial and expiry handling), a 0600
  `FileStore` plus an injectable `KeychainStore`, and a `Client` that attaches
  the bearer token and returns `ErrReloginRequired` on expiry or 401. See
  `examples/cli-login` and the CLI Login guide.
- **Agent identity on API tokens.** `MintAgentToken` mints a short-lived
  `kind=agent` token for a human; abilities are the intersection of the
  agent's allowed set and the user's current abilities, re-evaluated per
  request. `APIToken` gains `Kind`, `AgentName`, `DelegatedBy` (shown in
  listings and `POST /auth/tokens`), `Principal.ActorChain` records agent and
  human, and audit events under an agent token carry both. `RegisterAgent`
  creates an OAuth agent plus its delegation grant in one call. See
  `docs/AGENT-IDENTITY.md`.

Policy, posture and audit

- **`policy` package.** Dependency-free JSON policy engine (allow/deny
  statements, action and resource globs with `{var}` substitution, equality,
  in-list, CIDR and time-window conditions), explicit-deny-wins and
  default-deny evaluation with an auditable `Decision`, `RequirePolicy`
  middleware (403 `policy.denied`, `policy.decision` audit event), optional
  `policy.Storage` capability with a memory store and `storagetest.RunPolicy`,
  and token permission boundaries that only narrow. New
  `TheAuth.AuthenticatePrincipal`. See the Policy Engine guide.
- **Security doctor.** `(*TheAuth).Doctor` reports posture findings (open signup,
  bootstrap gate, proxies, cookies, CSRF, throttle, password and session policy,
  token hygiene, encryption key, audit, WebAuthn RP ID) with stable IDs and
  severities. `GET /auth/admin/doctor` serves it to root callers, and
  `cmd/theauth-doctor` prints it with `--format json` and `--fail-on` for CI.
  See `docs/SECURITY-DOCTOR.md`.
- **`Config.AuthEventSink`.** PII-minimal `AuthEvent` stream (user id plus IP
  prefix) for login, MFA, password, passkey, TOTP, session and token events,
  plus `RecordTokenMinted` / `RecordTokenRevoked` hook points and
  `AuthEventChannelSink`. Audit log gained `login.failed`, `mfa.verified`,
  `mfa.failed`, `passkey.renamed`, `passkey.clone_warning`,
  `totp.recovery_regenerated`, `token.minted`, `token.revoked`; client IP and
  user agent are now attached to every audited request.
- **CSRF / Origin protection.** Cookie-authenticated POST/PUT/PATCH/DELETE
  requests whose `Origin` (or `Referer`) is not the `BaseURL` origin or in the
  new `Config.TrustedOrigins` get 403, closing the sibling-subdomain gap that
  `SameSite=Lax` leaves. Bearer requests and GET/HEAD/OPTIONS are exempt.
  Opt out with `Config.DisableCSRFProtection`.
- **Automatic `Secure` cookies.** `Secure` is now set per request when
  `BaseURL` is https, the connection is TLS, or a `TrustedProxies` peer sent
  `X-Forwarded-Proto: https`. `Config.SecureCookie: true` still forces it.
- **`TrustedProxies` startup warning.** A WARN is logged when it is empty
  (silence with `Config.SuppressTrustedProxiesWarning`); behind a proxy an
  empty list collapses the per-IP rate-limit bucket. See the new HTTP security
  doc.

Importing existing data

- **`sqlite.NewTx` binds the SQLite Store to a caller's `*sql.Tx`** (SAVEPOINTs,
  no nested transactions), plus `ImportUserTo`, `ImportAPITokenTo`,
  `ImportTOTPSecretTo` and `ImportWebAuthnCredentialTo` (and `TheAuth` method
  forms) for one-transaction backfills.
- Plaintext TOTP secrets are encrypted on import like enrollment; recovery codes
  must be regenerated. See the SQLite guide.

### Changed

- **Repository layout.** The module root now holds only the public face of the
  library. Feature code moved into `internal/apitokens`, `internal/revocation`,
  `internal/doctor`, `internal/importer`, `internal/bootstrap`,
  `internal/ratelimit`, `internal/httpsec`, `internal/authevents` and
  `internal/rbac`, and black-box tests moved to `integration/`. Root Go files
  went from 80 to 15. See `docs/REPO-LAYOUT.md`. Every exported root identifier
  keeps its name through a type alias, constant or function wrapper, and the
  exported API surface was diffed before and after with `go/types`: no root
  name, field or method was removed or renamed. What changes:
  - Alias targets live in `internal/` packages. `%T`, `reflect` and compiler
    messages now print `apitokens.APIToken`, `doctor.Report`, `revocation.Event`
    and similar instead of `theauth.APIToken`. Code that compares type names as
    strings must be updated; code using the root names is unaffected.
  - `RevocationEvent`, `RevocationKind`, `RevocationBus`, `MemoryRevocationBus`,
    `RevocationTarget` and `WatchOptions` are now aliases of `internal/revocation`
    types, as are `APIToken`, `DeviceCode`, `Principal`, `Report`, `Finding`,
    `Severity`, `AuthEvent`, `BootstrapConfig` and `RoleSeed`. Method sets are
    identical.
  - `ImportUserStorage`, `DoctorAdminLister`, `DoctorSessionCounter` and the
    storage capability interfaces remain defined at the root.
  - The `*ForTest` helpers from `export_test.go` (never importable outside the
    module) are gone from the root; in-repo tests use `internal/testhooks`.
  - `go test github.com/glincker/theauth-go/v2` no longer runs the integration
    suite: run `go test ./...` or `go test ./integration/...`. The fuzz targets
    and the `testdata/` golden files moved with it.
  - `sqlc.yaml` moved to `storage/postgres/sqlc.yaml`; run `sqlc generate` from
    `storage/postgres`.

- **Module path** is now `github.com/glincker/theauth-go/v2` (see Upgrade
  notes).
- **JSON error bodies** replace plain-text `http.Error` bodies (see Upgrade
  notes).
- **OAuth login CSRF closed with a real browser binding.** The `/start` cookie
  now carries a secret distinct from the `state` parameter; the server stores
  its hash and verifies it in constant time at `/callback`. State is burned on
  any failed check.
- **Session rotation on MFA completion and password change.** The TOTP verify
  and recovery routes now set a new cookie and revoke the pending token.
- **Password policy.** `PasswordPolicyConfig` gains `MinLength`, `MaxBytes`
  (default 72, the bcrypt limit; longer passwords now return 400
  `weak_password` instead of failing later) and an optional `BreachChecker`.
  `HIBPBreachChecker` implements the Have I Been Pwned k-anonymity range API,
  is off by default and fails open on network errors.
- `go.mod`: `golang.org/x/text` is now a direct dependency (NFKC).

### Fixed

- **Synced-passkey login failure (backup-eligible flag).** WebAuthn login
  failed with a generic "verification failed" for any credential whose
  authenticator reports the backup-eligible (BE) flag, which is the
  overwhelming majority of real-world passkeys (iCloud Keychain, Google
  Password Manager, and every other synced passkey). The library never
  persisted a credential's BE / BS flags at registration nor restored them at
  login, so go-webauthn's `validateLogin` BE-equality check always compared
  the asserted `true` against a stored `false` and rejected the assertion.
  Registration now captures the flags, login restores them, and new nullable
  `backup_eligible` / `backup_state` columns (migration 0017, Postgres +
  MySQL) back the round trip. Credentials registered before this fix have no
  recorded flags and are reconciled on their next login via trust-on-first
  use, then enforced strictly thereafter. A WebAuthn validation failure of
  any kind now also logs the underlying go-webauthn error server-side (never
  surfaced to the client) for diagnosability. Found via production log
  analysis from a consuming application, not this repo's issue tracker.
- `PasswordPolicy.AllowLegacyBcrypt` is now honored at signin, step-up and
  password change, with rehash to Argon2id on success. With it off, a bcrypt
  hash returns invalid credentials instead of a 500.
- Existing accounts are no longer linked by an unverified provider email: a
  callback whose email matches an existing user fails unless the provider marks
  it verified, and provider emails are lower-cased and trimmed before lookup (no
  more case-split shadow accounts).
- MySQL `CreateUser` defaults zero `CreatedAt` and `UpdatedAt` instead of
  failing.

### Security

- **Login throttle.** Password signin is now gated before any credential work
  by per (client IP, normalized email) exponential backoff after a grace
  period, plus a per-user lockout that auto-expires and can be cleared with
  `TheAuth.UnlockUser`. Unknown and known accounts take the same path. On by
  default; tune or disable with `Config.LoginThrottle`, supply a persistent
  `LoginThrottleStore` to share state across processes. Refusals return 429
  with a `Retry-After` header and code `rate_limited` or `account_locked`.
- **MFA hardening.** TOTP codes are single use: the last accepted time-step is
  recorded per user and replays are rejected (RFC 6238 section 5.2). TOTP and
  recovery-code guesses are now capped per user, not per pending session, so
  re-entering the password for fresh pending sessions no longer resets the
  budget. Optional `TOTPReplayStorage` makes the step durable; without it the
  step is held in process memory.
- **First-run bootstrap.** `Config.Bootstrap` closes public signup and requires
  a one-time setup token (generated and logged at startup, or supplied) to
  create the first user. New: `TheAuth.UserCount`, `TheAuth.SetupToken`,
  `GET /auth/bootstrap/status`, `TheAuth.ResetPasswordAdmin` for a
  recover-admin command, and `BootstrapConfig.OnFirstUser` for granting roles.
  Needs the optional `UserCountStorage` capability.
- **Email canonicalization.** Every email entry point (password, magic link,
  rate-limit key, SAML, SCIM) trims and lowercases, and folds Unicode
  compatibility forms when `Config.EmailNFKC` is set. `TheAuth.NormalizeEmail`
  exposes the same rule.
- **OAuth login CSRF and account takeover.** Browser-bound state cookie and
  verified-email requirement for linking existing accounts (see Changed and
  Fixed).
- **CSRF / Origin protection and automatic Secure cookies** (see Added).
- CIMD fetches refuse non-public addresses at dial time, with no redirects or
  proxy; `CIMDConfig.AllowPrivateNetworks` (dev) and `DenyHost` added.
- Authorization error responses redirect only to a registered `redirect_uri`;
  SAML `RelayState` is restricted to same-site paths or
  `SAMLConfig.AllowedRelayStates`.

## [2.5.0] - 2026-07-14

Stable release graduating v2.5.0-rc.1. Completes the `Config.LifecycleHooks`
surface (#76) with all six hooks fully wired, fixes a real bug where the
batteries-included `Mount()` HTTP routes bypassed hook dispatch entirely for
password/TOTP/WebAuthn, and closes out a batch of storage-layer correctness
fixes across Postgres and MySQL.

### Added

- **`Config.LifecycleHooks` fully wired (#76).** `OnSignup` now also fires
  from SAML signup and a user's first WebAuthn credential (passkey
  registration has no true account-creation moment, so the first credential
  is the closest equivalent). `OnPasswordChange`, `OnMFAEnabled`, and
  `OnOrgSwitch` (explicit `SetActiveOrganization` only, not auto-provisioned
  personal orgs) now fire. `OnTokenIssued` fires immediately before signing
  on every OAuth access-token grant (authorization_code, refresh_token,
  client_credentials, RFC 8693 exchange, CIBA); consumer-returned claims
  merge into the JWT, and a non-nil error aborts issuance.
- **`AuthorizationServerConfig.Clock` (#38).** Injectable time source for
  the introspection cache and agent-chain cache, so tests can assert
  revocation propagation deterministically instead of sleeping past
  `IntrospectionCacheTTL`.
- **Password policy documented in README (#39).** Minimum length, Argon2id
  hashing, and the anti-enumeration dummy-verify behavior.

### Fixed

- **`a.Mount()` bypassed `LifecycleHooks` for password, TOTP, and WebAuthn.**
  `passwordhandlers`/`totphandlers`/`webauthnhandlers` held the raw internal
  `Service` directly instead of a hook-aware adapter, unlike OAuth/
  Organizations/SAML, which already routed correctly. `OnSignup`/`OnSignin`/
  `OnPasswordChange`/`OnMFAEnabled` never fired for any consumer using the
  batteries-included `Mount()` routes, even though `OnSignup`/`OnSignin` were
  marked shipped in v2.5.0-rc.1. Each package now takes a root-backed
  adapter, mirroring the already-correct pattern.
- **SCIM `PATCH /Groups/{id}`** silently discarded member-write errors,
  always returning 200 even when the storage write failed.
- **Admin `GET /audit`** classified bad-cursor errors by substring-matching
  `err.Error()` instead of `errors.Is`. Added a proper `ErrBadCursor`
  sentinel.
- **`storage/mysql.MoveTOTPSecret`** treated any error from its existence
  check (not just "no rows") as "primary already has a secret," which could
  silently delete a secondary user's real TOTP secret on a transient DB
  error.
- **`storage/postgres.UpdateAgentLastActive`** and **six `storage/mysql`
  methods** (`UpdateSessionAuthLevel`, `SetSessionActiveOrganization`,
  `UpdateSAMLConnectionRow`, `UpdateGroup`, `UpdateAgentLastActive`,
  `UpdateAgentCredentialLastUsed`) now return `storage.ErrNotFound` instead
  of silently succeeding on a missing row.
- **`mysql.Migrate()` failed entirely against MySQL 8.4** (the current MySQL
  major version): several migrations used `TEXT/BLOB DEFAULT ''`, which 8.4
  rejects, and the statement splitter mis-handled a semicolon appearing
  inside a SQL comment. Migrations now apply cleanly end-to-end.
- **`identitylink.MergeAccounts`** partial-failure behavior documented and
  tested: a failure partway through its four move steps is safe to retry
  with the same IDs.

## [2.5.0-rc.1] - 2026-06-22

The "consumer feedback" release. Closes the three highest-impact friction points raised in the 2026-06-22 consumer-feedback session: the hook surface for lifecycle events, opt-in automatic tenant provisioning, and a unified RFC 7807 error envelope across all auth/RBAC middleware. All additions are fully additive: downstream code compiles unchanged.

This is a release candidate so consumers can road-test the new surface (LifecycleHooks contract, TenancyConfig auto-provisioning, error envelope shape) before the stable v2.5.0 tag. The remaining hook wiring (passkey, SAML, OnPasswordChange, OnMFAEnabled, OnTokenIssued, OnOrgSwitch) and the selective re-exports work (#79) ship in subsequent v2.5.x patches without API change.

### Added

- **`Config.LifecycleHooks` surface (#76, partial).** New optional hook bundle
  lets consumers react to authentication-lifecycle events without forking
  handlers or wrapping endpoints at the HTTP boundary. Six hook fields land
  (`OnSignup`, `OnSignin`, `OnPasswordChange`, `OnMFAEnabled`, `OnTokenIssued`,
  `OnOrgSwitch`), plus `SignupMethod` and `MFAKind` enums. Errors and panics
  are recovered and logged; the triggering request never fails. This release
  wires `OnSignup` and `OnSignin` at the password, magic-link, and OAuth
  provider callback paths. The remaining hook points (passkey, SAML
  signup; password change; MFA enable; token issuance; org switch) ship
  incrementally in v2.5.x without API change. Magic-link consume and OAuth
  callback both distinguish new vs returning users via an internal flag so
  OnSignup only fires when the user row was actually created. See
  `LifecycleHooks` doc comment for semantics.
- **`Auth.UserByID` (#77).** Public lookup that previously forced
  consumers to reach into storage directly. Forwards to `Storage.UserByID`.
- **`Config.Tenancy` auto-provisioning (#77).** New `TenancyConfig` lets
  consumers opt into automatic personal-organization creation on signup.
  When `Tenancy.AutoCreatePersonalOrg = true` and `Organizations` is
  enabled, every signup automatically creates a personal organization,
  adds the user as its owner, and sets the session's active organization
  to it. Closes the SQL-seeding friction the consumer feedback flagged.
  `PersonalOrgNameFn` and `PersonalOrgSlugFn` knobs override the defaults
  (`user.Email` and `"personal-" + lowercased ULID`). Wired at the same
  three signup paths as the hook surface (password, magic-link, OAuth).

### Fixed

- **`RequireAuth` now emits RFC 7807 problem+json on 401 (#78).** Previously
  `RequireAuth` and `RequirePendingOrFull` wrote plain-text bodies (`"unauthorized"`)
  while `RequirePermission` already emitted RFC 7807, forcing frontends to
  special-case the 401 path. All three middlewares now share a single envelope:

  ```
  HTTP/1.1 401 Unauthorized
  Content-Type: application/problem+json
  WWW-Authenticate: Session realm="theauth", error="auth.unauthenticated"

  {"type":"https://theauth.dev/problems/auth.unauthenticated",
   "title":"Unauthorized","status":401,
   "detail":"Missing or invalid session","code":"auth.unauthenticated"}
  ```

  Two distinct codes are surfaced so frontends can distinguish "log in" from
  "complete second factor":

  - `auth.unauthenticated` for no session cookie or failed validation.
  - `auth.step_up_required` for pending_2fa sessions that still need TOTP or WebAuthn verify.

  `RequirePermission` 500 paths also moved off plain text (`rbac.disabled`,
  `rbac.internal_error`) for the same reason. Tracked in milestone v2.5.0.

## [2.4.0] - 2026-06-22

The "enterprise security profile, supply chain hardening, and storage portability"
release. v2.4 closes the FAPI 2.0 baseline by combining PAR (RFC 9126), JAR
(RFC 9101), and JWT-Bearer client authentication (RFC 7523) in a single release.
A new MySQL 8.x backend, a public `storagetest` contract suite, CIBA backchannel
authentication (RFC 9509), and a CLI migration tool for Cognito and Auth0 round
out the release. All additions are fully additive: downstream code compiles
unchanged.

### Added

- **MySQL 8.x storage backend (#62).** `storage/mysql` implements `theauth.Storage`
  and `OAuthServerStorage` with full parity with the existing postgres backend.
  The adapter uses `sqlc`-generated queries targeting MySQL 8.x dialect. All
  dialect translations (e.g., `ILIKE` to `LIKE BINARY`, `gen_random_uuid()` to
  `UUID()`, advisory locks to `GET_LOCK`) are handled internally. Enable the
  contract test gate by setting `THEAUTH_MYSQL_CONTRACT=1` when running
  `go test ./storage/mysql/...` against a live MySQL instance. The contract suite
  (`storagetest.Run`) is the same set used by the postgres adapter, so parity
  is enforced mechanically.
  - Current parity caveats: `postgres.Migrate` pattern not yet mirrored; operators
    apply the `storage/mysql/migrations/` SQL files manually or via their
    migration runner. Advisory lock serialization is weaker than Postgres
    serializable transactions; avoid concurrent migrations.

- **Cognito + Auth0 migration CLI (#63).** New `cmd/theauth-migrate/` binary
  with sub-commands `cognito` and `auth0` exports users from AWS Cognito (CSV
  or JSON input) and Auth0 (Management API or bulk export) into an intermediate
  JSON bundle, then applies the bundle to any theauth-go storage backend.
  - Two-stage design: `export` then `apply` lets operators diff and validate
    the bundle with `theauth-migrate validate` before touching production storage.
  - Auth0 path preserves bcrypt password hashes and triggers transparent
    re-hashing with Argon2id on next successful login. Enable with the new
    `PasswordPolicy.AllowLegacyBcrypt = true` config flag during the migration
    window; disable once active users have been re-hashed.
  - Build: `go build ./cmd/theauth-migrate`.

- **PAR (RFC 9126) + JAR (RFC 9101) for FAPI-adjacent profile (#64).**
  Pushed Authorization Requests and JWT-Secured Authorization Requests are now
  supported by the OAuth 2.1 AS.
  - PAR: `POST /oauth/par` accepts the full authorization request body, stores
    it under a `urn:ietf:params:oauth:request_uri` handle (9-character random
    suffix), and returns the handle with a 60-second TTL. The authorize endpoint
    accepts the `request_uri` parameter and rejects raw parameters when PAR is
    required (`PARConfig.Required = true`).
  - JAR: the authorize endpoint verifies `request` JWTs signed by the client's
    registered public key (`JARConfig.AllowedAlgorithms`, default ES256/RS256).
    The `request` JWT must contain `iss`, `aud`, `exp`, `iat`, `nbf`, and the
    standard authorization parameters.
  - PAR + JAR together reach the FAPI 2.0 Security Profile baseline when
    combined with the JWT-Bearer client authentication added in #65. See
    the PAR + JAR concept page in the docs site for the flow narrative.
  - New config: `AuthorizationServerConfig.PAR *PARConfig`,
    `AuthorizationServerConfig.JAR *JARConfig`.
  - Passes the zero-dependency mcpresource contract: mcpresource gains no new
    transitive deps from this change.

- **JWT-Bearer client auth + grant + token exchange polish (#65, RFC 7523).**
  The AS now accepts JWT client assertions (`client_assertion_type=
  urn:ietf:params:oauth:client-assertion-type:jwt-bearer`) as a client
  authentication method alongside `client_secret_post` and `client_secret_basic`.
  - Issuers are registered via the new `TrustedJWTIssuer` config type; a
    `SubjectMapper` callback maps the JWT subject to a theauth client ID.
  - JWT-Bearer grant (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`):
    exchange an external JWT (e.g., a Kubernetes ServiceAccount token) for a
    theauth access token without a prior interactive auth step.
  - Token exchange polish: `requested_token_type` parameter is now respected
    per RFC 8693; the response `issued_token_type` is set explicitly.
  - Primary use case: Kubernetes workload identity. A Pod authenticates with
    its projected ServiceAccount token; the AS verifies the OIDC issuer and
    mints a scoped access token for the target resource. See the JWT-Bearer
    concept page in the docs site.
  - New config: `AuthorizationServerConfig.JWTBearer *JWTBearerConfig`.
  - Passes the zero-dependency mcpresource contract: no new transitive deps.

- **CIBA -- backchannel authentication, RFC 9509 (#66, Poll + Ping modes).**
  The CIBA profile lets a consumption device (e.g., a call center agent or voice
  assistant) authenticate a user via a separate authentication device (e.g., a
  phone push notification) without a browser redirect.
  - `AuthenticationDevice` interface: implement `Notify(ctx, req CIBARequest)
    error` to deliver push notifications, voice prompts, or any out-of-band
    channel.
  - Poll mode: the client calls `POST /ciba/token` periodically using the
    `auth_req_id` returned by `POST /ciba/bc-authorize`. Returns
    `authorization_pending` until the user approves (or `access_denied` on
    denial).
  - Ping mode: client registers a `client_notification_endpoint`; theauth-go
    POSTs the token to that endpoint when the user approves. No polling required.
  - When to use: IoT device pairing, voice-channel step-up, call center
    agent-assisted authentication, TV/speaker without a keyboard.
  - New config: `AuthorizationServerConfig.CIBA *CIBAConfig`.

- **`storagetest` public contract suite (#58).** Any custom storage adapter can
  now be verified against the canonical theauth-go contract by calling
  `storagetest.Run(t, factory)` from its test file:
  ```go
  func TestConformance(t *testing.T) {
      storagetest.Run(t, func() theauth.Storage { return mystorage.New() })
  }
  ```
  The suite covers 12 functional areas (sessions, passwords, oauth clients,
  refresh tokens, JWKS rotation, agents, delegations, CIBA, storagetest
  idempotency, error sentinel conformance, concurrent writes, and audit
  append-only). Both in-tree adapters run this suite in CI.

- **`Config.RequireState bool` (#64, RFC 9700 BCP).** When true, the AS rejects
  `/authorize` requests without a non-empty `state` parameter. Default false
  preserves backwards compatibility.

- **`PasswordPolicy.AllowLegacyBcrypt bool` (#63).** Opt-in to accept bcrypt
  password hashes imported from Auth0 (and similar systems). When a user
  authenticates, theauth-go detects the bcrypt PHC prefix, verifies with bcrypt,
  and re-hashes with Argon2id on success. Disable this flag once the migration
  window closes.

### Changed

- **`AuthorizationServerConfig` extended with new optional sub-configs (additive).**
  `PAR *PARConfig`, `JAR *JARConfig`, `JWTBearer *JWTBearerConfig`,
  `CIBA *CIBAConfig`. All nil by default; nil means the feature is disabled.
  Existing config structs compile and run unchanged.

- **Token exchange response now sets `issued_token_type` explicitly (#65).**
  Previously the field was omitted. It is now set to
  `urn:ietf:params:oauth:token-type:access_token` per RFC 8693 section 2.2.1.
  The field was not part of any guarantee in previous releases, so this is
  classified as a bug fix rather than a breaking change.

### Fixed

- **`gofmt` fixup on `jwtbearer.go` and `par_serialise.go` (#68).** Two files
  landed in #64 and #65 with minor formatting inconsistencies. No logic change.

### Tests

- **Root test file count: 35 to 27 (#67).** Extracted
  `internal/theauthtest/` helper package (test fixtures, JWT minting helpers,
  request builders) consumed by the remaining root tests. Reduces root noise
  and makes per-package test helpers importable without init-time side effects.

- **Performance regression CI gate (#59, 12 benchmarks).** `benchgate` now runs
  on every PR. Compares benchmark results with `benchstat`; any benchmark
  regressing beyond the 25% default threshold fails the CI check. The diff is
  posted as a PR comment. Baseline is pinned to the `main` branch. Override
  threshold: `BENCHGATE_THRESHOLD=0.30`.

### Internal

- **Goreleaser + SBOM + Sigstore keyless + SLSA provenance (#57).** Tag pushes
  now trigger `.github/workflows/release.yml`, which runs goreleaser, generates
  a CycloneDX SBOM, signs the SBOM and source archive with `cosign` keyless
  signing (GitHub Actions OIDC identity), and attaches an SLSA level-3
  provenance attestation. Consumers can verify releases with `cosign verify-blob`
  and `gh attestation verify`. See [Releases and Verification](https://theauth.dev/go/security/releases/).

- **MkDocs Material docs site with `mike` versioning (#60).** `docs-site/` now
  builds a versioned docs site deployed to GitHub Pages. The `mike` plugin
  manages version aliases (`latest`, `stable`). The GH Pages workflow deploys
  on every push to `main`. Build locally: `cd docs-site && mkdocs build --strict`.

### Security

- **Supply chain: goreleaser + cosign + SLSA (#57).** Every release artifact
  (source archive, SBOM) is now signed with Sigstore keyless signing via the
  GitHub Actions OIDC identity. SLSA level-3 provenance is attached. Consumers
  can cryptographically verify that a release was built by the official GitHub
  Actions workflow and has not been tampered with post-build. See
  [Releases and Verification](https://theauth.dev/go/security/releases/) for the
  verification commands.

- **Trust documentation (#61).** `docs/THREAT-MODEL.md` (STRIDE analysis across
  all subsystems), `docs/COMPLIANCE-SOC2.md` (AICPA TSC 2017 criteria mapping),
  and `docs/COMPLIANCE-GDPR.md` (GDPR data handling reference and
  operator/controller role clarification) are now in the repository. These
  documents inform operator security assessments and SOC 2 evidence packs.

## [2.3.0] - 2026-06-22

The "MCP wedge deepening and enterprise feature parity" release. Three major
features land here that close the gap with Auth0, Clerk, and Better-Auth:
account linking with mandatory step-up, eight new built-in OAuth providers
(12 total), and pluggable SIEM streaming sinks for enterprise audit log
shipping. Public API stays additive; downstream code compiles unchanged.

### Added

- **Account linking and identity merge (#55).** Users can now bind a new
  authentication method to an existing account, or merge two accounts into
  one, behind mandatory step-up auth.
  - `LinkOAuthToCurrentUser(ctx, sessionID, provider, payload) error` --
    bind a new OAuth provider to the signed-in user.
  - `LinkPasswordToCurrentUser(ctx, sessionID, password) error` -- add a
    backup password to an OAuth-only account.
  - `MergeAccounts(ctx, primaryID, secondaryID, mergeInput) error` --
    destructive merge; moves OAuth accounts, passwords, WebAuthn
    credentials, TOTP secrets from secondary to primary; revokes
    secondary's sessions; cross-references via `merged_into` in the audit
    log.
  - HTTP endpoints under `/account/identities`: POST `/oauth`, GET
    `/oauth/callback`, POST `/password`, POST `/merge`, DELETE
    `/{provider}`.
  - New errors: `ErrIdentityConflict`, `ErrStepUpRequired`,
    `ErrLastAuthMethod` (cannot unlink the last auth method).
  - New audit event types: `identity.linked`, `identity.unlinked`,
    `account.merged`.
  - All methods require a fully-authenticated session (no `pending_2fa`);
    callers receive `ErrStepUpRequired` otherwise.

- **Eight new built-in OAuth providers (#54). Total provider count: 4 to 12.**
  - `provider/apple` -- Sign in with Apple. ES256 JWT client authentication
    minted from a .p8 private key per token exchange. Parse the .p8 file
    with `x509.ParsePKCS8PrivateKey` after `pem.Decode`, not
    `x509.ParseECPrivateKey` (the file is downloadable only once from
    Apple's developer console).
  - `provider/facebook` -- Meta OAuth 2.0 with PKCE; `email_verified`
    conservatively false (Graph API does not attest it).
  - `provider/slack` -- Sign in with Slack via the OpenID Connect
    endpoint.
  - `provider/gitlab` -- GitLab OIDC; `BaseURL` option supports
    self-hosted instances.
  - `provider/bitbucket` -- Bitbucket Cloud OAuth 2.0 with HTTP Basic
    auth on the token exchange per Atlassian spec.
  - `provider/twitch` -- Twitch OIDC; adds the `claims` parameter to
    surface email on the userinfo response.
  - `provider/linkedin` -- Sign In with LinkedIn using OpenID Connect
    (post-2023 `/v2/userinfo` endpoint).
  - `provider/x` -- X (formerly Twitter) OAuth 2.0 with mandatory PKCE;
    `ExchangeCode` returns an error if `codeVerifier` is empty.
  - Each provider ships with its own `examples/oauth-<provider>/`
    minimal demo.

- **SIEM audit streaming sinks (#53).** New `AuditSink` interface on the
  root package lets operators fan out audit events to external systems
  without a polling job. Failed sinks never block the canonical storage
  write; failures increment `Stats.AuditSinkFailed`.
  - `AuditSink` interface: `Stream(ctx, batch []AuditEvent) error` +
    `Name() string`.
  - `AuditConfig.Sinks []AuditSink` -- register zero or more sinks; root
    package wires them through `wiring.go`.
  - Built-in `audit/sinks/otlp` -- OTLP/HTTP logs exporter; deps in its
    own go.mod (root gains zero new transitive deps).
  - Built-in `audit/sinks/splunkhec` -- Splunk HEC envelope, token auth,
    no new deps.
  - Built-in `audit/sinks/webhook` -- generic CloudEvents 1.0 POST with
    `X-CloudEvents-Signature` HMAC-SHA256 header.
  - All three sinks support a `WithRedactor(func(AuditEvent) AuditEvent)`
    option for per-sink PII stripping (stricter than the default).
  - New stats field: `Stats.AuditSinkFailed uint64`.

### Changed

- **Stats counters expanded.** `Stats.AuditSinkFailed` added; existing
  counters unchanged. Per the additive-fields contract, downstream code
  consuming Stats does not need to change.

## [2.2.0] - 2026-06-22

The "production-grade observability and audit closure" release. Three RFC-level
features (CIMD, DPoP, observability adapters), four security closures, four perf
items, +175pp of direct handler coverage on two highest-blast-radius packages,
and an architectural cleanup that brings `theauth.go` from 1,171 LOC under the
500 LOC ceiling. Public API stays byte-stable; every addition is additive.

### Added

- **OAuth Client ID Metadata Documents (CIMD) per MCP spec 2025-11-25 (#42).**
  Clients identify themselves by HTTPS URL; theauth-go fetches and validates
  the metadata JSON on first use, caches with TTL, and applies a configurable
  trust policy. Default policy is `DenyAll` (fail-closed) for fresh deployments.
  Demotes the RFC 7591 DCR registration flow without removing it.

- **RFC 9449 DPoP (Demonstrating Proof-of-Possession) support (#43).** The
  authorization server can now mint sender-constrained access tokens.
  Enable by setting `Config.AuthorizationServer.DPoP = &DPoPConfig{...}`.
  When a client presents a `DPoP` header on the token request, the AS
  verifies the proof JWT (typ, alg, jwk, htm, htu, iat, jti, optional
  nonce) and embeds an RFC 7800 `cnf.jkt` claim in the issued access
  token. The response carries `token_type: "DPoP"` per RFC 9449.
  Resource servers wired with `mcpresource.WithDPoPVerification(...)`
  re-verify the proof on every request, including the `ath` claim that
  binds the proof to the access token. A stolen token cannot be replayed
  without the holder's private key.
  - New public type: `theauth.DPoPConfig` (additive on
    `AuthorizationServerConfig`; nil by default).
  - New mcpresource option: `mcpresource.WithDPoPVerification(algs,
    proofMaxAge, jtiReplayWindow)`. The mcpresource module gains no new
    transitive dependencies.
  - AS metadata now advertises `dpop_signing_alg_values_supported`.
  - Supported proof algs: ES256, ES384, RS256, PS256, EdDSA. HS* and
    `none` are unconditionally rejected.
  - Deferred (forward-compatible): authorization-code binding,
    refresh-token DPoP rotation.

- **Pluggable observability adapters (OTel + Prometheus) (#44).** New
  `Tracer` and `Metrics` interfaces on the root package plus a coalesced
  `Hooks` bundle wired via `Config.Observability`. 10 spans
  (`theauth.oauth.token`, `theauth.oauth.introspect`, agent + delegation
  lifecycle, etc.) and 10 metrics
  (`theauth_oauth_token_latency_seconds{grant_type}`, clientauthcache
  hits/misses/size, ratelimit blocked, audit queue depth, etc.) ship live.
  Example bridges to `go.opentelemetry.io/otel` and `prometheus/client_golang`
  live in `examples/observability-otel/` and `examples/observability-prom/`
  with their own go.mod; root and `mcpresource` go.mod gain zero new deps.

- **Storage migration helper (#32).** `postgres.Migrate(ctx, pool) error`
  embeds the migration SQL files, applies pending versions under an
  advisory lock, and is idempotent on re-run. Downstream consumers can
  delete their own copies of the migration code.

- **`Config.RequireState` knob (#45).** When true, rejects `/authorize`
  requests without a non-empty `state` parameter. Default false preserves
  backwards compatibility. RFC 9700 best-current-practice.

- **`Config.SuppressSecureCookieWarning` knob (#48).** Opt-out for the
  deprecation warning shipped this release ahead of v3.0 default flip of
  `SecureCookie` from `false` to `true`.

- **`mcpresource.Validator.Diagnostics()` (#48).** Returns warnings about
  validator misconfiguration (e.g., neither JWKS URL nor introspect URL
  set). New public types: `mcpresource.Diagnostic`, severity constants.

- **`AuthorizationServerNotConfigured` sentinel error (#50).** Replaces
  six ad-hoc `errors.New(...)` calls in `forwarders_oauth.go`. Use
  `errors.Is(err, theauth.ErrAuthorizationServerNotConfigured)`.

### Changed

- **`theauth.go` LOC: 1,171 -> 383 (#50).** Wiring extracted to `wiring.go`,
  storage interface to `storage.go`, config sub-structs to `config.go`.
  OAuth provider state machine moved to `internal/oauth/service.go`.
  `internal/account/handlers/` and `internal/admin/handlers/` parent
  packages collapsed (handlers now live directly under `internal/account/`
  and `internal/admin/`). Zero public-API impact; downstream code compiles
  unchanged.

- **JWKS rotation is now transactional (#48).** Migration `0015` adds a
  partial unique index `WHERE state='current'`. `Service.RotateSigningKey`
  serializes rotations within a process via a `sync.Mutex`; concurrent
  rotations across processes are guaranteed to leave exactly one current
  key by the database constraint. New optional storage interface
  `JWKSAtomicRotator` lets postgres collapse the rotation into a single
  serializable transaction.

- **Audit redactor uses precomputed lowercase key set (#46).** Replaces
  per-key `strings.ToLower` allocations with `strings.EqualFold` against a
  set built once at construction. Allocs/op drop.

- **`keyedLimiter` uses `sync.RWMutex` + atomic `lastUsed` (#46).** Read
  path no longer needs the write lock; 8-core read-heavy throughput
  improves 5-10x under contention.

- **Chain-walk cache (5s TTL) (#46).** `chainStillActive` cached per agent;
  3+ storage calls per 3-deep chain drop to ~0 within the TTL window.
  Suspend / revoke invalidates the cache via the same plumbing as
  `clientauthcache`.

- **SCIM auth uses a single storage lookup (#46).** `AuthenticateSCIMToken`
  returns the token row; middleware reads from it directly.
  `TouchSCIMTokenLastUsed` runs async via the audit channel-writer pattern.

### Fixed

- **Magic-link endpoint is now rate-limited (#45).** `POST /auth/magic-link`
  applies the same `ipLimit` and `emailLimit` middleware buckets as the
  password endpoints. Was previously the only credential-touching route
  without rate limiting (enumeration vector).

- **PKCE verifier comparison is constant-time (#45).** Replaced `!=` with
  `crypto/subtle.ConstantTimeCompare` in `internal/as/token.go`.

- **`RevokeToken` walks the refresh family (#45).** A revoke now invalidates
  the entire token family via the same `RevokeRefreshTokenFamily` helper
  used by the replay-detection path. RFC 7009 "unknown token returns 200"
  semantics preserved.

- **`InsertOAuthClient` coerces nil text[] slices to empty arrays (#40).**
  Fixes `SQLSTATE 23502 violates not-null constraint` when a caller mints
  an OAuth client with zero-value `RedirectURIs`, `GrantTypes`,
  `ResponseTypes`, or `Contacts`. Most common hit: `CreateAgent` calling
  `MintAgentCredential` on a fresh schema. Same fix applied to
  `UpdateOAuthClient`.

### Tests

- **`internal/saml/handlers` 0% -> 91.4% statement coverage (#47).** 20
  direct table tests covering happy path, signature failure, expired
  `NotOnOrAfter`, wrong audience, and replay on `/saml/acs`. Plus 15
  tests for the 5 CRUD endpoints.

- **`internal/webauthn/handlers` 0% -> 84.5% (#47).** 21 tests covering
  challenge cookie roundtrip, single-use guarantee, register/login Begin
  and Finish, and credentials list / delete.

- **`internal/organizations/handlers` 0% -> 94.0% (#49).** 22 tests for
  the 7 endpoints (create / list / get / activate / clear-active /
  add-member / remove-member) with happy paths and all documented error
  codes.

- **`internal/admin/handlers` 0% -> 81.1% (#49).** 52 tests for
  `requireOrgMatch` middleware plus the 12 admin endpoints.

- **`TestSuspendAgentBustsClientAuthCache` regression guard.** Confirms a
  suspended agent cannot re-authenticate via a cached Argon2 entry within
  the 5-minute cache TTL.

- **`TestJWKSRotationConcurrentSafe` (#48).** 8 goroutines rotate the
  signing key; asserts exactly one `state=current` row at the end.

### Internal

- **PR H1 (#41) test relocation.** 19 root-level `*_test.go` files moved
  into their proper internal packages, ahead of the architectural
  cleanup in #50.

- **`/go.work` lists all 8 examples (#44 follow-up).** Adds `chi-app`,
  `echo-app`, `gin-app`, `mcp-server`, `oauth-multi-provider`,
  `stdlib-app`, `observability-otel`, `observability-prom`.

### Security

- **N1 (security re-audit).** Cache invalidation gap: revoked / suspended
  agents could authenticate via a cached Argon2 entry for up to 5 minutes.
  Closed by an explicit `s.invalidate(cur.ClientID)` call in
  `changeAgentStatus`. Regression test ships.

- **L1-L3 + L5 (security re-audit).** All re-audit lows closed; see Added
  / Fixed entries for #45 above.

- **M3-M5 (security re-audit).** SecureCookie deprecation warning, JWKS
  transactional rotation, mcpresource Diagnostics; see entries for #48.

## [2.1.0] - 2026-06-21

Internal architecture reorganization plus the v2.0 security audit followups.
**The public API is byte-stable with v2.0**: every exported type, function,
and method on `*theauth.TheAuth` keeps the same identifier, signature, and
method set. Downstream consumers compile unchanged. Anyone relying on
unexported symbols via `//go:linkname` or unsafe reflection may break (we
deleted several dead unexported root methods and consolidated forwarders).

### Internal package reorganization (PRs #20 through #28)

The 1.9k-line monolithic root grew to 49 non-test root files at v2.0; PRs
#20 through #28 extracted feature-by-feature implementations into
`internal/<flow>` subpackages while the root kept the public surface as
thin forwarders. PR G (this release) collapsed the remaining one-line
forwarders into four grouped files and removed the dead bridges that
earlier extractions left behind.

- New internal packages added across the refactor: `internal/models`,
  `internal/as`, `internal/as/handlers`, `internal/agent`,
  `internal/agent/handlers`, `internal/delegation`, `internal/session`,
  `internal/password`, `internal/password/handlers`, `internal/totp`,
  `internal/totp/handlers`, `internal/webauthn`, `internal/webauthn/handlers`,
  `internal/magiclink`, `internal/oauth/handlers`, `internal/saml`,
  `internal/saml/handlers`, `internal/scim`, `internal/scim/handlers`,
  `internal/organizations`, `internal/organizations/handlers`,
  `internal/rbac`, `internal/audit`, `internal/account/handlers`,
  `internal/admin/handlers`, `internal/clientauthcache`,
  `internal/jwt`, `internal/chain`, `internal/httpx`, `internal/wavt`,
  `internal/ulid`, `internal/bench`, `internal/samltest`.
- Root non-test `.go` file count: 49 (v2.0) to 28 (v2.1). Public surface
  unchanged.

### Dead code purge (PR G)

PR G deleted seven unused unexported root methods that lost their last
in-tree caller during PRs B through F. Every one was forwarded to a
`*as.Service` or `*<flow>.Service` method that handler packages now reach
directly. None were on the public surface; consumers are unaffected.

- `(*TheAuth).currentSigningKey` (was in `jwks.go`)
- `(*TheAuth).publicKeyByKID` (was in `jwks.go`)
- `(*TheAuth).invalidateClientAuthCache` (was in `as.go`)
- `(*TheAuth).agentBySubjectClaim` (was in `service_agent.go`); the
  `AgentLookup` adapter wired in `theauth.New` now points at
  `a.agentSvc.AgentBySubjectClaim` directly.
- `(*TheAuth).authenticateClient` (was in `service_token.go`)
- `(*TheAuth).finishRegistrationFromRequest` (was in
  `service_webauthn.go`); every handler now wraps the body in
  `http.MaxBytesReader` itself.
- `(*TheAuth).finishLoginFromRequest` (was in `service_webauthn.go`)

### Forwarder consolidation (PR G)

Twenty-one `service_*.go` forwarder files became three grouped files plus
three substantive service files preserved as-is (because they still hold
local logic, not just one-line thunks).

- `forwarders_identity.go`: session, magic-link, password, TOTP,
  WebAuthn, audit.
- `forwarders_oauth.go`: DCR, introspect, revoke, token, token v3 / v4
  grants, AS metadata, protected-resource metadata, authorize.
- `forwarders_enterprise.go`: SCIM, organizations, RBAC, delegation.
- Retained: `service_oauth.go` (OAuth state cache + GC + provider flow),
  `service_agent.go` (`validateAgentConfig` plus the agent CRUD
  forwarders), `service_saml.go` (`toInternal` adapter plus SAML
  forwarders).

Twelve root `handlers_*.go` files became eight: the five thinnest mount
forwarders (oauth, password, totp, webauthn, oauth_server) collapsed
into `mounts_extracted.go`; the six handler files that carry substantive
service adapters (`handlers_account.go`, `handlers_admin.go`,
`handlers_admin_agents.go`, `handlers_organizations.go`,
`handlers_saml.go`, `handlers_scim.go`) plus the top-level `handlers.go`
stay separate.

`errors_v20.go` merged into `errors.go`; `models_v20.go` merged into
`models.go`.

### Security (audit 2026-06-20, shipped in PR #17)

- H1: POST `/oauth/register` Bearer gate now validates the supplied token
  against `AuthorizationServerConfig.RegistrationTokens` under
  `crypto/subtle.ConstantTimeCompare` against pre-hashed sha256 digests.
  The legacy "any non-empty bearer is accepted" behavior is gone. Empty
  and unknown bearers return 401 access_denied. When `RegistrationTokens`
  is empty and `AllowAnonymousRegistration` is false (the default and
  production-recommended state), all registration requests are denied.
- H2: POST `/oauth/register` is now rate limited per source IP. The cap
  defaults to 1 req/min when `AllowAnonymousRegistration` is true (the
  documented public-MCP profile) and 5 req/min otherwise. Operators can
  override via the new
  `AuthorizationServerConfig.RegistrationRateLimitPerMinute` field;
  negative values disable the cap entirely.
- H3: organization-scoped delegation admin (POST
  `/admin/v1/organizations/{orgID}/delegations`) now verifies that
  `body.userId` is a member of the calling admin's organization before
  creating the grant.
- H4: `X-Forwarded-For` is no longer trusted by default. The new
  `Config.TrustedProxies []netip.Prefix` field gates XFF: the header is
  consulted only when the incoming `r.RemoteAddr` is inside one of the
  configured prefixes.
- M2: `AddOrganizationMember` now refuses to demote the last owner of an
  organization.
- M6: the email + password signin path pays the Argon2id verify cost on
  the user-not-found and password-empty branches by verifying against a
  fixed dummy PHC hash synthesized once at `New` time.

### Reliability (PR #18)

- Closed the handleToken / SCIM PATCH / end-to-end AS to mcpresource
  reliability gaps surfaced by the 2026-06 test audit.

### Performance (PR #19)

- `clientauthcache` interposes between the AS handlers and the Argon2id
  client_secret verifier. First verification pays the Argon2id cost; every
  subsequent verification of the same `(client_id, secret_hash)` pair is
  served from the cache until the secret rotates or the entry ages out.
- JWKS key cache: the AES-decrypted Ed25519 private key is decrypted once
  per signing key version (rotation refreshes it) and stashed on
  `*as.Service`. Cold path is unchanged; hot path drops one AES decrypt
  per JWT mint.
- `mcpresource` validator switched from `sync.Mutex` to `sync.RWMutex` on
  the JWKS + introspection caches so concurrent reads no longer serialize.

### Removed in PR G

- Seven unused unexported methods on `*TheAuth` (see "Dead code purge"
  above).
- Twenty-one `service_*.go` files merged into three `forwarders_*.go`
  files (see "Forwarder consolidation").
- Five `handlers_*.go` files merged into one `mounts_extracted.go`.
- `errors_v20.go` merged into `errors.go`.
- `models_v20.go` merged into `models.go`.

### Deferred from the 2026-06-20 audit

Tracked as follow-up issues: M1 (SCIM cross-tenant email fallback), M3
(SecureCookie default), M4 (JWKS rotation transaction), M5 (mcpresource
missing-introspection startup warning), L1-L5, I1-I7.

## [2.0.0] - 2026-06-20

v2.0 ships the OAuth 2.1 Authorization Server, agent identity and
delegation chains (RFC 8693), and the `mcpresource` validator SDK for MCP
servers. Three alpha tags shipped phases incrementally
(`v2.0.0-alpha.1` through `v2.0.0-alpha.3`); `v2.0.0` consolidated them.

### Added in v2.0 phase 5 + 6 (targeted for `v2.0.0`)

- New separately importable Go module: `github.com/glincker/theauth-go/mcpresource`.
  Zero dependencies outside the standard library: a consumer importing the
  package does not transitively pull theauth core or the storage adapters.
  Public surface: `Validator`, `Principal`, `Option`, `New`,
  `PrincipalFromContext`, `WithJWKS`, `WithIntrospection`, `WithCacheTTL`,
  `WithHTTPClient`, `WithClockSkew`, `(*Validator).Middleware`,
  `(*Validator).Principal`. Validates JWT signature against a cached JWKS
  (refreshes on kid miss and at the configured cache TTL), enforces the
  audience claim against the configured resource URI, checks expiry, nbf,
  and iat with a 60 second skew tolerance by default, and walks the RFC 8693
  `act` chain via the AS introspection endpoint so revocations propagate
  inside the configured cache window. On any failure the middleware emits
  HTTP 401 with `WWW-Authenticate: Bearer error="invalid_token",
  resource_metadata="..."` per RFC 6750 + RFC 9728.
- RFC 9728 OAuth 2.0 Protected Resource Metadata: the AS exposes
  `GET /.well-known/oauth-protected-resource` (bare path returns the first
  configured resource) and `GET /.well-known/oauth-protected-resource/{path}`
  (per-resource discovery for multi-resource deployments). The document
  carries `resource`, `authorization_servers`, `bearer_methods_supported`,
  plus `scopes_supported`, `resource_name`, `jwks_uri`, and
  `resource_signing_alg_values_supported`.
- Organization-scoped admin UX under `/admin/v1/organizations/{orgID}`:
  `GET/POST/PATCH/DELETE /agents` and
  `GET/POST/DELETE /delegations`. Gated by the new seeded permissions
  `agents:admin` and `delegations:admin`; both are added to the owner and
  admin default org roles.
- End-user self-service UX under `/account` (enabled via
  `Config.AccountUX`): `GET/POST /agents`, `DELETE /agents/{id}`,
  `GET/POST /delegations`, `POST /delegations/{id}/revoke`. Session-cookie
  gated; cross-user calls return 404 to avoid leaking record existence.
- New seeded RBAC permissions: `agents:admin`, `delegations:admin`.
  Existing consumers see the additional permissions on the next
  `SeedPermissions` call; downstream role definitions that did not pre-grant
  them stay valid (catalog only grows).
- New error sentinels: `ErrAccountUXRequiresAgents`.
- Example `examples/mcp-server/`: standalone runnable demo of the
  mcpresource middleware on a tiny chi server. Shows the one-import claim:
  middleware wiring plus principal extraction in roughly ten lines of Go.
- Audit emission additions: every admin and account mutation emits the same
  events used by the service layer (`agent.created`, `agent.suspended`,
  `agent.resumed`, `agent.revoked`, `agent_credential.minted`,
  `agent_credential.revoked`, `delegation.granted`, `delegation.revoked`).
  No new action names introduced in this PR; the v2.0 phase 3 + 4 catalog
  remains the source of truth.

### v2.0 capability summary

- Phase 1 + 2 (`v2.0.0-alpha.1`): OAuth 2.1 Authorization Server core.
  `/oauth/authorize`, `/oauth/token`, `/oauth/revoke`, `/oauth/introspect`,
  `/oauth/register`, `/oauth/jwks`, `/.well-known/oauth-authorization-server`.
  RFC 9068 EdDSA JWT access tokens. RFC 8707 mandatory audience binding.
  PKCE S256 mandatory. RFC 9700 refresh rotation with family revocation.
  RFC 7591 dynamic client registration.
- Phase 3 + 4 (`v2.0.0-alpha.2`): agent identity and delegation chains.
  Agents (user or org owned) with one-shot client secrets. Delegation grants
  per `(user, agent, resource)`. `client_credentials` grant for agent
  self-tokens. RFC 8693 token-exchange grant with strict scope narrowing,
  strict duration tightening, and a hard chain-depth cap of 3.
  Introspection walks the actor chain on every call.
- Phase 5 + 6 (`v2.0.0`): the consumption side and the operator surface.
  `mcpresource` SDK for MCP servers. RFC 9728 protected-resource metadata.
  Admin and end-user routes for agent and delegation lifecycle.

### Added in v2.0 phase 3 + 4 (released as `v2.0.0-alpha.2`)

- Agents: `Agent`, `AgentCredential`, `AgentOwner`, `CreateAgentInput`,
  `AgentSecret` models. `CreateAgent`, `MintAgentCredential`,
  `RotateAgentSecret`, `ListAgentsByOwner`, `GetAgent`, `SuspendAgent`,
  `ResumeAgent`, `RevokeAgent` service methods. Agent credential kinds:
  `secret` (Argon2id-hashed), `x509`, `jwk`. The X.509 and JWK kinds return
  `ErrNotImplemented` in this phase so callers see a typed error.
- Delegations: `DelegationGrant`, `GrantDelegationInput` models.
  `GrantDelegation`, `ListDelegationsForUser`, `ListDelegationsForAgent`,
  `RevokeDelegation` service methods. Uniqueness on `(user_id, agent_id,
  resource)` enforced at the database layer. Revoking a grant invalidates
  every derived token at the next introspection refresh.
- Grants on `/oauth/token`:
  - `client_credentials` mints an agent self-token (`sub=agent:<id>`,
    `aud` bound to the supplied resource).
  - `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693) accepts a
    user (or agent) `subject_token` plus an agent `actor_token`, looks up
    the matching delegation grant, and mints a new JWT with the nested
    `act` chain (RFC 8693 section 4.1). Chain depth is capped at 3; deeper
    chains are rejected with `invalid_request` "actor chain depth exceeded".
- Introspection now walks the full `act` chain on every call and re-checks
  the delegation grant. Any inactive actor or revoked grant flips
  `active=false`, even on a cache hit.
- AS metadata advertises `client_credentials` and the token-exchange URN in
  `grant_types_supported` whenever `Config.AgentIdentity` is configured.
- Audit emissions added: `agent.created`, `agent.suspended`, `agent.resumed`,
  `agent.revoked`, `agent_credential.minted`, `agent_credential.revoked`,
  `agent.token_minted`, `delegation.granted`, `delegation.revoked`,
  `token.exchanged`.
- Migrations: `0012_agents.up.sql` (agents + agent_credentials),
  `0013_delegations.up.sql` (delegation_grants + audit_events.actor_agent_id).
  Down migrations included.
- Storage interface: `OAuthServerStorage` extended with agent + delegation
  methods. v1.0 root `Storage` interface unchanged. Both in-tree adapters
  (memory + postgres) implement the new methods.
- Errors: `ErrAgentNotFound`, `ErrAgentInactive`, `ErrDelegationNotFound`,
  `ErrDelegationRevoked`, `ErrChainDepthExceeded`, `ErrSubjectTokenInvalid`,
  `ErrActorTokenInvalid`, `ErrNotImplemented`, `ErrAgentRequiresAS`,
  `ErrAgentChainDepthTooHigh`.

### Added in v2.0 phase 1 + 2 (released as `v2.0.0-alpha.1`)

- OAuth 2.1 Authorization Server with `/.well-known/oauth-authorization-server`,
  `/oauth/authorize`, `/oauth/token` (authorization_code + refresh_token),
  `/oauth/revoke`, `/oauth/introspect`, `/oauth/register` (RFC 7591 dynamic
  client registration), `/oauth/jwks` (Ed25519, 30 day rotation). Mandatory
  PKCE S256; mandatory RFC 8707 resource binding; RFC 9068 JWT access
  tokens; RFC 9700 refresh-token rotation with family revocation.
- New config: `AuthorizationServer *AuthorizationServerConfig`. New
  storage extension interface `OAuthServerStorage`. Migrations 0011
  (oauth_clients + authorization_codes + refresh_tokens) and 0014
  (jwks_keys); 0012 / 0013 reserved as placeholders for phase 3 + 4.

## [1.0.0] - 2026-06-20

First production-ready release. Public API frozen per STABILITY.md. From
v1.0 forward, breaking changes require a major bump; minor releases add
optional config fields, new methods, new error sentinels, new audit
actions, and new `Stats` fields without breaking existing callers.

### v0.1 to v1.0 capability summary

- Magic-link sign-in, opaque sessions, pluggable `Storage` (memory + postgres).
- Email + password with Argon2id, password reset via single-use token.
- OAuth 2.0 + OIDC with PKCE S256; built-in GitHub, Google, Microsoft, Discord.
- WebAuthn / passkey registration and discoverable login.
- TOTP second factor with salted SHA-256 recovery codes; session step-up via `pending_2fa`.
- SAML 2.0 Service Provider for enterprise IdPs (per-connection + per-org).
- SCIM 2.0 Users + Groups with eq-only filter and RFC 7644 PATCH.
- Organization multi-tenancy with `active_organization_id` session scope.
- Organization-scoped RBAC with a closed permission catalog and seeded roles.
- Append-only audit log with async batched writes, default redactor, keyset cursor read API.
- Admin HTTP API at `/admin/v1` with RFC 7807 problem+json errors.
- Fuzz tests, race-clean test suite, godoc with examples, finalized `STABILITY.md`.

### Added in 1.0

- RBAC: `permissions`, `roles`, `role_permissions`, `user_roles` tables and the
  matching `Storage` methods. `(*TheAuth).RequirePermission` middleware with a
  per-request cache. `SeedPermissions`, `SeedOrganizationRoles`,
  `GrantRole`, `RevokeRole`, `CreateRole`, `UpdateRole`, `DeleteRole`,
  `PermissionsForUser`, `HasPermission`. Twelve seeded permission constants
  plus the system `super_admin` role (granted out-of-band only).
- Audit log: `audit_events` table with org / actor / action DESC indexes.
  `(*TheAuth).EmitAudit` is non-blocking; the writer goroutine drains in
  batches and flushes on `Close` with a configurable timeout. `Stats`
  exposes four atomic counters (`AuditEmitted`, `AuditWritten`,
  `AuditDropped`, `AuditFailed`). `DefaultRedactor` masks
  `password / secret / token / code / refresh_token / access_token` at any
  nesting depth. Twenty-plus canonical actions emitted across every
  state-changing handler in theauth.
- Admin API: twelve endpoints under `/admin/v1` (overridable via
  `AdminConfig.PathPrefix`). Every endpoint requires `RequireAuth` plus a
  catalog `RequirePermission`. Errors are `application/problem+json` per
  RFC 7807 with a stable `code` extension; keyset pagination on the audit
  read endpoint.
- `(*TheAuth).Start` spawns the writer goroutine; `New` invokes `Start`
  automatically so existing callers do not change. `Close` drains the
  writer with a default 5 second deadline.
- New errors: `ErrAdminRequiresRBAC`, `ErrForbidden`, `ErrUnknownPermission`,
  `ErrRoleInUse`, `ErrNoActiveOrg`, `ErrOrgMismatch`, `ErrRBACDisabled`.
- New `admin` subpackage: RFC 7807 `Write` helper, `Problem` type, keyset
  cursor `EncodeCursor` / `DecodeCursor` codec, reserved problem code
  constants.
- Migrations 0009 (rbac) and 0010 (audit) added under
  `storage/postgres/migrations/`.

### Tradeoffs documented

- Audit writes are async; backpressure drops events with
  `Stats.AuditDropped` incremented. Block-on-backpressure would degrade
  authentication latency under spikes; this is the documented choice.
- Audit insert failures are not retried; `Stats.AuditFailed` is the ops
  signal. A persistent retry queue is an order of magnitude more
  complexity than v1.0 wants to absorb; SOC 2 evidence is better served
  by an external audit sink (planned for v1.x).
- No wildcard permissions in v1.0 (planned for v1.1); the catalog is a
  closed set so the permission check is a single set membership.
- ABAC, hierarchical roles, and time-bound permissions are explicitly
  deferred to v1.x.

### Migrating from v0.7

- `Config.AuditHook` and the synchronous `AuditEvent` shape are removed.
  Set `Config.Audit = &AuditConfig{}` to enable the async writer; existing
  no-op deployments leave it nil and see no behavior change.
- `Storage` gains 16 new methods (14 RBAC + 2 audit). Custom adapters
  built on top of `memory` or `postgres` keep working; in-tree custom
  implementations must implement the new methods. Per the new
  `Storage`-extension rule (STABILITY.md), v1.x will introduce future
  persistence operations behind optional interfaces detected via type
  assertion so this kind of break does not happen again.

## [0.7.0] - 2026-06-20

### Added (v0.7)

- SAML 2.0 Service Provider on top of `github.com/crewjam/saml` v0.5.1.
  Per-connection IdP binding stored in `saml_connections`, signed
  assertions only (raw-XML signature gate before parse), find-or-create
  by `(connection_id, name_id)` with an email fallback, AuthnRequest
  replay tracking with a configurable TTL. Public-facing flow at
  `/auth/saml/{connectionId}/{login,acs,metadata}`. Per-organization
  connection CRUD at `/auth/orgs/{orgId}/saml/connections`.
- SCIM 2.0 provisioning (RFC 7643 + RFC 7644). Users + Groups CRUD,
  discovery endpoints (`ServiceProviderConfig`, `ResourceTypes`,
  `Schemas`), eq-only filter parser, RFC 7644 PATCH (add / replace /
  remove). Bearer auth with sha256-hashed 256-bit tokens, HTTPS
  enforcement, per-organization isolation, idempotent upsert by
  `externalId`. PUT returns 405 (documented deviation; Okta and Azure AD
  default to PATCH). Endpoints live under `/scim/v2/`. Per-organization
  token CRUD at `/auth/orgs/{orgId}/scim/tokens`.
- Organizations multi-tenancy: `organizations`, `organization_members`,
  `sessions.active_organization_id`. Roles: `owner`, `admin`, `member`.
  Single-tenant deployments leave `Config.Organizations` nil and see no
  behavior change.
- Migrations: `0006_organizations`, `0007_saml`, `0008_scim` (additive
  on `users.external_id`, `users.given_name`, `users.family_name`,
  `users.display_name`).
- Audit hook (`Config.AuditHook`): synchronous no-op stub invoked on
  every SCIM mutation and every successful SAML assertion. v1.0 replaces
  the default binding with the real async writer; the consumer-facing
  signature stays stable.
- Test fixtures: `internal/samltest` generates a fresh IdP keypair and
  signs assertions in-process for the SAML end-to-end tests. SCIM tests
  exercise the Okta / Azure AD provisioning cycle (create, patch,
  deactivate, idempotent re-create, delete).

### Added (v0.6 hardening)

- Fuzz tests for every external byte boundary: AES-GCM encrypt and decrypt
  round-trip, decrypt arbitrary input, PKCE verifier to challenge, PKCE
  verifier generation, token hash round-trip, base64 URL decode, session
  cookie parsing, OAuth state cookie parsing, email validation, OAuth
  callback query parameters, and OAuth callback provider name routing.
- Concurrency tests covering the OAuth state map, the in-memory rate
  limiter (same IP and different IP fan-out), and session creation under
  contention. All assertions hold under `go test -race`.
- Benchmark suite under `internal/bench` measuring password sign in,
  session lookup, OAuth callback storage cost, magic link consume, and
  PKCE challenge derivation. Baselines are recorded in
  `internal/bench/BASELINES.md`.
- Four new runnable example apps: `examples/gin-app`,
  `examples/echo-app`, `examples/stdlib-app`, and
  `examples/oauth-multi-provider`, each with a README, single-file
  `main.go`, `go.mod`, `docker-compose.yml`, `.env.example`, and
  `Makefile`.
- Package documentation: `doc.go` added for every package, doc comments
  filled in on previously undocumented exports, runnable `Example`
  functions for the most-used entry points.
- `STABILITY.md` enumerating the stable surface and the rules that
  govern future changes.
- `golangci.yml` enables `godot` and `godox` to keep doc comments
  punctuated and to flag stray `TODO` markers.
- CI workflow now runs a per-target fuzz job (`-fuzztime=10s`) on every
  PR alongside the existing race-enabled test job.

### Post-G follow-up fixes (PRs #30, #31, #33)

After PR G landed, three small follow-ups also shipped in v2.1.0:

- **#30 chore: em-dash sweep** removed 17 surviving em or en dashes from
  comments in `middleware_ratelimit.go`, `handlers.go`, `crypto/`,
  `storage/memory/`, and the related tests. Brings the repo into full
  compliance with the project rule banning em and en dashes anywhere.
- **#31 fix(examples): go.work hygiene** added the five missing example
  modules (`chi-app`, `echo-app`, `gin-app`, `oauth-multi-provider`,
  `stdlib-app`) to `go.work` so all eight examples now build cleanly
  with default workspace settings. Incidental: three SAML-related deps
  (`beevik/etree`, `crewjam/saml`, `russellhaering/goxmldsig`) were
  promoted from indirect to direct in root `go.mod` by `go work sync`.
- **#33 fix(security): cache bust on agent suspend/revoke (N1)** closes
  a v2.1 security re-audit finding: `SuspendAgent` and `RevokeAgent`
  did not call `s.invalidate(cur.ClientID)`, so a revoked agent could
  authenticate via the `clientauthcache` Argon2-verified snapshot for
  up to the 5-minute TTL added in PR #19. The shared
  `changeAgentStatus` now invalidates whenever the new status is not
  active. Regression test:
  `TestSuspendAgentBustsClientAuthCache`.

### Notes

- No new features. Hardening only.
- No public API changes. Existing callers compile and run unchanged.

## [v0.5.0] - 2026-06-19

WebAuthn passkeys, TOTP second factor with recovery codes, session
step-up via `pending_2fa`. See git history for the full set of changes.

## [v0.4.0]

Discord OAuth provider. PKCE-aware flow shared across all four
providers.

## [v0.3.0]

GitHub, Google, and Microsoft OAuth providers. AES-256-GCM at-rest
encryption for provider tokens. Per-IP rate limiter.

## [v0.2.0]

Email and password credentials with Argon2id. Password reset via
single-use token.

## [v0.1.0]

Initial release: magic-link email auth, opaque session tokens with
revocation, chi-friendly middleware, in-memory and Postgres storage
adapters.


[Unreleased]: https://github.com/glincker/theauth-go/compare/v2.15.1...HEAD
[2.15.1]: https://github.com/glincker/theauth-go/compare/v2.15.0...v2.15.1
[2.15.0]: https://github.com/glincker/theauth-go/compare/v2.14.1...v2.15.0
[2.14.1]: https://github.com/glincker/theauth-go/compare/v2.14.0...v2.14.1
[2.14.0]: https://github.com/glincker/theauth-go/compare/v2.13.0...v2.14.0
[2.13.0]: https://github.com/glincker/theauth-go/compare/v2.12.1...v2.13.0
[2.12.1]: https://github.com/glincker/theauth-go/compare/v2.12.0...v2.12.1
[2.12.0]: https://github.com/glincker/theauth-go/compare/v2.11.0...v2.12.0
[2.11.0]: https://github.com/glincker/theauth-go/compare/v2.10.0...v2.11.0
[2.10.0]: https://github.com/glincker/theauth-go/compare/v2.9.0...v2.10.0
[2.9.0]: https://github.com/glincker/theauth-go/compare/v2.8.0...v2.9.0
[2.8.0]: https://github.com/glincker/theauth-go/compare/v2.7.1...v2.8.0
[2.7.1]: https://github.com/glincker/theauth-go/compare/v2.7.0...v2.7.1
[2.7.0]: https://github.com/glincker/theauth-go/compare/v2.6.0...v2.7.0
[2.6.0]: https://github.com/glincker/theauth-go/compare/v2.5.0...v2.6.0
[2.5.0]: https://github.com/glincker/theauth-go/compare/v2.5.0-rc.1...v2.5.0
