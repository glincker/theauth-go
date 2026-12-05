# Security doctor

`(*TheAuth).Doctor(ctx)` inspects the live `Config` and storage and returns a `Report`:
a summary count per severity and a list of findings, most serious first. Findings
carry counts and setting names only, never secrets, tokens or user identifiers.

Checks that need an optional storage capability are skipped when it is missing.

## Use it

```go
rep := auth.Doctor(ctx)
if rep.MaxSeverity().Rank() >= theauth.SeverityHigh.Rank() { /* alert */ }
```

HTTP: `GET /auth/admin/doctor` (needs `Config.APITokens`) returns the report as JSON
to a caller holding the `root` ability, by session or bearer token. See
`ExampleTheAuth_Doctor` in `example_test.go` for reading the report from Go.

CLI, for CI:

```sh
THEAUTH_DOCTOR_TOKEN=... theauth-doctor --server https://auth.example.com --fail-on high
theauth-doctor --server URL --token-file /run/secrets/doctor --format json
```

Exit codes: 0 ok, 1 findings at or above `--fail-on` or a request failure, 2 usage.
Colors are off unless stdout is a TTY (also `--no-color`, `NO_COLOR`).

Optional storage capabilities: `UserCountStorage`, `DoctorAdminLister`,
`DoctorSessionCounter`, `APITokenStorage`, `TOTPStorage`.

## Findings

| ID | Severity | Meaning | Fires when |
| --- | --- | --- | --- |
| `signup.open_no_allowlist` | medium | Public signup open with no domain allow-list | Config.Bootstrap unset (or OpenSignupAfterFirstUser), or OAuth signup open with providers |
| `bootstrap.gate_off_no_users` | critical | No users and bootstrap gate off | Config.Bootstrap nil and user count is 0 (needs UserCountStorage) |
| `network.trusted_proxies_empty` | medium | TrustedProxies empty while rate limiting is on | TrustedProxies empty and per-IP limit or throttle enabled |
| `cookie.insecure_http` | high | Cookie not Secure on plain http, non-localhost | SecureCookie false, BaseURL http, host not localhost |
| `csrf.disabled` | high | CSRF protection disabled | DisableCSRFProtection true |
| `throttle.disabled` | high | Login throttle disabled | LoginThrottle.Disabled true |
| `throttle.lax` | medium | Throttle thresholds very lax | GraceFailures above 20, UserMaxFailures above 50 or MFAMaxFailures above 20 |
| `password.min_length_low` | medium | Minimum password length below 12 | PasswordPolicy.MinLength under 12 |
| `password.no_breach_checker` | info | No breached-password checker | PasswordPolicy.BreachChecker nil |
| `mfa.admin_without_totp` | high | Admins without confirmed TOTP | Storage implements DoctorAdminLister and TOTPStorage, TOTP enabled |
| `mfa.none_enabled` | medium | No second factor enabled | Neither Config.TOTP nor Config.WebAuthn set |
| `session.ttl_long` | medium | Session absolute TTL above 30 days | SessionTTL over 720h |
| `session.no_idle_timeout` | low | No session idle timeout | SessionIdleTimeout is zero |
| `persistent.lifetime_long` | medium | Remembered devices live very long | PersistentSessions IdleTimeout over 30 days or AbsoluteLifetime over 90 days |
| `persistent.idle_missing` | medium | Remembered devices have no effective idle limit | PersistentSessions IdleTimeout not shorter than AbsoluteLifetime |
| `connected_apps.no_consent_handler` | medium | A revoked app can reconnect without asking the user | Config.ConnectedApps set and AuthorizationServer.ConsentHandler nil |
| `connected_apps.access_tokens_expire` | low | Access tokens of a revoked app live until they expire | Config.ConnectedApps set and AccessTokenRevocation off or storage without the denylist |
| `connected_apps.no_clock_skew` | low | A revocation allows for no clock difference | Config.ConnectedApps set and ClockSkew negative (zero means the 2s default) |
| `signin_notices.no_delivery` | medium | Sign-in notices reach nobody | SigninNotices set with no Notify and no EmailSender |
| `email_change.no_delivery` | high | Email change links reach nobody | EmailChange set with no EmailSender |
| `email_change.no_forced_reset` | low | An undone email change keeps the old password | EmailChange with the old address notice on and AccountState off |
| `sso_domains.unverified_routing` | high | SAML sign-in accepts email domains the connection has not proven | Config.SSODomains set and RequireVerified false |
| `authzen.no_rate_limit` | medium | AuthZEN decision point has no rate limit | authzen.Mount with RateLimitPerIP and EntryBudgetPerCaller negative and no Config.RateLimit |
| `authzen.no_authorize` | low | AuthZEN decision point has no Authorize hook | authzen.Mount without Config.Authorize |
| `webauthn.unknown_signal_shared_rpid` | medium | Unknown passkeys are signalled on a shareable RP ID | WebAuthnConfig.SignalUnknownCredentials with an RPID that is a parent of the BaseURL host |
| `captcha.fail_open` | medium | Captcha fails open | Config.Captcha with FailOpen true |
| `captcha.no_hostname` | low | Captcha hostname is not checked | Config.Captcha with an empty CaptchaConfig.Hostname |
| `token.no_expiry` | high | API tokens without expiry | Live tokens with nil ExpiresAt (needs Config.APITokens) |
| `token.expiry_beyond_year` | medium | API tokens valid over a year | Live tokens with lifetime above 365 days |
| `token.root_ability` | high | API tokens holding root | Live tokens whose abilities include root |
| `token.agent_beyond_24h` | medium | Agent tokens valid over 24h | Live agent tokens with lifetime above 24h or none |
| `token.expired_unpruned` | info | Expired tokens still stored | Unrevoked tokens past ExpiresAt |
| `session.expired_unpruned` | info | Expired sessions still stored | Storage implements DoctorSessionCounter and count is above 0 |
| `crypto.encryption_key_missing` | high (low if unused) | EncryptionKey missing or not 32 bytes | High when Providers or TOTP are configured, low otherwise |
| `audit.no_sink` | low | Audit sink not configured | Config.Audit nil or has no Sinks |
| `webauthn.rpid_mismatch` | high | WebAuthn RP ID does not match BaseURL host | RPID is neither the host nor a parent domain of it |
| `redirect.allowlist_empty` | info | No post-login redirect allow-list | Providers or SAML set and OAuthConfig.AllowedReturnTo empty |
| `saml.tracker_in_memory` | low | SAML request tracker is in process memory | Config.SAML set and Config.Stores.Cache nil |
| `oauth.cors_loose` | low | Authorization server CORS is loosely configured | `AuthorizationServer.CORS` allows `*` on Discovery or JWKS together with `AllowCredentials`, or has `Token` on with no exact origin in `AllowedOrigins` |
| `cookie.domain_no_prefix` | medium | Session cookie is shared across subdomains without a name prefix | Config.Cookies.Domain set and the session cookie name has neither `__Secure-` nor `__Host-` |
| `cookie.samesite_none_unpartitioned` | low | SameSite=None session cookie is not Partitioned | Config.Cookies.SameSite is none and Config.Cookies.Partitioned is false |
| `headers.security_off_https` | info | Security response headers are off on an https deployment | BaseURL is https and Config.SecurityHeaders is false |

<a id="signup-open_no_allowlist"></a>
<a id="bootstrap-gate_off_no_users"></a>
<a id="network-trusted_proxies_empty"></a>
<a id="cookie-insecure_http"></a>
<a id="csrf-disabled"></a>
<a id="throttle-disabled"></a>
<a id="throttle-lax"></a>
<a id="password-min_length_low"></a>
<a id="password-no_breach_checker"></a>
<a id="mfa-admin_without_totp"></a>
<a id="mfa-none_enabled"></a>
<a id="session-ttl_long"></a>
<a id="session-no_idle_timeout"></a>
<a id="persistent-lifetime_long"></a>
<a id="persistent-idle_missing"></a>
<a id="connected_apps-no_consent_handler"></a>
<a id="connected_apps-access_tokens_expire"></a>
<a id="connected_apps-no_clock_skew"></a>
<a id="signin_notices-no_delivery"></a>
<a id="email_change-no_delivery"></a>
<a id="email_change-no_forced_reset"></a>
<a id="sso_domains-unverified_routing"></a>
<a id="authzen-no_rate_limit"></a>
<a id="authzen-no_authorize"></a>
<a id="webauthn-unknown_signal_shared_rpid"></a>
<a id="captcha-fail_open"></a>
<a id="captcha-no_hostname"></a>
<a id="token-no_expiry"></a>
<a id="token-expiry_beyond_year"></a>
<a id="token-root_ability"></a>
<a id="token-agent_beyond_24h"></a>
<a id="token-expired_unpruned"></a>
<a id="session-expired_unpruned"></a>
<a id="crypto-encryption_key_missing"></a>
<a id="audit-no_sink"></a>
<a id="webauthn-rpid_mismatch"></a>
<a id="redirect-allowlist_empty"></a>
<a id="saml-tracker_in_memory"></a>
<a id="oauth-cors_loose"></a>
<a id="cookie-domain_no_prefix"></a>
<a id="cookie-samesite_none_unpartitioned"></a>
<a id="headers-security_off_https"></a>

