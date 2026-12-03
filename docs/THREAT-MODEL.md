# Authorization server threat model

Scope: the OAuth 2.1 / MCP authorization server (`AuthorizationServerConfig`), its storage, and the `mcpresource` validator. This page records what each control defends against and where the limits are.

## Credentials at rest

| Secret | Stored as | Notes |
| --- | --- | --- |
| Authorization code | SHA-256 hex of the code | Hashed in every backend (memory, postgres, mysql) by the service before it reaches storage. A database read yields nothing redeemable. Migration 0019 drops any plaintext codes still in flight (60 second TTL). |
| Refresh token | SHA-256 of the token | Rotated on every use. |
| Client secret | Argon2id PHC string | Hashes below the current cost are upgraded on login. |
| Signing keys | AES-GCM sealed | Key from `Config.EncryptionKey`. |

Earlier revisions of this document said codes were hashed; before 0019 they were not.

## Authorization code replay

A code is single use. If an already redeemed code is presented again, the server revokes every refresh token family first issued from it (RFC 6749 section 4.1.2) and, when the access token denylist is on, the access tokens too. Storage adapters opt in by implementing `RevokeRefreshTokensByAuthCode`; the in-tree adapters do. Without it, replay is still rejected but earlier tokens survive.

## Sender-constrained tokens (DPoP, RFC 9449)

- A refresh token minted for a DPoP-bound grant stores the key thumbprint (`dpop_jkt`). Every refresh must carry a proof from the same key, and the new tokens stay bound. A missing or foreign proof is `invalid_dpop_proof` and does not consume the token. There is no downgrade to Bearer.
- Token exchange (RFC 8693) with a DPoP-bound subject token needs a proof from the bound key and the issued token inherits `cnf.jkt` and `token_type=DPoP`.
- The expected `htu` is built from the configured issuer. `X-Forwarded-Proto` and `X-Forwarded-Host` are not consulted, so a proof minted for another origin does not pass.
- Custom storage adapters must persist `RefreshToken.DPoPJKT` and `AuthCodeHash`. An adapter that drops them silently loses refresh binding.

## Revocation

- `/oauth/revoke` only acts on tokens issued to the authenticated client (RFC 7009 section 2.1). A mismatch answers 200 and does nothing, so one client cannot probe or kill another's tokens.
- Access tokens are stateless JWTs. Setting `AuthorizationServerConfig.AccessTokenRevocation` turns on a store-backed `jti` denylist whose entries live until the token's own `exp`. Revocation, code replay and token exchange consult it, and introspection reports revoked tokens inactive. Off by default.
- Limit: resource servers that verify JWTs locally never see the denylist. They must introspect, or rely on the short access token TTL.

## Client registration

- Client ID Metadata Documents are the preferred path (MCP authorization spec 2026-07-28). Fetches are SSRF-guarded: non-public addresses refused at dial time, no redirects, no proxy, 5 KiB body cap by default, concurrent fetches of one URL collapsed into one, failures cached briefly (`NegativeCacheTTL`). The `client_id` URL must have a path and no userinfo, fragment or dot segments.
- Dynamic Client Registration is deprecated by that spec and kept for compatibility. `registration_endpoint` is advertised only when `RegistrationTokens` or `AllowAnonymousRegistration` is set.
- Redirect URIs (DCR and CIMD) must be `https`, `http` on a loopback host with any port (RFC 8252 section 7.3), or a reverse-DNS private-use scheme. `javascript:`, `data:`, `file:` and dotless custom schemes are refused.
- Authorization responses carry `iss` (RFC 9207) and metadata sets `authorization_response_iss_parameter_supported`.

## Error disclosure

Server faults on OAuth endpoints return a generic `server_error` description. Detail goes to the log only.

## Resource server and sinks

- `mcpresource` requires `typ: at+jwt` (RFC 9068) by default. `WithAllowMissingTyp()` tolerates an absent typ for servers that omit it; a wrong typ is always rejected. The same rule applies inside the AS (`jwt.Verify`; `jwt.VerifyOpts` has the tolerant mode).
- `mcpresource` accepts only EdDSA, ES256 and RS256 access tokens. The key type must match the header `alg`, RSA keys under 2048 bits are dropped, and `aud` may be a string or an array that contains the resource URI. `RequireScope` and `RequireStepUp` enforce per-route scope and `acr` or `auth_time` requirements; `ToolSecurity` metadata in `tools/list` is advisory and not enforcement.
- The JWKS cache serves stale keys during an outage only up to `WithJWKSMaxStale` (default 1 hour), then fails closed.
- Webhook audit sink signatures cover `"<unix-seconds>." + body`, with the timestamp in `X-CloudEvents-Timestamp`. `webhook.Verify` checks the MAC in constant time and rejects timestamps outside a window (default 5 minutes), which bounds replay of a captured delivery.

## Persistent sessions

Scope: the opt-in "keep me signed in" feature (`Config.PersistentSessions`), which sits next to cookie sessions and is separate from the authorization server. Usage is in [persistent-sessions.md](persistent-sessions.md).

### Assets

| Asset | Held where | Notes |
|---|---|---|
| Remember token | `HttpOnly`, `SameSite=Lax` cookie in the browser | A family id plus a random or derived verifier. Storage keeps only SHA-256 of the verifier, for the current and past generations. |
| Refreshed session token | Session cookie | Derived like the remember token. Stored hashed, as every session token is. |
| `PersistentSessions.Secret` | Your secret store, every instance | Derives successor tokens and signs the intent cookie. |
| Intent cookie | Browser, 10 minutes | Signed, holds no credential. It only says that the next sign-in asked to be remembered. |

### Threats and mitigations

| Threat | Mitigation | Limit |
|---|---|---|
| Database read | Only verifier hashes are stored. | Family rows expose user agent, IP address and label. |
| Cookie theft | The token rotates on every refresh. Devices have an idle timeout and an absolute lifetime counted from the original sign-in. Users and admins can revoke a device. | Until it rotates or ends, a stolen remember cookie can mint a session. |
| Replay of an old token | Any token older than the previous one, or a previous one whose successor was used, revokes the family and its session, emits `session.reuse_detected` and calls `OnReuse`. | See the grace and lost response items below. |
| Parallel use | Rotation is one conditional write, so instances agree on a single successor. Requests inside the grace window get identical cookies without any plaintext being stored. | A thief inside the window is indistinguishable from a second tab. |
| CSRF on refresh | POST only, with a strict `Origin`, `Referer` or `Sec-Fetch-Site: same-origin` check that `DisableCSRFProtection` does not turn off. | `TrustedOrigins` are trusted to refresh. The page gate `RefreshFromRequest` also refreshes on GET and HEAD. |
| Interception in transit | With Secure cookies, refresh over plain http is refused unless a `TrustedProxies` address reports https. | A proxy listed there is trusted to report the scheme honestly. |
| Session fixation | A remember token is minted by the server for a session it has just issued; a client cannot choose one. Each refresh creates a new session id and token and revokes the old session. | Anyone who can write cookies for your domain, such as a hostile sibling subdomain, is outside what a cookie can defend against. |
| Quiet privilege gain | A refreshed session keeps the original methods, `AuthTime` and sign-in time. It carries no step-up elevation and never counts as fresh authentication. | A refresh does not repeat the second factor. |
| Access after the account changes | Logout, session and device revocation, password change and reset, forced password change, TOTP removal, disable, delete, SCIM deprovisioning, admin revocation and shared signals end families. Every rotation or replay rechecks the user and runs `Check`. | See revocations outside theauth below. |
| Logout racing a refresh | The family is revoked before its session. A refresh that loses the race fails its conditional write, or sees the revocation on its final read and revokes the session it made. | This ordering covers revocations that act on the family. |
| Forced sign-out by revoking a family | Revocation needs a token from the family's history, an authenticated session of the owner, or server side access. A guessed family id with a wrong verifier is rejected and revokes nothing. The refresh route has its own per-IP limit. | Whoever holds any past token of a family can end that device. This is the intended response to theft. |
| Outage turned into mass logout | Storage errors and `Check` errors answer `refresh_unavailable` and revoke nothing. | Users cannot refresh until the dependency returns. |
| Secret compromise | The secret alone yields no session: stored hashes cannot be reversed and derivation also needs a presented token. `PreviousSecrets` allows rotation without downtime. | The secret together with any past token of a family lets an attacker compute later tokens and session tokens derived under it. Replace the secret and revoke the remembered devices. |

### Residual risks

- A token stolen and replayed within the grace window after a rotation (30 seconds by default) gets the same successor.
- The lost response rule allows one extra rotation from the previous token after the grace window when the successor was never used. A thief who replays it before the real client returns gets one session; the real client's next refresh then trips reuse detection.
- Revocations made outside theauth (direct SQL, or internal paths that emit no audit event) are caught only while the session they ended is still stored and marked revoked. A swept dormant session hides it. Revoke through theauth APIs.
- Session cap eviction is noticed at the device's next refresh.
- A request that sends no `remember` field inherits an unexpired intent cookie in that browser. Clients should send the field explicitly.

## Out of scope here

Rate limiting of AS endpoints and client IP derivation are covered by their own controls (`TrustedProxies`, per-IP limits) and are not changed by this hardening pass.
