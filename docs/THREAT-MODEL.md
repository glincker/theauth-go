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
| Intent cookie | Browser, 10 minutes | Signed, holds no credential. It only says that one sign-in flow asked to be remembered. |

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
- Revocations made outside theauth (direct SQL or direct calls to the storage adapter) are caught only while the session they ended is still stored and marked revoked. A swept dormant session hides it. Revoke through theauth APIs, or call `RevokeSessionFamilyBySession` yourself.
- The intent cookie is bound to the flow that set it and is dropped when a new sign-in starts, so a stale or planted one does not remember another sign-in.

## Connected apps

Scope: the opt-in listing and revocation of OAuth grants (`Config.ConnectedApps`). Usage is in [connected-apps.md](connected-apps.md).

| Threat | Mitigation | Limit |
|---|---|---|
| Reading or revoking another user's grants | The user id comes from the session only and every storage query filters on user and client. Unknown and foreign clients answer the same `404`. | Calling the Go methods with a user id taken from a request removes this. |
| Forged revoke or a stolen app token managing grants | Full session cookie only, the origin check on `DELETE`, and `Bearer` or `DPoP` requests refused. | `DisableCSRFProtection` removes the origin check here as on other account routes. |
| Old evidence minting after a revoke | A watermark is written first and checked on every grant that carries earlier evidence, again after minting, and on introspection. Read failures fail closed. | Evidence is compared by time. Instances whose clocks differ by more than `ClockSkew` can misjudge evidence close to the revocation. |
| Partial failure | The watermark is already in place, the call reports an error and can be repeated. | Rows the failed step left behind stay listed until a retry succeeds. |
| Revoked app keeps calling APIs | Refresh tokens are revoked, introspection reports tokens inactive, and the denylist covers issued access tokens when enabled. | Offline JWT verification accepts a token until `exp`. |
| Silent reconnect | A `ConsentHandler` asks the user again; `OnRevoked` lets the host drop stored consent. | With no handler the client reconnects without a prompt. |
| Paths that are not linked to the app | Subject tokens and assertions older than the revocation are refused, and jwt-bearer requests without a known `client_id` are refused. `RevokeAllConnectedApps` writes a user wide watermark that also covers evidence no stored row names. | Tokens already exchanged under an agent client live until they expire, delegations stay, and a newer jwt-bearer assertion mints again. |
| Hostile client metadata | Only `http` and `https` client and logo URIs are returned. Metadata documents are fetched in parallel, each under its own deadline and all under a shared one, and the listing is rate limited per IP. | Names and logos are self-asserted, so show the CIMD URL host beside the name. Loading a logo tells its host that the page was viewed. |
| Grants with no stored row | Every revoke of a valid client id writes a watermark, even when it answers not found, so jwt-bearer, ID-JAG and opaque tokens and a code exchange in flight are refused. | They are not listed and their token ids are unknown, so only introspecting servers see the revocation before `exp`. |
| Invented jwt-bearer client ids | A presented jwt-bearer `client_id` is authenticated and the token carries the stored id. | A public client has no credential, so a holder of a trusted assertion can name any public client. |
| Orphaned grants of a deleted client | Deleting a client removes its codes and refresh tokens, and creating a client removes any left under its id by an insert that raced the delete. | An insert that lands after the new client is created is not caught. Backchannel and device rows are not covered by the create. |
| Watermark table growth | The route is rate limited per IP and per user, client ids are length bounded, there is one row per user and client id, and rows expire. | A signed-in user can create rows for arbitrary client ids up to the rate limits. The Go method has none. |

## Sign-in notices

Scope: the opt-in notices and "this was not me" link (`Config.SigninNotices`). Usage is in [signin-notices.md](signin-notices.md).

| Threat | Mitigation | Limit |
|---|---|---|
| Silent account takeover | A completed sign-in from an unrecognized browser and password, TOTP and passkey changes send a notice. | Delivery is best effort and not retried. Someone who controls the mailbox can delete the mail. |
| Planted device cookie | Only ids the server minted are recorded, per user. A browser supplied value is never adopted. | Someone who steals the device cookie of a victim and also has a credential signs in without a notice. A `__Host-` cookie name blocks planting by sibling subdomains. |
| Mail scanners following the link | `GET` renders a confirm page and changes nothing. Only `POST` acts. | A scanner that submits forms would sign the user out. |
| Forwarded or leaked link | Single use, expiring, signed and bound to one notice and user, stored only as a hash. It can sign that user out and nothing else: it never signs anyone in or reveals the account. | Anyone holding a live link can sign the user out and sees the sign-in time, device label and address prefix. |
| Guessing or replaying tokens | 256 bit random value plus an HMAC, per-IP rate limit, and one answer for unknown, used and expired tokens. | The token is in the URL, so proxies and access logs can record it. Redact the query of the report route. |
| Cross-site submission | The usual origin check applies, the page sends a CSP that allows only a same origin form post and cannot be framed. | The token, not a cookie, authorizes the action. |
| Content injection in mail and pages | The default mail and the page show a derived device label, never the raw user agent. Page output is escaped. | A custom `Notify` receives the raw user agent and must treat it as untrusted. |
| Privacy of address and location | Notices and report rows hold a /24 or /48 prefix. `Location` receives the full address and runs only when set. | The prefix, device label and location still describe where a person was. Mail is not a private channel. |
| Notification noise | One notice per completed sign-in. Refresh, rotation and step-up send none. Sign-in rate limits and lockouts bound how fast they can be caused. | Clients without cookies, cleared cookies, private windows and IdP-initiated SAML produce a notice each time. Someone who knows a password can make the user receive mail. Frequent noise trains users to ignore real notices. |
| Report without recovery | Sessions, remembered and trusted devices are revoked and `OnReportedNotMe` fires. `ReportRevokesAPITokens` and `ReportRevokesConnectedApps` also revoke API tokens and connected apps. | The password is untouched, and API tokens and OAuth grants are too unless the options are on. Force a password change from the hook. API token device authorizations approved but not redeemed, offline JWT verification until `exp`, organization tokens, agents and delegations are not reached. |
| Requests in flight during a report | Revocations run again right after the link is spent. | A write that lands after the second pass survives. A failed second pass is only logged and audited (`resweep_failed`). |
| Another person's request facts in a notice | Address, device and location are included only on a positive match: the context user, audit actor or reset token owner is the user, none names anyone else, and the change is not marked as by an administrator. | A host that sets the user as actor on an administrator's request leaks that request. |

## Passkey signals and conditional create

Scope: the `passkey_unknown` login answer, the signals endpoint and `WebAuthnConfig.AllowConditionalCreate`. Usage is in [passkey-signals.md](passkey-signals.md).

| Threat | Mitigation | Limit |
|---|---|---|
| Probing which credential ids exist | `passkey_unknown` is off by default, repeats only the id sent and the public RP ID, needs a ceremony cookie and is rate limited per IP. | Someone who already holds a credential id learns whether this server stores it. Ids are random and long. |
| Making a provider drop a valid passkey | The unknown answer needs a positive not found from storage, the credential list is complete or the call fails, and it is served only to its own signed in user. | With `SignalUnknownCredentials` on, a server that shares an RP ID but not the credential store, or a lagging read replica, can report a valid passkey as unknown. The doctor only detects an RP ID that is a parent of the `BaseURL` host. |
| Registration without a user gesture | Off by default. Only a ceremony begun as conditional, bound to a full session created by a password sign-in inside a short window, skips the user presence check. Logins and normal registrations require it. | The server cannot verify that the browser used conditional mediation. Script running in a fresh password session can add a passkey; sign-in notices report it. |

## Captcha

Scope: the opt-in `Config.Captcha`. Usage is in [captcha.md](captcha.md).

| Threat | Mitigation | Limit |
|---|---|---|
| Automated sign-up, credential stuffing and mail flooding | Guarded routes refuse a missing or rejected token before the per email limit and the handler. Hostname and action checks stop a token solved elsewhere or for another form. A provider outage refuses unless `FailOpen` is set, and only for errors marked unavailable. | Solving services and humans pass. Rate limits and throttling still matter. Routes outside the four named ones and the Go API are not checked. With `FailOpen`, anyone who can make the provider time out or answer 5xx passes with any token; each bypass is logged at error level. A 429 answer is a rejection, so a spent quota locks users out instead. |

## Email change

Scope: the opt-in `Config.EmailChange`. Usage is in [email-change.md](email-change.md).

| Threat | Mitigation | Limit |
|---|---|---|
| Account takeover with a stolen session | A request needs authentication no older than `RecentAuth`. A verified current address is told at once, and gets an undo link after the change. Confirming ends every session, remembered device, trusted device, pending magic link and reset token. | A thief who can re-authenticate (knows the password or holds the factor) passes the recency check. With `DisableOldAddressNotice` the owner gets no mail and no undo. |
| A change left pending through account recovery | Revoking all sessions, a password change or reset, a forced password change, disabling the account and a sign-in report delete the pending change. The confirm link also dies with the session that asked for it. | Recovery that bypasses the library (writing to storage directly) leaves the record, but still ends the link if it revokes that session. |
| Defeating the undo with a second change | Each undo link restores its own previous address whatever happened since, and cancels the pending change and every later undo link. | Changes older than `UndoTTL` cannot be reversed. |
| Claiming the old address during the undo window | While an undo link is live, password signup, magic link signup, OAuth signup, SAML provisioning, `CreateUser` and other users' changes cannot take that address. | SCIM provisioning, admin API creation, imports and direct storage writes are trusted paths and are not blocked. The undo then fails and is audited as `user.email_change_undo_blocked`. |
| Undo used by a hostile holder of the old mailbox | The link is single use, expires after `UndoTTL` (72 hours by default) and is only ever sent to a verified previous address. With `AllowUndoCancel` (off by default) a recently authenticated session can withdraw the links that led to the current address (`CancelEmailChangeUndo`). | Until it expires or is cancelled, the previous mailbox can take the account back. By default it cannot be cancelled. |
| Cancelling the owner's undo | Off by default: the method refuses and the route is not mounted. With `AllowUndoCancel` it needs a live session authenticated within `RecentAuth`, passes the origin check, is audited as `user.email_change_undo_cancelled`, and every address that held a cancelled link is always mailed. | With `AllowUndoCancel`, an intruder who made the change and can authenticate again, for example through the new mailbox, can cancel the link before the owner uses it. The owner is told, but the link is gone. A lost mail is only visible as `user.email_change_delivery_failed`. |
| What the attacker left behind | Undo ends sessions and devices again, removes passkeys, TOTP, linked OAuth identities, API tokens and connected apps added since the change was requested (all recovery codes), and with `Config.AccountState` forces a password reset before the next sign-in. | Credentials added before the request or merged in from another account stay, as do unexchanged authorization codes and device approvals. Without `AccountState` a password set by the attacker keeps working. |
| Enumeration of registered addresses | A request answers the same, and does the same work before answering, whether the new address is free or taken. Mail is sent off the request path and nothing is sent to a taken address. | Password signup already reports a taken address, if it is enabled. |
| Races for one address | The unique email constraint of the store decides, inside the transaction that spends the link. | A failed confirm may have signed the user out first. |
| Pinning your account to someone else's address | The address is only moved after a click from that mailbox, and the page and mail show the masked account being changed. | A recipient who confirms anyway gives the requester an account bearing their address, which the requester may still hold a password for. |
| Undo mail for an address that was never verified | The request notice and the undo link are sent only to a verified previous address, so the owner of a mistyped or borrowed address gets no way into the account. An undo restores the recorded verified state and never marks an address verified. | An account whose address was never verified has no undo and no notice at the old address. |
| Directory managed accounts | Users with a SAML identity, a SCIM external id or membership of an organization with a live SCIM token are refused unless `AllowManagedUsers`. | A directory that provisions without any of those markers is not detected. Use `Allow`. |
| Mail scanners and cross-site posts | `GET` only renders a page. `POST` acts, under the origin check, with a CSP that allows only a same origin form post. | A scanner that submits forms acts on the link. |
| Token theft or guessing | 256 bit random tokens, stored as SHA-256 hashes, single use, expiring, rate limited per IP, one answer for every dead link. | Tokens travel in URLs, so redact the query of these routes in access logs. |
| Disclosure through events | Audit events carry address hashes. | The RISC identifier-changed event carries both addresses to the shared signals receivers whose stream asked for it. |

## Data export

Scope: the opt-in `Config.DataExport`. Usage is in [data-export.md](data-export.md).

| Threat | Mitigation | Limit |
|---|---|---|
| A stolen session or an unattended browser downloads the account's data | Session callers only, recent authentication, a per user hourly limit, `Cache-Control: no-store` and the audit event `user.data_exported`. Secrets, hashes, key material, audit metadata and other users' identifiers and addresses are left out. | A thief who can pass step-up gets the export. `ExportUserData` does no authorization or rate limiting, a shared limiter backend error lets requests through, and whatever `Extra` returns is sent as is. |
| Another site makes the browser download the file or use up the budget | The route requires `Sec-Fetch-Site` `same-origin` or `none`, else a trusted `Origin` or `Referer`, before any budget is spent. | A request with none of those headers passes, so a browser that sends no fetch metadata can be navigated by a page that also suppresses the referrer. |
| Failed or repeated requests | The budget is spent and the export audited only after the file is built, so a failure is neither charged nor recorded as done. | Failed and over budget requests still do the reads and call `Extra`, bounded only by the per IP limit. |
| Other users' data inside the user's audit events | Other ids become `"other"`, address and user agent are left out when another actor performed the request, and app defined `resource` and `tool` target ids are dropped. | Action and event names are exported as recorded. |

## SSO domain verification

Scope: the opt-in `Config.SSODomains`. Usage is in [sso-domains.md](sso-domains.md).

| Threat | Mitigation | Limit |
|---|---|---|
| A tenant claims another company's domain | Proof is a per claim random TXT value, compared exactly. One verified holder per domain, enforced by a unique index. Discovery routes by the verified claim only. | Library methods do not authorize who may claim or verify. |
| A domain changes owner and the old connection keeps it | A new claim that proves its record makes the holder prove its own again, and releases a holder whose record is definitely gone. Rechecks remove verification the same way. | A holder keeps the domain while its record stays published or its lookup fails. Without rechecks it keeps routing until someone else verifies. |
| A tenant's identity provider asserts an address in another domain | With `RequireVerified`, a SAML sign-in whose asserted email domain is not verified for that connection is refused before any account is read or created, and so is one whose NameID resolves to a linked account with an address outside those domains. | Not checked with `RequireVerified` off: SAML still links only an account the connection's organization alone holds, but accounts it provisions are not tied to a proven domain. The doctor reports this at high severity as `sso_domains.unverified_routing`. |
| A connection admin piling up claims | At most `MaxDomainsPerConnection` claims per connection (default 50), and the verify route is rate limited per IP. | The cap is per connection, so more connections allow more claims. |
| DNS spoofing or a poisoned resolver | Names are queried fully qualified, so search lists cannot answer. DNS errors never verify. | The library does no DNSSEC validation. Whoever controls the answers of the configured resolver can verify any domain. Use a validating resolver. |
| Takeover of a lapsed or transferred domain | `RecheckSSODomains` removes verification after `GraceFailures` failed checks, and the new owner can then verify. | Nothing is rechecked unless `RecheckInterval` is set and the method is called. A new registrant who copies the old TXT value keeps the old claim alive. Until the grace runs out the old connection stays verified. |
| A resolver outage unverifies everything | Only a missing or wrong record counts toward the grace. Failed lookups are reported and change nothing, and failures must be consecutive, one per interval across instances. | A zone that only ever fails to answer stays verified until a new claim proves itself and gets a definite answer for the holder. A resolver that wrongly answers that a name does not exist still counts. |
| Enumeration through discovery | The route reads domain claims only, never accounts, answers every miss with one body and is rate limited per IP. | It reveals which domains use single sign-on here and the connection id, which home realm discovery cannot avoid. |
| Lookalike or malformed names | Only ASCII is accepted, checked before lowercasing, so a letter that folds into ASCII is refused. Single labels, addresses and common country second level suffixes are refused. | No public suffix list, and punycode lookalikes are accepted as written. |
| Admin of one organization touching another's claims | Admin routes need `saml:admin` in the path organization; foreign connections and domains are not found. | Library methods take ids and do not authorize. |

## AuthZEN decision point

Scope: the opt-in `authzen` package (`authzen.New`, `authzen.Mount`). Usage is in [authzen.md](authzen.md).

| Threat | Mitigation | Limit |
|---|---|---|
| Anonymous use of the oracle | Authentication is required by construction, an empty caller is refused, and the body is not read before it succeeds. | A custom `AuthenticateFunc` is only as good as its check. |
| Any token holder probing policies | The helpers require the `authzen:evaluate` ability or scope and a bearer token. Cookies, refresh tokens and tokens for another audience are refused. | A caller that holds it may ask about every subject unless `Authorize` is set, which the doctor reports as `authzen.no_authorize`. |
| Enumeration of subjects and resources | Unknown subjects and resources get the same deny as forbidden ones, policy ids and reasons are not sent, `Authorize` refuses a whole batch before evaluating, and requests are rate limited. | `decision_code` tells a network or time restriction apart from a missing permission. `Mount` also charges every batch entry to the caller. The entry budget is per process, and a shared per IP limiter backend error lets requests through. |
| Work amplification through batches | Body, depth, entry and member caps, a per caller entry budget (shared by all API tokens of one owner), and shared maps and policy loads done once per batch. | The `extra` subjects hook, `Authorize`, the audit event and policy evaluation still run per entry. |
| Look alike or alternate spellings of an id | Ids are compared byte for byte and must be Unicode NFC. | Confusable characters from different scripts are different ids and are not detected. |
| Expired access token served from a cache | `AccessTokenAuth` refuses an introspection answer without an `exp` in the future. | The clock of the decision point is trusted. |
| Stolen caller credential | Tokens are checked on every request, so revocation applies at once for API tokens and within the introspection rules for access tokens. Every decision is audited with the caller. | Bearer tokens can be replayed until revoked or expired. |
| Parser disagreement between caller and decision point | Duplicate members, invalid UTF-8, unpaired surrogates, imprecise integers and deep nesting are refused, and names are case sensitive. | A proxy that rewrites the body is trusted. |
| Resource exhaustion | Body, batch and nesting caps, plus rate limits. | A slow `Decider` or policy store is bounded only by server timeouts. |
| Failing open | Decider errors and panics, unrecorded decisions and mapping errors deny. Escalations are denies. | A PEP that treats a non 200 as a permit fails open on its side. |
| Forged attributes | The caller is trusted for what it sends (spec section 11.4). Mapped risk, address and data class members of the wrong type deny. | A caller can lie about or omit attributes. Negated conditions hold when an attribute is absent. |
| Metadata mix up | The identifier is fixed configuration, never taken from the Host header, and must be https. | Signed metadata is not produced. |
| Personal data in logs | Audit events omit context and properties and hash values containing `@`. | Other subject and resource ids are recorded as sent. Responses are not signed. |

## Out of scope here

Rate limiting of AS endpoints and client IP derivation are covered by their own controls (`TrustedProxies`, per-IP limits) and are not changed by this hardening pass.
