# Persistent sessions

Status: Experimental. The API may change in a minor release ([stability](STABILITY-AND-SECURITY.md)).

Persistent sessions are the "keep me signed in" checkbox. A sign-in that asks for it gets a second, long-lived cookie next to the normal session cookie. When the session dies, the client trades that remember cookie for a new session and a new remember cookie.

Use it when people come back after your session TTL has passed (24 hours by default) and you would rather not stretch that TTL to weeks. Skip it for kiosks, shared terminals and anything where a returning browser should always prove who it is again.

The feature is off unless you set `Config.PersistentSessions`, and it ships in the next release. If you are adding it to a running app, start with [MIGRATING-TO-PERSISTENT-SESSIONS.md](MIGRATING-TO-PERSISTENT-SESSIONS.md).

## Enabling it

```go
secret, err := base64.StdEncoding.DecodeString(os.Getenv("THEAUTH_REMEMBER_SECRET"))
if err != nil {
	return nil, fmt.Errorf("decode THEAUTH_REMEMBER_SECRET: %w", err)
}

auth, err := theauth.New(theauth.Config{
	Storage: store,
	BaseURL: os.Getenv("BASE_URL"),
	PersistentSessions: &theauth.PersistentSessionsConfig{
		Secret: secret,
	},
})
```

Generate the secret once (`openssl rand -base64 48`) and keep it in your secret store. Do not put it in source.

| Field | Default | Meaning |
|---|---|---|
| `Secret` | none, you must set it | At least 32 bytes. Derives each rotated token. Every instance needs the same value. |
| `PreviousSecrets` | none | Older secrets, still accepted for replays inside the grace window. Each at least 32 bytes. |
| `IdleTimeout` | 30 days | A device unused for this long ends. Must be longer than `SessionTTL`. |
| `AbsoluteLifetime` | 90 days | A device ends this long after the original sign-in. Refreshing never moves it. |
| `Grace` | 30 seconds | How long the previous token still returns the same successor. At most 5 minutes. Zero means the default. |
| `CookieName` | `theauth_remember` | Must differ from the session cookie name. |
| `RefreshRateLimitPerIP` | 60 | Refresh requests per minute per client IP, counted apart from `RateLimitPerIP`. |
| `AllowSAML` | false | Allow SAML sign-ins to be remembered. |
| `Eligible` | nil | Return false to refuse remember for a sign-in. |
| `Limits` | nil | Shorten the two lifetimes per user. |
| `Check` | nil | Your own veto on each refresh. |
| `OnReuse` | nil | Called after a reused token ended a device. |

`New` fails if the secret is too short, a duration is negative, `IdleTimeout` is not longer than `SessionTTL`, `Grace` is over 5 minutes, the cookie name collides with the session cookie, or your storage does not implement `PersistentSessionStorage`.

The remember cookie is `HttpOnly`, `Path=/` and always `SameSite=Lax`, whatever `Config.Cookies.SameSite` says. It takes `Domain` and `Secure` from your cookie settings (see [cookies.md](cookies.md)). Because of `Lax`, a frontend on a different site than the auth routes will not send it on `fetch` calls. A `__Host-` prefix on `CookieName` works when cookies are Secure; the companion intent cookie, which uses `PathPrefix` as its path, then takes the `__Secure-` prefix instead.

The idle timeout counts from the device's last rotation, or from the first request made with a refreshed session. Later requests on the same session do not extend it. Keep `SessionTTL` well below `IdleTimeout`. `New` and `SetPersistentSessionLimits` refuse an idle timeout that is not longer than `SessionTTL`. A shorter value from `Limits` is applied as given, and such a device can expire while its user is active.

The security doctor reports `persistent.lifetime_long` when `IdleTimeout` is over 30 days or `AbsoluteLifetime` is over 90 days, and `persistent.idle_missing` when `IdleTimeout` is not shorter than `AbsoluteLifetime`. See [SECURITY-DOCTOR.md](SECURITY-DOCTOR.md).

## Asking to be remembered

The library remembers a sign-in only when the request asks. The library's sign-in routes read:

- a `remember` field in a JSON body (a real boolean) or in an `application/x-www-form-urlencoded` body (`1`, `true`, `on`, `yes`, or `0`, `false`, `off`, `no`),
- `rememberMe` as an accepted alias,
- or `?remember=1` in the query string, which wins over the body.

Some sign-ins take more than one request. For those, an explicit `remember: true` on the first step sets a signed intent cookie (`theauth_remember_intent`, with `Path` set to `PathPrefix`) that lasts 10 minutes and holds no credential. It is bound to that flow (the pending session, the OAuth state, the passkey challenge or the magic link email), and only a later step of the same flow picks it up.

| Sign-in path | Where to put the choice |
|---|---|
| Password sign-in and sign-up | The body of the sign-in or sign-up request. |
| Password, then TOTP or a recovery code | The password request. The intent cookie carries it across the second step. |
| OAuth redirect | `?remember=1` on `/auth/providers/{name}/start`. |
| Magic link | The body of `POST /auth/magic-link`. The user has to open the link in the same browser within the 10 minutes. |
| Passkey | The begin request of the ceremony. |
| SAML | Needs `AllowSAML`. The identity provider posts back cross-site, so the intent cookie does not come with it; the choice has to be on the ACS request itself. |

Starting a new sign-in drops any earlier intent, whether or not it sends the field. A later step with no field inherits the intent of its own flow, and an explicit `false` there clears it.

The library never remembers these: pending second-factor sessions, sessions tied to an upstream credential (`Session.CredentialID`, as with credential-bound session links), the `/auth/session-link/consume` route, and the replacement session issued by a password change.

Each remembered sign-in adds one device entry (a session family).

`Eligible` runs when the device is created and can refuse it:

```go
Eligible: func(ctx context.Context, in theauth.RememberEligibility) bool {
	// in.Method is password, mfa, passkey, magic_link, oauth, saml, signup,
	// programmatic, or the name you passed to WithRememberMethod.
	return in.UserID != demoUserID && in.Method != "oauth"
},
```

If creating the device fails in storage, the sign-in still succeeds without a remember cookie, and the library logs a warning.

### Custom flows

For a flow of your own, such as an emailed code, mark the context before the session is issued and write the cookie afterwards.

```go
func finishEmailCode(a *theauth.TheAuth, w http.ResponseWriter, r *http.Request, userID theauth.ULID, remember bool) error {
	ctx := theauth.WithRememberMethod(r.Context(), remember, "email_code")
	token, err := a.IssueSessionByUserID(ctx, userID, r.UserAgent(), r.RemoteAddr)
	if err != nil {
		return err
	}
	// Your code already writes the session cookie for programmatic sign-ins.
	writeSessionCookie(w, token)
	if rt, expires, ok := theauth.RememberFromContext(ctx); ok {
		a.SetRememberCookie(w, rt, expires)
	}
	return nil
}
```

`WithRemember(ctx, true)` does the same without naming the method. `RememberFromContext` reports `false` when it has no token, for example because `Eligible` refused.

If you drive TOTP from Go, note that `VerifyTOTP` upgrades the pending session in place and issues nothing new. To remember that sign-in, call `RotateSession` on the returned session under a `WithRemember` context, which is what the HTTP route does.

## Client contract

When a route guarded by `RequireAuth` rejects a request that carried a remember cookie, the 401 has code `session_expired` instead of `auth.unauthenticated`. The client then does this:

1. `POST {PathPrefix}/session/refresh` once, with cookies and an `Origin` header (browsers send `Origin` on their own).
2. If that returns 200, retry the original request once.
3. If it returns 401, show the sign-in page. A 403 `refresh_denied` also means this device cannot continue for now.
4. On a network error, a 429 or a 5xx, keep the user where they are and try later. Never send them to sign-in for these. `refresh_unavailable` is a 503 with `Retry-After`.

```js
let refreshing = null;

function refreshSession() {
  refreshing ??= fetch("/auth/session/refresh", { method: "POST", credentials: "include" })
    .finally(() => { refreshing = null; });
  return refreshing;
}

export async function authFetch(url, options = {}) {
  const init = { ...options, credentials: "include" };
  const res = await fetch(url, init);
  if (res.status !== 401) return res;
  const body = await res.clone().json().catch(() => null);
  if (body?.code !== "session_expired") return res;

  const refreshed = await refreshSession(); // a network error throws, so no redirect
  if (refreshed.ok) return fetch(url, init);
  if (refreshed.status === 401 || refreshed.status === 403) {
    window.location.assign("/signin");
  }
  return res;
}
```

The retry assumes you can send the request body twice, which holds for strings and `FormData` but not for streams. If you set `Config.ErrorResponder`, read the code from your own body shape.

## The refresh endpoint

`POST {PathPrefix}/session/refresh` takes no body. It reads the remember cookie and, if present, the session cookie.

- **Origin check.** `Origin` (or `Referer` when `Origin` is absent) must match `BaseURL` or `TrustedOrigins`. With neither header, `Sec-Fetch-Site: same-origin` is required. This check ignores `DisableCSRFProtection`, because the remember cookie alone is enough to mint a session.
- **Transport.** With `Secure` cookies (`SecureCookie`, or an https `BaseURL`), the route refuses plain http. Behind a proxy that terminates TLS, list the proxy in `TrustedProxies` so its `X-Forwarded-Proto: https` counts.
- **Rate limit.** `RefreshRateLimitPerIP`, separate from the sign-in limit, because every open tab may refresh at once.
- **No hidden rotation.** No auth middleware rotates a remember token. Only this route, `RefreshSession` and `RefreshFromRequest` do.

A success is 200:

```json
{"ok": true, "rotated": true, "sessionExpiresAt": "...", "rememberExpiresAt": "..."}
```

`rotated: false` means the request already held the live session of this device. No cookies change.

| Status | Code | What happened | Cookies |
|---|---|---|---|
| 401 | `remember_invalid` | No token, an unknown one, or a device that ended or was forgotten. | Remember cookie cleared. |
| 401 | `remember_expired` | Idle timeout or absolute lifetime passed. | Remember cookie cleared. |
| 401 | `remember_reused` | An old token came back and ended the device. | Both cleared. |
| 403 | `refresh_denied` | The account is disabled, deleted or has to change its password (this ends the device), or `Check` said no. | Kept. |
| 503 | `refresh_unavailable` | A temporary failure. Nothing was revoked. | Kept. |
| 403 | `csrf_origin_rejected` | The origin check failed. | Kept. |
| 403 | `insecure_transport` | Plain http with Secure cookies. | Kept. |

In Go, match the first five with `errors.Is` against `ErrRememberInvalid`, `ErrRememberExpired`, `ErrRememberReused`, `ErrRefreshDenied` and `ErrRefreshUnavailable`.

### Rotation, grace and reuse

Each refresh replaces both tokens and revokes the old session.

- The **previous** token, presented within `Grace` of the rotation, returns the same successor. Parallel tabs or instances that refresh at once end up with identical cookies.
- If the previous token arrives after `Grace` and nothing ever used the successor, the library assumes a lost response and rotates once more.
- Any other old token counts as reuse. The library revokes the device and its session, runs `OnReuse` and emits a `session.reuse_detected` audit event.

### Server-rendered page gates

`RefreshFromRequest` is the server-side version for a page that should not flash the sign-in screen. It returns the request's live session, or refreshes from the remember cookie and writes both new cookies to `w`.

```go
func gate(a *theauth.TheAuth, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, user, err := a.RefreshFromRequest(w, r)
		switch {
		case errors.Is(err, theauth.ErrRefreshUnavailable):
			w.Header().Set("Retry-After", "1")
			http.Error(w, "try again shortly", http.StatusServiceUnavailable)
		case err != nil:
			http.Redirect(w, r, "/signin", http.StatusSeeOther)
		default:
			renderFor(w, r, user, next)
		}
	})
}
```

Methods other than GET and HEAD must pass the same strict origin check. Call it only where the `Set-Cookie` headers reach the browser: if a rendering layer drops them, the browser keeps the old token and can later trip reuse detection. With the feature off it returns `ErrPersistentSessionsDisabled`.

Non-browser callers can use `RefreshSession(ctx, theauth.RefreshInput{...})` and handle the tokens themselves. A result with `Rotated: false` carries empty token fields.

## Managing devices

| Go | HTTP (under `PathPrefix`) |
|---|---|
| `ListSessionFamilies(ctx, userID, currentSessionID)` | `GET /session-families` |
| `RenameSessionFamily(ctx, userID, familyID, label)` | `PATCH /session-families/{id}` with `{"label": "Work laptop"}` |
| `RevokeSessionFamily(ctx, userID, familyID)` | `DELETE /session-families/{id}` |
| `ForgetSessionFamily(ctx, userID, familyID)` | `POST /session-families/{id}/forget` |
| `RevokeOtherSessionFamilies(ctx, userID, keepSessionID)` | none |
| `RevokeSessionFamilyBySession(ctx, sessionID)` | none |

The routes require a full session and act only on the caller's own devices. Another user's id returns 404 (`ErrStorageNotFound` in Go). `RevokeSessionFamilyBySession` takes no user id, so check the caller's permission yourself.

The list response is `{"devices": [...]}`. Each entry has `id`, `sessionId`, `live`, `persistent`, `current`, `method`, `label`, `deviceLabel`, `userAgent`, `ipPrefix`, `signedInAt`, `lastUsedAt`, `idleDeadline` and `absoluteDeadline`. The list includes dormant devices (`live: false`) that can still refresh. A label can hold up to 100 bytes.

Forgetting a device turns remember off and leaves its current session running until it ends. Revoking ends both now.

## Policy

`Limits` runs at sign-in and on every rotation. It can only shorten: the library ignores longer values, zero keeps the configured value, and a device keeps the shortest idle timeout and expiry it has received.

```go
Limits: func(ctx context.Context, in theauth.RememberLimitsInput) theauth.RememberLimits {
	if isAdmin(ctx, in.UserID) {
		return theauth.RememberLimits{IdleTimeout: 24 * time.Hour, AbsoluteLifetime: 7 * 24 * time.Hour}
	}
	return theauth.RememberLimits{}
},
Check: func(ctx context.Context, in theauth.RefreshCheckInput) (theauth.RefreshDecision, error) {
	state, err := billingState(ctx, in.User.ID)
	if err != nil {
		return theauth.RefreshDeny, err // 503, device kept
	}
	switch state {
	case "paused":
		return theauth.RefreshDeny, nil // 403, device kept
	case "banned":
		return theauth.RefreshRevoke, nil // 403, device ended
	}
	return theauth.RefreshAllow, nil
},
OnReuse: func(ctx context.Context, fam theauth.SessionFamily) {
	notifyUserOfReuse(ctx, fam.SessionID, fam.DeviceLabel)
},
```

`Check` runs after the built-in user checks, on every refresh that would hand out cookies. A `rotated: false` refresh keeps an existing session and does not call it. An error from `Check` answers `refresh_unavailable` and revokes nothing.

Calling `SetPersistentSessionLimits(idle, absolute)` changes the defaults at runtime, in the instance you call it on. New devices use them at once. An existing device picks up a shorter value at its next rotation and ignores a longer one.

## What ends a device

- Logout (`DELETE {PathPrefix}/sessions/current`), even with nothing but the remember cookie, and OIDC end session.
- Revoking a device, a session that belongs to one (including a session the device rotated away from a moment ago), other sessions, or every session of a user (`RevokeSessionFamily`, `RevokeOtherSessionFamilies`, `RevokeSession`, `RevokeOwnedSession`, `RevokeOtherSessions`, `RevokeUserSessions` and their routes).
- Password change (every device, the current one included), password reset and a forced password change.
- Removing TOTP.
- Disabling or deleting the account.
- SCIM deactivation from the user's last organization and admin API session revocation, through their audit events. When SCIM removes a user from one organization but others remain, it revokes only the sessions active in that organization, and the devices behind exactly those sessions end at once.
- An account merge ends every device of the account that was merged away.
- A shared signals session revocation.
- Session cap eviction. A refresh also counts against the cap: in reject mode a refresh over the cap answers `refresh_denied` and keeps the device; in evict mode it evicts the oldest other session.
- A new sign-in in the same browser. The earlier device's remember cookie is replaced or cleared and its family ends, so a browser never holds two accounts' devices.
- `Check` returning `RefreshRevoke`.
- Token reuse.
- The idle timeout or the absolute lifetime.

A refresh never switches accounts: when the request also carries a live session of another user, it answers `remember_invalid` and clears the remember cookie; a live session of the same user makes the refresh a no-op. If the device was revoked, forgotten or has expired, a refresh beside a live session also answers `remember_invalid` and clears the cookie.

If storage fails while ending a device, the library still revokes the sessions and tokens the call was meant to end, then returns the error. Logout answers 500 but clears the session cookie and keeps the remember cookie, so a retried logout can end the device. `ChangePassword` still records the change and fires its hooks, but returns the error and issues no replacement session.

## What a refreshed session is

It keeps the sign-in method (`AuthMethods`), the original `AuthTime` and the original sign-in time as `CreatedAt`. It is not elevated, it does not count as fresh authentication for `RequireRecentAuth`, and it starts with no active organization. A refresh never asks for a second factor again.

Audit actions: `session.family_created`, `session.refreshed`, `session.reuse_detected` and `session.family_revoked` (with a `reason`).

## Storage

Your adapter needs the `PersistentSessionStorage` interface. The in-tree memory, SQLite, Postgres and MySQL stores do. If you wrote your own, run the contract suite:

```go
func TestPersistentSessions(t *testing.T) {
	storagetest.RunPersistentSessions(t, newStore(t))
}
```

`AdvanceSessionFamily` has to be a single conditional write, so that all instances agree on one rotation.

| Backend | Migration | Tables |
|---|---|---|
| SQLite (`storage/sqlite`, upgrade this module too) | `0043_session_families.sql` | `theauth_session_families`, `theauth_session_family_tokens` |
| Postgres | `0040_session_families` | `session_families`, `session_family_tokens` |
| MySQL | `0041_session_families` | `session_families`, `session_family_tokens` |

Storage holds only SHA-256 hashes of remember tokens. Family rows also hold the user agent, IP address and label. Only `Config.PersistentSessions` reads these tables, so rolling the code back leaves them unused. Dropping them signs every remembered device out.

## Running more than one instance

Give every instance the same `Secret`. To change it without 503s during a rolling deploy:

1. Deploy the new value in `PreviousSecrets` everywhere.
2. Swap: new value in `Secret`, old one in `PreviousSecrets`.
3. After the grace window, drop the old one.

The library checks stored remember tokens by hash, so changing the secret does not sign anyone out. Only `Secret` signs the intent cookie, so a multi-step sign-in that straddles the swap may finish without remember. If a secret leaked, replace it and also revoke the remembered devices (see the [threat model](THREAT-MODEL.md#persistent-sessions)).

## Trade-offs

- A token stolen and replayed within the grace window (30 seconds by default) gets the same successor as the real client, and nothing flags it at that moment.
- The lost response rule allows exactly one extra rotation from the previous token after the grace window, if the successor was never used. A thief who replays that token before the real client returns gets one session. The real client's next refresh then trips reuse detection and ends the device.
- Concurrent refresh responses carry identical cookie values and `Expires`. Their `Max-Age` may differ by a second.
- A refresh notices revocations made outside theauth (direct SQL, or internal paths that emit no audit event) only while storage still holds the session they ended, marked revoked. After a sweep or delete removes that session, a dormant device looks untouched. Revoke through the theauth APIs.

## Tests

`integration/persistent_sessions_test.go` covers the disabled default, config validation, the CSRF and transport rules, the `session_expired` code, logout racing a refresh and storage outages. `conformance/persistent-sessions` holds language neutral scenarios for rotation, grace, reuse, lost responses, expiry, revocation paths and device management. Run them with `go test ./integration/ -run 'Persistent|RememberRoutes'`. The passkey sign-in scenario runs real WebAuthn ceremonies against a software authenticator in `integration/softauthn_test.go`. The Go harness skips the login approval and account recovery legs, because theauth-go has neither flow.
