# Adding persistent sessions to an existing app

This guide takes a running theauth-go app to a working "keep me signed in" checkbox. Reference material is in [persistent-sessions.md](persistent-sessions.md).

Nothing changes for your users until you set `Config.PersistentSessions`.

## 1. Upgrade

Move to v2.14.0 or newer of `github.com/glincker/theauth-go/v2`. If you use SQLite, pin `github.com/glincker/theauth-go/storage/sqlite` as shown in [Install](INSTALL.md).

If you maintain your own storage adapter, implement `theauth.PersistentSessionStorage` and run `storagetest.RunPersistentSessions` against it. `New` fails at startup when the feature is configured and the capability is missing.

## 2. Migrate

| Backend | Migration |
|---|---|
| SQLite | `0043_session_families.sql` |
| Postgres | `0040_session_families` |
| MySQL | `0041_session_families` |

If your service calls `Migrate` at startup, this happens on its own. If you manage the schema yourself, apply the migration before you turn the feature on. It only adds two tables.

## 3. Configure

Create a secret and store it where your other secrets live:

```bash
openssl rand -base64 48
```

Put the setup behind a flag so you can ship the code before you switch it on:

```go
func persistentSessions() (*theauth.PersistentSessionsConfig, error) {
	if os.Getenv("PERSISTENT_SESSIONS") != "on" {
		return nil, nil // feature off, nothing changes
	}
	secret, err := base64.StdEncoding.DecodeString(os.Getenv("THEAUTH_REMEMBER_SECRET"))
	if err != nil {
		return nil, fmt.Errorf("decode THEAUTH_REMEMBER_SECRET: %w", err)
	}
	return &theauth.PersistentSessionsConfig{Secret: secret}, nil
}
```

Assign the result to `Config.PersistentSessions`.

Before you deploy, check:

- Every instance gets the same secret.
- Behind a TLS-terminating proxy, the proxy is listed in `TrustedProxies`. Without that the refresh endpoint answers `insecure_transport`.
- If the frontend is on another origin, it is listed in `TrustedOrigins`. The remember cookie is `SameSite=Lax`, so that origin must be on the same site as the auth routes.
- `SessionTTL` is well below the idle timeout (the defaults are 24 hours and 30 days).

## 4. Add the checkbox

Send the choice with the sign-in, and send it when unchecked too.

```html
<label>
  <input type="checkbox" id="remember">
  Keep me signed in
</label>
```

```js
await fetch("/auth/email-password/signin", {
  method: "POST",
  credentials: "include",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    email,
    password,
    remember: document.getElementById("remember").checked,
  }),
});
```

For OAuth buttons, add `?remember=1` or `?remember=0` to the `/auth/providers/{name}/start` link. Magic link and passkey requests take the same field on their first request. Custom flows use `WithRememberMethod`; see [custom flows](persistent-sessions.md#custom-flows).

## 5. Refresh and retry on the client

Without this step the checkbox has no visible effect. When an API call returns 401 with code `session_expired`:

1. `POST /auth/session/refresh` with `credentials: "include"`, once.
2. On 200, retry the original call once.
3. On 401 or 403, go to sign-in.
4. On a network error, 429 or 5xx, stay put and try again later.

A working `fetch` wrapper is in the [client contract](persistent-sessions.md#client-contract). Server-rendered pages call `RefreshFromRequest` in the page gate instead. Mobile and other non-browser clients need to keep both cookies and send an `Origin` header that matches `BaseURL` or `TrustedOrigins`.

If your client currently redirects to sign-in on any 401, change it before you turn the flag on.

## 6. Show the devices

Add a "your devices" screen on top of the built-in routes:

- `GET /auth/session-families` to list. Mark the entry with `current: true`.
- `PATCH /auth/session-families/{id}` with `{"label": "..."}` to rename.
- `DELETE /auth/session-families/{id}` to sign that device out. Deleting the current one clears both cookies.
- `POST /auth/session-families/{id}/forget` to stop remembering it without ending its current session.

If you already have a sessions list, note that it and the device list differ: a remembered device whose session has expired still appears in the device list (`live: false`). For a "sign out everywhere else" button, `POST /auth/sessions/revoke-others` ends other sessions and other devices.

## 7. Decide your policy

| Question | Setting |
|---|---|
| Should some accounts never be remembered? | `Eligible` |
| Should some users get shorter lifetimes? | `Limits` |
| Is there a reason to refuse a refresh, such as a suspended tenant? | `Check` |
| Should users hear about a reused token? | `OnReuse` |
| Should SAML users be remembered? | `AllowSAML`, off by default |

Start with the defaults unless you have a concrete reason. The doctor flags lifetimes above 30 days idle or 90 days absolute.

## 8. Roll it out

1. Deploy with the migration applied and the flag off.
2. Ship the client change from step 5. It does nothing while the feature is off, because `session_expired` is never sent.
3. Turn the flag on in staging. Sign in with the box checked, delete the session cookie in the browser, reload, and confirm a single refresh followed by the retried request.
4. Turn it on in production, with the checkbox visible. To limit it to a group of users first, return false from `Eligible` for everyone else.
5. Watch for `session.reuse_detected` audit events. A steady stream can mean some client is dropping `Set-Cookie` headers or restoring old cookies.

## Turning it off again

Unset `Config.PersistentSessions` and deploy. The refresh and device routes disappear, existing remember cookies stop working, and users sign in again when their current session ends. Sessions already issued stay valid until they expire.

The rows stay in the database. While the feature is off, password changes and other revocations do not update them. If you might turn it back on, empty both tables first (`session_families` and `session_family_tokens`, with the `theauth_` prefix on SQLite). Otherwise old remember cookies that have not expired can work again.
