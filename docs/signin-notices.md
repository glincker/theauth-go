# Sign-in and security notices

Opt-in notices that tell a user about a sign-in from a new browser and about security changes, with a "this was not me" link on sign-in notices. Off by default: with `Config.SigninNotices` nil, no route, cookie, query or notice is added.

## Turn it on

```go
a, err := theauth.New(theauth.Config{
    Storage:       store,                 // must implement KnownDeviceStorage
    BaseURL:       "https://app.example.com",
    EncryptionKey: key,                   // or set SigninNotices.Secret
    EmailSender:   sender,
    SigninNotices: &theauth.SigninNoticesConfig{},
})
```

A runnable version is `Example_signinNotices` in [`example_test.go`](../example_test.go).

## Configuration

| Field | Default | Meaning |
| --- | --- | --- |
| `Notify` | nil | Delivers a `SigninNotice`. When nil, a plain text mail goes to the user through `Config.EmailSender`. |
| `Events` | all | Kinds to send. A filtered sign-in still records the device. |
| `ReportLinkTTL` | 7 days | Lifetime of a "this was not me" link. |
| `Secret` | derived from `EncryptionKey` | Signs report links, at least 32 bytes, shared by every instance. One of the two is required. Changing it voids outstanding links. |
| `DeviceCookieName` | `theauth_device_id` | Cookie that recognizes a browser. |
| `DeviceCookieTTL` | 400 days | How long an unused device stays recognized. |
| `DeviceIDsPerCookie` | 5 | How many accounts one browser stays recognized for. At most 10, `New` refuses more. |
| `Location` | nil | Optional `func(ctx, ip) string` to describe a client address. |
| `NotifyWithoutDevice` | false | Treat a sign-in made through the Go API, with no request, as a new device. |
| `SendTimeout` | 10 seconds | Bounds one delivery, and the device lookup on the sign-in path. |
| `CloseTimeout` | 30 seconds | How long `Close` waits for sends still running. |
| `ReportRateLimitPerIP` | 10 per minute | Budget of the report endpoint. |
| `ReportRevokesAPITokens` | false | A report also revokes the user's API tokens. Needs `Config.APITokens`. |
| `ReportRevokesConnectedApps` | false | A report also revokes the user's connected apps. Needs `Config.ConnectedApps`. |

## Events

| Kind | Sent when | Report link |
| --- | --- | --- |
| `new_device_signin` | A completed sign-in from a browser the user has not used | Yes |
| `password_changed` | Password change, reset, admin reset, or a password added to an account | No |
| `mfa_enabled`, `mfa_disabled` | TOTP enrollment confirmed or removed | No |
| `passkey_added`, `passkey_removed` | A passkey is registered or deleted (`Details["credential_id"]`) | No |
| `email_changed` | Your code calls `NotifySecurityEvent` | No |

A `SigninNotice` carries an id, the user id, the kind, the time, the user agent, the client address masked to /24 (IPv4) or /48 (IPv6), the optional location, and details. It never carries the full address or the email address. The user agent, address prefix and location describe only the user's own actions: they are included only when the signed in user in the context or `AuditMetadata.ActorUserID` is that user (a password reset by mailed token counts too), and left out when neither is set, when either names someone else, or when `Details["by"]` is `admin` (an admin password reset, including one run from your own panel). When you call `NotifySecurityEvent` or a Go API method yourself, set `AuditMetadata.ActorUserID` to include them.

Send your own events through the same channel:

```go
err := a.NotifySecurityEvent(ctx, userID, theauth.NoticeEmailChanged, map[string]string{"source": "settings"})
```

The default mail goes to the address stored at the moment of the call, so call it before you replace the address if the old one must be told. The default mail does not include `Details`. With notices off the call does nothing. An unknown user returns `ErrStorageNotFound`.

## What counts as a new device sign-in

The notice fires once per completed sign-in: password without a second factor, the TOTP or recovery code step that finishes a password sign-in, magic link, OAuth, passkey and SAML. It does not fire for signup (the first device is recorded silently), a pending second factor, a persistent session refresh, session rotation, step-up, a password change that reissues the session, or a session link.

Recognition uses a random id in an `HttpOnly`, `SameSite=Lax` cookie. Storage keeps only its SHA-256, per user. A sign-in with no id the user is known by is new: the server mints a fresh id and records it. An id the browser sent is never recorded, so a planted cookie cannot make a later sign-in look familiar. The cookie holds one id per account that signed in on the browser (newest first), so a shared browser does not look new each time someone switches.

When you enable the feature on an existing app, each user's next sign-in counts as new. Clients that do not keep cookies are new on every sign-in.

Sign-ins made through the Go API (`VerifyTOTP`, `FinishPasskeyLogin`, `FinishSAMLLogin` and so on) from your own handlers carry no device cookie. They send nothing unless `NotifyWithoutDevice` is set, and then every one of them counts as new.

### SAML

The identity provider returns the browser with a cross-site POST, which carries no Lax cookie. When SAML login starts at `GET {PathPrefix}/saml/{id}/login` over https, the ids are copied into a short-lived `SameSite=None; Secure` cookie (`<DeviceCookieName>_saml`) scoped to the SAML path, read back on the ACS post and cleared. It authenticates nothing, and only a `POST` to exactly `{PathPrefix}/saml/{id}/acs` whose sole cookie is this one skips the origin check. An IdP-initiated login, or SAML over plain http, has no way to bring the ids back and is reported as new each time.

## "This was not me"

The link is `{BaseURL}{PathPrefix}/signin-notices/report?token=...`.

| Request | Result |
| --- | --- |
| `GET` | A confirm page. It changes nothing, so mail scanners that follow links are harmless. |
| `POST` (form or `{"token": "..."}`) | Signs the user out everywhere. Form posts get a page, JSON posts get `{"ok":true}`. |
| Unknown, used or expired token | `410`, with code `report_link_invalid` for JSON. The three cases look the same. |

The POST revokes every session and remembered device (persistent session family) of the user, revokes trusted devices, revokes API tokens and connected apps when configured (below), forgets the reported device, emits `session.revoked` and `signin.reported_not_me`, and calls `LifecycleHooks.OnReportedNotMe`. The link is spent only after every revocation succeeded, so a `500` can be retried. Right after spending it the revocations run a second time, so a session written by a request that was already in flight (a refresh or a rotation) does not survive. A failure of that second pass cannot be retried through the spent link: the response is still success, the error is logged and `signin.reported_not_me` carries `resweep_failed`. The route follows the same origin check as other cookie bearing POSTs and has its own per-IP limit.

### API tokens and OAuth grants

Signing out does not end access the intruder created for later: an API token they minted, or an OAuth client they authorized. Both are left alone by default. Turn on revocation with:

```go
SigninNotices: &theauth.SigninNoticesConfig{
    ReportRevokesAPITokens:     true, // needs Config.APITokens
    ReportRevokesConnectedApps: true, // needs Config.ConnectedApps
},
```

`New` refuses either field without its feature. API tokens means every live token the user owns, including the user's own legitimate ones and agent tokens delegated by the user. Connected apps runs `RevokeAllConnectedApps`: a user wide watermark refuses all OAuth evidence issued so far, and every client with a stored code, refresh token, device authorization or CIBA request, listed as a connected app or not (`MaxApps` does not limit it), is revoked like `RevokeConnectedApp`, so its audit event and `OnRevoked` run. `SigninReport.APITokensRevoked` and `SigninReport.ConnectedAppsRevoked` tell the hook what that request revoked (credentials revoked by an earlier attempt that ended in a `500` are not counted again), and `signin.reported_not_me` carries `api_tokens_revoked` and `connected_apps_revoked`. The confirm and done pages name what is revoked and, when the feature is configured but the option is off, what is not.

What these options do not reach: a device authorization approved but not yet redeemed in the API token device flow (until the code expires), access tokens that a resource server verifies offline (until `exp`), organization owned tokens, registered agents and delegations. An access token that no stored row names (a jwt-bearer token, for example) is refused by introspection but its client is not listed in `ConnectedAppsRevoked`.

The report never changes the password. Whoever signed in may still know it, so use the hook to force a change:

```go
LifecycleHooks: &theauth.LifecycleHooks{
    OnReportedNotMe: func(ctx context.Context, u *theauth.User, r theauth.SigninReport) error {
        return auth.SetMustChangePassword(ctx, u.ID, true) // needs Config.AccountState
    },
},
```

The hook is observe-only: an error or panic is logged and does not change the response.

## Delivery

Delivery runs in the background and never fails or delays the action that caused it, beyond the device lookup on a sign-in. `Notify` must honor its context. A delivery that errors, panics or exceeds `SendTimeout` is audited and not retried. `Close` waits for pending deliveries, including one that already timed out but has not returned, for at most `CloseTimeout`; then it logs how many sends are still running and returns, and those sends are no longer audited. A crash loses pending deliveries. If the device lookup fails, the sign-in is reported as new and the cookie is left as it was.

`ReportURL` is a bearer credential: put it in the message to the user and nowhere else. `email.Noop`, the default sender, logs message bodies, and `Doctor` reports `signin_notices.no_delivery` when neither `Notify` nor a real sender is set.

## Audit events

| Action | Metadata |
| --- | --- |
| `signin.notice_sent` | `kind`, `notice_id` |
| `signin.notice_failed` | `kind`, `notice_id` when one exists, `reason`: `delivery`, `timeout`, `panic`, `device_store`, `report_store`, `user_lookup` or `no_email` |
| `signin.reported_not_me` | `notice_id`, `resweep_failed` when the second revocation pass failed, `api_tokens_revoked` and `connected_apps_revoked` when those options are on |

## Storage

`KnownDeviceStorage` is implemented by the memory, SQLite (migration 0045), Postgres (0042) and MySQL (0043) stores. It holds known device hashes with first and last seen times, and report links with token hash, device hash, user agent, address prefix and expiry. Expired links and devices unused for longer than `DeviceCookieTTL` are deleted after a new device notice. SQLite's `SweepExpired` also removes expired links. Custom stores can run `storagetest.RunKnownDevices`.
