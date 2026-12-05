# Self serve email change

Opt-in flow that lets a signed in user change their sign-in address: recent authentication, a confirm link to the new address, an undo link to the previous one when it was verified, and every session ended. Off by default: with `Config.EmailChange` nil, no route, query or behaviour is added.

## Turn it on

```go
a, err := theauth.New(theauth.Config{
    Storage:      store,                 // must implement EmailChangeStorage
    BaseURL:      "https://app.example.com",
    EmailSender:  sender,                // delivers the links
    AccountState: true,                  // lets undo force a password reset
    EmailChange:  &theauth.EmailChangeConfig{},
})
```

A runnable version is `Example_emailChange` in [`example_test.go`](../example_test.go).

## Configuration

| Field | Default | Meaning |
| --- | --- | --- |
| `TokenTTL` | 1 hour | Lifetime of the confirm link. |
| `UndoTTL` | 72 hours | Lifetime of the undo link, and of the reservation of the previous address. |
| `RecentAuth` | 10 minutes | Maximum age of the session's authentication for a request. |
| `DisableOldAddressNotice` | false | Send nothing to the previous address. This also removes undo. |
| `Allow` | nil | `func(ctx, *User) error` veto, run at request and at confirm time. |
| `AllowManagedUsers` | false | Let SAML and SCIM managed users change their address. |
| `RequestRateLimitPerUser` | 5 | Requests per user per `RequestRateWindow`. Uses `Config.Stores.RateLimiter` when set. |
| `RequestRateWindow` | 1 hour | Window of that limit. |
| `ConfirmRateLimitPerIP` | 10 per minute | Budget of the confirm and undo routes. |
| `SendTimeout` | 10 seconds | Bounds one background delivery. |
| `AllowUndoCancel` | false | Let a recently authenticated session withdraw undo links. See [The undo window and cancelling it](#the-undo-window-and-cancelling-it). |

The request route also uses `Config.RateLimitPerIP`.

## Flow

1. The user asks for a new address. The address is normalized like every other email (trimmed, lowercased, NFKC when `Config.EmailNFKC` is set) and must be a bare address. One change is pending per user; a new request replaces it.
2. A verified current address gets a notice without a link. The new address gets a confirm link.
3. The confirm link opens a page. Submitting it moves the address, marks it verified and ends every session, remembered device, trusted device, pending magic link and password reset token. No session is issued, because the confirming browser may be another device.
4. A previous address that was verified gets an undo link. Submitting it restores that address with the verified state it had before (an undo never marks an address verified by itself), ends everything again and [removes credentials added since the request](#what-an-undo-removes). With `Config.AccountState` the account must reset its password before the next sign-in.

An account whose address was never verified (a typo at signup, for example) gets no notice, no undo link and no reservation: nobody proved they own that address, so it is never handed a way back into the account.

## HTTP

| Route | Auth | Body | Success |
| --- | --- | --- | --- |
| `POST {PathPrefix}/email/change` | session, origin check, recent auth | `{"newEmail":"..."}` | 202 `{"accepted":true}` |
| `POST {PathPrefix}/email/change/undo/cancel` | session, origin check, recent auth | | 200 `{"cancelled":1}`. Mounted only with `AllowUndoCancel`. |
| `GET {PathPrefix}/email/change/confirm?token=` | link | | HTML page, changes nothing |
| `POST {PathPrefix}/email/change/confirm` | link | form `token` or `{"token":"..."}` | 200, a page or `{"ok":true}` |
| `GET {PathPrefix}/email/change/undo?token=` | link | | HTML page, changes nothing |
| `POST {PathPrefix}/email/change/undo` | link | form `token` or `{"token":"..."}` | 200, a page or `{"ok":true}` |

| Status | Code | When |
| --- | --- | --- |
| 400 | `invalid_email`, `email_unchanged`, `invalid_request` | The request body or address is not usable. |
| 401 | | No valid session. |
| 403 | `auth.recent_auth_required` | Authenticate again with `POST {PathPrefix}/step-up`. |
| 403 | `email_change_not_allowed` | A managed account or an `Allow` veto. |
| 403 | `csrf_origin_rejected` | Untrusted origin. |
| 410 | `email_change_invalid` | The link is unknown, used, expired or can no longer be applied. |
| 429 | `rate_limited` | Too many requests. |

A request for an address another account holds is answered 202 like any other. Nothing is sent to that address.

## Go API

```go
err := a.RequestEmailChange(ctx, session, "new@example.com")
res, err := a.ConfirmEmailChange(ctx, token) // res.UserID, OldEmail, NewEmail, ChangedAt, UndoExpiresAt
err = a.UndoEmailChange(ctx, token)
n, err := a.CancelEmailChangeUndo(ctx, session) // number of undo links withdrawn, needs AllowUndoCancel
```

Failures are `*TheAuthError` values with the codes above (`CodeReauthRequired` for a stale session). With the feature off every method returns `ErrEmailChangeDisabled`. Without `AllowUndoCancel`, `CancelEmailChangeUndo` returns `ErrEmailChangeUndoCancelDisabled`. If `ConfirmEmailChange` returns an error together with a non zero result, the address changed but the second revocation pass failed.

## Rules

* The user comes from the session on a request and from the link on confirm and undo. A session on those two routes is ignored.
* A confirm link works only while the session that asked for it is live. Signing that session out, its expiry or idle timeout, or a session rotation (including a persistent session refresh) ends the link, and the user asks again.
* Account recovery removes the pending change: `RevokeUserSessions`, a password change, a password reset (self serve or `ResetPasswordAdmin`), `SetMustChangePassword(true)`, `DisableUser` and a sign-in report ("this was not me").
* A confirm link is refused once the account's address moved on, when the account is disabled or must change its password, when it became managed, or when the new address is taken.
* An undo link restores its previous address even after further changes, and cancels the pending change and every undo link issued after it.
* While an undo link is live, its address cannot be used for password signup, magic link signup, OAuth signup, SAML just in time provisioning, `CreateUser` (`ErrUserEmailConflict`) or another user's change. SCIM provisioning, admin API creation, user imports and direct storage writes are directory and operator paths and are not blocked; if one of them takes the address, the undo fails and is audited as `user.email_change_undo_blocked`.
* A user is managed when they have a SAML identity, a SCIM external id, or belong to an organization that has a live SCIM token.
* A change removes no credential. An undo removes those added since the change was requested, see [What an undo removes](#what-an-undo-removes).
* OAuth and SAML identities stay linked by their provider ids. A later first-time federated sign-in with the new address links to this account like any verified address.

## The undo window and cancelling it

For `UndoTTL` (72 hours by default) whoever reads the previous mailbox can take the account back. That protects against a stolen session, and works against a user who changed address to get away from a mailbox someone else controls.

Cancelling is off by default, because it cannot tell the owner from an intruder: someone who moved the account to their own mailbox can sign in again through it and withdraw the owner's undo link. Turn on `EmailChangeConfig.AllowUndoCancel` only if users moving away from a hostile mailbox matter more to you than that. Without it the method returns `ErrEmailChangeUndoCancelDisabled` and the route is not mounted.

With it on, a recently authenticated session of the account can cancel: `CancelEmailChangeUndo` (or `POST {PathPrefix}/email/change/undo/cancel`) withdraws the unused undo links of the changes that led to the account's current address, and releases the reservation of the addresses they would have restored. Links from changes that led to other addresses keep working until they expire.

Every address that held a cancelled link is always mailed that its link no longer works, even if `DisableOldAddressNotice` was set after the link went out. The mail carries no link and does not name the new address. Like other mail it is sent in the background, and a failure is audited as `user.email_change_delivery_failed` (`kind` `undo_cancelled`). The mail tells the owner, it does not restore anything: recovery after a hostile cancel is up to your support process. The cancel is audited as `user.email_change_undo_cancelled`; alert on it.

## What an undo removes

Whoever made the change may have left a way back in. An undo removes, besides ending every session, remembered device (persistent session family) and trusted device, and dropping pending magic links, reset tokens and pending changes:

| Credential | Removed |
| --- | --- |
| Passkeys | Those created at or after the change was requested. |
| TOTP | An authenticator enrolled at or after the request, with its recovery codes. Any unfinished enrollment. |
| Recovery codes | All of them, also for an older authenticator, because storage cannot list them by age. The user generates new ones. |
| Linked OAuth identities | Every provider that gained an identity since the request. Storage unlinks by provider, so an older identity of that provider goes too. |
| API tokens (`Config.APITokens`) | Personal and agent tokens of the user created since the request. |
| Connected apps (`Config.ConnectedApps`) | `RevokeConnectedApp` for every client that got a new grant since the request, which also ends that client's older grants. |

Older credentials stay. The password is not removed: `Config.AccountState` forces a reset. Not covered, so review them after an undo: credentials added before the request, credentials moved in by an account merge (they keep their original age), an authenticator that was removed or replaced (it is not brought back), authorization codes and device approvals not yet exchanged, OAuth grants when `ConnectedApps` is off, SAML identities, agents and anything your application issues itself.

## Events

| Audit action | When |
| --- | --- |
| `user.email_change_requested` | A request was stored (`new_email_hash`). |
| `user.email_changed` | Confirmed (`old_email_hash`, `new_email_hash`). |
| `user.email_change_undone` | Undone (`restored_email_hash`, `removed_email_hash`, and when something was removed `passkeys_removed`, `totp_removed`, `identities_unlinked`, `api_tokens_revoked`, `connected_apps_revoked`). |
| `user.email_change_undo_blocked` | Another account holds the previous address. |
| `user.email_change_undo_cancelled` | A session withdrew undo links (`count`, `email_hash`). |
| `user.email_change_delivery_failed` | A mail could not be sent (`kind`). |
| `session.revoked` | After a confirm or undo, with `via: email_change`. |

Hashes are `HashEmailForAudit`. With [sign-in notices](signin-notices.md) on, confirm and undo send an `email_changed` notice to the address the account then has. With [shared signals](shared-signals.md) configured and `EmitFromAudit` set, both send a RISC identifier-changed event whose subject is the previous address and whose `new-value` is the new one. Because it carries both addresses, only a stream whose `events_requested` names it receives it.

## Storage

`EmailChangeStorage` is optional and detected by type assertion. The memory, SQLite (migration 0046), Postgres (0043) and MySQL (0044) stores implement it; `storagetest.RunEmailChange` is the contract. Only token hashes are stored. Expired rows are removed after requests, and by `SweepExpired` on SQLite.

`a.Doctor` reports a missing mail sender (`email_change.no_delivery`) and a missing forced reset (`email_change.no_forced_reset`).
