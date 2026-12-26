# Connected apps

A connected app is one OAuth client of your authorization server that holds a live refresh token for a user. With `Config.ConnectedApps` set, users can list those clients and revoke one. Nil (the default) mounts no routes and changes nothing.

## Setup

```go
a, err := theauth.New(theauth.Config{
	// ...
	AuthorizationServer: &theauth.AuthorizationServerConfig{
		// ...
		AccessTokenRevocation: true,             // recall access tokens from servers that introspect
		ConsentHandler:        myConsentHandler, // ask again after a revoke
	},
	ConnectedApps: &theauth.ConnectedAppsConfig{
		OnRevoked: func(ctx context.Context, ev theauth.ConnectedAppRevoked) {
			// Forget any consent decision stored for ev.UserID and ev.ClientID.
		},
	},
})
```

It needs `AuthorizationServer` and a storage implementing `ConnectedAppStorage`: memory, SQLite (migration 0044), Postgres (0041) and MySQL (0042). Run the migration before turning the feature on. `New` fails when either is missing. `storagetest.RunConnectedApps` is the contract for your own adapter.

| Field | Default | Meaning |
| --- | --- | --- |
| `ClockSkew` | 2s | A revocation also refuses evidence issued up to this long after it, to cover clock differences between instances. A user who reconnects inside this window is refused once. Zero means the default, negative means none. |
| `OnRevoked` | nil | Called after a successful revocation. |
| `MaxApps` | 200 | Cap of one listing; the result says `truncated` beyond it. |
| `MaxClientIDLength` | 1024 | Longest client id, in bytes, accepted while connected apps are on, which bounds what a revocation stores. `New` refuses more than 2048. MySQL grant tables hold 1024. |
| `MetadataTimeout` | 5s | Total time one listing spends fetching client metadata documents. |
| `MetadataLookupTimeout` | 2s | Bound of each metadata document fetch in a listing. |
| `MetadataConcurrency` | 8 | Metadata documents one listing fetches at once. |
| `ListRateLimitPerIP` | 60 | Per-IP per-minute budget of the listing route. |
| `RevokeRateLimitPerIP` | 30 | Per-IP per-minute budget of the revoke route. |
| `RevokeRateLimitPerUser` | 30 | Per-user per-minute budget of the revoke route. |

## Go API

```go
list, err := a.ListConnectedApps(ctx, userID)
res, err := a.RevokeConnectedApp(ctx, userID, clientID)
ids, err := a.RevokeAllConnectedApps(ctx, userID) // account recovery
```

Take `userID` from the signed-in session, never from the request.

`RevokeAllConnectedApps` ends everything the user granted to any client, and a sign-in report with `SigninNotices.ReportRevokesConnectedApps` runs it. It first writes a user wide watermark, which refuses all earlier evidence, including access tokens and jwt-bearer assertions that no stored row names, then revokes each client that has a stored code, refresh token, device authorization or CIBA request, listed or not (`MaxApps` does not limit it). Each of those gets its own audit event and `OnRevoked` call. It returns the ids it revoked, also beside an error; call it again then.

Each `ConnectedApp` has `ClientID`, `ClientName`, `ClientURI`, `LogoURI`, `Source` (`registered`, `dcr`, `cimd` or `unknown`), `Verified`, `Scopes`, `Resources`, `FirstAuthorizedAt`, `LastIssuedAt` and `ExpiresAt`. It never carries token hashes, token ids or secrets. The list is ordered by `LastIssuedAt`, newest first.

Client metadata is supplied by the client. Only `http` and `https` values of `ClientURI` and `LogoURI` are passed through, and `Verified` (a CIMD client whose metadata document resolved) says nothing about the honesty of its name or logo. For a CIMD client, show the host of the `ClientID` URL beside the name: the host is the part the client had to control. A client that cannot be resolved (metadata host down or slow, client deleted) is still listed, with the client id as its name.

## HTTP routes

Both need a full session cookie. Requests carrying a `Bearer` or `DPoP` `Authorization` header are refused with `403 session_required`, and the revoke is subject to the same origin check as other account routes. No recent authentication is required to revoke.

| Route | Success | Errors |
| --- | --- | --- |
| `GET {PathPrefix}/account/connected-apps` | `200 {"apps":[...],"truncated":false}` | `401`, `403 session_required`, `503 connected_apps_unavailable` |
| `DELETE {PathPrefix}/account/connected-apps?client_id=...` | `200 {"clientId","revokedAt","accessTokens","refreshTokensRevoked","codesDeleted"}` | `400 invalid_request`, `401`, `403`, `404 connected_app_not_found`, `429`, `503 connected_apps_unavailable` |

The listing can answer `429` too. The client id is a query parameter because CIMD client ids are URLs; encode it. With connected apps on, the authorization server refuses client ids longer than `MaxClientIDLength`. Client ids match byte for byte. An unknown client and one that only another user authorized give the same `404`.

## What revoking does

A revoke finds something to revoke in an unfinished earlier revocation, a pending code, an unrevoked refresh token, or, dated after the last finished revocation, a spent refresh token whose access token may still live or a device or CIBA authorization that is not denied. Such a client may be revocable although it is not listed. With nothing, the answer is not found, but a finished watermark is still written: some grants leave no stored row (jwt-bearer and ID-JAG tokens, or a code exchange still in flight), and the watermark refuses them. No audit event or `OnRevoked` call follows a not found answer. If the watermark cannot be written the call fails and can be repeated. If storage cannot say whether something exists, the revocation goes ahead and reports the error.

1. Writes a watermark for the user and client. Everything below can fail and be retried; from this point the old grant is already refused.
2. Deletes pending authorization codes.
3. Revokes every refresh token of the user and client.
4. With `AccessTokenRevocation`, puts the ids of live access tokens on the denylist, including those issued beside already rotated refresh tokens.
5. Revokes the matching opaque access tokens.
6. Marks the watermark finished, drops cached introspection answers, emits `oauth.connected_app.revoked` and calls `OnRevoked`.

A failed step returns an error (`503` over HTTP): call it again. Once a revocation has finished, repeating it answers not found until the client is authorized again, and moves the watermark forward.

The watermark is checked wherever evidence from before it could mint or validate a token: authorization code exchange, refresh, device code polling (dated by the approval), CIBA polling (dated by the approval), token exchange and ID-JAG issue (dated by the subject token), the jwt-bearer grant (dated by the assertion), introspection and userinfo, cached introspection answers included. With connected apps on, a jwt-bearer request needs a `client_id`, since an assertion with none belongs to no app. A presented `client_id` is authenticated (a confidential client sends its secret or assertion, a public client only its id), and the token carries the stored spelling; anything else, ids over `MaxClientIDLength` included, answers `invalid_client`. An ID-JAG redemption authenticates the client and checks the watermark before it spends the assertion, the agent rate budget or `OnTokenIssued`. It is checked again after minting, so a revoke that races a grant leaves no live token. If it cannot be read, mints fail and introspection answers inactive. Authorizing the client again after the revocation works normally.

Watermarks expire once the longest lifetime they guard has passed (the refresh token lifetime by default). Stores remove expired rows when a new one is written, and the SQLite `SweepExpired` includes them.

Revoking leaves the OAuth client, delegations, agents, token vault consents and the user's sessions in place.

## Limits

- **Offline JWT verifiers cannot be recalled.** A resource server that only verifies the signature accepts an issued access token until `exp`. The result says `accessTokens: "expire_naturally"` without the denylist and `"revoked"` with it, and even then only servers that introspect see the revocation. Introspection reports the revoked tokens inactive either way. Keep `AccessTokenTTL` short.
- **No consent handler means silent reconnect.** Without `AuthorizationServer.ConsentHandler`, a revoked client that sends a signed-in user to `/oauth/authorize` gets new tokens without a prompt. If your handler remembers approvals, drop them in `OnRevoked`.
- **Not every later mint is linked to the app.** A token already exchanged under an agent client from the app's token stays valid until it expires, and revoking the app does not revoke delegations, so the agent can exchange a token it obtains elsewhere. A jwt-bearer assertion signed after the revocation mints again.
- **A grant with no stored row is not listed.** A jwt-bearer token, for example, does not appear in the listing. Revoking its client answers not found yet refuses it at introspection and every later grant; offline verifiers still accept it until `exp`, and no access token id is known to put on the denylist. `RevokeAllConnectedApps` covers every client at once.
- **Not found still stores a row.** Each revoke of a valid client id writes or refreshes one watermark. Rows are bounded by `MaxClientIDLength` and `RevokeRateLimitPerUser` on the HTTP route, and expire. The Go method has no rate limit, so limit callers that pass user input to it.

## Doctor

| Id | When |
| --- | --- |
| `connected_apps.no_consent_handler` | Connected apps on and no `ConsentHandler`. |
| `connected_apps.access_tokens_expire` | Connected apps on and the access token denylist unavailable. |
| `connected_apps.no_clock_skew` | `ClockSkew` negative. |

`AccessTokenRevocation` is never turned on for you.
