# User data export

Opt in with `Config.DataExport`. A signed-in user can download their data from the library as one JSON file. Nil (the default) mounts no route and changes nothing.

```go
a, err := theauth.New(theauth.Config{
    Storage: store,
    BaseURL: "https://app.example.com",
    DataExport: &theauth.DataExportConfig{
        Extra: func(ctx context.Context, userID theauth.ULID) (map[string]any, error) {
            return billing.Export(ctx, userID)
        },
    },
})
```

| Field | Default | Meaning |
|---|---|---|
| `RecentAuth` | 10 minutes | Maximum age of the session's authentication for the route |
| `AuditLimit` | 500 | Most audit events in one export, last recorded kept |
| `RateLimitPerUser` | 3 | Downloads per user per hour. `Config.Stores.RateLimiter` makes it shared across replicas |
| `Extra` | none | Application data for the `extra` section. An error fails the export |
| `Sections` | all | Names (`DataExportSection` constants) to include. An unknown name makes `New` fail |

## Route

`GET {PathPrefix}/me/export` returns the export with `Content-Disposition: attachment; filename="theauth-export-<userid>.json"` and `Cache-Control: no-store`.

| Answer | When |
|---|---|
| 401 | No valid session |
| 403 `session_required` | An `Authorization: Bearer` or `DPoP` header is present |
| 403 `csrf_origin_rejected` | The request does not look like it came from your own pages (see below) |
| 403 `auth.recent_auth_required` | The session authenticated more than `RecentAuth` ago. Use `POST {PathPrefix}/step-up` |
| 429 `rate_limited` | The user's hourly budget is spent (see `Retry-After`). Only a built file spends it, so failed and refused requests do not. The per IP limit of `RateLimitPerIP` applies to every request |
| 500 | Any section failed. No partial file is sent |

Because the route saves a file and spends a budget on a `GET`, which a `SameSite=Lax` cookie accompanies on a navigation from another site, it checks where the request came from:

- with `Sec-Fetch-Site`, only `same-origin` and `none` (a typed or bookmarked URL) pass;
- without it, an `Origin`, or else a `Referer`, must be the origin of `BaseURL` or one of `Config.TrustedOrigins`;
- with none of the three, as from a non-browser client, the request passes.

This check stays on with `Config.DisableCSRFProtection`. A page on another origin, even a trusted or sibling one, therefore cannot call the route from a browser that sends `Sec-Fetch-Site`. Serve the route under the page's origin, for example through a reverse proxy path.

## From Go

`(*TheAuth).ExportUserData(ctx, userID)` returns the same `UserDataExport`. It does no authorization, no recent authentication check and no rate limiting, so check who is asking first. Use it for support tooling or an offline job. Both paths write the audit event `user.data_exported` only on success: the method once every section is collected, the route once the file is also encoded and within budget.

## Shape

```json
{ "version": 1, "generatedAt": "2026-12-03T10:00:00Z", "sections": { "profile": {} } }
```

| Section | Content | Needs |
|---|---|---|
| `profile` | Account fields, including the SCIM `externalId`, `givenName`, `familyName` and `displayName` | `UserStorage` |
| `identities` | `oauth` and `saml`: provider, subject, linked time. No tokens | `OAuthAccountStorage`, `SAMLIdentityListStorage` (each on its own) |
| `sessions` | Live sessions: device, user agent, IP prefix, auth methods, times. No token hashes | `SessionManagementStorage` |
| `rememberedDevices` | Unrevoked persistent session families | `PersistentSessionStorage` |
| `passkeys` | Credential id, name, dates, AAGUID, backup flags. No key material | `WebAuthnStorage` |
| `totp` | Whether it is enabled and since when | `TOTPStorage` |
| `trustedDevices` | Live trusted devices | `TrustedDeviceStorage` |
| `apiKeys` | API token metadata. No hash and no hint | `APITokenStorage` |
| `organizations` | Memberships, member role and RBAC role names | `OrganizationStorage` (role names need `RBACStorage`) |
| `roles` | RBAC roles held outside any organization | `RBACStorage` |
| `connectedApps` | Authorized OAuth clients | `Config.ConnectedApps` |
| `knownDevices` | First and last seen time per recognized browser. No hashes | `KnownDeviceListStorage` |
| `signinReports` | "This was not me" links: device, IP prefix, times. No hashes | `KnownDeviceListStorage` |
| `pendingEmailChange` | New address and expiry of an unconfirmed change. No token | `EmailChangeListStorage` |
| `agents` | Agents the user owns | `Config.AgentIdentity` and `Config.AuthorizationServer` |
| `delegations` | Delegation grants the user issued | same as `agents` |
| `auditLogs` | `events` and `truncated` | `AuditStorage` |
| `extra` | Whatever `Extra` returned | `Config.DataExport.Extra` |

A section whose storage capability is missing is `{"unavailable": true}`. A section whose feature is off (`connectedApps`, `agents`, `delegations`, `extra`) is absent. A storage error fails the whole export, so a file never silently lacks data.

## Other people's data

Audit events are those the user performed plus those that target the user. In them:

- another actor's id is `"other"`, and so is another user's target id;
- IP prefix and user agent appear only on events the user performed, and not when the event names a different accountability actor (an agent or service);
- metadata, actor session ids and the agent accountability fields are left out, because they are free form and can name other people;
- target ids appear only for a fixed list of types. `resource` and `tool` targets are app defined and may name other users' objects, so only their type is exported.

Events are listed last recorded first, the order the store pages by, which can differ from `createdAt` order for backfilled events. Rows without a write stamp are ordered by `createdAt`. `truncated` means events recorded before the oldest listed one were left out.

An event that reaches the user only through its metadata (for example a `session_family` event written by a background job) is not included.

IP addresses are masked to `/24` (IPv4) or `/48` (IPv6) everywhere.

## Not included

The export is not every record about a user. Passwords, hashes, tokens, secrets and key material are never exported. Also left out:

- SCIM group membership;
- audit events where the user is only the accountability subject, neither the actor nor the target;
- account state such as disabled or forced password change;
- token vault credentials, recovery code counts, OAuth consents, tool approvals and pending device or backchannel requests;
- pending magic links, password reset tokens and email change undo links.

The library keeps no organization invitation records: an admin invite creates the membership, which `organizations` lists. Add what your obligations require through `Extra`, and your application's own data too. This feature helps answer an access or portability request; it does not by itself make you compliant with any law.

## Storage

`SAMLIdentityListStorage`, `KnownDeviceListStorage` and `EmailChangeListStorage` are optional list capabilities, implemented by the memory, SQLite, Postgres and MySQL stores. No migration is needed. A custom store can check itself with `storagetest.RunDataExport`.
