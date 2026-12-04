# SSO domain verification and home realm discovery

A SAML connection can claim email domains. A claim is proven with a DNS TXT record, and proven claims
decide which connection an address signs in through. The feature is opt in: without
`Config.SSODomains` there are no routes, no checks and no change to SAML sign-in.

## Setup

```go
a, err := theauth.New(theauth.Config{
    Storage:       store, // memory, SQLite, Postgres or MySQL
    BaseURL:       "https://app.example.com",
    Organizations: &theauth.OrganizationsConfig{},
    SAML:          &theauth.SAMLConfig{SPCertificatePEM: cert, SPPrivateKeyPEM: key},
    SSODomains:    &theauth.SSODomainsConfig{},
})
```

`Config.SSODomains` needs `Config.SAML` and a storage that implements `SSODomainStorage` (SQLite
migration 0047, Postgres 0044, MySQL 0045).

| Field | Default | Meaning |
|---|---|---|
| `TXTPrefix` | `_theauth-challenge` | Label put in front of the domain to form the record name. |
| `Resolver` | system resolver (`net.Resolver`) | Anything with `LookupTXT(ctx, name)`. It must honor the context deadline. |
| `LookupTimeout` | 5s | Bound on one lookup. |
| `RecheckInterval` | 0 (never) | Age of the last check after which `RecheckSSODomains` looks a verified domain up again. |
| `GraceFailures` | 3 | Consecutive rechecks without a matching record that remove verification. |
| `MaxDomainsPerConnection` | 50 | Claims, verified or not, one connection may hold. |
| `RequireVerified` | false | Refuse SAML sign-ins outside the connection's verified domains. |
| `DiscoveryRateLimitPerIP` | 10 per minute | Budget of `POST {PathPrefix}/sso/discover`. |

## Why domains belong to connections

Claims hang off a SAML connection, not an organization. An organization may have several connections,
and discovery has to name exactly one login URL. Deleting a connection, or its organization, deletes
its claims and frees the domains.

## Adding and verifying

```go
d, err := a.AddSSODomain(ctx, connectionID, "example.com")
// Publish a TXT record: d.RecordName -> d.RecordValue
//   _theauth-challenge.example.com  TXT  "theauth-domain-verification=<token>"
d, err = a.VerifySSODomain(ctx, d.ID)
```

* The token is random, belongs to one claim and stays the same until the claim is removed. It is not a
  secret: it is published in DNS, so it is stored as is. Adding the same domain again returns the
  existing claim.
* A connection holds at most `MaxDomainsPerConnection` claims. A further one returns
  `ErrSSODomainLimit` and stores nothing; concurrent adds at the limit may all be refused. Remove a
  claim to make room.
* Verification needs one TXT record whose value equals `RecordValue` exactly, including case. Other
  records on the same name are ignored. A DNS error never verifies.
* One domain has at most one verified holder across all connections, enforced by a unique index.
  Another connection may add the domain and stays pending. When it proves its own record while the
  domain is held, `VerifySSODomain` looks the holder's record up once more: if DNS answers that it is
  gone or no longer matches, the holder loses verification and the new claim takes over, with or
  without rechecks configured. Otherwise, including when that lookup fails, it returns
  `ErrSSODomainTaken`.
* `ListSSODomains` and `RemoveSSODomain` complete the set. The library methods do not authorize the
  caller; the admin routes below do.

Failures are `ErrSSODomainUnproven` (no record or another value), `ErrSSODomainLookupFailed` (no
usable DNS answer), `ErrSSODomainTaken`, `ErrSSODomainNotFound`, `ErrSSODomainInvalid` and `ErrSSODomainLimit`.

## Domain names

Names are lowercased and one trailing dot is removed. Only ASCII is accepted: give internationalised
domains in their `xn--` form. Single labels, IP addresses and two label names of the form
`co.uk`, `com.au`, `org.nz` (a common second level label under a two letter country code) are refused.
This is not the public suffix list, which the library does not ship. Other suffixes can be claimed but
never verified without control of their DNS, so they never route.

A claim covers its exact name. Claim each subdomain separately.

## Home realm discovery

`SSOConnectionForEmail(ctx, email)` returns the connection holding the verified claim on the
address's domain. An unverified claim never routes, whatever `RequireVerified` says. If the holder's
connection cannot be found, the address routes nowhere.

The public route does the same:

```
POST /auth/sso/discover   {"email": "jane@example.com"}

200 {"connectionId": "01J...", "loginUrl": "https://app.example.com/auth/saml/01J.../login"}
404 {"code": "sso_connection_not_found", "message": "no single sign-on connection for this address"}
```

Any browser can learn from it whether a domain uses single sign-on here, and the id of the connection.
That is inherent to home realm discovery. The route never reads accounts, so the answer is the same
for every address at a domain, whether or not a user exists, and every miss has one body. It is rate
limited per IP.

## RequireVerified

Off (the default), existing connections keep signing users in whether or not they claim a domain:
SAML sign-in is not checked. Discovery still needs a verified claim.

Without it a connection's identity provider can assert an address in any domain. SAML links an
existing account only when the connection's organization alone holds it, but accounts it provisions
are not tied to a proven domain. The doctor reports this at high severity. Verify your connections'
domains and turn `RequireVerified` on.

On, `FinishSAMLLogin` refuses (`ErrSSODomainUnverified`, HTTP
403 at the ACS route) any assertion whose email domain is not verified for that connection, before an
account is read or created. A SAML identity linked earlier resolves by its NameID, so the email of the
linked account must be in a verified domain of the connection too. This also stops one organization's identity provider from asserting an
address in another's domain.

Before turning it on, verify every domain each connection signs in: a connection with no verified
domain can no longer sign anyone in. Identities linked
earlier to accounts whose address is outside those domains stop signing in.

## Rechecking

Nothing rechecks on its own. Set `RecheckInterval` and call `RecheckSSODomains(ctx)` from your
scheduler; it looks up each verified domain whose last check is older than the interval and returns
counts. Instances sharing a database claim each domain first, so a failure counts once per interval.

After `GraceFailures` failures in a row the domain loses verification. Only a definite answer counts:
a name or record that does not exist, or a wrong value. A lookup that fails (timeout, server failure)
is reported in `LookupFailed` and changes nothing, so a resolver outage never unverifies a domain. A
success resets the count. A cancelled context counts nothing. An unverified domain is verified again
with `VerifySSODomain` and the same record.

## Admin routes

Mounted with `Config.Admin`, under `/admin/v1/organizations/{orgID}/saml/connections/{connectionID}/domains`.
They need a session whose active organization is `orgID` (or `super_admin`) and the `saml:admin`
permission. Connections of other organizations and domains of other connections are not found.

| Route | Answer |
|---|---|
| `GET /` | 200 `{"domains": [...]}` |
| `POST /` with `{"domain": "..."}` | 201 the claim with `recordName` and `recordValue` |
| `POST /{domainID}/verify` | 200 the verified claim |
| `DELETE /{domainID}` | 204 |

Problem codes: `sso.domain_invalid` (400), `sso.domain_unproven` (422), `sso.domain_taken` (409), `sso.domain_limit` (409),
`sso.dns_lookup_failed` (502), `admin.not_found` (404).

A claim reads as `{"id", "connectionId", "domain", "token", "createdAt", "verifiedAt", "lastCheckedAt",
"failedChecks", "recordName", "recordValue"}`; the two times other than `createdAt` are omitted until set.

## Audit events

Target type `sso_domain`, organization of the connection, metadata `connection_id` and `domain`.

| Event | When | Extra metadata |
|---|---|---|
| `sso.domain_added` | A new claim | |
| `sso.domain_verified` | `VerifySSODomain` succeeded | |
| `sso.domain_verification_failed` | A verify or recheck failed | `reason` (`record_not_found`, `value_mismatch`, `lookup_failed`, `domain_taken`), and for rechecks `recheck`, `failed_checks` |
| `sso.domain_removed` | A claim was removed | |
| `sso.domain_unverified` | A recheck used up the grace, or another claim took over from a holder whose record is gone | `reason`, and `recheck`, `failed_checks` or `takeover` |

Deleting a connection removes its claims without a per domain event.

## Security notes

Verification proves control of DNS at the time of the check, over whatever resolver you configure,
without DNSSEC validation of its own. See the [threat model](THREAT-MODEL.md#sso-domain-verification).
The doctor reports `sso_domains.unverified_routing` (high) while `RequireVerified` is off.
