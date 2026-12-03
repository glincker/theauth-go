# How theauth-go compares

Sources for the comparison table in the [README](../README.md#how-it-compares). Competitor facts were read from each project's own README or documentation on **2026-12-03**. Projects change, so check the links before you decide. A blank cell means we did not find the feature in the pages cited. It does not mean the project lacks it.

## Where the others are stronger

| Project | Pick it over theauth-go when |
|---|---|
| [Keycloak](https://www.keycloak.org) | You want a separate identity server with an admin console, certified OpenID Connect and a far longer track record. |
| [ory/fosite](https://github.com/ory/fosite) | You want a low-level OAuth 2.0 and OpenID Connect toolkit that has been public since 2015, and you will build users and login yourself. |
| [zitadel/oidc](https://github.com/zitadel/oidc) | You need an OpenID certified relying party library for Go. |
| [markbates/goth](https://github.com/markbates/goth) | You only need "Sign in with X", and you want a longer provider list (its README lists 64). |
| [aarondl/authboss](https://github.com/aarondl/authboss) | You want a modular web login system with a long history, including SMS second factor. |

All five are older and more widely used than theauth-go, whose first commit is dated 2026-06-20. theauth-go has no OpenID certification and no independent security audit. See [When not to use it](WHEN-NOT-TO-USE.md).

## Evidence per column

### theauth-go

Checked against the source in this repository. Entry points: [`config.go`](../config.go), [`internal/as`](../internal/as) (authorization server, PAR, JAR, device grant, token exchange, CIBA), [`internal/dpop`](../internal/dpop), [`internal/cimd`](../internal/cimd), [`internal/webauthn`](../internal/webauthn), [`internal/totp`](../internal/totp), [`internal/saml`](../internal/saml), [`internal/scim`](../internal/scim), [`provider`](../provider) (12 provider packages, generic OIDC and 16 presets in [`provider/generic`](provider-catalog.md)). Maturity labels follow the [status table](../README.md#status): DPoP, PAR and CIMD are experimental, SAML and SCIM are beta.

### Keycloak

| Row | What the source says | Source |
|---|---|---|
| Runs as | "a separate server that you manage on your network", with an Admin Console | [Server administration guide](https://www.keycloak.org/docs/latest/server_admin/index.html) |
| Password, passkeys, TOTP, social login | Lists passkey, password, TOTP/HOTP, social login and identity brokering | [Server administration guide](https://www.keycloak.org/docs/latest/server_admin/index.html) |
| OpenID certification | OpenID Connect specifications listed as certified (18.0.0) | [Specifications](https://www.keycloak.org/securing-apps/specifications) |
| PAR, DPoP, device grant, SAML 2.0 | Supported | [Specifications](https://www.keycloak.org/securing-apps/specifications) |
| Token exchange | Supported (partial) | [Specifications](https://www.keycloak.org/securing-apps/specifications) |
| Client ID Metadata Documents | Experimental | [Specifications](https://www.keycloak.org/securing-apps/specifications), [MCP guide](https://www.keycloak.org/securing-apps/mcp-authz-server) |
| SCIM | Tech preview | [Specifications](https://www.keycloak.org/securing-apps/specifications) |
| License, language | Apache-2.0, Java | [Repository](https://github.com/keycloak/keycloak) |

### ory/fosite

| Row | What the source says | Source |
|---|---|---|
| Runs as | "The security first OAuth2 & OpenID Connect framework for Go" | [README](https://github.com/ory/fosite#readme) |
| OAuth 2.0 server, OpenID Connect, PAR | Lists RFC 6749, OpenID Connect Core 1.0 and RFC 9126 | [README](https://github.com/ory/fosite#readme) |
| License | Apache-2.0 | [Repository](https://github.com/ory/fosite) |

### zitadel/oidc

| Row | What the source says | Source |
|---|---|---|
| Runs as | Go library for OpenID Connect relying parties and providers | [README](https://github.com/zitadel/oidc#readme) |
| Device grant, token exchange | "yes" for relying party and provider in the feature table | [README, Features](https://github.com/zitadel/oidc#features) |
| OpenID certification | "The RP is certified for the basic and config profile" | [README](https://github.com/zitadel/oidc#readme) |
| License | Apache-2.0 | [Repository](https://github.com/zitadel/oidc) |

### markbates/goth

| Row | What the source says | Source |
|---|---|---|
| Runs as | Package for writing authentication in Go web applications | [README](https://github.com/markbates/goth#readme) |
| Social login | 64 entries under Supported Providers | [README](https://github.com/markbates/goth#supported-providers) |
| License | MIT | [Repository](https://github.com/markbates/goth) |

### aarondl/authboss

| Row | What the source says | Source |
|---|---|---|
| Runs as | "a modular authentication system for the web" | [README](https://github.com/aarondl/authboss#readme) |
| Password, social login, TOTP | `auth`, `oauth2` and `totp2fa` modules | [README](https://github.com/aarondl/authboss#readme) |
| License | MIT | [Repository](https://github.com/aarondl/authboss) |

## Keeping this honest

Found a wrong or outdated cell? [Open an issue](https://github.com/glincker/theauth-go/issues/new?template=bug_report.yml) with the source link and we will fix it.
