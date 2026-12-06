# Choosing theAuth

theauth-go is authentication that runs inside your own Go process and database. This guide says what it is for and when another kind of tool fits better. Facts about other projects come from their own READMEs, read on 2026-10-31 and listed under Sources. Projects change, so check them before you decide.

## What theauth-go is for

- Sign-in for your users: passwords, magic links, social login, passkeys, TOTP and sessions from one module.
- An OAuth 2.1 authorization server inside your process, for your own API clients and MCP clients. RFC 9728 metadata, CIMD, DPoP and agent delegation are included and labelled Experimental.
- One database for people and agents. Users, sessions and tokens stay in storage you run.
- Levelrail, our self-hosted deployment platform, imports it, pinned at v2.13.0 (checked 2026-12-03).

## When another kind of tool fits better

**A low-level OAuth 2.0 or OpenID Connect server toolkit.** Look at [ory/fosite](https://github.com/ory/fosite). Its README calls it "the security first OAuth2 & OpenID Connect framework for Go". theauth-go adds sign-in, sessions and agent identity on top of the server, which you may not want.

**An OpenID Connect relying party or provider library on its own.** Look at [zitadel/oidc](https://github.com/zitadel/oidc). Its README describes a client (RP) and server (OP) implementation.

**Only "Sign in with X" in a Go web app.** Look at [goth](https://github.com/markbates/goth). Its README describes a way to write authentication packages for Go web apps and lists a long set of providers. theauth-go also ships users, sessions and an authorization server, which is more surface than social login alone needs.

**A modular, web-focused auth system.** Look at [authboss](https://github.com/aarondl/authboss). Its README describes a "modular authentication system for the web" where you enable the modules you need.

**A separate identity service with an admin UI.** Look at [Keycloak](https://github.com/keycloak/keycloak) or the Ory projects. Keycloak's README describes identity and access management with user federation, strong authentication and user management. [Ory Hydra](https://github.com/ory/hydra) is an OAuth 2.0 server and OpenID Connect provider that connects to your identity provider through a login and consent app, and [Ory Kratos](https://github.com/ory/kratos) describes itself as an API first identity and user management system.

**A hosted service that someone else runs.** theauth-go is an MIT licensed library you run yourself, with no hosted login UI. Community support is in [GitHub Discussions](https://github.com/glincker/theauth-go/discussions).

## Check the labels for what you need

- The [status table](../README.md#status) and the [stability policy](STABILITY.md) mark each area Stable, Beta or Experimental.
- Postgres and MySQL storage are Beta. CI runs the full shared contract suite on Postgres 16 and MySQL 8.4. See [Storage](./STORAGE.md).
- [Verify it yourself](PROOF.md) lists commands and links you can check.

## Sources

README text, read on 2026-10-31 with `gh api repos/<owner>/<repo>/readme`, for ory/fosite, zitadel/oidc, markbates/goth, aarondl/authboss, ory/hydra, ory/kratos and keycloak/keycloak.
