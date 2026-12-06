---
name: theauth-go
description: Add or change authentication in a Go app with theauth-go (sign-in, sessions, passkeys, an OAuth 2.1 authorization server, MCP authorization). Use when code imports github.com/glincker/theauth-go.
---

# theauth-go

> A Go library for sign-in, sessions, passkeys, TOTP, SAML, SCIM, an OAuth 2.1 authorization server and MCP authorization. It mounts into your own `net/http` or `chi` app and keeps users and tokens in your database. MIT licensed.

theauth-go is not a hosted identity provider and not a separate server. Module `github.com/glincker/theauth-go/v2`, Go 1.26 or newer.

Read `go doc` before using an option. Do not invent APIs or provider packages.

## Quick start

```go
package main

import (
	"log"
	"net/http"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory" // development only
)

func main() {
	a, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost:8080"})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	mux := http.NewServeMux()
	mux.Handle("/auth/", a.Handler()) // sign-up, sign-in, magic link, sessions
	mux.Handle("GET /me", a.RequireAuth()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := theauth.UserFromContext(r.Context())
		w.Write([]byte("hello " + user.Email))
	})))
	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

With chi, call `a.Mount(r)` instead of mounting `a.Handler()`.

## What it covers

Experimental means the API may change in a minor release. The README status table and `docs/STABILITY.md` are the reference.

- Sign-in: email and password (Argon2id), magic links, social login, WebAuthn passkeys, TOTP with recovery codes, session step-up (`RequireRecentAuth`).
- OAuth 2.1 authorization server (`Config.AuthorizationServer`, needs a 32 byte `Config.EncryptionKey`): authorization code with mandatory PKCE S256, refresh rotation with family revocation, client credentials, RFC 8693 token exchange, discovery, dynamic client registration.
- Experimental server features: OpenID Provider, device grant (RFC 8628), PAR, JAR, DPoP, CIBA, RAR, client ID metadata documents.
- MCP resource servers: the separate `github.com/glincker/theauth-go/mcpresource` module (experimental) validates tokens, with `RequireScope`, `RequireStepUp` and DPoP verification.
- Agents (experimental): agent identities and delegation (`Config.AgentIdentity`), API tokens (`MintAgentToken`, `RequireAbility`), agent policies, `policy/toolguard` for tool calls with single use approvals, `tokenvault`, signed audit checkpoints (`audit/checkpoint`).
- Persistent sessions (experimental, added in v2.14.0): opt-in "keep me signed in" with rotating remember tokens, reuse detection and a per-user device list. Guide: `docs/persistent-sessions.md`.
- Enterprise (beta): SAML 2.0 service provider, SCIM 2.0, organizations, RBAC.
- Storage: memory, SQLite (`storage/sqlite`, separate module, experimental), Postgres and MySQL (beta). Not every backend has every feature, see `docs/storage-capabilities.md`.
- Operations: audit log with sinks, OpenTelemetry and Prometheus hooks, rate limits, a security doctor.

## Common tasks

- New project: `theauth-go init` writes `main.go` and `.env.example` and prints the `go get` line to run. `--storage sqlite` and `--framework stdlib|chi|gin|echo|fiber` are newer than v2.14.0; check `theauth-go init -h`.
- SQLite: `go get github.com/glincker/theauth-go/v2@v2.14.0 github.com/glincker/theauth-go/storage/sqlite@v0.3.1-0.20261205234015-dd7c315cc459`. The `storage/sqlite` v0.3.0 tag does not compile with v2.12.0 to v2.14.0. Then `sqlite.Migrate(ctx, db)` and `sqlite.New(db)`.
- Postgres: `Storage: postgres.New(pool)` after `postgres.Migrate(ctx, pool)`.
- Social login: add `github.New(github.Config{ClientID: id, ClientSecret: secret})` from `provider/github` to `Config.Providers` and set `Config.EncryptionKey`. Routes: `/auth/providers/{name}/start` and `/callback`.
- Passkeys: set `Config.WebAuthn` with `RPID`, `RPDisplayName` and `RPOrigins`.
- TOTP: set `Config.TOTP` and `Config.EncryptionKey`. A password sign-in then returns `totp_required` until the code is verified.
- Own consent page: `AuthorizationServerConfig.ConsentHandler` and `CompleteConsent`. Attach the session with `theauth.WithAuthContext` before completing, see `docs/oauth-consent.md`.
- Behind a proxy: set `Config.TrustedProxies` to the proxy's CIDRs only.

## Rules for code that uses it

Must:

- Create one instance at startup and call `Close` on shutdown.
- Wrap agent tools with `toolguard.Tool`. Handle `*toolguard.DeniedError` and `*toolguard.ApprovalRequiredError`, and retry with `toolguard.WithApprovalID` after approval.
- Deny by default. Treat deny, escalation and evaluation errors as "do not run".
- In MCP servers, validate tokens with `mcpresource` and read `Principal.Subject` and `Principal.ActorChain`. Use DPoP bound tokens for tokens that leave your trust boundary, with a shared replay cache across replicas.
- Match redirect URIs exactly.
- Run `go vet ./...` and the tests after edits.

Never:

- Log, return in errors or commit session cookies, bearer or refresh tokens, DPoP proofs, client secrets, registration tokens or `Config.EncryptionKey`.
- Store the raw session token. The library stores only its hash.
- Turn an error into an allow, widen a delegation, or add catch-all `*` policy statements to make a test pass.
- Open dynamic client registration to anonymous callers without a reason; use `AuthorizationServerConfig.RegistrationTokens`.
- Use `email.Noop` or `storage/memory` in production.
- Replace `RequireAuth` with a hand written session check, or turn rate limits off to get a test green.

## Docs

- [README](https://github.com/glincker/theauth-go/blob/main/README.md): quick start and status table.
- [Documentation site](https://docs.theauth.dev/go): getting started, concepts, guides, API reference.
- [API reference](https://pkg.go.dev/github.com/glincker/theauth-go/v2)
- [RFC conformance](https://github.com/glincker/theauth-go/blob/main/docs/RFC-CONFORMANCE.md): which tests check which RFC behavior, and the gaps.
- [Stability](https://github.com/glincker/theauth-go/blob/main/docs/STABILITY.md): compatibility rules and experimental list.
- [Storage capabilities](https://github.com/glincker/theauth-go/blob/main/docs/storage-capabilities.md)
- [When not to use it](https://github.com/glincker/theauth-go/blob/main/docs/WHEN-NOT-TO-USE.md) and [comparison with sources](https://github.com/glincker/theauth-go/blob/main/docs/COMPARISON.md)
- [CHANGELOG](https://github.com/glincker/theauth-go/blob/main/CHANGELOG.md)

## Examples

- [Index](https://github.com/glincker/theauth-go/blob/main/docs/EXAMPLES.md)
- [stdlib-app](https://github.com/glincker/theauth-go/tree/main/examples/stdlib-app): magic link sign-in on `net/http`.
- [single-binary-sqlite](https://github.com/glincker/theauth-go/tree/main/examples/single-binary-sqlite): one binary and one file, with a CLI.
- [mcp-server](https://github.com/glincker/theauth-go/tree/main/examples/mcp-server): authorization server and protected resource.
- [passkeys-mfa](https://github.com/glincker/theauth-go/tree/main/examples/passkeys-mfa): passkeys and TOTP.
- [oauth-consent](https://github.com/glincker/theauth-go/tree/main/examples/oauth-consent): your own consent page.
- [ai-agent-guard](https://github.com/glincker/theauth-go/tree/main/examples/ai-agent-guard): agent tokens, tool approval, token vault.
