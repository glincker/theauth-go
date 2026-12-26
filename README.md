<p align="center">
  <a href="https://github.com/glincker/theauth-go"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/switch-go-dark.svg"><img src=".github/readme/switch-go-light.svg" alt="theAuth for Go (this repository)" height="40"></picture></a>
  <a href="https://github.com/glincker/theauth"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/switch-typescript-dark.svg"><img src=".github/readme/switch-typescript-light.svg" alt="theAuth for TypeScript" height="40"></picture></a>
</p>

<p align="center"><b>English</b> · <a href="docs/i18n/README.zh-CN.md" hreflang="zh-CN">简体中文</a> · <a href="docs/i18n/README.ja.md" hreflang="ja">日本語</a> · <a href="docs/i18n/README.es.md" hreflang="es">Español</a> · <a href="docs/i18n/README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <a href="docs/i18n/README.hi.md" hreflang="hi">हिन्दी</a></p>

<p align="center">
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset=".github/readme/hero-narrow-dark.svg">
    <source media="(max-width: 600px)" srcset=".github/readme/hero-narrow-light.svg">
    <source media="(prefers-color-scheme: dark)" srcset=".github/readme/hero-dark.svg">
    <img src=".github/readme/hero-light.svg" alt="theAuth, a Go authentication library. Login, OAuth 2.1 and MCP inside your Go server. Example: mount the auth handler, protect a route, call it with a session." width="880">
  </picture>
</p>

# theauth-go: authentication library for Go with OAuth 2.1 and MCP

**Login, OAuth 2.1 and MCP, inside your Go server.** Sign-in, sessions, passkeys, SAML and an authorization server that mount as one `http.Handler`. Your database, no hosted service, MIT licensed.

[![Release](https://img.shields.io/github/v/release/glincker/theauth-go?label=release)](https://github.com/glincker/theauth-go/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/glincker/theauth-go/v2.svg)](https://pkg.go.dev/github.com/glincker/theauth-go/v2)
[![Go version](https://img.shields.io/github/go-mod/go-version/glincker/theauth-go)](go.mod)
[![CI](https://github.com/glincker/theauth-go/actions/workflows/ci.yml/badge.svg)](https://github.com/glincker/theauth-go/actions/workflows/ci.yml)
[![CodeQL](https://github.com/glincker/theauth-go/actions/workflows/codeql.yml/badge.svg)](https://github.com/glincker/theauth-go/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/glincker/theauth-go/badge)](https://scorecard.dev/viewer/?uri=github.com/glincker/theauth-go)
[![License: MIT](https://img.shields.io/github/license/glincker/theauth-go)](LICENSE)

<p align="center">
  <a href="#quickstart"><b>Quickstart</b></a> · <a href="#mcp-authorization-flow">MCP flow</a> · <a href="#providers-and-frameworks">Providers</a> · <a href="#how-it-compares">Compare</a> · <a href="#-trust-and-security">Security</a> · <a href="https://docs.theauth.dev/go">Docs</a> · <a href="docs/EXAMPLES.md">Examples</a> · <a href="https://discord.gg/Ar5pcaZB99">GLINR Discord</a>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset=".github/readme/integrations-narrow-dark.svg">
    <source media="(max-width: 600px)" srcset=".github/readme/integrations-narrow-light.svg">
    <source media="(prefers-color-scheme: dark)" srcset=".github/readme/integrations-dark.svg">
    <img src=".github/readme/integrations-light.svg" alt="Integrations: sign in with Google, GitHub, Apple, Microsoft, Discord, Slack and more; OIDC presets for Okta, Auth0, Keycloak and authentik; net/http, Gin, Echo, Fiber, Postgres, MySQL and SQLite" width="880">
  </picture>
</p>

## Install

```bash
go get github.com/glincker/theauth-go/v2
```

## Quickstart

Needs Go 1.26.

### Start a new app

```bash
go run github.com/glincker/theauth-go/v2/cmd/theauth-go@latest init --dir myapp
cd myapp && go mod init myapp
go get github.com/glincker/theauth-go/v2@latest && go mod tidy
cp .env.example .env && set -a && . ./.env && set +a
go run .
```

That writes a `main.go` you can read in a minute, with email and password sign-in, sessions, magic-link routes and in-memory storage. `GET /auth/me` is a protected route ([try it with curl](#try-the-scaffold)). Until you set an email sender, magic links are printed to the server log. `--storage postgres` or `--storage mysql` picks a database.

### Try the scaffold

With that server running, open a second terminal in `myapp`:

```bash
set -a && . ./.env && set +a
curl -c jar -X POST localhost:8080/auth/email-password/signup \
  -H 'Content-Type: application/json' -H "X-Setup-Token: $THEAUTH_SETUP_TOKEN" \
  -d '{"email":"you@example.com","password":"twelve-chars-min"}'
curl -b jar localhost:8080/auth/me    # your user as JSON
```

The first sign-up needs the setup token from `.env`. After it, sign-up is closed unless you set `OpenSignupAfterFirstUser`. [What we ran](docs/PROOF.md#quick-start-run).

### Add it to an existing app

```bash
go get github.com/glincker/theauth-go/v2
```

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

```bash
go run .
curl -c jar -X POST localhost:8080/auth/email-password/signup \
  -H 'Content-Type: application/json' -d '{"email":"you@example.com","password":"twelve-chars-min"}'
curl -b jar localhost:8080/me    # hello you@example.com
```

> [!NOTE]
> This quickstart keeps data in memory, so it is gone on restart. `a.Handler()` is a plain `http.Handler`, so no `http.StripPrefix` is needed. With chi, call `a.Mount(r)`.

<details>
<summary>The same app on SQLite</summary>

The SQLite module is [experimental](#status); Postgres and MySQL storage are also available. Use this SQLite version:

```bash
go get github.com/glincker/theauth-go/v2@latest github.com/glincker/theauth-go/storage/sqlite@v0.3.1-0.20261205234015-dd7c315cc459
```

```go
package main

import (
	"context"
	"database/sql"
	"log"
	"net/http"

	"github.com/glincker/theauth-go/v2"
	sqlitestore "github.com/glincker/theauth-go/storage/sqlite"
	_ "modernc.org/sqlite"
)

func main() {
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file:app.db?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate")
	if err != nil {
		log.Fatal(err)
	}
	if err := sqlitestore.Migrate(ctx, db); err != nil {
		log.Fatal(err)
	}
	store, err := sqlitestore.New(db)
	if err != nil {
		log.Fatal(err)
	}

	a, err := theauth.New(theauth.Config{CoreStorage: store, BaseURL: "http://localhost:8080"})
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

</details>

More setups are in [examples](docs/EXAMPLES.md), and install options in [docs/INSTALL.md](docs/INSTALL.md).

## MCP authorization flow

theauth-go is the authorization server, and the `mcpresource` module guards your tools. This is the path the `modelcontextprotocol/go-sdk` client takes in [`integration/mcp-interop`](integration/mcp-interop):

```mermaid
sequenceDiagram
    participant C as MCP client
    participant R as MCP server (mcpresource)
    participant A as theauth-go
    C->>R: call a tool without a token
    R-->>C: 401, where to find resource metadata (RFC 9728)
    C->>A: discover the authorization server
    C->>A: register the client
    C->>A: authorize with PKCE (user signs in and consents)
    C->>A: exchange the code for a token
    C->>R: call the tool with the token
    R-->>C: result
```

![The MCP Go SDK client completing discovery, registration, PKCE and a tool call against a theauth-go server](.github/demo/mcp-auth.gif)

<sub>The <code>modelcontextprotocol/go-sdk</code> client against theauth-go, with login and consent simulated (<a href="integration/mcp-interop">run it</a>).</sub>

## The auth your Go app would otherwise stitch together

| Your problem | What theauth-go does |
|---|---|
| Adding login to a Go app means stitching several packages together | Passwords, magic links, social login, passkeys, TOTP and sessions come from one module |
| MCP clients expect OAuth 2.1 with discovery and PKCE | Runs the authorization server in your process and guards tools with the `mcpresource` module |
| A business customer asks for SSO and user provisioning | SAML 2.0 service provider, SCIM 2.0, organizations and RBAC (beta) |
| A hosted identity vendor would own your user table | Users, sessions and tokens stay in SQLite, Postgres or MySQL that you run |
| AI agents need their own credentials and narrower rights | Agent identities, delegation and token exchange (experimental) |

## Authentication features

| | Area | What you get |
|:-:|---|---|
| <img src=".github/readme/icons/signin.svg" width="24" height="24" alt=""> | **Sign-in** | Email and password (Argon2id), magic links, email and SMS codes, 12 social login providers, 16 presets and generic OIDC |
| <img src=".github/readme/icons/passkey.svg" width="24" height="24" alt=""> | **Passkeys and MFA** | WebAuthn passkeys with discoverable login, TOTP with recovery codes, step-up checks |
| <img src=".github/readme/icons/server.svg" width="24" height="24" alt=""> | **OAuth 2.1 and OIDC server** | Authorization code with PKCE, refresh rotation, client credentials, token exchange, dynamic registration. OpenID Provider features (ID tokens, userinfo, logout), device grant, PAR, JAR, DPoP and CIBA are experimental |
| <img src=".github/readme/icons/agent.svg" width="24" height="24" alt=""> | **MCP and agents** | Protected resource metadata (RFC 9728), scope guards for tools. Client ID metadata documents and agent delegation are experimental |
| <img src=".github/readme/icons/enterprise.svg" width="24" height="24" alt=""> | **SSO and provisioning** | SAML 2.0 service provider, SCIM 2.0, organizations, RBAC (beta) |
| <img src=".github/readme/icons/terminal.svg" width="24" height="24" alt=""> | **APIs and CLIs** | Scoped API tokens, device login for Go CLIs (RFC 8628, experimental) |
| <img src=".github/readme/icons/storage.svg" width="24" height="24" alt=""> | **Storage** | Memory, SQLite, Postgres, MySQL, or your own backend checked by a contract suite |
| <img src=".github/readme/icons/observe.svg" width="24" height="24" alt=""> | **Operations** | Audit log with webhook, Splunk and OTLP sinks, OpenTelemetry, Prometheus, rate limits, a security doctor |

Adapters exist for Gin, Echo and Fiber (experimental). Details and guides: [docs/FEATURES.md](docs/FEATURES.md).

### Checked against a real MCP client

The `modelcontextprotocol/go-sdk` client (v1.8.0) completes discovery, dynamic client registration, PKCE, token exchange and an authenticated tool call in [`integration/mcp-interop`](integration/mcp-interop). Login and consent are simulated, so this proves the protocol path, not a production deployment.

Run it with `cd integration/mcp-interop && GOWORK=off go run ./cmd/demo`.

## Providers and frameworks

12 social login packages, 6 OIDC presets, a catalog of 16 more, and generic OIDC for the rest.

<details>
<summary><b>Social login packages (`provider/...`)</b></summary>

|   |   |   |   |
|---|---|---|---|
| <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/google/default.svg" width="20" height="20" alt=""> Google | <picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/github/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/github/default.svg" width="20" height="20" alt=""></picture> GitHub | <picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/apple/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/apple/light.svg" width="20" height="20" alt=""></picture> Apple | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/microsoft/default.svg" width="20" height="20" alt=""> Microsoft |
| <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/discord/default.svg" width="20" height="20" alt=""> Discord | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/slack/default.svg" width="20" height="20" alt=""> Slack | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/gitlab/default.svg" width="20" height="20" alt=""> GitLab | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/linkedin/default.svg" width="20" height="20" alt=""> LinkedIn |
| X | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/twitch/default.svg" width="20" height="20" alt=""> Twitch | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/facebook/default.svg" width="20" height="20" alt=""> Facebook | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/bitbucket/default.svg" width="20" height="20" alt=""> Bitbucket |

</details>

<details>
<summary><b>OIDC presets (`provider/oidc`)</b></summary>

|   |   |   |   |
|---|---|---|---|
| Okta | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/auth0/default.svg" width="20" height="20" alt=""> Auth0 | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/keycloak/default.svg" width="20" height="20" alt=""> Keycloak | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/authentik/default.svg" width="20" height="20" alt=""> authentik |
| <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/aws-amazon-cognito/default.svg" width="20" height="20" alt=""> Amazon Cognito | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/microsoft/default.svg" width="20" height="20" alt=""> Microsoft Entra ID |   |   |

</details>

<details>
<summary><b>Catalog providers (`provider/generic`, by name)</b></summary>

|   |   |   |   |
|---|---|---|---|
| <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/spotify/default.svg" width="20" height="20" alt=""> Spotify | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/dropbox/default.svg" width="20" height="20" alt=""> Dropbox | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/zoom/default.svg" width="20" height="20" alt=""> Zoom | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/kakao/default.svg" width="20" height="20" alt=""> Kakao |
| <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/naver/default.svg" width="20" height="20" alt=""> Naver | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/patreon/default.svg" width="20" height="20" alt=""> Patreon | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/box/default.svg" width="20" height="20" alt=""> Box | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/salesforce/default.svg" width="20" height="20" alt=""> Salesforce |
| <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/figma/default.svg" width="20" height="20" alt=""> Figma | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/linear/default.svg" width="20" height="20" alt=""> Linear | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/paypal/default.svg" width="20" height="20" alt=""> PayPal | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/kick/default.svg" width="20" height="20" alt=""> Kick |
| <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/huggingface/default.svg" width="20" height="20" alt=""> Hugging Face | <picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/vercel/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/vercel/light.svg" width="20" height="20" alt=""></picture> Vercel | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/yandex/default.svg" width="20" height="20" alt=""> Yandex | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/codeberg/default.svg" width="20" height="20" alt=""> Codeberg |

</details>

<details>
<summary><b>Routers, storage and telemetry</b></summary>

| Piece | Options |
|---|---|
| Router | <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/go/default.svg" width="20" height="20" alt=""> `net/http`, chi (`a.Mount(r)`), <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/gin/default.svg" width="20" height="20" alt=""> [Gin](adapters/gin), <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/echo/default.svg" width="20" height="20" alt=""> [Echo](adapters/echo), [Fiber](adapters/fiber). The three adapters are experimental |
| Storage | Memory, <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/sqlite/default.svg" width="20" height="20" alt=""> SQLite (experimental), <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/postgresql/default.svg" width="20" height="20" alt=""> Postgres (beta), <picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/mysql/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/mysql/light.svg" width="20" height="20" alt=""></picture> MySQL (beta) |
| Telemetry and audit | OpenTelemetry, <img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/prometheus/default.svg" width="20" height="20" alt=""> Prometheus, webhook, Splunk and OTLP sinks |

</details>

## Set up with your AI assistant

<p>
  <a href="docs/ai-assistants.md" title="Claude Code"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/claude-code/default.svg" height="28" alt="Claude Code"></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.md" title="Codex"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/codex/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/codex/light.svg" height="28" alt="Codex"></picture></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.md" title="Cursor"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/cursor/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/cursor/light.svg" height="28" alt="Cursor"></picture></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.md" title="VS Code"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/visual-studio-code/default.svg" height="28" alt="VS Code"></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.md"><b>Antigravity</b></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.md" title="Gemini CLI"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/gemini-cli/default.svg" height="28" alt="Gemini CLI"></a>&nbsp;&nbsp;&nbsp;
</p>

| Assistant | Add the docs MCP server |
|---|---|
| Claude Code | `claude mcp add --transport http theauth-docs https://docs.theauth.dev/mcp` |
| Codex | `codex mcp add theauth-docs --url https://docs.theauth.dev/mcp` |
| Cursor | [`.cursor/mcp.json` or install link](#mcp-config) |
| VS Code | [Install in VS Code](https://vscode.dev/redirect?url=vscode%3Amcp%2Finstall%3F%257B%2522name%2522%253A%2522theauth-docs%2522%252C%2522type%2522%253A%2522http%2522%252C%2522url%2522%253A%2522https%253A%252F%252Fdocs.theauth.dev%252Fmcp%2522%257D) |
| Antigravity | [`mcp_config.json`](#mcp-config) |
| Gemini CLI | `gemini mcp add --transport http theauth-docs https://docs.theauth.dev/mcp` |

<a name="mcp-config"></a>
<details>
<summary>Cursor and Antigravity config</summary>

Cursor, in `.cursor/mcp.json`:

```json
{ "mcpServers": { "theauth-docs": { "url": "https://docs.theauth.dev/mcp" } } }
```

Or paste this install link into your browser:

```text
cursor://anysphere.cursor-deeplink/mcp/install?name=theauth-docs&config=eyJ1cmwiOiJodHRwczovL2RvY3MudGhlYXV0aC5kZXYvbWNwIn0%3D
```

Antigravity, in `.agents/mcp_config.json` (or `~/.gemini/config/mcp_config.json`):

```json
{ "mcpServers": { "theauth-docs": { "serverUrl": "https://docs.theauth.dev/mcp" } } }
```

</details>

> [!TIP]
> Building with an AI coding tool? Paste this prompt. It points the tool at `llms.txt` and ends with a check: 401 without a session, 200 with one.

```text
Add theAuth (github.com/glincker/theauth-go/v2) to this Go app.
Read https://raw.githubusercontent.com/glincker/theauth-go/main/llms.txt first.
Use only APIs in the latest released version and check them with `go doc`.
Add sign-up, sign-in and one protected route. Run the app, then check that
the route returns 401 without a session and 200 after signing in.
```

Agents can read [AGENTS.md](docs/AGENTS.md), [llms.txt](llms.txt) and the [integration skill](skills).

## How it compares

| | theauth-go[^src] | Keycloak | fosite | zitadel/oidc | goth | authboss |
|---|---|---|---|---|---|---|
| Runs as | Library | Separate server | Library | Library | Library | Library |
| Password login | Yes | Yes | | | | Yes |
| Social login | Yes | Yes | | | Yes, longer list | Yes |
| Passkeys | Yes | Yes | | | | |
| TOTP | Yes | Yes | | | | Yes |
| OAuth 2.0 or OIDC server | Yes | Yes | Yes | Yes | | |
| Device grant | Experimental | Yes | | Yes | | |
| Token exchange | Yes | Partial | | Yes | | |
| PAR | Experimental | Yes | Yes | | | |
| DPoP | Experimental | Yes | | | | |
| Client ID metadata documents | Experimental | Experimental | | | | |
| SAML | SP only, beta | Yes | | | | |
| SCIM | Beta | Tech preview | | | | |
| Admin console | No | Yes | | | | |
| License | MIT | Apache-2.0 | Apache-2.0 | Apache-2.0 | MIT | MIT |

A blank cell means we did not verify it, not that it is missing. Sources, retrieval date and when another tool fits better are in [docs/COMPARISON.md](docs/COMPARISON.md) and [Choosing theAuth](docs/WHEN-NOT-TO-USE.md).

[^src]: Sources, retrieval dates and when another tool fits better: [docs/COMPARISON.md](docs/COMPARISON.md).

## Status

Stable means SemVer applies. Beta means the API is covered by SemVer but there are known behavior or interoperability gaps. Experimental means it may change in a minor release, or the [stability policy](docs/STABILITY.md) does not cover it yet.

| Area | Status | Basis |
|---|---|---|
| Sign-in, sessions, social login, passkeys, TOTP | Stable | Root package, listed stable |
| Authorization server core: code with PKCE, refresh, client credentials, token exchange, discovery, dynamic registration | Stable | v2.0 commitment in the policy |
| MCP resource server (`mcpresource`) and RFC 9728 metadata | Experimental | Until `mcpresource` v1.0.0 |
| OpenID Provider features, device grant, DPoP, CIMD, PAR, JAR, CIBA, RAR, ID-JAG | Experimental | Not covered by the policy, or listed experimental |
| Agent identity and delegation | Experimental | Listed experimental |
| Persistent sessions | Experimental | Added in v2.14.0, listed experimental ([guide](docs/persistent-sessions.md)) |
| `iot/*`, `tokenvault`, `approvals`, `signals` (SSF and CAEP), `kv`, `otp`, `visitorsignal`, `agentpolicy`, `audit/checkpoint` | Experimental | Not in the policy yet |
| SAML SSO, SCIM, organizations, RBAC | Beta | API listed stable; no published IdP interop matrix |
| Memory storage, webhook and Splunk audit sinks | Stable | Listed stable |
| OTLP audit sink | Experimental | Until `audit/sinks/otlp` v1.0.0 |
| Postgres and MySQL storage | Beta | The full contract suite runs in CI on Postgres 16 and MySQL 8.4 ([storage](docs/STORAGE.md)) |
| SQLite storage, `clientauth`, `policy`, Gin, Echo and Fiber adapters | Experimental | First three listed experimental; adapters not in the policy |

## <img src=".github/readme/icons/shield.svg" width="24" height="24" alt=""> Trust and security

| Check it yourself | Where |
|---|---|
| Private vulnerability reporting, or support@glinr.com | [Security policy](.github/SECURITY.md) |
| What the authorization server defends against, and its limits | [Threat model](docs/THREAT-MODEL.md) |
| Which tests check which RFC behavior, and the gaps | [RFC conformance](docs/RFC-CONFORMANCE.md) |
| OpenID conformance suite, self-run | [Results](conformance/oidf/README.md) |
| Tests with the race detector, CodeQL, govulncheck, dependency review, Scorecard | [Workflows](.github/workflows) |
| 628 test files and 27 fuzz targets (counted 2026-12-26 at `9057408e`) | [Proof page](docs/PROOF.md), [Codecov](https://codecov.io/gh/glincker/theauth-go) |
| Cosign signatures and an SBOM on every release from v2.14.0 to v2.15.2, with build provenance | [Verify releases](docs/INSTALL.md#verify-releases) |
| MIT license, governance and maintainers | [License](LICENSE), [Governance](.github/GOVERNANCE.md), [Maintainers](.github/MAINTAINERS.md) |

Levelrail, our self-hosted deployment platform, imports the library. More in [docs/ABOUT.md](docs/ABOUT.md).

> [!IMPORTANT]
> Found a vulnerability? Report it privately through the [security policy](.github/SECURITY.md), not a public issue.

## Docs

| | |
|---|---|
| Start | [Documentation site](https://docs.theauth.dev/go) · [Install](docs/INSTALL.md) · [Examples](docs/EXAMPLES.md) · [API reference](https://pkg.go.dev/github.com/glincker/theauth-go/v2) |
| Build | [Features](docs/FEATURES.md) · [Agent quickstart](docs/AGENT-QUICKSTART.md) · [Storage](docs/STORAGE.md) · [All repo docs](docs/README.md) |
| Move | [FAQ and migration guides](docs/FAQ.md) · [Changelog](CHANGELOG.md) |
| Get help | [Support](.github/SUPPORT.md) · [Discussions](https://github.com/glincker/theauth-go/discussions) |

## Contribute and support the project

- **Star** [glincker/theauth-go](https://github.com/glincker/theauth-go) if it saved you from writing auth yourself.
- **Report** bugs and ideas in [issues](https://github.com/glincker/theauth-go/issues) and [discussions](https://github.com/glincker/theauth-go/discussions).
- **Contribute** code, docs or interop results: read [CONTRIBUTING](.github/CONTRIBUTING.md) and the [code of conduct](.github/CODE_OF_CONDUCT.md).
- **Translate**: see [how to add a language](docs/i18n/README.md).

## Made by

<p align="center"><sub>Built by <a href="https://glincker.com">GLINCKER</a>, a <a href="https://glinr.com">GLINR STUDIOS</a> company. More from the team:</sub></p>

<table align="center">
  <tr>
    <td align="center" width="33%">
      <a href="https://glinr.com"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/glinr-studios-dark.svg"><img src=".github/readme/glinr-studios-light.svg" alt="GLINR Studios" height="30"></picture></a><br />
      <sub>Open source from the team behind theAuth</sub>
    </td>
    <td align="center" width="33%">
      <a href="https://levelrail.com"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/levelrail/default.svg" height="40" alt="" /><br /><b>Levelrail</b></a><br />
      <sub>Self-hosted deployment platform. Git push, HTTPS, logs, rollback.</sub>
    </td>
    <td align="center" width="33%">
      <a href="https://thesvg.org"><img src=".github/readme/thesvg.svg" height="40" alt=""><br /><b>theSVG</b></a><br />
      <sub>Open SVG brand library with logos, icons and flags.</sub>
    </td>
  </tr>
</table>
