<p align="center">
  <a href="https://github.com/glincker/theauth-go"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/switch-go-dark.svg"><img src=".github/readme/switch-go-light.svg" alt="theAuth for Go (this repository)" height="40"></picture></a>
  <a href="https://github.com/glincker/theauth"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/switch-typescript-dark.svg"><img src=".github/readme/switch-typescript-light.svg" alt="theAuth for TypeScript" height="40"></picture></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/readme/banner-dark.svg">
    <img src=".github/readme/banner-light.svg" alt="theAuth, an authentication library for Go: OAuth 2.1, OpenID Connect, passkeys, SAML SSO, SCIM and MCP" width="880">
  </picture>
</p>

# theauth-go

Authentication that runs inside your Go server. Sign-in, sessions, passkeys and an OAuth 2.1 authorization server for your own users, your own API clients and MCP clients. Your database, your process, MIT licensed.

[![CI](https://github.com/glincker/theauth-go/actions/workflows/ci.yml/badge.svg)](https://github.com/glincker/theauth-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/glincker/theauth-go/v2.svg)](https://pkg.go.dev/github.com/glincker/theauth-go/v2)
[![Release](https://img.shields.io/github/v/release/glincker/theauth-go?label=release)](https://github.com/glincker/theauth-go/releases)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/glincker/theauth-go/badge)](https://scorecard.dev/viewer/?uri=github.com/glincker/theauth-go)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

```bash
go run github.com/glincker/theauth-go/v2/cmd/theauth-go@v2.13.0 init --dir myapp
cd myapp && go mod init myapp
go get github.com/glincker/theauth-go/v2@latest && go mod tidy
cp .env.example .env && set -a && . ./.env && set +a
go run .
```

That writes a `main.go` you can read in a minute, with email and password sign-in, sessions, magic-link routes and in-memory storage. `GET /auth/me` is a protected route ([try it with curl](#try-the-scaffold)). Until you set an email sender, magic links are printed to the server log. `--storage postgres` or `--storage mysql` picks a database.

The command pins v2.13.0 because `go run` cannot start the v2.14.0 CLI: that tag's `go.mod` has a `replace` directive. SQLite and router choice (`--storage sqlite`, `--framework`) are in no release up to v2.14.0, see [scaffold options](#scaffold-options).

**Can I trust it?** Check before you adopt:

- Young project: first commit 2026-06-20, small team, no independent audit, no OpenID certification. [Why and when not to use it](docs/WHEN-NOT-TO-USE.md).
- Stable under SemVer: sign-in, sessions, social login, passkeys, TOTP and the authorization server core. The [status table](#status) shows what is beta or experimental.
- v2.14.0 is signed and ships an SBOM ([verify it](docs/INSTALL.md#verify-releases)); v2.10.0 to v2.13.0 have no signed assets. The repo runs CodeQL and govulncheck and publishes a [threat model](docs/THREAT-MODEL.md).
- The `modelcontextprotocol/go-sdk` client completes discovery, registration, PKCE and a tool call against it in a demo you can run yourself ([`integration/mcp-interop`](integration/mcp-interop)). Login and consent are simulated there.

Using an AI assistant? Add the docs server with `claude mcp add --transport http theauth-docs https://docs.theauth.dev/mcp`, or copy [`llms.txt`](llms.txt) into your project as `AGENTS.md` ([other tools](docs/ai-assistants.md)).

[Quickstart](#quickstart) · [Examples](docs/EXAMPLES.md) · [Docs](https://docs.theauth.dev/go) · [RFC conformance](docs/RFC-CONFORMANCE.md) · [Security](.github/SECURITY.md)

If it saved you from writing auth by hand, a star helps other Go developers find it.

## Quickstart

Needs Go 1.26.

### Try the scaffold

With the server from the commands at the top running, open a second terminal in `myapp`:

```bash
set -a && . ./.env && set +a
curl -c jar -X POST localhost:8080/auth/email-password/signup \
  -H 'Content-Type: application/json' -H "X-Setup-Token: $THEAUTH_SETUP_TOKEN" \
  -d '{"email":"you@example.com","password":"twelve-chars-min"}'
curl -b jar localhost:8080/auth/me    # your user as JSON
```

The first sign-up needs the setup token from `.env`. After it, sign-up is closed unless you set `OpenSignupAfterFirstUser`. [What we ran, and what it printed](docs/PROOF.md#quick-start-run).

### Scaffold options

`init` also takes `--storage sqlite` and `--framework stdlib|chi|gin|echo|fiber`. No release up to v2.14.0 has them, so run the CLI from a clone:

```bash
git clone https://github.com/glincker/theauth-go && cd theauth-go
go run ./cmd/theauth-go init --dir ../myapp --storage sqlite --framework gin
cd ../myapp && go mod init myapp
```

Then run the `go get` line that `init` prints, and load `.env` and `go run .` as above. These scaffolds add their own protected route, `GET /me`. For SQLite and the Gin, Echo and Fiber adapters the printed line pins exact commits: the `storage/sqlite` v0.3.0 tag does not compile with a released root module, and the adapters have no tag yet.

![theauth-go init with SQLite storage, a request refused without a session, the first sign-up and the protected route](.github/demo/quickstart.gif)

Recorded from a source build with [`quickstart.tape`](.github/demo/quickstart.tape).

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

This keeps data in memory, so it is gone on restart. `a.Handler()` is a plain `http.Handler`, so no `http.StripPrefix` is needed. With chi, call `a.Mount(r)`.

<details>
<summary>The same app on SQLite</summary>

The SQLite module is [experimental](#status); Postgres and MySQL storage are also available. Keep the pinned versions until a newer `storage/sqlite` tag exists: v0.3.0 does not compile with v2.12.0, v2.13.0 or v2.14.0.

```bash
go get github.com/glincker/theauth-go/v2@v2.14.0 github.com/glincker/theauth-go/storage/sqlite@v0.3.1-0.20261205234015-dd7c315cc459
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

## What it solves

| Your problem | What theauth-go does |
|---|---|
| Adding login to a Go app means stitching several packages together | Passwords, magic links, social login, passkeys, TOTP and sessions come from one module |
| MCP clients expect OAuth 2.1 with discovery and PKCE | Runs the authorization server in your process and guards tools with the `mcpresource` module |
| A business customer asks for SSO and user provisioning | SAML 2.0 service provider, SCIM 2.0, organizations and RBAC (beta) |
| A hosted identity vendor would own your user table | Users, sessions and tokens stay in SQLite, Postgres or MySQL that you run |
| AI agents need their own credentials and narrower rights | Agent identities, delegation and token exchange (experimental) |

## Features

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

Adapters exist for Gin, Echo and Fiber (experimental, not tagged yet). Details and guides: [docs/FEATURES.md](docs/FEATURES.md).

### Checked against a real MCP client

The `modelcontextprotocol/go-sdk` client (v1.8.0) completes discovery, dynamic client registration, PKCE, token exchange and an authenticated tool call in [`integration/mcp-interop`](integration/mcp-interop). Login and consent are simulated, so this proves the protocol path, not a production deployment.

![The modelcontextprotocol/go-sdk client authenticating against a theauth-go authorization server: discovery, dynamic registration, PKCE, token exchange and a tool call](.github/demo/mcp-auth.gif)

Run it with `cd integration/mcp-interop && GOWORK=off go run ./cmd/demo`.

## How it compares

| | theauth-go | Keycloak | fosite | zitadel/oidc | goth | authboss |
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
| OpenID certified | No | Yes | | Relying party | | |
| License | MIT | Apache-2.0 | Apache-2.0 | Apache-2.0 | MIT | MIT |

A blank cell means we did not verify it, not that it is missing. Sources, retrieval date and the cases where each of them beats theauth-go are in [docs/COMPARISON.md](docs/COMPARISON.md). Also read [when not to use it](docs/WHEN-NOT-TO-USE.md).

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
| OpenID conformance suite, self-run, not a certification | [Results](conformance/oidf/README.md) |
| Tests with the race detector, CodeQL, govulncheck, dependency review, Scorecard | [Workflows](.github/workflows) |
| 453 test files and 27 fuzz targets (counted 2026-12-03); line coverage is about 46 percent | [Proof page](docs/PROOF.md), [Codecov](https://codecov.io/gh/glincker/theauth-go) |
| Cosign signatures, SBOM and build provenance on v2.8.0, v2.9.0 and v2.14.0. **v2.10.0 to v2.13.0 have no signed assets** because the release workflow failed | [Verify releases](docs/INSTALL.md#verify-releases) |
| MIT license, governance and maintainers | [License](LICENSE), [Governance](.github/GOVERNANCE.md), [Maintainers](.github/MAINTAINERS.md) |

Know before you adopt: the first commit is dated 2026-06-20, the team is small, and there is no independent security audit or OpenID certification. Levelrail, a product from the same maintainer, imports the library. More in [docs/ABOUT.md](docs/ABOUT.md).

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

## Made by

<p align="center"><sub>Built by <a href="https://glincker.com">GLINCKER</a>, a <a href="https://glinr.com">GLINR STUDIOS</a> company. More from the team:</sub></p>

<table align="center">
  <tr>
    <td align="center" width="33%">
      <a href="https://glinr.com"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/glinr-studios-dark.svg"><img src=".github/readme/glinr-studios-light.svg" alt="GLINR Studios" height="30"></picture></a><br />
      <sub>Open source from the team behind theAuth</sub>
    </td>
    <td align="center" width="33%">
      <a href="https://levelrail.com"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@main/public/icons/levelrail/default.svg" height="40" alt="" /><br /><b>Levelrail</b></a><br />
      <sub>Self-hosted deployment platform. Git push, HTTPS, logs, rollback.</sub>
    </td>
    <td align="center" width="33%">
      <a href="https://thesvg.org"><img src=".github/readme/thesvg.svg" height="40" alt=""><br /><b>theSVG</b></a><br />
      <sub>Open SVG brand library with logos, icons and flags.</sub>
    </td>
  </tr>
</table>
