# Examples

Runnable apps live in [`examples/`](../examples). Each has a short README and a test that needs no network or external database. Some are their own Go module: run those from inside the directory with `GOWORK=off`, and the others with `go run ./examples/<name>` from the repository root. More in the [example apps guide](https://docs.theauth.dev/go/getting-started/example-apps).

| Example | Shows |
|---|---|
| [`stdlib-app`](../examples/stdlib-app) | magic link sign-in on `net/http` |
| [`chi-app`](../examples/chi-app) | the same on chi, with optional Postgres |
| [`gin-app`](../examples/gin-app), [`echo-app`](../examples/echo-app), [`fiber-app`](../examples/fiber-app) | the framework adapters (experimental) |
| [`single-binary-sqlite`](../examples/single-binary-sqlite) | one binary and one SQLite file, setup token, API tokens, a `clientauth` CLI |
| [`oauth-multi-provider`](../examples/oauth-multi-provider) | social sign-in; other provider packages are in the [provider catalog](provider-catalog.md#providers-with-their-own-package) |
| [`passkeys-mfa`](../examples/passkeys-mfa) | passkeys and a TOTP step-up |
| [`mcp-server`](../examples/mcp-server) | authorization server and protected resource: RFC 9728 discovery, registration, PKCE, token, call |
| [`oauth-consent`](../examples/oauth-consent) | a consent screen your app owns |
| [`cli-device-login`](../examples/cli-device-login) | RFC 8628 device grant from a CLI |
| [`ai-agent-guard`](../examples/ai-agent-guard) | agent tokens, tool approval, taint rules, token vault |
| [`observability-otel`](../examples/observability-otel), [`observability-prom`](../examples/observability-prom) | tracing and metrics bridges |
| [`iot/`](../examples/iot) | MQTT auth, offline device decisions, audit receipts (experimental) |

Short snippets for lifecycle hooks, the security doctor, agent policies, policy shrink and GitHub Actions OIDC are `Example` functions in [`example_test.go`](../example_test.go), shown on pkg.go.dev.
