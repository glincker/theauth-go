# ai-agent-guard

The checks between an AI agent and a side effect, in one program with no network or database:

| File | Shows |
| --- | --- |
| `token.go` | `MintAgentToken` and `RequireAbility`: the agent keeps an ability only while its owner does |
| `guard.go` | `policy/toolguard`: single use human approval above an amount, and a taint rule against injected input |
| `vault.go` | `tokenvault`: a delegated agent gets an access token, never the refresh token |
| `smoke.go` | one refresh grant against a real provider preset |

The `toolguard`, `tokenvault` and `policy` packages are experimental ([stability](../../docs/STABILITY.md)).

## Run

```sh
go run ./examples/ai-agent-guard
```

To check a token vault preset against the live provider with your own test credentials:

```sh
PROVIDER=github CLIENT_ID=... CLIENT_SECRET=... REFRESH_TOKEN=... go run ./examples/ai-agent-guard smoke
```

Add `--dry-run` to print the request shape with values masked; nothing is sent.

## Test

```sh
go test ./examples/ai-agent-guard
```
