# oauth-multi-provider

Social sign-in with GitHub, Google, Microsoft and Discord on one theauth instance. Only providers with both a client id and a secret are enabled. Setup for the other provider packages is in the [provider catalog](../../docs/provider-catalog.md).

## Run

```sh
cd examples/oauth-multi-provider
GITHUB_CLIENT_ID=... GITHUB_CLIENT_SECRET=... GOWORK=off go run .
```

Register `http://localhost:8084/auth/providers/<name>/callback` as the redirect URI at each provider, then open `http://localhost:8084/`. The variables are `GITHUB_*`, `GOOGLE_*`, `MICROSOFT_*` (plus `MICROSOFT_TENANT`) and `DISCORD_*`; `ADDR` and `BASE_URL` override the address. `.env.example` lists them.

## Test

```sh
GOWORK=off go test ./...
```

The test walks start, callback and `/me` with a fake provider. It does not contact any real provider.
