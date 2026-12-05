# mcp-server

An authorization server and a protected resource for an MCP deployment, in one process on two ports. The authorization server is theauth (`Config.AuthorizationServer`); the resource server validates its access tokens with the separate `mcpresource` module and serves RFC 9728 metadata. `/mcp` here is a plain JSON endpoint that echoes the caller. For a real MCP transport with the `modelcontextprotocol/go-sdk` module, see [`integration/mcp-interop`](../../integration/mcp-interop).

## Run

```sh
cd examples/mcp-server
GOWORK=off go run .
```

The authorization server listens on `localhost:8090` and the resource on `localhost:8091/mcp`. `AS_ADDR`, `MCP_ADDR`, `ISSUER`, `MCP_RESOURCE` and `REGISTRATION_TOKEN` override the defaults. Change the registration token before anyone else can reach the port.

```sh
curl -i localhost:8091/mcp                                            # 401 with resource_metadata
curl localhost:8091/.well-known/oauth-protected-resource/mcp
curl localhost:8090/.well-known/oauth-authorization-server
```

## Test

```sh
GOWORK=off go test ./...
```

The test goes from the 401 challenge through discovery, client registration, PKCE and the token exchange to an authenticated call. Login and consent are simulated by a password signup.
