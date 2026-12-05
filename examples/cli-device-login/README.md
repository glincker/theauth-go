# cli-device-login

A CLI that signs in with the OAuth 2.0 device grant (RFC 8628) against a theauth authorization server. The CLI uses only the standard library: discovery, device authorization, polling with `slow_down`, `access_denied` and `expired_token` handling.

## Run

Start the demo server, which registers a client and prints the command to run:

```sh
go run ./examples/cli-device-login/server
```

Then run the printed command, open the verification URL, sign in and approve:

```sh
go run ./examples/cli-device-login -issuer http://127.0.0.1:8080 -client-id <id> -scope profile -resource http://127.0.0.1:8080/api
```

Add `-open` to open a browser and `-json` to print the token response.

The server must run theauth with `AuthorizationServerConfig.DeviceAuthorization` ([guide](../../docs/device-authorization.md)). For a CLI that signs in to `Config.APITokens` with the `clientauth` package, see [`single-binary-sqlite/cmd/mycli`](../single-binary-sqlite).

## Test

```sh
go test ./examples/cli-device-login/...
```

The tests cover the polling rules against a scripted token endpoint and one full login against the library's own authorization server.
