# gin-app

theauth inside Gin through [`adapters/gin`](../../adapters/gin) (experimental): `theauthgin.Mount` serves the routes and `theauthgin.RequireAuth` guards `/me`.

## Run

```sh
cd examples/gin-app
GOWORK=off go run .
```

It listens on `:8081` (`ADDR` and `BASE_URL` override it).

```sh
curl -X POST http://localhost:8081/auth/magic-link \
  -H 'Content-Type: application/json' -d '{"email":"you@example.com"}'
```

The default sender prints the mail to the log. Open the verify link, then visit `/me` in the same browser. `email.Noop` and `SecureCookie: false` are for local use only.

## Test

`GOWORK=off go test ./...` requests a link, follows it and reads `/me`. No network or database is needed.
