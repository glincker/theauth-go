# echo-app

theauth inside Echo through [`adapters/echo`](../../adapters/echo) (experimental): `theauthecho.Mount` serves the routes and `theauthecho.RequireAuth` guards `/me`.

## Run

```sh
cd examples/echo-app
GOWORK=off go run .
```

It listens on `:8082` (`ADDR` and `BASE_URL` override it).

```sh
curl -X POST http://localhost:8082/auth/magic-link \
  -H 'Content-Type: application/json' -d '{"email":"you@example.com"}'
```

The default sender prints the mail to the log. Open the verify link, then visit `/me` in the same browser. `email.Noop` and `SecureCookie: false` are for local use only.

## Test

`GOWORK=off go test ./...` requests a link, follows it and reads `/me`. No network or database is needed.
