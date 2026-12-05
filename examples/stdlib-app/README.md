# stdlib-app

theauth behind a plain `net/http.ServeMux`. `a.Handler()` is an `http.Handler`, so no router library is needed.

## Run

```sh
cd examples/stdlib-app
GOWORK=off go run .
```

It listens on `:8083` (`ADDR` and `BASE_URL` override it).

```sh
curl -X POST http://localhost:8083/auth/magic-link \
  -H 'Content-Type: application/json' -d '{"email":"you@example.com"}'
```

The default sender prints the mail to the log. Open the verify link, then visit `/me` in the same browser. `email.Noop` and `SecureCookie: false` are for local use only.

## Test

`GOWORK=off go test ./...` requests a link, follows it and reads `/me`. No network or database is needed.
