# fiber-app

theauth inside Fiber v2 through [`adapters/fiber`](../../adapters/fiber) (experimental). Fiber runs on fasthttp, so responses from the mounted routes are buffered.

## Run

```sh
cd examples/fiber-app
GOWORK=off go run .
```

It listens on `:8085` (`ADDR` and `BASE_URL` override it).

```sh
curl -X POST http://localhost:8085/auth/magic-link \
  -H 'Content-Type: application/json' -d '{"email":"you@example.com"}'
```

The default sender prints the mail to the log. Open the verify link, then visit `/me` in the same browser. `email.Noop` and `SecureCookie: false` are for local use only.

## Test

`GOWORK=off go test ./...` requests a link, follows it and reads `/me`. No network or database is needed.
