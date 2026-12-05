# oauth-consent

An authorization server whose consent screen belongs to your app. `AuthorizationServerConfig.ConsentHandler` sends the user to `/consent`, the form lets them untick scopes, and `CompleteConsent` issues a code for what is left, for at most one hour.

## Run

```sh
go run ./examples/oauth-consent
```

Open `http://localhost:8086`, sign in with any email, and decide on the consent page. The same process plays the OAuth client and shows the granted scope on `/callback`. `ADDR` and `BASE_URL` override the address.

## Test

```sh
go test ./examples/oauth-consent
```

The test narrows a grant to one scope, checks that a cross-origin form post is refused, and checks the deny redirect. Tickets and CSRF rules are in [host-owned consent](../../docs/oauth-consent.md).
