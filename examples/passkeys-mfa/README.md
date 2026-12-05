# passkeys-mfa

Passkey registration and login (WebAuthn), plus password sign-in with a TOTP step-up, on one demo page.

## Run

```sh
go run ./examples/passkeys-mfa
```

Open `http://localhost:8080`. `ADDR`, `ORIGIN`, `RPID` and `RATE_LIMIT_PER_IP` override the defaults. Browsers allow WebAuthn on `localhost` over plain http; any other host needs https.

The page shows the TOTP secret and `otpauth://` URI as text; add them to an authenticator app by hand. Storage is in memory and the encryption key is new on every run.

## Test

```sh
go test ./examples/passkeys-mfa
```

The test signs up, registers a passkey with a software authenticator, signs in with it, enrolls TOTP, and checks that a password sign-in stays pending until the code is verified.
