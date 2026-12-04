# Captcha

`Config.Captcha` requires a solved captcha on the public endpoints that create accounts, check
passwords or send mail. It is off when nil.

```go
verifier, err := theauth.NewTurnstileVerifier(os.Getenv("TURNSTILE_SECRET"), nil)
if err != nil {
	return err
}
a, err := theauth.New(theauth.Config{
	// ...
	Captcha: &theauth.CaptchaConfig{
		Verifier: verifier,
		Hostname: "app.example.com",
	},
})
```

## Guarded endpoints

| Name in `Endpoints` | Constant | Route | Default expected action |
| --- | --- | --- | --- |
| `sign-up` | `CaptchaSignUp` | `POST {PathPrefix}/email-password/signup` | `sign_up` |
| `sign-in` | `CaptchaSignIn` | `POST {PathPrefix}/email-password/signin` | `sign_in` |
| `magic-link` | `CaptchaMagicLink` | `POST {PathPrefix}/magic-link` | `magic_link` |
| `reset-password` | `CaptchaPasswordReset` | `POST {PathPrefix}/email-password/forgot` | `reset_password` |

All four are guarded unless `Endpoints` lists a subset. An unknown name makes `New` fail. Other
routes and the Go API are not checked.

## Sending the token

Send it in the `X-Captcha-Token` header (`TokenHeader`), or as `captchaToken` in the JSON body. The
header wins. A cross origin page needs the header in your CORS allow list.

The check runs after the per IP rate limit and before the per email limit and the handler, so a
request without a solved captcha does not spend another person's per email budget, sends no mail and
tests no password.

## Responses

| Status | Code | When |
| --- | --- | --- |
| 400 | `captcha_required` | No token |
| 400 | `captcha_failed` | The token was rejected, or it could not be checked and `FailOpen` is false |

The body is `{"code","message"}`, or whatever `Config.ErrorResponder` writes. Each refusal emits the
audit event `captcha.failed` with `endpoint` and `reason` (`missing`, `rejected`, `unavailable`).
The token is never recorded or logged.

## Built in verifiers

| Constructor | Verify URL | Checks |
| --- | --- | --- |
| `NewTurnstileVerifier(secret, client)` | `https://challenges.cloudflare.com/turnstile/v0/siteverify` | `success`, `hostname`, `action` |
| `NewHCaptchaVerifier(secret, client)` | `https://api.hcaptcha.com/siteverify` | `success`, `hostname` |
| `NewRecaptchaVerifier(secret, minScore, client)` | `https://www.google.com/recaptcha/api/siteverify` | `success`, `hostname`, `action`, `score` at least `minScore` (zero means 0.5) |

Each posts `secret`, `response` and `remoteip` as a form. `client` may be nil; redirects are never
followed. `remoteip` is the client address as the rate limiter sees it, so set
`Config.TrustedProxies` behind a proxy. `hostname` is checked only when `CaptchaConfig.Hostname` is
set. Set it: without it a token solved on another site is accepted if the provider allows that
domain for the site key, and the [security doctor](SECURITY-DOCTOR.md) reports
`captcha.no_hostname`.

### Actions

Turnstile and reCAPTCHA v3 tokens carry the action the page asked for, and a token for another
action is rejected. Set it on the widget (`data-action="sign_in"`, or
`grecaptcha.execute(key, {action: "sign_in"})`), name your own in `CaptchaConfig.Actions`, or map an
endpoint to `""` to skip the check.

## When the provider cannot be reached

A transport error, a timeout, a 5xx answer or an unreadable answer refuses the request. With
`FailOpen` true such a request passes, provided it carries a token, and each bypass is logged at
error level; a missing or rejected token is still refused. A 429 answer counts as a rejection, with
or without `FailOpen`, because anyone sending junk tokens can use up the provider quota. The [security doctor](SECURITY-DOCTOR.md) reports `captcha.fail_open`.

## Your own verifier

```go
type CaptchaVerifier interface {
	Verify(ctx context.Context, in theauth.CaptchaInput) error
}
```

Return nil to accept. Wrap `theauth.ErrCaptchaUnavailable` when the check could not be made; every
other error counts as a rejection, so an unclassified failure never fails open. Honor `ctx`, which
carries `Timeout`.

## Limits

| Setting | Default | Meaning |
| --- | --- | --- |
| `Timeout` | 5s | One verification |
| `MaxTokenBytes` | 8192 | A longer token is rejected without calling the provider |
| `MaxBodyBytes` | 16384 | Body buffered to find `captchaToken`; a larger body counts as having none. The guarded handlers read at most 16 KiB |
