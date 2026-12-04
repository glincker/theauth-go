# OpenID conformance, self-run

`scripts/oidf-conformance.sh` runs the [OpenID Foundation conformance suite](https://gitlab.com/openid/conformance-suite) (pinned release, Docker only, no published ports) against the throwaway provider in `provider/`.

These are self-run results. theauth-go is not certified by the OpenID Foundation.

```bash
scripts/oidf-conformance.sh                                    # strict: library defaults
PKCE_SHIM=true scripts/oidf-conformance.sh                     # with the PKCE shim, gated on baseline-shim.json
OIDF_PLANS=config scripts/oidf-conformance.sh                  # one plan
OIDF_WORK=$HOME/.cache/theauth-oidf scripts/oidf-conformance.sh # keep the suite checkout and results
```

Needs Docker with about 4 GB free for containers, and network access to fetch the suite images and checkout.

## PKCE shim

theauth requires PKCE S256 on every authorization code request (OAuth 2.1). The Basic OP modules send none, so without the shim the browser never reaches the callback and Basic OP cannot pass. `-pkce-shim` makes the example provider add PKCE for clients that send none. Results from a shimmed run show how the rest of the server behaves. They are not evidence that theauth meets the Basic OP profile.

## Results, 2026-12-04, suite release-v5.3.5

This is a self run, not a certification. Strict mode Basic OP was not run.

| Plan | Mode | Modules | Passed | Warning | Review | Skipped | Failed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Config OP | library defaults | 1 | 1 | 0 | 0 | 0 | 0 |
| Config OP | PKCE shim | 1 | 1 | 0 | 0 | 0 | 0 |
| Basic OP | PKCE shim | 35 | 25 | 2 | 4 | 4 | 0 |

- Warnings: userinfo returns a subset of the `profile` claims, and no `name` for a `claims` request (the `claims` parameter is not supported).
- Review: a person must check a screenshot of the login or error page. Review is not a pass. Modules: `oidcc-prompt-login`, `oidcc-max-age-1`, `oidcc-ensure-registered-redirect-uri`, `oidcc-ensure-request-object-with-redirect-uri`.
- Skipped: `address` and `phone` scopes, `oidcc-scope-all`, and unsigned request objects are not offered.

## Provider settings the suite depends on

- `SigningAlg: "RS256"`: OpenID Connect Discovery requires RS256 for ID tokens, and the default is EdDSA.
- `ClientCompat.OptionalResource` with one resource: the suite sends no `resource` parameter.
- `ACRValues`: the suite asks for an advertised `acr`. theauth enforces `acr_values` as step-up, so asking for a value no session can reach keeps returning to login.
- `AccessTokenRevocation`: lets a replayed code revoke the access token issued from it.

FAPI 2.0 has not been run. It needs mutual TLS or `private_key_jwt` client keys, two such clients and a resource endpoint in the provider.
