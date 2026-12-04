# Identity Assertion JWT Authorization Grant (ID-JAG)

Implements the flow in `draft-ietf-oauth-identity-assertion-authz-grant`: a client that already holds a user's identity at one authorization server (the IdP) trades it for a short lived assertion addressed to a second authorization server, then redeems that assertion there for an access token. The user is not sent through another consent page.

The draft is still moving. Names and checks here follow the version this was written against, so expect changes.

## Issuing (this server acts as the IdP)

```go
AuthorizationServer: &theauth.AuthorizationServerConfig{
    Issuer: "https://idp.example.com",
    IDJAG: &theauth.IDJAGConfig{
        Audiences: []string{"https://rs-as.example.com"}, // authorization servers you may address
        TTL:       5 * time.Minute,                       // default 5, at most 10
    },
}
```

The client calls the token endpoint with RFC 8693 token exchange:

```
POST /oauth/token
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&requested_token_type=urn:ietf:params:oauth:token-type:id-jag
&subject_token=<access token issued by this server to this client>
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&audience=https://rs-as.example.com
&resource=https://rs.example.com/api
&scope=read
```

The response has `issued_token_type` set to the id-jag URN, `token_type` `N_A`, and the assertion in `access_token`. It is a JWT with `typ` `oauth-id-jag+jwt` and the claims `iss`, `sub`, `aud`, `client_id`, `jti`, `iat`, `exp`, `scope` and `resource`.

Checks: the client authenticates; `audience` must be in `IDJAG.Audiences`; the subject token must be an unrevoked access token this server issued to that same client for a user (agent tokens are refused); a DPoP bound subject needs a matching proof; `scope` can only narrow the subject's scope; `exp` never outlives the subject token.

This server has no ID token issuance, so the subject is one of its own access tokens (JWT or opaque) rather than an ID token.

Turning `IDJAG` on also advertises the token exchange grant, and the token exchange path for ordinary agent delegation still needs `AgentIdentity`.

## Redeeming (this server acts as the second authorization server)

Redemption uses the existing jwt-bearer grant, so it needs `JWTBearer` with the issuing server listed as a trusted issuer (JWKS URL, allowed algorithms and a `SubjectMapper`), plus `IDJAG` set (the audiences list can be empty).

```
POST /oauth/token
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=<id-jag>&resource=https://rs.example.com/api&scope=read
(+ client authentication)
```

An assertion whose header `typ` is `oauth-id-jag+jwt` gets extra checks on top of the normal ones (trusted issuer, signature, `aud` equals this issuer, freshness, `jti` replay):

- the client must authenticate, and the `client_id` claim must equal that client;
- `jti` is required;
- if the assertion has a `resource`, it must equal the request's `resource`;
- the granted scope is the assertion's `scope`, narrowed by the request, and must fit the resource's catalog.

A redemption refused for any of these leaves the assertion unused. Without `IDJAG` set, such an assertion is refused.

## Audit events

`id_jag.issued` on issue. Redemption emits the existing `jwt_bearer.token_minted`.

## Required claim matchers

Any jwt-bearer trusted issuer can require claims on the verified assertion with `TrustedJWTIssuer.RequiredClaims`. This matters for multi-tenant issuers (GitHub Actions, GitLab CI, cloud workload identity) where a valid signature only proves the token came from the platform, not from your project. See [GitHub Actions OIDC](github-actions-oidc.md).

```go
RequiredClaims: []theauth.ClaimMatcher{
    {Claim: "repository", Equals: "acme/app"},
    {Claim: "ref", Pattern: "refs/heads/release/*"},
    {Claim: "environment", OneOf: []string{"staging", "production"}},
    {Claim: "actor", Present: true},
}
```

- Each matcher sets exactly one of `Equals`, `OneOf`, `Pattern` or `Present`. Anything else is rejected by `New` with `ErrInvalidClaimMatcher`, naming the issuer and claim.
- All matchers must pass. A missing claim fails.
- Comparison is exact and case sensitive. Values are never coerced: a number or boolean claim matches only `Present`.
- A string array claim passes if any string element matches.
- `Pattern` is a glob where `*` matches any run of characters, including `/`. It is anchored to the whole value, and there is no regex.
- `Present` means the claim exists and is not null, an empty string or an empty array.
- A dotted name such as `ctx.team` reads a nested object when no top level claim has that exact name.
- Matchers run after the signature check. A failure returns `invalid_grant` with no claim names or values and emits `jwt_bearer.claims_denied` (issuer, failed claim names, agent when known).
- `TrustedJWTIssuer.Audience` replaces the authorization server URL as the expected `aud` for that issuer.
- With no matchers configured the behavior is unchanged.

