# AuthZEN decision point

The `authzen` package serves the [OpenID Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html),
so gateways and services can ask "may this subject do this action on this resource" in a standard shape.

| Endpoint | Method | Spec section |
| --- | --- | --- |
| `/access/v1/evaluation` | POST | 6, Access Evaluation |
| `/access/v1/evaluations` | POST | 7, Access Evaluations (batch) |
| `/.well-known/authzen-configuration` | GET | 9, metadata |

The subject, resource and action search APIs (section 8) are not served, and the metadata omits
their endpoints, which section 9.1.1 defines as "not supported". Signed metadata is not produced.

## Mount it on a theauth instance

```go
doc, _ := policy.Parse(raw)

_, err := authzen.Mount(router, auth, authzen.MountConfig{
	Config: authzen.Config{
		PolicyDecisionPoint: "https://pdp.example.com",
		Decider:             &authzen.PolicyDecider{Source: authzen.StaticPolicies(doc)},
		Authenticate:        authzen.APITokenAuth(auth, ""),
	},
})
```

`router` is anything with `Handle(path, handler)`, such as a chi router or `*http.ServeMux`.
Nothing is served until you mount it.

Without an instance, `authzen.New(cfg)` returns an `http.Handler`; register each of `Paths()`.
Paths are matched in full, so do not strip a prefix. If the decision point identifier has a path
(`https://pdp.example.com/tenant1`), the endpoints move under it and the metadata is served at
`/.well-known/authzen-configuration/tenant1` (section 9.2).

`PolicyDecisionPoint` must use `https`. Plain `http` is accepted for loopback hosts only.
Serve the endpoints over TLS.

## Caller authentication

The decision endpoint is an oracle, so there is no anonymous mode: `New` fails without
`Authenticate`, and a caller with an empty `ID` is refused. Nothing is read from the body before
the caller is authenticated. The metadata document is public.

| Helper | Accepts |
| --- | --- |
| `APITokenAuth(auth, ability)` | A bearer API token that currently holds `ability` (default `authzen:evaluate`) or `root`. Needs `Config.APITokens`. If `APITokensConfig.Abilities` lists allowed names, add it there. A user owned token only keeps abilities its owner holds (`UserAbilities`). |
| `AccessTokenAuth(auth, opts)` | A bearer access token from the instance's authorization server for `opts.Audience` with scope `opts.Scope` (default `authzen:evaluate`), checked by introspection with `opts.ClientID` and `opts.ClientSecret`. Refresh tokens, DPoP bound tokens and answers without an `exp` in the future are refused. |

Or write your own `AuthenticateFunc`. Return an error wrapping `ErrForbidden` for 403 or
`ErrUnavailable` for 500; any other error is 401.

`Authorize` limits what each caller may ask. It runs for every entry before anything is
evaluated, and one refusal refuses the whole request. Without it every authenticated caller may
ask about any subject, which the [security doctor](SECURITY-DOCTOR.md) reports as
`authzen.no_authorize`:

```go
cfg.Authorize = func(ctx context.Context, c authzen.Caller, req authzen.EvaluationRequest) error {
	if c.ID != gatewayID && req.Subject.ID != c.ID {
		return authzen.ErrForbidden
	}
	return nil
}
```

## Requests and responses

Types follow sections 5 to 7: `subject` (`type`, `id`, `properties`), `resource` (`type`, `id`,
`properties`), `action` (`name`, `properties`), `context`; the answer is `decision` plus an
optional `context`.

- Unknown members are ignored at every level (section 10.1.1). Names are case sensitive.
- A member whose value is `null` counts as absent.
- `type`, `id` and `name` must be non empty strings.
- `context` and each `properties` object hold at most `Config.MaxMembers` members.
- Ids are compared exactly, byte for byte: no case folding and no compatibility folding, so
  `Alice` and `alice` are different subjects. `subject.id` and `resource.id` must be in Unicode
  Normalization Form C, otherwise the request is a 400. Store ids in that form.
- Following section 11.5, the body is refused when it is not valid UTF-8, repeats a member name,
  has an unpaired surrogate, or holds an integer beyond 2^53 or a number out of double range.
- `Content-Type` must be `application/json`.

### Batches

Top level `subject`, `action`, `resource` and `context` are defaults; a member inside an entry
replaces the whole default (section 7.1.1). Without a non empty `evaluations` array the request is
a single evaluation and the response is a single decision (section 7.1). Every entry must be
complete after defaults, otherwise the whole request is a 400.

| `options.evaluations_semantic` | Behaviour |
| --- | --- |
| `execute_all` (default) | Every entry is evaluated, in order. |
| `deny_on_first_deny` | Stops after the first deny or failed entry. The response ends with it. |
| `permit_on_first_permit` | Stops after the first permit. The response ends with it. |

Entries are evaluated one at a time. Within a batch, a shared `context` or `properties` object is
mapped once, and `StoredPolicies` loads attachments once per distinct subject list.

## Status codes

A deny is a 200 with `{"decision": false}`. Error bodies are a plain message string (section 10.1.2).

| Status | When |
| --- | --- |
| 400 | Wrong content type, malformed or non conforming JSON, missing required member, unknown semantic, too many entries or members, an id that is not NFC, nesting too deep |
| 401 | Caller not authenticated (`WWW-Authenticate: Bearer`) |
| 403 | Caller lacks the ability or scope, or `Authorize` refused |
| 405 | Wrong method |
| 413 | Body over `MaxBodyBytes` |
| 429 | A rate limit refused the request |
| 500 | The decision could not be made or recorded, or a caller check is unavailable |

`X-Request-ID` is echoed on every response when the request carries it (section 10.1.3).

### Failures deny

A `Decider` error or panic never releases a permit and its text is never sent. A single
evaluation answers 500. In a batch that entry is
`{"decision":false,"context":{"error":{"status":500,"message":"Internal Error"}}}` (section 7.2.1).

## Limits

| Setting | Default | Meaning |
| --- | --- | --- |
| `Config.MaxBodyBytes` | 262144 | Request body cap |
| `Config.MaxEvaluations` | 100 | Entries per batch |
| `Config.MaxJSONDepth` | 32 | Object and array nesting |
| `Config.MaxMembers` | 64 | Members of `context` and of each `properties` object |
| `Config.MetadataMaxAge` | 1 hour | `Cache-Control` max-age of the metadata |
| `Config.RateLimit` | none | Per caller hook, called after authentication with the number of entries |
| `MountConfig.RateLimitPerIP` | 600 | Requests per IP per minute across both endpoints, before authentication. Negative disables it |
| `MountConfig.EntryBudgetPerCaller` | 6000 | Evaluation entries per authenticated caller per minute. Callers are told apart by `Kind`, `ClientID` and `ID`, so two OAuth clients acting for one user each have their own. API token callers (`CallerAPIToken`) are told apart by `Kind` and owner `ID` only, so all tokens of one owner share one budget. Also the largest batch that can pass. Negative disables it |

The per IP limit counts requests. The entry budget charges every entry of a batch to the caller,
whatever the semantic stops at, and a refused batch spends nothing. It is held in memory, so each
replica has its own; use `Config.RateLimit` for a budget shared across replicas. `Config.RateLimit`
runs after the entry budget. `Config.TrustedProxies` and a shared rate limiter apply to the per IP
limit as they do elsewhere. A mount with all three off is reported by the
[security doctor](SECURITY-DOCTOR.md) as `authzen.no_rate_limit`.

## Plugging in an engine

```go
type Decider interface {
	Decide(ctx context.Context, req authzen.EvaluationRequest) (authzen.EvaluationResponse, error)
}
```

`CallerFromContext(ctx)` returns the caller. Do not modify the request: batch entries share
default maps. `EvaluationResponse.Context` is sent to the caller as is.

## The policy adapter

`PolicyDecider` evaluates the [policy engine](https://docs.theauth.dev/go/guides/policy-engine).

| Policy request | Source |
| --- | --- |
| `Action` | `action.name` |
| `Resource` | `resource.type:resource.id`, for example `document:123`. A type containing `:` is an error |
| `IP` (condition key `ip`) | `context.ip`, which must be an IP address when present |
| `Amount`, `Currency`, `Irreversible` | `action.properties.amount` (number), `.currency` (string), `.irreversible` (boolean) |
| `DataClass` | `resource.properties.data_class` (string) |
| `principal.id`, `principal.kind` | `subject.id`, `subject.type` |
| `subject.type`, `subject.id`, `resource.type`, `resource.id`, `action.name` | The same members |
| `subject.properties.<k>`, `action.properties.<k>`, `resource.properties.<k>`, `context.<k>` | String, number and boolean members. Objects, arrays and nulls are left out |
| Clock | The server's. `context.time` is only an attribute |

A mapped member of the wrong type is an error, so a condition or risk tier is never skipped
silently. Taint rules get no provenance from this mapping. Set `PolicyDecider.Request` to map
differently.

The response context holds `decision_code` (see [agent policies](agent-policies.md)) and, for an
escalation, `escalation.requirement` (`approval` or `step_up`). An escalation is a deny. Policy
ids, statement ids and reasons are not sent.

Policy sources:

- `StaticPolicies(docs...)`: the same documents for every subject.
- `StoredPolicies(store, extra)`: attachments from a `policy.Storage`. Subjects of type `user`,
  `group` or `role` get the documents attached to that kind and id; other types get none. `extra`
  adds subjects such as a user's groups. Documents reached through a `token` subject form a
  boundary that only narrows. `extra` runs for every entry. A batch reuses a load for an identical
  subject list, except when a wrapper passes the source a context it derived itself.
- Any `PolicySource`.

The decision point trusts the caller for the attributes it sends (section 11.4). A `not_equals` or
`not_in` condition holds when the attribute is absent, except on `ip`, where an unknown address never
satisfies an allow. Write allow statements with positive conditions.

## Audit

`Mount` emits `authzen.evaluation` for every evaluated entry, before the answer is released, with
`decision`, `error`, `caller_id`, `caller_kind`, `caller_client_id`, `subject_type`, `subject_id`,
`action`, `resource_type` and `resource_id`. `context` and `properties` are never recorded. Values
containing `@`, the caller identifiers included, are replaced by a hash (the `email_ref` form) and
long values are cut at 256 bytes.

The events are decision class: with `AuditConfig.FailClosed`, a decision that cannot be queued is
not released. If you set `AuditConfig.DecisionActionPrefixes`, include `authzen.`.

## Conformance vectors

`conformance/authzen/` holds a fixed policy set with requests and expected answers that any
implementation of this mapping can run.
