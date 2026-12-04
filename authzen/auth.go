package authzen

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2"
)

// AbilityEvaluate is the default ability or scope a caller needs. Without such
// a gate any token holder could probe the policies of every subject.
const AbilityEvaluate = "authzen:evaluate"

// Caller kinds set by the helpers in this package.
const (
	CallerAPIToken    = "api_token"
	CallerAccessToken = "oauth_access_token"
)

// APITokenAuthenticator resolves API tokens; *theauth.TheAuth implements it.
type APITokenAuthenticator interface {
	AuthenticateAPIToken(ctx context.Context, raw string) (*theauth.Principal, error)
}

// APITokenAuth accepts a bearer API token that currently holds ability (or
// root). An empty ability means AbilityEvaluate. Session cookies are ignored.
// Needs Config.APITokens on the instance.
func APITokenAuth(a APITokenAuthenticator, ability string) AuthenticateFunc {
	if ability == "" {
		ability = AbilityEvaluate
	}
	return func(r *http.Request) (Caller, error) {
		raw, ok := bearer(r)
		if !ok {
			return Caller{}, ErrUnauthenticated
		}
		p, err := a.AuthenticateAPIToken(r.Context(), raw)
		if errors.Is(err, theauth.ErrAPITokenInvalid) {
			return Caller{}, ErrUnauthenticated
		}
		if err != nil {
			return Caller{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		if !p.Has(ability) {
			return Caller{}, ErrForbidden
		}
		c := Caller{ID: p.UserID.String(), Kind: CallerAPIToken, Scopes: p.Abilities}
		if p.TokenID != nil {
			c.ClientID = p.TokenID.String()
		}
		return c, nil
	}
}

// TokenIntrospector introspects OAuth tokens; *theauth.TheAuth implements it.
type TokenIntrospector interface {
	IntrospectToken(ctx context.Context, token, clientID, clientSecret, expectedAud string) (theauth.IntrospectionResponse, []byte, error)
}

// AccessTokenOptions configures AccessTokenAuth.
type AccessTokenOptions struct {
	// ClientID and ClientSecret are the confidential client the decision point
	// uses to introspect. Required.
	ClientID     string
	ClientSecret string
	// Audience is the resource identifier tokens must be issued for. Required.
	Audience string
	// Scope the token must carry (default AbilityEvaluate).
	Scope string
}

// AccessTokenAuth accepts a bearer access token issued by the instance's
// authorization server for opts.Audience with opts.Scope. Introspection applies
// revocation, and an expired or non expiring answer is refused. DPoP bound tokens are refused because no proof is checked here.
func AccessTokenAuth(a TokenIntrospector, opts AccessTokenOptions) (AuthenticateFunc, error) {
	if a == nil || opts.ClientID == "" || opts.ClientSecret == "" || opts.Audience == "" {
		return nil, errors.New("authzen: AccessTokenAuth needs an introspector, ClientID, ClientSecret and Audience")
	}
	if opts.Scope == "" {
		opts.Scope = AbilityEvaluate
	}
	return func(r *http.Request) (Caller, error) {
		raw, ok := bearer(r)
		if !ok {
			return Caller{}, ErrUnauthenticated
		}
		resp, _, err := a.IntrospectToken(r.Context(), raw, opts.ClientID, opts.ClientSecret, opts.Audience)
		if err != nil {
			return Caller{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		// Introspection also answers for refresh tokens, which are not access credentials.
		if !resp.Active || resp.TokenType != "Bearer" || resp.Cnf != nil || resp.Aud != opts.Audience {
			return Caller{}, ErrUnauthenticated
		}
		// A cached introspection answer can outlive the token it describes.
		if resp.Exp == 0 || time.Now().Unix() >= resp.Exp {
			return Caller{}, ErrUnauthenticated
		}
		scopes := strings.Fields(resp.Scope)
		if !slices.Contains(scopes, opts.Scope) {
			return Caller{}, ErrForbidden
		}
		id := resp.Sub
		if id == "" {
			id = resp.ClientID
		}
		return Caller{ID: id, Kind: CallerAccessToken, ClientID: resp.ClientID, Scopes: scopes}, nil
	}, nil
}

// bearer reads exactly one Authorization header with the Bearer scheme.
func bearer(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	token = strings.TrimSpace(token)
	return token, ok && strings.EqualFold(scheme, "Bearer") && token != ""
}
