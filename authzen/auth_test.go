package authzen_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/authzen"
)

type fakeTokens struct{ err error }

func (f fakeTokens) AuthenticateAPIToken(_ context.Context, raw string) (*theauth.Principal, error) {
	if f.err != nil {
		return nil, f.err
	}
	p := &theauth.Principal{Kind: theauth.PrincipalToken}
	switch raw {
	case "pep":
		p.Abilities = []string{authzen.AbilityEvaluate}
	case "root":
		p.Abilities = []string{theauth.AbilityRoot}
	case "other":
		p.Abilities = []string{"read"}
	default:
		return nil, theauth.ErrAPITokenInvalid
	}
	return p, nil
}

type fakeIntrospector struct {
	resp theauth.IntrospectionResponse
	err  error
}

func (f fakeIntrospector) IntrospectToken(context.Context, string, string, string, string) (theauth.IntrospectionResponse, []byte, error) {
	return f.resp, nil, f.err
}

func authWith(fn authzen.AuthenticateFunc, headers ...string) (authzen.Caller, error) {
	r := httptest.NewRequest("POST", authzen.PathEvaluation, nil)
	for _, h := range headers {
		r.Header.Add("Authorization", h)
	}
	return fn(r)
}

func TestAPITokenAuth(t *testing.T) {
	fn := authzen.APITokenAuth(fakeTokens{}, "")
	cases := []struct {
		headers []string
		want    error
	}{
		{nil, authzen.ErrUnauthenticated},
		{[]string{"Basic cGVwOng="}, authzen.ErrUnauthenticated},
		{[]string{"Bearer "}, authzen.ErrUnauthenticated},
		{[]string{"Bearer nope"}, authzen.ErrUnauthenticated},
		{[]string{"Bearer pep", "Bearer root"}, authzen.ErrUnauthenticated},
		{[]string{"Bearer other"}, authzen.ErrForbidden},
		{[]string{"Bearer pep"}, nil},
		{[]string{"bearer root"}, nil},
	}
	for _, tc := range cases {
		c, err := authWith(fn, tc.headers...)
		if !errors.Is(err, tc.want) || (tc.want == nil && (c.ID == "" || c.Kind != authzen.CallerAPIToken)) {
			t.Errorf("%v: %+v %v", tc.headers, c, err)
		}
	}
	if _, err := authWith(authzen.APITokenAuth(fakeTokens{err: errors.New("db down")}, ""), "Bearer pep"); !errors.Is(err, authzen.ErrUnavailable) {
		t.Errorf("outage: %v", err)
	}
}

func TestAccessTokenAuth(t *testing.T) {
	opts := authzen.AccessTokenOptions{ClientID: "pdp", ClientSecret: "s", Audience: "https://pdp.example.com"}
	good := theauth.IntrospectionResponse{Active: true, TokenType: "Bearer", Sub: "agent:1", ClientID: "c1", Aud: opts.Audience, Scope: "x authzen:evaluate", Exp: time.Now().Add(time.Minute).Unix()}
	cases := []struct {
		name   string
		mutate func(*theauth.IntrospectionResponse)
		want   error
	}{
		{"good", func(*theauth.IntrospectionResponse) {}, nil},
		{"inactive", func(r *theauth.IntrospectionResponse) { r.Active = false }, authzen.ErrUnauthenticated},
		{"refresh token", func(r *theauth.IntrospectionResponse) { r.TokenType = "refresh_token" }, authzen.ErrUnauthenticated},
		{"sender constrained", func(r *theauth.IntrospectionResponse) { r.TokenType = "DPoP" }, authzen.ErrUnauthenticated},
		{"other audience", func(r *theauth.IntrospectionResponse) { r.Aud = "https://api" }, authzen.ErrUnauthenticated},
		{"expired", func(r *theauth.IntrospectionResponse) { r.Exp = time.Now().Unix() }, authzen.ErrUnauthenticated},
		{"no expiry", func(r *theauth.IntrospectionResponse) { r.Exp = 0 }, authzen.ErrUnauthenticated},
		{"no scope", func(r *theauth.IntrospectionResponse) { r.Scope = "authzen:evaluatex" }, authzen.ErrForbidden},
	}
	for _, tc := range cases {
		resp := good
		tc.mutate(&resp)
		fn, err := authzen.AccessTokenAuth(fakeIntrospector{resp: resp}, opts)
		if err != nil {
			t.Fatal(err)
		}
		c, err := authWith(fn, "Bearer t")
		if !errors.Is(err, tc.want) || (tc.want == nil && (c.ID != "agent:1" || c.ClientID != "c1" || c.Kind != authzen.CallerAccessToken)) {
			t.Errorf("%s: %+v %v", tc.name, c, err)
		}
	}
	fn, _ := authzen.AccessTokenAuth(fakeIntrospector{err: errors.New("bad client")}, opts)
	if _, err := authWith(fn, "Bearer t"); !errors.Is(err, authzen.ErrUnavailable) {
		t.Errorf("introspection failure: %v", err)
	}
	for name, o := range map[string]authzen.AccessTokenOptions{
		"no client": {Audience: "a", ClientSecret: "s"}, "no audience": {ClientID: "c", ClientSecret: "s"},
	} {
		if _, err := authzen.AccessTokenAuth(fakeIntrospector{}, o); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
