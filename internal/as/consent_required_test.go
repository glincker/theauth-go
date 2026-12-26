package as_test

import (
	"context"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/ulid"
)

// A client nobody vetted gets no code unless the host asks the user.
func TestSelfRegisteredClientNeedsConsent(t *testing.T) {
	for _, tc := range []struct {
		name      string
		anonymous bool
		mut       func(*theauth.AuthorizationServerConfig)
		wantCode  bool
	}{
		{"anonymous without handler", true, func(*theauth.AuthorizationServerConfig) {}, false},
		{"anonymous with opt-out", true, func(c *theauth.AuthorizationServerConfig) { c.AllowUnconsentedClients = true }, true},
		{"vetted without handler", false, func(*theauth.AuthorizationServerConfig) {}, true},
		{"anonymous with handler", true, func(c *theauth.AuthorizationServerConfig) {
			c.ConsentHandler = func(_ context.Context, r theauth.ConsentRequest) (theauth.ConsentDecision, error) {
				return theauth.ConsentDecision{Action: theauth.ConsentApprove, GrantedScopes: r.RequestedScopes}, nil
			}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, store := newASInstance(t, func(c *theauth.AuthorizationServerConfig) { c.AllowAnonymousRegistration = true }, tc.mut)
			ctx := context.Background()
			user := theauth.User{ID: ulid.New(), Email: "u@example.com"}
			if _, err := store.CreateUser(ctx, user); err != nil {
				t.Fatal(err)
			}
			client, err := a.RegisterClient(ctx, theauth.ClientRegistrationRequest{
				RedirectURIs: []string{consentCB}, TokenEndpointAuthMethod: theauth.ClientAuthNone,
			}, tc.anonymous)
			if err != nil {
				t.Fatal(err)
			}
			verifier, _ := crypto.NewCodeVerifier()
			res, err := a.StartAuthorize(ctx, theauth.AuthorizeRequest{
				ClientID: client.ClientID, RedirectURI: consentCB, ResponseType: "code",
				Scope: []string{"files.read"}, State: "s", CodeChallenge: crypto.CodeChallenge(verifier),
				CodeChallengeMethod: "S256", Resource: compatResource,
			}, &user)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(res.RedirectURL, "code="); got != tc.wantCode {
				t.Fatalf("redirect = %s, want code %v", res.RedirectURL, tc.wantCode)
			}
			if !tc.wantCode && !strings.Contains(res.RedirectURL, "error=access_denied") {
				t.Fatalf("redirect = %s, want access_denied", res.RedirectURL)
			}
		})
	}
}
