package account_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/internal/account"
	"github.com/glincker/theauth-go/v2/internal/identitylink"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/go-chi/chi/v5"
)

type spy struct {
	calls   []string
	expires *time.Time
	account.AgentService
	account.DelegationService
}

func (s *spy) CreateAgent(context.Context, models.CreateAgentInput) (models.Agent, models.AgentSecret, error) {
	s.calls = append(s.calls, "agent")
	return models.Agent{}, models.AgentSecret{}, nil
}
func (s *spy) GrantDelegation(_ context.Context, in models.GrantDelegationInput) (models.DelegationGrant, error) {
	s.calls, s.expires = append(s.calls, "grant"), in.ExpiresAt
	return models.DelegationGrant{}, nil
}
func (s *spy) LinkOAuthToCurrentUser(context.Context, string, string, string, []byte, []byte, *time.Time, string) error {
	s.calls = append(s.calls, "link")
	return nil
}
func (s *spy) LinkPasswordToCurrentUser(context.Context, string, string) error {
	s.calls = append(s.calls, "password")
	return nil
}
func (s *spy) MergeAccounts(context.Context, string, models.ULID, identitylink.MergeInput) error {
	s.calls = append(s.calls, "merge")
	return nil
}
func (s *spy) UnlinkOAuthProvider(context.Context, string, string) error {
	s.calls = append(s.calls, "unlink")
	return nil
}

func serve(t *testing.T, may bool) (*spy, func(method, path, body string) int) {
	t.Helper()
	s := &spy{}
	h := account.New(s, s, func(*http.Request) (*models.User, bool) { return &models.User{ID: ulid.New()}, true }).
		WithCredentialGate(func(*http.Request) bool { return may }).
		WithIdentityLink(s, func(*http.Request) (string, bool) { return "tok", true }, nil)
	r := chi.NewRouter()
	h.Mount(r, func(next http.Handler) http.Handler { return next })
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return s, func(method, path, body string) int {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
}

func TestCredentialGateBlocksEveryCredentialRoute(t *testing.T) {
	s, do := serve(t, false)
	id := ulid.New().String()
	for _, r := range [][3]string{
		{"POST", "/account/agents", `{"name":"a"}`},
		{"POST", "/account/delegations", `{"agentId":"` + id + `"}`},
		{"POST", "/account/identities/password", `{"password":"a-long-enough-password"}`},
		{"POST", "/account/identities/merge", `{"secondaryUserId":"` + id + `"}`},
		{"DELETE", "/account/identities/github", ""},
	} {
		if got := do(r[0], r[1], r[2]); got != http.StatusForbidden {
			t.Errorf("%s %s: %d", r[0], r[1], got)
		}
	}
	if len(s.calls) != 0 {
		t.Errorf("services reached: %v", s.calls)
	}
}

func TestDelegationExpiryIsPassedThroughOnlyWhenSent(t *testing.T) {
	s, do := serve(t, true)
	id := ulid.New().String()
	if got := do("POST", "/account/delegations", `{"agentId":"`+id+`"}`); got != http.StatusCreated || s.expires != nil {
		t.Fatalf("omitted: %d %v", got, s.expires)
	}
	// A zero time is a sent value, so the service gets to refuse it.
	if got := do("POST", "/account/delegations", `{"agentId":"`+id+`","expiresAt":"0001-01-01T00:00:00Z"}`); got != http.StatusCreated || s.expires == nil {
		t.Fatalf("zero: %d %v", got, s.expires)
	}
}
