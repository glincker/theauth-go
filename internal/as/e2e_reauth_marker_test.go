package as_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/kv"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

type reauthFlow struct {
	base string
	a    *theauth.TheAuth
	user theauth.User
	old  string
	q    url.Values
}

func newReauthFlow(t *testing.T) reauthFlow {
	t.Helper()
	a, srv, user, old := newPARASHarness(t)
	return reauthFlowFor(t, a, srv.URL, user, old)
}

// stickyCache never deletes, so a used marker is still readable, as it is for a concurrent caller.
type stickyCache struct{ kv.Cache }

func (stickyCache) Delete(context.Context, string) error { return errors.New("delete failed") }

func newReauthFlowWith(t *testing.T, cache kv.Cache, consent func(context.Context, theauth.ConsentRequest) (theauth.ConsentDecision, error)) reauthFlow {
	t.Helper()
	store := memory.New()
	a, err := theauth.New(theauth.Config{
		Storage: store, BaseURL: "https://auth.example.com", EncryptionKey: bytes.Repeat([]byte{7}, 32),
		Stores: kv.Stores{Cache: cache},
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:          "https://auth.example.com",
			Resources:       []theauth.ProtectedResource{{Identifier: "https://api.example.com", Scopes: []string{"read", "write"}}},
			DisableRotation: true, RegistrationTokens: []string{"initial-access-token"}, ConsentHandler: consent,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	user := theauth.User{ID: ulid.New(), Email: "alice@example.com"}
	if _, err := store.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return reauthFlowFor(t, a, srv.URL, user, newSession(t, a, user.ID))
}

func reauthFlowFor(t *testing.T, a *theauth.TheAuth, base string, user theauth.User, old string) reauthFlow {
	t.Helper()
	client := confidentialClient(t, a)
	q := parForm(client.ClientID, newVerifier(t))
	q.Set("prompt", "login")
	q.Set("nonce", "n1")
	return reauthFlow{base: base, a: a, user: user, old: old, q: q}
}

// demand starts the request with a stale session and returns the way back from login.
func (f reauthFlow) demand(t *testing.T) string {
	t.Helper()
	loc, _ := authorizeLocation(t, f.base, "/oauth/authorize?"+f.q.Encode(), f.old)
	if !strings.HasSuffix(loc.Path, "/login") {
		t.Fatalf("want a login redirect, got %s", loc)
	}
	return loc.Query().Get("next")
}

func (f reauthFlow) wantLogin(t *testing.T, path, sess string) string {
	t.Helper()
	loc, status := authorizeLocation(t, f.base, path, sess)
	if status != http.StatusFound || !strings.HasSuffix(loc.Path, "/login") || loc.Query().Get("code") != "" {
		t.Fatalf("want a login redirect, got %d %s", status, loc)
	}
	return loc.Query().Get("next")
}

func (f reauthFlow) wantCode(t *testing.T, path, sess string) {
	t.Helper()
	loc, status := authorizeLocation(t, f.base, path, sess)
	if status != http.StatusFound || loc.Query().Get("code") == "" {
		t.Fatalf("want a code, got %d %s", status, loc)
	}
}

// A sign-in that answers prompt=login still has to be younger than max_age.
func TestPromptLoginKeepsMaxAge(t *testing.T) {
	f := newReauthFlow(t)
	f.q.Set("max_age", "1")
	next := f.demand(t)
	fresh := newSession(t, f.a, f.user.ID)
	time.Sleep(1100 * time.Millisecond)
	f.wantLogin(t, next, fresh)
}

func TestReauthMarkerIsSingleUse(t *testing.T) {
	f := newReauthFlow(t)
	next := f.demand(t)
	fresh := newSession(t, f.a, f.user.ID)
	f.wantCode(t, next, fresh)
	f.wantLogin(t, next, fresh)
}

// Going through login again keeps one demand, so no earlier marker outlives its use.
func TestReauthLoginLoopLeavesNoSpareMarker(t *testing.T) {
	f := newReauthFlow(t)
	first := f.demand(t)
	second := f.wantLogin(t, first, f.old)
	fresh := newSession(t, f.a, f.user.ID)
	f.wantCode(t, second, fresh)
	f.wantLogin(t, first, fresh)
	f.wantLogin(t, second, fresh)
}

// A used marker starts a new demand, which a later sign-in can meet.
func TestUsedReauthMarkerAsksForSignInAgain(t *testing.T) {
	f := newReauthFlowWith(t, stickyCache{kv.NewMemory()}, nil)
	next := f.demand(t)
	fresh := newSession(t, f.a, f.user.ID)
	f.wantCode(t, next, fresh)
	// Sign-in times compare by the millisecond, so the new demand must start in a later one.
	time.Sleep(5 * time.Millisecond)
	again := f.wantLogin(t, next, fresh)
	f.wantLogin(t, again, fresh)
	f.wantCode(t, again, newSession(t, f.a, f.user.ID))
}

func TestReauthRetryAfterConsentFailureAsksForSignInAgain(t *testing.T) {
	var calls atomic.Int32
	f := newReauthFlowWith(t, kv.NewMemory(), func(context.Context, theauth.ConsentRequest) (theauth.ConsentDecision, error) {
		if calls.Add(1) == 1 {
			return theauth.ConsentDecision{}, errors.New("consent store down")
		}
		return theauth.ConsentDecision{Action: theauth.ConsentApprove, GrantedScopes: []string{"read"}}, nil
	})
	next := f.demand(t)
	fresh := newSession(t, f.a, f.user.ID)
	if loc, _ := authorizeLocation(t, f.base, next, fresh); loc.Query().Get("error") == "" {
		t.Fatalf("want the consent failure, got %s", loc)
	}
	again := f.wantLogin(t, next, fresh)
	f.wantCode(t, again, newSession(t, f.a, f.user.ID))
}

func TestReauthMarkerConcurrentUseYieldsOneCode(t *testing.T) {
	f := newReauthFlowWith(t, stickyCache{kv.NewMemory()}, nil)
	next := f.demand(t)
	fresh := newSession(t, f.a, f.user.ID)
	const callers = 16
	results := make(chan *url.URL, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			req, err := http.NewRequest(http.MethodGet, f.base+next, nil)
			if err != nil {
				t.Error(err)
				return
			}
			req.AddCookie(&http.Cookie{Name: "theauth_session", Value: fresh})
			client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			resp, err := client.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			_ = resp.Body.Close()
			loc, err := url.Parse(resp.Header.Get("Location"))
			if err != nil {
				t.Error(err)
				return
			}
			results <- loc
		})
	}
	wg.Wait()
	close(results)
	n := 0
	for loc := range results {
		switch {
		case loc.Query().Get("code") != "":
			n++
		case !strings.HasSuffix(loc.Path, "/login"):
			t.Errorf("loser was not sent to login: %s", loc)
		}
	}
	if n != 1 {
		t.Fatalf("codes issued from one marker: %d", n)
	}
}

func TestReauthMarkerIsBoundToItsRequest(t *testing.T) {
	changes := map[string]string{
		"state": "other", "nonce": "other", "scope": "write",
		"code_challenge": strings.Repeat("a", 43), "max_age": "600",
	}
	for param, value := range changes {
		t.Run(param, func(t *testing.T) {
			f := newReauthFlow(t)
			next, err := url.Parse(f.demand(t))
			if err != nil {
				t.Fatal(err)
			}
			fresh := newSession(t, f.a, f.user.ID)
			q := next.Query()
			original := q.Encode()
			q.Set(param, value)
			f.wantLogin(t, next.Path+"?"+q.Encode(), fresh)
			f.wantCode(t, next.Path+"?"+original, fresh)
		})
	}
}
