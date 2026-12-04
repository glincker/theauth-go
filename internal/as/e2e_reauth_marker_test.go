package as_test

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	theauth "github.com/glincker/theauth-go/v2"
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
	client := confidentialClient(t, a)
	q := parForm(client.ClientID, newVerifier(t))
	q.Set("prompt", "login")
	q.Set("nonce", "n1")
	return reauthFlow{base: srv.URL, a: a, user: user, old: old, q: q}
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

func (f reauthFlow) wantLogin(t *testing.T, path, sess string) {
	t.Helper()
	loc, status := authorizeLocation(t, f.base, path, sess)
	if status != http.StatusFound || !strings.HasSuffix(loc.Path, "/login") || loc.Query().Get("code") != "" {
		t.Fatalf("want a login redirect, got %d %s", status, loc)
	}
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

func TestReauthMarkerConcurrentUseYieldsOneCode(t *testing.T) {
	f := newReauthFlow(t)
	next := f.demand(t)
	fresh := newSession(t, f.a, f.user.ID)
	const callers = 16
	codes := make(chan bool, callers)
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
			codes <- err == nil && loc.Query().Get("code") != ""
		})
	}
	wg.Wait()
	close(codes)
	n := 0
	for got := range codes {
		if got {
			n++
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
