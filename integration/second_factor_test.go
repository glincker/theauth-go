package integration

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
)

// enrolledFixture is a verified account with confirmed TOTP.
func enrolledFixture(t *testing.T, mutate ...func(*theauth.Config)) *mbFixture {
	t.Helper()
	f := newMBFixture(t, append([]func(*theauth.Config){func(c *theauth.Config) { c.TOTP = &theauth.TOTPConfig{Issuer: "test"} }}, mutate...)...)
	if err := f.store.MarkEmailVerified(context.Background(), f.userID); err != nil {
		t.Fatal(err)
	}
	return f
}

func wantPending(t *testing.T, f *mbFixture, resp *http.Response, pending bool) {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name != "theauth_session" {
			continue
		}
		want := http.StatusOK
		if pending {
			want = http.StatusUnauthorized
		}
		if got := f.do(http.MethodGet, "/auth/me", "", c); got != want {
			t.Fatalf("/auth/me with the new session: status %d, want %d", got, want)
		}
		return
	}
	t.Fatal("no session cookie")
}

func TestMagicLinkRequiresTOTP(t *testing.T) {
	f := enrolledFixture(t)
	tok, err := testutil.RequestMagicLinkForTest(f.a, context.Background(), mbEmail)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := noFollow.Get(f.srv.URL + "/auth/magic-link/verify?token=" + url.QueryEscape(tok))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	wantPending(t, f, resp, true)
	if !strings.Contains(string(body), "totp_required") {
		t.Errorf("body = %s", body)
	}
}

func TestOAuthRequiresTOTP(t *testing.T) {
	f := enrolledFixture(t)
	state, _, binding := startFlow(t, f.srv, "")
	resp := callback(t, f.srv, state, binding)
	wantPending(t, f, resp, true)
	if loc := resp.Header.Get("Location"); !strings.Contains(loc, "step=totp_required") {
		t.Errorf("Location = %q", loc)
	}
}
