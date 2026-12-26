package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/glincker/theauth-go/v2/internal/oauth"
)

type covRestSvc struct {
	Service
	res oauth.CallbackResult
	err error
}

func (covRestSvc) HasProvider(string) bool { return true }

func (s covRestSvc) Callback(context.Context, string, string, string, string, string, string) (oauth.CallbackResult, error) {
	return s.res, s.err
}

func covRestCallback(svc covRestSvc) *httptest.ResponseRecorder {
	h := New(svc, SessionCookieConfig{Name: "sess"}, "/home")
	r := chi.NewRouter()
	h.Mount(r, func(next http.Handler) http.Handler { return next })
	req := httptest.NewRequest(http.MethodGet, "/providers/p/callback?code=c&state=s", nil)
	req.AddCookie(&http.Cookie{Name: oauthStateCookieName, Value: "bind"})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestCovRestCallbackFailureSetsNoSession(t *testing.T) {
	for _, tc := range []struct {
		err  error
		body string
	}{
		{fmt.Errorf("wrapped: %w", oauth.ErrEmailRequired), "the provider returned no email address"},
		{errors.New("secret upstream detail"), "oauth callback failed"},
	} {
		w := covRestCallback(covRestSvc{err: tc.err})
		if w.Code != http.StatusBadRequest || strings.TrimSpace(w.Body.String()) != tc.body {
			t.Fatalf("status %d body %q", w.Code, w.Body)
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == "sess" {
				t.Fatal("session cookie set on failure")
			}
		}
	}
}

func TestCovRestCallbackSecondFactorStep(t *testing.T) {
	w := covRestCallback(covRestSvc{res: oauth.CallbackResult{SessionToken: "t", ReturnTo: "/app?x=1", SecondFactorRequired: true}})
	if loc := w.Header().Get("Location"); w.Code != http.StatusFound || loc != "/app?step=totp_required&x=1" {
		t.Fatalf("status %d location %q", w.Code, loc)
	}
	if got := withTOTPStep("://bad"); got != "://bad" {
		t.Fatalf("unparseable destination rewritten: %q", got)
	}
}
