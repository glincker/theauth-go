package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

type mailbox chan string

func (m mailbox) Send(_ context.Context, _, _, body string) error {
	m <- body
	return nil
}

func TestMagicLinkSignInReachesProtectedRoute(t *testing.T) {
	const base = "http://localhost:8085"
	mail := make(mailbox, 1)
	app, closeAuth, err := newApp(base, mail)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeAuth)

	// app.Test runs the request in process, so no port is opened.
	do := func(req *http.Request, cookies []*http.Cookie) (*http.Response, string) {
		t.Helper()
		for _, c := range cookies {
			req.AddCookie(c)
		}
		res, err := app.Test(req, 10_000)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}

	if res, _ := do(httptest.NewRequest(http.MethodGet, base+"/me", nil), nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous /me = %d, want 401", res.StatusCode)
	}
	ask := httptest.NewRequest(http.MethodPost, base+"/auth/magic-link", strings.NewReader(`{"email":"you@example.com"}`))
	ask.Header.Set("Content-Type", "application/json")
	if res, body := do(ask, nil); res.StatusCode != http.StatusOK {
		t.Fatalf("request magic link = %d %s", res.StatusCode, body)
	}

	var link string
	select {
	case body := <-mail:
		link = regexp.MustCompile(`http://\S+/magic-link/verify\?token=[A-Za-z0-9_=-]+`).FindString(body)
	case <-time.After(5 * time.Second):
		t.Fatal("no mail sent")
	}
	u, err := url.Parse(link)
	if err != nil || link == "" {
		t.Fatalf("no verify link in the mail: %v", err)
	}
	res, body := do(httptest.NewRequest(http.MethodGet, base+u.RequestURI(), nil), nil)
	if res.StatusCode >= http.StatusBadRequest {
		t.Fatalf("verify = %d %s", res.StatusCode, body)
	}
	if res, body := do(httptest.NewRequest(http.MethodGet, base+"/me", nil), res.Cookies()); res.StatusCode != http.StatusOK || body != "hello, you@example.com" {
		t.Fatalf("/me = %d %q", res.StatusCode, body)
	}
}
