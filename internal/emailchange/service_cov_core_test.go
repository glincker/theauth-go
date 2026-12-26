package emailchange_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/testhooks"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

type mailbox struct {
	mu   sync.Mutex
	body []string
}

func (m *mailbox) Send(_ context.Context, _, _, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.body = append(m.body, body)
	return nil
}

var confirmLink = regexp.MustCompile(`/auth/email/change/confirm\?token=([A-Za-z0-9_\-=]+)`)

type store struct {
	*memory.Store
	failClear bool
}

func (s *store) SetUserPassword(ctx context.Context, id theauth.ULID, hash string) error {
	if s.failClear && hash == "" {
		return errors.New("boom")
	}
	return s.Store.SetUserPassword(ctx, id, hash)
}

func setup(t *testing.T) (*theauth.TheAuth, *store, *mailbox, *httptest.Server) {
	t.Helper()
	st, mail := &store{Store: memory.New()}, &mailbox{}
	a, err := theauth.New(theauth.Config{Storage: st, BaseURL: "http://localhost", EmailSender: mail,
		EncryptionKey: make([]byte, 32), SessionLinks: &theauth.SessionLinksConfig{TTL: time.Minute, CredentialChecker: theauth.CredentialCheckerFunc(func(context.Context, string) error { return nil })},
		EmailChange: &theauth.EmailChangeConfig{AllowUndoCancel: true, RequestRateLimitPerUser: 100, ConfirmRateLimitPerIP: 100}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return a, st, mail, srv
}

func (m *mailbox) confirmToken(t *testing.T, a *theauth.TheAuth) string {
	t.Helper()
	testhooks.FlushEmailChange(a)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, b := range m.body {
		if got := confirmLink.FindStringSubmatch(b); got != nil {
			return got[1]
		}
	}
	return ""
}

func newUser(t *testing.T, st *store) theauth.User {
	t.Helper()
	u, err := st.CreateUser(context.Background(), theauth.User{ID: ulid.New(), Email: "old@x.test", CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestDelegatedSessionCannotStartOrCancelAChange(t *testing.T) {
	ctx := context.Background()
	a, st, mail, srv := setup(t)
	u := newUser(t, st)
	link, _, err := a.MintSessionLink(ctx, theauth.MintSessionLinkInput{UserID: u.ID, CredentialID: "c1", SessionTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tok, sess, err := a.ConsumeSessionLink(ctx, link, "ua", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	// Stepped up, so only the credential binding is left to refuse it.
	until := time.Now().Add(time.Minute)
	if err := st.SetSessionElevatedUntil(ctx, sess.ID, &until); err != nil {
		t.Fatal(err)
	}
	sess.ElevatedUntil = &until
	if err := a.RequestEmailChange(ctx, sess, "new@x.test"); err == nil {
		t.Error("request allowed")
	}
	if _, err := a.CancelEmailChangeUndo(ctx, sess); err == nil {
		t.Error("cancel allowed")
	}
	for _, path := range []string{"/auth/email/change", "/auth/email/change/undo/cancel"} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(`{"newEmail":"new@x.test"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://localhost")
		req.AddCookie(&http.Cookie{Name: "theauth_session", Value: tok})
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
	if mail.confirmToken(t, a) != "" {
		t.Error("confirm link mailed")
	}
}

// A never verified account loses what was set up before the new address is confirmed.
func TestConfirmFromElsewhereRemovesEarlierCredentials(t *testing.T) {
	ctx := context.Background()
	for _, fail := range []bool{false, true} {
		a, st, mail, _ := setup(t)
		u := newUser(t, st)
		if err := st.SetUserPassword(ctx, u.ID, "planted"); err != nil {
			t.Fatal(err)
		}
		_, sess, err := testhooks.IssueSession(a, ctx, u, "ua", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		if err := a.RequestEmailChange(ctx, sess, "new@x.test"); err != nil {
			t.Fatal(err)
		}
		token := mail.confirmToken(t, a)
		st.failClear = fail
		_, err = a.ConfirmEmailChange(ctx, token)
		if (err != nil) != fail {
			t.Fatalf("fail=%v: err = %v", fail, err)
		}
		got, err := st.UserByID(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		hash, _ := st.UserPasswordHashByID(ctx, u.ID)
		if fail && got.Email != "old@x.test" {
			t.Errorf("address moved past a failed cleanup: %s", got.Email)
		}
		if !fail && (hash != "" || got.Email != "new@x.test") {
			t.Errorf("email=%s password kept=%v", got.Email, hash != "")
		}
	}
}
