package integration

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
)

// A session written by a request already in flight while the report revoked must not survive it.
func TestSigninNoticeReportRevokesLateSessions(t *testing.T) {
	for name, resweepFails := range map[string]bool{"revoked": false, "second sweep fails": true} {
		t.Run(name, func(t *testing.T) {
			f := newSNFixture(t, nil)
			ctx := context.Background()
			f.signin(t, f.user.Email)
			tok := reportToken(t, f.take()[0])
			late := newULIDForTest()
			f.store.onConsume = func() {
				now := time.Now()
				if _, err := f.store.CreateSession(ctx, theauth.Session{ID: late, UserID: f.user.ID,
					TokenHash: crypto.HashToken("late"), CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
					t.Error(err)
				}
				if resweepFails {
					f.store.mu.Lock()
					f.store.failEnd = errors.New("db down")
					f.store.mu.Unlock()
				}
			}
			if r := f.report(t, tok, nil); r.status != http.StatusOK {
				t.Fatalf("report = %d %s", r.status, r.body)
			}
			sess, err := f.store.SessionByID(ctx, late)
			if err != nil {
				t.Fatal(err)
			}
			if revoked := sess.RevokedAt != nil; revoked == resweepFails {
				t.Fatalf("late session revoked = %v", revoked)
			}
			// The link is already spent, so a failed second sweep is recorded rather than returned.
			ev := f.waitAudit(t, "signin.reported_not_me")
			if got := ev.Metadata["resweep_failed"] == true; got != resweepFails {
				t.Fatalf("audit = %v", ev.Metadata)
			}
		})
	}
}

func TestSigninNoticeReportBeatsInflightRefresh(t *testing.T) {
	got := make(chan theauth.SigninNotice, 4)
	f := newPSFixture(t, func(c *theauth.Config) {
		c.SigninNotices = &theauth.SigninNoticesConfig{
			Secret: psSecret, ReportRateLimitPerIP: 1000,
			Notify: func(_ context.Context, n theauth.SigninNotice) error { got <- n; return nil },
		}
	})
	_, rem := f.signinRemember(t)
	testutil.FlushSigninNoticesForTest(f.a)
	tok := reportToken(t, <-got)
	f.clock.advance(2 * time.Hour)

	f.store.mu.Lock()
	f.store.pauseCreate, f.store.createReached = make(chan struct{}), make(chan struct{})
	pause, reached := f.store.pauseCreate, f.store.createReached
	f.store.mu.Unlock()
	type out struct {
		res theauth.RefreshResult
		err error
	}
	done := make(chan out, 1)
	go func() {
		res, err := f.a.RefreshSession(context.Background(), theauth.RefreshInput{RememberToken: rem.Value})
		done <- out{res, err}
	}()
	<-reached
	f.store.mu.Lock()
	f.store.pauseCreate = nil
	f.store.mu.Unlock()
	if r := f.req(t, http.MethodPost, "/auth/signin-notices/report", `{"token":"`+tok+`"}`, sameOrigin); r.StatusCode != http.StatusOK {
		t.Fatalf("report = %d", r.StatusCode)
	}
	close(pause)
	o := <-done
	if !errors.Is(o.err, theauth.ErrRememberInvalid) {
		t.Fatalf("refresh racing the report = %v, want ErrRememberInvalid", o.err)
	}
	sessions, err := f.store.ListUserSessions(context.Background(), f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sessions {
		if s.RevokedAt == nil && !s.Expired(f.clock.Now()) {
			t.Fatalf("session %s survived the report", s.ID)
		}
	}
}
