package mailboxclaim

import (
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

type fakeHost struct {
	verified, holds bool
	fail            string
	calls           []string
}

func (h *fakeHost) step(name string) error {
	h.calls = append(h.calls, name)
	if h.fail == name {
		return errors.New("storage down")
	}
	return nil
}

func (h *fakeHost) UserByID(context.Context, models.ULID) (*models.User, error) {
	if err := h.step("load"); err != nil {
		return nil, err
	}
	u := &models.User{}
	if h.verified {
		now := time.Now()
		u.EmailVerifiedAt = &now
	}
	return u, nil
}
func (h *fakeHost) MarkEmailVerified(context.Context, models.ULID) error { return h.step("mark") }
func (h *fakeHost) HoldsAccount(context.Context, models.ULID) bool       { return h.holds }
func (h *fakeHost) EndSessions(context.Context, models.ULID) error       { return h.step("sessions") }
func (h *fakeHost) RemoveCredentials(context.Context, models.ULID) error {
	return h.step("credentials")
}

func TestProve(t *testing.T) {
	cases := []struct {
		name  string
		host  fakeHost
		mark  bool
		err   bool
		calls string
	}{
		{"verified account is left alone", fakeHost{verified: true}, true, false, "load"},
		{"cleanup then mark", fakeHost{}, true, false, "load sessions credentials sessions mark"},
		{"holder keeps credentials", fakeHost{holds: true}, true, false, "load mark"},
		{"cleanup without mark", fakeHost{}, false, false, "load sessions credentials sessions"},
		{"load failure", fakeHost{fail: "load"}, true, true, "load"},
		{"credential failure is not marked", fakeHost{fail: "credentials"}, true, true, "load sessions credentials sessions"},
		{"session failure is not marked", fakeHost{fail: "sessions"}, true, true, "load sessions credentials sessions"},
		{"mark failure", fakeHost{fail: "mark", holds: true}, true, true, "load mark"},
	}
	for _, tc := range cases {
		err := Prove(context.Background(), &tc.host, models.ULID{}, tc.mark)
		if (err != nil) != tc.err {
			t.Errorf("%s: err = %v", tc.name, err)
		}
		if want := strings.Fields(tc.calls); !slices.Equal(tc.host.calls, want) {
			t.Errorf("%s: calls = %v, want %v", tc.name, tc.host.calls, want)
		}
	}
}

func TestWriteConfirmPageEscapesTheToken(t *testing.T) {
	w := httptest.NewRecorder()
	WriteConfirmPage(w, `"><script>x</script>`)
	body := w.Body.String()
	if strings.Contains(body, "<script>") || !strings.Contains(body, `method="post"`) {
		t.Fatalf("body = %s", body)
	}
}
