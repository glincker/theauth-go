package apitokens

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type covRestUsers struct{ UserLookup }

func (covRestUsers) UserByID(_ context.Context, id ULID) (*User, error) { return &User{ID: id}, nil }

type covRestHost struct{ Host }

func (covRestHost) MayAddCredentials(context.Context) bool { return false }

func TestCovRestDisabledOwnerIsInactive(t *testing.T) {
	stateErr := errors.New("state store down")
	for _, tc := range []struct {
		disabled bool
		err      error
		active   bool
	}{{disabled: true}, {err: stateErr}, {active: true}} {
		s := &Service{users: covRestUsers{}}
		s.SetAccountDisabled(func(context.Context, ULID) (bool, error) { return tc.disabled, tc.err })
		user, ok, err := s.ownerActive(context.Background(), OwnerKindUser, ULID{1})
		if ok != tc.active || !errors.Is(err, tc.err) || (user != nil) != tc.active {
			t.Fatalf("%+v: user=%v ok=%v err=%v", tc, user, ok, err)
		}
	}
}

// Storage is nil on the service, so a mint after the refusal would panic.
func TestCovRestDelegatedSessionCannotCreateToken(t *testing.T) {
	s := &Service{host: covRestHost{}}
	w := httptest.NewRecorder()
	s.handleTokenCreate(w, httptest.NewRequest(http.MethodPost, "/tokens", strings.NewReader(`{"name":"x"}`)))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "auth.interactive_session_required") {
		t.Fatalf("status %d body %s", w.Code, w.Body)
	}
}
