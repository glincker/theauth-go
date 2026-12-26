package account

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/glincker/theauth-go/v2/internal/identitylink"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
)

type covRestLink struct {
	IdentityLinkService
	calls int
	merge identitylink.MergeInput
}

func (s *covRestLink) LinkPasswordToCurrentUser(context.Context, string, string) error {
	s.calls++
	return models.ErrPasswordAlreadySet
}

func (s *covRestLink) MergeAccounts(_ context.Context, _ string, _ models.ULID, in identitylink.MergeInput) error {
	s.calls++
	s.merge = in
	return nil
}

func TestCovRestIdentityRoutes(t *testing.T) {
	svc := &covRestLink{}
	may := false
	h := (&Handler{}).
		WithIdentityLink(svc, func(*http.Request) (string, bool) { return "session", true }, nil).
		WithCredentialGate(func(*http.Request) bool { return may })
	r := chi.NewRouter()
	h.mountIdentityLink(r, func(next http.Handler) http.Handler { return next })
	post := func(path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/account/identities"+path, strings.NewReader(body)))
		return w
	}
	mergeBody := `{"secondaryUserId":"` + ulid.New().String() + `","reason":"dup","secondarySessionToken":"proof"}`

	// A delegated session is refused before the service is reached.
	for path, body := range map[string]string{"/password": `{"password":"p"}`, "/merge": mergeBody} {
		if w := post(path, body); w.Code != http.StatusForbidden || svc.calls != 0 {
			t.Fatalf("%s: status %d calls %d", path, w.Code, svc.calls)
		}
	}

	may = true
	if w := post("/password", `{"password":"p"}`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "identity.password_already_set") {
		t.Fatalf("password: status %d body %s", w.Code, w.Body)
	}
	if w := post("/merge", mergeBody); w.Code != http.StatusOK {
		t.Fatalf("merge: status %d body %s", w.Code, w.Body)
	}
	if svc.merge.SecondarySessionToken != "proof" || svc.merge.AuditReason != "dup" {
		t.Fatalf("merge input: %+v", svc.merge)
	}
}
