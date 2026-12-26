package admin_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	admin "github.com/glincker/theauth-go/v2/internal/admin"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/go-chi/chi/v5"
)

func TestCovRestInviteRefusesNonBareAddress(t *testing.T) {
	orgID := ulid.New()
	store := newStubStorage()
	srv := buildAdminServer(store, &stubRBAC{}, &stubAudit{}, fakeAdminUser(), fakeAdminSession(orgID), true)
	defer srv.Close()
	for _, email := range []string{"Bob <bob@example.com>", "not-an-address"} {
		before := len(store.users)
		resp := doAdminJSON(t, http.MethodPost, adminURL(srv, orgID, "/users"), []byte(`{"email":"`+email+`"}`))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || len(store.users) != before {
			t.Fatalf("%q: status %d, users %d -> %d", email, resp.StatusCode, before, len(store.users))
		}
	}
}

func TestCovRestInviteUsesEmailNormalizer(t *testing.T) {
	orgID := ulid.New()
	store := newStubStorage()
	actor, sess := fakeAdminUser(), fakeAdminSession(orgID)
	store.addMember(orgID, actor.ID, models.OrgRoleMember)
	h := admin.New(store, &stubRBAC{}, &stubAudit{}, "",
		func(*http.Request) (*models.User, bool) { return actor, true },
		func(*http.Request) (*models.Session, bool) { return sess, true },
	).WithEmailNormalizer(func(raw string) string { return strings.ReplaceAll(raw, "+tag", "") })
	r := chi.NewRouter()
	pass := func(next http.Handler) http.Handler { return next }
	h.Mount(r, pass, func(string) func(http.Handler) http.Handler { return pass }, nil)
	code, created := covRestInvite(r, orgID, "bob+tag@example.com", store)
	if code != http.StatusCreated || created != "bob@example.com" {
		t.Fatalf("status %d stored %q", code, created)
	}
}

func covRestInvite(r http.Handler, orgID models.ULID, email string, store *stubAdminStorage) (int, string) {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/admin/v1/organizations/"+orgID.String()+"/users",
		strings.NewReader(`{"email":"`+email+`"}`)))
	for _, u := range store.users {
		return w.Code, u.Email
	}
	return w.Code, ""
}
