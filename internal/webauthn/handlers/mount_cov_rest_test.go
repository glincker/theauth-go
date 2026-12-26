package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

// The service is nil, so a request that got past the stricter middleware would panic.
func TestCovRestPasskeyRegisterUsesStricterAuth(t *testing.T) {
	deny := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	}
	pass := func(next http.Handler) http.Handler { return next }
	h := &Handler{}
	h.SetFactorChangeAuth(deny)
	r := chi.NewRouter()
	h.Mount(r, pass, pass)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/webauthn/register/begin", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d", w.Code)
	}
}
