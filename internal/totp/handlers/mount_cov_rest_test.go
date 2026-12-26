package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

// Factor changes use the stricter middleware; the service is nil, so a request that got through
// would panic.
func TestCovRestFactorRoutesUseStricterAuth(t *testing.T) {
	tag := func(code int) func(http.Handler) http.Handler {
		return func(http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
		}
	}
	pass := func(next http.Handler) http.Handler { return next }
	for _, strict := range []bool{true, false} {
		h := &Handler{}
		want := http.StatusUnauthorized
		if strict {
			h.SetFactorChangeAuth(tag(http.StatusForbidden))
			want = http.StatusForbidden
		}
		r := chi.NewRouter()
		h.Mount(r, pass, tag(http.StatusUnauthorized), tag(http.StatusTeapot))
		check := func(method, path string, code int) {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(method, path, nil))
			if w.Code != code {
				t.Errorf("strict=%v %s %s: %d, want %d", strict, method, path, w.Code, code)
			}
		}
		check(http.MethodPost, "/totp/enroll/begin", want)
		check(http.MethodPost, "/totp/enroll/finish", want)
		check(http.MethodPost, "/totp/recovery-codes", want)
		check(http.MethodDelete, "/totp/", want)
		check(http.MethodGet, "/totp/", http.StatusUnauthorized)
		check(http.MethodPost, "/totp/verify", http.StatusTeapot)
		check(http.MethodPost, "/totp/recovery", http.StatusTeapot)
	}
}
