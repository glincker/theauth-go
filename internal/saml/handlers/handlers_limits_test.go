package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestACSRefusesAnOversizedBody(t *testing.T) {
	r := chi.NewRouter()
	(&Handler{}).Mount(r, nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/saml/01ARZ3NDEKTSV4RRFFQ69G5FAV/acs",
		strings.NewReader("SAMLResponse="+strings.Repeat("a", 1<<20)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", w.Code)
	}
}
