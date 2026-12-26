package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCovRestBrowserBindingCanBeDisabled(t *testing.T) {
	h := &Handler{}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if h.bindBrowser(w, r) == r.Context() {
		t.Fatal("binding missing by default")
	}
	h.DisableBrowserBinding()
	if h.bindBrowser(w, r) != r.Context() {
		t.Fatal("binding attached after disable")
	}
}

func TestCovRestMaxACSBytesFromEnv(t *testing.T) {
	t.Setenv(maxACSBytesEnv, "17")
	if got := maxACSBytes(); got != 17 {
		t.Fatalf("got %d", got)
	}
}
