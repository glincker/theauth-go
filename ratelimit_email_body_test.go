package theauth_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func TestRateLimitByEmailCountsBodyWithTrailingData(t *testing.T) {
	a, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "https://auth.example.com", EncryptionKey: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	h := a.RateLimitByEmail(1)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	var last int
	for range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"email":"u@example.com"} extra`)))
		last = w.Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("second request: %d", last)
	}
}
