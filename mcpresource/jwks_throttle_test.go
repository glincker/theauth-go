package mcpresource

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestUnknownKidDoesNotHammerAFailingAS(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		time.Sleep(20 * time.Millisecond)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := newJWKSCache(srv.URL, srv.Client(), time.Minute)
	now := time.Now()
	c.now = func() time.Time { return now }
	burst := func() {
		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := c.PublicKey("nope"); err == nil {
					t.Error("unknown kid resolved")
				}
			}()
		}
		wg.Wait()
	}
	burst()
	burst()
	if got := hits.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1 per interval", got)
	}
	now = now.Add(c.minRefreshInterval + time.Second)
	burst()
	if got := hits.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2 after the interval", got)
	}
}
