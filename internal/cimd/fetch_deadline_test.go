package cimd

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// The fetch is shared and detached, but each caller, the one that started it included, gives up at
// its own deadline, and FetchTimeout bounds it even with a client that has no timeout.
func TestFetchHonoursCallerDeadlineAndFetchTimeout(t *testing.T) {
	t.Parallel()
	aborted := make(chan struct{})
	ts := newTestServer(t, func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		close(aborted)
	})
	svc := NewService(Config{TrustPolicy: AllowAnyHTTPS(), HTTPClient: trustingClient(0), FetchTimeout: time.Second}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := svc.Resolve(ctx, ts.URL())
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrFetchFailed) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(800 * time.Millisecond):
		t.Fatal("the caller that started the fetch ignored its deadline")
	}
	select {
	case <-aborted:
	case <-time.After(10 * time.Second):
		t.Fatal("FetchTimeout did not end the fetch")
	}
}

// A caller whose context is already done must not start a detached fetch.
func TestResolveWithDoneContextStartsNoFetch(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	ts := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	svc := NewService(Config{TrustPolicy: AllowAnyHTTPS(), HTTPClient: trustingClient(0), FetchTimeout: time.Second}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := svc.Resolve(ctx, ts.URL()); !errors.Is(err, ErrFetchFailed) || !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if n := hits.Load(); n != 0 {
		t.Fatalf("a done caller started %d fetches", n)
	}
}
