package saml

import (
	"context"
	"strconv"
	"testing"
	"time"
)

func TestMemoryTrackerEvictsWhenFull(t *testing.T) {
	t.Setenv("THEAUTH_SAML_MAX_PENDING", "4")
	t.Setenv("THEAUTH_SAML_MAX_PENDING_PER_CONNECTION", "3")
	ctx := context.Background()
	m := NewMemoryTracker()
	issue := func(conn, id string) {
		t.Helper()
		if err := m.Issue(ctx, conn, id, "", time.Minute); err != nil {
			t.Fatalf("issue %s: %v", id, err)
		}
	}
	issue("quiet", "q")
	for i := range 20 {
		issue("busy", "b"+strconv.Itoa(i))
	}
	// The sub-cap keeps one busy connection from evicting the others.
	if n := len(m.requests); n != 4 {
		t.Fatalf("pending = %d, want 4", n)
	}
	for _, c := range [][2]string{{"quiet", "q"}, {"busy", "b19"}} {
		if ok, err := m.Consume(ctx, c[0], c[1], ""); err != nil || !ok {
			t.Fatalf("%s lost: %v %v", c[1], ok, err)
		}
	}
	for i := range 10 {
		conn := "c" + strconv.Itoa(i)
		issue(conn, conn)
		if ok, _ := m.Consume(ctx, conn, conn, ""); !ok {
			t.Fatalf("%s: the newest request was not kept", conn)
		}
		issue(conn, conn+"-pending")
	}
	if n := len(m.requests); n > 4 {
		t.Fatalf("pending = %d, over the cap of 4", n)
	}
	// Expired requests leave no per-connection bookkeeping behind.
	m.Sweep(time.Now().Add(2 * time.Minute))
	if len(m.requests) != 0 || len(m.byConn) != 0 {
		t.Fatalf("left %d requests, %d connections", len(m.requests), len(m.byConn))
	}
}
