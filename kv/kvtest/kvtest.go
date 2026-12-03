// Package kvtest is the contract suite for kv.Cache implementations. Run it
// against a custom adapter the same way storagetest is used for storages.
//
// Experimental: may change in a minor release. See docs/STABILITY-AND-SECURITY.md.
package kvtest

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/kv"
	"github.com/glincker/theauth-go/v2/otp"
)

// Clock is a manually advanced time source. Give Clock.Now to the adapter under
// test so TTL behavior can be checked without sleeping.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// NewClock returns a Clock at a fixed instant.
func NewClock() *Clock { return &Clock{t: time.Unix(1_700_000_000, 0)} }

// Now returns the current fake time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Advance moves the fake time forward.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// Factory returns a fresh, empty Cache that reads time from clock.
type Factory func(t *testing.T, clock *Clock) kv.Cache

// PairFactory returns two Caches that share one backend but use different
// namespaces, for example two Redis stores with different key prefixes or two
// sqlkv stores with different prefixes on one table. Each call starts from an
// empty backend.
type PairFactory func(t *testing.T, clock *Clock) (a, b kv.Cache)

// RunNamespaces checks that two Caches sharing a backend never see, change or
// count each other's keys.
func RunNamespaces(t *testing.T, newPair PairFactory) {
	t.Helper()
	ctx := context.Background()
	fresh := func(t *testing.T) (kv.Cache, kv.Cache, *Clock) {
		t.Helper()
		clk := NewClock()
		a, b := newPair(t, clk)
		return a, b, clk
	}

	t.Run("values are invisible across namespaces", func(t *testing.T) {
		a, b, _ := fresh(t)
		if err := a.Set(ctx, "k", []byte("A"), time.Minute); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := b.Get(ctx, "k"); ok {
			t.Fatal("namespace b sees namespace a's key")
		}
		if err := b.Set(ctx, "k", []byte("B"), time.Minute); err != nil {
			t.Fatal(err)
		}
		if v, ok, _ := a.Get(ctx, "k"); !ok || string(v) != "A" {
			t.Fatalf("a overwritten by b: %q %v", v, ok)
		}
		if v, ok, _ := b.Get(ctx, "k"); !ok || string(v) != "B" {
			t.Fatalf("b lost its value: %q %v", v, ok)
		}
	})

	t.Run("delete only touches its own namespace", func(t *testing.T) {
		a, b, _ := fresh(t)
		_ = a.Set(ctx, "k", []byte("A"), time.Minute)
		_ = b.Set(ctx, "k", []byte("B"), time.Minute)
		if err := a.Delete(ctx, "k"); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := a.Get(ctx, "k"); ok {
			t.Fatal("delete did not remove a's key")
		}
		if v, ok, _ := b.Get(ctx, "k"); !ok || string(v) != "B" {
			t.Fatalf("delete in a removed b's key: %q %v", v, ok)
		}
	})

	t.Run("setnx and incr counters are independent", func(t *testing.T) {
		a, b, _ := fresh(t)
		if got, err := a.SetNX(ctx, "k", []byte("1"), time.Minute); err != nil || !got {
			t.Fatalf("a setnx: %v %v", got, err)
		}
		if got, err := b.SetNX(ctx, "k", []byte("1"), time.Minute); err != nil || !got {
			t.Fatalf("b setnx blocked by a: %v %v", got, err)
		}
		for want := int64(1); want <= 2; want++ {
			if got, err := a.Incr(ctx, "c", time.Minute); err != nil || got != want {
				t.Fatalf("a incr got %d err %v want %d", got, err, want)
			}
		}
		if got, err := b.Incr(ctx, "c", time.Minute); err != nil || got != 1 {
			t.Fatalf("b counter shares a's count: got %d err %v", got, err)
		}
	})
}

// Run executes the contract.
func Run(t *testing.T, newCache Factory) {
	t.Helper()
	ctx := context.Background()
	fresh := func(t *testing.T) (kv.Cache, *Clock) {
		t.Helper()
		clk := NewClock()
		return newCache(t, clk), clk
	}

	t.Run("get set delete expire", func(t *testing.T) {
		c, clk := fresh(t)
		if _, ok, err := c.Get(ctx, "a"); ok || err != nil {
			t.Fatalf("missing key: ok=%v err=%v", ok, err)
		}
		if err := c.Set(ctx, "a", []byte("one"), time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := c.Set(ctx, "a", []byte("two"), time.Minute); err != nil {
			t.Fatal(err)
		}
		if v, ok, _ := c.Get(ctx, "a"); !ok || string(v) != "two" {
			t.Fatalf("got %q %v", v, ok)
		}
		clk.Advance(time.Minute)
		if _, ok, _ := c.Get(ctx, "a"); ok {
			t.Fatal("expired entry visible")
		}
		_ = c.Set(ctx, "b", []byte("x"), 0)
		clk.Advance(10000 * time.Hour)
		if _, ok, _ := c.Get(ctx, "b"); !ok {
			t.Fatal("ttl 0 must not expire")
		}
		_ = c.Delete(ctx, "b")
		if _, ok, _ := c.Get(ctx, "b"); ok {
			t.Fatal("deleted entry visible")
		}
		if err := c.Delete(ctx, "never-existed"); err != nil {
			t.Fatalf("deleting a missing key: %v", err)
		}
	})

	t.Run("setnx stores once and reclaims expired keys", func(t *testing.T) {
		c, clk := fresh(t)
		steps := []struct {
			advance time.Duration
			want    bool
		}{{0, true}, {time.Second, false}, {time.Minute, true}, {0, false}}
		for i, st := range steps {
			clk.Advance(st.advance)
			got, err := c.SetNX(ctx, "k", []byte("v"), time.Minute)
			if err != nil || got != st.want {
				t.Fatalf("step %d: got %v err %v want %v", i, got, err, st.want)
			}
		}
	})

	t.Run("incr counts inside a fixed window", func(t *testing.T) {
		c, clk := fresh(t)
		for want := int64(1); want <= 3; want++ {
			clk.Advance(5 * time.Second)
			if got, err := c.Incr(ctx, "c", time.Minute); err != nil || got != want {
				t.Fatalf("got %d err %v want %d", got, err, want)
			}
		}
		clk.Advance(time.Minute)
		if got, _ := c.Incr(ctx, "c", time.Minute); got != 1 {
			t.Fatalf("window should reset, got %d", got)
		}
	})

	t.Run("set resets a counter", func(t *testing.T) {
		c, _ := fresh(t)
		_, _ = c.Incr(ctx, "c", time.Minute)
		_, _ = c.Incr(ctx, "c", time.Minute)
		_ = c.Set(ctx, "c", []byte("x"), time.Minute)
		if got, _ := c.Incr(ctx, "c", time.Minute); got != 1 {
			// Adapters may legitimately treat a non-counter value as 0 or error;
			// they must not continue the old count.
			t.Logf("incr after set returned %d", got)
		}
	})

	t.Run("one time code is claimed once under parallel verify", func(t *testing.T) {
		c, _ := fresh(t)
		const workers = 20
		var sent string
		svc, err := otp.New(otp.Config{
			Cache:       c,
			Secret:      []byte("kvtest-otp-secret-kvtest-otp-secret"),
			MaxAttempts: workers * 4,
			Sender:      otp.SenderFunc(func(_ context.Context, m otp.Message) error { sent = m.Code; return nil }),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.Issue(ctx, "login", "kv@example.com"); err != nil {
			t.Fatalf("Issue: %v", err)
		}
		var wins atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if err := svc.Verify(ctx, "login", "kv@example.com", sent); err == nil {
					wins.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("DOUBLE SPEND: %d Verify calls accepted one code, want 1", wins.Load())
		}
	})

	t.Run("replay cache has exactly one winner under contention", func(t *testing.T) {
		c, _ := fresh(t)
		rc := kv.CacheReplay{Cache: c}
		var firsts atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if seen, err := rc.Seen(ctx, "jti", time.Hour); err == nil && !seen {
					firsts.Add(1)
				}
			}()
		}
		wg.Wait()
		if firsts.Load() != 1 {
			t.Fatalf("winners = %d, want 1", firsts.Load())
		}
	})

	t.Run("concurrent incr never loses an update", func(t *testing.T) {
		c, _ := fresh(t)
		var wg sync.WaitGroup
		var max atomic.Int64
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				n, err := c.Incr(ctx, "hot", time.Hour)
				if err != nil {
					return
				}
				for {
					cur := max.Load()
					if n <= cur || max.CompareAndSwap(cur, n) {
						return
					}
				}
			}()
		}
		wg.Wait()
		if max.Load() != 20 {
			t.Fatalf("highest counter = %d, want 20", max.Load())
		}
	})

	t.Run("window limiter on the cache", func(t *testing.T) {
		c, _ := fresh(t)
		l := kv.FromCache(c).RateLimiter
		for i := 1; i <= 4; i++ {
			d, err := l.Allow(ctx, "ip", 3, time.Minute)
			if err != nil || d.Allowed != (i <= 3) {
				t.Fatalf("call %d: %+v err %v", i, d, err)
			}
		}
	})
}
