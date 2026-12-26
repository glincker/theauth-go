package cimd

import (
	"fmt"
	"testing"
	"time"
)

func TestCacheIsCapped(t *testing.T) {
	t.Setenv("THEAUTH_CIMD_MAX_CACHE_ENTRIES", "3")
	s := NewService(Config{}, nil)
	size := func() (n int) {
		s.cache.Range(func(any, any) bool { n++; return true })
		return n
	}
	for i := range 10 {
		key := fmt.Sprintf("https://client.example.com/%d", i)
		s.cacheStore(key, &cacheEntry{fetchedAt: time.Now()})
		if _, ok := s.cache.Load(key); !ok {
			t.Fatalf("entry %d was not kept", i)
		}
	}
	if got := size(); got != 3 {
		t.Fatalf("entries = %d, want 3", got)
	}
	// Removals free room again.
	s.cache.Range(func(k, _ any) bool { s.cacheDelete(k); return true })
	s.cacheStore("a", &cacheEntry{})
	s.cacheStore("a", &cacheEntry{})
	if size() != 1 || s.cached.Load() != 1 {
		t.Fatalf("entries = %d, counter = %d, want 1", size(), s.cached.Load())
	}
}
