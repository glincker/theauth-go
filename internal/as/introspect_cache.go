package as

import (
	"container/list"
	"sync"
	"time"
)

// defaultIntrospectCacheEntries bounds the introspection cache when Config leaves it zero.
const defaultIntrospectCacheEntries = 10000

// introspectLRU holds cached introspection bodies, least recently used evicted first. The zero
// value is ready to use.
type introspectLRU struct {
	mu    sync.Mutex
	byKey map[string]*list.Element
	order list.List // of *introspectCacheEntry, most recently used first
}

// introspectCacheEntry is one cached introspection body and its expiry. It is replaced, never mutated.
type introspectCacheEntry struct {
	key       string
	expiresAt time.Time
	body      []byte
}

func (c *introspectLRU) get(key string, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.byKey[key]
	if !ok {
		return nil, false
	}
	e := el.Value.(*introspectCacheEntry)
	if now.After(e.expiresAt) {
		c.remove(el)
		return nil, false
	}
	c.order.MoveToFront(el)
	return e.body, true
}

func (c *introspectLRU) put(e *introspectCacheEntry, limit int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byKey == nil {
		c.byKey = map[string]*list.Element{}
	}
	if old, ok := c.byKey[e.key]; ok {
		c.remove(old)
	}
	c.byKey[e.key] = c.order.PushFront(e)
	for c.order.Len() > limit {
		c.remove(c.order.Back())
	}
}

// remove drops el. The caller holds mu.
func (c *introspectLRU) remove(el *list.Element) {
	delete(c.byKey, el.Value.(*introspectCacheEntry).key)
	c.order.Remove(el)
}

func (c *introspectLRU) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.byKey = nil
	c.order.Init()
}
