package authzen

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/glincker/theauth-go/v2/policy"
)

type memoKey struct{}

// batchMemo holds the work the entries of one batch share. It never outlives the request.
type batchMemo struct {
	// root is the context the Handler passes to the Decider.
	root context.Context
	mu   sync.Mutex
	// attrs is keyed by the map itself; holding the pointer keeps its address from being reused.
	attrs map[attrKey]map[string]string
	sets  map[setKey]loadedSet
}

type attrKey struct {
	prefix string
	source unsafe.Pointer
}

type setKey struct {
	source   *byte
	subjects string
}

type loadedSet struct {
	set PolicySet
	err error
}

func withBatchMemo(ctx context.Context) context.Context {
	m := &batchMemo{attrs: map[attrKey]map[string]string{}, sets: map[setKey]loadedSet{}}
	m.root = context.WithValue(ctx, memoKey{}, m)
	return m.root
}

func memoFrom(ctx context.Context) *batchMemo {
	m, _ := ctx.Value(memoKey{}).(*batchMemo)
	return m
}

// scalars adds the scalar members of src to into under prefix, converting a shared map once.
func (m *batchMemo) scalars(into map[string]string, prefix string, src map[string]any) {
	if m == nil || len(src) == 0 {
		addScalars(into, prefix, src)
		return
	}
	key := attrKey{prefix: prefix, source: reflect.ValueOf(src).UnsafePointer()}
	m.mu.Lock()
	defer m.mu.Unlock()
	done, ok := m.attrs[key]
	if !ok {
		done = make(map[string]string, len(src))
		addScalars(done, prefix, src)
		m.attrs[key] = done
	}
	maps.Copy(into, done)
}

func addScalars(into map[string]string, prefix string, src map[string]any) {
	for k, v := range src {
		if s, ok := scalar(v); ok {
			into[prefix+k] = s
		}
	}
}

// policySet runs load once per source and subject list. A derived context may scope the
// store differently, so only the Handler's own context shares results.
func (m *batchMemo) policySet(ctx context.Context, source *byte, subs []policy.Subject, load func() (PolicySet, error)) (PolicySet, error) {
	if m == nil || ctx != m.root {
		return load()
	}
	var b strings.Builder
	for _, s := range subs {
		b.WriteString(strconv.Quote(string(s.Kind)))
		b.WriteString(strconv.Quote(s.ID))
	}
	key := setKey{source: source, subjects: b.String()}
	m.mu.Lock()
	defer m.mu.Unlock()
	got, ok := m.sets[key]
	if !ok {
		got.set, got.err = load()
		m.sets[key] = got
	}
	// Clipped, so a wrapper that appends cannot write into the shared slices.
	return PolicySet{Identity: slices.Clip(got.set.Identity), Boundary: slices.Clip(got.set.Boundary)}, got.err
}
