package authzen_test

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/authzen"
	"github.com/glincker/theauth-go/v2/policy"
)

type fakeInstance struct {
	mu          sync.Mutex
	rateLimited []bool
	noAuthorize int
	metadata    []map[string]any
}

func (f *fakeInstance) RateLimitByIP(int) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler { return h }
}

func (f *fakeInstance) EmitDecision(_ context.Context, _ string, _ theauth.TargetRef, md map[string]any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.metadata = append(f.metadata, md)
	return nil
}

func (f *fakeInstance) RecordAuthZENMount(limited bool) {
	f.rateLimited = append(f.rateLimited, limited)
}

func (f *fakeInstance) RecordAuthZENNoAuthorize() { f.noAuthorize++ }

func mountOn(t *testing.T, inst *fakeInstance, mutate func(*authzen.MountConfig)) *authzen.Handler {
	t.Helper()
	cfg := authzen.MountConfig{Config: authzen.Config{PolicyDecisionPoint: pdp, Decider: authzen.DeciderFunc(readOnly), Authenticate: bearerOK}}
	if mutate != nil {
		mutate(&cfg)
	}
	h, err := authzen.Mount(http.NewServeMux(), inst, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func entries(n int) string {
	return `{"subject":{"type":"user","id":"a"},"action":{"name":"read"},"resource":{"type":"doc","id":"1"},"evaluations":[` +
		strings.TrimSuffix(strings.Repeat("{},", n), ",") + `]}`
}

// One request must not buy a hundred decisions for the price of one.
func TestMountChargesEveryEntry(t *testing.T) {
	h := mountOn(t, &fakeInstance{}, func(c *authzen.MountConfig) {
		c.EntryBudgetPerCaller = 5
		c.Authenticate = func(r *http.Request) (authzen.Caller, error) {
			return authzen.Caller{ID: r.Header.Get("Authorization")}, nil
		}
	})
	if w := post(h, authzen.PathEvaluations, entries(3)); w.Code != http.StatusOK {
		t.Fatalf("within budget: %d", w.Code)
	}
	w := post(h, authzen.PathEvaluations, entries(3))
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("over budget: %d %q", w.Code, w.Header().Get("Retry-After"))
	}
	if w = post(h, authzen.PathEvaluations, entries(2)); w.Code != http.StatusOK {
		t.Fatalf("a refused batch spent budget: %d", w.Code)
	}
	if w = post(h, authzen.PathEvaluation, figure14); w.Code != http.StatusTooManyRequests {
		t.Fatalf("exhausted: %d", w.Code)
	}
	other := func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") }
	if w = post(h, authzen.PathEvaluation, figure14, other); w.Code != http.StatusOK {
		t.Fatalf("callers share a budget: %d", w.Code)
	}
}

// Access token callers are named by the user, so each client acting for that user has its own budget.
func TestMountEntryBudgetIsPerClient(t *testing.T) {
	h := mountOn(t, &fakeInstance{}, func(c *authzen.MountConfig) {
		c.EntryBudgetPerCaller = 2
		c.Authenticate = func(r *http.Request) (authzen.Caller, error) {
			return authzen.Caller{Kind: authzen.CallerAccessToken, ID: "user-1", ClientID: r.Header.Get("Authorization")}, nil
		}
	})
	as := func(client string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Authorization", client) }
	}
	if w := post(h, authzen.PathEvaluations, entries(2), as("Bearer a")); w.Code != http.StatusOK {
		t.Fatalf("first client: %d", w.Code)
	}
	if w := post(h, authzen.PathEvaluation, figure14, as("Bearer a")); w.Code != http.StatusTooManyRequests {
		t.Fatalf("first client exhausted: %d", w.Code)
	}
	if w := post(h, authzen.PathEvaluation, figure14, as("Bearer b")); w.Code != http.StatusOK {
		t.Fatalf("two clients of one user share a budget: %d", w.Code)
	}
}

func TestMountEntryBudgetDefaultsAndHostHook(t *testing.T) {
	h := mountOn(t, &fakeInstance{}, nil)
	for i := 0; i < authzen.DefaultEntryBudgetPerCaller/100; i++ {
		if w := post(h, authzen.PathEvaluations, entries(100)); w.Code != http.StatusOK {
			t.Fatalf("batch %d: %d", i, w.Code)
		}
	}
	if w := post(h, authzen.PathEvaluations, entries(100)); w.Code != http.StatusTooManyRequests {
		t.Fatalf("default budget not applied: %d", w.Code)
	}
	var cost []int
	h = mountOn(t, &fakeInstance{}, func(c *authzen.MountConfig) {
		c.EntryBudgetPerCaller = -1
		c.RateLimit = func(_ context.Context, _ authzen.Caller, n int) (bool, time.Duration) {
			cost = append(cost, n)
			return false, time.Second
		}
	})
	if w := post(h, authzen.PathEvaluations, entries(3)); w.Code != http.StatusTooManyRequests || len(cost) != 1 || cost[0] != 3 {
		t.Fatalf("host hook: %d %v", w.Code, cost)
	}
}

func TestMountRecordsLimitsAndAuthorize(t *testing.T) {
	cases := []struct {
		name                 string
		mutate               func(*authzen.MountConfig)
		limited, noAuthorize bool
	}{
		{"defaults", nil, true, true},
		{"entry budget only", func(c *authzen.MountConfig) { c.RateLimitPerIP = -1 }, true, true},
		{"nothing", func(c *authzen.MountConfig) { c.RateLimitPerIP, c.EntryBudgetPerCaller = -1, -1 }, false, true},
		{"authorize", func(c *authzen.MountConfig) {
			c.Authorize = func(context.Context, authzen.Caller, authzen.EvaluationRequest) error { return nil }
		}, true, false},
	}
	for _, tc := range cases {
		inst := &fakeInstance{}
		mountOn(t, inst, tc.mutate)
		if len(inst.rateLimited) != 1 || inst.rateLimited[0] != tc.limited || (inst.noAuthorize == 1) != tc.noAuthorize {
			t.Errorf("%s: limited %v no authorize %d", tc.name, inst.rateLimited, inst.noAuthorize)
		}
	}
}

func TestMountHashesCallerIdentifiers(t *testing.T) {
	inst := &fakeInstance{}
	h := mountOn(t, inst, func(c *authzen.MountConfig) {
		c.Authenticate = func(*http.Request) (authzen.Caller, error) {
			return authzen.Caller{ID: "bob@example.com", ClientID: "app@example.com" + strings.Repeat("x", 600)}, nil
		}
	})
	if w := post(h, authzen.PathEvaluation, figure14); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	md := inst.metadata[0]
	if md["caller_id"] != theauth.HashEmailForAudit("bob@example.com") {
		t.Fatalf("caller_id %v", md["caller_id"])
	}
	if s, _ := md["caller_client_id"].(string); strings.Contains(s, "@") || len(s) > 256 {
		t.Fatalf("caller_client_id %q", s)
	}
}

func object(n int) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"k` + strconv.Itoa(i) + `":1`)
	}
	b.WriteByte('}')
	return b.String()
}

func TestMemberCap(t *testing.T) {
	h := newHandler(t, nil)
	const s, a, r = `"subject":{"type":"user","id":"a"`, `"action":{"name":"read"`, `"resource":{"type":"doc","id":"1"`
	build := func(n int) map[string]string {
		p := `,"properties":` + object(n)
		return map[string]string{
			"context":             "{" + s + "}," + a + "}," + r + `},"context":` + object(n) + "}",
			"subject.properties":  "{" + s + p + "}," + a + "}," + r + "}}",
			"action.properties":   "{" + s + "}," + a + p + "}," + r + "}}",
			"resource.properties": "{" + s + "}," + a + "}," + r + p + "}}",
			"entry context":       "{" + s + "}," + a + "}," + r + `},"evaluations":[{"context":` + object(n) + "}]}",
		}
	}
	for name, body := range build(authzen.DefaultMaxMembers) {
		if w := post(h, authzen.PathEvaluations, body); w.Code != http.StatusOK {
			t.Errorf("%s at the cap: %d %s", name, w.Code, w.Body.String())
		}
	}
	for name, body := range build(authzen.DefaultMaxMembers + 1) {
		if w := post(h, authzen.PathEvaluations, body); w.Code != http.StatusBadRequest {
			t.Errorf("%s over the cap: %d", name, w.Code)
		}
	}
	h = newHandler(t, func(c *authzen.Config) { c.MaxMembers = 1 })
	if w := post(h, authzen.PathEvaluations, build(2)["context"]); w.Code != http.StatusBadRequest {
		t.Errorf("configured cap: %d", w.Code)
	}
	if _, err := authzen.New(authzen.Config{PolicyDecisionPoint: pdp, Decider: authzen.DeciderFunc(readOnly), Authenticate: bearerOK, MaxMembers: -1}); err == nil {
		t.Error("negative cap accepted")
	}
}

// Ids are compared byte for byte, so a decomposed spelling must not pass as a different id.
func TestIDsMustBeNFC(t *testing.T) {
	h := newHandler(t, nil)
	const composed, decomposed = "josé", "josé"
	body := func(subject, resource string) string {
		return `{"subject":{"type":"user","id":"` + subject + `"},"action":{"name":"read"},"resource":{"type":"doc","id":"` + resource + `"}}`
	}
	if w := post(h, authzen.PathEvaluation, body(composed, composed)); w.Code != http.StatusOK {
		t.Fatalf("composed: %d", w.Code)
	}
	for _, b := range []string{body(decomposed, "1"), body("a", decomposed), body(`josé`, "1")} {
		w := post(h, authzen.PathEvaluation, b)
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "jose") {
			t.Fatalf("decomposed: %d %q", w.Code, w.Body.String())
		}
	}
}

type countingStore struct {
	policy.Storage
	mu    sync.Mutex
	calls int
}

func (s *countingStore) PoliciesFor(ctx context.Context, subs []policy.Subject) ([]policy.Attached, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	return s.Storage.PoliciesFor(ctx, subs)
}

func seededStore(t *testing.T) *countingStore {
	t.Helper()
	m := policy.NewMemory()
	ctx := context.Background()
	doc := `{"version":"1","statements":[{"effect":"allow","actions":["read"],"resources":["doc:*"],
	  "conditions":[{"key":"context.zone","op":"equals","values":["in"]}]}]}`
	if err := m.PutPolicy(ctx, policy.Record{ID: "p", Document: []byte(doc)}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"alice", "bob"} {
		if err := m.AttachPolicy(ctx, policy.Subject{Kind: policy.SubjectUser, ID: id}, "p"); err != nil {
			t.Fatal(err)
		}
	}
	return &countingStore{Storage: m}
}

const mixedBatch = `{"subject":{"type":"user","id":"alice"},"action":{"name":"read"},"resource":{"type":"doc","id":"1"},
  "context":{"zone":"in"},"evaluations":[{},{"context":{"zone":"out"}},{},{"subject":{"type":"user","id":"bob"}},
  {"subject":{"type":"user","id":"carol"}},{"context":{"zone":"in"}},{"subject":{"type":"user","id":"bob"},"context":{"zone":"out"}},{}]}`

var mixedWant = []bool{true, false, true, true, false, true, false, true}

func decisions(t *testing.T, h http.Handler, body string) []bool {
	t.Helper()
	w := post(h, authzen.PathEvaluations, body)
	var out authzen.EvaluationsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
	got := make([]bool, len(out.Evaluations))
	for i, e := range out.Evaluations {
		got[i] = e.Decision
	}
	return got
}

func TestBatchLoadsPoliciesOncePerSubject(t *testing.T) {
	store := seededStore(t)
	h := newHandler(t, func(c *authzen.Config) {
		c.Decider = &authzen.PolicyDecider{Source: authzen.StoredPolicies(store, nil)}
	})
	for round := 1; round <= 2; round++ {
		if got := decisions(t, h, mixedBatch); !reflect.DeepEqual(got, mixedWant) {
			t.Fatalf("decisions %v", got)
		}
		// alice, bob and carol, and nothing is kept between requests.
		if store.calls != 3*round {
			t.Fatalf("round %d: %d lookups", round, store.calls)
		}
	}
}

type tenantKey struct{}

// A wrapper that scopes the store through the context must not be answered from another entry's load.
func TestBatchDoesNotShareAcrossDerivedContexts(t *testing.T) {
	store := seededStore(t)
	inner := &authzen.PolicyDecider{Source: authzen.StoredPolicies(store, nil)}
	h := newHandler(t, func(c *authzen.Config) {
		c.Decider = authzen.DeciderFunc(func(ctx context.Context, req authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
			return inner.Decide(context.WithValue(ctx, tenantKey{}, req.Resource.ID), req)
		})
	})
	decisions(t, h, entries(4))
	if store.calls != 4 {
		t.Fatalf("lookups %d", store.calls)
	}
}

// A wrapper that hands each entry its own context map must be mapped from that map.
func TestBatchMapsReplacedMaps(t *testing.T) {
	store := seededStore(t)
	inner := &authzen.PolicyDecider{Source: authzen.StoredPolicies(store, nil)}
	n := 0
	h := newHandler(t, func(c *authzen.Config) {
		c.Decider = authzen.DeciderFunc(func(ctx context.Context, req authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
			zone := "in"
			if n++; n%2 == 0 {
				zone = "out"
			}
			req.Context = map[string]any{"zone": zone}
			return inner.Decide(ctx, req)
		})
	})
	got := decisions(t, h, strings.Replace(entries(40), `"id":"a"`, `"id":"alice"`, 1))
	for i, d := range got {
		if d != (i%2 == 0) {
			t.Fatalf("entry %d: %v", i, got)
		}
	}
}

// API token callers carry the token id as ClientID, so keying on it would let an owner mint budget.
func TestMountEntryBudgetIsPerAPITokenOwner(t *testing.T) {
	h := mountOn(t, &fakeInstance{}, func(c *authzen.MountConfig) {
		c.EntryBudgetPerCaller = 2
		c.Authenticate = func(r *http.Request) (authzen.Caller, error) {
			owner, token, _ := strings.Cut(r.Header.Get("Authorization"), "/")
			return authzen.Caller{Kind: authzen.CallerAPIToken, ID: owner, ClientID: token}, nil
		}
	})
	as := func(v string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Authorization", v) }
	}
	if w := post(h, authzen.PathEvaluations, entries(2), as("Bearer a/one")); w.Code != http.StatusOK {
		t.Fatalf("first token: %d", w.Code)
	}
	if w := post(h, authzen.PathEvaluation, figure14, as("Bearer a/two")); w.Code != http.StatusTooManyRequests {
		t.Fatalf("a second token of the owner bought budget: %d", w.Code)
	}
	if w := post(h, authzen.PathEvaluation, figure14, as("Bearer b/three")); w.Code != http.StatusOK {
		t.Fatalf("owners share a budget: %d", w.Code)
	}
}
