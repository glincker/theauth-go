package authzen_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/authzen"
)

const pdp = "https://pdp.example.com"

func bearerOK(r *http.Request) (authzen.Caller, error) {
	if r.Header.Get("Authorization") != "Bearer good" {
		return authzen.Caller{}, authzen.ErrUnauthenticated
	}
	return authzen.Caller{ID: "pep-1", Kind: "test"}, nil
}

// readOnly permits every action named read or can_read.
func readOnly(_ context.Context, req authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
	return authzen.EvaluationResponse{Decision: req.Action.Name == "read" || req.Action.Name == "can_read"}, nil
}

// byResource permits documents 1 and 3, the shape of the section 7.1.2.1.1 examples.
func byResource(_ context.Context, req authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
	return authzen.EvaluationResponse{Decision: req.Resource.ID != "2"}, nil
}

func newHandler(t *testing.T, mutate func(*authzen.Config)) *authzen.Handler {
	t.Helper()
	cfg := authzen.Config{PolicyDecisionPoint: pdp, Decider: authzen.DeciderFunc(readOnly), Authenticate: bearerOK}
	if mutate != nil {
		mutate(&cfg)
	}
	h, err := authzen.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

func post(h http.Handler, path, body string, mutate ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer good")
	for _, m := range mutate {
		m(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func assertJSON(t *testing.T, w *httptest.ResponseRecorder, want string) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d body %q", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type %q", ct)
	}
	var g, x any
	if err := json.Unmarshal(w.Body.Bytes(), &g); err != nil {
		t.Fatalf("body: %v", err)
	}
	if err := json.Unmarshal([]byte(want), &x); err != nil {
		t.Fatalf("want: %v", err)
	}
	if !reflect.DeepEqual(g, x) {
		t.Fatalf("got %s want %s", w.Body.String(), want)
	}
}

// Figure 14, section 6.1.1.
const figure14 = `{
  "subject": {"type": "user", "id": "alice@example.com"},
  "resource": {"type": "account", "id": "123"},
  "action": {"name": "can_read", "properties": {"method": "GET"}},
  "context": {"time": "1985-10-26T01:22-07:00"}
}`

func TestEvaluationSpecExample(t *testing.T) {
	var got authzen.EvaluationRequest
	h := newHandler(t, func(c *authzen.Config) {
		c.Decider = authzen.DeciderFunc(func(ctx context.Context, req authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
			got = req
			if caller, ok := authzen.CallerFromContext(ctx); !ok || caller.ID != "pep-1" {
				t.Errorf("caller missing from context: %+v", caller)
			}
			return authzen.EvaluationResponse{Decision: true}, nil
		})
	})
	assertJSON(t, post(h, authzen.PathEvaluation, figure14), `{"decision": true}`)
	want := authzen.EvaluationRequest{
		Subject:  authzen.Subject{Type: "user", ID: "alice@example.com"},
		Resource: authzen.Resource{Type: "account", ID: "123"},
		Action:   authzen.Action{Name: "can_read", Properties: map[string]any{"method": "GET"}},
		Context:  map[string]any{"time": "1985-10-26T01:22-07:00"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

// Section 5.5 and 10.1.2: a deny is a 200 with decision false.
func TestDenyIs200(t *testing.T) {
	h := newHandler(t, nil)
	body := strings.Replace(figure14, "can_read", "can_delete", 1)
	assertJSON(t, post(h, authzen.PathEvaluation, body), `{"decision": false}`)
}

func TestDecisionContextPassesThrough(t *testing.T) {
	h := newHandler(t, func(c *authzen.Config) {
		c.Decider = authzen.DeciderFunc(func(context.Context, authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
			return authzen.EvaluationResponse{Context: map[string]any{"acr_values": "urn:com:example:loa:3"}}, nil
		})
	})
	assertJSON(t, post(h, authzen.PathEvaluation, figure14), `{"decision": false, "context": {"acr_values": "urn:com:example:loa:3"}}`)
}

// Section 10.1.1: unknown fields are ignored, member names are case sensitive.
func TestUnknownFieldsIgnored(t *testing.T) {
	h := newHandler(t, nil)
	assertJSON(t, post(h, authzen.PathEvaluation, `{
	  "subject": {"type": "user", "id": "a", "ID": "b", "nickname": 1},
	  "resource": {"type": "doc", "id": "1"},
	  "action": {"name": "read", "Name": "delete"},
	  "Action": {"name": "delete"},
	  "future": {"x": [1, 2]},
	  "context": null
	}`), `{"decision": true}`)
}

func TestBadRequests(t *testing.T) {
	h := newHandler(t, func(c *authzen.Config) { c.MaxJSONDepth = 8; c.MaxEvaluations = 2 })
	const s = `"subject":{"type":"user","id":"a"}`
	const a = `"action":{"name":"read"}`
	const r = `"resource":{"type":"doc","id":"1"}`
	ok := "{" + s + "," + a + "," + r + "}"
	cases := []struct{ name, path, body string }{
		{"not json", authzen.PathEvaluation, `{`},
		{"empty", authzen.PathEvaluation, ``},
		{"array", authzen.PathEvaluation, `[]`},
		{"string", authzen.PathEvaluation, `"x"`},
		{"trailing", authzen.PathEvaluation, ok + `{}`},
		{"duplicate member", authzen.PathEvaluation, "{" + s + "," + a + "," + r + `,"subject":{"type":"user","id":"b"}}`},
		{"duplicate escaped member", authzen.PathEvaluation, `{"subject":{"type":"user","id":"a","id":"b"},` + a + "," + r + "}"},
		{"invalid utf8", authzen.PathEvaluation, "{\"subject\":{\"type\":\"user\",\"id\":\"\xff\"}," + a + "," + r + "}"},
		{"unpaired surrogate", authzen.PathEvaluation, `{"subject":{"type":"user","id":"\ud800"},` + a + "," + r + "}"},
		{"integer beyond double precision", authzen.PathEvaluation, "{" + s + "," + a + "," + r + `,"context":{"n":9007199254740993}}`},
		{"number out of range", authzen.PathEvaluation, "{" + s + "," + a + "," + r + `,"context":{"n":1e999}}`},
		{"too deep", authzen.PathEvaluation, "{" + s + "," + a + "," + r + `,"context":{"a":[[[[[[[[[1]]]]]]]]]}}`},
		{"missing subject", authzen.PathEvaluation, "{" + a + "," + r + "}"},
		{"missing action", authzen.PathEvaluation, "{" + s + "," + r + "}"},
		{"missing resource", authzen.PathEvaluation, "{" + s + "," + a + "}"},
		{"null subject", authzen.PathEvaluation, `{"subject":null,` + a + "," + r + "}"},
		{"subject not object", authzen.PathEvaluation, `{"subject":"alice",` + a + "," + r + "}"},
		{"subject without id", authzen.PathEvaluation, `{"subject":{"type":"user"},` + a + "," + r + "}"},
		{"subject without type", authzen.PathEvaluation, `{"subject":{"id":"a"},` + a + "," + r + "}"},
		{"numeric id", authzen.PathEvaluation, `{"subject":{"type":"user","id":7},` + a + "," + r + "}"},
		{"empty id", authzen.PathEvaluation, `{"subject":{"type":"user","id":""},` + a + "," + r + "}"},
		{"action without name", authzen.PathEvaluation, "{" + s + `,"action":{},` + r + "}"},
		{"properties not object", authzen.PathEvaluation, `{"subject":{"type":"user","id":"a","properties":[]},` + a + "," + r + "}"},
		{"context not object", authzen.PathEvaluation, "{" + s + "," + a + "," + r + `,"context":"now"}`},
		{"evaluations not array", authzen.PathEvaluations, `{"evaluations":{}}`},
		{"evaluation not object", authzen.PathEvaluations, "{" + s + "," + a + "," + r + `,"evaluations":[1]}`},
		{"item missing resource", authzen.PathEvaluations, "{" + s + "," + a + `,"evaluations":[{` + r + `},{}]}`},
		{"bad default", authzen.PathEvaluations, "{" + a + "," + r + `,"subject":7,"evaluations":[{` + s + `}]}`},
		{"empty evaluations without defaults", authzen.PathEvaluations, `{"evaluations":[]}`},
		{"unknown semantic", authzen.PathEvaluations, "{" + s + "," + a + "," + r + `,"evaluations":[{}],"options":{"evaluations_semantic":"first"}}`},
		{"semantic not string", authzen.PathEvaluations, "{" + s + "," + a + "," + r + `,"evaluations":[{}],"options":{"evaluations_semantic":1}}`},
		{"options not object", authzen.PathEvaluations, "{" + s + "," + a + "," + r + `,"evaluations":[{}],"options":[]}`},
		{"too many evaluations", authzen.PathEvaluations, "{" + s + "," + a + "," + r + `,"evaluations":[{},{},{}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := post(h, tc.path, tc.body)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status %d body %q", w.Code, w.Body.String())
			}
			// Table 2: the error body is a message string.
			if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") || w.Body.Len() == 0 {
				t.Fatalf("content type %q body %q", ct, w.Body.String())
			}
		})
	}
}

func TestContentTypeAndMethod(t *testing.T) {
	h := newHandler(t, nil)
	for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded"} {
		w := post(h, authzen.PathEvaluation, figure14, func(r *http.Request) { r.Header.Set("Content-Type", ct) })
		if w.Code != http.StatusBadRequest {
			t.Errorf("content type %q: %d", ct, w.Code)
		}
	}
	w := post(h, authzen.PathEvaluation, figure14, func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") })
	if w.Code != http.StatusOK {
		t.Errorf("charset parameter: %d", w.Code)
	}
	w = post(h, authzen.PathEvaluation, figure14, func(r *http.Request) { r.Method = http.MethodGet })
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "POST" {
		t.Errorf("GET: %d %q", w.Code, w.Header().Get("Allow"))
	}
	if w = post(h, "/access/v1/search/subject", figure14); w.Code != http.StatusNotFound {
		t.Errorf("search API: %d", w.Code)
	}
}

func TestOversizeBody(t *testing.T) {
	h := newHandler(t, func(c *authzen.Config) { c.MaxBodyBytes = 64 })
	if w := post(h, authzen.PathEvaluation, figure14); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d", w.Code)
	}
}

type failingBody struct{ read bool }

func (b *failingBody) Read([]byte) (int, error) { b.read = true; return 0, io.ErrUnexpectedEOF }

// Section 11.2 and 11.3: no anonymous mode, and nothing is read or decided before authentication.
func TestAuthenticationRequired(t *testing.T) {
	var decided bool
	decider := authzen.DeciderFunc(func(context.Context, authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
		decided = true
		return authzen.EvaluationResponse{Decision: true}, nil
	})
	cases := []struct {
		name string
		auth func(*http.Request) (authzen.Caller, error)
		want int
	}{
		{"no credentials", bearerOK, 401},
		{"arbitrary error", func(*http.Request) (authzen.Caller, error) {
			return authzen.Caller{ID: "x"}, errors.New("secret detail")
		}, 401},
		{"empty caller", func(*http.Request) (authzen.Caller, error) { return authzen.Caller{}, nil }, 401},
		{"forbidden", func(*http.Request) (authzen.Caller, error) { return authzen.Caller{}, authzen.ErrForbidden }, 403},
		{"unavailable", func(*http.Request) (authzen.Caller, error) { return authzen.Caller{}, authzen.ErrUnavailable }, 500},
		{"panic", func(*http.Request) (authzen.Caller, error) { panic("secret detail") }, 500},
	}
	for _, tc := range cases {
		for _, path := range []string{authzen.PathEvaluation, authzen.PathEvaluations} {
			h := newHandler(t, func(c *authzen.Config) { c.Authenticate = tc.auth; c.Decider = decider })
			body := &failingBody{}
			r := httptest.NewRequest(http.MethodPost, path, body)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Request-ID", "req-1")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want || body.read || decided {
				t.Fatalf("%s %s: status %d read %v decided %v", tc.name, path, w.Code, body.read, decided)
			}
			if strings.Contains(w.Body.String(), "secret") {
				t.Fatalf("%s leaks: %q", tc.name, w.Body.String())
			}
			if w.Code == 401 && w.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Fatalf("%s: no challenge", tc.name)
			}
			if w.Header().Get("X-Request-ID") != "req-1" {
				t.Fatalf("%s: request id not echoed", tc.name)
			}
		}
	}
}

func TestNewRequiresDependencies(t *testing.T) {
	good := authzen.Config{PolicyDecisionPoint: pdp, Decider: authzen.DeciderFunc(readOnly), Authenticate: bearerOK}
	cases := map[string]func(*authzen.Config){
		"no authenticate": func(c *authzen.Config) { c.Authenticate = nil },
		"no decider":      func(c *authzen.Config) { c.Decider = nil },
		"no pdp":          func(c *authzen.Config) { c.PolicyDecisionPoint = "" },
		"http pdp":        func(c *authzen.Config) { c.PolicyDecisionPoint = "http://pdp.example.com" },
		"query":           func(c *authzen.Config) { c.PolicyDecisionPoint = pdp + "?a=1" },
		"fragment":        func(c *authzen.Config) { c.PolicyDecisionPoint = pdp + "#a" },
		"userinfo":        func(c *authzen.Config) { c.PolicyDecisionPoint = "https://u:p@pdp.example.com" },
		"relative":        func(c *authzen.Config) { c.PolicyDecisionPoint = "/pdp" },
		"negative body":   func(c *authzen.Config) { c.MaxBodyBytes = -1 },
		"negative batch":  func(c *authzen.Config) { c.MaxEvaluations = -1 },
		"negative depth":  func(c *authzen.Config) { c.MaxJSONDepth = -1 },
	}
	for name, mutate := range cases {
		c := good
		mutate(&c)
		if _, err := authzen.New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := good
	c.PolicyDecisionPoint = "http://localhost:8080"
	if _, err := authzen.New(c); err != nil {
		t.Errorf("loopback http: %v", err)
	}
}

// Section 10.1.3.
func TestRequestIDEcho(t *testing.T) {
	h := newHandler(t, nil)
	const id = "bfe9eb29-ab87-4ca3-be83-a1d5d8305716"
	with := func(r *http.Request) { r.Header.Set("X-Request-ID", id) }
	for _, body := range []string{figure14, `{`} {
		if got := post(h, authzen.PathEvaluation, body, with).Header().Get("X-Request-ID"); got != id {
			t.Errorf("echo %q", got)
		}
	}
	if _, ok := post(h, authzen.PathEvaluation, figure14).Header()["X-Request-Id"]; ok {
		t.Error("invented a request id")
	}
}

func TestDeciderFailureIsDeny(t *testing.T) {
	fail := map[string]authzen.DeciderFunc{
		"error": func(context.Context, authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
			return authzen.EvaluationResponse{Decision: true}, errors.New("db password is hunter2")
		},
		"panic": func(context.Context, authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
			panic("db password is hunter2")
		},
		"unencodable context": func(context.Context, authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
			return authzen.EvaluationResponse{Decision: true, Context: map[string]any{"f": func() {}}}, nil
		},
	}
	for name, d := range fail {
		t.Run(name, func(t *testing.T) {
			h := newHandler(t, func(c *authzen.Config) { c.Decider = d })
			w := post(h, authzen.PathEvaluation, figure14)
			if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "hunter2") || strings.Contains(w.Body.String(), "true") {
				t.Fatalf("single: %d %q", w.Code, w.Body.String())
			}
			// Section 7.2.1: per evaluation errors default to false with context.error.
			w = post(h, authzen.PathEvaluations, `{"subject":{"type":"user","id":"a"},"action":{"name":"read"},"evaluations":[{"resource":{"type":"doc","id":"1"}}]}`)
			assertJSON(t, w, `{"evaluations":[{"decision":false,"context":{"error":{"status":500,"message":"Internal Error"}}}]}`)
		})
	}
}

func batch(semantic string) string {
	opts := ""
	if semantic != "" {
		opts = `"options": {"evaluations_semantic": "` + semantic + `", "another_option": "value"},`
	}
	return `{"subject": {"type": "user", "id": "alice@example.com"}, "action": {"name": "read"}, ` + opts + `
	  "evaluations": [
	    {"resource": {"type": "document", "id": "1"}},
	    {"resource": {"type": "document", "id": "2"}},
	    {"resource": {"type": "document", "id": "3"}}
	  ]}`
}

// Section 7.1.2.1.
func TestEvaluationsSemantics(t *testing.T) {
	cases := []struct{ semantic, want string }{
		{"", `{"evaluations":[{"decision":true},{"decision":false},{"decision":true}]}`},
		{"execute_all", `{"evaluations":[{"decision":true},{"decision":false},{"decision":true}]}`},
		{"deny_on_first_deny", `{"evaluations":[{"decision":true},{"decision":false}]}`},
		{"permit_on_first_permit", `{"evaluations":[{"decision":true}]}`},
	}
	h := newHandler(t, func(c *authzen.Config) { c.Decider = authzen.DeciderFunc(byResource) })
	for _, tc := range cases {
		t.Run("semantic "+tc.semantic, func(t *testing.T) {
			assertJSON(t, post(h, authzen.PathEvaluations, batch(tc.semantic)), tc.want)
		})
	}
}

func TestShortCircuitTreatsErrorAsDenial(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	h := newHandler(t, func(c *authzen.Config) {
		c.Decider = authzen.DeciderFunc(func(_ context.Context, req authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
			mu.Lock()
			defer mu.Unlock()
			seen = append(seen, req.Resource.ID)
			if req.Resource.ID == "1" {
				return authzen.EvaluationResponse{}, errors.New("boom")
			}
			return authzen.EvaluationResponse{Decision: true}, nil
		})
	})
	const e = `{"decision":false,"context":{"error":{"status":500,"message":"Internal Error"}}}`
	assertJSON(t, post(h, authzen.PathEvaluations, batch("deny_on_first_deny")), `{"evaluations":[`+e+`]}`)
	assertJSON(t, post(h, authzen.PathEvaluations, batch("permit_on_first_permit")), `{"evaluations":[`+e+`,{"decision":true}]}`)
	if want := []string{"1", "1", "2"}; !reflect.DeepEqual(seen, want) {
		t.Fatalf("evaluated %v", seen)
	}
}

// Section 7.1.1: an item key replaces the whole top level default.
func TestEvaluationsDefaults(t *testing.T) {
	var got []authzen.EvaluationRequest
	h := newHandler(t, func(c *authzen.Config) {
		c.Decider = authzen.DeciderFunc(func(ctx context.Context, req authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
			got = append(got, req)
			return readOnly(ctx, req)
		})
	})
	assertJSON(t, post(h, authzen.PathEvaluations, `{
	  "subject": {"type": "user", "id": "alice@example.com", "properties": {"d": "Sales"}},
	  "context": {"time": "2024-05-31T15:22-07:00"},
	  "action": {"name": "can_read"},
	  "evaluations": [
	    {"resource": {"type": "document", "id": "boxcarring.md"}},
	    {"subject": {"type": "user", "id": "bob"}, "context": {"x": 1}, "resource": {"type": "document", "id": "subject-search.md"}},
	    {"action": {"name": "can_edit"}, "resource": {"type": "document", "id": "resource-search.md"}}
	  ]
	}`), `{"evaluations":[{"decision":true},{"decision":true},{"decision":false}]}`)
	if len(got) != 3 || got[0].Subject.ID != "alice@example.com" || got[1].Subject.ID != "bob" || got[1].Subject.Properties != nil {
		t.Fatalf("got %+v", got)
	}
	if !reflect.DeepEqual(got[1].Context, map[string]any{"x": float64(1)}) || got[2].Context["time"] != "2024-05-31T15:22-07:00" {
		t.Fatalf("context %+v", got)
	}
}

// Section 7.1: without a non empty evaluations array the request is a single evaluation.
func TestEvaluationsBackwardsCompatible(t *testing.T) {
	h := newHandler(t, nil)
	assertJSON(t, post(h, authzen.PathEvaluations, figure14), `{"decision": true}`)
	assertJSON(t, post(h, authzen.PathEvaluations, strings.Replace(figure14, `"context"`, `"evaluations": [], "context"`, 1)), `{"decision": true}`)
}

func TestAuthorizeHook(t *testing.T) {
	var decided int
	h := newHandler(t, func(c *authzen.Config) {
		c.Decider = authzen.DeciderFunc(func(context.Context, authzen.EvaluationRequest) (authzen.EvaluationResponse, error) {
			decided++
			return authzen.EvaluationResponse{Decision: true}, nil
		})
		c.Authorize = func(_ context.Context, caller authzen.Caller, req authzen.EvaluationRequest) error {
			switch req.Resource.ID {
			case "2":
				return errors.New("not your subject")
			case "9":
				return authzen.ErrUnavailable
			}
			return nil
		}
	})
	w := post(h, authzen.PathEvaluations, batch(""))
	if w.Code != http.StatusForbidden || decided != 0 || strings.Contains(w.Body.String(), "subject") {
		t.Fatalf("batch: %d decided %d %q", w.Code, decided, w.Body.String())
	}
	if w = post(h, authzen.PathEvaluation, strings.Replace(figure14, `"123"`, `"9"`, 1)); w.Code != http.StatusInternalServerError {
		t.Fatalf("unavailable: %d", w.Code)
	}
	assertJSON(t, post(h, authzen.PathEvaluation, figure14), `{"decision": true}`)
}

func TestRateLimitHook(t *testing.T) {
	var cost []int
	h := newHandler(t, func(c *authzen.Config) {
		c.RateLimit = func(_ context.Context, caller authzen.Caller, n int) (bool, time.Duration) {
			cost = append(cost, n)
			return n == 1, 1500 * time.Millisecond
		}
	})
	assertJSON(t, post(h, authzen.PathEvaluation, figure14), `{"decision": true}`)
	w := post(h, authzen.PathEvaluations, batch(""))
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "2" {
		t.Fatalf("status %d retry %q", w.Code, w.Header().Get("Retry-After"))
	}
	if !reflect.DeepEqual(cost, []int{1, 3}) {
		t.Fatalf("cost %v", cost)
	}
}

func TestOnDecision(t *testing.T) {
	var recs []authzen.DecisionRecord
	var fail bool
	h := newHandler(t, func(c *authzen.Config) {
		c.OnDecision = func(_ context.Context, rec authzen.DecisionRecord) error {
			recs = append(recs, rec)
			if fail {
				return errors.New("audit queue full")
			}
			return nil
		}
	})
	post(h, authzen.PathEvaluations, batch("deny_on_first_deny"))
	if len(recs) != 3 || recs[0].Caller.ID != "pep-1" || !recs[0].Response.Decision {
		t.Fatalf("records %+v", recs)
	}
	fail = true
	if w := post(h, authzen.PathEvaluation, figure14); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "queue") {
		t.Fatalf("a decision that cannot be recorded must not be released: %d %q", w.Code, w.Body.String())
	}
}

// Sections 9.1 and 9.2.
func TestMetadata(t *testing.T) {
	cases := []struct{ pdp, path, base string }{
		{pdp, "/.well-known/authzen-configuration", pdp},
		{pdp + "/", "/.well-known/authzen-configuration", pdp},
		{pdp + "/tenant1", "/.well-known/authzen-configuration/tenant1", pdp + "/tenant1"},
	}
	for _, tc := range cases {
		h := newHandler(t, func(c *authzen.Config) { c.PolicyDecisionPoint = tc.pdp })
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
		assertJSON(t, w, `{"policy_decision_point":"`+tc.base+`","access_evaluation_endpoint":"`+tc.base+`/access/v1/evaluation","access_evaluations_endpoint":"`+tc.base+`/access/v1/evaluations"}`)
		if w.Header().Get("Cache-Control") != "max-age=3600" {
			t.Errorf("cache control %q", w.Header().Get("Cache-Control"))
		}
		prefix := strings.TrimPrefix(tc.base, pdp)
		want := []string{tc.path, prefix + "/access/v1/evaluation", prefix + "/access/v1/evaluations"}
		if !reflect.DeepEqual(h.Paths(), want) {
			t.Errorf("paths %v", h.Paths())
		}
		assertJSON(t, post(h, prefix+authzen.PathEvaluation, figure14), `{"decision": true}`)
	}
	h := newHandler(t, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, authzen.PathMetadata, nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST metadata: %d", w.Code)
	}
}

// The exported request types produce the section 7.1 wire format.
func TestRequestTypesRoundTrip(t *testing.T) {
	b, err := json.Marshal(authzen.EvaluationsRequest{
		Subject:     &authzen.Subject{Type: "user", ID: "a"},
		Action:      &authzen.Action{Name: "read"},
		Evaluations: []authzen.Evaluation{{Resource: &authzen.Resource{Type: "doc", ID: "1"}}},
		Options:     &authzen.EvaluationsOptions{EvaluationsSemantic: authzen.DenyOnFirstDeny},
	})
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"subject":{"type":"user","id":"a"},"action":{"name":"read"},"evaluations":[{"resource":{"type":"doc","id":"1"}}],"options":{"evaluations_semantic":"deny_on_first_deny"}}`
	if string(b) != want {
		t.Fatalf("got %s", b)
	}
	assertJSON(t, post(newHandler(t, nil), authzen.PathEvaluations, string(b)), `{"evaluations":[{"decision":true}]}`)
}

// Section 11.5: valid surrogate pairs and the largest exact integer pass.
func TestJSONLimitsAccept(t *testing.T) {
	assertJSON(t, post(newHandler(t, nil), authzen.PathEvaluation, `{
	  "subject": {"type": "user", "id": "😀 \\ud800"},
	  "action": {"name": "read"},
	  "resource": {"type": "doc", "id": "1"},
	  "context": {"n": 9007199254740992, "m": -9007199254740992, "f": 1.5e300}
	}`), `{"decision": true}`)
}
