package authzen_test

import (
	"context"
	"errors"
	"testing"

	"github.com/glincker/theauth-go/v2/authzen"
	"github.com/glincker/theauth-go/v2/policy"
)

func mustPolicy(t *testing.T, doc string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyRequestMapping(t *testing.T) {
	got, err := authzen.PolicyRequest(authzen.EvaluationRequest{
		Subject:  authzen.Subject{Type: "user", ID: "alice", Properties: map[string]any{"department": "Sales", "groups": []any{"a"}, "gone": nil}},
		Action:   authzen.Action{Name: "pay", Properties: map[string]any{"amount": float64(250), "currency": "EUR", "irreversible": true}},
		Resource: authzen.Resource{Type: "invoice", ID: "2024:7", Properties: map[string]any{"data_class": "pii"}},
		Context:  map[string]any{"ip": "10.1.2.3", "mfa": true, "time": "1985-10-26T01:22-07:00", "n": 1.5},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != "pay" || got.Resource != "invoice:2024:7" || got.IP != "10.1.2.3" || !got.Now.IsZero() {
		t.Fatalf("request %+v", got)
	}
	if got.Amount != 250 || got.Currency != "EUR" || !got.Irreversible || got.DataClass != "pii" {
		t.Fatalf("risk %+v", got)
	}
	want := map[string]string{
		"principal.id": "alice", "principal.kind": "user", "subject.type": "user", "subject.id": "alice",
		"action.name": "pay", "resource.type": "invoice", "resource.id": "2024:7",
		"subject.properties.department": "Sales", "action.properties.amount": "250",
		"action.properties.currency": "EUR", "action.properties.irreversible": "true",
		"resource.properties.data_class": "pii", "context.ip": "10.1.2.3", "context.mfa": "true",
		"context.time": "1985-10-26T01:22-07:00", "context.n": "1.5",
	}
	if len(got.Attributes) != len(want) {
		t.Fatalf("attributes %v", got.Attributes)
	}
	for k, v := range want {
		if got.Attributes[k] != v {
			t.Errorf("%s = %q want %q", k, got.Attributes[k], v)
		}
	}
}

// A value the engine cannot honor must fail rather than silently skip a condition or risk tier.
func TestPolicyRequestRejects(t *testing.T) {
	base := authzen.EvaluationRequest{
		Subject: authzen.Subject{Type: "user", ID: "a"}, Action: authzen.Action{Name: "r"}, Resource: authzen.Resource{Type: "doc", ID: "1"},
	}
	cases := map[string]func(*authzen.EvaluationRequest){
		"separator in type": func(r *authzen.EvaluationRequest) { r.Resource.Type = "doc:secret" },
		"bad ip":            func(r *authzen.EvaluationRequest) { r.Context = map[string]any{"ip": "nope"} },
		"ip not string":     func(r *authzen.EvaluationRequest) { r.Context = map[string]any{"ip": 1.0} },
		"amount string":     func(r *authzen.EvaluationRequest) { r.Action.Properties = map[string]any{"amount": "9000"} },
		"currency number":   func(r *authzen.EvaluationRequest) { r.Action.Properties = map[string]any{"currency": 1.0} },
		"irreversible text": func(r *authzen.EvaluationRequest) { r.Action.Properties = map[string]any{"irreversible": "yes"} },
		"data class bool":   func(r *authzen.EvaluationRequest) { r.Resource.Properties = map[string]any{"data_class": true} },
	}
	for name, mutate := range cases {
		r := base
		mutate(&r)
		if _, err := authzen.PolicyRequest(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStoredPolicies(t *testing.T) {
	ctx := context.Background()
	store := policy.NewMemory()
	put := func(id, doc string, s policy.Subject) {
		if err := store.PutPolicy(ctx, policy.Record{ID: id, Document: []byte(doc)}); err != nil {
			t.Fatal(err)
		}
		if err := store.AttachPolicy(ctx, s, id); err != nil {
			t.Fatal(err)
		}
	}
	put("own", `{"version":"1","statements":[{"effect":"allow","actions":["*"],"resources":["doc:*"]}]}`, policy.Subject{Kind: policy.SubjectUser, ID: "alice"})
	put("team", `{"version":"1","statements":[{"effect":"allow","actions":["read"],"resources":["wiki:*"]}]}`, policy.Subject{Kind: policy.SubjectGroup, ID: "eng"})
	put("cap", `{"version":"1","statements":[{"effect":"allow","actions":["read"],"resources":["*"]}]}`, policy.Subject{Kind: policy.SubjectToken, ID: "t1"})
	d := &authzen.PolicyDecider{Source: authzen.StoredPolicies(store, func(_ context.Context, r authzen.EvaluationRequest) ([]policy.Subject, error) {
		if r.Subject.ID != "alice" {
			return nil, nil
		}
		subs := []policy.Subject{{Kind: policy.SubjectGroup, ID: "eng"}}
		if r.Subject.Properties["capped"] == true {
			subs = append(subs, policy.Subject{Kind: policy.SubjectToken, ID: "t1"})
		}
		return subs, nil
	})}
	cases := []struct {
		typ, id, action, res string
		capped, want         bool
	}{
		{"user", "alice", "write", "doc", false, true},
		{"user", "alice", "read", "wiki", false, true},
		{"user", "alice", "write", "doc", true, false},
		{"user", "alice", "read", "doc", true, true},
		{"user", "bob", "read", "doc", false, false},
		{"robot", "alice", "write", "doc", false, false},
	}
	for _, tc := range cases {
		got, err := d.Decide(ctx, authzen.EvaluationRequest{
			Subject: authzen.Subject{Type: tc.typ, ID: tc.id, Properties: map[string]any{"capped": tc.capped}},
			Action:  authzen.Action{Name: tc.action}, Resource: authzen.Resource{Type: tc.res, ID: "1"},
		})
		if err != nil || got.Decision != tc.want {
			t.Errorf("%+v: %v %v", tc, got, err)
		}
	}
}

func TestPolicyDeciderFailsClosed(t *testing.T) {
	req := authzen.EvaluationRequest{Subject: authzen.Subject{Type: "user", ID: "a"}, Action: authzen.Action{Name: "r"}, Resource: authzen.Resource{Type: "d", ID: "1"}}
	for name, d := range map[string]*authzen.PolicyDecider{
		"no source": {},
		"source error": {Source: authzen.PolicySourceFunc(func(context.Context, authzen.EvaluationRequest) (authzen.PolicySet, error) {
			return authzen.PolicySet{}, errors.New("down")
		})},
	} {
		got, err := d.Decide(context.Background(), req)
		if err == nil || got.Decision {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}

func TestPolicyDeciderEscalationIsDeny(t *testing.T) {
	d := &authzen.PolicyDecider{Source: authzen.StaticPolicies(mustPolicy(t, `{"version":"1","statements":[{"effect":"escalate","require":"step_up","actions":["*"],"resources":["*"]}]}`))}
	got, err := d.Decide(context.Background(), authzen.EvaluationRequest{Subject: authzen.Subject{Type: "user", ID: "a"}, Action: authzen.Action{Name: "r"}, Resource: authzen.Resource{Type: "d", ID: "1"}})
	if err != nil || got.Decision {
		t.Fatal(got, err)
	}
	esc, _ := got.Context["escalation"].(map[string]any)
	if got.Context["decision_code"] != "approval_required" || esc["requirement"] != "step_up" {
		t.Fatalf("context %v", got.Context)
	}
}
