package policy_test

import (
	"testing"

	"github.com/glincker/theauth-go/v2/policy"
)

// A missing or unreadable address must neither skip an escalation nor satisfy a negated allow.
func TestUnknownAddressConditions(t *testing.T) {
	stmt := func(effect policy.Effect, op string, values ...string) policy.Statement {
		return policy.Statement{
			Effect: effect, Actions: []string{"a"}, Resources: []string{"r"},
			Conditions: []policy.Condition{{Op: op, Key: "ip", Values: values}},
		}
	}
	open := policy.Statement{Effect: policy.Allow, Actions: []string{"a"}, Resources: []string{"r"}}
	for _, ip := range []string{"", "not-an-address"} {
		req := policy.Request{Action: "a", Resource: "r", IP: ip}
		d := policy.Evaluator{}.Evaluate(req, &policy.Policy{ID: "p", Statements: []policy.Statement{
			open, stmt(policy.Escalate, policy.OpIPCIDR, "10.0.0.0/8"),
		}})
		if d.Effect != policy.Escalate {
			t.Errorf("escalate %q: effect = %q", ip, d.Effect)
		}
		d = policy.Evaluator{}.Evaluate(req, &policy.Policy{ID: "p", Statements: []policy.Statement{
			stmt(policy.Allow, policy.OpNotIPCIDR, "10.0.0.0/8"),
		}})
		if d.Allowed || d.Code != policy.CodeIPNotAllowed {
			t.Errorf("negated allow %q: allowed = %v code = %v", ip, d.Allowed, d.Code)
		}
	}
	for _, op := range []string{policy.OpNotEquals, policy.OpNotIn} {
		d := policy.Evaluator{}.Evaluate(policy.Request{Action: "a", Resource: "r"},
			&policy.Policy{ID: "p", Statements: []policy.Statement{stmt(policy.Allow, op, "203.0.113.9")}})
		if d.Allowed {
			t.Errorf("%s allowed with no address", op)
		}
	}
}
