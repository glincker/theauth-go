package device

import "testing"

func TestEvaluateArgPatternsNeedArguments(t *testing.T) {
	c := &Claims{Exp: 1 << 40, Perms: []Permission{{
		Resource: "r", Actions: []string{"a"}, Constraints: &Constraints{AllowedArgPatterns: []string{"^ok$"}},
	}}}
	for name, opts := range map[string][]Option{"none": nil, "nil map": {WithArguments(nil)}} {
		if d := Evaluate(c, "a", "r", opts...); d.Allowed || d.Code != CodeArgumentRejected {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if d := Evaluate(c, "a", "r", WithArguments(map[string]any{})); !d.Allowed {
		t.Errorf("a call with no arguments: %+v", d)
	}
}
