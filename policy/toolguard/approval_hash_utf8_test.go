package toolguard

import (
	"encoding/json"
	"testing"
)

type utf8Text struct{ s string }

func (t utf8Text) MarshalText() ([]byte, error) { return []byte(t.s), nil }

type utf8Byte byte

func (b utf8Byte) MarshalText() ([]byte, error) { return []byte{byte(b)}, nil }

// Approval hashing is defined over valid UTF-8 only, on both paths.
func TestApprovalHashRejectsInvalidUTF8(t *testing.T) {
	const bad = "bad \xff utf8"
	type inner struct{ Name string }
	type embedded struct{ Inner inner }
	cycle := &struct {
		Self any `json:"-"`
		V    string
	}{V: bad}
	cycle.Self = cycle
	tests := []struct {
		name             string
		action, resource string
		args             any
	}{
		{"action", bad, "r", nil},
		{"resource", "a", bad, nil},
		{"string value", "a", "r", map[string]any{"k": bad}},
		{"map key", "a", "r", map[string]any{bad: 1}},
		{"keys that collide", "a", "r", map[string]int{"\xff": 1, "\xfe": 2}},
		{"reserved key value", "a", "r", map[string]any{"approvalId": bad}},
		{"nested slice", "a", "r", map[string]any{"k": []any{[]string{bad}}}},
		{"string map", "a", "r", map[string]string{"k": bad}},
		{"top level string", "a", "r", bad},
		{"struct field", "a", "r", inner{bad}},
		{"nested struct pointer", "a", "r", &embedded{inner{bad}}},
		{"array", "a", "r", [1]string{bad}},
		{"raw message", "a", "r", map[string]any{"k": json.RawMessage("\"\xff\"")}},
		{"text marshaler", "a", "r", map[string]any{"k": utf8Text{bad}}},
		{"text marshaler key", "a", "r", map[utf8Text]int{{bad}: 1}},
		{"ignored cycle", "a", "r", cycle},
		{"marshaling byte slice", "a", "r", map[string]any{"k": []utf8Byte{0xff}}},
		{"lone high surrogate escape", "a", "r", map[string]any{"k": json.RawMessage(`"\ud800"`)}},
		{"lone low surrogate escape", "a", "r", map[string]any{"k": json.RawMessage(`"x\udc00"`)}},
		{"high surrogate before text", "a", "r", map[string]any{"k": json.RawMessage(`"\ud800\u0041"`)}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if h, err := HashApprovalAction(tc.action, tc.resource, tc.args); err == nil {
				t.Errorf("HashApprovalAction = %q, want an error", h)
			}
			if h, err := hashApprovalSlow(tc.action, tc.resource, tc.args); err == nil {
				t.Errorf("hashApprovalSlow = %q, want an error", h)
			}
		})
	}
}

type hiddenKeys map[utf8Text]string

func TestApprovalHashAcceptsValidText(t *testing.T) {
	type embedsHidden struct {
		hiddenKeys
		A string
	}
	type skipped struct {
		Raw  []byte `json:"raw"`
		Skip string `json:"-"`
		priv string
		Nil  *utf8Text
	}
	for name, args := range map[string]any{
		"replacement rune":          map[string]any{"k": "x�y"},
		"binary and ignored fields": skipped{Raw: []byte{0xff}, Skip: "\xff", priv: "\xff"},
		"unexported embedded map":   embedsHidden{hiddenKeys: hiddenKeys{{"k"}: "\xff"}, A: "a"},
		"raw surrogate pair":        map[string]any{"k": json.RawMessage(`"\ud83d\ude00 \\ud800 \n"`)},
		"marshaling byte slice":     map[string]any{"k": []utf8Byte{'a'}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := HashApprovalAction("a�", "r", args)
			if err != nil {
				t.Fatalf("HashApprovalAction: %v", err)
			}
			if want, err := hashApprovalSlow("a�", "r", args); err != nil || got != want {
				t.Fatalf("paths disagree: %q, %q, %v", got, want, err)
			}
		})
	}
}
