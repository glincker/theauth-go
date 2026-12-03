package authzen

import (
	"context"
	"reflect"
	"testing"
)

// The shared part of the attribute map is converted once per batch, with the same result.
func TestPolicyRequestMemo(t *testing.T) {
	req := EvaluationRequest{
		Subject: Subject{Type: "user", ID: "a", Properties: map[string]any{"d": "x"}},
		Action:  Action{Name: "read"}, Resource: Resource{Type: "doc", ID: "1"},
		Context: map[string]any{"mfa": true, "n": 1.5},
	}
	want, err := PolicyRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	memo := memoFrom(withBatchMemo(context.Background()))
	for range 3 {
		got, err := policyRequest(req, memo)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v %v", got, err)
		}
		got.Attributes["context.mfa"] = "changed"
	}
	if len(memo.attrs) != 2 {
		t.Fatalf("converted maps %d", len(memo.attrs))
	}
}
