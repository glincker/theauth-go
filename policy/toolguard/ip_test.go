package toolguard

import (
	"context"
	"testing"

	"github.com/glincker/theauth-go/v2/internal/audit"
	"github.com/glincker/theauth-go/v2/policy"
)

func TestAuthorizeAppliesIPDeny(t *testing.T) {
	var ps []*policy.Policy
	for _, raw := range []string{
		`{"version":"1","statements":[{"effect":"allow","actions":["*"],"resources":["*"]}]}`,
		`{"version":"1","statements":[{"effect":"deny","actions":["*"],"resources":["*"],"conditions":[{"key":"ip","op":"ip_cidr","values":["203.0.113.0/24"]}]}]}`,
	} {
		p, err := policy.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		ps = append(ps, p)
	}
	g := &Guard{Policies: func(context.Context, string) ([]*policy.Policy, error) { return ps, nil }}
	for name, tc := range map[string]struct {
		ip    string
		allow bool
	}{"blocked": {"203.0.113.9", false}, "other": {"198.51.100.1", true}, "unknown": {"", false}} {
		ctx := context.Background()
		if tc.ip != "" {
			ctx = audit.WithAuditMetadata(ctx, audit.AuditMetadata{IP: tc.ip})
		}
		err := g.Authorize(ctx, Call{AgentID: "a1", Tool: "search"})
		if (err == nil) != tc.allow {
			t.Errorf("%s: err = %v, allow = %v", name, err, tc.allow)
		}
	}
}
