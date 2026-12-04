package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
)

// dxExports counts the export audit events once a sentinel queued after them is stored.
func dxExports(t *testing.T, f snFixture) int {
	t.Helper()
	ctx := context.Background()
	action := "test.sentinel_" + newULIDForTest().String()
	f.a.EmitAudit(ctx, action, theauth.TargetRef{}, nil)
	deadline := time.Now().Add(3 * time.Second)
	for {
		evs, _, err := f.a.QueryAudit(ctx, theauth.AuditQuery{Action: action})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("audit sentinel never stored")
		}
		time.Sleep(5 * time.Millisecond)
	}
	evs, _, err := f.a.QueryAudit(ctx, theauth.AuditQuery{Action: theauth.AuditDataExported})
	if err != nil {
		t.Fatal(err)
	}
	return len(evs)
}

func TestDataExportRefusesCrossSite(t *testing.T) {
	f := newSNFixture(t, func(c *theauth.Config, _ *snSink) {
		c.SigninNotices = nil
		c.TrustedOrigins = []string{"https://panel.example.com"}
		c.DataExport = &theauth.DataExportConfig{RateLimitPerUser: 6}
	})
	_, _, c := ecSession(t, f, f.user)
	// An empty Origin overrides the fixture default, which reads the same as no header.
	hdr := func(site, origin, referer string) map[string]string {
		return map[string]string{"Sec-Fetch-Site": site, "Origin": origin, "Referer": referer}
	}
	refused := map[string]map[string]string{
		"cross-site":                   hdr("cross-site", "", ""),
		"same-site":                    hdr("same-site", "", ""),
		"cross-site, trusted origin":   hdr("cross-site", "http://localhost", ""),
		"unknown value":                hdr("bogus", "", ""),
		"foreign origin":               hdr("", "https://evil.example", ""),
		"null origin":                  hdr("", "null", ""),
		"foreign referer":              hdr("", "", "https://evil.example/page"),
		"foreign origin, good referer": hdr("", "https://evil.example", "http://localhost/x"),
	}
	for name, h := range refused {
		r := f.do(t, http.MethodGet, dxPath, "", h, c)
		if r.status != http.StatusForbidden || r.header.Get("Content-Disposition") != "" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
			continue
		}
		ecCode(t, r, http.StatusForbidden, "csrf_origin_rejected")
	}
	if n := dxExports(t, f); n != 0 {
		t.Errorf("refused requests audited %d exports", n)
	}
	// Exactly the budget: the refusals above spent none of it.
	allowed := map[string]map[string]string{
		"same-origin":     hdr("same-origin", "", ""),
		"typed url":       hdr("none", "", ""),
		"base origin":     hdr("", "http://localhost", ""),
		"trusted origin":  hdr("", "https://panel.example.com", ""),
		"trusted referer": hdr("", "", "https://panel.example.com/account"),
		"no browser":      hdr("", "", ""),
	}
	for name, h := range allowed {
		if r := f.do(t, http.MethodGet, dxPath, "", h, c); r.status != http.StatusOK {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
}

func TestDataExportFailureNeitherAuditsNorSpends(t *testing.T) {
	var mode string
	f := newDXFixture(t, theauth.DataExportConfig{
		RateLimitPerUser: 1,
		Extra: func(context.Context, theauth.ULID) (map[string]any, error) {
			switch mode {
			case "error":
				return nil, errDX
			case "unencodable":
				return map[string]any{"bad": make(chan int)}, nil
			}
			return nil, nil
		},
	})
	_, _, c := ecSession(t, f, f.user)
	for _, mode = range []string{"error", "unencodable", "unencodable"} {
		r := f.do(t, http.MethodGet, dxPath, "", nil, c)
		if r.status != http.StatusInternalServerError || r.header.Get("Content-Disposition") != "" {
			t.Fatalf("%s: %d %s", mode, r.status, r.body)
		}
	}
	if n := dxExports(t, f); n != 0 {
		t.Fatalf("failed exports audited %d times", n)
	}
	mode = ""
	if r := f.do(t, http.MethodGet, dxPath, "", nil, c); r.status != http.StatusOK {
		t.Fatalf("budget spent by failures: %d %s", r.status, r.body)
	}
	r := f.do(t, http.MethodGet, dxPath, "", nil, c)
	if r.status != http.StatusTooManyRequests || r.header.Get("Retry-After") == "" || r.header.Get("Content-Disposition") != "" {
		t.Fatalf("over budget: %d %s", r.status, r.body)
	}
	if n := dxExports(t, f); n != 1 {
		t.Fatalf("audited %d exports, want 1", n)
	}
	// The Go method audits its own successes only.
	mode = "error"
	if _, err := f.a.ExportUserData(context.Background(), f.user.ID); !errors.Is(err, errDX) {
		t.Fatalf("ExportUserData: %v", err)
	}
	mode = ""
	if _, err := f.a.ExportUserData(context.Background(), f.user.ID); err != nil {
		t.Fatal(err)
	}
	if n := dxExports(t, f); n != 2 {
		t.Fatalf("audited %d exports, want 2", n)
	}
}

func dxAudit(t *testing.T, f snFixture) theauth.DataExportAuditLog {
	t.Helper()
	exp, err := f.a.ExportUserData(context.Background(), f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(exp.Sections[theauth.DataExportSectionAuditLogs])
	if err != nil {
		t.Fatal(err)
	}
	var log theauth.DataExportAuditLog
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	return log
}

func TestDataExportAuditRedaction(t *testing.T) {
	f := newDXFixture(t, theauth.DataExportConfig{Sections: []string{theauth.DataExportSectionAuditLogs}})
	self := f.user.ID
	ev := func(action, targetType, targetID, actorID string) theauth.AuditEvent {
		return theauth.AuditEvent{
			ID: newULIDForTest(), ActorUserID: &self, ActorID: actorID, Action: action, TargetType: targetType,
			TargetID: targetID, IP: "192.0.2.55", UserAgent: "ua-" + action, CreatedAt: time.Now(),
		}
	}
	if err := f.store.InsertAuditEvents(context.Background(), []theauth.AuditEvent{
		ev("test.resource", "resource", "doc-of-someone-else", ""),
		ev("test.tool", "tool", "mail:boss@example.test", ""),
		ev("test.agent", "session", "s1", "agent_9"),
		ev("test.self", "session", "s2", self.String()),
	}); err != nil {
		t.Fatal(err)
	}
	seen := map[string]theauth.DataExportAuditEvent{}
	for _, e := range dxAudit(t, f).Events {
		seen[e.Action] = e
	}
	for _, action := range []string{"test.resource", "test.tool"} {
		if e := seen[action]; e.TargetType == "" || e.TargetID != "" {
			t.Errorf("%s = %+v", action, e)
		}
	}
	if e := seen["test.agent"]; e.ActorUserID != self.String() || e.IPPrefix != "" || e.UserAgent != "" {
		t.Errorf("agent performed = %+v", e)
	}
	for _, action := range []string{"test.self", "test.resource"} {
		if e := seen[action]; e.IPPrefix != "192.0.2.0/24" || e.UserAgent != "ua-"+action {
			t.Errorf("%s = %+v", action, e)
		}
	}
}

func TestDataExportAuditRecordedOrder(t *testing.T) {
	f := newDXFixture(t, theauth.DataExportConfig{Sections: []string{theauth.DataExportSectionAuditLogs}, AuditLimit: 3})
	base := time.Now().Add(-time.Hour)
	var evs []theauth.AuditEvent
	// Recorded later but dated earlier, as with backfilled events or skewed replicas.
	for i := range 5 {
		evs = append(evs, theauth.AuditEvent{
			ID: newULIDForTest(), Action: "test.r" + string(rune('0'+i)), TargetType: "user", TargetID: f.user.ID.String(),
			CreatedAt: base.Add(-time.Duration(i) * time.Minute),
		})
	}
	if err := f.store.InsertAuditEvents(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
	log := dxAudit(t, f)
	var got []string
	for _, e := range log.Events {
		got = append(got, e.Action)
	}
	if want := []string{"test.r4", "test.r3", "test.r2"}; !slices.Equal(got, want) || !log.Truncated {
		t.Fatalf("events = %v truncated %v, want %v", got, log.Truncated, want)
	}
}
