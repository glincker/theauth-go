package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, want := range []string{
		"deploy while the owner may deploy: 204",
		"deploy after the owner lost the ability: 403",
		"refunded 20.00",
		"needs approval: large-refund",
		"refunded 500.00",
		"second use refused: true",
		"injected address needs approval: true",
		"sent to me@example.com",
		"deny rule refuses it: true",
		"delegated agent got a token: true",
		"other agent refused: true",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "stub-access-token") || strings.Contains(out.String(), "stub-refresh-token") {
		t.Errorf("a token value reached the output:\n%s", out.String())
	}
}

func TestSmokeDryRunMasksValuesAndSendsNothing(t *testing.T) {
	t.Setenv("PROVIDER", "github")
	t.Setenv("CLIENT_ID", "id-value")
	t.Setenv("CLIENT_SECRET", "secret-value")
	t.Setenv("REFRESH_TOKEN", "refresh-value")
	var out, errOut bytes.Buffer
	if code := smoke([]string{"--dry-run"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "nothing is sent") {
		t.Fatalf("output: %s", out.String())
	}
	for _, secret := range []string{"id-value", "secret-value", "refresh-value"} {
		if strings.Contains(out.String()+errOut.String(), secret) {
			t.Errorf("%q was printed", secret)
		}
	}
	t.Setenv("PROVIDER", "nope")
	if code := smoke(nil, &out, &errOut); code != 1 {
		t.Fatalf("unknown provider exit = %d", code)
	}
}
