package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestTokenRequestIsCounted(t *testing.T) {
	var out bytes.Buffer
	if err := run(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "theauth_oauth_token_requests_total{") {
		t.Fatalf("no token counter:\n%s", out.String())
	}
}
