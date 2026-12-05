package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestTokenRequestIsTraced(t *testing.T) {
	var out bytes.Buffer
	if err := run(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "span: theauth.oauth.token") {
		t.Fatalf("no token span:\n%s", out.String())
	}
}
