package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestReceiptAndConsistencyProof(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"checkpoint: size=3",
		"receipt verifies: true",
		"forged receipt verifies: false",
		"newer checkpoint (size 4) extends the older: true",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
}
