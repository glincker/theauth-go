package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestOfflineDecisions(t *testing.T) {
	var out bytes.Buffer
	if err := run(&out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"publish mqtt:sensors:temp:42 -> allowed=true",
		"publish mqtt:actuators:fan -> allowed=false",
		"put coap:valve -> allowed=false",
		"assertion kid ",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
}
