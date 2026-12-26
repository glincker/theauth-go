package mqttauth

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMosquittoUsernameMustMatchDevice(t *testing.T) {
	f := newFixture(t, nil)
	tok := f.jwt("spiffe://example.org/dev1", "mqtt", f.clock.Now().Add(time.Hour))
	code, _ := f.post("/mosquitto/user", map[string]any{"username": "dev1", "password": tok, "clientid": "dev1"}, nil)
	if code != 200 {
		t.Fatalf("matching username: %d", code)
	}
	code, _ = f.post("/mosquitto/user", map[string]any{"username": "dev2", "password": tok, "clientid": "dev1"}, nil)
	if code != 403 {
		t.Fatalf("other username: %d", code)
	}
}

func TestClientIDSuffixDoesNotClaimAnotherDevice(t *testing.T) {
	f := newFixture(t, nil)
	if err := f.store.PutDevice(context.Background(), Device{ID: "dev1-a", Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	for clientID, want := range map[string]int{"dev1-b": 200, "dev1-a": 403, "dev1-a-x": 403} {
		code, _ := f.post("/mosquitto/user", map[string]any{"username": "dev1", "password": "tok-1", "clientid": clientID}, nil)
		if code != want {
			t.Fatalf("clientid %s: got %d want %d", clientID, code, want)
		}
	}
}

func TestACLUsernameFallbackKeepsClientIDBinding(t *testing.T) {
	f := newFixture(t, nil)
	if err := f.store.PutDevice(context.Background(), Device{ID: "dev1-a", Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	acl := func(f *fixture, clientID string) int {
		code, _ := f.post("/mosquitto/acl", map[string]any{"username": "dev1", "clientid": clientID, "topic": "devices/dev1/telemetry/t", "acc": 2}, nil)
		return code
	}
	if c := acl(f, "dev1-b"); c != 200 {
		t.Fatalf("free suffix: %d", c)
	}
	if c := acl(f, "dev1-a"); c != 403 {
		t.Fatalf("another device's id: %d", c)
	}
	open := newFixture(t, func(c *Config) { c.AllowAnyClientID = true })
	if c := acl(open, "random-7"); c != 200 {
		t.Fatalf("mosquitto with AllowAnyClientID: %d", c)
	}
	code, body := open.post("/authz", map[string]any{"username": "dev1", "clientid": "dev1", "topic": "devices/dev1/telemetry/t", "action": "publish"}, nil)
	if code == 200 && strings.Contains(fmt.Sprint(body), "allow") {
		t.Fatalf("authz username fallback with AllowAnyClientID: %d %v", code, body)
	}
}
