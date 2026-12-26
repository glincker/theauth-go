package otp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/kv"
	"github.com/glincker/theauth-go/v2/otp"
)

type captureSender struct{ code string }

func (c *captureSender) Send(_ context.Context, m otp.Message) error { c.code = m.Code; return nil }

func TestWrongGuessBudgetSurvivesNewCodes(t *testing.T) {
	now := time.Now()
	sender := &captureSender{}
	svc, err := otp.New(otp.Config{
		Cache: kv.NewMemory(kv.WithClock(func() time.Time { return now })), Sender: sender,
		Secret: make([]byte, 32), MaxAttempts: 3, MaxTotalAttempts: 4, AttemptWindow: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	guess := func() error { return svc.Verify(ctx, "login", "u@example.com", "nope") }
	for range 2 {
		now = now.Add(2 * time.Minute)
		if err := svc.Issue(ctx, "login", "u@example.com"); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := guess(); !errors.Is(err, otp.ErrInvalid) {
				t.Fatalf("guess: %v", err)
			}
		}
	}
	now = now.Add(2 * time.Minute)
	if err := svc.Issue(ctx, "login", "u@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Verify(ctx, "login", "u@example.com", sender.code); !errors.Is(err, otp.ErrLocked) {
		t.Fatalf("over budget: %v", err)
	}
	now = now.Add(2 * time.Hour)
	if err := svc.Issue(ctx, "login", "u@example.com"); err != nil {
		t.Fatalf("after the window: %v", err)
	}
	if err := svc.Verify(ctx, "login", "u@example.com", sender.code); err != nil {
		t.Fatalf("verify after the window: %v", err)
	}
}

func TestVerifyWithoutPendingCodeKeepsLongBudget(t *testing.T) {
	now := time.Now()
	sender := &captureSender{}
	svc, err := otp.New(otp.Config{
		Cache: kv.NewMemory(kv.WithClock(func() time.Time { return now })), Sender: sender,
		Secret: make([]byte, 32), MaxAttempts: 3, MaxTotalAttempts: 4, LockoutDuration: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for range 10 {
		now = now.Add(2 * time.Minute)
		if err := svc.Verify(ctx, "login", "u@example.com", "nope"); !errors.Is(err, otp.ErrInvalid) {
			t.Fatalf("no pending code: %v", err)
		}
	}
	if err := svc.Issue(ctx, "login", "u@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Verify(ctx, "login", "u@example.com", sender.code); err != nil {
		t.Fatalf("verify: %v", err)
	}
}
