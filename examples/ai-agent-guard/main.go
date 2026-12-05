// Command ai-agent-guard shows the checks between an AI agent and a side effect: a
// scoped agent token, a tool that needs human approval above a threshold, a taint rule
// against injected input, and a token vault that never hands out the refresh token.
// Everything runs in process: no network and no database.
//
//	go run ./examples/ai-agent-guard
//	PROVIDER=github go run ./examples/ai-agent-guard smoke --dry-run
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "smoke" {
		os.Exit(smoke(os.Args[2:], os.Stdout, os.Stderr))
	}
	if err := run(context.Background(), os.Stdout); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, w io.Writer) error {
	for _, d := range []struct {
		title string
		demo  func(context.Context, io.Writer) error
	}{
		{"agent token", agentToken},
		{"approval above a threshold", approval},
		{"tainted input", taint},
		{"token vault", vault},
	} {
		if _, err := fmt.Fprintf(w, "== %s\n", d.title); err != nil {
			return err
		}
		if err := d.demo(ctx, w); err != nil {
			return fmt.Errorf("%s: %w", d.title, err)
		}
	}
	return nil
}
