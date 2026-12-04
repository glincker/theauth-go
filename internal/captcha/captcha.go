// Package captcha checks bot challenge tokens: it reads the token from a request, asks a verifier
// and classifies the outcome. The built in verifiers call the provider's siteverify endpoint.
package captcha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// BodyField is the JSON body member that may carry the token.
const BodyField = "captchaToken"

// Defaults for the zero values of Gate and for a Verify call without a deadline.
const (
	DefaultTimeout       = 5 * time.Second
	DefaultTokenHeader   = "X-Captcha-Token"
	DefaultMaxTokenBytes = 8 << 10
	DefaultMaxBodyBytes  = 16 << 10
)

// ErrUnavailable marks a check that could not be made, as opposed to a rejected token.
var ErrUnavailable = errors.New("theauth: captcha verification unavailable")

// Input is one token to verify.
type Input struct {
	Token    string
	RemoteIP string
	// Action the token must have been issued for; empty skips the check.
	Action string
	// Hostname the challenge must have been solved on; empty skips the check.
	Hostname string
}

// Verifier decides whether a token is good. Nil accepts it. An error wrapping ErrUnavailable means
// the check could not be made; any other error rejects the token. It must honor ctx.
type Verifier interface {
	Verify(ctx context.Context, in Input) error
}

// Outcome says what happened to a request.
type Outcome string

// The outcomes. Passed and Bypassed let the request through.
const (
	Passed      Outcome = "passed"
	Bypassed    Outcome = "bypassed"
	Missing     Outcome = "missing"
	Rejected    Outcome = "rejected"
	Unavailable Outcome = "unavailable"
)

// Gate checks requests. All fields must be set.
type Gate struct {
	Verifier      Verifier
	FailOpen      bool
	Timeout       time.Duration
	TokenHeader   string
	Hostname      string
	MaxTokenBytes int
	MaxBodyBytes  int64
}

// Check verifies the token of r. in carries everything but the token. The error explains a
// Rejected, Unavailable or Bypassed outcome and never holds the token.
func (g *Gate) Check(r *http.Request, in Input) (Outcome, error) {
	in.Token = g.token(r)
	if in.Token == "" {
		return Missing, nil
	}
	if len(in.Token) > g.MaxTokenBytes {
		// Refused here so an oversize token can never provoke a provider failure.
		return Rejected, errors.New("token too long")
	}
	in.Hostname = g.Hostname
	ctx, cancel := context.WithTimeout(r.Context(), g.Timeout)
	defer cancel()
	err := g.Verifier.Verify(ctx, in)
	if err == nil {
		return Passed, nil
	}
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded) && errors.Is(err, context.DeadlineExceeded)
	safe := errors.New(strings.ReplaceAll(err.Error(), in.Token, "[token]"))
	switch {
	case !timedOut && !errors.Is(err, ErrUnavailable):
		return Rejected, safe
	case g.FailOpen && r.Context().Err() == nil:
		return Bypassed, safe
	}
	return Unavailable, safe
}

// token prefers the header, and otherwise peeks the JSON body, leaving it readable.
func (g *Gate) token(r *http.Request) string {
	if t := r.Header.Get(g.TokenHeader); t != "" {
		return t
	}
	if r.Body == nil {
		return ""
	}
	buf, err := io.ReadAll(io.LimitReader(r.Body, g.MaxBodyBytes+1))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(buf), r.Body), r.Body}
	if err != nil || int64(len(buf)) > g.MaxBodyBytes {
		return ""
	}
	var body struct {
		Token string `json:"captchaToken"`
	}
	// Decodes the first JSON value only, as the route handlers do.
	if err := json.NewDecoder(bytes.NewReader(buf)).Decode(&body); err != nil {
		return ""
	}
	return body.Token
}

func unavailable(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrUnavailable}, args...)...)
}
