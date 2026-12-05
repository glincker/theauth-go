package captcha

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Endpoint names of the guarded routes.
const (
	SignUp        = "sign-up"
	SignIn        = "sign-in"
	MagicLink     = "magic-link"
	PasswordReset = "reset-password"
)

// Error codes, both sent with status 400, and the audit action of a refused check.
const (
	CodeRequired = "captcha_required"
	CodeFailed   = "captcha_failed"
	AuditFailed  = "captcha.failed"
)

// Settings is the root CaptchaConfig, field for field.
type Settings struct {
	Verifier      Verifier
	Endpoints     []string
	FailOpen      bool
	Timeout       time.Duration
	TokenHeader   string
	Hostname      string
	Actions       map[string]string
	MaxTokenBytes int
	MaxBodyBytes  int64
}

// Host is what the guard needs from the root package.
type Host interface {
	ClientIP(r *http.Request) string
	EmitFailed(ctx context.Context, endpoint string, outcome Outcome)
	WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string)
}

// Guard requires a solved captcha on the configured endpoints.
type Guard struct {
	gate Gate
	// actions holds the expected action of each guarded endpoint.
	actions map[string]string
	host    Host
}

// NewGuard validates s and fills its defaults. A nil s returns a nil guard.
func NewGuard(s *Settings, host Host) (*Guard, error) {
	if s == nil {
		return nil, nil
	}
	if s.Verifier == nil {
		return nil, errors.New("theauth: CaptchaConfig.Verifier is required")
	}
	if s.Timeout < 0 || s.MaxTokenBytes < 0 || s.MaxBodyBytes < 0 {
		return nil, errors.New("theauth: CaptchaConfig limits must not be negative")
	}
	known := []string{SignUp, SignIn, MagicLink, PasswordReset}
	endpoints := s.Endpoints
	if len(endpoints) == 0 {
		endpoints = known
	}
	for name := range s.Actions {
		if !slices.Contains(known, name) {
			return nil, fmt.Errorf("theauth: CaptchaConfig.Actions names an unknown endpoint %q", name)
		}
	}
	g := &Guard{host: host, actions: map[string]string{}, gate: Gate{
		Verifier: s.Verifier, FailOpen: s.FailOpen, Hostname: s.Hostname,
		Timeout: s.Timeout, TokenHeader: s.TokenHeader,
		MaxTokenBytes: s.MaxTokenBytes, MaxBodyBytes: s.MaxBodyBytes,
	}}
	for _, name := range endpoints {
		if !slices.Contains(known, name) {
			return nil, fmt.Errorf("theauth: CaptchaConfig.Endpoints names an unknown endpoint %q", name)
		}
		action, ok := s.Actions[name]
		if !ok {
			action = strings.ReplaceAll(name, "-", "_")
		}
		g.actions[name] = action
	}
	gate := &g.gate
	if gate.Timeout == 0 {
		gate.Timeout = DefaultTimeout
	}
	if gate.TokenHeader == "" {
		gate.TokenHeader = DefaultTokenHeader
	}
	if gate.MaxTokenBytes == 0 {
		gate.MaxTokenBytes = DefaultMaxTokenBytes
	}
	if gate.MaxBodyBytes == 0 {
		gate.MaxBodyBytes = DefaultMaxBodyBytes
	}
	return g, nil
}

// Require guards the route named endpoint; it passes everything through when g is nil or the
// endpoint is not configured.
func (g *Guard) Require(endpoint string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if g == nil {
			return next
		}
		action, guarded := g.actions[endpoint]
		if !guarded {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			outcome, err := g.gate.Check(r, Input{RemoteIP: g.host.ClientIP(r), Action: action})
			switch outcome {
			case Passed:
			case Bypassed:
				slog.Error("theauth: captcha check unavailable, failing open", "endpoint", endpoint, "err", err.Error())
			default:
				if outcome == Unavailable {
					slog.Warn("theauth: captcha check unavailable, refusing", "endpoint", endpoint, "err", err.Error())
				}
				g.host.EmitFailed(r.Context(), endpoint, outcome)
				if outcome == Missing {
					g.host.WriteError(w, r, http.StatusBadRequest, CodeRequired, "captcha token required")
					return
				}
				g.host.WriteError(w, r, http.StatusBadRequest, CodeFailed, "captcha verification failed")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
