package theauth

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/internal/captcha"
	"github.com/glincker/theauth-go/v2/internal/doctor"
)

// Endpoint names for CaptchaConfig.Endpoints.
const (
	// CaptchaSignUp is POST {PathPrefix}/email-password/signup.
	CaptchaSignUp = "sign-up"
	// CaptchaSignIn is POST {PathPrefix}/email-password/signin.
	CaptchaSignIn = "sign-in"
	// CaptchaMagicLink is POST {PathPrefix}/magic-link.
	CaptchaMagicLink = "magic-link"
	// CaptchaPasswordReset is POST {PathPrefix}/email-password/forgot, the reset request.
	CaptchaPasswordReset = "reset-password"
)

// Captcha wire names and the defaults of CaptchaConfig.
const (
	CaptchaBodyField            = captcha.BodyField
	DefaultCaptchaTokenHeader   = captcha.DefaultTokenHeader
	DefaultCaptchaTimeout       = captcha.DefaultTimeout
	DefaultCaptchaMaxTokenBytes = captcha.DefaultMaxTokenBytes
	DefaultCaptchaMaxBodyBytes  = captcha.DefaultMaxBodyBytes
	DefaultRecaptchaMinScore    = captcha.DefaultRecaptchaMinScore
)

// Captcha error codes, both sent with status 400.
const (
	CodeCaptchaRequired = "captcha_required"
	CodeCaptchaFailed   = "captcha_failed"
)

// AuditCaptchaFailed is the audit action of a refused captcha check.
const AuditCaptchaFailed = "captcha.failed"

// DoctorCaptchaFailOpen reports Config.Captcha with FailOpen set.
const DoctorCaptchaFailOpen = doctor.DoctorCaptchaFailOpen

// DoctorCaptchaNoHostname reports Config.Captcha without CaptchaConfig.Hostname.
const DoctorCaptchaNoHostname = doctor.DoctorCaptchaNoHostname

// ErrCaptchaUnavailable is what a CaptchaVerifier wraps when the check could not be made. Only
// such errors, and running past CaptchaConfig.Timeout, are let through by FailOpen.
var ErrCaptchaUnavailable = captcha.ErrUnavailable

// CaptchaInput is one token to verify.
type CaptchaInput = captcha.Input

// CaptchaVerifier checks a token. Nil accepts it. An error wrapping ErrCaptchaUnavailable means the
// check could not be made; any other error rejects the token. It must honor the context.
type CaptchaVerifier = captcha.Verifier

// CaptchaConfig requires a solved captcha on selected public endpoints. Only Verifier is required.
// The token is read from TokenHeader, or from the "captchaToken" member of a JSON body.
type CaptchaConfig struct {
	// Verifier checks tokens, see NewTurnstileVerifier, NewHCaptchaVerifier and
	// NewRecaptchaVerifier.
	Verifier CaptchaVerifier
	// Endpoints names the guarded routes (default all of CaptchaSignUp, CaptchaSignIn,
	// CaptchaMagicLink and CaptchaPasswordReset).
	Endpoints []string
	// FailOpen lets a request with a token through when the check cannot be made, logging each one
	// at error level. The default refuses it. A missing or rejected token, and a provider answering
	// 429, are always refused.
	FailOpen bool
	// Timeout bounds one verification (default DefaultCaptchaTimeout).
	Timeout time.Duration
	// TokenHeader carries the token (default DefaultCaptchaTokenHeader).
	TokenHeader string
	// Hostname, when set, is the hostname the challenge must have been solved on.
	Hostname string
	// Actions overrides the expected action per endpoint name. The default is the endpoint name
	// with "_" for "-", for example "sign_in". An empty value skips the check for that endpoint.
	Actions map[string]string
	// MaxTokenBytes caps a token (default DefaultCaptchaMaxTokenBytes).
	MaxTokenBytes int
	// MaxBodyBytes caps the body buffered to find the token (default DefaultCaptchaMaxBodyBytes).
	// The guarded handlers read at most 16 KiB.
	MaxBodyBytes int64
}

// NewTurnstileVerifier verifies Cloudflare Turnstile tokens. A nil client uses the default
// transport.
func NewTurnstileVerifier(secret string, client *http.Client) (CaptchaVerifier, error) {
	return captcha.NewTurnstile(secret, client)
}

// NewHCaptchaVerifier verifies hCaptcha tokens. A nil client uses the default transport.
func NewHCaptchaVerifier(secret string, client *http.Client) (CaptchaVerifier, error) {
	return captcha.NewHCaptcha(secret, client)
}

// NewRecaptchaVerifier verifies reCAPTCHA v3 tokens scoring at least minScore (zero means
// DefaultRecaptchaMinScore). A nil client uses the default transport.
func NewRecaptchaVerifier(secret string, minScore float64, client *http.Client) (CaptchaVerifier, error) {
	return captcha.NewRecaptcha(secret, minScore, client)
}

type captchaExt struct {
	gate captcha.Gate
	// actions holds the expected action of each guarded endpoint.
	actions map[string]string
}

func newCaptchaExt(cfg *CaptchaConfig) (*captchaExt, error) {
	if cfg == nil {
		return nil, nil
	}
	if cfg.Verifier == nil {
		return nil, errors.New("theauth: CaptchaConfig.Verifier is required")
	}
	if cfg.Timeout < 0 || cfg.MaxTokenBytes < 0 || cfg.MaxBodyBytes < 0 {
		return nil, errors.New("theauth: CaptchaConfig limits must not be negative")
	}
	known := []string{CaptchaSignUp, CaptchaSignIn, CaptchaMagicLink, CaptchaPasswordReset}
	endpoints := cfg.Endpoints
	if len(endpoints) == 0 {
		endpoints = known
	}
	for name := range cfg.Actions {
		if !slices.Contains(known, name) {
			return nil, fmt.Errorf("theauth: CaptchaConfig.Actions names an unknown endpoint %q", name)
		}
	}
	ext := &captchaExt{actions: map[string]string{}, gate: captcha.Gate{
		Verifier: cfg.Verifier, FailOpen: cfg.FailOpen, Hostname: cfg.Hostname,
		Timeout: cfg.Timeout, TokenHeader: cfg.TokenHeader,
		MaxTokenBytes: cfg.MaxTokenBytes, MaxBodyBytes: cfg.MaxBodyBytes,
	}}
	for _, name := range endpoints {
		if !slices.Contains(known, name) {
			return nil, fmt.Errorf("theauth: CaptchaConfig.Endpoints names an unknown endpoint %q", name)
		}
		action, ok := cfg.Actions[name]
		if !ok {
			action = strings.ReplaceAll(name, "-", "_")
		}
		ext.actions[name] = action
	}
	g := &ext.gate
	if g.Timeout == 0 {
		g.Timeout = DefaultCaptchaTimeout
	}
	if g.TokenHeader == "" {
		g.TokenHeader = DefaultCaptchaTokenHeader
	}
	if g.MaxTokenBytes == 0 {
		g.MaxTokenBytes = DefaultCaptchaMaxTokenBytes
	}
	if g.MaxBodyBytes == 0 {
		g.MaxBodyBytes = DefaultCaptchaMaxBodyBytes
	}
	return ext, nil
}

// requireCaptcha guards the route named endpoint; it passes everything through when the feature is
// off or the endpoint is not configured.
func (a *TheAuth) requireCaptcha(endpoint string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if a.captcha == nil {
			return next
		}
		action, guarded := a.captcha.actions[endpoint]
		if !guarded {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			outcome, err := a.captcha.gate.Check(r, CaptchaInput{RemoteIP: a.clientIPOf(r), Action: action})
			switch outcome {
			case captcha.Passed:
			case captcha.Bypassed:
				slog.Error("theauth: captcha check unavailable, failing open", "endpoint", endpoint, "err", err.Error())
			default:
				if outcome == captcha.Unavailable {
					slog.Warn("theauth: captcha check unavailable, refusing", "endpoint", endpoint, "err", err.Error())
				}
				a.EmitAudit(r.Context(), AuditCaptchaFailed, TargetRef{Type: "endpoint", ID: endpoint},
					map[string]any{"endpoint": endpoint, "reason": string(outcome)})
				if outcome == captcha.Missing {
					a.jsonError(w, r, http.StatusBadRequest, CodeCaptchaRequired, "captcha token required")
					return
				}
				a.jsonError(w, r, http.StatusBadRequest, CodeCaptchaFailed, "captcha verification failed")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
