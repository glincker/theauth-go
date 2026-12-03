package authzen

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Defaults for the zero values of Config.
const (
	DefaultMaxBodyBytes   = 256 << 10
	DefaultMaxEvaluations = 100
	DefaultMaxJSONDepth   = 32
	DefaultMaxMembers     = 64
	DefaultMetadataMaxAge = time.Hour
)

const headerRequestID = "X-Request-ID"

// Authentication outcomes. An AuthenticateFunc or AuthorizeFunc wraps these to
// pick the status code; every failure refuses the request.
var (
	// ErrUnauthenticated answers 401. It is also what any unrecognized
	// authentication error means.
	ErrUnauthenticated = errors.New("authzen: caller not authenticated")
	// ErrForbidden answers 403.
	ErrForbidden = errors.New("authzen: caller not allowed")
	// ErrUnavailable answers 500: the check itself could not be made.
	ErrUnavailable = errors.New("authzen: caller check unavailable")
)

// Caller is the authenticated client of the decision point (the PEP).
type Caller struct {
	// ID identifies the caller. It must not be empty.
	ID string
	// Kind says how it authenticated, for example CallerAPIToken.
	Kind string
	// ClientID is the OAuth client id or API token id, when there is one.
	ClientID string
	// Scopes are the scopes or abilities the credential carried.
	Scopes []string
}

type callerKey struct{}

// CallerFromContext returns the caller of the request being decided.
func CallerFromContext(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	return c, ok
}

// AuthenticateFunc identifies the caller of a request. It must not read the body.
type AuthenticateFunc func(r *http.Request) (Caller, error)

// AuthorizeFunc says whether caller may ask about req, typically which
// subjects it may name. Any error refuses the whole request with 403, or 500
// when it wraps ErrUnavailable.
type AuthorizeFunc func(ctx context.Context, caller Caller, req EvaluationRequest) error

// RateLimitFunc spends budget for a request holding evaluations entries and
// says whether it may proceed. retryAfter fills the Retry-After header.
type RateLimitFunc func(ctx context.Context, caller Caller, evaluations int) (allowed bool, retryAfter time.Duration)

// DecisionRecord is one evaluated entry as handed to Config.OnDecision.
type DecisionRecord struct {
	Caller  Caller
	Request EvaluationRequest
	// Response is the decision about to be released.
	Response EvaluationResponse
	// Err is the Decider failure, nil for a real decision. Never send it to a caller.
	Err error
}

// Config configures a Handler. PolicyDecisionPoint, Decider and Authenticate
// are required.
type Config struct {
	// PolicyDecisionPoint is the PDP identifier (section 9.1.1): an https URL
	// without query or fragment. Plain http is accepted for loopback hosts only.
	// Its path, if any, prefixes the endpoint paths.
	PolicyDecisionPoint string
	// Decider answers evaluations.
	Decider Decider
	// Authenticate identifies the caller. There is no anonymous mode.
	Authenticate AuthenticateFunc
	// Authorize optionally restricts what each caller may ask.
	Authorize AuthorizeFunc
	// RateLimit optionally bounds callers. It runs after authentication.
	RateLimit RateLimitFunc
	// OnDecision records each evaluated entry before it is released. An error
	// turns that entry into a failure, so nothing unrecorded is permitted.
	OnDecision func(ctx context.Context, rec DecisionRecord) error
	// MaxBodyBytes caps the request body (default DefaultMaxBodyBytes).
	MaxBodyBytes int64
	// MaxEvaluations caps the entries of one batch (default DefaultMaxEvaluations).
	MaxEvaluations int
	// MaxJSONDepth caps object and array nesting (default DefaultMaxJSONDepth).
	MaxJSONDepth int
	// MaxMembers caps the members of context and of each properties object
	// (default DefaultMaxMembers).
	MaxMembers int
	// MetadataMaxAge is the Cache-Control max-age of the metadata document
	// (default DefaultMetadataMaxAge).
	MetadataMaxAge time.Duration
}

// Handler serves the decision point. Paths are matched in full, so register it
// without stripping a prefix.
type Handler struct {
	cfg             Config
	metadata        []byte
	metadataPath    string
	evaluationPath  string
	evaluationsPath string
}

// New validates cfg and returns a Handler.
func New(cfg Config) (*Handler, error) {
	if cfg.Authenticate == nil {
		return nil, errors.New("authzen: Config.Authenticate is required")
	}
	if cfg.Decider == nil {
		return nil, errors.New("authzen: Config.Decider is required")
	}
	if cfg.MaxBodyBytes < 0 || cfg.MaxEvaluations < 0 || cfg.MaxJSONDepth < 0 || cfg.MaxMembers < 0 || cfg.MetadataMaxAge < 0 {
		return nil, errors.New("authzen: Config limits must not be negative")
	}
	base, path, err := identifier(cfg.PolicyDecisionPoint)
	if err != nil {
		return nil, err
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.MaxEvaluations == 0 {
		cfg.MaxEvaluations = DefaultMaxEvaluations
	}
	if cfg.MaxJSONDepth == 0 {
		cfg.MaxJSONDepth = DefaultMaxJSONDepth
	}
	if cfg.MaxMembers == 0 {
		cfg.MaxMembers = DefaultMaxMembers
	}
	if cfg.MetadataMaxAge == 0 {
		cfg.MetadataMaxAge = DefaultMetadataMaxAge
	}
	doc, err := json.Marshal(Metadata{
		PolicyDecisionPoint:       base,
		AccessEvaluationEndpoint:  base + PathEvaluation,
		AccessEvaluationsEndpoint: base + PathEvaluations,
	})
	if err != nil {
		return nil, fmt.Errorf("authzen: encode metadata: %w", err)
	}
	return &Handler{
		cfg: cfg, metadata: doc,
		metadataPath:    PathMetadata + path,
		evaluationPath:  path + PathEvaluation,
		evaluationsPath: path + PathEvaluations,
	}, nil
}

// identifier validates the PDP identifier and returns it without a trailing
// slash, along with its path.
func identifier(raw string) (base, path string, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return "", "", errors.New("authzen: Config.PolicyDecisionPoint must be a URL without user info, query or fragment")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		return "", "", errors.New("authzen: Config.PolicyDecisionPoint must use https")
	}
	return strings.TrimRight(raw, "/"), strings.TrimRight(u.Path, "/"), nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Paths returns the metadata, evaluation and evaluations paths to register.
func (h *Handler) Paths() []string {
	return []string{h.metadataPath, h.evaluationPath, h.evaluationsPath}
}

// ServeHTTP routes the three endpoints.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	echoRequestID(w, r)
	switch r.URL.Path {
	case h.metadataPath:
		h.serveMetadata(w, r)
	case h.evaluationPath:
		h.serveEvaluation(w, r, false)
	case h.evaluationsPath:
		h.serveEvaluation(w, r, true)
	default:
		writeError(w, http.StatusNotFound)
	}
}

// echoRequestID returns the caller's request identifier (section 10.1.3).
func echoRequestID(w http.ResponseWriter, r *http.Request) {
	if id := r.Header.Get(headerRequestID); id != "" {
		w.Header().Set(headerRequestID, id)
	}
}

func (h *Handler) serveMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age="+strconv.Itoa(int(h.cfg.MetadataMaxAge/time.Second)))
	_, _ = w.Write(h.metadata)
}

func (h *Handler) serveEvaluation(w http.ResponseWriter, r *http.Request, batchEndpoint bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed)
		return
	}
	caller, status := h.authenticate(r)
	if status != 0 {
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", "Bearer")
		}
		writeError(w, status)
		return
	}
	p, status, msg := h.read(w, r, batchEndpoint)
	if status != 0 {
		writeMessage(w, status, msg)
		return
	}
	ctx := context.WithValue(r.Context(), callerKey{}, caller)
	if status := h.admit(ctx, w, caller, p.requests); status != 0 {
		writeError(w, status)
		return
	}
	if !p.batch {
		resp, err := h.decide(ctx, caller, p.requests[0])
		if err != nil {
			writeError(w, http.StatusInternalServerError)
			return
		}
		writeJSON(w, resp)
		return
	}
	ctx = withBatchMemo(ctx)
	out := EvaluationsResponse{Evaluations: make([]EvaluationResponse, 0, len(p.requests))}
	for _, req := range p.requests {
		if ctx.Err() != nil {
			writeError(w, http.StatusInternalServerError)
			return
		}
		resp, err := h.decide(ctx, caller, req)
		if err != nil {
			// Section 7.2.1: the entry is a deny that carries its error.
			resp = EvaluationResponse{Context: map[string]any{"error": map[string]any{
				"status": http.StatusInternalServerError, "message": errorMessage(http.StatusInternalServerError),
			}}}
		}
		out.Evaluations = append(out.Evaluations, resp)
		if (p.semantic == DenyOnFirstDeny && !resp.Decision) || (p.semantic == PermitOnFirstPermit && resp.Decision) {
			break
		}
	}
	writeJSON(w, out)
}

// authenticate returns a non zero status when the caller is refused.
func (h *Handler) authenticate(r *http.Request) (Caller, int) {
	var c Caller
	err := guard(func() (err error) {
		c, err = h.cfg.Authenticate(r)
		return err
	})
	switch {
	case errors.Is(err, errPanic), errors.Is(err, ErrUnavailable):
		slog.Error("theauth authzen: authentication failed", "err", err.Error())
		return Caller{}, http.StatusInternalServerError
	case errors.Is(err, ErrForbidden):
		return Caller{}, http.StatusForbidden
	case err != nil, c.ID == "":
		return Caller{}, http.StatusUnauthorized
	}
	return c, 0
}

func (h *Handler) read(w http.ResponseWriter, r *http.Request, batchEndpoint bool) (parsed, int, string) {
	// Requiring the JSON media type also forces a CORS preflight on browsers.
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return parsed{}, http.StatusBadRequest, "Content-Type must be application/json"
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.cfg.MaxBodyBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return parsed{}, http.StatusRequestEntityTooLarge, errorMessage(http.StatusRequestEntityTooLarge)
		}
		return parsed{}, http.StatusBadRequest, "request body could not be read"
	}
	obj, err := parseObject(body, h.cfg.MaxJSONDepth)
	if err != nil {
		return parsed{}, http.StatusBadRequest, err.Error()
	}
	p, err := parseRequest(obj, batchEndpoint, limits{evaluations: h.cfg.MaxEvaluations, members: h.cfg.MaxMembers})
	if err != nil {
		return parsed{}, http.StatusBadRequest, err.Error()
	}
	return p, 0, ""
}

// admit applies the rate limit and the per caller authorization before anything
// is evaluated, so a refused batch reveals no decision.
func (h *Handler) admit(ctx context.Context, w http.ResponseWriter, c Caller, reqs []EvaluationRequest) int {
	if h.cfg.RateLimit != nil {
		var ok bool
		var retry time.Duration
		if err := guard(func() error { ok, retry = h.cfg.RateLimit(ctx, c, len(reqs)); return nil }); err != nil {
			slog.Error("theauth authzen: rate limit hook failed", "err", err.Error())
			return http.StatusInternalServerError
		}
		if !ok {
			if retry > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retry.Seconds()))))
			}
			return http.StatusTooManyRequests
		}
	}
	if h.cfg.Authorize == nil {
		return 0
	}
	for _, req := range reqs {
		err := guard(func() error { return h.cfg.Authorize(ctx, c, req) })
		switch {
		case errors.Is(err, errPanic), errors.Is(err, ErrUnavailable):
			slog.Error("theauth authzen: authorization hook failed", "err", err.Error())
			return http.StatusInternalServerError
		case err != nil:
			return http.StatusForbidden
		}
	}
	return 0
}

// decide runs the Decider and records the outcome. On error the response is a deny.
func (h *Handler) decide(ctx context.Context, c Caller, req EvaluationRequest) (EvaluationResponse, error) {
	var resp EvaluationResponse
	err := guard(func() (err error) {
		if resp, err = h.cfg.Decider.Decide(ctx, req); err != nil {
			return err
		}
		// A context that cannot be encoded would break the whole response.
		if _, err := json.Marshal(resp); err != nil {
			return fmt.Errorf("authzen: encode decision: %w", err)
		}
		return nil
	})
	if err != nil {
		slog.Error("theauth authzen: evaluation failed", "err", err.Error())
		resp = EvaluationResponse{}
	}
	if h.cfg.OnDecision != nil {
		rec := DecisionRecord{Caller: c, Request: req, Response: resp, Err: err}
		if rerr := guard(func() error { return h.cfg.OnDecision(ctx, rec) }); rerr != nil {
			slog.Error("theauth authzen: decision could not be recorded", "err", rerr.Error())
			return EvaluationResponse{}, rerr
		}
	}
	return resp, err
}

var errPanic = errors.New("authzen: hook panicked")

// guard turns a panic in host code into an error, so it denies instead of
// dropping the connection.
func guard(fn func() error) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("%w: %v", errPanic, v)
		}
	}()
	return fn()
}

func errorMessage(status int) string {
	if status == http.StatusInternalServerError {
		return "Internal Error"
	}
	return http.StatusText(status)
}

// writeError sends the status with its message string (section 10.1.2, table 2).
func writeError(w http.ResponseWriter, status int) { writeMessage(w, status, errorMessage(status)) }

func writeMessage(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, msg, status)
}

func writeJSON(w http.ResponseWriter, body any) {
	b, err := json.Marshal(body)
	if err != nil {
		writeError(w, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}
