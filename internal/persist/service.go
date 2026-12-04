package persist

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
)

// Errors returned by Refresh. Root maps them to stable codes.
var (
	ErrInvalid     = errors.New("theauth: remember token invalid")
	ErrExpired     = errors.New("theauth: remember token expired")
	ErrReused      = errors.New("theauth: remember token reused")
	ErrDenied      = errors.New("theauth: refresh denied")
	ErrUnavailable = errors.New("theauth: refresh temporarily unavailable")
)

// Revocation reasons recorded on a family.
const (
	ReasonLogout         = "logout"
	ReasonRevoked        = "revoked"
	ReasonReuse          = "reuse"
	ReasonSessionRevoked = "session_revoked"
	ReasonUserDeleted    = "user_deleted"
	ReasonAccount        = "account_disabled"
	ReasonPolicy         = "policy"
	ReasonPassword       = "password_changed"
	ReasonMFAReset       = "mfa_reset"
	ReasonReplaced       = "replaced"
	ReasonReported       = "reported_not_me"
)

// Decision is the result of the consumer veto hook.
type Decision int

const (
	Allow Decision = iota
	Deny
	Revoke
)

// Limits returns the idle timeout and absolute lifetime for a user. Values only shorten.
type Limits func(ctx context.Context, userID models.ULID, method string) (idle, absolute time.Duration)

// Config wires the service.
type Config struct {
	Secret     []byte
	Previous   [][]byte
	Idle       time.Duration
	Absolute   time.Duration
	Grace      time.Duration
	SessionTTL time.Duration
	// SessionIdle mirrors the session idle timeout so a no-op refresh never keeps an idle session.
	SessionIdle time.Duration
	Limits      Limits
	// Account classifies the account gate: revoke reports a permanent refusal, err a transient one.
	Account func(ctx context.Context, userID models.ULID) (revoke bool, err error)
	// Cap applies the concurrent session cap before a rotation mints a session. deny reports a
	// refusal (reject mode); any other error is transient.
	Cap     func(ctx context.Context, userID, replacing models.ULID) (deny bool, err error)
	Check   func(ctx context.Context, user *models.User, fam models.SessionFamily) (Decision, error)
	OnReuse func(ctx context.Context, fam models.SessionFamily)
	Audit   func(ctx context.Context, action string, fam models.SessionFamily, md map[string]any)
}

type limits struct{ idle, absolute time.Duration }

// Service runs persistent sessions.
type Service struct {
	store    Store
	sessions Sessions
	cfg      Config
	lim      atomic.Pointer[limits]
	now      func() time.Time
	used     usedGate
}

// New builds a Service. cfg.Secret must be set.
func New(store Store, sessions Sessions, cfg Config) *Service {
	s := &Service{store: store, sessions: sessions, cfg: cfg, now: time.Now}
	s.lim.Store(&limits{idle: cfg.Idle, absolute: cfg.Absolute})
	return s
}

// SetClock replaces the clock, for tests.
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// SetLimits changes the default idle timeout and absolute lifetime at runtime.
func (s *Service) SetLimits(idle, absolute time.Duration) {
	s.lim.Store(&limits{idle: idle, absolute: absolute})
}

// Limits returns the current default idle timeout and absolute lifetime.
func (s *Service) Limits() (time.Duration, time.Duration) {
	l := s.lim.Load()
	return l.idle, l.absolute
}

// clock truncates to whole seconds so every instance and every storage precision computes the
// same cookie expiry from the stored rotation time.
func (s *Service) clock() time.Time { return s.now().UTC().Truncate(time.Second) }

func (s *Service) limitsFor(ctx context.Context, userID models.ULID, method string) (time.Duration, time.Duration) {
	idle, abs := s.Limits()
	if s.cfg.Limits != nil {
		hi, ha := s.cfg.Limits(ctx, userID, method)
		if hi > 0 && hi < idle {
			idle = hi
		}
		if ha > 0 && ha < abs {
			abs = ha
		}
	}
	return idle, abs
}

// Create starts a family for a freshly issued full session and returns the remember token.
func (s *Service) Create(ctx context.Context, sess models.Session, method string) (string, models.SessionFamily, error) {
	now := s.clock()
	signedIn := sess.CreatedAt.UTC().Truncate(time.Second)
	if signedIn.IsZero() || signedIn.After(now) {
		signedIn = now
	}
	idle, abs := s.limitsFor(ctx, sess.UserID, method)
	verifier, err := randomVerifier()
	if err != nil {
		return "", models.SessionFamily{}, err
	}
	authTime := sess.AuthTime
	if authTime.IsZero() {
		authTime = signedIn
	}
	fam := models.SessionFamily{
		ID: ulid.New(), UserID: sess.UserID, SessionID: sess.ID,
		Generation: 0, ParentGeneration: -1, RerotatedFrom: -1,
		VerifierHash: hashVerifier(verifier), Method: method,
		AuthMethods: append([]string(nil), sess.AuthMethods...), AuthTime: authTime,
		UserAgent: sess.UserAgent, IP: sess.IP,
		CreatedAt: signedIn, RotatedAt: now, LastUsedAt: now,
		IdleTimeout: idle, ExpiresAt: signedIn.Add(abs),
	}
	if err := s.store.CreateSessionFamily(ctx, fam); err != nil {
		return "", models.SessionFamily{}, fmt.Errorf("theauth: create session family: %w", err)
	}
	s.audit(ctx, "session.family_created", fam, map[string]any{"method": method})
	return formatToken(fam.ID, verifier), fam, nil
}

// RememberExpiry is when the remember cookie for fam should expire.
func RememberExpiry(fam models.SessionFamily) time.Time {
	t := fam.RotatedAt.Add(fam.IdleTimeout)
	if fam.ExpiresAt.Before(t) {
		return fam.ExpiresAt
	}
	return t
}

func (s *Service) sessionExpiry(fam models.SessionFamily) time.Time {
	t := fam.RotatedAt.Add(s.cfg.SessionTTL)
	if fam.ExpiresAt.Before(t) {
		return fam.ExpiresAt
	}
	return t
}

func (s *Service) idleDead(sess *models.Session, now time.Time) bool {
	if s.cfg.SessionIdle <= 0 {
		return false
	}
	last := sess.LastSeenAt
	if last.IsZero() {
		last = sess.CreatedAt
	}
	return now.Sub(last) >= s.cfg.SessionIdle
}

func lastActivity(f models.SessionFamily) time.Time {
	t := f.LastUsedAt
	if f.RotatedAt.After(t) {
		t = f.RotatedAt
	}
	if f.UsedAt != nil && f.UsedAt.After(t) {
		t = *f.UsedAt
	}
	return t
}

func (s *Service) audit(ctx context.Context, action string, fam models.SessionFamily, md map[string]any) {
	if s.cfg.Audit != nil {
		s.cfg.Audit(ctx, action, fam, md)
	}
}

// usedGate remembers which sessions this process already reported as used, so the write happens
// once per session per process.
type usedGate struct {
	mu   sync.Mutex
	seen map[models.ULID]struct{}
}

const usedGateMax = 1 << 16

func (g *usedGate) first(id models.ULID) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.seen == nil || len(g.seen) >= usedGateMax {
		g.seen = make(map[models.ULID]struct{})
	}
	if _, ok := g.seen[id]; ok {
		return false
	}
	g.seen[id] = struct{}{}
	return true
}

func (g *usedGate) forget(id models.ULID) {
	g.mu.Lock()
	delete(g.seen, id)
	g.mu.Unlock()
}

// SessionUsed records that a session authenticated a request. Only sessions minted by a refresh
// can be a family's successor, so others are skipped without a write.
func (s *Service) SessionUsed(ctx context.Context, sess *models.Session) {
	if sess == nil || sess.ExpiresAt.Sub(sess.CreatedAt) <= s.cfg.SessionTTL+time.Second {
		return
	}
	if !s.used.first(sess.ID) {
		return
	}
	if err := s.store.MarkSessionFamilyUsed(ctx, sess.ID, s.clock()); err != nil {
		// Forget the session so the next request retries; a missed mark weakens reuse detection.
		s.used.forget(sess.ID)
		slog.Warn("theauth: mark session family used failed", "session_id", sess.ID.String(), "err", err.Error())
	}
}

func (s *Service) newSessionRow(fam models.SessionFamily, id models.ULID, token string) models.Session {
	return models.Session{
		ID: id, UserID: fam.UserID, TokenHash: crypto.HashToken(token),
		UserAgent: fam.UserAgent, IP: fam.IP,
		CreatedAt: fam.CreatedAt, LastSeenAt: fam.RotatedAt, ExpiresAt: s.sessionExpiry(fam),
		AuthMethods: append([]string(nil), fam.AuthMethods...), AuthTime: fam.AuthTime,
		AuthLevel: models.AuthLevelFull,
	}
}
