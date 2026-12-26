// Package webauthn owns passkey (FIDO2 WebAuthn L3) registration and login ceremonies and the in-memory store
// of in-flight challenges. A GC goroutine sweeps expired challenges and stops with Stop.
package webauthn

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/audit"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/rsakey"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"
)

// challengeGCEvery is how often the GC sweep runs. 60s mirrors the v0.3
// OAuth state GC cadence.
const challengeGCEvery = time.Minute

// challenge is the in-memory entry stored between /begin and /finish.
// userID is nil for discoverable login (the user is identified by the
// authenticator's userHandle, not known up-front).
type challenge struct {
	session   *gowebauthn.SessionData
	userID    *models.ULID
	expiresAt time.Time
	// conditionalSession is the session a conditional create ceremony is bound to, nil otherwise.
	conditionalSession *models.ULID
}

// webauthnUser adapts our User row to the upstream webauthn.User interface.
// Credentials carry only the persistence subset; the library reconstructs
// the rest from the assertion at FinishLogin time.
type webauthnUser struct {
	u           models.User
	credentials []gowebauthn.Credential
	// handle overrides WebAuthnID for credentials imported with a foreign user handle.
	handle []byte
}

// WebAuthnID returns the user's 16 raw ULID bytes as the WebAuthn user
// handle. ULID fits well inside the 64 byte handle limit and is stable
// across email or display name renames.
func (w *webauthnUser) WebAuthnID() []byte {
	if len(w.handle) > 0 {
		return w.handle
	}
	return w.u.ID[:]
}

// WebAuthnName is the human-readable identifier (email).
func (w *webauthnUser) WebAuthnName() string { return w.u.Email }

// WebAuthnDisplayName falls back to email when Name is unset.
func (w *webauthnUser) WebAuthnDisplayName() string {
	if w.u.Name != "" {
		return w.u.Name
	}
	return w.u.Email
}

// WebAuthnCredentials returns the registered credentials. May be empty for
// fresh users at registration time; that is normal.
func (w *webauthnUser) WebAuthnCredentials() []gowebauthn.Credential { return w.credentials }

// Storage is the minimal persistence subset this package needs.
type Storage interface {
	UserByID(ctx context.Context, id models.ULID) (*models.User, error)
	InsertWebAuthnCredential(ctx context.Context, c models.WebAuthnCredential) (models.WebAuthnCredential, error)
	WebAuthnCredentialsByUserID(ctx context.Context, userID models.ULID) ([]models.WebAuthnCredential, error)
	WebAuthnCredentialByCredentialID(ctx context.Context, credentialID []byte) (*models.WebAuthnCredential, error)
	UpdateWebAuthnSignCount(ctx context.Context, credentialID []byte, newCount uint32, usedAt time.Time) error
	// UpdateWebAuthnBackupFlags records the BE / BS flags for a credential
	// that had none stored (a pre-fix legacy row). Used by the login
	// trust-on-first-use reconciliation path; a write failure must not fail
	// an otherwise-successful login, so callers treat its error as non-fatal.
	UpdateWebAuthnBackupFlags(ctx context.Context, credentialID []byte, backupEligible, backupState bool) error
	DeleteWebAuthnCredential(ctx context.Context, id models.ULID, userID models.ULID) error
}

// SessionIssuer abstracts the session.Issue call so FinishLogin can mint a
// session without importing internal/session.
type SessionIssuer interface {
	Issue(ctx context.Context, user models.User, userAgent, ip string) (string, models.Session, error)
}

// Config bundles the runtime knobs for the WebAuthn service. Mirrors the
// root theauth.WebAuthnConfig field set the Service actually consumes.
type Config struct {
	RPID          string
	RPDisplayName string
	RPOrigins     []string
	ChallengeTTL  time.Duration
	// RequireUserVerification demands UV on registration and login.
	RequireUserVerification bool
	// CloneWarning is CloneWarningReject (default) or CloneWarningFlag.
	CloneWarning string
	// UserHandleResolver maps a foreign user handle to its owner; nil keeps
	// the library-handle-only behavior.
	UserHandleResolver func(ctx context.Context, credentialID, userHandle []byte) (models.ULID, error)

	// AttestationPreference is the conveyance preference sent to the
	// authenticator: none (default), indirect, direct or enterprise.
	AttestationPreference string
	// RequireAttestationStatement rejects registrations whose attestation
	// format is "none".
	RequireAttestationStatement bool
	// AAGUIDAllowlist, when non-empty, limits registration to these
	// authenticator models (UUID strings).
	AAGUIDAllowlist []string
	// AAGUIDDenylist rejects these authenticator models. Checked before the
	// allowlist.
	AAGUIDDenylist []string
	// AuthenticatorNames maps a lowercase hyphenated AAGUID to a display name.
	AuthenticatorNames map[string]string
	// AuthenticatorName is an optional lookup consulted before
	// AuthenticatorNames.
	AuthenticatorName func(aaguid string) string

	// AllowConditionalCreate accepts registration without user presence for ceremonies begun
	// conditionally, within ConditionalCreateWindow (default 5m) of a password sign-in.
	AllowConditionalCreate bool
	// SignalUnknownCredentials reports a login with a credential id that is not stored.
	SignalUnknownCredentials bool
	ConditionalCreateWindow  time.Duration
	// Now is the session clock. Nil means time.Now.
	Now func() time.Time
}

// ErrAAGUIDNotAllowed is returned by FinishRegistration when the
// authenticator model is denied by the configured AAGUID policy.
var ErrAAGUIDNotAllowed = errors.New("theauth: authenticator model is not permitted by the AAGUID policy")

// ErrAttestationRequired is returned when RequireAttestationStatement is set
// and the authenticator sent no attestation statement.
var ErrAttestationRequired = errors.New("theauth: an attestation statement is required")

// NormalizeAAGUID converts a UUID string (with or without dashes, any case)
// to the lowercase hyphenated form. ok is false for anything that is not 16
// bytes of hex.
func NormalizeAAGUID(s string) (string, bool) {
	h := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ""))
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 16 {
		return "", false
	}
	return FormatAAGUID(b), true
}

// FormatAAGUID renders 16 raw bytes as a lowercase hyphenated UUID. Other
// lengths return the plain hex.
func FormatAAGUID(b []byte) string {
	h := hex.EncodeToString(b)
	if len(b) != 16 {
		return h
	}
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// AuthenticatorName returns the display name configured for an AAGUID, or
// "" when none is known.
func (s *Service) AuthenticatorName(aaguid []byte) string {
	if s == nil || s.cfg == nil {
		return ""
	}
	id := FormatAAGUID(aaguid)
	if s.cfg.AuthenticatorName != nil {
		if n := s.cfg.AuthenticatorName(id); n != "" {
			return n
		}
	}
	return s.names[id]
}

func (s *Service) checkAAGUID(aaguid []byte) error {
	id := FormatAAGUID(aaguid)
	if _, bad := s.deny[id]; bad {
		return ErrAAGUIDNotAllowed
	}
	if len(s.allow) > 0 {
		if _, ok := s.allow[id]; !ok {
			return ErrAAGUIDNotAllowed
		}
	}
	return nil
}

func aaguidSet(name string, in []string) (map[string]struct{}, error) {
	out := make(map[string]struct{}, len(in))
	for _, v := range in {
		n, ok := NormalizeAAGUID(v)
		if !ok {
			return nil, fmt.Errorf("theauth: WebAuthn.%s: %q is not a valid AAGUID", name, v)
		}
		out[n] = struct{}{}
	}
	return out, nil
}

// Clone-warning policies for a sign count that fails to advance.
const (
	CloneWarningReject = "reject"
	CloneWarningFlag   = "flag"
)

// ErrRenameUnsupported is returned by RenameCredential when the storage
// adapter does not implement the rename capability.
var ErrRenameUnsupported = errors.New("theauth: storage does not support renaming passkeys")

// Renamer is the optional storage capability behind RenameCredential.
type Renamer interface {
	RenameWebAuthnCredential(ctx context.Context, id, userID models.ULID, name string) error
}

// ErrReplayDetected is returned when a sign-count update receives a value
// not strictly greater than the stored one. Re-exported via root
// errors.go.
var ErrReplayDetected = errors.New("theauth: webauthn sign count replay detected")

// Service holds the dependencies needed for WebAuthn flows.
type Service struct {
	storage  Storage
	sessions SessionIssuer
	auditEm  audit.Emitter
	wa       *gowebauthn.WebAuthn
	cfg      *Config
	renamer  Renamer

	allow, deny map[string]struct{}
	names       map[string]string

	// challenges is the in-memory map of in-flight challenges keyed by
	// the opaque token returned from BeginRegistration / BeginLogin.
	challenges sync.Map

	// stopGC signals the challenge GC goroutine to exit. nil before
	// Start; closed by Stop.
	stopGC  chan struct{}
	started bool
	stopped bool
	mu      sync.Mutex // guards started / stopped / stopGC
}

// NewService constructs a WebAuthn Service. cfg may be nil; in that case
// every public method returns "WebAuthn not configured" matching the
// legacy root behavior. em may be nil; the constructor swaps in
// audit.NoopEmitter.
//
// NewService instantiates the upstream go-webauthn instance when cfg is
// non-nil. Returns an error when the upstream config is invalid.
func NewService(storage Storage, sessions SessionIssuer, em audit.Emitter, cfg *Config) (*Service, error) {
	if em == nil {
		em = audit.NoopEmitter{}
	}
	s := &Service{
		storage:  storage,
		sessions: sessions,
		auditEm:  em,
		cfg:      cfg,
	}
	if cfg == nil {
		return s, nil
	}
	if err := checkConditionalConfig(cfg); err != nil {
		return nil, err
	}
	display := cfg.RPDisplayName
	if display == "" {
		display = cfg.RPID
	}
	pref := protocol.ConveyancePreference(cfg.AttestationPreference)
	switch pref {
	case "":
		pref = protocol.PreferNoAttestation
	case protocol.PreferNoAttestation, protocol.PreferIndirectAttestation,
		protocol.PreferDirectAttestation, protocol.PreferEnterpriseAttestation:
	default:
		return nil, fmt.Errorf("theauth: WebAuthn.AttestationPreference %q must be none, indirect, direct or enterprise", cfg.AttestationPreference)
	}
	var err error
	if s.allow, err = aaguidSet("AAGUIDAllowlist", cfg.AAGUIDAllowlist); err != nil {
		return nil, err
	}
	if s.deny, err = aaguidSet("AAGUIDDenylist", cfg.AAGUIDDenylist); err != nil {
		return nil, err
	}
	s.names = make(map[string]string, len(cfg.AuthenticatorNames))
	for k, v := range cfg.AuthenticatorNames {
		n, ok := NormalizeAAGUID(k)
		if !ok {
			return nil, fmt.Errorf("theauth: WebAuthn.AuthenticatorNames: %q is not a valid AAGUID", k)
		}
		s.names[n] = v
	}
	waCfg := &gowebauthn.Config{
		RPID:                  cfg.RPID,
		RPDisplayName:         display,
		RPOrigins:             cfg.RPOrigins,
		AttestationPreference: pref,
	}
	if cfg.RequireUserVerification {
		waCfg.AuthenticatorSelection = protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
		}
	}
	wa, err := gowebauthn.New(waCfg)
	if err != nil {
		return nil, fmt.Errorf("theauth: webauthn config: %w", err)
	}
	s.wa = wa
	return s, nil
}

// SetRenamer installs the optional rename capability.
func (s *Service) SetRenamer(r Renamer) { s.renamer = r }

// Start spawns the challenge GC goroutine. Idempotent: a second call is a
// no-op. No-op when cfg is nil.
func (s *Service) Start() {
	if s.cfg == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return
	}
	s.started = true
	s.stopGC = make(chan struct{})
	go s.gcLoop(s.stopGC)
}

// Stop closes the stop channel and signals the GC goroutine to return.
// Idempotent: a second call is a no-op.
func (s *Service) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started || s.stopped {
		return
	}
	s.stopped = true
	if s.stopGC != nil {
		select {
		case <-s.stopGC:
		default:
			close(s.stopGC)
		}
	}
}

// gcLoop sweeps expired challenge entries.
func (s *Service) gcLoop(stop chan struct{}) {
	t := time.NewTicker(challengeGCEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			s.challenges.Range(func(k, v any) bool {
				if c, ok := v.(*challenge); ok && c.expiresAt.Before(now) {
					s.challenges.Delete(k)
				}
				return true
			})
		}
	}
}

// loadWebauthnUser builds a webauthnUser from storage with its credentials. The library does not
// exclude them on its own, so registration does that with registrationOptions.
func (s *Service) loadWebauthnUser(ctx context.Context, userID models.ULID) (*webauthnUser, error) {
	u, err := s.storage.UserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	creds, err := s.storage.WebAuthnCredentialsByUserID(ctx, userID)
	if err != nil {
		return nil, err
	}
	wu := &webauthnUser{u: *u, credentials: make([]gowebauthn.Credential, 0, len(creds))}
	for _, c := range creds {
		wu.credentials = append(wu.credentials, dbToGoWebauthnCredential(c))
	}
	return wu, nil
}

// registrationOptions excludes the user's passkeys, so one authenticator cannot register twice.
func registrationOptions(wu *webauthnUser) []gowebauthn.RegistrationOption {
	exclude := make([]protocol.CredentialDescriptor, 0, len(wu.credentials))
	for _, c := range wu.credentials {
		exclude = append(exclude, c.Descriptor())
	}
	return []gowebauthn.RegistrationOption{gowebauthn.WithExclusions(exclude)}
}

// dbToGoWebauthnCredential converts our persistent shape into the upstream
// library's runtime shape. Only the fields the library inspects during
// FinishLogin are populated; the others are zero-value safe.
func dbToGoWebauthnCredential(c models.WebAuthnCredential) gowebauthn.Credential {
	tr := make([]protocol.AuthenticatorTransport, 0, len(c.Transports))
	for _, t := range c.Transports {
		tr = append(tr, protocol.AuthenticatorTransport(t))
	}
	gc := gowebauthn.Credential{
		ID:        c.CredentialID,
		PublicKey: c.PublicKey,
		Transport: tr,
		Authenticator: gowebauthn.Authenticator{
			AAGUID:    c.AAGUID,
			SignCount: c.SignCount,
		},
	}
	// Restore the BE / BS flags so go-webauthn's login validation compares
	// against the value the authenticator actually reported at registration.
	// Only populated when both were recorded; a nil flag (legacy credential)
	// leaves the zero value here and is handled by the login reconciliation
	// path (see FinishLogin), never by weakening this comparison silently.
	if c.BackupEligible != nil && c.BackupState != nil {
		gc.Flags.BackupEligible = *c.BackupEligible
		gc.Flags.BackupState = *c.BackupState
	}
	return gc
}

// checkKeySize applies the RSA bounds to a COSE public key. Other key types have a fixed size.
func checkKeySize(coseKey []byte) error {
	key, err := webauthncose.ParsePublicKey(coseKey)
	if err != nil {
		return fmt.Errorf("theauth: passkey public key: %w", err)
	}
	if k, ok := key.(webauthncose.RSAPublicKeyData); ok {
		if _, err := rsakey.New(k.Modulus, k.Exponent); err != nil {
			return fmt.Errorf("theauth: passkey public key: %w", err)
		}
	}
	return nil
}

// newChallengeToken mints an opaque token used as the cookie value
// bridging /begin and /finish. The token never leaves the server in clear
// other than in the short-lived HttpOnly cookie; we do not accept it in
// any other shape.
func (s *Service) newChallengeToken() (string, error) {
	return crypto.NewToken()
}

// BeginRegistration starts the registration ceremony for a signed-in
// user. Returns the upstream CredentialCreation options for the browser
// to pass to navigator.credentials.create plus the opaque challenge token
// the handler binds in a cookie.
func (s *Service) BeginRegistration(ctx context.Context, userID models.ULID) (*protocol.CredentialCreation, string, error) {
	return s.beginRegistration(ctx, userID, nil)
}

// beginRegistration starts a normal ceremony, or a conditional create bound to conditional.
func (s *Service) beginRegistration(ctx context.Context, userID models.ULID, conditional *models.ULID) (*protocol.CredentialCreation, string, error) {
	if s.wa == nil {
		return nil, "", errors.New("theauth: WebAuthn not configured")
	}
	wu, err := s.loadWebauthnUser(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	mediation, opts := protocol.MediationDefault, registrationOptions(wu)
	if conditional != nil {
		// Login is discoverable only, so an automatic passkey must be discoverable.
		mediation = protocol.MediationConditional
		opts = append(opts, gowebauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
	}
	creation, session, err := s.wa.BeginMediatedRegistration(wu, mediation, opts...)
	if err != nil {
		return nil, "", fmt.Errorf("theauth: BeginRegistration: %w", err)
	}
	tok, err := s.newChallengeToken()
	if err != nil {
		return nil, "", err
	}
	uid := userID
	s.challenges.Store(tok, &challenge{
		session:            session,
		userID:             &uid,
		expiresAt:          time.Now().Add(s.cfg.ChallengeTTL),
		conditionalSession: conditional,
	})
	return creation, tok, nil
}

// FinishRegistration completes the registration ceremony. The body is the
// raw JSON the browser POSTs from navigator.credentials.create. On success
// the new row is inserted and returned to the caller for display
// (nickname, AAGUID, transports). Single-use: the challenge entry is
// removed before the library is invoked so a failed verify burns it.
//
// The second return value reports whether this was the user's first
// credential (no prior rows existed when the ceremony started). WebAuthn
// registration always requires an already-authenticated user, so there is
// no "create account via passkey" moment the way password/magic-link/OAuth
// signup have one; callers treat a user's first-ever passkey as the
// closest equivalent for LifecycleHooks.OnSignup purposes.
func (s *Service) FinishRegistration(
	ctx context.Context,
	userID models.ULID,
	challengeToken, name string,
	body io.Reader,
) (models.WebAuthnCredential, bool, error) {
	return s.FinishRegistrationInSession(ctx, userID, nil, challengeToken, name, body)
}

// FinishRegistrationInSession is FinishRegistration for a caller that knows the session. A
// conditional create ceremony needs it; a normal one ignores it.
func (s *Service) FinishRegistrationInSession(
	ctx context.Context,
	userID models.ULID,
	sess *models.Session,
	challengeToken, name string,
	body io.Reader,
) (models.WebAuthnCredential, bool, error) {
	if s.wa == nil {
		return models.WebAuthnCredential{}, false, errors.New("theauth: WebAuthn not configured")
	}
	raw, ok := s.challenges.LoadAndDelete(challengeToken)
	if !ok {
		return models.WebAuthnCredential{}, false, models.NewError(models.CodeWebAuthn, "challenge unknown or expired", nil)
	}
	chal, ok := raw.(*challenge)
	if !ok || chal.userID == nil || *chal.userID != userID {
		return models.WebAuthnCredential{}, false, models.NewError(models.CodeWebAuthn, "challenge user mismatch", nil)
	}
	if time.Now().After(chal.expiresAt) {
		return models.WebAuthnCredential{}, false, models.NewError(models.CodeWebAuthn, "challenge expired", nil)
	}
	if bound := chal.conditionalSession; bound != nil && (sess == nil || sess.ID != *bound || !s.freshPasswordSession(sess, userID)) {
		return models.WebAuthnCredential{}, false, errConditionalNotAllowed()
	}
	wu, err := s.loadWebauthnUser(ctx, userID)
	if err != nil {
		return models.WebAuthnCredential{}, false, err
	}
	isFirstCredential := len(wu.credentials) == 0
	parsed, err := protocol.ParseCredentialCreationResponseBody(body)
	if err != nil {
		return models.WebAuthnCredential{}, false, models.NewError(models.CodeWebAuthn, "invalid attestation body", err)
	}
	// Before CreateCredential, which may verify a signature with this key.
	if err := checkKeySize(parsed.Response.AttestationObject.AuthData.AttData.CredentialPublicKey); err != nil {
		return models.WebAuthnCredential{}, false, models.NewError(models.CodeWebAuthn, "create credential failed", err)
	}
	cred, err := s.wa.CreateCredential(wu, *chal.session, parsed)
	if err != nil {
		return models.WebAuthnCredential{}, false, models.NewError(models.CodeWebAuthn, "create credential failed", err)
	}
	if s.cfg.RequireAttestationStatement && parsed.Response.AttestationObject.Format == "none" {
		return models.WebAuthnCredential{}, false, models.NewError(models.CodeWebAuthn, ErrAttestationRequired.Error(), ErrAttestationRequired)
	}
	if err := s.checkAAGUID(cred.Authenticator.AAGUID); err != nil {
		return models.WebAuthnCredential{}, false, models.NewError(models.CodeWebAuthn, err.Error(), err)
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	now := time.Now()
	// Persist the BE / BS flags the authenticator reported so subsequent
	// logins can enforce go-webauthn's backup-flag equality check. Recording
	// them here is what makes synced passkeys (BE=true) log in at all.
	backupEligible := cred.Flags.BackupEligible
	backupState := cred.Flags.BackupState
	row := models.WebAuthnCredential{
		ID:             ulid.New(),
		UserID:         userID,
		CredentialID:   cred.ID,
		PublicKey:      cred.PublicKey,
		SignCount:      cred.Authenticator.SignCount,
		Transports:     transports,
		AAGUID:         cred.Authenticator.AAGUID,
		Name:           name,
		CreatedAt:      now,
		BackupEligible: &backupEligible,
		BackupState:    &backupState,
	}
	stored, err := s.storage.InsertWebAuthnCredential(ctx, row)
	if err != nil {
		return models.WebAuthnCredential{}, false, fmt.Errorf("theauth: insert webauthn credential: %w", err)
	}
	registered := map[string]any{
		"aaguid":  fmt.Sprintf("%x", stored.AAGUID),
		"user_id": userID.String(),
	}
	if chal.conditionalSession != nil {
		registered["conditional"] = true
	}
	s.auditEm.EmitAudit(ctx, "passkey.registered", models.TargetRef{Type: "webauthn_credential", ID: stored.ID.String()}, registered)
	slog.Info("theauth: webauthn registered", "user_id", userID.String(), "credential_id_len", len(stored.CredentialID))
	return stored, isFirstCredential, nil
}

// BeginLogin starts a discoverable-credential login. The user is not
// identified up-front; the authenticator returns its userHandle inside
// the assertion, which we look up in FinishLogin.
func (s *Service) BeginLogin(_ context.Context) (*protocol.CredentialAssertion, string, error) {
	if s.wa == nil {
		return nil, "", errors.New("theauth: WebAuthn not configured")
	}
	assertion, session, err := s.wa.BeginDiscoverableLogin()
	if err != nil {
		return nil, "", fmt.Errorf("theauth: BeginDiscoverableLogin: %w", err)
	}
	tok, err := s.newChallengeToken()
	if err != nil {
		return nil, "", err
	}
	s.challenges.Store(tok, &challenge{
		session:   session,
		expiresAt: time.Now().Add(s.cfg.ChallengeTTL),
	})
	return assertion, tok, nil
}

// FinishLogin completes a discoverable login. The handler hands us the
// browser's JSON, the challenge token, and the request metadata. On
// success we issue a full session directly: per NIST SP 800-63B rev 4, a
// passkey login is a single strong factor that satisfies AAL2 by itself,
// so we do not gate it on a second TOTP step (single-factor-strong
// model). See https://pages.nist.gov/800-63-4/sp800-63b.html .
func (s *Service) FinishLogin(ctx context.Context, challengeToken string, body io.Reader, ua, ip string) (string, models.Session, error) {
	if s.wa == nil {
		return "", models.Session{}, errors.New("theauth: WebAuthn not configured")
	}
	raw, ok := s.challenges.LoadAndDelete(challengeToken)
	if !ok {
		return "", models.Session{}, models.NewError(models.CodeWebAuthn, "challenge unknown or expired", nil)
	}
	chal, ok := raw.(*challenge)
	if !ok {
		return "", models.Session{}, models.NewError(models.CodeWebAuthn, "challenge corrupted", nil)
	}
	if time.Now().After(chal.expiresAt) {
		return "", models.Session{}, models.NewError(models.CodeWebAuthn, "challenge expired", nil)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(body)
	if err != nil {
		return "", models.Session{}, models.NewError(models.CodeWebAuthn, "invalid assertion body", err)
	}
	// The BE / BS flags the authenticator actually reported in this
	// assertion. For a legacy credential with no stored flags we trust these
	// once (see below); go-webauthn overwrites the runtime credential's flags
	// with these same values after a successful validation anyway.
	assertedBE := parsed.Response.AuthenticatorData.Flags.HasBackupEligible()
	assertedBS := parsed.Response.AuthenticatorData.Flags.HasBackupState()
	assertedUV := parsed.Response.AuthenticatorData.Flags.HasUserVerified()
	// reconcileCredID is set to the raw credential id when this login used a
	// legacy row with no recorded backup flags; after a successful validation
	// we persist the asserted flags so the next login enforces them strictly.
	var reconcileCredID []byte
	// Discoverable login: the library calls our handler with the
	// authenticator's rawID and userHandle. We use userHandle (which is
	// our ULID bytes) to load the owning user and their credentials.
	handler := func(rawID, userHandle []byte) (gowebauthn.User, error) {
		uid, u, handle, err := s.loginOwner(ctx, rawID, userHandle)
		if err != nil {
			return nil, err
		}
		creds, err := s.storage.WebAuthnCredentialsByUserID(ctx, uid)
		if err != nil {
			return nil, err
		}
		wu := &webauthnUser{u: *u, credentials: make([]gowebauthn.Credential, 0, len(creds)), handle: handle}
		for _, c := range creds {
			gc := dbToGoWebauthnCredential(c)
			asserted := bytes.Equal(c.CredentialID, rawID)
			if asserted {
				if err := checkKeySize(c.PublicKey); err != nil {
					return nil, err
				}
			}
			if asserted && (c.BackupEligible == nil || c.BackupState == nil) {
				// Trust-on-first-use for a pre-fix legacy credential: adopt
				// the asserted flags so go-webauthn's equality check passes
				// for this one login, then persist them afterward. This does
				// NOT weaken the common case: a credential registered after
				// the fix has non-nil flags and dbToGoWebauthnCredential
				// restores them, so the strict comparison still runs.
				gc.Flags.BackupEligible = assertedBE
				gc.Flags.BackupState = assertedBS
				reconcileCredID = c.CredentialID
			}
			wu.credentials = append(wu.credentials, gc)
		}
		return wu, nil
	}
	cred, err := s.wa.ValidateDiscoverableLogin(handler, *chal.session, parsed)
	if err != nil {
		// Log the underlying go-webauthn detail server-side only (never sent
		// to the client) so any future WebAuthn login failure is diagnosable
		// straight from logs instead of requiring another deep investigation.
		// No new PII beyond the credential-id length already logged on success.
		slog.Warn("theauth: webauthn login validation failed",
			"error", err,
			"credential_id_len", len(parsed.RawID),
			"backup_eligible", assertedBE,
			"backup_state", assertedBS,
		)
		s.auditEm.EmitAudit(ctx, "login.failed", models.TargetRef{}, map[string]any{
			"auth_method": "passkey",
			"reason":      "assertion_invalid",
		})
		if unknown := s.unknownCredential(ctx, parsed.RawID); unknown != nil {
			err = unknown
		}
		return "", models.Session{}, models.NewError(models.CodeWebAuthn, "validate assertion failed", err)
	}
	// Persist the asserted backup flags for a reconciled legacy credential.
	// Non-fatal: a write failure must not fail an already-verified login (the
	// flags simply reconcile on a later attempt).
	if reconcileCredID != nil {
		if rerr := s.storage.UpdateWebAuthnBackupFlags(ctx, reconcileCredID, assertedBE, assertedBS); rerr != nil {
			slog.Warn("theauth: webauthn backup-flag reconciliation write failed",
				"error", rerr, "credential_id_len", len(reconcileCredID))
		}
	}
	stored, err := s.storage.WebAuthnCredentialByCredentialID(ctx, cred.ID)
	if err != nil {
		return "", models.Session{}, fmt.Errorf("theauth: lookup credential: %w", err)
	}
	user, err := s.storage.UserByID(ctx, stored.UserID)
	if err != nil {
		return "", models.Session{}, fmt.Errorf("theauth: lookup user: %w", err)
	}
	// Replay protection: bump the stored sign count, but tolerate the
	// 0-stays-0 carve-out the WebAuthn spec mandates for authenticators
	// that do not implement counters.
	newCount := cred.Authenticator.SignCount
	clone := cred.Authenticator.CloneWarning
	if newCount > stored.SignCount {
		if err := s.storage.UpdateWebAuthnSignCount(ctx, stored.CredentialID, newCount, time.Now()); err != nil {
			return "", models.Session{}, fmt.Errorf("theauth: update sign count: %w", err)
		}
	} else if newCount != 0 || stored.SignCount != 0 {
		clone = true
	}
	if clone {
		s.auditEm.EmitAudit(ctx, "passkey.clone_warning", models.TargetRef{Type: "webauthn_credential", ID: stored.ID.String()}, map[string]any{
			"user_id": user.ID.String(),
			"policy":  s.clonePolicy(),
		})
		if s.clonePolicy() != CloneWarningFlag {
			s.auditEm.EmitAudit(ctx, "login.failed", models.TargetRef{Type: "user", ID: user.ID.String()}, map[string]any{
				"auth_method": "passkey",
				"reason":      "clone_warning",
			})
			return "", models.Session{}, ErrReplayDetected
		}
	}
	sessTok, sess, err := s.sessions.Issue(models.WithAuthMethods(ctx, passkeyAMR(assertedBE, assertedUV)...), *user, ua, ip)
	if err != nil {
		return "", models.Session{}, err
	}
	s.auditEm.EmitAudit(ctx, "user.login", models.TargetRef{Type: "user", ID: user.ID.String()}, map[string]any{
		"auth_method": "passkey",
	})
	slog.Info("theauth: passkey login", "user_id", user.ID.String(), "credential_id_len", len(stored.CredentialID))
	return sessTok, sess, nil
}

var errHandleRejected = errors.New("theauth: user handle not accepted")

// loginOwner resolves the user an assertion's handle refers to. A library
// handle (16 ULID bytes of an existing user) is used as is. Otherwise, when a
// UserHandleResolver is set, the credential id's stored owner is authoritative
// and the resolver must agree with it; every failure returns the same error.
// The returned handle is non-nil only for the foreign-handle path.
func (s *Service) loginOwner(ctx context.Context, rawID, userHandle []byte) (models.ULID, *models.User, []byte, error) {
	var uid models.ULID
	lookupErr := errors.New("theauth: unexpected user handle length")
	if len(userHandle) == 16 {
		copy(uid[:], userHandle)
		u, err := s.storage.UserByID(ctx, uid)
		if err == nil {
			return uid, u, nil, nil
		}
		lookupErr = err
	}
	if s.cfg.UserHandleResolver == nil {
		return uid, nil, nil, lookupErr
	}
	stored, err := s.storage.WebAuthnCredentialByCredentialID(ctx, rawID)
	if err != nil || stored == nil {
		return uid, nil, nil, errHandleRejected
	}
	resolved, err := s.cfg.UserHandleResolver(ctx, rawID, userHandle)
	if err != nil || resolved != stored.UserID {
		return uid, nil, nil, errHandleRejected
	}
	u, err := s.storage.UserByID(ctx, stored.UserID)
	if err != nil {
		return uid, nil, nil, errHandleRejected
	}
	return stored.UserID, u, append([]byte(nil), userHandle...), nil
}

// ListCredentials returns the stored WebAuthn credentials for a user.
// Thin pass-through to storage; surfaced here so the handler does not
// reach into root storage.
func (s *Service) ListCredentials(ctx context.Context, userID models.ULID) ([]models.WebAuthnCredential, error) {
	return s.storage.WebAuthnCredentialsByUserID(ctx, userID)
}

// DeleteCredential removes a single credential scoped to the owning
// user (the userID parameter is enforced by the storage layer so a
// caller cannot delete another user's passkey). Emits a passkey.deleted
// audit on success.
func (s *Service) DeleteCredential(ctx context.Context, id models.ULID, userID models.ULID) error {
	if err := s.storage.DeleteWebAuthnCredential(ctx, id, userID); err != nil {
		return err
	}
	s.auditEm.EmitAudit(ctx, "passkey.deleted", models.TargetRef{Type: "webauthn_credential", ID: id.String()}, map[string]any{
		"user_id": userID.String(),
	})
	return nil
}

// RenameCredential changes the display name of one of the user's passkeys.
// The name is trimmed and must be 1 to 64 characters.
func (s *Service) RenameCredential(ctx context.Context, id, userID models.ULID, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return models.NewError(models.CodeWebAuthn, "name must be 1 to 64 characters", nil)
	}
	if s.renamer == nil {
		return ErrRenameUnsupported
	}
	if err := s.renamer.RenameWebAuthnCredential(ctx, id, userID, name); err != nil {
		return fmt.Errorf("theauth: rename passkey: %w", err)
	}
	s.auditEm.EmitAudit(ctx, "passkey.renamed", models.TargetRef{Type: "webauthn_credential", ID: id.String()}, map[string]any{
		"user_id": userID.String(),
	})
	return nil
}

func (s *Service) clonePolicy() string {
	if s.cfg != nil && s.cfg.CloneWarning == CloneWarningFlag {
		return CloneWarningFlag
	}
	return CloneWarningReject
}

// passkeyAMR names what a passkey assertion proved, without inferring more.
// A backup eligible credential (BE flag) is a multi-device, synced passkey
// whose private key lives in a credential manager, so it is a software
// secured key: "swk". A credential that is not backup eligible is bound to
// one authenticator (security key or platform module): "hwk". "user" is
// added only when the authenticator set the user verified flag in this
// assertion. A passkey alone never records "mfa".
func passkeyAMR(backupEligible, userVerified bool) []string {
	m := []string{models.AMRHardwareKey}
	if backupEligible {
		m = []string{models.AMRSoftwareKey}
	}
	if userVerified {
		m = append(m, models.AMRUserVerified)
	}
	return m
}
