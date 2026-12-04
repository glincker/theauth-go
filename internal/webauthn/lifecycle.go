package webauthn

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/go-webauthn/webauthn/protocol"
)

// defaultConditionalWindow is how long after a password sign-in a conditional create is accepted.
const defaultConditionalWindow = 5 * time.Minute

// UnknownCredential says a login presented a credential id the server does not store. It repeats
// only what the client sent, so the client can call PublicKeyCredential.signalUnknownCredential.
type UnknownCredential struct {
	RPID string
	// CredentialID is unpadded base64url.
	CredentialID string
}

func (e *UnknownCredential) Error() string { return models.ErrPasskeyUnknown.Error() }

// Unwrap makes errors.Is match models.ErrPasskeyUnknown.
func (e *UnknownCredential) Unwrap() error { return models.ErrPasskeyUnknown }

// unknownCredential returns nil unless the signal is on and storage reports the id as absent. Any other
// failure must not count: the client deletes a passkey it is told is unknown.
func (s *Service) unknownCredential(ctx context.Context, rawID []byte) error {
	if !s.cfg.SignalUnknownCredentials {
		return nil
	}
	if _, err := s.storage.WebAuthnCredentialByCredentialID(ctx, rawID); !errors.Is(err, models.ErrStorageNotFound) {
		return nil
	}
	return &UnknownCredential{RPID: s.cfg.RPID, CredentialID: base64.RawURLEncoding.EncodeToString(rawID)}
}

// Signals is what the WebAuthn Signal API methods need for one user.
type Signals = models.PasskeySignals

// PasskeySignals returns the user's signal data. It fails rather than return a partial list,
// because a credential missing from the list gets hidden by the passkey provider.
func (s *Service) PasskeySignals(ctx context.Context, userID models.ULID) (Signals, error) {
	if s.wa == nil {
		return Signals{}, errors.New("theauth: WebAuthn not configured")
	}
	wu, err := s.loadWebauthnUser(ctx, userID)
	if err != nil {
		return Signals{}, fmt.Errorf("theauth: passkey signals: %w", err)
	}
	ids := make([]string, 0, len(wu.credentials))
	for _, c := range wu.credentials {
		ids = append(ids, base64.RawURLEncoding.EncodeToString(c.ID))
	}
	return Signals{
		RPID: s.cfg.RPID, UserID: base64.RawURLEncoding.EncodeToString(wu.WebAuthnID()),
		AllAcceptedCredentialIDs: ids, Name: wu.WebAuthnName(), DisplayName: wu.WebAuthnDisplayName(),
	}, nil
}

func checkConditionalConfig(c *Config) error {
	if c.ConditionalCreateWindow < 0 {
		return errors.New("theauth: WebAuthn.ConditionalCreateWindow must not be negative")
	}
	// A conditional create reports no user verification, so the two settings cannot both hold.
	if c.AllowConditionalCreate && c.RequireUserVerification {
		return errors.New("theauth: WebAuthn.AllowConditionalCreate cannot be combined with RequireUserVerification")
	}
	return nil
}

func errConditionalNotAllowed() error {
	return models.NewError(models.CodeConditionalCreateNotAllowed,
		"conditional passkey creation needs a recent password sign-in in this session", models.ErrConditionalCreateNotAllowed)
}

// freshPasswordSession reports whether sess is a full session of userID created by, and proven
// with, a password inside the window. Both times are checked so a later second factor, which moves
// AuthTime, or a session refresh, which makes a new session, cannot reopen the window.
func (s *Service) freshPasswordSession(sess *models.Session, userID models.ULID) bool {
	if !s.cfg.AllowConditionalCreate || sess.UserID != userID || sess.CredentialID != "" || sess.RevokedAt != nil ||
		(sess.AuthLevel != "" && sess.AuthLevel != models.AuthLevelFull) || !sess.HasMethod(models.AMRPassword) {
		return false
	}
	window := s.cfg.ConditionalCreateWindow
	if window == 0 {
		window = defaultConditionalWindow
	}
	now := time.Now
	if s.cfg.Now != nil {
		now = s.cfg.Now
	}
	oldest := now().Add(-window)
	return sess.AuthTime.After(oldest) && sess.CreatedAt.After(oldest)
}

// BeginConditionalRegistration starts a conditional create (automatic passkey upgrade) bound to
// sess. It is the only ceremony whose response may lack user presence.
func (s *Service) BeginConditionalRegistration(ctx context.Context, sess models.Session) (*protocol.CredentialCreation, string, error) {
	if s.wa == nil {
		return nil, "", errors.New("theauth: WebAuthn not configured")
	}
	if !s.cfg.AllowConditionalCreate {
		return nil, "", models.NewError(models.CodeConditionalCreateDisabled,
			"conditional passkey creation is not enabled", models.ErrConditionalCreateDisabled)
	}
	if !s.freshPasswordSession(&sess, sess.UserID) {
		return nil, "", errConditionalNotAllowed()
	}
	id := sess.ID
	return s.beginRegistration(ctx, sess.UserID, &id)
}
