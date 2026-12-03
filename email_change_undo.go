package theauth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// emailUndoRemoved counts what an undo removed, keyed by the audit metadata name.
type emailUndoRemoved map[string]int

// removeCredentialsSince removes every way back into the account that appeared at or after since:
// whoever made the change being undone may have left one behind. Each kind runs even if another
// fails, and running it twice is harmless.
func (a *TheAuth) removeCredentialsSince(ctx context.Context, userID ULID, since time.Time, removed emailUndoRemoved) error {
	// Stores keep microseconds.
	since = since.Truncate(time.Microsecond)
	added := func(at time.Time) bool { return !at.Before(since) }
	err := errors.Join(
		a.removePasskeysSince(ctx, userID, added, removed),
		a.removeTOTPSince(ctx, userID, added, removed),
		a.removeIdentitiesSince(ctx, userID, added, removed),
		a.removeAPITokensSince(ctx, userID, added, removed),
		a.removeConnectedAppsSince(ctx, userID, added, removed),
	)
	if err != nil {
		return fmt.Errorf("theauth: email change: remove credentials: %w", err)
	}
	return nil
}

func (a *TheAuth) removePasskeysSince(ctx context.Context, userID ULID, added func(time.Time) bool, removed emailUndoRemoved) error {
	if _, ok := a.storageRaw.(WebAuthnStorage); !ok {
		return nil
	}
	creds, err := a.storage.WebAuthnCredentialsByUserID(ctx, userID)
	if err != nil {
		return fmt.Errorf("list passkeys: %w", err)
	}
	var errs []error
	for _, c := range creds {
		if !added(c.CreatedAt) {
			continue
		}
		switch err := a.webauthnSvc.DeleteCredential(ctx, c.ID, userID); {
		case err == nil:
			removed["passkeys_removed"]++
		case !errors.Is(err, ErrStorageNotFound):
			errs = append(errs, fmt.Errorf("delete passkey: %w", err))
		}
	}
	return errors.Join(errs...)
}

// removeTOTPSince drops an authenticator enrolled since, with its recovery codes. Recovery codes of
// an older authenticator cannot be listed by age and may have been regenerated, so all of them go.
func (a *TheAuth) removeTOTPSince(ctx context.Context, userID ULID, added func(time.Time) bool, removed emailUndoRemoved) error {
	if _, ok := a.storageRaw.(TOTPStorage); !ok {
		return nil
	}
	sec, err := a.storage.TOTPSecretByUserID(ctx, userID)
	if errors.Is(err, ErrStorageNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load totp: %w", err)
	}
	switch {
	case sec.ConfirmedAt == nil:
		// A half finished enrollment grants nothing yet and may be the attacker's.
		if err := a.storage.DeleteTOTPSecret(ctx, userID); err != nil {
			return fmt.Errorf("delete pending totp: %w", err)
		}
	case added(*sec.ConfirmedAt) || added(sec.CreatedAt):
		if err := a.totpSvc.Delete(ctx, userID); err != nil {
			return fmt.Errorf("delete totp: %w", err)
		}
		removed["totp_removed"]++
	default:
		if rs, ok := a.storageRaw.(RecoveryCodeStorage); ok {
			if err := rs.ReplaceRecoveryCodes(ctx, userID, nil); err != nil {
				return fmt.Errorf("delete recovery codes: %w", err)
			}
		}
	}
	return nil
}

// removeIdentitiesSince unlinks every provider that gained an identity since. Storage unlinks by
// provider, so an older identity of the same provider goes with it.
func (a *TheAuth) removeIdentitiesSince(ctx context.Context, userID ULID, added func(time.Time) bool, removed emailUndoRemoved) error {
	if _, ok := a.storageRaw.(OAuthAccountStorage); !ok {
		return nil
	}
	accts, err := a.storage.OAuthAccountsByUserID(ctx, userID)
	if err != nil {
		return fmt.Errorf("list linked identities: %w", err)
	}
	var providers []string
	rows := map[string]int{}
	for _, acct := range accts {
		rows[acct.Provider]++
		if added(acct.CreatedAt) && !slices.Contains(providers, acct.Provider) {
			providers = append(providers, acct.Provider)
		}
	}
	var errs []error
	for _, p := range providers {
		// Some stores remove one row per call.
		for range rows[p] {
			err := a.storage.DeleteOAuthAccountByProvider(ctx, userID, p)
			if errors.Is(err, ErrStorageNotFound) {
				break
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("unlink identity: %w", err))
				break
			}
		}
		removed["identities_unlinked"]++
		a.EmitAudit(ctx, "identity.unlinked", TargetRef{Type: "user", ID: userID.String()},
			map[string]any{"provider": p, "method": "oauth", "via": emailChangeVia})
	}
	return errors.Join(errs...)
}

func (a *TheAuth) removeAPITokensSince(ctx context.Context, userID ULID, added func(time.Time) bool, removed emailUndoRemoved) error {
	if a.apiTokens == nil {
		return nil
	}
	tokens, err := a.ListAPITokens(ctx, userID)
	if err != nil {
		return fmt.Errorf("list api tokens: %w", err)
	}
	var errs []error
	for _, t := range tokens {
		if t.RevokedAt != nil || !added(t.CreatedAt) {
			continue
		}
		if err := a.RevokeAPIToken(ctx, t.ID); err != nil {
			errs = append(errs, fmt.Errorf("revoke api token: %w", err))
			continue
		}
		removed["api_tokens_revoked"]++
	}
	return errors.Join(errs...)
}

// removeConnectedAppsSince revokes every client that got a new grant since. Grants are read from
// storage so ConnectedAppsConfig.MaxApps cannot hide any.
func (a *TheAuth) removeConnectedAppsSince(ctx context.Context, userID ULID, added func(time.Time) bool, removed emailUndoRemoved) error {
	if a.connected == nil {
		return nil
	}
	store, ok := a.storage.(ConnectedAppStorage)
	if !ok {
		return missingCapability("ConnectedAppStorage (required by Config.ConnectedApps)")
	}
	grants, err := store.ListUserOAuthGrants(ctx, userID, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("list oauth grants: %w", err)
	}
	var ids []string
	for _, g := range grants {
		if added(g.FirstIssuedAt) && !slices.Contains(ids, g.ClientID) {
			ids = append(ids, g.ClientID)
		}
	}
	var errs []error
	for _, id := range ids {
		switch _, err := a.RevokeConnectedApp(ctx, userID, id); {
		case err == nil:
			removed["connected_apps_revoked"]++
		case !errors.Is(err, ErrConnectedAppNotFound):
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
