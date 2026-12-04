package as

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
)

// ReauthParam carries the marker id through the login page.
const ReauthParam = "theauth_reauth"

const (
	reauthKeyPrefix   = "oauth:reauth:"
	reauthSpentPrefix = "oauth:reauth-spent:"
	promptLogin       = "login"
)

func wantsPromptLogin(prompt string) bool {
	return slices.Contains(strings.Fields(prompt), promptLogin)
}

// needsFreshSignIn reports a request only a sign-in made after it can satisfy.
func needsFreshSignIn(req AuthorizeRequest) bool {
	return wantsPromptLogin(req.Prompt) || (req.MaxAge != nil && *req.MaxAge <= 0)
}

// MarkReauth records server side when a fresh sign-in was demanded and returns the marker id, empty
// when req demands none. A demand already recorded keeps its id, so it never has two markers.
func (s *Service) MarkReauth(ctx context.Context, req AuthorizeRequest) (string, error) {
	if !needsFreshSignIn(req) {
		return "", nil
	}
	if req.reauthID != "" {
		return req.reauthID, nil
	}
	id, err := crypto.NewToken()
	if err != nil {
		return "", err
	}
	since := req.reauthSince
	if since.IsZero() {
		since = time.Now()
	}
	binding, err := reauthBinding(req)
	if err != nil {
		return "", err
	}
	val := binding + "\n" + strconv.FormatInt(since.UnixNano(), 10)
	if err := s.reauthCache.Set(ctx, reauthKeyPrefix+id, []byte(val), s.Cfg.ReauthTTL); err != nil {
		return "", err
	}
	return id, nil
}

// ResolveReauth attaches the demand recorded under id to req. An unknown, expired or foreign id
// leaves req unchanged, so the demand stands.
func (s *Service) ResolveReauth(ctx context.Context, req AuthorizeRequest, id string) AuthorizeRequest {
	if id == "" || !needsFreshSignIn(req) {
		return req
	}
	raw, ok, err := s.reauthCache.Get(ctx, reauthKeyPrefix+id)
	if err != nil || !ok {
		return req
	}
	binding, nanos, found := strings.Cut(string(raw), "\n")
	if want, err := reauthBinding(req); err != nil || !found || binding != want {
		return req
	}
	n, err := strconv.ParseInt(nanos, 10, 64)
	if err != nil {
		return req
	}
	req.reauthSince = time.Unix(0, n)
	req.reauthID = id
	return req
}

// RenewReauth drops a demand whose marker is used, so the next one starts afresh. A failed lookup
// drops it too.
func (s *Service) RenewReauth(ctx context.Context, req AuthorizeRequest) AuthorizeRequest {
	if req.reauthID == "" {
		return req
	}
	if _, spent, err := s.reauthCache.Get(ctx, reauthSpentPrefix+req.reauthID); err != nil || spent {
		req.reauthID, req.reauthSince = "", time.Time{}
	}
	return req
}

// reauthBinding digests the request a demand belongs to, so its marker cannot satisfy another one.
func reauthBinding(req AuthorizeRequest) (string, error) {
	req.reauthSince = time.Time{}
	payload, err := serializeAuthorizeRequest(req)
	if err != nil {
		return "", fmt.Errorf("reauth binding: %w", err)
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// spendReauth uses up the marker behind req. SetNX lets only one of concurrent callers through.
func (s *Service) spendReauth(ctx context.Context, req AuthorizeRequest) error {
	if req.reauthID == "" {
		return nil
	}
	stored, err := s.reauthCache.SetNX(ctx, reauthSpentPrefix+req.reauthID, []byte{1}, s.Cfg.ReauthTTL)
	if err != nil {
		return fmt.Errorf("spend reauth marker: %w", err)
	}
	if !stored {
		return errAuthorizeReauthRequired
	}
	// Best effort: the spent key above already refuses reuse.
	_ = s.reauthCache.Delete(ctx, reauthKeyPrefix+req.reauthID)
	return nil
}

// signedInSince reports an authentication at or after the demand. Stores may keep milliseconds only.
func signedInSince(req AuthorizeRequest, ac AuthContext, have bool) bool {
	return have && !req.reauthSince.IsZero() && !ac.AuthTime.Before(req.reauthSince.Truncate(time.Millisecond))
}
