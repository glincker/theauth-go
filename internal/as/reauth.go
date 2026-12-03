package as

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
)

// ReauthParam carries the marker id through the login page.
const ReauthParam = "theauth_reauth"

const (
	reauthKeyPrefix = "oauth:reauth:"
	promptLogin     = "login"
)

func wantsPromptLogin(prompt string) bool {
	return slices.Contains(strings.Fields(prompt), promptLogin)
}

// needsFreshSignIn reports a request only a sign-in made after it can satisfy.
func needsFreshSignIn(req AuthorizeRequest) bool {
	return wantsPromptLogin(req.Prompt) || (req.MaxAge != nil && *req.MaxAge <= 0)
}

// MarkReauth records server side when a fresh sign-in was demanded and returns the marker id, empty
// when req demands none.
func (s *Service) MarkReauth(ctx context.Context, req AuthorizeRequest) (string, error) {
	if !needsFreshSignIn(req) {
		return "", nil
	}
	id, err := crypto.NewToken()
	if err != nil {
		return "", err
	}
	since := req.reauthSince
	if since.IsZero() {
		since = time.Now()
	}
	val := req.ClientID + "\n" + strconv.FormatInt(since.UnixNano(), 10)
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
	clientID, nanos, found := strings.Cut(string(raw), "\n")
	if !found || clientID != req.ClientID {
		return req
	}
	n, err := strconv.ParseInt(nanos, 10, 64)
	if err != nil {
		return req
	}
	req.reauthSince = time.Unix(0, n)
	return req
}

// signedInSince reports an authentication at or after the demand. Stores may keep milliseconds only.
func signedInSince(req AuthorizeRequest, ac AuthContext, have bool) bool {
	return have && !req.reauthSince.IsZero() && !ac.AuthTime.Before(req.reauthSince.Truncate(time.Millisecond))
}
