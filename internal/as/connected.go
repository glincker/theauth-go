package as

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/cimd"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/oklog/ulid/v2"
)

// connected.go holds connected apps: listing a user's grants, revoking one (user, client) and the
// watermark checks every path that mints or validates user tokens runs.

// ConnectedAppsConfig is the validated connected apps setting. Nil turns the feature off.
type ConnectedAppsConfig struct {
	ClockSkew             time.Duration
	MaxApps               int
	MaxClientIDLength     int
	MetadataTimeout       time.Duration
	MetadataLookupTimeout time.Duration
	MetadataConcurrency   int
}

const (
	defaultConnectedSkew     = 2 * time.Second
	defaultConnectedMaxApps  = 200
	defaultConnectedMetadata = 5 * time.Second
	defaultConnectedLookup   = 2 * time.Second
	defaultConnectedParallel = 8
	// defaultConnectedClientID bounds client ids, and so watermark keys, with connected apps on.
	defaultConnectedClientID = 1024
	connectedRevokeNote      = "connected app revoked"
)

func applyConnectedAppsDefaults(c *ConnectedAppsConfig) {
	switch {
	case c.ClockSkew == 0:
		c.ClockSkew = defaultConnectedSkew
	case c.ClockSkew < 0:
		c.ClockSkew = 0
	}
	if c.MaxApps <= 0 {
		c.MaxApps = defaultConnectedMaxApps
	}
	if c.MaxClientIDLength <= 0 {
		c.MaxClientIDLength = defaultConnectedClientID
	}
	if c.MetadataTimeout <= 0 {
		c.MetadataTimeout = defaultConnectedMetadata
	}
	if c.MetadataLookupTimeout <= 0 {
		c.MetadataLookupTimeout = defaultConnectedLookup
	}
	if c.MetadataConcurrency <= 0 {
		c.MetadataConcurrency = defaultConnectedParallel
	}
}

func (s *Service) grants() (ConnectedAppStorage, bool) {
	if s == nil || s.Cfg.ConnectedApps == nil {
		return nil, false
	}
	st, ok := s.Storage.(ConnectedAppStorage)
	return st, ok
}

// ListConnectedApps returns the clients holding a live refresh token for the user.
func (s *Service) ListConnectedApps(ctx context.Context, userID models.ULID) (models.ConnectedAppList, error) {
	store, ok := s.grants()
	if !ok {
		return models.ConnectedAppList{}, errors.New("theauth: connected apps are not enabled")
	}
	rows, err := store.ListUserOAuthGrants(ctx, userID, time.Now().UTC())
	if err != nil {
		return models.ConnectedAppList{}, fmt.Errorf("list oauth grants: %w", err)
	}
	byClient := map[string]*models.ConnectedApp{}
	for _, r := range rows {
		app := byClient[r.ClientID]
		if app == nil {
			app = &models.ConnectedApp{ClientID: r.ClientID, Scopes: []string{}, Resources: []string{}, FirstAuthorizedAt: r.FirstIssuedAt}
			byClient[r.ClientID] = app
		}
		if r.FirstIssuedAt.Before(app.FirstAuthorizedAt) {
			app.FirstAuthorizedAt = r.FirstIssuedAt
		}
		if r.IssuedAt.After(app.LastIssuedAt) {
			app.LastIssuedAt = r.IssuedAt
		}
		if r.ExpiresAt.After(app.ExpiresAt) {
			app.ExpiresAt = r.ExpiresAt
		}
		app.Scopes = append(app.Scopes, r.Scope...)
		if r.Resource != "" {
			app.Resources = append(app.Resources, r.Resource)
		}
	}
	out := models.ConnectedAppList{Apps: make([]models.ConnectedApp, 0, len(byClient))}
	for _, app := range byClient {
		app.Scopes, app.Resources = sortedUnique(app.Scopes), sortedUnique(app.Resources)
		out.Apps = append(out.Apps, *app)
	}
	sort.Slice(out.Apps, func(i, j int) bool {
		a, b := out.Apps[i], out.Apps[j]
		if !a.LastIssuedAt.Equal(b.LastIssuedAt) {
			return a.LastIssuedAt.After(b.LastIssuedAt)
		}
		return a.ClientID < b.ClientID
	})
	if n := s.Cfg.ConnectedApps.MaxApps; len(out.Apps) > n {
		out.Apps, out.Truncated = out.Apps[:n], true
	}
	s.describeConnectedApps(ctx, out.Apps)
	return out, nil
}

// describeConnectedApps resolves client metadata. Stored clients use the request context. Metadata
// documents are fetched in parallel, each under its own deadline and all under a shared one, so one
// unreachable host neither stalls the listing nor costs the other apps their names.
func (s *Service) describeConnectedApps(ctx context.Context, apps []models.ConnectedApp) {
	cfg := s.Cfg.ConnectedApps
	mctx, cancel := context.WithTimeout(ctx, cfg.MetadataTimeout)
	defer cancel()
	slots := make(chan struct{}, cfg.MetadataConcurrency)
	var wg sync.WaitGroup
	for i := range apps {
		app := &apps[i]
		if !cimd.LooksLikeCIMD(app.ClientID) {
			s.describeConnectedApp(ctx, app)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-mctx.Done():
			}
			if mctx.Err() != nil {
				undescribedApp(app)
				return
			}
			lctx, done := context.WithTimeout(mctx, cfg.MetadataLookupTimeout)
			defer done()
			s.describeConnectedApp(lctx, app)
		}()
	}
	wg.Wait()
}

// undescribedApp sets what a listing shows for a client it could not resolve.
func undescribedApp(app *models.ConnectedApp) {
	app.ClientName, app.Source = app.ClientID, models.ConnectedAppSourceUnknown
	if cimd.LooksLikeCIMD(app.ClientID) {
		app.Source = models.ConnectedAppSourceCIMD
	}
}

// describeConnectedApp fills client metadata, falling back to the client id when it cannot.
func (s *Service) describeConnectedApp(ctx context.Context, app *models.ConnectedApp) {
	undescribedApp(app)
	isURL := cimd.LooksLikeCIMD(app.ClientID)
	c, err := s.ResolveClient(ctx, app.ClientID)
	if err != nil || c == nil {
		return
	}
	switch {
	case isURL:
		app.Verified = true
	case c.AnonymousRegistered || (c.Owner == (models.ClientOwner{}) && strings.HasPrefix(c.ClientID, dcrClientIDPrefix)):
		app.Source = models.ConnectedAppSourceDCR
	default:
		app.Source = models.ConnectedAppSourceRegistered
	}
	if c.ClientName != "" {
		app.ClientName = c.ClientName
	}
	app.ClientURI, app.LogoURI = webURI(c.ClientURI), webURI(c.LogoURI)
}

// webURI drops client supplied URIs a page must never link or load, such as javascript: URLs.
func webURI(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	return raw
}

func sortedUnique(in []string) []string {
	slices.Sort(in)
	return slices.Compact(in)
}

// RevokeConnectedApp ends everything the user granted to clientID. When storage holds nothing for
// the client it still writes a finished watermark, since some grants store no row, and returns
// ErrConnectedAppNotFound. The watermark is written before anything is removed, so a later failure
// still refuses the old evidence; it stays unfinished until a call completes, which can be retried.
func (s *Service) RevokeConnectedApp(ctx context.Context, userID models.ULID, clientID string) (models.ConnectedAppRevokeResult, error) {
	var res models.ConnectedAppRevokeResult
	store, ok := s.grants()
	if !ok {
		return res, errors.New("theauth: connected apps are not enabled")
	}
	if clientID == "" || len(clientID) > s.Cfg.ConnectedApps.MaxClientIDLength || !utf8.ValidString(clientID) || strings.ContainsRune(clientID, 0) {
		return res, models.ErrConnectedAppNotFound
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	cutoff := now.Add(-s.Cfg.AccessTokenTTL - s.Cfg.ConnectedApps.ClockSkew)
	// A failed existence check counts as "something may exist": revoke anyway and report the error.
	found, checkErr := s.holdsGrant(ctx, store, userID, clientID, now, cutoff)
	mark := models.OAuthGrantRevocation{UserID: userID, ClientID: clientID, RevokedAt: now, ExpiresAt: now.Add(s.watermarkLifetime())}
	nothing := checkErr == nil && !found
	if nothing {
		mark.CompletedAt = now
	}
	if err := store.PutOAuthGrantRevocation(ctx, mark); err != nil {
		return res, fmt.Errorf("write revocation watermark: %w", err)
	}
	if nothing {
		// Cached introspection answers re-read the watermark, so the cache stays.
		return res, models.ErrConnectedAppNotFound
	}
	defer s.purgeIntrospectCache()

	errs := []error{checkErr}
	codes, err := store.DeleteUserClientAuthorizationCodes(ctx, userID, clientID)
	if err != nil {
		errs = append(errs, fmt.Errorf("delete authorization codes: %w", err))
	}
	refresh, err := store.RevokeUserClientRefreshTokens(ctx, userID, clientID, connectedRevokeNote, now)
	if err != nil {
		errs = append(errs, fmt.Errorf("revoke refresh tokens: %w", err))
	}
	refs, err := store.UserClientTokenRefs(ctx, userID, clientID, now, cutoff)
	if err != nil {
		errs = append(errs, fmt.Errorf("list access tokens: %w", err))
	}
	var jtis []string
	for _, ref := range refs {
		if ref.JTI == "" || ref.IssuedAt.Before(cutoff) {
			continue
		}
		jtis = append(jtis, ref.JTI)
		if derr := s.denyAccessJTI(ctx, ref.JTI, ref.IssuedAt.Add(s.Cfg.AccessTokenTTL+time.Second)); derr != nil {
			errs = append(errs, fmt.Errorf("denylist access token: %w", derr))
			break
		}
	}
	if len(jtis) > 0 {
		if _, oerr := store.RevokeOpaqueAccessTokensByJTI(ctx, clientID, jtis, now); oerr != nil {
			errs = append(errs, fmt.Errorf("revoke opaque access tokens: %w", oerr))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return res, err
	}
	mark.CompletedAt = now
	if err := store.PutOAuthGrantRevocation(ctx, mark); err != nil {
		return res, fmt.Errorf("finish revocation watermark: %w", err)
	}
	res = models.ConnectedAppRevokeResult{
		ClientID: clientID, RevokedAt: now, AccessTokens: models.ConnectedAppAccessExpireNaturally,
		RefreshTokensRevoked: refresh, CodesDeleted: codes,
	}
	if s.denylist() != nil {
		res.AccessTokens = models.ConnectedAppAccessRevoked
	}
	return res, nil
}

// holdsGrant reports whether there is anything to revoke: an unfinished revocation, a usable code
// or refresh token, or other evidence dated after the last finished revocation.
func (s *Service) holdsGrant(ctx context.Context, store ConnectedAppStorage, userID models.ULID, clientID string, now, cutoff time.Time) (bool, error) {
	prior, err := store.OAuthGrantRevocationByUserClient(ctx, userID, clientID)
	switch {
	case errors.Is(err, models.ErrStorageNotFound):
		prior = nil
	case err != nil:
		return false, fmt.Errorf("read grant revocation: %w", err)
	case prior.CompletedAt.Before(prior.RevokedAt):
		return true, nil
	}
	evidence, err := store.UserOAuthGrantEvidence(ctx, userID, now, cutoff)
	if err != nil {
		return false, fmt.Errorf("check for a grant: %w", err)
	}
	for _, e := range evidence {
		if e.ClientID == clientID && (e.Pending || prior == nil || e.IssuedAt.After(prior.RevokedAt)) {
			return true, nil
		}
	}
	return false, nil
}

// BeginUserGrantRevocation writes the user wide watermark, which refuses evidence of every client
// issued so far, including tokens no stored row names. It returns the clients the user has stored
// evidence for, so the caller can revoke each; the list is returned even when the write fails.
func (s *Service) BeginUserGrantRevocation(ctx context.Context, userID models.ULID) ([]string, error) {
	store, ok := s.grants()
	if !ok {
		return nil, errors.New("theauth: connected apps are not enabled")
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	var errs []error
	mark := models.OAuthGrantRevocation{UserID: userID, RevokedAt: now, ExpiresAt: now.Add(s.watermarkLifetime())}
	if err := store.PutOAuthGrantRevocation(ctx, mark); err != nil {
		errs = append(errs, fmt.Errorf("write user revocation watermark: %w", err))
	}
	s.purgeIntrospectCache()
	evidence, err := store.UserOAuthGrantEvidence(ctx, userID, now, now.Add(-s.Cfg.AccessTokenTTL-s.Cfg.ConnectedApps.ClockSkew))
	if err != nil {
		errs = append(errs, fmt.Errorf("list granted clients: %w", err))
	}
	ids := make([]string, 0, len(evidence))
	for _, e := range evidence {
		ids = append(ids, e.ClientID)
	}
	return sortedUnique(ids), errors.Join(errs...)
}

// watermarkLifetime covers the longest lived evidence a revoked grant can have left behind.
func (s *Service) watermarkLifetime() time.Duration {
	d := max(s.Cfg.RefreshTokenTTL, s.Cfg.AccessTokenTTL, s.Cfg.AuthorizationCodeTTL)
	if s.Cfg.DeviceAuthorization != nil {
		d = max(d, s.Cfg.DeviceAuthorization.ExpiresIn)
	}
	if s.Cfg.CIBA != nil {
		d = max(d, s.Cfg.CIBA.DefaultExpiry, s.Cfg.CIBA.MaxRequestedExpiry)
	}
	return d + s.Cfg.ConnectedApps.ClockSkew
}

// checkGrant returns refusal when the evidence issued at issuedAt predates the user's revocation of
// the client, or of every client. A watermark read failure is returned as is, so callers fail closed.
func (s *Service) checkGrant(ctx context.Context, userID *models.ULID, clientID string, issuedAt time.Time, refusal error) error {
	store, ok := s.grants()
	if !ok || userID == nil {
		return nil
	}
	keys := []string{""}
	if clientID != "" {
		keys = append(keys, clientID)
	}
	for _, key := range keys {
		w, err := store.OAuthGrantRevocationByUserClient(ctx, *userID, key)
		if errors.Is(err, models.ErrStorageNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read grant revocation: %w", err)
		}
		if !issuedAt.After(w.RevokedAt.Add(s.Cfg.ConnectedApps.ClockSkew)) {
			return refusal
		}
	}
	return nil
}

// checkTokenGrant is checkGrant for an access token claim set. Non user subjects pass.
func (s *Service) checkTokenGrant(ctx context.Context, sub, clientID, jti string, iat int64, refusal error) error {
	uid, err := parseULID(sub)
	if err != nil {
		return nil
	}
	return s.checkGrant(ctx, &uid, clientID, tokenIssuedAt(jti, iat), refusal)
}

// knownGrantClient returns the stored spelling of the unauthenticated client_id of a plain
// jwt-bearer request. With connected apps on it must name a client, or anyone could invent apps.
func (s *Service) knownGrantClient(ctx context.Context, clientID string) (string, error) {
	if _, ok := s.grants(); !ok {
		return clientID, nil
	}
	// ResolveClient refuses ids over MaxClientIDLength.
	c, err := s.ResolveClient(ctx, clientID)
	if err != nil || c == nil {
		return "", models.ErrOAuthInvalidClient
	}
	return c.ClientID, nil
}

// tokenIssuedAt refines the whole second iat with the millisecond time of our ULID jti, so a token
// issued right after a revocation is not mistaken for an older one.
func tokenIssuedAt(jti string, iat int64) time.Time {
	if iat == 0 {
		return time.Time{}
	}
	at := time.Unix(iat, 0)
	id, err := ulid.ParseStrict(jti)
	if err != nil {
		return at
	}
	if t := ulid.Time(id.Time()); !t.Before(at) && t.Before(at.Add(time.Second)) {
		return t
	}
	return at
}

// cachedGrantLive re-reads the watermark for a cached active introspection, since another instance
// may have revoked the grant.
func (s *Service) cachedGrantLive(ctx context.Context, resp *IntrospectionResponse, token string) bool {
	if _, ok := s.grants(); !ok {
		return true
	}
	if resp.TokenType != "refresh_token" {
		return s.checkTokenGrant(ctx, resp.Sub, resp.ClientID, resp.Jti, resp.Iat, models.ErrOAuthInvalidGrant) == nil
	}
	rt, err := s.Storage.RefreshTokenByHash(ctx, crypto.HashToken(token))
	return err == nil && s.checkGrant(ctx, rt.UserID, rt.ClientID, rt.IssuedAt, models.ErrOAuthInvalidGrant) == nil
}

// checkBackchannelGrant dates an approved CIBA request by the tokens its approval minted.
func (s *Service) checkBackchannelGrant(ctx context.Context, row models.BackchannelRequest) error {
	if _, ok := s.grants(); !ok || row.UserID == nil {
		return nil
	}
	issued := row.CreatedAt
	if row.RefreshToken != "" {
		rt, err := s.Storage.RefreshTokenByHash(ctx, crypto.HashToken(row.RefreshToken))
		switch {
		case err == nil:
			issued = rt.IssuedAt
		case !errors.Is(err, models.ErrStorageNotFound):
			return fmt.Errorf("read backchannel refresh token: %w", err)
		}
	}
	return s.checkGrant(ctx, row.UserID, row.ClientID, issued, models.ErrOAuthInvalidGrant)
}

// discardAccessToken kills an access token that was signed while its grant was being revoked. The
// token is never returned, so failures are only logged.
func (s *Service) discardAccessToken(ctx context.Context, access, jti string, exp time.Time) {
	ctx = context.WithoutCancel(ctx)
	if err := s.denyAccessJTI(ctx, jti, exp); err != nil {
		slog.Warn("theauth: denylist of a discarded access token failed", "err", err.Error())
	}
	if store, ok := s.opaqueStore(); ok && strings.Count(access, ".") != 2 {
		if err := store.RevokeOpaqueAccessToken(ctx, crypto.HashToken(access)); err != nil {
			slog.Warn("theauth: revoke of a discarded opaque token failed", "err", err.Error())
		}
	}
}
