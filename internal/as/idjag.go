package as

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/internal/jwt"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
)

// idjag.go implements the Identity Assertion JWT Authorization Grant
// (draft-ietf-oauth-identity-assertion-authz-grant) in two halves: issuing an ID-JAG through token
// exchange, and redeeming one from a trusted issuer at the jwt-bearer grant.

const (
	defaultIDJAGTTL = 5 * time.Minute
	maxIDJAGTTL     = 10 * time.Minute
)

// IDJAGConfig enables ID-JAG issuing and redemption.
type IDJAGConfig struct {
	// Audiences lists the AS issuer URLs an ID-JAG may be addressed to. Requests for any other
	// audience are refused.
	Audiences []string

	// TTL is the lifetime of an issued ID-JAG (default 5 minutes, at most 10).
	TTL time.Duration
}

func validateIDJAG(cfg *Config) error {
	c := cfg.IDJAG
	if c == nil {
		return nil
	}
	for _, a := range c.Audiences {
		u, err := url.Parse(a)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("theauth: IDJAG.Audiences: %q must be an https issuer URL", a)
		}
	}
	switch {
	case c.TTL < 0, c.TTL > maxIDJAGTTL:
		return fmt.Errorf("theauth: IDJAG.TTL must be between 0 and %s", maxIDJAGTTL)
	case c.TTL == 0:
		c.TTL = defaultIDJAGTTL
	}
	return nil
}

// exchangeForIDJAG implements the issuing half. The subject token is an access token this server
// issued to the client.
func (s *Service) exchangeForIDJAG(ctx context.Context, req TokenExchangeRequest) (resp TokenResponse, err error) {
	cfg := s.Cfg.IDJAG
	if cfg == nil || len(cfg.Audiences) == 0 {
		return TokenResponse{}, models.ErrOAuthUnsupportedGrantType
	}
	ctx, span, timer := s.startTokenSpan(ctx, "token-exchange-id-jag")
	defer func() { s.finishTokenSpan(span, timer, "token-exchange-id-jag", err) }()
	client, err := s.AuthenticateClient(ctx, req.ClientID, req.ClientSecret)
	if err != nil {
		return TokenResponse{}, err
	}
	// An agent client must be live here as on its other grants. Only "no agent" skips the check.
	agent, err := s.Storage.AgentByClientID(ctx, client.ClientID)
	switch {
	case errors.Is(err, models.ErrStorageNotFound), errors.Is(err, models.ErrAgentNotFound):
		agent = nil
	case err != nil:
		return TokenResponse{}, fmt.Errorf("load client agent: %w", err)
	}
	if agent != nil {
		if aerr := s.checkAgentUsable(ctx, agent, s.now()); aerr != nil {
			return TokenResponse{}, aerr
		}
	}
	if req.SubjectToken == "" {
		return TokenResponse{}, models.ErrOAuthInvalidRequest
	}
	if req.SubjectTokenType != "" && req.SubjectTokenType != models.TokenTypeAccessToken {
		return TokenResponse{}, models.ErrOAuthInvalidRequest
	}
	if req.Audience == "" || !stringIn(cfg.Audiences, req.Audience) {
		return TokenResponse{}, models.ErrOAuthInvalidResource
	}
	if req.Resource != "" {
		u, perr := url.Parse(req.Resource)
		if perr != nil || !u.IsAbs() || u.Fragment != "" {
			return TokenResponse{}, models.ErrOAuthInvalidResource
		}
	}
	now := s.Cfg.Clock.Now().UTC()
	subject, err := s.idJAGSubject(ctx, req.SubjectToken, now)
	if err != nil {
		return TokenResponse{}, err
	}
	if subject.ClientID != client.ClientID || strings.HasPrefix(subject.Sub, models.AgentSubjectPrefix) || subject.Sub == "" {
		return TokenResponse{}, models.ErrSubjectTokenInvalid
	}
	subjectGrant := func() error {
		if err := s.checkSubjectAuthority(ctx, subject, now); err != nil {
			return err
		}
		return s.checkTokenGrant(ctx, subject.Sub, subject.ClientID, subject.Jti, subject.Iat, models.ErrSubjectTokenInvalid)
	}
	if err := subjectGrant(); err != nil {
		return TokenResponse{}, err
	}
	if jkt := cnfJKT(subject.Extra); jkt != "" {
		proof, perr := s.dpopThumbprintForRequest(TokenRequest{
			ClientID: client.ClientID, DPoPProof: req.DPoPProof,
			HTTPMethod: req.HTTPMethod, HTTPURL: req.HTTPURL,
		})
		if perr != nil {
			return TokenResponse{}, perr
		}
		if proof == "" || !jktEqual(proof, jkt) {
			return TokenResponse{}, fmt.Errorf("%w: subject token is DPoP-bound, matching proof required", ErrDPoPInvalid)
		}
	}
	scope := scopeSplit(subject.Scope)
	if len(req.Scope) > 0 {
		if !scopeSubset(req.Scope, scope) {
			return TokenResponse{}, models.ErrOAuthInvalidScope
		}
		scope = req.Scope
	}
	var gated models.AgentMintResult
	exp := now.Add(cfg.TTL)
	if agent != nil {
		resource := req.Resource
		if resource == "" {
			resource = req.Audience
		}
		if gated, err = s.gateMint(ctx, *agent, models.AgentMintTokenExchange, resource, scope, len(req.Scope) > 0, append([]string{}, agent.Scope...)); err != nil {
			return TokenResponse{}, err
		}
		scope = gated.Scopes
		exp = capExpiry(exp, agentExpiryBound(agent))
	}
	if subjectExp := time.Unix(subject.Exp, 0); subjectExp.Before(exp) {
		exp = subjectExp
	}
	claims := jwt.Claims{
		Iss:      s.Cfg.Issuer,
		Sub:      subject.Sub,
		Aud:      req.Audience,
		Exp:      exp.Unix(),
		Iat:      now.Unix(),
		Jti:      ulid.New().String(),
		ClientID: client.ClientID,
		Scope:    scopeJoin(scope),
	}
	if req.Resource != "" {
		claims.Extra = map[string]any{"resource": req.Resource}
	}
	auditMeta := map[string]any{"client_id": client.ClientID, "audience": req.Audience, "resource": req.Resource, "scope": scope, "jti": claims.Jti}
	// The policy ids stay in the audit event: the assertion leaves for another authorization server.
	addAgentPolicy(nil, auditMeta, gated)
	alg := s.defaultSigningAlg()
	key, signer, err := s.SigningKeyFor(ctx, alg)
	if err != nil {
		return TokenResponse{}, err
	}
	assertion, err := jwt.SignWith(claims, jwt.TypeIDJAG, key.KID, alg, signer)
	if err != nil {
		return TokenResponse{}, fmt.Errorf("sign id-jag: %w", err)
	}
	if err := subjectGrant(); err != nil {
		return TokenResponse{}, err
	}
	s.Audit.EmitAudit(ctx, "id_jag.issued", models.TargetRef{Type: "user", ID: subject.Sub}, auditMeta)
	return TokenResponse{
		AccessToken:     assertion,
		TokenType:       "N_A",
		ExpiresIn:       int(exp.Sub(now).Seconds()),
		Scope:           scopeJoin(scope),
		IssuedTokenType: models.TokenTypeIDJAG,
	}, nil
}

// idJAGSubject verifies the subject token as an unrevoked access token issued by this server.
func (s *Service) idJAGSubject(ctx context.Context, token string, now time.Time) (jwt.Claims, error) {
	var claims jwt.Claims
	if strings.Count(token, ".") == 2 {
		c, err := s.verifyAccessJWT(token, "", now)
		if err != nil {
			return jwt.Claims{}, models.ErrSubjectTokenInvalid
		}
		claims = c
		if s.accessJTIRevoked(ctx, claims.Jti) {
			return jwt.Claims{}, models.ErrSubjectTokenInvalid
		}
	} else {
		c, ok := s.lookupOpaqueClaims(ctx, token)
		if !ok {
			return jwt.Claims{}, models.ErrSubjectTokenInvalid
		}
		claims = c
	}
	if claims.Iss != s.Cfg.Issuer {
		return jwt.Claims{}, models.ErrSubjectTokenInvalid
	}
	// Neither restriction survives redemption of the assertion, so refuse rather than drop it.
	if _, ok := claims.Extra["authorization_details"]; ok {
		return jwt.Claims{}, models.ErrSubjectTokenInvalid
	}
	// A delegated token would become a plain user assertion, without its actor or resource limits.
	for _, k := range []string{"act", "delegation_grant_id"} {
		if _, ok := claims.Extra[k]; ok {
			return jwt.Claims{}, models.ErrSubjectTokenInvalid
		}
	}
	if cnf, known := confirmationOf(claims.Extra); !known || (cnf != nil && cnf.X5tS256 != "") {
		return jwt.Claims{}, models.ErrSubjectTokenInvalid
	}
	return claims, nil
}

// vetIDJAGRedemption applies the ID-JAG checks on top of a plain RFC 7523 assertion and returns the
// authenticated client id and the scope to grant.
func (s *Service) vetIDJAGRedemption(ctx context.Context, req TokenRequest, raw map[string]any) (string, []string, error) {
	if s.Cfg.IDJAG == nil {
		return "", nil, models.ErrOAuthInvalidGrant
	}
	client, err := s.AuthenticateClientFromRequest(ctx, req, s.tokenEndpointURL())
	if err != nil {
		return "", nil, err
	}
	if cid, _ := raw["client_id"].(string); cid == "" || cid != client.ClientID {
		return "", nil, models.ErrOAuthInvalidGrant
	}
	if jti, _ := raw["jti"].(string); jti == "" {
		return "", nil, models.ErrOAuthInvalidGrant
	}
	if res, _ := raw["resource"].(string); res != "" && !s.sameResource(res, req.Resource) {
		return "", nil, models.ErrOAuthInvalidGrant
	}
	assertionScope := scopeSplit(stringClaim(raw, "scope"))
	scope := assertionScope
	if len(req.Scope) > 0 {
		if !scopeSubset(req.Scope, assertionScope) {
			return "", nil, models.ErrOAuthInvalidScope
		}
		scope = req.Scope
	}
	if len(scope) == 0 {
		return "", nil, models.ErrOAuthInvalidScope
	}
	resource, _, rerr := s.resolveResource(req.Resource)
	if rerr != nil {
		return "", nil, models.ErrOAuthInvalidResource
	}
	if _, err := validateScopeAgainstResource(scope, resource); err != nil {
		if errors.Is(err, models.ErrOAuthInvalidScope) {
			return "", nil, err
		}
		return "", nil, models.ErrOAuthInvalidScope
	}
	return client.ClientID, scope, nil
}

func stringClaim(raw map[string]any, key string) string {
	v, _ := raw[key].(string)
	return v
}

// sameResource reports whether the issued-for and presented resources name the same target.
// PathAudience and trailing slashes allow different spellings to match.
func (s *Service) sameResource(claimed, presented string) bool {
	if claimed == presented {
		return true
	}
	if presented == "" {
		return false
	}
	_, a, err := s.resolveResource(claimed)
	if err != nil {
		return false
	}
	_, b, err := s.resolveResource(presented)
	return err == nil && a == b
}
