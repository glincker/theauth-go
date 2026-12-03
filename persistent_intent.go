package theauth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
	oauthhandlers "github.com/glincker/theauth-go/v2/internal/oauth/handlers"
	webauthnhandlers "github.com/glincker/theauth-go/v2/internal/webauthn/handlers"
)

// Flow kinds an intent cookie can be bound to.
const (
	flowOAuth     = "oauth"
	flowPasskey   = "passkey"
	flowMFA       = "mfa"
	flowMagicLink = "magic_link"
)

// rememberStage places a sign-in route in its flow. start routes begin a flow and drop any earlier
// intent; cont routes may pick up the intent of their own flow. Other routes do neither.
func rememberStage(method, path string) (kind string, start, cont bool) {
	has := func(s string) bool { return strings.HasSuffix(path, s) }
	switch method {
	case "password":
		return flowMFA, has("/signin") || has("/signup"), false
	case "magic_link":
		return flowMagicLink, !has("/verify"), has("/verify")
	case "oauth":
		return flowOAuth, has("/start"), has("/callback")
	case "passkey":
		return flowPasskey, has("/login/begin"), has("/login/finish")
	case "mfa":
		return flowMFA, false, has("/totp/verify") || has("/totp/recovery")
	case "saml":
		// The ACS post is cross-site and never carries the intent, so SAML sets none.
		return "", has("/login"), false
	}
	return "", false, false
}

// flowCookie names the cookie that ties the later steps of a flow to the browser's first one.
func (a *TheAuth) flowCookie(kind string) string {
	switch kind {
	case flowOAuth:
		return oauthhandlers.StateCookieName
	case flowPasskey:
		return webauthnhandlers.ChallengeCookieName
	case flowMFA:
		return a.cookieName
	}
	return ""
}

// startBinding is the value the flow that w just started is tied to, or "" when none exists.
func (a *TheAuth) startBinding(kind, email string, h http.Header) string {
	if kind == flowMagicLink {
		return email
	}
	name := a.flowCookie(kind)
	for _, c := range (&http.Response{Header: h}).Cookies() {
		if name != "" && c.Name == name && c.MaxAge >= 0 {
			return c.Value
		}
	}
	return ""
}

func (a *TheAuth) intentSign(parts ...string) string {
	m := hmac.New(sha256.New, a.persist.cfg.Secret)
	m.Write([]byte("theauth.persist.v2|" + strings.Join(parts, "|")))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a *TheAuth) bindDigest(kind, value string) string { return a.intentSign("bind", kind, value) }

// The intent cookie carries the remember choice to a later step of the same flow. It is signed,
// short-lived, bound to that flow and holds no credential.
func (a *TheAuth) setIntentCookie(w http.ResponseWriter, kind, binding string) {
	exp := time.Now().Add(rememberIntentTTL)
	s, d := strconv.FormatInt(exp.Unix(), 10), a.bindDigest(kind, binding)
	v := strings.Join([]string{s, kind, d, a.intentSign("intent", s, kind, d)}, ".")
	a.rememberCookiePolicy().Set(w, a.persist.intent, v, a.intentPath(), exp)
}

func (a *TheAuth) clearIntentCookie(w http.ResponseWriter) {
	a.rememberCookiePolicy().Clear(w, a.persist.intent, a.intentPath())
}

func (a *TheAuth) hasIntentCookie(r *http.Request) bool {
	_, err := r.Cookie(a.persist.intent)
	return err == nil
}

// intentFor reports whether r carries a live intent for this flow. A magic link has no browser
// side binding, so its email digest is returned and checked against the user who signs in.
func (a *TheAuth) intentFor(r *http.Request, kind string) (emailDigest string, ok bool) {
	c, err := r.Cookie(a.persist.intent)
	if err != nil {
		return "", false
	}
	p := strings.Split(c.Value, ".")
	if len(p) != 4 || p[1] != kind || !hmac.Equal([]byte(p[3]), []byte(a.intentSign("intent", p[0], p[1], p[2]))) {
		return "", false
	}
	if n, err := strconv.ParseInt(p[0], 10, 64); err != nil || time.Now().Unix() >= n {
		return "", false
	}
	if kind == flowMagicLink {
		return p[2], true
	}
	fc, err := r.Cookie(a.flowCookie(kind))
	if err != nil || !hmac.Equal([]byte(p[2]), []byte(a.bindDigest(kind, fc.Value))) {
		return "", false
	}
	return "", true
}

// intentEmailMatches checks a magic link intent against the user the session belongs to.
func (a *TheAuth) intentEmailMatches(ctx context.Context, sess models.Session, digest string) bool {
	u, err := a.storage.UserByID(ctx, sess.UserID)
	if err != nil {
		return false
	}
	return hmac.Equal([]byte(digest), []byte(a.bindDigest(flowMagicLink, a.normalizeEmail(u.Email))))
}

// peekBody buffers the start of the request body and restores it for the handler.
func peekBody(r *http.Request) ([]byte, bool) {
	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return nil, false
	}
	buf, err := io.ReadAll(io.LimitReader(r.Body, rememberPeekLimit+1))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(buf), r.Body), r.Body}
	return buf, err == nil && len(buf) <= rememberPeekLimit
}

// requestedEmail reads the address of a magic link request the way its handler does.
func (a *TheAuth) requestedEmail(r *http.Request) string {
	buf, ok := peekBody(r)
	if !ok {
		return ""
	}
	var body struct {
		Email string `json:"email"`
	}
	if json.NewDecoder(bytes.NewReader(buf)).Decode(&body) != nil {
		if q, err := url.ParseQuery(string(buf)); err == nil {
			body.Email = q.Get("email")
		}
	}
	addr, err := mail.ParseAddress(a.normalizeEmail(body.Email))
	if err != nil {
		return ""
	}
	return a.normalizeEmail(addr.Address)
}
