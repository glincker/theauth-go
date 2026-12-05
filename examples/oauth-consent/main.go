// Command oauth-consent runs a theauth authorization server whose consent screen is
// owned by the host: the user picks which scopes to grant and for how long. One process
// also plays the OAuth client. Storage is in memory.
package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"fmt"
	"html/template"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

//go:embed login.html
var loginPage []byte

var consentPage = template.Must(template.New("consent").Parse(`<!doctype html><title>Consent</title>
<h1>{{.Request.Client.Name}} wants access</h1>
<p>Redirects to {{.Request.Client.RedirectURI}}. Verified client: {{.Request.Client.Verified}}.</p>
<form method="post" action="/consent">
<input type="hidden" name="consent_ticket" value="{{.Ticket}}">
{{range .Request.RequestedScopes}}<label><input type="checkbox" name="scope" value="{{.}}" checked> {{.}}</label><br>
{{end}}<button name="decision" value="allow">Allow for one hour</button> <button name="decision" value="deny">Deny</button>
</form>`))

// pendingViews keeps what the consent page shows. The ticket is opaque to the host, so the
// ConsentHandler records the request and passes its own id in the consent URL.
type pendingViews struct {
	mu sync.Mutex
	m  map[string]theauth.ConsentRequest
}

func (p *pendingViews) put(r theauth.ConsentRequest) (string, error) {
	id, err := crypto.NewToken()
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[id] = r // a real app expires these with the ticket
	return id, nil
}

func (p *pendingViews) get(id string, user theauth.ULID) (theauth.ConsentRequest, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r, ok := p.m[id]
	return r, ok && r.User.ID == user
}

type app struct {
	handler  http.Handler
	client   theauth.RegisteredClient
	resource string
	close    func()
}

func main() {
	addr := envOr("ADDR", "localhost:8086")
	base := envOr("BASE_URL", "http://"+addr)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	a, err := newApp(context.Background(), base, key)
	if err != nil {
		log.Fatal(err)
	}
	defer a.close()
	slog.Info("open the demo in a browser", "url", base)
	if err := http.ListenAndServe(addr, a.handler); err != nil {
		log.Fatal(err)
	}
}

func newApp(ctx context.Context, base string, key []byte) (*app, error) {
	resource := base + "/files"
	views := &pendingViews{m: map[string]theauth.ConsentRequest{}}
	auth, err := theauth.New(theauth.Config{
		Storage:       memory.New(),
		BaseURL:       base,
		EncryptionKey: key,
		SecureCookie:  false, // plain http on localhost
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:             base,
			DisableRotation:    true,
			Resources:          []theauth.ProtectedResource{{Identifier: resource, Scopes: []string{"files.read", "files.write"}}},
			ConsentMaxGrantTTL: 24 * time.Hour,
			ConsentHandler: func(_ context.Context, r theauth.ConsentRequest) (theauth.ConsentDecision, error) {
				id, err := views.put(r)
				if err != nil {
					return theauth.ConsentDecision{}, err
				}
				return theauth.ConsentDecision{Action: theauth.ConsentInteract, RedirectToConsentURL: "/consent?view=" + id}, nil
			},
		},
	})
	if err != nil {
		return nil, err
	}
	redirectURI := base + "/callback"
	client, err := auth.RegisterClient(ctx, theauth.ClientRegistrationRequest{
		ClientName:              "Demo file client",
		RedirectURIs:            []string{redirectURI},
		TokenEndpointAuthMethod: theauth.ClientAuthSecretBasic,
	}, false)
	if err != nil {
		auth.Close()
		return nil, err
	}

	// The demo client keeps one PKCE verifier per state.
	var verifiers sync.Map

	r := chi.NewRouter()
	auth.Mount(r)
	r.Get("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(loginPage)
	})
	r.Get("/start", func(w http.ResponseWriter, req *http.Request) {
		verifier, err := crypto.NewCodeVerifier()
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		state, err := crypto.NewToken()
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		verifiers.Store(state, verifier)
		q := url.Values{
			"response_type": {"code"}, "client_id": {client.ClientID}, "redirect_uri": {redirectURI},
			"scope": {"files.read files.write"}, "state": {state}, "resource": {resource},
			"code_challenge": {crypto.CodeChallenge(verifier)}, "code_challenge_method": {"S256"},
		}
		http.Redirect(w, req, "/oauth/authorize?"+q.Encode(), http.StatusFound)
	})

	// The consent routes are the host's. CrossOriginProtection refuses forged form posts.
	r.Group(func(r chi.Router) {
		r.Use(http.NewCrossOriginProtection().Handler, auth.RequireAuth())
		r.Get("/consent", func(w http.ResponseWriter, req *http.Request) {
			u, _ := theauth.UserFromContext(req.Context())
			view, ok := views.get(req.URL.Query().Get("view"), u.ID)
			if !ok {
				http.Error(w, "unknown consent request, start again", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
			if err := consentPage.Execute(w, map[string]any{"Request": view, "Ticket": req.URL.Query().Get("consent_ticket")}); err != nil {
				slog.Error("render consent", "err", err)
			}
		})
		r.Post("/consent", func(w http.ResponseWriter, req *http.Request) {
			if err := req.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			dec := theauth.ConsentDecision{Action: theauth.ConsentDeny}
			if req.PostForm.Get("decision") == "allow" {
				dec = theauth.ConsentDecision{Action: theauth.ConsentApprove, GrantedScopes: req.PostForm["scope"], MaxTTL: time.Hour}
			}
			u, _ := theauth.UserFromContext(req.Context())
			// The ticket is bound to the browser session that started the request, so pass it on.
			sess, _ := theauth.SessionFromContext(req.Context())
			ctx := theauth.WithAuthContext(req.Context(), theauth.AuthContext{
				SessionID: sess.ID.String(), AuthTime: sess.AuthTime, AMR: sess.AuthMethods,
			})
			res, err := auth.CompleteConsent(ctx, req.PostForm.Get("consent_ticket"), dec, u)
			if err != nil {
				http.Error(w, "consent expired or invalid, start again", http.StatusBadRequest)
				return
			}
			http.Redirect(w, req, res.RedirectURL, http.StatusFound)
		})
	})

	r.Get("/callback", func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		verifier, ok := verifiers.LoadAndDelete(q.Get("state"))
		if !ok {
			http.Error(w, "unknown state", http.StatusBadRequest)
			return
		}
		if e := q.Get("error"); e != "" {
			_, _ = fmt.Fprintln(w, "authorization refused")
			return
		}
		tok, err := auth.ExchangeAuthorizationCode(req.Context(), theauth.TokenRequest{
			GrantType: theauth.GrantTypeAuthorizationCode, ClientID: client.ClientID, ClientSecret: client.ClientSecret,
			Code: q.Get("code"), CodeVerifier: verifier.(string), RedirectURI: redirectURI,
		})
		if err != nil {
			http.Error(w, "token exchange failed", http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, "granted scope=%q expires_in=%d\n", tok.Scope, tok.ExpiresIn)
	})

	return &app{handler: r, client: client, resource: resource, close: auth.Close}, nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
