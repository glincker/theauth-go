// Command mcp-server runs two things an MCP deployment needs: a theauth authorization
// server (OAuth 2.1 with PKCE and dynamic client registration) and a resource server
// guarded by the mcpresource module, which publishes RFC 9728 metadata. Storage is in memory.
package main

import (
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/glincker/theauth-go/mcpresource"
	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

const scopeRead = "files.read"

//go:embed login.html
var loginPage []byte

type options struct {
	issuer            string // authorization server base URL
	resource          string // protected resource URL, ending in /mcp
	registrationToken string
	key               []byte
	// client reaches the authorization server from the resource server. Nil uses the default.
	client *http.Client
}

func main() {
	asAddr := envOr("AS_ADDR", "localhost:8090")
	rsAddr := envOr("MCP_ADDR", "localhost:8091")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	o := options{
		issuer:            envOr("ISSUER", "http://"+asAddr),
		resource:          envOr("MCP_RESOURCE", "http://"+rsAddr+"/mcp"),
		registrationToken: envOr("REGISTRATION_TOKEN", "demo-registration-token"),
		key:               key,
	}
	authz, closeAuth, err := newAuthServer(o)
	if err != nil {
		log.Fatal(err)
	}
	defer closeAuth()
	rs, err := newResourceServer(o)
	if err != nil {
		log.Fatal(err)
	}
	go func() { log.Fatal(http.ListenAndServe(asAddr, authz)) }()
	slog.Info("listening", "issuer", o.issuer, "resource", o.resource)
	if err := http.ListenAndServe(rsAddr, rs); err != nil {
		log.Fatal(err)
	}
}

func newAuthServer(o options) (http.Handler, func(), error) {
	a, err := theauth.New(theauth.Config{
		Storage:       memory.New(),
		BaseURL:       o.issuer,
		EncryptionKey: o.key,
		SecureCookie:  false, // plain http on localhost
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:             o.issuer,
			DisableRotation:    true,
			Resources:          []theauth.ProtectedResource{{Identifier: o.resource, Scopes: []string{scopeRead}}},
			RegistrationTokens: []string{o.registrationToken},
		},
	})
	if err != nil {
		return nil, nil, err
	}
	r := chi.NewRouter()
	a.Mount(r)
	r.Get("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(loginPage)
	})
	return r, a.Close, nil
}

func newResourceServer(o options) (http.Handler, error) {
	u, err := url.Parse(o.resource)
	if err != nil {
		return nil, err
	}
	opts := []mcpresource.Option{mcpresource.WithJWKS(o.issuer + "/oauth/jwks"), mcpresource.WithIssuer(strings.TrimRight(o.issuer, "/"))}
	if o.client != nil {
		opts = append(opts, mcpresource.WithHTTPClient(o.client))
	}
	v := mcpresource.New(o.resource, opts...)

	mux := http.NewServeMux()
	// RFC 9728: the metadata path is the well-known prefix followed by the resource path.
	mux.HandleFunc("GET /.well-known/oauth-protected-resource"+u.Path, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"resource":                 o.resource,
			"authorization_servers":    []string{o.issuer},
			"scopes_supported":         []string{scopeRead},
			"bearer_methods_supported": []string{"header"},
		})
	})
	whoami := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := v.Principal(r.Context())
		if !ok {
			http.Error(w, "no principal", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"subject": p.Subject, "scope": p.Scope})
	})
	mux.Handle(u.Path, v.Middleware(v.RequireScope(scopeRead)(whoami)))
	return mux, nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
