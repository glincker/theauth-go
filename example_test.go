package theauth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
	"github.com/oklog/ulid/v2"
)

// ExampleTheAuth_Mount mounts the standard authentication routes onto a
// chi router. The routes appear under /auth (see Mount godoc for the
// complete list).
func ExampleTheAuth_Mount() {
	a, err := theauth.New(theauth.Config{
		Storage:      memory.New(),
		BaseURL:      "http://localhost:8080",
		SecureCookie: false,
	})
	if err != nil {
		panic(err)
	}
	defer a.Close()

	r := chi.NewRouter()
	a.Mount(r)
	fmt.Println("mounted")
	// Output: mounted
}

// ExampleTheAuth_Authn wraps a handler with the Authn middleware, which
// resolves the session cookie (when present) and attaches the user to the
// request context without rejecting anonymous traffic.
func ExampleTheAuth_Authn() {
	a, err := theauth.New(theauth.Config{
		Storage:      memory.New(),
		BaseURL:      "http://localhost:8080",
		SecureCookie: false,
	})
	if err != nil {
		panic(err)
	}
	defer a.Close()

	handler := a.Authn()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := theauth.UserFromContext(r.Context()); ok {
			_, _ = w.Write([]byte("authed"))
			return
		}
		_, _ = w.Write([]byte("anon"))
	}))
	_ = handler
	fmt.Println("wired")
	// Output: wired
}

// ExampleNew shows the minimum wiring required to construct a TheAuth
// instance. Storage and BaseURL are the only mandatory fields; everything
// else takes a documented default.
func ExampleNew() {
	a, err := theauth.New(theauth.Config{
		Storage:      memory.New(),
		BaseURL:      "http://localhost:8080",
		SecureCookie: false,
	})
	if err != nil {
		panic(err)
	}
	defer a.Close()
	fmt.Println("ready")
	// Output: ready
}

// ExampleTheAuth_CreateUser creates a user for an existing identity. A repeat call with the same
// email (in any letter case) returns the same user, and a different ID for that email is a typed
// conflict.
func ExampleTheAuth_CreateUser() {
	a, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost:8080"})
	if err != nil {
		panic(err)
	}
	defer a.Close()

	ctx := context.Background()
	first, _ := a.CreateUser(ctx, theauth.CreateUserInput{Email: "Ada@Example.com", Name: "Ada"})
	again, _ := a.CreateUser(ctx, theauth.CreateUserInput{Email: "ada@example.com"})
	fmt.Println(first.Email, first.ID == again.ID)

	_, err = a.CreateUser(ctx, theauth.CreateUserInput{Email: "ada@example.com", ID: ulid.Make()})
	fmt.Println(errors.Is(err, theauth.ErrUserEmailConflict))
	// Output:
	// ada@example.com true
	// true
}

// toolAbility maps each MCP tool to the ability a caller needs for it.
var toolAbility = map[string]string{
	"logs.read":     "logs:read",
	"deploy.create": "deploy:create",
}

// requireTool checks the per-tool ability on the resolved principal and
// reports who acted, human first and agent second.
func requireTool(next func(w http.ResponseWriter, r *http.Request, who string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := theauth.PrincipalFromContext(r.Context())
		if !ok {
			http.Error(w, "no principal", http.StatusUnauthorized)
			return
		}
		need, known := toolAbility[r.URL.Query().Get("tool")]
		if !known || !p.Has(need) {
			http.Error(w, "tool not permitted", http.StatusForbidden)
			return
		}
		var names []string
		for _, actor := range p.ActorChain() {
			names = append(names, actor.Kind)
		}
		next(w, r, strings.Join(names, ">"))
	}
}

// ExampleTheAuth_MintAgentToken runs a Go MCP-style tool endpoint behind an
// agent token: RequireAbility validates the bearer and re-evaluates the
// owner's abilities on every call, requireTool gates each tool, and
// WatchRevocationMiddleware drops the request when the credential is revoked.
func ExampleTheAuth_MintAgentToken() {
	ctx := context.Background()
	store := memory.New()
	var userHas = []string{"logs:read", "deploy:create"}
	a, err := theauth.New(theauth.Config{
		Storage: store, BaseURL: "http://localhost", SessionTTL: time.Hour, MagicLinkTTL: time.Minute,
		APITokens: &theauth.APITokensConfig{
			UserAbilities: func(context.Context, *theauth.User) ([]string, error) { return userHas, nil },
		},
	})
	if err != nil {
		panic(err)
	}
	defer a.Close()

	owner, _ := store.CreateUser(ctx, theauth.User{ID: ulid.Make(), Email: "dev@example.com", CreatedAt: time.Now(), UpdatedAt: time.Now()})
	secret, _, err := a.MintAgentToken(ctx, theauth.MintAgentTokenInput{
		UserID: owner.ID, AgentName: "claude-desktop", Abilities: []string{"logs:read", "deploy:create"},
	})
	if err != nil {
		panic(err)
	}

	r := chi.NewRouter()
	r.Group(func(r chi.Router) {
		r.Use(a.RequireAbility("logs:read"), a.WatchRevocationMiddleware(theauth.WatchOptions{PollInterval: 5 * time.Second}))
		r.Get("/mcp", requireTool(func(w http.ResponseWriter, _ *http.Request, who string) {
			_, _ = fmt.Fprint(w, "ok acting as ", who)
		}))
	})
	srv := httptest.NewServer(r)
	defer srv.Close()

	call := func(tool string) {
		req, _ := http.NewRequest("GET", srv.URL+"/mcp?tool="+tool, nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			panic(err)
		}
		defer func() { _ = resp.Body.Close() }()
		fmt.Println(tool, resp.StatusCode)
	}
	call("logs.read")
	call("deploy.create")
	userHas = []string{"logs:read"}
	call("deploy.create")
	// Output:
	// logs.read 200
	// deploy.create 200
	// deploy.create 403
}

// demoCaptcha accepts one fixed token. Use NewTurnstileVerifier, NewHCaptchaVerifier or
// NewRecaptchaVerifier with your provider secret.
type demoCaptcha struct{}

func (demoCaptcha) Verify(_ context.Context, in theauth.CaptchaInput) error {
	if in.Token != "solved" {
		return errors.New("not solved")
	}
	return nil
}

func ExampleCaptchaConfig() {
	a, err := theauth.New(theauth.Config{
		Storage: memory.New(),
		BaseURL: "http://localhost",
		Captcha: &theauth.CaptchaConfig{Verifier: demoCaptcha{}},
	})
	if err != nil {
		panic(err)
	}
	defer a.Close()
	r := chi.NewRouter()
	a.Mount(r)

	for _, body := range []string{
		`{"email":"ada@example.com"}`,
		`{"email":"ada@example.com","captchaToken":"guess"}`,
		`{"email":"ada@example.com","captchaToken":"solved"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/auth/magic-link", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		fmt.Println(w.Code, strings.TrimSpace(w.Body.String()))
	}
	// Output:
	// 400 {"code":"captcha_required","message":"captcha token required"}
	// 400 {"code":"captcha_failed","message":"captcha verification failed"}
	// 200 {"sent":true}
}

// Connected apps: users list the OAuth clients they authorized and revoke them, over
// GET and DELETE /auth/account/connected-apps or from Go.
func Example_connectedApps() {
	store := memory.New()
	a, err := theauth.New(theauth.Config{
		Storage: store,
		BaseURL: "https://app.example.com",
		// Example only: production reads a random 32 byte key from the environment.
		EncryptionKey: []byte("example-encryption-key-32-bytes!"),
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer: "https://app.example.com",
			Resources: []theauth.ProtectedResource{
				{Identifier: "https://app.example.com/mcp", Scopes: []string{"files.read"}},
			},
			// Lets revocation recall access tokens from resource servers that introspect.
			AccessTokenRevocation: true,
			// Without a consent handler a revoked app reconnects silently.
			ConsentHandler: func(_ context.Context, _ theauth.ConsentRequest) (theauth.ConsentDecision, error) {
				return theauth.ConsentDecision{Action: theauth.ConsentInteract, RedirectToConsentURL: "/consent"}, nil
			},
		},
		ConnectedApps: &theauth.ConnectedAppsConfig{
			OnRevoked: func(_ context.Context, ev theauth.ConnectedAppRevoked) {
				// Forget any consent decision you stored for ev.UserID and ev.ClientID.
				_ = ev
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	r := chi.NewRouter()
	a.Mount(r)

	ctx := context.Background()
	user, err := store.CreateUser(ctx, theauth.User{ID: theauth.ULID{1}, Email: "a@example.com"})
	if err != nil {
		log.Fatal(err)
	}
	list, err := a.ListConnectedApps(ctx, user.ID)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(list.Apps), list.Truncated)
	_, err = a.RevokeConnectedApp(ctx, user.ID, "client-unknown")
	fmt.Println(err)
	// Output:
	// 0 false
	// theauth: connected app not found
}

// Data export: users download what is stored about them, with the application's own data added.
func Example_dataExport() {
	store := memory.New()
	a, err := theauth.New(theauth.Config{
		Storage: store,
		BaseURL: "https://app.example.com",
		DataExport: &theauth.DataExportConfig{
			Extra: func(context.Context, theauth.ULID) (map[string]any, error) {
				return map[string]any{"plan": "pro"}, nil
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	r := chi.NewRouter()
	a.Mount(r) // adds GET /auth/me/export

	ctx := context.Background()
	u, err := store.CreateUser(ctx, theauth.User{ID: ulid.Make(), Email: "ada@example.com", CreatedAt: time.Now()})
	if err != nil {
		log.Fatal(err)
	}
	out, err := a.ExportUserData(ctx, u.ID) // check who is asking before you call this
	if err != nil {
		log.Fatal(err)
	}
	profile := out.Sections[theauth.DataExportSectionProfile].(theauth.DataExportProfile)
	fmt.Println(out.Version, profile.Email, out.Sections[theauth.DataExportSectionExtra])
	// Output: 1 ada@example.com map[plan:pro]
}

// Email change: users move their account to a new address after confirming it from that mailbox,
// and the previous address can take it back for a while.
func Example_emailChange() {
	a, err := theauth.New(theauth.Config{
		Storage:      memory.New(),
		BaseURL:      "https://app.example.com",
		AccountState: true, // an undo then forces a password reset
		EmailChange: &theauth.EmailChangeConfig{
			Allow: func(_ context.Context, u *theauth.User) error {
				if u.EmailVerifiedAt == nil {
					return errors.New("verify your current address first")
				}
				return nil
			},
		},
		// Set EmailSender: the default sender only logs, links included.
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	r := chi.NewRouter()
	a.Mount(r) // adds POST /auth/email/change and the confirm and undo pages

	_, err = a.ConfirmEmailChange(context.Background(), "not-a-live-token")
	var te *theauth.TheAuthError
	fmt.Println(errors.As(err, &te) && te.Code == theauth.CodeEmailChangeInvalid)
	// Output: true
}

// Passkey signals: what a page hands to the WebAuthn Signal API so a password manager drops
// deleted passkeys and shows the current name.
func Example_passkeySignals() {
	store := memory.New()
	a, err := theauth.New(theauth.Config{
		Storage: store,
		BaseURL: "https://example.com",
		WebAuthn: &theauth.WebAuthnConfig{
			RPID: "example.com", RPDisplayName: "Example", RPOrigins: []string{"https://example.com"},
			// Accept automatic passkey upgrades shortly after a password sign-in.
			AllowConditionalCreate: true,
			// Answer passkey delete and rename with the signal object.
			SignalsInResponses: true,
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	ctx := context.Background()
	user, err := a.CreateUser(ctx, theauth.CreateUserInput{Email: "ada@example.com", Name: "Ada"})
	if err != nil {
		log.Fatal(err)
	}
	s, err := a.PasskeySignals(ctx, user.ID)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(s.RPID, s.DisplayName, len(s.AllAcceptedCredentialIDs))
	// Output: example.com Ada 0
}

// Persistent sessions: sign-ins that send "remember": true get a remember cookie, and
// POST /auth/session/refresh trades it for a new session when the short session ends.
func Example_persistentSessions() {
	secret := []byte(os.Getenv("THEAUTH_REMEMBER_SECRET"))
	if len(secret) < 32 {
		// Example only: production reads a shared 32+ byte secret from the environment.
		secret = []byte("example-remember-secret-32-bytes!")
	}
	a, err := theauth.New(theauth.Config{
		Storage:    memory.New(),
		BaseURL:    "https://app.example.com",
		SessionTTL: time.Hour,
		PersistentSessions: &theauth.PersistentSessionsConfig{
			Secret:           secret,
			IdleTimeout:      14 * 24 * time.Hour,
			AbsoluteLifetime: 60 * 24 * time.Hour,
			// Limits can only shorten: here social sign-ins are remembered for one day.
			Limits: func(_ context.Context, in theauth.RememberLimitsInput) theauth.RememberLimits {
				if in.Method == "oauth" {
					return theauth.RememberLimits{AbsoluteLifetime: 24 * time.Hour}
				}
				return theauth.RememberLimits{}
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	r := chi.NewRouter()
	a.Mount(r)
	// A server-rendered page gate refreshes from the remember cookie when the session is gone.
	r.Get("/app", func(w http.ResponseWriter, req *http.Request) {
		if _, _, err := a.RefreshFromRequest(w, req); err != nil {
			http.Redirect(w, req, "/login", http.StatusSeeOther)
			return
		}
		_, _ = w.Write([]byte("signed in"))
	})
	fmt.Println("mounted")
	// Output: mounted
}

// Sign-in notices: a sign-in from a new browser and security changes reach the user, and the
// "this was not me" link in a sign-in notice signs every session out.
func Example_signinNotices() {
	a, err := theauth.New(theauth.Config{
		Storage:       memory.New(),
		BaseURL:       "https://app.example.com",
		EncryptionKey: []byte("example-encryption-key-32-bytes!"), // read it from a secret store
		SigninNotices: &theauth.SigninNoticesConfig{
			// Without Notify a plain text mail goes through Config.EmailSender.
			Notify: func(_ context.Context, n theauth.SigninNotice) error {
				// Look the user up by n.UserID and send n.Kind with n.ReportURL. Do not log the URL.
				return nil
			},
		},
		LifecycleHooks: &theauth.LifecycleHooks{
			OnReportedNotMe: func(_ context.Context, u *theauth.User, r theauth.SigninReport) error {
				// Force a password change here, or alert your security team.
				return nil
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	r := chi.NewRouter()
	a.Mount(r) // adds GET and POST /auth/signin-notices/report
	fmt.Println("mounted")
	// Output: mounted
}

// exampleDNS stands in for the real zone: the record the domain owner would publish.
type exampleDNS map[string][]string

func (d exampleDNS) LookupTXT(_ context.Context, name string) ([]string, error) { return d[name], nil }

// exampleKeypair makes a throwaway certificate. Use your own SP keypair and the IdP's certificate.
func exampleKeypair() (certPEM, keyPEM []byte) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		log.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

// SSO domains: a SAML connection claims an email domain, proves it with a DNS TXT record, and
// addresses at that domain are then routed to it.
func Example_ssoDomains() {
	ctx := context.Background()
	cert, key := exampleKeypair()
	dns, store := exampleDNS{}, memory.New()
	a, err := theauth.New(theauth.Config{
		Storage:       store,
		BaseURL:       "https://app.example.com",
		Organizations: &theauth.OrganizationsConfig{},
		SAML:          &theauth.SAMLConfig{SPCertificatePEM: cert, SPPrivateKeyPEM: key},
		SSODomains: &theauth.SSODomainsConfig{
			RequireVerified: true,
			Resolver:        dns, // omit to use the system resolver
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	owner, err := store.CreateUser(ctx, theauth.User{ID: theauth.ULID{1}, Email: "owner@acme.example"})
	if err != nil {
		log.Fatal(err)
	}
	org, err := a.CreateOrganization(ctx, "Acme", "acme", owner.ID)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := a.CreateSAMLConnection(ctx, theauth.SAMLConnectionInput{
		OrganizationID: org.ID, IdPEntityID: "https://idp.example.com", IdPSSOURL: "https://idp.example.com/sso",
		IdPX509Cert: string(cert), SPEntityID: "https://app.example.com/saml",
		SPACSURL: "https://app.example.com/auth/saml/acs", AttributeMap: theauth.DefaultSAMLAttributeMap(),
	})
	if err != nil {
		log.Fatal(err)
	}

	d, err := a.AddSSODomain(ctx, conn.ID, "Acme.example")
	if err != nil {
		log.Fatal(err)
	}
	_, found, _ := a.SSOConnectionForEmail(ctx, "jane@acme.example")
	fmt.Println(d.RecordName, found)

	dns[d.RecordName] = []string{d.RecordValue}
	if _, err := a.VerifySSODomain(ctx, d.ID); err != nil {
		log.Fatal(err)
	}
	got, found, _ := a.SSOConnectionForEmail(ctx, "jane@acme.example")
	fmt.Println(found, got.ID == conn.ID)
	// Output:
	// _theauth-challenge.acme.example false
	// true true
}
