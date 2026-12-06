package main

import (
	"fmt"
	"go/format"
	"slices"
	"strings"
)

// Verified module versions for the parts the root module does not contain. storage/sqlite v0.3.0
// does not compile with any released root, and the adapters have no tag yet, so both are pinned
// to a commit that builds with sqliteRootVersion. Move to tags when they exist.
const (
	sqliteRootVersion = "v2.14.0"
	sqliteVersion     = "v0.3.1-0.20261205234015-dd7c315cc459"
	adapterVersion    = "v0.0.0-20261205234015-dd7c315cc459"
)

const rootModule = "github.com/glincker/theauth-go/v2"

type scaffoldStorage struct {
	stdImports []string
	imports    []string
	open       string
}

type scaffoldFramework struct {
	stdImports []string
	imports    []string
	adapter    string // adapter directory under adapters/, empty when the root module is enough
	routes     string
}

var scaffoldStorages = map[string]scaffoldStorage{
	"memory": {
		imports: []string{`"` + rootModule + `/storage/memory"`},
		open: `// In-memory storage is for development: everything is gone on restart.
func openStorage(_ context.Context) theauth.Storage { return memory.New() }
`,
	},
	"sqlite": {
		stdImports: []string{`"database/sql"`},
		imports:    []string{`sqlitestore "github.com/glincker/theauth-go/storage/sqlite"`, `_ "modernc.org/sqlite"`},
		open: `// openStorage opens the SQLite file and applies pending migrations.
func openStorage(ctx context.Context) theauth.Storage {
	path := envOr("THEAUTH_SQLITE_PATH", "app.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate")
	if err != nil {
		log.Fatal(err)
	}
	if err := sqlitestore.Migrate(ctx, db); err != nil {
		log.Fatal(err)
	}
	store, err := sqlitestore.New(db)
	if err != nil {
		log.Fatal(err)
	}
	return store
}
`,
	},
	"postgres": {
		imports: []string{`"` + rootModule + `/storage/postgres"`, `"github.com/jackc/pgx/v5/pgxpool"`},
		open: `// Run "theauth-go db migrate --driver postgres" before the first start.
func openStorage(ctx context.Context) theauth.Storage {
	pool, err := pgxpool.New(ctx, os.Getenv("THEAUTH_DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	return postgres.New(pool)
}
`,
	},
	"mysql": {
		stdImports: []string{`"database/sql"`},
		imports:    []string{`"` + rootModule + `/storage/mysql"`, `_ "github.com/go-sql-driver/mysql"`},
		open: `// Run "theauth-go db migrate --driver mysql" before the first start.
func openStorage(_ context.Context) theauth.Storage {
	db, err := sql.Open("mysql", os.Getenv("THEAUTH_DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	return mysql.New(db)
}
`,
	},
}

var scaffoldFrameworks = map[string]scaffoldFramework{
	"stdlib": {
		stdImports: []string{`"net/http"`},
		routes: `	mux := http.NewServeMux()
	mux.Handle("/auth/", a.Handler())
	mux.Handle("GET /me", a.RequireAuth()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := theauth.UserFromContext(r.Context())
		_, _ = w.Write([]byte("hello " + user.Email))
	})))
	slog.Info("listening", "addr", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
`,
	},
	"chi": {
		stdImports: []string{`"net/http"`},
		imports:    []string{`"github.com/go-chi/chi/v5"`},
		routes: `	router := chi.NewRouter()
	a.Mount(router)
	router.With(a.RequireAuth()).Get("/me", func(w http.ResponseWriter, r *http.Request) {
		user, _ := theauth.UserFromContext(r.Context())
		_, _ = w.Write([]byte("hello " + user.Email))
	})
	slog.Info("listening", "addr", addr)
	log.Fatal(http.ListenAndServe(addr, router))
`,
	},
	"gin": {
		stdImports: []string{`"net/http"`},
		imports:    []string{`"github.com/gin-gonic/gin"`, `theauthgin "github.com/glincker/theauth-go/adapters/gin"`},
		adapter:    "gin",
		routes: `	// gin.Default also logs query strings, which would record magic-link tokens.
	router := gin.New()
	router.Use(gin.Recovery())
	theauthgin.Mount(a, router, "")
	router.GET("/me", theauthgin.RequireAuth(a), func(c *gin.Context) {
		user, _ := theauthgin.User(c)
		c.String(http.StatusOK, "hello %s", user.Email)
	})
	slog.Info("listening", "addr", addr)
	log.Fatal(http.ListenAndServe(addr, router))
`,
	},
	"echo": {
		stdImports: []string{`"net/http"`},
		imports:    []string{`theauthecho "github.com/glincker/theauth-go/adapters/echo"`, `"github.com/labstack/echo/v4"`},
		adapter:    "echo",
		routes: `	router := echo.New()
	theauthecho.Mount(a, router, "")
	router.GET("/me", func(c echo.Context) error {
		user, _ := theauthecho.User(c)
		return c.String(http.StatusOK, "hello "+user.Email)
	}, theauthecho.RequireAuth(a))
	slog.Info("listening", "addr", addr)
	log.Fatal(http.ListenAndServe(addr, router))
`,
	},
	"fiber": {
		imports: []string{`theauthfiber "github.com/glincker/theauth-go/adapters/fiber"`, `"github.com/gofiber/fiber/v2"`},
		adapter: "fiber",
		routes: `	router := fiber.New()
	theauthfiber.Mount(a, router, "")
	router.Get("/me", theauthfiber.RequireAuth(a), func(c *fiber.Ctx) error {
		user, _ := theauthfiber.User(c)
		return c.SendString("hello " + user.Email)
	})
	slog.Info("listening", "addr", addr)
	log.Fatal(router.Listen(addr))
`,
	},
}

const mainSetup = `func main() {
	ctx := context.Background()
	store := openStorage(ctx)

	key, err := base64.RawURLEncoding.DecodeString(os.Getenv("THEAUTH_ENCRYPTION_KEY"))
	if err != nil || len(key) != 32 {
		log.Fatal("THEAUTH_ENCRYPTION_KEY must be 32 bytes, base64url (see .env.example)")
	}

	// Without Config.EmailSender, mail (magic links included) is written to this log. Set one before production.
	a, err := theauth.New(theauth.Config{
		Storage:       store,
		BaseURL:       envOr("BASE_URL", "http://localhost:8080"),
		EncryptionKey: key,
		// The first signup needs this one-time token (X-Setup-Token header or setupToken field).
		Bootstrap: &theauth.BootstrapConfig{SetupToken: os.Getenv("THEAUTH_SETUP_TOKEN")},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

`

const mainEnvOr = `}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

`

// renderMain assembles main.go for a known storage and framework and returns it gofmt formatted.
func renderMain(storage, framework string, seed seedUser) (string, error) {
	st, fw := scaffoldStorages[storage], scaffoldFrameworks[framework]
	std := []string{`"context"`, `"encoding/base64"`, `"log"`, `"log/slog"`, `"os"`}
	std = append(append(std, st.stdImports...), fw.stdImports...)
	slices.Sort(std)
	std = slices.Compact(std)
	other := append([]string{`"` + rootModule + `"`}, append(slices.Clone(st.imports), fw.imports...)...)

	var b strings.Builder
	b.WriteString("package main\n\nimport (\n")
	for _, i := range std {
		b.WriteString("\t" + i + "\n")
	}
	b.WriteString("\n")
	for _, i := range other {
		b.WriteString("\t" + i + "\n")
	}
	b.WriteString(")\n\n")
	b.WriteString(mainSetup)
	b.WriteString(seedBlock(seed))
	b.WriteString("\taddr := envOr(\"ADDR\", \":8080\")\n")
	b.WriteString(fw.routes)
	b.WriteString(mainEnvOr)
	b.WriteString(st.open)
	out, err := format.Source([]byte(b.String()))
	if err != nil {
		return "", fmt.Errorf("format main.go: %w", err)
	}
	return string(out), nil
}

// goGetArgs lists the module queries the generated project needs; go mod tidy resolves the rest.
func goGetArgs(storage, framework string) []string {
	root := rootModule + "@latest"
	if storage == "sqlite" {
		root = rootModule + "@" + sqliteRootVersion
	}
	args := []string{root}
	if dir := scaffoldFrameworks[framework].adapter; dir != "" {
		args = append(args, "github.com/glincker/theauth-go/adapters/"+dir+"@"+adapterVersion)
	}
	if storage == "sqlite" {
		args = append(args, "github.com/glincker/theauth-go/storage/sqlite@"+sqliteVersion)
	}
	return args
}
