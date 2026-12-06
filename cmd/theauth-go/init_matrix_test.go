package main

import (
	"bytes"
	"encoding/json"
	"go/format"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var (
	testStorages   = []string{"memory", "sqlite", "postgres", "mysql"}
	testFrameworks = []string{"stdlib", "chi", "gin", "echo", "fiber"}
)

// Every combination must be gofmt clean, guard GET /me and keep the Bootstrap gate.
func TestInitMatrixSource(t *testing.T) {
	routes := map[string][]string{
		"stdlib": {"mux := http.NewServeMux()", `mux.Handle("/auth/", a.Handler())`, `mux.Handle("GET /me", a.RequireAuth()(`},
		"chi":    {"router := chi.NewRouter()", "a.Mount(router)", `router.With(a.RequireAuth()).Get("/me"`},
		"gin":    {"router := gin.New()", `theauthgin.Mount(a, router, "")`, `router.GET("/me", theauthgin.RequireAuth(a)`},
		"echo":   {"router := echo.New()", `theauthecho.Mount(a, router, "")`, "}, theauthecho.RequireAuth(a))"},
		"fiber":  {"router := fiber.New()", `theauthfiber.Mount(a, router, "")`, `router.Get("/me", theauthfiber.RequireAuth(a)`},
	}
	stores := map[string]string{"memory": "memory.New()", "sqlite": "sqlitestore.Migrate(ctx, db)", "postgres": "postgres.New(pool)", "mysql": "mysql.New(db)"}
	for _, framework := range testFrameworks {
		for _, storage := range testStorages {
			t.Run(framework+"/"+storage, func(t *testing.T) {
				code, out, errOut := runInit(t, "--print", "--framework", framework, "--storage", storage, "--seed-email", "ada@example.com")
				if code != 0 {
					t.Fatalf("code %d: %s", code, errOut)
				}
				for _, want := range append(routes[framework], stores[storage], "Bootstrap: &theauth.BootstrapConfig{") {
					if !strings.Contains(out, want) {
						t.Errorf("main.go missing %q", want)
					}
				}
				requireSeedDisabled(t, out)
				if strings.Index(out, "a.CreateUser(") > strings.Index(out, routes[framework][0]) {
					t.Error("seed block must come before the router")
				}
				formatted, err := format.Source([]byte(out))
				if err != nil {
					t.Fatalf("main.go does not parse: %v\n%s", err, out)
				}
				if !bytes.Equal(formatted, []byte(out)) {
					t.Errorf("main.go is not gofmt clean:\n%s", out)
				}
			})
		}
	}
}

func TestInitNextStepsPinVersions(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		want  []string
		avoid []string
	}{
		{"default", nil, []string{"go get github.com/glincker/theauth-go/v2@latest && go mod tidy"}, []string{"adapters/", "storage/sqlite"}},
		{"chi", []string{"--framework", "chi"}, []string{"theauth-go/v2@latest && go mod tidy"}, []string{"adapters/"}},
		{"gin", []string{"--framework", "gin"}, []string{"theauth-go/v2@latest", "theauth-go/adapters/gin@" + adapterVersion}, nil},
		{"echo", []string{"--framework", "echo"}, []string{"theauth-go/adapters/echo@" + adapterVersion}, nil},
		{"fiber", []string{"--framework", "fiber"}, []string{"theauth-go/adapters/fiber@" + adapterVersion}, nil},
		{"sqlite", []string{"--storage", "sqlite"}, []string{"theauth-go/v2@" + sqliteRootVersion, "theauth-go/storage/sqlite@" + sqliteVersion}, []string{"v2@latest"}},
		{"sqlite gin", []string{"--storage", "sqlite", "--framework", "gin"}, []string{"theauth-go/v2@" + sqliteRootVersion, "adapters/gin@" + adapterVersion, "storage/sqlite@" + sqliteVersion}, []string{"v2@latest"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errOut := runInit(t, append([]string{"--dir", t.TempDir()}, tt.args...)...)
			if code != 0 {
				t.Fatalf("code %d: %s", code, errOut)
			}
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("output missing %q:\n%s", want, out)
				}
			}
			for _, avoid := range tt.avoid {
				if strings.Contains(out, avoid) {
					t.Errorf("output must not mention %q:\n%s", avoid, out)
				}
			}
		})
	}
}

func TestInitSQLiteEnv(t *testing.T) {
	dir := t.TempDir()
	if code, _, errOut := runInit(t, "--dir", dir, "--storage", "sqlite"); code != 0 {
		t.Fatalf("code %d: %s", code, errOut)
	}
	env, err := os.ReadFile(filepath.Join(dir, ".env.example"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(env), "THEAUTH_SQLITE_PATH=app.db\n") {
		t.Errorf(".env.example missing the SQLite path:\n%s", env)
	}
}

// The next steps load .env into a shell, so every generated file must source cleanly.
func TestInitEnvSourcesInShell(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, storage := range testStorages {
		t.Run(storage, func(t *testing.T) {
			dir := t.TempDir()
			if code, _, errOut := runInit(t, "--dir", dir, "--storage", storage); code != 0 {
				t.Fatalf("code %d: %s", code, errOut)
			}
			cmd := exec.Command(sh, "-c", `set -eu; . ./.env.example; printf %s "${THEAUTH_DATABASE_URL:-}"`)
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if storage == "mysql" && string(out) != "user:password@tcp(localhost:3306)/theauth?parseTime=true&loc=UTC" {
				t.Errorf("DSN changed by the shell: %q", out)
			}
		})
	}
}

func TestInitUnknownFramework(t *testing.T) {
	dir := t.TempDir()
	code, _, errOut := runInit(t, "--dir", dir, "--framework", "iris")
	if code != 2 || !strings.Contains(errOut, "unknown --framework") {
		t.Fatalf("code %d err %s", code, errOut)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("rejected input wrote files: %v", entries)
	}
}

// Combinations that need no nested module are compiled against this tree through a build overlay.
func TestInitScaffoldBuildsInTree(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go command")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, framework := range []string{"stdlib", "chi"} {
		for _, storage := range []string{"memory", "postgres", "mysql"} {
			t.Run(framework+"/"+storage, func(t *testing.T) {
				code, out, errOut := runInit(t, "--print", "--framework", framework, "--storage", storage)
				if code != 0 {
					t.Fatalf("code %d: %s", code, errOut)
				}
				tmp := t.TempDir()
				src := filepath.Join(tmp, "main.go")
				overlay, err := json.Marshal(map[string]any{"Replace": map[string]string{
					filepath.Join(root, "internal", "scaffoldcheck", "main.go"): src,
				}})
				if err != nil {
					t.Fatal(err)
				}
				for path, data := range map[string][]byte{src: []byte(out), filepath.Join(tmp, "overlay.json"): overlay} {
					if err := os.WriteFile(path, data, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				cmd := exec.Command("go", "build", "-overlay", filepath.Join(tmp, "overlay.json"),
					"-o", filepath.Join(tmp, "app"), "./internal/scaffoldcheck")
				cmd.Dir = root
				cmd.Env = append(os.Environ(), "GOWORK=off")
				if msg, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%v\n%s", err, msg)
				}
			})
		}
	}
}
