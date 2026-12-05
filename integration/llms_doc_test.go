package integration

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestAssistantDocsAreCopiesOfLLMSTxt(t *testing.T) {
	want, err := os.ReadFile("../llms.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"../docs/AGENTS.md", "../docs/ai-rules/AGENTS.md"} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from llms.txt: copy llms.txt over it", path)
		}
	}
	// Links into the main branch must name files that exist in this tree.
	link := regexp.MustCompile(`github\.com/glincker/theauth-go/(?:blob|tree)/main/([^)\s]+)`)
	for _, m := range link.FindAllStringSubmatch(string(want), -1) {
		if _, err := os.Stat(filepath.Join("..", m[1])); err != nil {
			t.Errorf("llms.txt links to a missing path: %s", m[1])
		}
	}
}

// The first Go program in README.md and in llms.txt must compile against this tree. The file
// is supplied through a build overlay, so nothing is written into the repository.
func TestQuickStartsCompile(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go command")
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	program := regexp.MustCompile("(?s)```go\n(package main\n.*?)```")
	for _, doc := range []string{"README.md", "llms.txt"} {
		t.Run(doc, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join(root, doc))
			if err != nil {
				t.Fatal(err)
			}
			m := program.FindSubmatch(b)
			if m == nil || strings.Contains(string(m[1]), "sqlite") {
				t.Fatal("the first Go program must be the in-memory quick start")
			}
			tmp := t.TempDir()
			src := filepath.Join(tmp, "main.go")
			overlay, err := json.Marshal(map[string]any{"Replace": map[string]string{
				filepath.Join(root, "internal", "quickstartcheck", "main.go"): src,
			}})
			if err != nil {
				t.Fatal(err)
			}
			for path, data := range map[string][]byte{src: m[1], filepath.Join(tmp, "overlay.json"): overlay} {
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("go", "build", "-overlay", filepath.Join(tmp, "overlay.json"),
				"-o", filepath.Join(tmp, "app"), "./internal/quickstartcheck")
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "GOWORK=off")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
		})
	}
}
