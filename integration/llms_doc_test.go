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

// skills/theauth-go/SKILL.md is llms.txt behind a front matter block naming the skill.
func TestAgentSkillIsDerivedFromLLMSTxt(t *testing.T) {
	want, err := os.ReadFile("../llms.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../skills/theauth-go/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\A---\nname: theauth-go\ndescription: [^\n]{40,1000}\n---\n\n(.*)\z`).FindSubmatch(got)
	if m == nil {
		t.Fatal("SKILL.md must start with front matter holding name: theauth-go and a one line description")
	}
	if !bytes.Equal(m[1], want) {
		t.Error("SKILL.md body differs from llms.txt: copy llms.txt below the front matter")
	}
}

// Context7 reads context7.json from the default branch; a folder it names must exist.
func TestContext7Config(t *testing.T) {
	b, err := os.ReadFile("../context7.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Title       string   `json:"projectTitle"`
		Description string   `json:"description"`
		Folders     []string `json:"folders"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Title == "" || len(cfg.Description) < 10 || len(cfg.Description) > 500 || len(cfg.Folders) == 0 {
		t.Errorf("title, description (10 to 500 characters) and folders are required: %+v", cfg)
	}
	for _, f := range cfg.Folders {
		if st, err := os.Stat(filepath.Join("..", f)); err != nil || !st.IsDir() {
			t.Errorf("context7.json names a missing folder: %s", f)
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
