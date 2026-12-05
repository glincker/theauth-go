package integration

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every test named in docs/RFC-CONFORMANCE.md must exist in the file its row names. A name
// without a path of its own belongs to the path before it in the same cell.
func TestRFCConformanceDocNamesExistingTests(t *testing.T) {
	doc, err := os.ReadFile("../docs/RFC-CONFORMANCE.md")
	if err != nil {
		t.Fatal(err)
	}
	token := regexp.MustCompile("`([A-Za-z0-9_./-]+_test\\.go|Test[A-Za-z0-9_]+)`")
	gaps := strings.Index(string(doc), "## Gaps")
	if gaps < 0 {
		t.Fatal("no Gaps section")
	}
	sources := map[string]string{}
	checked := 0
	for _, line := range strings.Split(string(doc)[:gaps], "\n") {
		cells := strings.Split(line, "|")
		if len(cells) != 5 || strings.HasPrefix(line, "|---") || strings.TrimSpace(cells[3]) == "Test" {
			continue
		}
		path, names := "", 0
		for _, m := range token.FindAllStringSubmatch(cells[3], -1) {
			if strings.HasSuffix(m[1], ".go") {
				path = m[1]
				continue
			}
			if _, ok := sources[path]; !ok {
				b, err := os.ReadFile(filepath.Join("..", path))
				if err != nil {
					t.Fatalf("%s: %v", line, err)
				}
				sources[path] = string(b)
			}
			if !strings.Contains(sources[path], "\nfunc "+m[1]+"(t *testing.T)") {
				t.Errorf("%s has no %s", path, m[1])
			}
			names++
			checked++
		}
		if names == 0 {
			t.Errorf("row names no test: %s", line)
		}
	}
	if checked == 0 {
		t.Fatal("no rows checked")
	}
}
