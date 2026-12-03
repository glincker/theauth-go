package authzen_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2/authzen"
	"github.com/glincker/theauth-go/v2/policy"
)

const vectorsDir = "../conformance/authzen"

// Pinned here and in the SDK copy, so a one sided edit of the vectors fails.
const vectorsDigest = "673774fcfc76c959cd3c79f8fb35e01df1ebf3fc261afa10cdabcfef0b476559"

var updateManifest = flag.Bool("update-authzen-manifest", false, "rewrite conformance/authzen/manifest.json")

type manifest struct {
	Version     int               `json:"version"`
	Files       map[string]string `json:"files"`
	SuiteDigest string            `json:"suiteDigest"`
}

func digest(files map[string]string) string {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		_, _ = fmt.Fprintf(h, "%s %s\n", n, files[n])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func readJSON(t *testing.T, name string, into any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorsDir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func TestVectorsManifest(t *testing.T) {
	sums := map[string]string{}
	for _, n := range []string{"policies.json", "vectors.json"} {
		b, err := os.ReadFile(filepath.Join(vectorsDir, n))
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(b)
		sums[n] = hex.EncodeToString(s[:])
	}
	if *updateManifest {
		b, _ := json.MarshalIndent(manifest{Version: 1, Files: sums, SuiteDigest: digest(sums)}, "", "  ")
		if err := os.WriteFile(filepath.Join(vectorsDir, "manifest.json"), append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("manifest rewritten, suiteDigest %s", digest(sums))
		return
	}
	var m manifest
	readJSON(t, "manifest.json", &m)
	for n, s := range sums {
		if m.Files[n] != s {
			t.Errorf("%s changed without updating the manifest", n)
		}
	}
	if d := digest(m.Files); d != m.SuiteDigest || d != vectorsDigest {
		t.Fatalf("suite digest %s, manifest %s, pinned %s", d, m.SuiteDigest, vectorsDigest)
	}
}

func TestVectors(t *testing.T) {
	var ps struct {
		Policies []struct {
			ID       string          `json:"id"`
			Subject  policy.Subject  `json:"subject"`
			Document json.RawMessage `json:"document"`
		} `json:"policies"`
	}
	readJSON(t, "policies.json", &ps)
	var vs struct {
		Vectors []struct {
			Name     string          `json:"name"`
			Endpoint string          `json:"endpoint"`
			Request  json.RawMessage `json:"request"`
			Status   int             `json:"status"`
			Response json.RawMessage `json:"response"`
		} `json:"vectors"`
	}
	readJSON(t, "vectors.json", &vs)
	if len(vs.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	ctx := context.Background()
	store := policy.NewMemory()
	for _, p := range ps.Policies {
		if err := store.PutPolicy(ctx, policy.Record{ID: p.ID, Document: p.Document}); err != nil {
			t.Fatal(err)
		}
		if err := store.AttachPolicy(ctx, p.Subject, p.ID); err != nil {
			t.Fatal(err)
		}
	}
	h := newHandler(t, func(c *authzen.Config) {
		c.Decider = &authzen.PolicyDecider{Source: authzen.StoredPolicies(store, nil)}
	})
	paths := map[string]string{"evaluation": authzen.PathEvaluation, "evaluations": authzen.PathEvaluations}
	var names []string
	for _, v := range vs.Vectors {
		if slices.Contains(names, v.Name) || strings.TrimSpace(v.Name) == "" || paths[v.Endpoint] == "" {
			t.Fatalf("bad vector %q", v.Name)
		}
		names = append(names, v.Name)
		t.Run(v.Name, func(t *testing.T) {
			w := post(h, paths[v.Endpoint], string(v.Request))
			if w.Code != v.Status {
				t.Fatalf("status %d want %d: %s", w.Code, v.Status, w.Body.String())
			}
			if v.Status == 200 {
				assertJSON(t, w, string(v.Response))
			}
		})
	}
}
