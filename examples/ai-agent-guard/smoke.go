package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/tokenvault"
)

const (
	mask         = "***"
	timeout      = 15 * time.Second
	maxBodyBytes = 1 << 20
)

var safeErrorCode = regexp.MustCompile(`^[a-z_]{1,64}$`)

// codeCapture records the HTTP status and the provider's error code from the
// token response. The body is replayed so the refresher can still parse it.
type codeCapture struct {
	base      http.RoundTripper
	status    int
	errorCode string
}

func (c *codeCapture) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	c.status = resp.StatusCode
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	var parsed struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &parsed) == nil && safeErrorCode.MatchString(parsed.Error) {
		c.errorCode = parsed.Error
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

// smoke checks a token vault provider preset against the REAL provider with your own test
// credentials (PROVIDER, CLIENT_ID, CLIENT_SECRET, REFRESH_TOKEN). Token values are never
// printed; failures print the provider's error code only.
func smoke(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("smoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "print the request shape with values masked; send nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	id := os.Getenv("PROVIDER")
	preset, known := tokenvault.Presets[id]
	if !known {
		ids := make([]string, 0, len(tokenvault.Presets))
		for k := range tokenvault.Presets {
			ids = append(ids, k)
		}
		sort.Strings(ids)
		_, _ = fmt.Fprintf(stderr, "Refusing to run: PROVIDER must be a known preset id. Known ids: %s\n", strings.Join(ids, ", "))
		return 1
	}

	env := map[string]string{
		"CLIENT_ID":     os.Getenv("CLIENT_ID"),
		"CLIENT_SECRET": os.Getenv("CLIENT_SECRET"),
		"REFRESH_TOKEN": os.Getenv("REFRESH_TOKEN"),
	}
	var missing []string
	for _, k := range []string{"CLIENT_ID", "CLIENT_SECRET", "REFRESH_TOKEN"} {
		if env[k] == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 && !*dryRun {
		_, _ = fmt.Fprintf(stderr, "Missing env vars: %s\n", strings.Join(missing, ", "))
		return 1
	}

	clientID, clientSecret, refreshToken := env["CLIENT_ID"], env["CLIENT_SECRET"], env["REFRESH_TOKEN"]
	if *dryRun {
		printDryRun(stdout, id, preset)
		return 0
	}

	capture := &codeCapture{base: http.DefaultTransport}
	client := &http.Client{Timeout: timeout, Transport: capture}
	refresher, err := tokenvault.RefresherFromPreset(id, clientID, clientSecret, client)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "provider=%s error=preset_invalid\n", id)
		return 1
	}

	tok, err := refresher.Refresh(context.Background(), refreshToken)
	if err != nil {
		code := capture.errorCode
		if code == "" {
			if capture.status != 0 && capture.status != http.StatusOK {
				code = fmt.Sprintf("http_%d", capture.status)
			} else {
				code = "refresh_failed"
			}
		}
		_, _ = fmt.Fprintf(stderr, "provider=%s status=%d error=%s\n", id, capture.status, code)
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "provider: %s\n", id)
	_, _ = fmt.Fprintf(stdout, "http status: %d\n", capture.status)
	_, _ = fmt.Fprintf(stdout, "access_token returned: %t\n", tok.AccessToken != "")
	_, _ = fmt.Fprintf(stdout, "expires_in: %s\n", expiresIn(tok.ExpiresIn))
	_, _ = fmt.Fprintf(stdout, "new refresh_token returned (rotation): %t\n", tok.RefreshToken != "" && tok.RefreshToken != refreshToken)
	_, _ = fmt.Fprintf(stdout, "scope: %s\n", scopeString(tok.Scopes))
	return 0
}

// printDryRun shows the request the refresher would send, mirroring
// OAuthRefresher.Refresh. Every value is masked.
func printDryRun(w io.Writer, id string, preset tokenvault.Preset) {
	basic := preset.AuthStyle != tokenvault.AuthPost
	keys := []string{"grant_type", "refresh_token"}
	headers := []string{"Content-Type", "Accept"}
	if basic {
		headers = append(headers, "Authorization")
	} else {
		keys = append(keys, "client_id", "client_secret")
	}
	authStyle := "client_secret_post"
	if basic {
		authStyle = "client_secret_basic"
	}
	masked := make([]string, 0, len(keys))
	for _, k := range keys {
		masked = append(masked, k+"="+mask)
	}
	_, _ = fmt.Fprintln(w, "dry-run: nothing is sent")
	_, _ = fmt.Fprintf(w, "provider: %s\n", id)
	_, _ = fmt.Fprintf(w, "request: POST %s\n", preset.TokenURL)
	_, _ = fmt.Fprintf(w, "auth style: %s\n", authStyle)
	_, _ = fmt.Fprintf(w, "header names: %s\n", strings.Join(headers, ", "))
	_, _ = fmt.Fprintf(w, "body keys: %s\n", strings.Join(masked, ", "))
}

func expiresIn(d time.Duration) string {
	if d == 0 {
		return "none"
	}
	return fmt.Sprintf("%d", int64(d/time.Second))
}

func scopeString(scopes []string) string {
	if len(scopes) == 0 {
		return "(none)"
	}
	return strings.Join(scopes, " ")
}
