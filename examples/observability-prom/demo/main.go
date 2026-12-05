// Command demo sends one token request through theauth with the Prometheus bridge and
// prints the theauth series a /metrics scrape would return.
package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"

	prombridge "github.com/glincker/theauth-go/examples/observability-prom"
	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func main() {
	if err := run(os.Stdout); err != nil {
		log.Fatal(err)
	}
}

func run(w io.Writer) error {
	reg := prometheus.NewRegistry()

	a, err := theauth.New(theauth.Config{
		Storage:       memory.New(),
		BaseURL:       "https://auth.example.com",
		EncryptionKey: make([]byte, 32), // demo only
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:          "https://auth.example.com",
			DisableRotation: true,
			Resources:       []theauth.ProtectedResource{{Identifier: "https://api.example.com", Scopes: []string{"read"}}},
		},
		AgentIdentity: &theauth.AgentConfig{}, // enables client_credentials
		Observability: &theauth.Hooks{Metrics: prombridge.New(reg)},
	})
	if err != nil {
		return err
	}
	defer a.Close()

	// An unknown client: the request is refused and still counted.
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"unknown"}, "client_secret": {"unknown"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res := httptest.NewRecorder()
	a.Handler().ServeHTTP(res, req)

	if _, err := fmt.Fprintln(w, "token request:", res.Code); err != nil {
		return err
	}
	scrape := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(scrape, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range strings.Split(scrape.Body.String(), "\n") {
		if strings.HasPrefix(line, "theauth") {
			if _, err := fmt.Fprintln(w, line); err != nil {
				return err
			}
		}
	}
	return nil
}
