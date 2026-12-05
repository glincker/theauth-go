// Command demo sends one token request through theauth with the OpenTelemetry bridge
// and prints the span names it recorded. A real service would configure an exporter.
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

	otelbridge "github.com/glincker/theauth-go/examples/observability-otel"
	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func main() {
	if err := run(os.Stdout); err != nil {
		log.Fatal(err)
	}
}

func run(w io.Writer) error {
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))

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
		Observability: &theauth.Hooks{Tracer: otelbridge.New(tp.Tracer("demo"))},
	})
	if err != nil {
		return err
	}
	defer a.Close()

	// An unknown client: the request is refused and still traced.
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"unknown"}, "client_secret": {"unknown"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res := httptest.NewRecorder()
	a.Handler().ServeHTTP(res, req)

	if _, err := fmt.Fprintln(w, "token request:", res.Code); err != nil {
		return err
	}
	for _, s := range recorder.Ended() {
		if _, err := fmt.Fprintln(w, "span:", s.Name()); err != nil {
			return err
		}
	}
	return nil
}
