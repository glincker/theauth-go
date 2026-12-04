package theauth_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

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
