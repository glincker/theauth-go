package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2/internal/models"
)

func TestCovRestRefusalErrorMapping(t *testing.T) {
	check := func(write func(http.ResponseWriter), code string) {
		w := httptest.NewRecorder()
		write(w)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), code) {
			t.Errorf("want %s: status %d body %s", code, w.Code, w.Body)
		}
	}
	check(func(w http.ResponseWriter) { (&Handler{}).writeDeviceTokenError(w, models.ErrDeviceClientRefused) }, "unauthorized_client")
	check(func(w http.ResponseWriter) { writeBCAuthorizeError(w, models.ErrOAuthUnsupportedGrantType) }, "unauthorized_client")
	check(func(w http.ResponseWriter) { writeBCAuthorizeError(w, models.ErrOAuthInvalidScope) }, "invalid_scope")
}
