package handlers

import (
	"context"
	"net/http"
	"time"

	"github.com/glincker/theauth-go/v2/internal/saml"
)

// One cookie per request, so logins in two tabs do not overwrite each other.
const bindingCookiePrefix = "theauth_saml_"

// bindBrowser attaches the request binding. SameSite=None because the IdP posts to the ACS cross-site.
func (h *Handler) bindBrowser(w http.ResponseWriter, r *http.Request) context.Context {
	if h.unbound {
		return r.Context()
	}
	return saml.WithBinding(r.Context(), saml.Binding{
		Issued: func(id string, ttl time.Duration) {
			http.SetCookie(w, &http.Cookie{
				Name: bindingCookiePrefix + id, Value: "1", Path: "/", MaxAge: int(ttl.Seconds()),
				HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode,
			})
		},
		Holds: func(id string) bool {
			_, err := r.Cookie(bindingCookiePrefix + id)
			return err == nil
		},
	})
}

// DisableBrowserBinding lets the ACS accept a response in a browser that did not start the login.
func (h *Handler) DisableBrowserBinding() { h.unbound = true }
