package theauth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"strconv"

	"github.com/glincker/theauth-go/v2/internal/emailchange"
	"github.com/glincker/theauth-go/v2/internal/signinnotice"
	"github.com/go-chi/chi/v5"
)

// emailChangeBodyLimit caps the request bodies of the email change routes.
const emailChangeBodyLimit = 1 << 12

func (a *TheAuth) mountEmailChange(r chi.Router) {
	x := a.emailChange
	if x == nil {
		return
	}
	r.With(a.RateLimitByIP(a.rateLimitPerIP), a.RequireAuth()).Post(emailChangeRequestPath, a.handleEmailChangeRequest)
	if x.cfg.AllowUndoCancel {
		r.With(a.RateLimitByIP(a.rateLimitPerIP), a.RequireAuth()).Post(emailChangeCancelPath, a.handleEmailChangeCancelUndo)
	}
	limit := a.RateLimitByIP(x.cfg.ConfirmRateLimitPerIP)
	confirm := emailLinkRoute{
		kind: EmailChangeKindConfirm, page: emailchange.PageConfirm, done: emailchange.PageConfirmed,
		apply: func(ctx context.Context, token string) error {
			res, err := a.ConfirmEmailChange(ctx, token)
			if err != nil && !res.ChangedAt.IsZero() {
				slog.Error("theauth: email changed but revocation failed", "user_id", res.UserID.String(), "err", err.Error())
			}
			return err
		},
	}
	undo := emailLinkRoute{kind: EmailChangeKindUndo, page: emailchange.PageUndo, done: emailchange.PageUndone, apply: a.UndoEmailChange}
	for path, route := range map[string]emailLinkRoute{emailChangeConfirmPath: confirm, emailChangeUndoPath: undo} {
		r.With(limit).Get(path, a.handleEmailLinkPage(route))
		r.With(limit).Post(path, a.handleEmailLink(route))
	}
}

func (a *TheAuth) handleEmailChangeRequest(w http.ResponseWriter, r *http.Request) {
	sess, ok := SessionFromContext(r.Context())
	if !ok {
		a.jsonError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, emailChangeBodyLimit)
	var body struct {
		NewEmail string `json:"newEmail"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		a.jsonError(w, r, http.StatusBadRequest, "invalid_request", "invalid body")
		return
	}
	if err := a.RequestEmailChange(r.Context(), *sess, body.NewEmail); err != nil {
		a.emailSessionFailure(w, r, sess.UserID, "request", err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"accepted": true})
}

func (a *TheAuth) handleEmailChangeCancelUndo(w http.ResponseWriter, r *http.Request) {
	sess, ok := SessionFromContext(r.Context())
	if !ok {
		a.jsonError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	n, err := a.CancelEmailChangeUndo(r.Context(), *sess)
	if err != nil {
		a.emailSessionFailure(w, r, sess.UserID, "cancel undo", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"cancelled": n})
}

// emailSessionFailure answers a failed call of a session route.
func (a *TheAuth) emailSessionFailure(w http.ResponseWriter, r *http.Request, userID ULID, op string, err error) {
	var te *TheAuthError
	switch {
	case errors.Is(err, ErrSessionExpired):
		a.jsonError(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	case errors.As(err, &te):
		switch te.Code {
		case CodeReauthRequired:
			// Same answer as RequireRecentAuth, so clients handle one shape.
			a.problem(w, r, http.StatusForbidden, "auth.recent_auth_required", "Recent authentication required, POST "+a.pathPrefix+"/step-up", "")
			return
		case CodeRateLimited:
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(te.RetryAfter.Seconds()))))
			a.jsonError(w, r, http.StatusTooManyRequests, te.Code, te.Message)
			return
		case CodeInvalidEmail, CodeEmailUnchanged:
			a.jsonError(w, r, http.StatusBadRequest, te.Code, te.Message)
			return
		case CodeEmailChangeNotAllowed:
			a.jsonError(w, r, http.StatusForbidden, te.Code, te.Message)
			return
		}
	}
	slog.Error("theauth: email change failed", "op", op, "user_id", userID.String(), "err", err.Error())
	a.jsonError(w, r, http.StatusInternalServerError, "internal", "internal error")
}

// emailLinkRoute is one of the two emailed links: a page that changes nothing and a post that acts.
type emailLinkRoute struct {
	kind  string
	page  string
	done  string
	apply func(context.Context, string) error
}

// handleEmailLinkPage renders the confirm page. It changes nothing, so mail scanners that follow
// links cannot confirm or undo anything.
func (a *TheAuth) handleEmailLinkPage(route emailLinkRoute) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := r.URL.Query().Get("token")
		rec, err := a.liveEmailChange(r.Context(), token, route.kind)
		if err != nil {
			status, _, page, _ := emailLinkFailure(err)
			emailchange.WritePage(w, status, page, emailchange.PageData{})
			return
		}
		emailchange.WritePage(w, http.StatusOK, route.page, emailchange.PageData{
			Token: token, OldEmail: emailchange.Mask(rec.OldEmail), NewEmail: emailchange.Mask(rec.NewEmail),
		})
	}
}

// handleEmailLink answers a form post with a page and a JSON post with JSON.
func (a *TheAuth) handleEmailLink(route emailLinkRoute) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, emailChangeBodyLimit)
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		asJSON := ct == "application/json"
		var token string
		if asJSON {
			var body struct {
				Token string `json:"token"`
			}
			if json.NewDecoder(r.Body).Decode(&body) == nil {
				token = body.Token
			}
		} else {
			token = r.PostFormValue("token")
		}
		err := route.apply(r.Context(), token)
		status, code, page, msg := http.StatusOK, "", route.done, ""
		if err != nil {
			status, code, page, msg = emailLinkFailure(err)
		}
		if !asJSON {
			emailchange.WritePage(w, status, page, emailchange.PageData{})
			return
		}
		signinnotice.SetPageHeaders(w.Header())
		if err == nil {
			writeJSON(w, status, map[string]bool{"ok": true})
			return
		}
		a.jsonError(w, r, status, code, msg)
	}
}

func emailLinkFailure(err error) (status int, code, page, message string) {
	var te *TheAuthError
	if errors.As(err, &te) {
		switch te.Code {
		case CodeEmailChangeInvalid:
			return http.StatusGone, te.Code, emailchange.PageInvalid, te.Message
		case CodeEmailChangeNotAllowed:
			return http.StatusForbidden, te.Code, emailchange.PageInvalid, te.Message
		}
	}
	slog.Error("theauth: email change link failed", "err", err.Error())
	return http.StatusInternalServerError, "internal", emailchange.PageError, "internal error"
}
