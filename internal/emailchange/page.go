package emailchange

import (
	"bytes"
	"html/template"
	"net/http"

	"github.com/glincker/theauth-go/v2/internal/signinnotice"
)

// Page names accepted by WritePage.
const (
	PageConfirm   = "confirm"
	PageConfirmed = "confirmed"
	PageUndo      = "undo"
	PageUndone    = "undone"
	PageInvalid   = "invalid"
	PageError     = "error"
)

// PageData fills the two confirm pages. Addresses must already be masked.
type PageData struct {
	Token    string
	OldEmail string
	NewEmail string
}

// The form actions are relative so a path prefix or a proxy prefix keeps working.
var pages = template.Must(template.New("pages").Parse(`
{{define "head"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>Email change</title></head><body><main>{{end}}
{{define "foot"}}</main></body></html>
{{end}}
{{define "confirm"}}{{template "head"}}<h1>Confirm your new email address</h1>
<p>Account: {{.OldEmail}}</p><p>New address: {{.NewEmail}}</p>
<p>Confirming signs the account out everywhere. If you did not ask for this change, close this page.</p>
<form method="post" action="confirm"><input type="hidden" name="token" value="{{.Token}}"><button type="submit">Change the address</button></form>{{template "foot"}}{{end}}
{{define "confirmed"}}{{template "head"}}<h1>Your email address was changed</h1><p>All sessions were signed out. Sign in with the new address.</p>{{template "foot"}}{{end}}
{{define "undo"}}{{template "head"}}<h1>Undo the email change?</h1>
<p>Restore: {{.OldEmail}}</p><p>Changed to: {{.NewEmail}}</p>
<p>Undoing restores your address, signs the account out everywhere and removes sign-in methods added since the change was requested.</p>
<form method="post" action="undo"><input type="hidden" name="token" value="{{.Token}}"><button type="submit">Restore my address</button></form>{{template "foot"}}{{end}}
{{define "undone"}}{{template "head"}}<h1>Your email address was restored</h1><p>All sessions were signed out. Reset your password now, then check your second factors and passkeys.</p>{{template "foot"}}{{end}}
{{define "invalid"}}{{template "head"}}<h1>This link no longer works</h1><p>It was already used, has expired or cannot be applied. If you are worried about your account, sign in and change your password.</p>{{template "foot"}}{{end}}
{{define "error"}}{{template "head"}}<h1>Something went wrong</h1><p>Open the link again in a moment.</p>{{template "foot"}}{{end}}
`))

// WritePage renders one page with the same strict headers as the sign-in report page.
func WritePage(w http.ResponseWriter, status int, name string, data PageData) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	signinnotice.SetPageHeaders(w.Header())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
