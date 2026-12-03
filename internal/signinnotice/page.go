package signinnotice

import (
	"bytes"
	"html/template"
	"net/http"
)

// pageCSP allows nothing but the form post back to this origin.
const pageCSP = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// Page names accepted by WritePage.
const (
	PageConfirm = "confirm"
	PageDone    = "done"
	PageInvalid = "invalid"
	PageError   = "error"
)

// PageData fills the confirm page.
type PageData struct {
	Token    string
	At       string
	Device   string
	IPPrefix string
	// Revoked and Kept name credentials beyond sessions that a report does and does not revoke.
	Revoked string
	Kept    string
}

var pages = template.Must(template.New("pages").Parse(`
{{define "head"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>Report a sign-in</title></head><body><main>{{end}}
{{define "foot"}}</main></body></html>
{{end}}
{{define "confirm"}}{{template "head"}}<h1>Was this sign-in you?</h1>
<p>Time: {{.At}}</p><p>Device: {{.Device}}</p>{{if .IPPrefix}}<p>Network: {{.IPPrefix}}</p>{{end}}
<p>If it was you, close this page. If it was not, sign out every session on your account.</p>{{if .Revoked}}<p>Reporting also revokes: {{.Revoked}}.</p>{{end}}
<form method="post" action="report"><input type="hidden" name="token" value="{{.Token}}"><button type="submit">This was not me</button></form>{{template "foot"}}{{end}}
{{define "done"}}{{template "head"}}<h1>All sessions were signed out</h1>{{if .Revoked}}<p>Also revoked: {{.Revoked}}.</p>{{end}}{{if .Kept}}<p>Not changed: {{.Kept}}. Review them after you sign in.</p>{{end}}<p>Sign in again and change your password now.</p>{{template "foot"}}{{end}}
{{define "invalid"}}{{template "head"}}<h1>This link no longer works</h1><p>It was already used or has expired. If you are worried about your account, sign in and change your password.</p>{{template "foot"}}{{end}}
{{define "error"}}{{template "head"}}<h1>Something went wrong</h1><p>Nothing may have changed. Open the link again in a moment.</p>{{template "foot"}}{{end}}
`))

// SetPageHeaders sets the headers shared by every report response. Referrer-Policy is same-origin
// because no-referrer makes browsers send Origin: null on the form post.
func SetPageHeaders(h http.Header) {
	h.Set("Content-Security-Policy", pageCSP)
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

// WritePage renders one report page.
func WritePage(w http.ResponseWriter, status int, name string, data PageData) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	SetPageHeaders(w.Header())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
