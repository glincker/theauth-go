package mailboxclaim

import (
	"bytes"
	"html/template"
	"net/http"

	"github.com/glincker/theauth-go/v2/internal/signinnotice"
)

var confirmPage = template.Must(template.New("confirm").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Confirm sign in</title></head>
<body><h1>Confirm sign in</h1>
<p>Confirming signs you in and removes the password and other sign-in methods that were added to this account before now. If you did not ask for this link, close this page.</p>
<form method="post" action="verify"><input type="hidden" name="token" value="{{.}}"><button type="submit">Confirm and sign in</button></form>
</body></html>`))

// WriteConfirmPage asks before a magic link removes credentials. Rendering it changes nothing.
func WriteConfirmPage(w http.ResponseWriter, token string) {
	var buf bytes.Buffer
	if err := confirmPage.Execute(&buf, token); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	signinnotice.SetPageHeaders(w.Header())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}
