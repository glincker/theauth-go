package emailchange

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	good := []string{"a@example.test", "a.b+c@sub.example.test", "jose@exämple.test"}
	bad := []string{"", "a", "@example.test", "a@", "a@b@c", "<a@example.test>", "n <a@example.test>", `"a b"@example.test`,
		"a@example.test\nbcc:x@y", "a @example.test", "a@example.test (c)", strings.Repeat("a", 250) + "@x.test"}
	for _, s := range good {
		if err := Validate(s); err != nil {
			t.Errorf("Validate(%q) = %v", s, err)
		}
	}
	for _, s := range bad {
		if Validate(s) == nil {
			t.Errorf("Validate(%q) accepted", s)
		}
	}
}

func TestMask(t *testing.T) {
	for in, want := range map[string]string{"alice@example.test": "a***@example.test", "é@x.test": "é***@x.test", "broken": "***", "": "***"} {
		if got := Mask(in); got != want {
			t.Errorf("Mask(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPagesEscape(t *testing.T) {
	w := httptest.NewRecorder()
	WritePage(w, 200, PageConfirm, PageData{Token: `"><script>x</script>`, OldEmail: "<b>@x", NewEmail: "<i>@y"})
	body := w.Body.String()
	if strings.Contains(body, "<script>") || strings.Contains(body, "<b>") || strings.Contains(body, "<i>") {
		t.Fatalf("unescaped: %s", body)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("headers: %v", w.Header())
	}
}
