package integration

import (
	"net/http"
	"testing"
)

func TestSeveralUsersBehindOneIPCanStartSAMLSignIn(t *testing.T) {
	f := newSSOFixture(t, nil)
	base := f.server.URL + "/auth/saml/" + f.conn.ID.String()
	for user := 1; user <= 20; user++ {
		for path, want := range map[string]int{"/login": http.StatusFound, "/metadata": http.StatusOK} {
			resp, err := noFollow.Get(base + path)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != want {
				t.Fatalf("user %d %s: status %d, want %d", user, path, resp.StatusCode, want)
			}
		}
	}
}
