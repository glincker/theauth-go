package authzen_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/glincker/theauth-go/v2/authzen"
	"github.com/glincker/theauth-go/v2/policy"
)

// A decision point over a fixed policy. Hosts with a theauth instance use Mount and APITokenAuth.
func Example() {
	doc, err := policy.Parse([]byte(`{"version":"1","statements":[
	  {"effect":"allow","actions":["can_read"],"resources":["document:*"]}]}`))
	if err != nil {
		panic(err)
	}
	h, err := authzen.New(authzen.Config{
		PolicyDecisionPoint: "https://pdp.example.com",
		Decider:             &authzen.PolicyDecider{Source: authzen.StaticPolicies(doc)},
		Authenticate: func(r *http.Request) (authzen.Caller, error) {
			// Replace with a real credential check. There is no anonymous mode.
			if r.Header.Get("Authorization") != "Bearer example-only" {
				return authzen.Caller{}, authzen.ErrUnauthenticated
			}
			return authzen.Caller{ID: "gateway"}, nil
		},
	})
	if err != nil {
		panic(err)
	}
	r := httptest.NewRequest(http.MethodPost, authzen.PathEvaluations, strings.NewReader(`{
	  "subject": {"type": "user", "id": "alice@example.com"},
	  "action": {"name": "can_read"},
	  "options": {"evaluations_semantic": "execute_all"},
	  "evaluations": [
	    {"resource": {"type": "document", "id": "1"}},
	    {"action": {"name": "can_edit"}, "resource": {"type": "document", "id": "1"}}
	  ]
	}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer example-only")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	fmt.Println(w.Code)
	fmt.Println(strings.TrimSpace(w.Body.String()))
	// Output:
	// 200
	// {"evaluations":[{"decision":true,"context":{"decision_code":"allowed"}},{"decision":false,"context":{"decision_code":"no_permission"}}]}
}
