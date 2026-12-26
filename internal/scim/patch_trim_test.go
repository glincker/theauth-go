package scim_test

import (
	"encoding/json"
	"testing"

	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/scim"
)

func TestPatchUserNameIsTrimmed(t *testing.T) {
	u := &models.User{}
	active := true
	ops := []scim.PatchOp{{Op: "replace", Path: "userName", Value: json.RawMessage(`" New@Corp.test "`)}}
	if err := scim.ApplyUserPatch(u, ops, &active); err != nil || u.Email != "new@corp.test" {
		t.Fatalf("%q %v", u.Email, err)
	}
}
