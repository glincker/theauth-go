package memory_test

import (
	"context"
	"sync"
	"testing"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// Reads on a fresh store run under the read lock, so they must not initialise state. Run with -race.
func TestConcurrentFirstReads(t *testing.T) {
	ctx := context.Background()
	for range 20 {
		s := memory.New()
		var wg sync.WaitGroup
		start := make(chan struct{})
		for _, read := range []func(){
			func() { _, _ = s.SAMLIdentityByConnectionAndNameID(ctx, theauth.ULID{}, "n") },
			func() { _, _ = s.OrganizationByID(ctx, theauth.ULID{}) },
			func() { _, _ = s.PermissionByName(ctx, "n") },
			func() { _, _ = s.OAuthClientByClientID(ctx, "n") },
			func() { _, _ = s.BackchannelRequestByID(ctx, "n") },
		} {
			for range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					read()
				}()
			}
		}
		close(start)
		wg.Wait()
	}
}
