package models

import "context"

type selfActorKey struct{}

// WithSelfActor records that the library verified the request is the user's own although it holds
// no session, for example by a mailed reset token. Security notices then include its facts.
func WithSelfActor(ctx context.Context, userID ULID) context.Context {
	return context.WithValue(ctx, selfActorKey{}, userID)
}

// SelfActorFrom returns the user recorded by WithSelfActor.
func SelfActorFrom(ctx context.Context) (ULID, bool) {
	id, ok := ctx.Value(selfActorKey{}).(ULID)
	return id, ok
}
