// Package signinnotice holds the parts of sign-in notices that need no server state: device
// recognition, report link tokens, the default mail text and the report pages.
package signinnotice

import (
	"context"
	"strings"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/models"
)

// idLen is the length of crypto.NewToken output.
const idLen = 43

// DeviceStore is the persistence Recognize needs.
type DeviceStore interface {
	TouchKnownDevice(ctx context.Context, userID models.ULID, deviceHash []byte, at time.Time) (bool, error)
	RecordKnownDevice(ctx context.Context, userID models.ULID, deviceHash []byte, at time.Time) error
}

func wellFormed(s string) bool {
	if len(s) != idLen {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// DeviceIDs returns up to max well formed device ids from a cookie value.
func DeviceIDs(value string, max int) []string {
	var out []string
	for _, id := range strings.Split(value, ".") {
		if len(out) < max && wellFormed(id) {
			out = append(out, id)
		}
	}
	return out
}

// Recognition is the outcome of matching a browser's ids against one user's devices.
type Recognition struct {
	Known bool
	// Hash identifies the device that was matched or recorded.
	Hash []byte
	// Cookie is the value the browser should now hold.
	Cookie string
}

// Recognize matches ids against the user's devices and records a new device when none match. An id
// the browser sent is never recorded, so a planted cookie cannot make a later sign-in look familiar.
// A browser holds one id per account (up to max), so shared browsers do not keep looking new.
func Recognize(ctx context.Context, store DeviceStore, userID models.ULID, ids []string, max int, at time.Time) (Recognition, error) {
	for i, id := range ids {
		hash := crypto.HashToken(id)
		known, err := store.TouchKnownDevice(ctx, userID, hash, at)
		if err != nil {
			return Recognition{}, err
		}
		if known {
			ordered := append([]string{id}, ids[:i]...)
			ordered = append(ordered, ids[i+1:]...)
			return Recognition{Known: true, Hash: hash, Cookie: strings.Join(ordered, ".")}, nil
		}
	}
	id, err := crypto.NewToken()
	if err != nil {
		return Recognition{}, err
	}
	hash := crypto.HashToken(id)
	if err := store.RecordKnownDevice(ctx, userID, hash, at); err != nil {
		return Recognition{}, err
	}
	ordered := append([]string{id}, ids...)
	if len(ordered) > max {
		ordered = ordered[:max]
	}
	return Recognition{Hash: hash, Cookie: strings.Join(ordered, ".")}, nil
}
