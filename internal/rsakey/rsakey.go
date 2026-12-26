// Package rsakey checks the modulus size and exponent of RSA public keys supplied by a caller, so
// verification cost stays predictable.
package rsakey

import (
	"crypto/rsa"
	"errors"
	"math/big"
	"os"
	"strconv"
)

const (
	// MinBits is the smallest accepted modulus.
	MinBits = 2048
	// DefaultMaxBits is the largest accepted modulus unless MaxBitsEnv says otherwise.
	DefaultMaxBits = 8192
	// MaxBitsEnv overrides DefaultMaxBits, within MinBits and ceilingBits.
	MaxBitsEnv = "THEAUTH_RSA_MAX_BITS"

	ceilingBits = 16384
	maxExponent = 1<<31 - 1
)

var (
	errModulus  = errors.New("rsa modulus size out of range")
	errExponent = errors.New("rsa exponent out of range")
)

// MaxBits returns the configured modulus ceiling.
func MaxBits() int {
	n, err := strconv.Atoi(os.Getenv(MaxBitsEnv))
	if err != nil || n < MinBits || n > ceilingBits {
		return DefaultMaxBits
	}
	return n
}

// New builds a public key from big-endian modulus and exponent bytes, refusing out-of-range values.
func New(n, e []byte) (*rsa.PublicKey, error) {
	exp := new(big.Int).SetBytes(e)
	if exp.BitLen() > 31 {
		return nil, errExponent
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp.Int64())}
	if err := Check(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// Check refuses a modulus outside MinBits to MaxBits, or an exponent that is even or outside 3 to
// 2^31-1.
func Check(pub *rsa.PublicKey) error {
	if pub == nil || pub.N == nil {
		return errModulus
	}
	if bits := pub.N.BitLen(); bits < MinBits || bits > MaxBits() {
		return errModulus
	}
	if pub.E < 3 || pub.E > maxExponent || pub.E%2 == 0 {
		return errExponent
	}
	return nil
}
