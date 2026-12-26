package mcpresource

import (
	"crypto/rsa"
	"errors"
	"math/big"
	"os"
	"strconv"
)

// Caps on caller-supplied DPoP input: RSA cost grows with the square of the modulus length. This
// module cannot import the root module's internal check, so it keeps the same rule and env names.
const (
	rsaMinBits           = 2048
	rsaDefaultMaxBits    = 8192
	rsaCeilingBits       = 16384
	defaultMaxProofBytes = 8 << 10

	rsaMaxBitsEnv    = "THEAUTH_RSA_MAX_BITS"
	maxProofBytesEnv = "THEAUTH_DPOP_MAX_PROOF_BYTES"
)

func maxDPoPProofBytes() int {
	if n, err := strconv.Atoi(os.Getenv(maxProofBytesEnv)); err == nil && n > 0 {
		return n
	}
	return defaultMaxProofBytes
}

func rsaMaxBits() int {
	n, err := strconv.Atoi(os.Getenv(rsaMaxBitsEnv))
	if err != nil || n < rsaMinBits || n > rsaCeilingBits {
		return rsaDefaultMaxBits
	}
	return n
}

// newBoundedRSAKey refuses a modulus outside 2048 bits to the ceiling, and an exponent that is even
// or outside 3 to 2^31-1.
func newBoundedRSAKey(n, e []byte) (*rsa.PublicKey, error) {
	exp := new(big.Int).SetBytes(e)
	mod := new(big.Int).SetBytes(n)
	if bits := mod.BitLen(); bits < rsaMinBits || bits > rsaMaxBits() {
		return nil, errors.New("rsa modulus size out of range")
	}
	if exp.BitLen() > 31 || exp.Int64() < 3 || exp.Bit(0) == 0 {
		return nil, errors.New("rsa exponent out of range")
	}
	return &rsa.PublicKey{N: mod, E: int(exp.Int64())}, nil
}
