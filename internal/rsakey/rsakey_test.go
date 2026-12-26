package rsakey

import "testing"

func modulus(bits int) []byte {
	b := make([]byte, bits/8)
	for i := range b {
		b[i] = 0xff
	}
	return b
}

func TestNewBounds(t *testing.T) {
	f4 := []byte{1, 0, 1}
	cases := []struct {
		name string
		n, e []byte
		ok   bool
	}{
		{"min", modulus(2048), f4, true},
		{"max", modulus(8192), f4, true},
		{"exponent three", modulus(2048), []byte{3}, true},
		{"short", modulus(1024), f4, false},
		{"long", modulus(8200), f4, false},
		{"exponent one", modulus(2048), []byte{1}, false},
		{"even exponent", modulus(2048), []byte{4}, false},
		{"wide exponent", modulus(2048), []byte{1, 0, 0, 0, 0, 0, 0, 0, 3}, false},
	}
	for _, tc := range cases {
		if _, err := New(tc.n, tc.e); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestMaxBitsEnv(t *testing.T) {
	t.Setenv(MaxBitsEnv, "4096")
	if _, err := New(modulus(8192), []byte{3}); err == nil {
		t.Fatal("8192 bit key accepted with a 4096 ceiling")
	}
	for _, bad := range []string{"1024", "999999", "x"} {
		t.Setenv(MaxBitsEnv, bad)
		if got := MaxBits(); got != DefaultMaxBits {
			t.Errorf("MaxBits with %q = %d, want the default", bad, got)
		}
	}
}
