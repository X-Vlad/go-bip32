package bip32

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Vectors published by the authors of RIPEMD-160:
// https://homes.esat.kuleuven.be/~bosselae/ripemd160.html
func TestRipemd160Vectors(t *testing.T) {
	tests := []struct {
		in, out string
	}{
		{"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"},
		{"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"},
		{"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"},
		{"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"},
		{"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"},
		{"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "12a053384a9c0c88e405a06c27dcf49ada62eb2b"},
		{"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "b0e20b6e3116640286ed3a87a5713079b21f5189"},
		{strings.Repeat("1234567890", 8), "9b752e45573d4b39f4dbd3323cab82bf63326bfb"},
		{strings.Repeat("a", 1000000), "52783243c1697bdbe16d37f97f68f08325dc1528"},
	}

	for _, test := range tests {
		assert.Equal(t, test.out, hex.EncodeToString(ripemd160Hash([]byte(test.in))))

		// same input written in uneven chunks
		h := newRipemd160()
		for in, n := test.in, 1; len(in) > 0; n = n%130 + 7 {
			if n > len(in) {
				n = len(in)
			}
			h.Write([]byte(in[:n]))
			in = in[n:]
		}
		assert.Equal(t, test.out, hex.EncodeToString(h.Sum(nil)))
	}
}
