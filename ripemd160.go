package bip32

// RIPEMD-160 implementation
// This is a clean-room implementation to avoid the deprecated golang.org/x/crypto/ripemd160

import (
	"encoding/binary"
	"hash"
)

const (
	ripemd160Size  = 20
	ripemd160Block = 64
)

type ripemd160Digest struct {
	s  [5]uint32
	x  [ripemd160Block]byte
	nx int
	tc uint64
}

func newRipemd160() hash.Hash {
	d := new(ripemd160Digest)
	d.Reset()
	return d
}

func (d *ripemd160Digest) Reset() {
	d.s[0] = 0x67452301
	d.s[1] = 0xefcdab89
	d.s[2] = 0x98badcfe
	d.s[3] = 0x10325476
	d.s[4] = 0xc3d2e1f0
	d.nx = 0
	d.tc = 0
}

func (d *ripemd160Digest) Size() int      { return ripemd160Size }
func (d *ripemd160Digest) BlockSize() int { return ripemd160Block }

func (d *ripemd160Digest) Write(p []byte) (nn int, err error) {
	nn = len(p)
	d.tc += uint64(nn)
	if d.nx > 0 {
		n := copy(d.x[d.nx:], p)
		d.nx += n
		if d.nx == ripemd160Block {
			block(d, d.x[:])
			d.nx = 0
		}
		p = p[n:]
	}
	if len(p) >= ripemd160Block {
		n := len(p) &^ (ripemd160Block - 1)
		block(d, p[:n])
		p = p[n:]
	}
	if len(p) > 0 {
		d.nx = copy(d.x[:], p)
	}
	return
}

func (d *ripemd160Digest) Sum(in []byte) []byte {
	d0 := *d
	hash := d0.checkSum()
	return append(in, hash[:]...)
}

func (d *ripemd160Digest) checkSum() [ripemd160Size]byte {
	tc := d.tc
	var tmp [64]byte
	tmp[0] = 0x80
	if tc%64 < 56 {
		d.Write(tmp[0 : 56-tc%64])
	} else {
		d.Write(tmp[0 : 64+56-tc%64])
	}

	tc <<= 3
	for i := uint(0); i < 8; i++ {
		tmp[i] = byte(tc >> (8 * i))
	}
	d.Write(tmp[0:8])

	if d.nx != 0 {
		panic("d.nx != 0")
	}

	var digest [ripemd160Size]byte
	for i, s := range d.s {
		digest[i*4] = byte(s)
		digest[i*4+1] = byte(s >> 8)
		digest[i*4+2] = byte(s >> 16)
		digest[i*4+3] = byte(s >> 24)
	}
	return digest
}

// RIPEMD-160 round functions
func f(j int, x, y, z uint32) uint32 {
	switch {
	case j < 16:
		return x ^ y ^ z
	case j < 32:
		return (x & y) | (^x & z)
	case j < 48:
		return (x | ^y) ^ z
	case j < 64:
		return (x & z) | (y & ^z)
	default:
		return x ^ (y | ^z)
	}
}

// Round constants
var kl = [5]uint32{0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e}
var kr = [5]uint32{0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000}

// Selection of message word
var rl = [80]int{
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
	3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
	1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
	4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
}

var rr = [80]int{
	5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
	6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
	15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
	8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
	12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
}

// Amount of rotate left
var sl = [80]uint{
	11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
	7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
	11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
	11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
	9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
}

var sr = [80]uint{
	8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
	9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
	9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
	15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
	8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
}

func rotl(x uint32, n uint) uint32 {
	return (x << n) | (x >> (32 - n))
}

func block(d *ripemd160Digest, p []byte) {
	var x [16]uint32
	var alpha, beta uint32

	for len(p) >= ripemd160Block {
		a, b, c, d0, e := d.s[0], d.s[1], d.s[2], d.s[3], d.s[4]
		aa, bb, cc, dd, ee := a, b, c, d0, e

		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(p[i*4:])
		}

		// Left rounds
		for j := 0; j < 80; j++ {
			alpha = a + f(j, b, c, d0) + x[rl[j]] + kl[j/16]
			alpha = rotl(alpha, sl[j]) + e
			beta = rotl(c, 10)
			a, b, c, d0, e = e, alpha, b, beta, d0
		}

		// Right rounds
		for j := 0; j < 80; j++ {
			alpha = aa + f(79-j, bb, cc, dd) + x[rr[j]] + kr[j/16]
			alpha = rotl(alpha, sr[j]) + ee
			beta = rotl(cc, 10)
			aa, bb, cc, dd, ee = ee, alpha, bb, beta, dd
		}

		// Combine
		t := d.s[1] + c + dd
		d.s[1] = d.s[2] + d0 + ee
		d.s[2] = d.s[3] + e + aa
		d.s[3] = d.s[4] + a + bb
		d.s[4] = d.s[0] + b + cc
		d.s[0] = t

		p = p[ripemd160Block:]
	}
}
