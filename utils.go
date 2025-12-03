package bip32

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/big"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/base58"
)

var (
	curveParams = btcec.S256().Params()
)

//
// Hashes
//

func hashSha256(data []byte) ([]byte, error) {
	h := sha256.Sum256(data)
	return h[:], nil
}

func hashDoubleSha256(data []byte) ([]byte, error) {
	h1 := sha256.Sum256(data)
	h2 := sha256.Sum256(h1[:])
	return h2[:], nil
}

// hash160 computes RIPEMD160(SHA256(data))
// Uses the btcutil implementation for RIPEMD160
func hash160(data []byte) ([]byte, error) {
	h := sha256.Sum256(data)
	return ripemd160Hash(h[:]), nil
}

// ripemd160Hash computes RIPEMD160 hash
// Inline implementation to avoid deprecated golang.org/x/crypto/ripemd160
func ripemd160Hash(data []byte) []byte {
	// RIPEMD-160 produces a 160-bit (20-byte) hash
	h := newRipemd160()
	h.Write(data)
	return h.Sum(nil)
}

//
// Encoding
//

func checksum(data []byte) ([]byte, error) {
	hash, err := hashDoubleSha256(data)
	if err != nil {
		return nil, err
	}
	return hash[:4], nil
}

func addChecksumToBytes(data []byte) ([]byte, error) {
	cs, err := checksum(data)
	if err != nil {
		return nil, err
	}
	return append(data, cs...), nil
}

func base58Encode(data []byte) string {
	return base58.Encode(data)
}

func base58Decode(data string) ([]byte, error) {
	return base58.Decode(data), nil
}

//
// Keys
//

func publicKeyForPrivateKey(key []byte) []byte {
	_, pubKey := btcec.PrivKeyFromBytes(key)
	return pubKey.SerializeCompressed()
}

func addPublicKeys(key1 []byte, key2 []byte) []byte {
	x1, y1 := expandPublicKey(key1)
	x2, y2 := expandPublicKey(key2)

	// Use the curve's Add method
	x3, y3 := btcec.S256().Add(x1, y1, x2, y2)
	return compressPublicKey(x3, y3)
}

func addPrivateKeys(key1 []byte, key2 []byte) []byte {
	var key1Int, key2Int big.Int
	key1Int.SetBytes(key1)
	key2Int.SetBytes(key2)

	key1Int.Add(&key1Int, &key2Int)
	key1Int.Mod(&key1Int, curveParams.N)

	b := key1Int.Bytes()
	if len(b) < 32 {
		extra := make([]byte, 32-len(b))
		b = append(extra, b...)
	}
	return b
}

func compressPublicKey(x *big.Int, y *big.Int) []byte {
	var key bytes.Buffer

	// Write header; 0x2 for even y value; 0x3 for odd
	key.WriteByte(byte(0x2) + byte(y.Bit(0)))

	// Write X coord; Pad the key so x is aligned with the LSB
	xBytes := x.Bytes()
	for i := 0; i < (PublicKeyCompressedLength - 1 - len(xBytes)); i++ {
		key.WriteByte(0x0)
	}
	key.Write(xBytes)

	return key.Bytes()
}

// expandPublicKey decompresses a compressed public key
func expandPublicKey(key []byte) (*big.Int, *big.Int) {
	pubKey, err := btcec.ParsePubKey(key)
	if err != nil {
		// Fallback to manual decompression for compatibility
		return expandPublicKeyManual(key)
	}
	return pubKey.X(), pubKey.Y()
}

// expandPublicKeyManual is the fallback manual decompression
// As described at https://crypto.stackexchange.com/a/8916
func expandPublicKeyManual(key []byte) (*big.Int, *big.Int) {
	Y := big.NewInt(0)
	X := big.NewInt(0)
	X.SetBytes(key[1:])

	// y² = x³ + b (since a = 0 for secp256k1)
	ySquared := new(big.Int)
	ySquared.Exp(X, big.NewInt(3), nil)
	ySquared.Add(ySquared, curveParams.B)

	Y.ModSqrt(ySquared, curveParams.P)

	Ymod2 := new(big.Int)
	Ymod2.Mod(Y, big.NewInt(2))

	signY := uint64(key[0]) - 2
	if signY != Ymod2.Uint64() {
		Y.Sub(curveParams.P, Y)
	}

	return X, Y
}

func validatePrivateKey(key []byte) error {
	// Check key length
	if len(key) != 32 {
		return ErrInvalidPrivateKey
	}

	// Check if key is zero
	allZero := true
	for _, b := range key {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return ErrInvalidPrivateKey
	}

	// Check if key is within curve order
	keyInt := new(big.Int).SetBytes(key)
	if keyInt.Cmp(curveParams.N) >= 0 {
		return ErrInvalidPrivateKey
	}

	return nil
}

func validateChildPublicKey(key []byte) error {
	x, y := expandPublicKey(key)

	if x.Sign() == 0 || y.Sign() == 0 {
		return ErrInvalidPublicKey
	}

	return nil
}

//
// Numerical
//

func uint32Bytes(i uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, i)
	return b
}
