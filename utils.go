package bip32

import (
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

func hashDoubleSha256(data []byte) ([]byte, error) {
	h1 := sha256.Sum256(data)
	h2 := sha256.Sum256(h1[:])
	return h2[:], nil
}

// hash160 computes RIPEMD160(SHA256(data))
// Uses the inline implementation from ripemd160.go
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

func addPublicKeys(key1 []byte, key2 []byte) ([]byte, error) {
	pubKey1, err := parsePublicKey(key1)
	if err != nil {
		return nil, err
	}
	pubKey2, err := parsePublicKey(key2)
	if err != nil {
		return nil, err
	}

	var p1, p2, sum btcec.JacobianPoint
	pubKey1.AsJacobian(&p1)
	pubKey2.AsJacobian(&p2)
	btcec.AddNonConst(&p1, &p2, &sum)

	// The point at infinity is not a public key
	if (sum.X.IsZero() && sum.Y.IsZero()) || sum.Z.IsZero() {
		return nil, ErrInvalidPublicKey
	}

	sum.ToAffine()
	return btcec.NewPublicKey(&sum.X, &sum.Y).SerializeCompressed(), nil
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

// parsePublicKey parses a 33 byte compressed public key.
// Returns ErrInvalidPublicKey if it does not encode a point on the curve.
func parsePublicKey(key []byte) (*btcec.PublicKey, error) {
	if len(key) != PublicKeyCompressedLength {
		return nil, ErrInvalidPublicKey
	}

	pubKey, err := btcec.ParsePubKey(key)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	return pubKey, nil
}

// isBelowCurveOrder reports whether the big-endian number is less than n
func isBelowCurveOrder(b []byte) bool {
	return new(big.Int).SetBytes(b).Cmp(curveParams.N) < 0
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
	if !isBelowCurveOrder(key) {
		return ErrInvalidPrivateKey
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
