package bip32

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"errors"
)

const (
	// FirstHardenedChild is the index of the first "hardened" child key as per the
	// BIP32 spec
	FirstHardenedChild = uint32(0x80000000)

	// PublicKeyCompressedLength is the byte count of a compressed public key
	PublicKeyCompressedLength = 33
)

var (
	// PrivateWalletVersion is the version flag for serialized private keys (mainnet)
	PrivateWalletVersion = []byte{0x04, 0x88, 0xAD, 0xE4}

	// PublicWalletVersion is the version flag for serialized public keys (mainnet)
	PublicWalletVersion = []byte{0x04, 0x88, 0xB2, 0x1E}

	// ErrSerializedKeyWrongSize is returned when trying to deserialize a key that
	// has an incorrect length
	ErrSerializedKeyWrongSize = errors.New("serialized keys should be exactly 82 bytes")

	// ErrHardenedChildPublicKey is returned when trying to create a hardened child
	// of the public key
	ErrHardenedChildPublicKey = errors.New("cannot create hardened child for public key")

	// ErrInvalidChecksum is returned when deserializing a key with an incorrect
	// checksum
	ErrInvalidChecksum = errors.New("checksum doesn't match")

	// ErrInvalidPrivateKey is returned when a derived private key is invalid
	ErrInvalidPrivateKey = errors.New("invalid private key")

	// ErrInvalidPublicKey is returned when a derived public key is invalid
	ErrInvalidPublicKey = errors.New("invalid public key")

	// ErrUnknownVersion is returned by the strict functions when the version is
	// neither PrivateWalletVersion nor PublicWalletVersion
	ErrUnknownVersion = errors.New("unknown extended key version")

	// ErrVersionMismatch is returned by the strict functions when a public version
	// is used with a private key or the other way around
	ErrVersionMismatch = errors.New("version doesn't match the key type")

	// ErrInvalidMasterKey is returned by the strict functions when a key at depth 0
	// has a non-zero parent fingerprint or child number
	ErrInvalidMasterKey = errors.New("zero depth with non-zero fingerprint or child number")

	// Deprecated: Use ErrHardenedChildPublicKey instead.
	// ErrHardnedChildPublicKey is kept for backward compatibility.
	ErrHardnedChildPublicKey = ErrHardenedChildPublicKey
)

// Key represents a BIP32 extended key
type Key struct {
	Key         []byte // 33 bytes
	Version     []byte // 4 bytes
	ChildNumber []byte // 4 bytes
	FingerPrint []byte // 4 bytes
	ChainCode   []byte // 32 bytes
	Depth       byte   // 1 byte
	IsPrivate   bool   // unserialized
}

// NewMasterKey creates a new master extended key from a seed
func NewMasterKey(seed []byte) (*Key, error) {
	// Generate key and chaincode
	mac := hmac.New(sha512.New, []byte("Bitcoin seed"))
	_, err := mac.Write(seed)
	if err != nil {
		return nil, err
	}
	intermediary := mac.Sum(nil)

	// Split it into our key and chain code. The capacity of the key is limited so
	// that append(key.Key, ...) cannot overwrite the chain code
	keyBytes := intermediary[:32:32]
	chainCode := intermediary[32:]

	// Validate key
	err = validatePrivateKey(keyBytes)
	if err != nil {
		return nil, err
	}

	// Create the key struct
	key := &Key{
		Version:     PrivateWalletVersion,
		ChainCode:   chainCode,
		Key:         keyBytes,
		Depth:       0x0,
		ChildNumber: []byte{0x00, 0x00, 0x00, 0x00},
		FingerPrint: []byte{0x00, 0x00, 0x00, 0x00},
		IsPrivate:   true,
	}

	return key, nil
}

// NewChildKey derives a child key from a given parent as outlined by BIP32
func (key *Key) NewChildKey(childIdx uint32) (*Key, error) {
	// Fail early if trying to create hardened child from public key
	if !key.IsPrivate && childIdx >= FirstHardenedChild {
		return nil, ErrHardenedChildPublicKey
	}

	intermediary, err := key.getIntermediary(childIdx)
	if err != nil {
		return nil, err
	}

	return key.childFromIntermediary(childIdx, intermediary)
}

// childFromIntermediary builds the child key from the HMAC output (IL || IR)
func (key *Key) childFromIntermediary(childIdx uint32, intermediary []byte) (*Key, error) {
	// BIP32: the child is invalid if IL >= n, it must not be reduced modulo n
	if !isBelowCurveOrder(intermediary[:32]) {
		if key.IsPrivate {
			return nil, ErrInvalidPrivateKey
		}
		return nil, ErrInvalidPublicKey
	}

	// Create child Key with data common to both scenarios
	childKey := &Key{
		ChildNumber: uint32Bytes(childIdx),
		ChainCode:   intermediary[32:],
		Depth:       key.Depth + 1,
		IsPrivate:   key.IsPrivate,
	}

	// BIP32 CKDpriv
	if key.IsPrivate {
		childKey.Version = PrivateWalletVersion
		fingerprint, err := hash160(publicKeyForPrivateKey(key.Key))
		if err != nil {
			return nil, err
		}
		childKey.FingerPrint = fingerprint[:4]
		childKey.Key = addPrivateKeys(intermediary[:32], key.Key)

		// Validate key
		err = validatePrivateKey(childKey.Key)
		if err != nil {
			return nil, err
		}
	} else {
		// BIP32 CKDpub
		keyBytes, err := addPublicKeys(publicKeyForPrivateKey(intermediary[:32]), key.Key)
		if err != nil {
			return nil, err
		}

		childKey.Version = PublicWalletVersion
		fingerprint, err := hash160(key.Key)
		if err != nil {
			return nil, err
		}
		childKey.FingerPrint = fingerprint[:4]
		childKey.Key = keyBytes
	}

	return childKey, nil
}

func (key *Key) getIntermediary(childIdx uint32) ([]byte, error) {
	// Get intermediary to create key and chaincode from
	// Hardened children are based on the private key
	// Non-hardened children are based on the public key
	childIndexBytes := uint32Bytes(childIdx)

	var data []byte
	if childIdx >= FirstHardenedChild {
		data = append([]byte{0x0}, key.Key...)
	} else {
		if key.IsPrivate {
			data = publicKeyForPrivateKey(key.Key)
		} else {
			// copy, appending to key.Key could write into memory shared with
			// the caller or with a concurrent derivation
			data = append(data, key.Key...)
		}
	}
	data = append(data, childIndexBytes...)

	mac := hmac.New(sha512.New, key.ChainCode)
	_, err := mac.Write(data)
	if err != nil {
		return nil, err
	}
	return mac.Sum(nil), nil
}

// PublicKey returns the public version of key or returns a copy.
// This is the 'Neuter' function from the BIP32 spec.
func (key *Key) PublicKey() *Key {
	var keyBytes []byte
	if key.IsPrivate {
		keyBytes = publicKeyForPrivateKey(key.Key)
	} else {
		keyBytes = bytes.Clone(key.Key)
	}

	return &Key{
		Version:     PublicWalletVersion,
		Key:         keyBytes,
		Depth:       key.Depth,
		ChildNumber: bytes.Clone(key.ChildNumber),
		FingerPrint: bytes.Clone(key.FingerPrint),
		ChainCode:   bytes.Clone(key.ChainCode),
		IsPrivate:   false,
	}
}

// Serialize a Key to a 78 byte slice (+ 4 byte checksum = 82 bytes total)
func (key *Key) Serialize() ([]byte, error) {
	// Private keys should be prepended with a single null byte
	keyBytes := key.Key
	if key.IsPrivate {
		keyBytes = append([]byte{0x0}, keyBytes...)
	}

	// Write fields to buffer in order
	buffer := new(bytes.Buffer)
	buffer.Write(key.Version)
	buffer.WriteByte(key.Depth)
	buffer.Write(key.FingerPrint)
	buffer.Write(key.ChildNumber)
	buffer.Write(key.ChainCode)
	buffer.Write(keyBytes)

	// Append the standard double-SHA256 checksum
	serializedKey, err := addChecksumToBytes(buffer.Bytes())
	if err != nil {
		return nil, err
	}

	return serializedKey, nil
}

// B58Serialize encodes the Key in the standard Bitcoin base58 encoding
func (key *Key) B58Serialize() string {
	serializedKey, err := key.Serialize()
	if err != nil {
		return ""
	}

	return base58Encode(serializedKey)
}

// String encodes the Key in the standard Bitcoin base58 encoding
func (key *Key) String() string {
	return key.B58Serialize()
}

// Deserialize a byte slice into a Key. The key bytes must be a valid private key
// (1..n-1) or a valid compressed public key. The version, and the fingerprint and
// child number at depth 0, are not checked: keys with other version bytes (tpub,
// zpub, ...) are accepted. Use DeserializeStrict to check them too.
func Deserialize(data []byte) (*Key, error) {
	if len(data) != 82 {
		return nil, ErrSerializedKeyWrongSize
	}

	// The key must not share memory with the caller's buffer
	data = bytes.Clone(data)

	key := &Key{}
	key.Version = data[0:4:4]
	key.Depth = data[4]
	key.FingerPrint = data[5:9:9]
	key.ChildNumber = data[9:13:13]
	key.ChainCode = data[13:45:45]

	if data[45] == byte(0) {
		key.IsPrivate = true
		key.Key = data[46:78:78]
	} else {
		key.IsPrivate = false
		key.Key = data[45:78:78]
	}

	// Validate checksum
	cs1, err := checksum(data[0 : len(data)-4])
	if err != nil {
		return nil, err
	}

	cs2 := data[len(data)-4:]
	if !bytes.Equal(cs1, cs2) {
		return nil, ErrInvalidChecksum
	}

	// Validate the key itself
	if key.IsPrivate {
		err = validatePrivateKey(key.Key)
	} else {
		_, err = parsePublicKey(key.Key)
	}
	if err != nil {
		return nil, err
	}

	return key, nil
}

// B58Deserialize deserializes a Key encoded in base58 encoding
func B58Deserialize(data string) (*Key, error) {
	b, err := base58Decode(data)
	if err != nil {
		return nil, err
	}
	return Deserialize(b)
}

// DeserializeStrict is Deserialize that also validates the header and rejects every
// key that BIP32 calls invalid. Only mainnet xprv and xpub keys are accepted.
func DeserializeStrict(data []byte) (*Key, error) {
	key, err := Deserialize(data)
	if err != nil {
		return nil, err
	}

	isPrivateVersion := bytes.Equal(key.Version, PrivateWalletVersion)
	if !isPrivateVersion && !bytes.Equal(key.Version, PublicWalletVersion) {
		return nil, ErrUnknownVersion
	}
	if isPrivateVersion != key.IsPrivate {
		return nil, ErrVersionMismatch
	}

	zero := make([]byte, 4)
	if key.Depth == 0 && (!bytes.Equal(key.FingerPrint, zero) || !bytes.Equal(key.ChildNumber, zero)) {
		return nil, ErrInvalidMasterKey
	}

	return key, nil
}

// B58DeserializeStrict is DeserializeStrict for a Key encoded in base58 encoding
func B58DeserializeStrict(data string) (*Key, error) {
	b, err := base58Decode(data)
	if err != nil {
		return nil, err
	}
	return DeserializeStrict(b)
}

// NewSeed returns a cryptographically secure seed
func NewSeed() ([]byte, error) {
	// Generate 256 random bytes
	s := make([]byte, 256)
	_, err := rand.Read(s)
	return s, err
}
