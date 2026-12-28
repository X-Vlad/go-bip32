package bip32

import (
	"bytes"
	"math/big"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

// BIP32 test vector 5, all 16 invalid extended keys.
// err == nil marks keys that the spec calls invalid but Deserialize accepts on
// purpose: the key material is fine, only the header is wrong, and rejecting them
// would also break tpub/zpub and similar keys that work today. The strict
// functions reject all 16.
func TestBip32TestVector5(t *testing.T) {
	tests := []struct {
		name      string
		base58    string
		err       error
		strictErr error
	}{
		{"pubkey version / prvkey mismatch", "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm", nil, ErrVersionMismatch},
		{"prvkey version / pubkey mismatch", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH", nil, ErrVersionMismatch},
		{"invalid pubkey prefix 04", "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn", ErrInvalidPublicKey, ErrInvalidPublicKey},
		{"invalid prvkey prefix 04", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ", ErrInvalidPublicKey, ErrInvalidPublicKey},
		{"invalid pubkey prefix 01", "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4", ErrInvalidPublicKey, ErrInvalidPublicKey},
		{"invalid prvkey prefix 01", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J", ErrInvalidPublicKey, ErrInvalidPublicKey},
		{"zero depth with non-zero parent fingerprint", "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv", nil, ErrInvalidMasterKey},
		{"zero depth with non-zero parent fingerprint", "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ", nil, ErrInvalidMasterKey},
		{"zero depth with non-zero index", "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN", nil, ErrInvalidMasterKey},
		{"zero depth with non-zero index", "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8", nil, ErrInvalidMasterKey},
		{"unknown extended key version", "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4", nil, ErrUnknownVersion},
		{"unknown extended key version", "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9", nil, ErrUnknownVersion},
		{"private key 0 not in 1..n-1", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx", ErrInvalidPrivateKey, ErrInvalidPrivateKey},
		{"private key n not in 1..n-1", "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G", ErrInvalidPrivateKey, ErrInvalidPrivateKey},
		{"invalid pubkey 020000000000000000000000000000000000000000000000000000000000000007", "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY", ErrInvalidPublicKey, ErrInvalidPublicKey},
		{"invalid checksum", "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL", ErrInvalidChecksum, ErrInvalidChecksum},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			key, err := B58Deserialize(test.base58)
			assert.Equal(t, test.err, err)
			assert.Equal(t, test.err == nil, key != nil)

			key, err = B58DeserializeStrict(test.base58)
			assert.Equal(t, test.strictErr, err)
			assert.Nil(t, key)
		})
	}
}

// tpub and zpub from the same key material: accepted by Deserialize, not by strict
func TestDeserializeOtherVersions(t *testing.T) {
	for _, version := range [][]byte{{0x04, 0x35, 0x87, 0xCF}, {0x04, 0xB2, 0x47, 0x46}} {
		pub := testMaster(t).PublicKey()
		pub.Version = version

		key, err := B58Deserialize(pub.String())
		assert.NoError(t, err)
		assert.Equal(t, pub, key)

		_, err = B58DeserializeStrict(pub.String())
		assert.Equal(t, ErrUnknownVersion, err)
	}
}

func testMaster(t *testing.T) *Key {
	key, err := NewMasterKey([]byte("0123456789abcdef"))
	assert.NoError(t, err)
	return key
}

func TestNewChildKeyInvalidPublicParent(t *testing.T) {
	valid := testMaster(t).PublicKey()

	notOnCurve := make([]byte, 33)
	notOnCurve[0], notOnCurve[32] = 0x02, 0x07
	badPrefix := bytes.Clone(valid.Key)
	badPrefix[0] = 0x04

	for _, keyBytes := range [][]byte{nil, valid.Key[:32], notOnCurve, badPrefix, make([]byte, 33)} {
		parent := *valid
		parent.Key = keyBytes
		_, err := parent.NewChildKey(0)
		assert.Equal(t, ErrInvalidPublicKey, err)
	}
}

// intermediaryWith builds an HMAC output with the given IL
func intermediaryWith(il *big.Int) []byte {
	return append(il.FillBytes(make([]byte, 32)), make([]byte, 32)...)
}

func TestChildInvalidIL(t *testing.T) {
	priv := testMaster(t)
	pub := priv.PublicKey()
	n := curveParams.N
	one := big.NewInt(1)
	max := new(big.Int).Sub(new(big.Int).Lsh(one, 256), one)

	// IL >= n is invalid
	for _, il := range []*big.Int{n, new(big.Int).Add(n, one), max} {
		_, err := priv.childFromIntermediary(0, intermediaryWith(il))
		assert.Equal(t, ErrInvalidPrivateKey, err)
		_, err = pub.childFromIntermediary(0, intermediaryWith(il))
		assert.Equal(t, ErrInvalidPublicKey, err)
	}

	// IL = n - k gives a zero private key and the point at infinity
	k := new(big.Int).SetBytes(priv.Key)
	il := new(big.Int).Sub(n, k)
	_, err := priv.childFromIntermediary(0, intermediaryWith(il))
	assert.Equal(t, ErrInvalidPrivateKey, err)
	_, err = pub.childFromIntermediary(0, intermediaryWith(il))
	assert.Equal(t, ErrInvalidPublicKey, err)

	// valid edge cases: 1, n - 1 and k (point doubling), both ways must agree
	for _, il := range []*big.Int{one, new(big.Int).Sub(n, one), k} {
		childPriv, err := priv.childFromIntermediary(0, intermediaryWith(il))
		assert.NoError(t, err)
		childPub, err := pub.childFromIntermediary(0, intermediaryWith(il))
		assert.NoError(t, err)
		assert.Equal(t, childPriv.PublicKey(), childPub)
	}
}

func TestNoSharedMemory(t *testing.T) {
	master := testMaster(t)

	// appending to the master key must not overwrite its chain code
	chainCode := bytes.Clone(master.ChainCode)
	_ = append(master.Key, 0x01)
	assert.Equal(t, chainCode, master.ChainCode)

	// deriving must not write past the end of a caller's slice
	pub := master.PublicKey()
	buf := append(bytes.Clone(pub.Key), 0xAA, 0xAA, 0xAA, 0xAA)
	pub.Key = buf[:33]
	_, err := pub.NewChildKey(5)
	assert.NoError(t, err)
	assert.Equal(t, []byte{0xAA, 0xAA, 0xAA, 0xAA}, buf[33:])

	// a deserialized key must not depend on the input buffer
	data, err := master.Serialize()
	assert.NoError(t, err)
	key, err := Deserialize(data)
	assert.NoError(t, err)
	for i := range data {
		data[i] = 0
	}
	assert.Equal(t, master.String(), key.String())

	// wiping a public copy must not touch the original
	want := master.String()
	cp := master.PublicKey()
	for _, b := range [][]byte{cp.Key, cp.ChainCode, cp.FingerPrint, cp.ChildNumber} {
		for i := range b {
			b[i] = 0xFF
		}
	}
	assert.Equal(t, want, master.String())
}

// Deriving from one deserialized xpub in several goroutines used to return
// wrong children without an error
func TestConcurrentPublicDerivation(t *testing.T) {
	const children, workers, rounds = 100, 8, 10
	master := testMaster(t)

	want := make([]string, children)
	for i := range want {
		child, err := master.NewChildKey(uint32(i))
		assert.NoError(t, err)
		want[i] = child.PublicKey().String()
	}

	parent, err := B58Deserialize(master.PublicKey().String())
	assert.NoError(t, err)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for r := 0; r < rounds*children; r++ {
				i := (r + w*children/workers) % children
				child, err := parent.NewChildKey(uint32(i))
				if err != nil || child.String() != want[i] {
					t.Errorf("wrong child %d", i)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}
