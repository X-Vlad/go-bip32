# go-bip32

![Go Version](https://img.shields.io/badge/Go-1.26.10+-00ADD8?style=flat&logo=go)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Status](https://img.shields.io/badge/Status-Stable-brightgreen.svg)
[![Go Reference](https://pkg.go.dev/badge/github.com/X-Vlad/go-bip32.svg)](https://pkg.go.dev/github.com/X-Vlad/go-bip32)

An implementation of the BIP32 spec for Hierarchical Deterministic Bitcoin addresses as a simple Go library.

## ⚠️ Important Notice

This is a modernized fork of the original [go-bip32](https://github.com/tyler-smith/go-bip32) library by tyler-smith, which has been removed from GitHub.

### Changes from the original

- **Updated dependencies**: Replaced deprecated/abandoned packages with modern alternatives
  - `github.com/FactomProject/btcutilecc` → `github.com/btcsuite/btcd/btcec/v2`
  - `github.com/FactomProject/basen` → `github.com/btcsuite/btcd/btcutil/base58`
  - Removed deprecated `golang.org/x/crypto/ripemd160`
- **Fixed typos** in error names and comments
- **Master and child key validation** according to BIP32 spec (seed length is not checked)
- **Improved error handling**
- **Better documentation**

## Installation

```bash
go get github.com/X-Vlad/go-bip32
```

### Migration from tyler-smith/go-bip32

Add this to your `go.mod`:

```
replace github.com/tyler-smith/go-bip32 => github.com/X-Vlad/go-bip32 v1.0.0
```

## Usage

```go
package main

import (
    "fmt"
    "log"
    
    "github.com/X-Vlad/go-bip32"
)

func main() {
    // Generate a seed (should be persisted, backed up, and secured)
    seed, err := bip32.NewSeed()
    if err != nil {
        log.Fatalln("Error generating seed:", err)
    }

    // Create master private key from seed
    masterKey, err := bip32.NewMasterKey(seed)
    if err != nil {
        log.Fatalln("Error creating master key:", err)
    }

    // Derive child keys
    // m/0 - first non-hardened child
    child0, _ := masterKey.NewChildKey(0)
    
    // m/0' - first hardened child
    child0H, _ := masterKey.NewChildKey(bip32.FirstHardenedChild)
    
    // Get public key for child
    child0Pub := child0.PublicKey()
    
    // Serialize keys
    fmt.Println("Master Private:", masterKey.String())
    fmt.Println("Child 0:", child0.String())
    fmt.Println("Child 0':", child0H.String())
    fmt.Println("Child 0 Public:", child0Pub.String())
}
```

### Error Handling

It's very unlikely, but possible, that a given index does not produce a valid private key. `ErrInvalidPrivateKey` should be handled by trying the next index:

```go
for i := uint32(0); ; i++ {
    child, err := parentKey.NewChildKey(i)
    if err == bip32.ErrInvalidPrivateKey {
        continue // Try next index
    }
    if err != nil {
        log.Fatal(err)
    }
    // Use child key
    break
}
```

## API Reference

### Types

```go
type Key struct {
    Key         []byte // 33 bytes - the key data
    Version     []byte // 4 bytes - version prefix
    ChildNumber []byte // 4 bytes - child index
    FingerPrint []byte // 4 bytes - parent fingerprint
    ChainCode   []byte // 32 bytes - chain code
    Depth       byte   // 1 byte - derivation depth
    IsPrivate   bool   // whether this is a private key
}
```

### Functions

- `NewSeed() ([]byte, error)` - Generate a cryptographically secure 256-byte seed
- `NewMasterKey(seed []byte) (*Key, error)` - Create master key from seed
- `Deserialize(data []byte) (*Key, error)` - Deserialize a 82-byte key
- `B58Deserialize(data string) (*Key, error)` - Deserialize a base58-encoded key
- `DeserializeStrict(data []byte) (*Key, error)` - Same as `Deserialize`, but rejects every key that BIP32 calls invalid; mainnet xprv/xpub only
- `B58DeserializeStrict(data string) (*Key, error)` - Same for a base58-encoded key

### Methods

- `(*Key) NewChildKey(childIdx uint32) (*Key, error)` - Derive a child key
- `(*Key) PublicKey() *Key` - Get the public key (neuter)
- `(*Key) Serialize() ([]byte, error)` - Serialize to 82 bytes
- `(*Key) B58Serialize() string` - Serialize to base58
- `(*Key) String() string` - Alias for B58Serialize()

### Constants

- `FirstHardenedChild = 0x80000000` - First hardened child index

## BIP Standards

This library can be used to implement:
- [BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) - Hierarchical Deterministic Wallets
- [BIP43](https://github.com/bitcoin/bips/blob/master/bip-0043.mediawiki) - Purpose Field for Deterministic Wallets
- [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) - Multi-Account Hierarchy for Deterministic Wallets

## Testing

```bash
go test -v ./...
```

Key derivation matches the official BIP32 test vectors 1-4. Of the 16 invalid keys in vector 5, `Deserialize` rejects 8. It accepts the other 8, where the key itself is valid but the header is not: unknown version, version that does not match the key type, or non-zero fingerprint / child number at depth 0. `DeserializeStrict` rejects all 16.

## License

MIT License - see [LICENSE](LICENSE) for details.

## Credits

Based on the original [go-bip32](https://github.com/tyler-smith/go-bip32) by tyler-smith.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Donate

If this project was helpful, you can support development:

| Network | Address |
|---------|---------|
| **BTC** | `bc1q3l4jcnplvcmvqh26pfh3qdkrw4flqevemsfed8` |
| **ETH, BSC, ... (EVM)** | `0x49999CD2B8F7Bc9309e5929a79799eA55a17e6Ce` |
| **Tron** | `TDxyjiittx9zzkHd25wmM12mvutTKBhZKS` |
| **Solana** | `ahiiQWz9eRLpFRpEFSPf7See7J46YBFhMgsADNmGRgt` |
| **TON** | `UQCfsCHBWq3_kD0D_mkfetuwIgACoSJ8YsYTZPKKkMprDlLD` |