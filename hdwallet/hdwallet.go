// Package hdwallet implements the BIP32 and BIP44 specifications for hierarchical deterministic wallets.
// BIP32 defines a method for creating a hierarchical deterministic wallet, where keys are derived
// from a single master key using a tree structure. BIP44 defines a specific derivation path
// structure for interoperability between wallets.
//
// The implementation includes:
//   - Creating master keys from seeds
//   - Deriving child keys (normal and hardened)
//   - Deriving keys using derivation paths
//   - Support for BIP44 standard paths
//   - Serialization to Base58Check format (xprv/xpub)
//   - Conversion to Wallet Import Format (WIF) for mainnet and testnet
//
// Key values are immutable once created; all accessor methods that return
// byte slices return defensive copies, and String never reveals key material.
//
// For more information, see:
//   - https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
//   - https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki
package hdwallet

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"       // Added btcec/v2
	"github.com/btcsuite/btcd/btcutil/base58" // Will use base58.Encode only
	"golang.org/x/crypto/ripemd160"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const (
	// HardenedKeyStart is the index where hardened keys start
	HardenedKeyStart = 0x80000000

	// FirstHardenedChild is the index of the first hardened child
	FirstHardenedChild = HardenedKeyStart

	// PublicKeyCompressedLength is the length of a compressed public key
	PublicKeyCompressedLength = 33

	// PrivateKeyLength is the length of a private key
	PrivateKeyLength = 32

	// MaxDepth is the maximum derivation depth representable in BIP32 (depth is a single byte).
	MaxDepth = 255

	// extendedKeyPayloadLength is the length of the extended key payload before checksum:
	// 4 bytes version + 1 byte depth + 4 bytes parent fingerprint + 4 bytes child number +
	// 32 bytes chain code + 33 bytes key data.
	extendedKeyPayloadLength = 78
)

// Network identifies the Bitcoin network used for WIF encoding.
type Network byte

const (
	// Mainnet is the Bitcoin main network (WIF prefix 0x80).
	Mainnet Network = iota

	// Testnet is the Bitcoin test network (WIF prefix 0xEF).
	Testnet
)

var (
	// ErrInvalidKey is returned when a key is invalid
	ErrInvalidKey = errors.New("hdwallet: invalid key")

	// ErrInvalidSeed is returned when a seed is invalid
	ErrInvalidSeed = errors.New("hdwallet: invalid seed")

	// ErrDerivingHardenedFromPublic is returned when trying to derive a hardened child from a public key
	ErrDerivingHardenedFromPublic = errors.New("hdwallet: cannot derive hardened child from public key")

	// ErrInvalidPath is returned when a derivation path is invalid
	ErrInvalidPath = errors.New("hdwallet: invalid derivation path")

	// ErrNotPrivate is returned when an operation that requires a private key
	// is performed on a public key
	ErrNotPrivate = errors.New("hdwallet: key is not a private key")

	// ErrInvalidNetwork is returned when an unknown network is requested
	ErrInvalidNetwork = errors.New("hdwallet: invalid network")
)

// Key represents a BIP32 hierarchical deterministic wallet key.
// It contains all the information needed to derive child keys and serialize
// the key in various formats.
//
// A Key is immutable after creation. The internal fields are unexported; use
// the accessor methods (ChainCode, Depth, Index, ParentFingerprint, IsPrivate,
// PublicKey, PrivateKey) to read them. All byte-slice accessors return
// defensive copies, so mutating a returned slice never affects the Key.
type Key struct {
	// keyData holds the actual key bytes. It can be a 33-byte compressed public key
	// or a 32-byte private key, distinguished by the isPrivate field.
	keyData []byte

	// chainCode is the 32-byte chain code used in key derivation.
	chainCode []byte

	// depth is the key derivation depth (0 for master key).
	depth byte

	// index is the child index of this key (0x80000000 or higher for hardened keys).
	index uint32

	// parentFingerprint is the first 4 bytes of the parent key's hash.
	parentFingerprint []byte

	// isPrivate indicates whether this Key holds a private key (true) or a public key (false).
	isPrivate bool
}

// ChainCode returns a copy of the 32-byte chain code used in key derivation.
func (k *Key) ChainCode() []byte {
	out := make([]byte, len(k.chainCode))
	copy(out, k.chainCode)
	return out
}

// Depth returns the key derivation depth (0 for master key).
func (k *Key) Depth() byte {
	return k.depth
}

// Index returns the child index of this key (HardenedKeyStart or higher for hardened keys).
func (k *Key) Index() uint32 {
	return k.index
}

// ParentFingerprint returns a copy of the first 4 bytes of the parent key's hash.
func (k *Key) ParentFingerprint() []byte {
	out := make([]byte, len(k.parentFingerprint))
	copy(out, k.parentFingerprint)
	return out
}

// IsPrivate reports whether this Key holds a private key (true) or a public key (false).
func (k *Key) IsPrivate() bool {
	return k.isPrivate
}

// NewMasterKey creates a new master key from a seed according to the BIP32 specification.
// The seed must be between 16 and 64 bytes as per BIP32 requirements.
//
// This function implements the master key generation algorithm:
//  1. Calculate I = HMAC-SHA512(Key = "Bitcoin seed", Data = S)
//  2. Split I into two 32-byte sequences, IL and IR
//  3. Use IL as master secret key, and IR as master chain code
//  4. Verify that IL is in the range [1, n-1] where n is the curve order
//
// Parameters:
//
//	seed: A cryptographically secure random seed between 16-64 bytes
//
// Returns:
//
//	*Key: A new master key that can be used to derive child keys
//	error: ErrInvalidSeed if seed length is invalid, or ErrInvalidKey if the generated key is invalid
func NewMasterKey(seed []byte) (*Key, error) {
	// Master key is always private
	if len(seed) < 16 || len(seed) > 64 {
		return nil, ErrInvalidSeed
	}

	// Calculate I = HMAC-SHA512(Key = "Bitcoin seed", Data = S)
	h := hmac.New(sha512.New, []byte("Bitcoin seed"))
	h.Write(seed)
	I := h.Sum(nil)

	// Split I into two 32-byte sequences
	IL := I[:32]
	IR := I[32:]

	// The private key cannot be zero or greater than/equal to the curve order N
	privKeyInt := new(big.Int).SetBytes(IL)
	if privKeyInt.Cmp(big.NewInt(0)) == 0 || privKeyInt.Cmp(btcec.S256().N) >= 0 {
		return nil, ErrInvalidKey
	}

	key := &Key{
		keyData:           IL,
		chainCode:         IR,
		depth:             0x00,
		index:             0x00000000,
		parentFingerprint: []byte{0x00, 0x00, 0x00, 0x00},
		isPrivate:         true,
	}

	return key, nil
}

// pubKeyBytes returns the compressed public key bytes without copying.
// For a public Key this is the internal slice and MUST NOT be mutated;
// callers that expose it externally must copy first.
func (k *Key) pubKeyBytes() []byte {
	if !k.isPrivate {
		return k.keyData
	}

	// Derive public key from private key
	privKey, _ := btcec.PrivKeyFromBytes(k.keyData)
	pubKey := privKey.PubKey().SerializeCompressed()
	return pubKey
}

// PublicKey returns the compressed public key for this key.
// If the key is already a public key, it returns a copy of the key data.
// If the key is a private key, it derives and returns the corresponding compressed public key.
// This method ensures that a 33-byte compressed public key is always returned.
// The returned slice is a defensive copy; mutating it does not affect the Key.
//
// Returns:
//
//	[]byte: The 33-byte compressed public key.
func (k *Key) PublicKey() []byte {
	pubKey := k.pubKeyBytes()
	out := make([]byte, len(pubKey))
	copy(out, pubKey)
	return out
}

// PrivateKey returns a copy of the raw 32-byte private key bytes if this Key is
// a private key. Mutating the returned slice does not affect the Key.
//
// Returns:
//
//	[]byte: The 32-byte private key.
//	error: ErrNotPrivate if the Key holds a public key.
func (k *Key) PrivateKey() ([]byte, error) {
	if !k.isPrivate {
		return nil, fmt.Errorf("hdwallet: cannot return private key bytes: %w", ErrNotPrivate)
	}
	out := make([]byte, len(k.keyData))
	copy(out, k.keyData)
	return out, nil
}

// PrivateKeyHex returns the hex-encoded private key of this Key.
// Unlike String, this method deliberately exposes secret key material and must
// only be called when it is actually needed (e.g. import into another wallet).
//
// Returns:
//
//	string: The 64-character hex-encoded private key.
//	error: ErrNotPrivate if the Key holds a public key.
func (k *Key) PrivateKeyHex() (string, error) {
	privKeyBytes, err := k.PrivateKey()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(privKeyBytes), nil
}

// ToECDSA converts the private key to a standard *ecdsa.PrivateKey object.
// This method is useful for integrating with other Go cryptography functions that
// expect the standard library's ECDSA private key type.
//
// Returns:
//
//	*ecdsa.PrivateKey: The standard library ECDSA private key.
//	error: ErrNotPrivate if the Key holds a public key, or if the conversion fails.
func (k *Key) ToECDSA() (*ecdsa.PrivateKey, error) {
	if !k.isPrivate {
		return nil, fmt.Errorf("hdwallet: cannot convert public key to ECDSA private key: %w", ErrNotPrivate)
	}
	privKey, _ := btcec.PrivKeyFromBytes(k.keyData)
	return privKey.ToECDSA(), nil
}

// Fingerprint returns the key fingerprint as the first 4 bytes of the RIPEMD-160 hash
// of the SHA-256 hash of the public key, as specified in BIP32.
// This fingerprint is used to identify the parent key in child key derivation.
//
// The algorithm follows BIP32 specification:
//  1. Serialize the public key in compressed format
//  2. Perform SHA-256 hashing on the public key
//  3. Perform RIPEMD-160 hashing on the SHA-256 hash
//  4. Return the first 4 bytes of the RIPEMD-160 hash
//
// Returns:
//
//	[]byte: The 4-byte key fingerprint
func (k *Key) Fingerprint() []byte {
	pubKey := k.PublicKey()
	// Perform SHA256 hashing on the public key
	// Then RIPEMD-160 hashing on the result
	pubKeyHash := sha256.Sum256(pubKey)
	ripe := ripemd160.New()
	ripe.Write(pubKeyHash[:])
	fingerprint := ripe.Sum(nil)

	// Return the first 4 bytes
	return fingerprint[:4]
}

// Derive derives a child key at the given index according to the BIP32 specification.
// The index can be a normal child (0-0x7FFFFFFF) or a hardened child (0x80000000-0xFFFFFFFF).
//
// For normal child derivation:
//   - Data = serP(Kpar) || ser32(i)
//   - Uses the parent's public key
//
// For hardened child derivation:
//   - Data = 0x00 || ser256(kpar) || ser32(i)
//   - Uses the parent's private key and can only be done with private keys
//
// Per BIP32, a derived index whose IL >= n or whose resulting key is zero should
// be skipped in favor of the next index; this implementation instead returns
// ErrInvalidKey for such astronomically improbable cases.
//
// Parameters:
//
//	index: The child index to derive. Use HardenedKeyStart (0x80000000) or higher for hardened keys
//
// Returns:
//
//	*Key: The derived child key
//	error: ErrDerivingHardenedFromPublic if trying to derive a hardened child from a public key,
//	       or ErrInvalidKey if the derived key would be invalid or the max depth is exceeded
func (k *Key) Derive(index uint32) (*Key, error) {
	// BIP32 depth is a single byte; refuse to wrap around at the maximum depth.
	if k.depth == MaxDepth {
		return nil, fmt.Errorf("%w: maximum derivation depth (%d) exceeded", ErrInvalidKey, MaxDepth)
	}

	// Prepare the data to be hashed
	var data []byte

	// Hardened child (i >= 0x80000000)
	if index >= HardenedKeyStart {
		// If parent is public, cannot derive hardened child
		if !k.isPrivate {
			return nil, ErrDerivingHardenedFromPublic
		}
		// Data = 0x00 || ser256(kpar) || ser32(i)
		data = make([]byte, 37)
		data[0] = 0x00
		copy(data[1:], k.keyData) // k.keyData is private key here
		binary.BigEndian.PutUint32(data[33:], index)
	} else {
		// Normal child (i < 0x80000000)
		// Data = serP(Kpar) || ser32(i)
		data = make([]byte, 37)
		copy(data, k.PublicKey()) // k.PublicKey() returns compressed public key
		binary.BigEndian.PutUint32(data[33:], index)
	}

	// Calculate I = HMAC-SHA512(Key = cpar, Data = Data)
	h := hmac.New(sha512.New, k.chainCode)
	h.Write(data)
	I := h.Sum(nil)

	// Split I into two 32-byte sequences, IL and IR
	IL := I[:32]
	IR := I[32:]

	var childKeyBytes []byte
	var isPrivateChild bool

	if k.isPrivate {
		// Private parent key -> private child key
		// k_i = (IL + k_par) mod n
		//
		// ModNScalar performs the modular reduction and zero detection in
		// constant time with respect to the secret scalars.
		var ilScalar, parentScalar secp256k1.ModNScalar
		// SetByteSlice reports overflow when the input is >= n; per BIP32 such
		// an IL should be skipped, but we surface it as an error instead.
		if overflow := ilScalar.SetByteSlice(IL); overflow {
			return nil, ErrInvalidKey
		}
		parentScalar.SetByteSlice(k.keyData) // validated at construction; cannot overflow
		ilScalar.Add(&parentScalar)

		// Check if child private key is valid (0 < childPrivKeyInt < n);
		// Add already reduced mod n so IsZero covers both failure modes.
		if ilScalar.IsZero() {
			return nil, ErrInvalidKey
		}

		var fixed [PrivateKeyLength]byte
		ilScalar.PutBytes(&fixed)
		childKeyBytes = fixed[:]
		isPrivateChild = true
	} else {
		// Public parent key -> public child key (only for non-hardened children)
		// K_i = point(IL) + K_par

		// Convert IL to a point on the curve
		// K_i = point(IL)
		ilPointX, ilPointY := btcec.S256().ScalarBaseMult(IL)
		if ilPointX == nil { // point(IL) is the point at infinity
			return nil, ErrInvalidKey
		}

		// Add parent public key K_par to point(IL)
		parentPubKey, err := btcec.ParsePubKey(k.keyData) // k.keyData is parent public key
		if err != nil {
			return nil, err // Invalid parent public key
		}

		childPubKeyX, childPubKeyY := btcec.S256().Add(ilPointX, ilPointY, parentPubKey.X(), parentPubKey.Y())

		// Serialize compressed
		// Manually create compressed public key bytes from X and Y coordinates.
		childKeyBytes = make([]byte, PublicKeyCompressedLength)
		if childPubKeyY.Bit(0) == 0 { // Y is even
			childKeyBytes[0] = 0x02
		} else { // Y is odd
			childKeyBytes[0] = 0x03
		}
		childPubKeyX.FillBytes(childKeyBytes[1:]) // X coordinate
		isPrivateChild = false
	}

	// Create the child key
	child := &Key{
		keyData:           childKeyBytes,
		chainCode:         IR,
		depth:             k.depth + 1,
		index:             index,
		parentFingerprint: k.Fingerprint(),
		isPrivate:         isPrivateChild,
	}

	return child, nil
}

// DerivePath derives a child key at the given path according to BIP32/BIP44 specifications.
// Path should be in the format "m/44'/0'/0'/0/0" where:
//   - m: Master key
//   - 44': BIP44 purpose (hardened)
//   - 0': Coin type (hardened, 0 for Bitcoin)
//   - 0': Account number (hardened)
//   - 0: Change chain (0 for external, 1 for internal)
//   - 0: Address index
//
// Hardened indices are denoted with an apostrophe ('), 'H', or 'h' suffix.
// The prefixes "m/" and "M/" are accepted; the bare paths "", "m" and "M"
// return the receiver unchanged.
//
// The path grammar is strict:
//   - every segment between slashes must be non-empty ("m//0", "m/0/", "/0"
//     are rejected),
//   - normal indices must be in [0, 2147483647],
//   - hardened indices must be in [0', 2147483647'].
//
// Any violation returns ErrInvalidPath.
//
// Parameters:
//
//	path: The derivation path string in BIP32/BIP44 format
//
// Returns:
//
//	*Key: The derived child key at the specified path
//	error: ErrInvalidPath for invalid path formats, or errors from the Derive method
func (k *Key) DerivePath(path string) (*Key, error) {
	// Master-only paths return the receiver itself.
	if path == "" || path == "m" || path == "M" {
		return k, nil
	}

	// Strip an optional leading "m/" or "M/" prefix.
	rest := path
	if strings.HasPrefix(rest, "m/") || strings.HasPrefix(rest, "M/") {
		rest = rest[2:]
	}

	key := k
	for _, segment := range strings.Split(rest, "/") {
		if segment == "" {
			return nil, fmt.Errorf("%w: empty path segment in %q", ErrInvalidPath, path)
		}

		hardened := false
		body := segment
		switch last := segment[len(segment)-1]; last {
		case '\'', 'H', 'h':
			hardened = true
			body = segment[:len(segment)-1]
		}

		val, err := strconv.ParseUint(body, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid child index %q", ErrInvalidPath, segment)
		}

		if hardened {
			// val + HardenedKeyStart must stay within uint32.
			if val > HardenedKeyStart-1 {
				return nil, fmt.Errorf("%w: hardened child index %q out of range [0, 2147483647]", ErrInvalidPath, segment)
			}
			val += HardenedKeyStart
		} else {
			// Normal child indices live below the hardened boundary.
			if val >= HardenedKeyStart {
				return nil, fmt.Errorf("%w: child index %q out of range [0, 2147483647]", ErrInvalidPath, segment)
			}
		}

		child, err := key.Derive(uint32(val))
		if err != nil {
			return nil, err
		}
		key = child
	}

	return key, nil
}

// String returns a human-readable representation of the key containing only
// non-secret metadata: key kind, depth, index, fingerprint and parent
// fingerprint. Secret key material is intentionally excluded so that Keys are
// safe to log; use PrivateKeyHex to explicitly obtain the private key.
func (k *Key) String() string {
	return fmt.Sprintf("hdwallet.Key{private:%t, depth:%d, index:%d, fingerprint:%s, parentFingerprint:%s}",
		k.isPrivate, k.depth, k.index,
		hex.EncodeToString(k.Fingerprint()),
		hex.EncodeToString(k.parentFingerprint))
}

// SerializedSize returns the size in bytes of the serialized extended key.
// Both private and public extended keys serialize to 78 bytes as per BIP32 specification.
// The serialization format consists of:
//   - 4 bytes: version
//   - 1 byte: depth
//   - 4 bytes: parent fingerprint
//   - 4 bytes: child number
//   - 32 bytes: chain code
//   - 33 bytes: key data (public key or 0x00 + private key)
func (k *Key) SerializedSize() int {
	// Both private and public extended keys have the same serialized size
	return extendedKeyPayloadLength
}

// b58Serialize encodes a 78-byte BIP32 payload with the given version prefix
// into a Base58Check string.
func (k *Key) b58Serialize(version []byte, keyData []byte) string {
	// Concatenate all parts into the 78-byte payload
	payload := make([]byte, 0, extendedKeyPayloadLength)
	payload = append(payload, version...)
	payload = append(payload, k.depth)
	payload = append(payload, k.parentFingerprint...)
	childIndex := make([]byte, 4)
	binary.BigEndian.PutUint32(childIndex, k.index)
	payload = append(payload, childIndex...)
	payload = append(payload, k.chainCode...)
	payload = append(payload, keyData...)

	// Double SHA256 checksum
	firstHash := sha256.Sum256(payload)
	secondHash := sha256.Sum256(firstHash[:])
	checksum := secondHash[:4] // First 4 bytes of the double hash

	// Append checksum to payload
	finalData := append(payload, checksum...)

	// Base58 encode the result
	return base58.Encode(finalData)
}

// B58Serialize serializes the extended key into a Base58Check-encoded string,
// choosing the format from the key's own state:
//   - private keys produce xprv (version 0x0488ADE4),
//   - public keys produce xpub (version 0x0488B21E).
//
// Use B58SerializePublic to obtain an xpub regardless of the key type.
//
// Returns:
//
//	Base58Check-encoded string representation of the extended key
func (k *Key) B58Serialize() string {
	if !k.isPrivate {
		return k.b58Serialize([]byte{0x04, 0x88, 0xB2, 0x1E}, k.pubKeyBytes())
	}
	// 33 bytes: 0x00-prefixed private key data
	keyData := make([]byte, PublicKeyCompressedLength)
	copy(keyData[1:], k.keyData)
	return k.b58Serialize([]byte{0x04, 0x88, 0xAD, 0xE4}, keyData)
}

// B58SerializePublic serializes the extended PUBLIC key into a Base58Check-encoded
// string (xpub, version 0x0488B21E) regardless of whether this Key is private or
// public. For a private key this derives the corresponding public key via an
// elliptic-curve point multiplication — an extended public key is not obtained by
// swapping the version prefix of an xprv.
//
// Returns:
//
//	Base58Check-encoded string representation of the extended public key
func (k *Key) B58SerializePublic() string {
	return k.b58Serialize([]byte{0x04, 0x88, 0xB2, 0x1E}, k.pubKeyBytes())
}

// ToWIF converts a private key to Wallet Import Format (WIF).
// WIF is a format for encoding Bitcoin private keys that includes
// a version byte, the private key, and a checksum.
//
// An optional network may be supplied; omitting it selects Mainnet.
// Testnet WIF strings start with 'c', mainnet compressed WIFs with 'K' or 'L'.
//
// Returns:
//
//	string: The WIF-encoded private key
//	error:  ErrNotPrivate if the key is not private, or ErrInvalidNetwork for unknown networks
func (k *Key) ToWIF(network ...Network) (string, error) {
	if !k.isPrivate {
		return "", fmt.Errorf("hdwallet: cannot convert public key to WIF: %w", ErrNotPrivate)
	}

	net := Mainnet
	if len(network) > 0 {
		net = network[0]
	}

	var prefix byte
	switch net {
	case Mainnet:
		prefix = 0x80
	case Testnet:
		prefix = 0xEF
	default:
		return "", fmt.Errorf("%w: network value %d", ErrInvalidNetwork, byte(net))
	}

	// The version byte is followed by the private key and, because BIP32 keys
	// always correspond to compressed public keys, the 0x01 suffix.
	wifBytes := make([]byte, 0, PrivateKeyLength+2)
	wifBytes = append(wifBytes, prefix)
	wifBytes = append(wifBytes, k.keyData...)
	wifBytes = append(wifBytes, 0x01) // Compressed public key marker

	// Double SHA256 hash for checksum
	firstHash := sha256.Sum256(wifBytes)
	secondHash := sha256.Sum256(firstHash[:])
	checksum := secondHash[:4]
	// Append checksum and Base58 encode
	finalData := append(wifBytes, checksum...)
	return base58.Encode(finalData), nil
}
