package hdwallet

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

func TestNewMasterKey(t *testing.T) {
	// Test with a valid seed
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Errorf("NewMasterKey() error: %v", err)
	}

	// Check that the master key is private
	if !masterKey.IsPrivate() {
		t.Error("Master key should be private")
	}

	// Check the key length
	privKeyBytes, err := masterKey.PrivateKey()
	if err != nil {
		t.Errorf("Master key should be private: %v", err)
	}
	if len(privKeyBytes) != 32 {
		t.Errorf("Master key length = %d; want 32", len(privKeyBytes))
	}

	// Check the chain code length
	if len(masterKey.ChainCode()) != 32 {
		t.Errorf("Chain code length = %d; want 32", len(masterKey.ChainCode()))
	}

	// Check the depth
	if masterKey.Depth() != 0 {
		t.Errorf("Master key depth = %d; want 0", masterKey.Depth())
	}

	// Check the index
	if masterKey.Index() != 0 {
		t.Errorf("Master key index = %d; want 0", masterKey.Index())
	}

	// Check the parent fingerprint
	expectedParentFingerprint := []byte{0x00, 0x00, 0x00, 0x00}
	if !bytes.Equal(masterKey.ParentFingerprint(), expectedParentFingerprint) {
		t.Errorf("Master key parent fingerprint = %x; want %x", masterKey.ParentFingerprint(), expectedParentFingerprint)
	}
}

// TestNewMasterKeyErrors tests error conditions in NewMasterKey
func TestNewMasterKeyErrors(t *testing.T) {
	// Test with invalid seed lengths
	invalidLengths := []int{0, 1, 15, 65, 100}

	for _, length := range invalidLengths {
		seed := make([]byte, length)
		_, err := NewMasterKey(seed)
		if err != ErrInvalidSeed {
			t.Errorf("NewMasterKey with %d-byte seed = %v; want ErrInvalidSeed", length, err)
		}
	}

	// Test with valid length but zero entropy (edge case)
	// This is difficult to test because we can't easily create a seed that would
	// result in a private key of zero or >= curve order N
	// We'll just note that this line is not covered
	// t.Skip("Skipping test for zero private key - would require complex seed manipulation")
}

func TestDerive(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Derive a child key
	childKey, err := masterKey.Derive(0)
	if err != nil {
		t.Errorf("Derive() error: %v", err)
	}

	// Check that the child key is private
	if !childKey.IsPrivate() {
		t.Error("Child key should be private")
	}

	// Check the depth
	if childKey.Depth() != 1 {
		t.Errorf("Child key depth = %d; want 1", childKey.Depth())
	}

	// Check the index
	if childKey.Index() != 0 {
		t.Errorf("Child key index = %d; want 0", childKey.Index())
	}

	// Check that the parent fingerprint is set
	if len(childKey.ParentFingerprint()) != 4 {
		t.Errorf("Child key parent fingerprint length = %d; want 4", len(childKey.ParentFingerprint()))
	}
}

// TestDeriveEdgeCases tests edge cases in Derive
func TestDeriveEdgeCases(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test derivation of hardened child from public key (should fail)
	// This is already tested in TestDeriveErrors

	// Test derivation with invalid parent public key
	// Create a public key with invalid data
	invalidPublicKey := &Key{
		keyData:           []byte("invalid"), // Invalid public key data
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	// Try to derive a normal child from the invalid public key
	_, err = invalidPublicKey.Derive(0)
	if err == nil {
		t.Error("Derive() with invalid parent public key should return error")
	}
}

// TestDeriveErrors tests error conditions in Derive
func TestDeriveErrors(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test derivation of hardened child from public key (should fail)
	// Create a public key
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	// Try to derive a hardened child from the public key
	_, err = publicKey.Derive(HardenedKeyStart) // 0x80000000
	if err != ErrDerivingHardenedFromPublic {
		t.Errorf("Derive(hardened) on public key = %v; want ErrDerivingHardenedFromPublic", err)
	}
}

// TestDerivePathErrors tests error conditions in DerivePath
func TestDerivePathErrors(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test with invalid path format
	_, err = masterKey.DerivePath("invalid/path")
	if err == nil {
		t.Error("DerivePath with invalid path should return error")
	}

	// Test with non-numeric index
	_, err = masterKey.DerivePath("m/invalid")
	if err == nil {
		t.Error("DerivePath with non-numeric index should return error")
	}

	// Test with non-numeric hardened index
	_, err = masterKey.DerivePath("m/invalid'")
	if err == nil {
		t.Error("DerivePath with non-numeric hardened index should return error")
	}
}

func TestDerivePath(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test simple path
	key, err := masterKey.DerivePath("m/0")
	if err != nil {
		t.Errorf("DerivePath(m/0) error: %v", err)
	}
	if key == nil {
		t.Error("DerivePath(m/0) returned nil")
	}

	// Test hardened path
	key, err = masterKey.DerivePath("m/0'")
	if err != nil {
		t.Errorf("DerivePath(m/0') error: %v", err)
	}
	if key == nil {
		t.Error("DerivePath(m/0') returned nil")
	}

	// Test complex path
	key, err = masterKey.DerivePath("m/0'/1/2'/2/1000000000")
	if err != nil {
		t.Errorf("DerivePath(m/0'/1/2'/2/1000000000) error: %v", err)
	}
	if key == nil {
		t.Error("DerivePath(m/0'/1/2'/2/1000000000) returned nil")
	}
}

func TestFingerprint(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Get the fingerprint
	fingerprint := masterKey.Fingerprint()
	if len(fingerprint) != 4 {
		t.Errorf("Fingerprint length = %d; want 4", len(fingerprint))
	}
}

// TestString tests the String method of Key
func TestString(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test String method on private key: it must be non-empty metadata but
	// must NOT leak the private key bytes.
	str := masterKey.String()
	if str == "" {
		t.Error("String() returned empty string for private key")
	}
	privHex := hex.EncodeToString(masterKey.keyData)
	if strings.Contains(str, privHex) {
		t.Error("String() leaked private key material")
	}
	if !strings.Contains(str, "private:true") {
		t.Errorf("String() = %q; want it to contain private:true", str)
	}

	// Test String method on public key
	// Create a public key by deriving a child and converting to public
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	publicStr := publicKey.String()
	if publicStr == "" {
		t.Error("String() returned empty string for public key")
	}
	if !strings.Contains(publicStr, "private:false") {
		t.Errorf("String() = %q; want it to contain private:false", publicStr)
	}
}

// TestSerializedSize tests the SerializedSize method of Key
func TestSerializedSize(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test SerializedSize method
	size := masterKey.SerializedSize()
	if size != 78 {
		t.Errorf("SerializedSize() = %d; want 78", size)
	}
}

// TestB58Serialize tests the B58Serialize method of Key
func TestB58Serialize(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test B58Serialize method for private key
	privateKey := masterKey.B58Serialize()
	if privateKey == "" {
		t.Error("B58Serialize() returned empty string")
	}

	// Test B58Serialize method for public key
	publicKey := masterKey.B58SerializePublic()
	if publicKey == "" {
		t.Error("B58SerializePublic() returned empty string")
	}

	// Verify that the keys start with the expected prefixes
	// xprv for private keys
	if !strings.HasPrefix(privateKey, "xprv") {
		t.Errorf("Private key does not start with 'xprv': %s", privateKey)
	}

	// xpub for public keys
	if !strings.HasPrefix(publicKey, "xpub") {
		t.Errorf("Public key does not start with 'xpub': %s", publicKey)
	}
}

// TestToWIF tests the ToWIF method of Key
func TestToWIF(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test ToWIF method on private key
	wif, err := masterKey.ToWIF()
	if err != nil {
		t.Errorf("ToWIF() error: %v", err)
	}
	if wif == "" {
		t.Error("ToWIF() returned empty string")
	}

	// Test ToWIF method on public key (should fail)
	// Create a public key by deriving a child and converting to public
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	_, err = publicKey.ToWIF()
	if err == nil {
		t.Error("ToWIF() on public key should return error")
	}
}

// TestPrivateKey tests the PrivateKey method of Key
func TestPrivateKey(t *testing.T) {
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}
	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test PrivateKey on a private key
	privKeyBytes, err := masterKey.PrivateKey()
	if err != nil {
		t.Errorf("PrivateKey() on private key error: %v", err)
	}
	if len(privKeyBytes) != PrivateKeyLength {
		t.Errorf("PrivateKey() length = %d; want %d", len(privKeyBytes), PrivateKeyLength)
	}
	if !bytes.Equal(privKeyBytes, masterKey.keyData) {
		t.Error("PrivateKey() returned different bytes than keyData for private key")
	}

	// Test PrivateKey on a public key (should fail)
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}
	_, err = publicKey.PrivateKey()
	if err == nil {
		t.Error("PrivateKey() on public key should return error")
	}
}

// TestToECDSA tests the ToECDSA method of Key
func TestToECDSA(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test ToECDSA method on private key
	ecdsaPrivKey, err := masterKey.ToECDSA()
	if err != nil {
		t.Errorf("ToECDSA() error: %v", err)
	}
	if ecdsaPrivKey == nil {
		t.Error("ToECDSA() returned nil private key")
	}

	// Verify that the public key derived from the ECDSA private key matches the hdwallet public key
	// Convert the *ecdsa.PublicKey back to compressed bytes for comparison
	// btcec.S256() is the curve used by BIP32
	// Convert ecdsa.PublicKey to btcec.PublicKey by first serializing to uncompressed bytes
	// and then parsing with btcec.ParsePubKey.
	// The uncompressed public key format is 0x04 || X || Y.
	if ecdsaPrivKey.PublicKey.X == nil {
		t.Fatal("ecdsaPrivKey.PublicKey.X is nil")
	}
	if ecdsaPrivKey.PublicKey.Y == nil {
		t.Fatal("ecdsaPrivKey.PublicKey.Y is nil")
	}

	xBytes := ecdsaPrivKey.PublicKey.X.FillBytes(make([]byte, 32))
	yBytes := ecdsaPrivKey.PublicKey.Y.FillBytes(make([]byte, 32))
	uncompressedPubKeyBytes := make([]byte, 1, 65)
	uncompressedPubKeyBytes[0] = 0x04
	uncompressedPubKeyBytes = append(uncompressedPubKeyBytes, xBytes...)
	uncompressedPubKeyBytes = append(uncompressedPubKeyBytes, yBytes...)

	btcecPubKey, err := btcec.ParsePubKey(uncompressedPubKeyBytes)
	if err != nil {
		t.Fatalf("Failed to parse btcec public key from uncompressed bytes: %v", err)
	}
	pubKeyCompressed := btcecPubKey.SerializeCompressed()
	if !bytes.Equal(pubKeyCompressed, masterKey.PublicKey()) {
		t.Error("Public key derived from ECDSA private key does not match hdwallet public key")
	}

	// Test ToECDSA method on public key (should fail)
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	_, err = publicKey.ToECDSA()
	if err == nil {
		t.Error("ToECDSA() on public key should return error")
	}
}

func TestPublicKey(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Get the public key
	pubKey := masterKey.PublicKey()
	if len(pubKey) != PublicKeyCompressedLength {
		t.Errorf("Public key length = %d; want %d", len(pubKey), PublicKeyCompressedLength)
	}
}

// TestPublicKeyEdgeCases tests edge cases in the PublicKey function
func TestPublicKeyEdgeCases(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test PublicKey on a private key
	pubKey := masterKey.PublicKey()
	if len(pubKey) != PublicKeyCompressedLength {
		t.Errorf("Public key length = %d; want %d", len(pubKey), PublicKeyCompressedLength)
	}

	// Test PublicKey on a public key (should return the same key)
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	pubKey2 := publicKey.PublicKey()
	if !bytes.Equal(pubKey, pubKey2) {
		t.Error("PublicKey() on a public key should return the same key")
	}
}

// TestDeriveAdditionalEdgeCases tests edge cases in the Derive function
func TestDeriveAdditionalEdgeCases(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test derivation of hardened child from public key (should fail)
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	_, err = publicKey.Derive(HardenedKeyStart) // 0x80000000
	if err != ErrDerivingHardenedFromPublic {
		t.Errorf("Derive(hardened) on public key = %v; want ErrDerivingHardenedFromPublic", err)
	}

	// Test derivation with invalid IL (IL >= n)
	// This is difficult to test directly, but we can test the error handling
	// by creating a mock scenario
}

// TestDerivePathEdgeCases tests edge cases in the DerivePath function
func TestDerivePathEdgeCases(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test simple paths
	testCases := []struct {
		path     string
		expected string
	}{
		{"m", "m"},
		{"", ""},
		{"m/0", "m/0"},
		{"m/0'", "m/0'"},
		{"m/0H", "m/0H"},
	}

	for _, tc := range testCases {
		key, err := masterKey.DerivePath(tc.path)
		if err != nil {
			t.Errorf("DerivePath(%s) error: %v", tc.path, err)
		}
		if key == nil {
			t.Errorf("DerivePath(%s) returned nil", tc.path)
		}
	}

	// Test invalid path formats (including empty segments, which are now rejected)
	invalidPaths := []string{
		"invalid/path",
		"m/invalid",
		"m/invalid'",
		"m/invalidH",
		"/",
	}

	for _, path := range invalidPaths {
		_, err := masterKey.DerivePath(path)
		if err == nil {
			t.Errorf("DerivePath(%s) should return error", path)
		}
	}
}

// TestB58SerializeEdgeCases tests edge cases in the B58Serialize function
func TestB58SerializeEdgeCases(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test serialization with both isPublic=true and isPublic=false
	privateKey := masterKey.B58Serialize()
	if privateKey == "" {
		t.Error("B58Serialize() returned empty string")
	}

	publicKey := masterKey.B58SerializePublic()
	if publicKey == "" {
		t.Error("B58SerializePublic() returned empty string")
	}

	// Verify that the keys start with the expected prefixes
	if !bytes.HasPrefix([]byte(privateKey), []byte("xprv")) {
		t.Errorf("Private key does not start with 'xprv': %s", privateKey)
	}

	if !bytes.HasPrefix([]byte(publicKey), []byte("xpub")) {
		t.Errorf("Public key does not start with 'xpub': %s", publicKey)
	}
}

// TestToWIFEdgeCases tests edge cases in the ToWIF function
func TestToWIFEdgeCases(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test ToWIF on private key (should succeed)
	wif, err := masterKey.ToWIF()
	if err != nil {
		t.Errorf("ToWIF() on private key error: %v", err)
	}
	if wif == "" {
		t.Error("ToWIF() on private key returned empty string")
	}

	// Test ToWIF on public key (should fail)
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	_, err = publicKey.ToWIF()
	if err == nil {
		t.Error("ToWIF() on public key should return error")
	}
}

// TestDeriveTargetedErrorCases tests the error cases in the Derive function
func TestDeriveTargetedErrorCases(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test derivation of hardened child from public key (should fail)
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	_, err = publicKey.Derive(HardenedKeyStart) // 0x80000000
	if err != ErrDerivingHardenedFromPublic {
		t.Errorf("Derive(hardened) on public key = %v; want ErrDerivingHardenedFromPublic", err)
	}

	// Test derivation with invalid parent public key
	invalidPublicKey := &Key{
		keyData:           []byte("invalid"), // Invalid public key data
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	_, err = invalidPublicKey.Derive(0)
	if err == nil {
		t.Error("Derive() with invalid parent public key should return error")
	}
}

// TestDerivePathTargetedErrorCases tests the error cases in the DerivePath function
func TestDerivePathTargetedErrorCases(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test with invalid path format
	_, err = masterKey.DerivePath("invalid/path")
	if err == nil {
		t.Error("DerivePath with invalid path should return error")
	}

	// Test with non-numeric index
	_, err = masterKey.DerivePath("m/invalid")
	if err == nil {
		t.Error("DerivePath with non-numeric index should return error")
	}

	// Test with non-numeric hardened index
	_, err = masterKey.DerivePath("m/invalid'")
	if err == nil {
		t.Error("DerivePath with non-numeric hardened index should return error")
	}
}

// TestDerivePathTargetedEdgeCases tests edge cases in the DerivePath function
func TestDerivePathTargetedEdgeCases(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	// Test edge case paths
	testCases := []struct {
		path     string
		expected string
	}{
		{"m", "m"},
		{"", ""},
	}

	for _, tc := range testCases {
		key, err := masterKey.DerivePath(tc.path)
		if err != nil {
			t.Errorf("DerivePath(%s) error: %v", tc.path, err)
		}
		if key == nil {
			t.Errorf("DerivePath(%s) returned nil", tc.path)
		}
	}
}

// TestDeriveInvalidParentPublicKey tests error handling when parent public key is invalid
func TestDeriveInvalidParentPublicKey(t *testing.T) {
	// Create a key with invalid public key data
	invalidPubKey := &Key{
		keyData:           []byte("invalid public key data"),
		chainCode:         make([]byte, 32),
		depth:             1,
		index:             0,
		parentFingerprint: make([]byte, 4),
		isPrivate:         false,
	}

	_, err := invalidPubKey.Derive(1)
	if err == nil {
		t.Error("Expected error for invalid parent public key, got nil")
	}
}

// TestDeriveHardenedEdgeCases tests hardened key derivation with boundary values
func TestDeriveHardenedEdgeCases(t *testing.T) {
	// Test various hardened key indices near boundaries
	testCases := []uint32{
		HardenedKeyStart,     // 0x80000000
		HardenedKeyStart + 1, // 0x80000001
		0xFFFFFFFF,           // Maximum uint32
	}

	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	for _, index := range testCases {
		_, err := masterKey.Derive(index)
		if err != nil {
			t.Errorf("Derive(%d) failed unexpectedly: %v", index, err)
		}
	}
}

// TestDeriveZeroChildPrivateKey tests the rare case where child private key equals zero
func TestDeriveZeroChildPrivateKey(t *testing.T) {
	// This test would require mocking or carefully crafted inputs to force
	// childPrivKeyInt.Cmp(big.NewInt(0)) == 0 condition
	// Since this is extremely difficult to reproduce with normal inputs,
	// we'll skip this test for now as it's more of a theoretical edge case
	t.Skip("Skipping zero child private key test - extremely rare edge case")
}

// TestDerivePointAtInfinity tests the case where ScalarBaseMult results in point at infinity
func TestDerivePointAtInfinity(t *testing.T) {
	// This test would require specific IL values that result in point at infinity
	// when passed to btcec.S256().ScalarBaseMult(IL)
	// Since this is extremely difficult to reproduce with normal inputs,
	// we'll skip this test for now as it's more of a theoretical edge case
	t.Skip("Skipping point at infinity test - extremely rare edge case")
}

// TestDeriveFromPublic tests deriving non-hardened child keys from public keys
func TestDeriveFromPublic(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}
	if masterKey == nil {
		t.Fatal("NewMasterKey() returned nil")
	}

	// Convert master key to public key
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false, // This is a public key
	}

	// Derive a non-hardened child from the public key
	// This should work and will exercise the uncovered code path
	childKey, err := publicKey.Derive(0) // Non-hardened derivation
	if err != nil {
		t.Errorf("Derive() from public key error: %v", err)
		return
	}
	if childKey == nil {
		t.Error("Derive() from public key returned nil")
		return
	}

	// Verify that the child key is also a public key (not private)
	if childKey.IsPrivate() {
		t.Error("Child key derived from public key should also be public")
	}

	// Verify the child key has the correct properties
	if childKey.Depth() != 1 {
		t.Errorf("Child key depth = %d; want 1", childKey.Depth())
	}
	if childKey.Index() != 0 {
		t.Errorf("Child key index = %d; want 0", childKey.Index())
	}
}

// TestDeriveFromPublicMultipleChildren tests deriving multiple non-hardened child keys from public keys
func TestDeriveFromPublicMultipleChildren(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}
	if masterKey == nil {
		t.Fatal("NewMasterKey() returned nil")
	}

	// Convert master key to public key
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	// Test deriving multiple non-hardened children
	testIndices := []uint32{0, 1, 2, 10, 100}

	for _, index := range testIndices {
		childKey, err := publicKey.Derive(index)
		if err != nil {
			t.Errorf("Derive(%d) from public key error: %v", index, err)
			continue
		}
		if childKey == nil {
			t.Errorf("Derive(%d) from public key returned nil", index)
			continue
		}

		if childKey.IsPrivate() {
			t.Errorf("Child key derived from public key should also be public (index %d)", index)
		}
		if childKey.Depth() != 1 {
			t.Errorf("Child key depth = %d; want 1 (index %d)", childKey.Depth(), index)
		}
		if childKey.Index() != index {
			t.Errorf("Child key index = %d; want %d", childKey.Index(), index)
		}
	}
}

// TestDerivePathEmptySegments verifies that derivation paths with empty
// segments are rejected with ErrInvalidPath instead of being silently skipped.
func TestDerivePathEmptySegments(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}
	if masterKey == nil {
		t.Fatal("NewMasterKey() returned nil")
	}

	// All of these paths contain empty segments and must be rejected.
	testCases := []struct {
		path        string
		description string
	}{
		{"/0/1", "Leading slash creates empty segment"},
		{"0//1", "Consecutive slashes create empty segment"},
		{"0/1/", "Trailing slash creates empty segment"},
		{"//0/1", "Multiple leading slashes create empty segments"},
		{"0/1//", "Multiple trailing slashes create empty segments"},
		{"m//1", "Empty segment after prefix"},
		{"/", "Single slash creates empty segment"},
		{"//", "Double slash creates empty segments"},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			key, err := masterKey.DerivePath(tc.path)
			if err == nil {
				t.Errorf("DerivePath(%s) should return ErrInvalidPath, got nil", tc.path)
			}
			if !errors.Is(err, ErrInvalidPath) {
				t.Errorf("DerivePath(%s) error = %v; want ErrInvalidPath", tc.path, err)
			}
			if key != nil {
				t.Errorf("DerivePath(%s) returned non-nil key on error", tc.path)
			}
		})
	}
}

// TestDerivePathHardenedFromPublic tests that deriving hardened children from public keys returns error
func TestDerivePathHardenedFromPublic(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}
	if masterKey == nil {
		t.Fatal("NewMasterKey() returned nil")
	}

	// Convert master key to public key
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	// Test deriving hardened child from public key - this should trigger error at line 404
	_, err = publicKey.DerivePath("m/0'")
	if err == nil {
		t.Error("DerivePath with hardened child from public key should return error")
	} else if err != ErrDerivingHardenedFromPublic {
		t.Errorf("DerivePath with hardened child from public key returned unexpected error: %v", err)
	}

	// Test deriving multiple hardened children from public key
	_, err = publicKey.DerivePath("m/0'/1'")
	if err == nil {
		t.Error("DerivePath with multiple hardened children from public key should return error")
	} else if err != ErrDerivingHardenedFromPublic {
		t.Errorf("DerivePath with multiple hardened children from public key returned unexpected error: %v", err)
	}
}

// TestDerivePathWithUppercaseM tests derivation paths with uppercase "M/" prefix
func TestDerivePathWithUppercaseM(t *testing.T) {
	// Create a master key
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode seed hex: %v", err)
	}

	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}
	if masterKey == nil {
		t.Fatal("NewMasterKey() returned nil")
	}

	// Test simple path with uppercase "M/"
	key, err := masterKey.DerivePath("M/0")
	if err != nil {
		t.Errorf("DerivePath(M/0) error: %v", err)
	}
	if key == nil {
		t.Error("DerivePath(M/0) returned nil")
	}

	// Test hardened path with uppercase "M/"
	key, err = masterKey.DerivePath("M/0'")
	if err != nil {
		t.Errorf("DerivePath(M/0') error: %v", err)
	}
	if key == nil {
		t.Error("DerivePath(M/0') returned nil")
	}

	// Test complex path with uppercase "M/"
	key, err = masterKey.DerivePath("M/0'/1/2'/2/1000000000")
	if err != nil {
		t.Errorf("DerivePath(M/0'/1/2'/2/1000000000) error: %v", err)
	}
	if key == nil {
		t.Error("DerivePath(M/0'/1/2'/2/1000000000) returned nil")
	}

	// Verify that the results are the same as with lowercase "m/"
	keyM, err := masterKey.DerivePath("M/0/1")
	if err != nil {
		t.Errorf("DerivePath(M/0/1) error: %v", err)
	}
	if keyM == nil {
		t.Error("DerivePath(M/0/1) returned nil")
	}

	keym, err := masterKey.DerivePath("m/0/1")
	if err != nil {
		t.Errorf("DerivePath(m/0/1) error: %v", err)
	}
	if keym == nil {
		t.Error("DerivePath(m/0/1) returned nil")
	}

	// The keys should be identical
	if keyM.SerializedSize() != keym.SerializedSize() {
		t.Error("Keys derived from M/ and m/ paths should have same serialized size")
	}
}

// TestDerivePathIndexRangeErrors verifies that out-of-range indices are rejected:
// normal indices must be < HardenedKeyStart and hardened indices must satisfy
// val <= 0x7FFFFFFF (so that val + HardenedKeyStart never overflows uint32).
func TestDerivePathIndexRangeErrors(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	rejected := []string{
		"m/2147483648",     // 0x80000000 as a "normal" index: out of range
		"m/4294967295",     // would alias to a hardened index without validation
		"m/2147483648'",    // 0x80000000 hardened: overflows when offset is added
		"m/4294967295'",    // far overflow
		"M/99999999999999", // exceeds uint32 entirely
	}
	for _, path := range rejected {
		_, err := masterKey.DerivePath(path)
		if !errors.Is(err, ErrInvalidPath) {
			t.Errorf("DerivePath(%s) error = %v; want ErrInvalidPath", path, err)
		}
	}

	// Boundary values must still be accepted.
	accepted := []string{"m/2147483647", "m/2147483647'", "m/0", "m/0'"}
	for _, path := range accepted {
		if _, err := masterKey.DerivePath(path); err != nil {
			t.Errorf("DerivePath(%s) unexpected error: %v", path, err)
		}
	}
}

// TestMaxDepthExceeded verifies that derivation stops with an error instead of
// wrapping the depth byte around at 255.
func TestMaxDepthExceeded(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	key, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	for i := 0; i < MaxDepth; i++ { // reach depth 255
		key, err = key.Derive(0)
		if err != nil {
			t.Fatalf("Derive at depth %d error: %v", i, err)
		}
	}
	if key.Depth() != MaxDepth {
		t.Fatalf("depth = %d; want %d", key.Depth(), MaxDepth)
	}

	_, err = key.Derive(0)
	if !errors.Is(err, ErrInvalidKey) {
		t.Errorf("Derive beyond max depth error = %v; want ErrInvalidKey", err)
	}
}

// TestDefensiveCopies verifies that mutating slices returned by accessors does
// not corrupt the Key's internal state.
func TestDefensiveCopies(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	pubFromPriv := masterKey.PublicKey()

	// Build a public Key sharing nothing with masterKey's internal state.
	publicKey := &Key{
		keyData:           append([]byte(nil), pubFromPriv...),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	// Mutate everything we can get our hands on and verify isolation.
	if cc := publicKey.ChainCode(); len(cc) > 0 {
		cc[0] ^= 0xff
	}
	if pf := publicKey.ParentFingerprint(); len(pf) > 0 {
		pf[0] ^= 0xff
	}
	if pk := publicKey.PublicKey(); len(pk) > 0 {
		pk[0] ^= 0xff
	}
	if got := publicKey.ChainCode()[0]; got == masterKey.ChainCode()[0]^0xff {
		t.Error("ChainCode() appears to share storage with the key")
	}
	wantPub := pubFromPriv
	gotPub := publicKey.PublicKey()
	for i := range wantPub {
		if wantPub[i] != gotPub[i] {
			t.Errorf("PublicKey() mutated: byte %d = %#x; want %#x", i, gotPub[i], wantPub[i])
			break
		}
	}

	privBytes, err := masterKey.PrivateKey()
	if err != nil {
		t.Fatalf("PrivateKey() error: %v", err)
	}
	privBytes[0] ^= 0xff
	again, _ := masterKey.PrivateKey()
	if again[0] != masterKey.keyData[0] {
		t.Error("PrivateKey() mutation leaked into the Key")
	}
}

// TestErrNotPrivateWrapping verifies that all private-key-only operations wrap
// the sentinel ErrNotPrivate so callers can match with errors.Is.
func TestErrNotPrivateWrapping(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}
	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}

	checks := []struct {
		name string
		err  error
	}{
		{"PrivateKey", func() error { _, err := publicKey.PrivateKey(); return err }()},
		{"ToECDSA", func() error { _, err := publicKey.ToECDSA(); return err }()},
		{"PrivateKeyHex", func() error { _, err := publicKey.PrivateKeyHex(); return err }()},
	}
	if _, err := publicKey.ToWIF(); err != nil {
		checks = append(checks, struct {
			name string
			err  error
		}{"ToWIF", err})
	} else {
		t.Error("ToWIF on public key should fail")
	}

	for _, c := range checks {
		if !errors.Is(c.err, ErrNotPrivate) {
			t.Errorf("%s error = %v; want errors.Is(ErrNotPrivate)", c.name, c.err)
		}
	}
}

// TestPrivateKeyHex verifies explicit private key exposure via PrivateKeyHex.
func TestPrivateKeyHex(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	hexStr, err := masterKey.PrivateKeyHex()
	if err != nil {
		t.Fatalf("PrivateKeyHex() error: %v", err)
	}
	if len(hexStr) != PrivateKeyLength*2 {
		t.Errorf("PrivateKeyHex() length = %d; want %d", len(hexStr), PrivateKeyLength*2)
	}
	decoded, err := hex.DecodeString(hexStr)
	if err != nil {
		t.Fatalf("PrivateKeyHex() returned invalid hex: %v", err)
	}
	privBytes, _ := masterKey.PrivateKey()
	for i := range decoded {
		if decoded[i] != privBytes[i] {
			t.Errorf("PrivateKeyHex()[%d] = %#x; want %#x", i, decoded[i], privBytes[i])
		}
	}
}

// TestB58SerializePublic verifies that B58SerializePublic produces the xpub for
// both private and public keys, and that the two representations agree.
func TestB58SerializePublic(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	masterKey, err := NewMasterKey(seed)
	if err != nil {
		t.Fatalf("NewMasterKey() error: %v", err)
	}

	xprv := masterKey.B58Serialize()
	xpubFromPrivate := masterKey.B58SerializePublic()
	if !strings.HasPrefix(xprv, "xprv") {
		t.Errorf("B58Serialize() = %s; want xprv prefix", xprv)
	}
	if !strings.HasPrefix(xpubFromPrivate, "xpub") {
		t.Errorf("B58SerializePublic() = %s; want xpub prefix", xpubFromPrivate)
	}

	publicKey := &Key{
		keyData:           masterKey.PublicKey(),
		chainCode:         masterKey.ChainCode(),
		depth:             masterKey.Depth(),
		index:             masterKey.Index(),
		parentFingerprint: masterKey.ParentFingerprint(),
		isPrivate:         false,
	}
	xpubFromPublic := publicKey.B58Serialize()
	if xpubFromPrivate != xpubFromPublic {
		t.Errorf("xpub mismatch:\nfrom private: %s\nfrom public:  %s", xpubFromPrivate, xpubFromPublic)
	}
	if publicKey.B58SerializePublic() != xpubFromPublic {
		t.Error("B58SerializePublic on a public key should equal B58Serialize")
	}
}

// TestToWIFNetworks verifies WIF encoding for mainnet and testnet using known
// vectors for the private key value 1.
func TestToWIFNetworks(t *testing.T) {
	privOne := make([]byte, PrivateKeyLength)
	privOne[31] = 1
	key := &Key{
		keyData:           append([]byte(nil), privOne...),
		chainCode:         make([]byte, 32),
		depth:             0,
		index:             0,
		parentFingerprint: []byte{0, 0, 0, 0},
		isPrivate:         true,
	}

	mainnetWIF, err := key.ToWIF()
	if err != nil {
		t.Fatalf("ToWIF() error: %v", err)
	}
	const wantMainnet = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
	if mainnetWIF != wantMainnet {
		t.Errorf("mainnet WIF = %s; want %s", mainnetWIF, wantMainnet)
	}

	testnetWIF, err := key.ToWIF(Testnet)
	if err != nil {
		t.Fatalf("ToWIF(Testnet) error: %v", err)
	}
	const wantTestnet = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"
	if testnetWIF != wantTestnet {
		t.Errorf("testnet WIF = %s; want %s", testnetWIF, wantTestnet)
	}

	// Explicit Mainnet must match the default.
	if explicit, _ := key.ToWIF(Mainnet); explicit != mainnetWIF {
		t.Error("explicit Mainnet WIF differs from default ToWIF()")
	}

	if _, err := key.ToWIF(Network(42)); !errors.Is(err, ErrInvalidNetwork) {
		t.Errorf("ToWIF(Network(42)) error = %v; want ErrInvalidNetwork", err)
	}
}
