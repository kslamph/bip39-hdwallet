package bip39

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestNewEntropy(t *testing.T) {
	// Test valid entropy sizes
	for _, size := range []int{128, 160, 192, 224, 256} {
		entropy, err := NewEntropy(size)
		if err != nil {
			t.Errorf("NewEntropy(%d) error: %v", size, err)
		}
		if len(entropy)*8 != size {
			t.Errorf("NewEntropy(%d) = %d bits; want %d bits", size, len(entropy)*8, size)
		}
	}

	// Test invalid entropy sizes
	for _, size := range []int{127, 129, 257, 300} {
		_, err := NewEntropy(size)
		if err != ErrEntropyLength {
			t.Errorf("NewEntropy(%d) = %v; want ErrEntropyLength", size, err)
		}
	}
}

// TestBitWriter tests the bitWriter helper's writeBits/flushPad behavior
func TestBitWriter(t *testing.T) {
	w := &bitWriter{}
	// Write 0b10110101 as 8 bits
	w.writeBits(0b10110101, 8)
	// Write 4 bits of 0b1100 followed by 4 bits of 0b1010
	w.writeBits(0b1100, 4)
	w.writeBits(0b1010, 4)
	// Write 11 bits of 0b11111110000 (leaves 3 bits pending)
	w.writeBits(0b11111110000, 11)

	if len(w.buf) != 3 {
		t.Fatalf("bitWriter emitted %d bytes; want 3", len(w.buf))
	}
	if w.buf[0] != 0b10110101 || w.buf[1] != 0b11001010 || w.buf[2] != 0b11111110 {
		t.Errorf("bitWriter bytes = %08b %08b %08b", w.buf[0], w.buf[1], w.buf[2])
	}
	if w.nbits != 3 {
		t.Errorf("pending bits = %d; want 3", w.nbits)
	}

	// Flush pads the pending bits with zeros on the right
	w.flushPad()
	if len(w.buf) != 4 || w.buf[3] != 0 {
		t.Errorf("flushPad result = % x; want trailing zero-padded byte", w.buf)
	}
	if w.nbits != 0 || w.acc != 0 {
		t.Errorf("flushPad left nbits=%d acc=%d; want 0/0", w.nbits, w.acc)
	}
}

// TestIndicesToPackedBytes tests the indicesToPackedBytes helper function
func TestIndicesToPackedBytes(t *testing.T) {
	// 12-word mnemonic encodes 132 bits into 17 bytes (final partial byte padded)
	indices := make([]int, 12) // all zero -> all zero bytes
	result := indicesToPackedBytes(indices, 132)
	if len(result) != 17 {
		t.Errorf("indicesToPackedBytes result length = %d; want 17", len(result))
	}
	for i, b := range result {
		if b != 0 {
			t.Errorf("indicesToPackedBytes[%d] = %d; want 0", i, b)
		}
	}

	// Max indices set every bit of the stream
	maxIndices := make([]int, 12)
	for i := range maxIndices {
		maxIndices[i] = 2047
	}
	result = indicesToPackedBytes(maxIndices, 132)
	// First 16 bytes must be all ones; the final byte holds the top 4 bits
	for i := 0; i < 16; i++ {
		if result[i] != 0xff {
			t.Errorf("indicesToPackedBytes[%d] = %#x; want 0xff", i, result[i])
		}
	}
	if result[16] != 0xf0 {
		t.Errorf("indicesToPackedBytes[16] = %#x; want 0xf0", result[16])
	}
}

// TestNewMnemonicErrors tests error conditions in NewMnemonic
func TestNewMnemonicErrors(t *testing.T) {
	// Test with invalid entropy lengths (not multiples of 32)
	invalidLengths := []int{120, 136, 152, 168, 184, 200, 216, 232, 248, 264, 300}

	for _, length := range invalidLengths {
		entropy := make([]byte, length/8)
		_, err := NewMnemonic(entropy)
		if err != ErrEntropyLength {
			t.Errorf("NewMnemonic with %d-bit entropy = %v; want ErrEntropyLength", length, err)
		}
	}

	// Test with valid length but zero entropy (edge case)
	entropy := make([]byte, 16) // 128 bits
	mnemonic, err := NewMnemonic(entropy)
	if err != nil {
		t.Errorf("NewMnemonic with zero entropy = %v; want nil error", err)
	}
	if mnemonic == "" {
		t.Error("NewMnemonic with zero entropy returned empty mnemonic")
	}
}

// TestMnemonicToByteArrayErrors tests error conditions in MnemonicToByteArray
func TestMnemonicToByteArrayErrors(t *testing.T) {
	// Test with invalid word counts (not multiples of 3 or outside 12-24 range)
	invalidWordCounts := []int{1, 2, 3, 9, 10, 11, 25, 26, 27}

	for _, count := range invalidWordCounts {
		words := make([]string, count)
		for i := range words {
			words[i] = "abandon" // Use a valid word
		}
		mnemonic := strings.Join(words, " ")

		_, err := MnemonicToByteArray(mnemonic)
		if err != ErrMnemonicLength {
			t.Errorf("MnemonicToByteArray with %d words = %v; want ErrMnemonicLength", count, err)
		}
	}

	// Test with valid word count but invalid checksum
	// Create a mnemonic with valid words but wrong checksum
	validWords := []string{
		"abandon", "abandon", "abandon", "abandon", "abandon", "abandon",
		"abandon", "abandon", "abandon", "abandon", "abandon", "invalid",
	}
	mnemonic := strings.Join(validWords, " ")

	_, err := MnemonicToByteArray(mnemonic)
	if err == nil {
		t.Error("MnemonicToByteArray with invalid checksum returned nil; want error")
	}

	// Test with valid word count but invalid word
	validWords[11] = "abandon" // Make it valid again
	invalidMnemonic := strings.Join(validWords, " ")
	// Replace one word with an invalid word
	invalidMnemonic = strings.Replace(invalidMnemonic, "abandon", "invalidword", 1)

	_, err = MnemonicToByteArray(invalidMnemonic)
	if err == nil {
		t.Error("MnemonicToByteArray with invalid word returned nil; want error")
	}
}

func TestNewMnemonic(t *testing.T) {
	// Test cases from BIP39 spec
	testCases := []struct {
		entropyHex string
		mnemonic   string
	}{
		{
			"00000000000000000000000000000000",
			"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
		},
		{
			"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
			"legal winner thank year wave sausage worth useful legal winner thank yellow",
		},
		{
			"80808080808080808080808080808080",
			"letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
		},
		{
			"ffffffffffffffffffffffffffffffff",
			"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
		},
		{
			"000000000000000000000000000000000000000000000000",
			"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent",
		},
		{
			"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
			"legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will",
		},
		{
			"808080808080808080808080808080808080808080808080",
			"letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter always",
		},
		{
			"ffffffffffffffffffffffffffffffffffffffffffffffff",
			"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo when",
		},
		{
			"0000000000000000000000000000000000000000000000000000000000000000",
			"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
		},
		{
			"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
			"legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
		},
		{
			"8080808080808080808080808080808080808080808080808080808080808080",
			"letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
		},
		{
			"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
		},
	}

	for _, tc := range testCases {
		entropy, err := hex.DecodeString(tc.entropyHex)
		if err != nil {
			t.Errorf("Failed to decode entropy hex: %v", err)
			continue
		}

		mnemonic, err := NewMnemonic(entropy)
		if err != nil {
			t.Errorf("NewMnemonic(%s) error: %v", tc.entropyHex, err)
			continue
		}

		if mnemonic != tc.mnemonic {
			t.Errorf("NewMnemonic(%s) = %s; want %s", tc.entropyHex, mnemonic, tc.mnemonic)
		}
	}
}

func TestMnemonicToByteArray(t *testing.T) {
	// Test cases from BIP39 spec
	testCases := []struct {
		mnemonic   string
		entropyHex string
	}{
		{
			"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
			"00000000000000000000000000000000",
		},
		{
			"legal winner thank year wave sausage worth useful legal winner thank yellow",
			"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
		},
		{
			"letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
			"80808080808080808080808080808080",
		},
		{
			"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
			"ffffffffffffffffffffffffffffffff",
		},
	}

	for _, tc := range testCases {
		// raw=true returns the original entropy per the BIP39 spec.
		entropy, err := MnemonicToByteArray(tc.mnemonic, true)
		if err != nil {
			t.Errorf("MnemonicToByteArray(%s) error: %v", tc.mnemonic, err)
			continue
		}

		expectedEntropy, err := hex.DecodeString(tc.entropyHex)
		if err != nil {
			t.Errorf("Failed to decode expected entropy hex: %v", err)
			continue
		}

		if !bytes.Equal(entropy, expectedEntropy) {
			t.Errorf("MnemonicToByteArray(%s) = %x; want %s", tc.mnemonic, entropy, tc.entropyHex)
		}
	}

	// Test invalid mnemonic
	_, err := MnemonicToByteArray("invalid invalid invalid")
	if err == nil {
		t.Error("MnemonicToByteArray(invalid mnemonic) = nil; want error")
	}
}

func TestNewSeed(t *testing.T) {
	// Test case from BIP39 spec
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	passphrase := "TREZOR"
	expectedSeed, err := hex.DecodeString("c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04")
	if err != nil {
		t.Fatalf("Failed to decode expected seed hex: %v", err)
	}

	seed := NewSeed(mnemonic, passphrase)
	if !bytes.Equal(seed, expectedSeed) {
		t.Errorf("NewSeed() = %x; want %x", seed, expectedSeed)
	}
}

// TestNewSeedNFKDNormalization verifies that NFKD normalization is applied to
// the passphrase: canonically equivalent (but byte-different) inputs must
// produce identical seeds.
func TestNewSeedNFKDNormalization(t *testing.T) {
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

	// "café" in NFC (precomposed é = U+00E9) vs NFD (e + U+0301).
	passNFC := "caf\u00e9"
	passNFD := "cafe\u0301"
	if passNFC == passNFD {
		t.Fatal("test setup error: passphrases should differ at byte level")
	}

	seedNFC := NewSeed(mnemonic, passNFC)
	seedNFD := NewSeed(mnemonic, passNFD)
	if !bytes.Equal(seedNFC, seedNFD) {
		t.Error("NewSeed must produce identical seeds for NFC/NFD equivalent passphrases")
	}

	// Same property for NewSeedWithErrorChecking.
	seedWC1, err := NewSeedWithErrorChecking(mnemonic, passNFC)
	if err != nil {
		t.Fatalf("NewSeedWithErrorChecking(NFC) error: %v", err)
	}
	seedWC2, err := NewSeedWithErrorChecking(mnemonic, passNFD)
	if err != nil {
		t.Fatalf("NewSeedWithErrorChecking(NFD) error: %v", err)
	}
	if !bytes.Equal(seedWC1, seedWC2) {
		t.Error("NewSeedWithErrorChecking must produce identical seeds for NFC/NFD equivalent passphrases")
	}
	if !bytes.Equal(seedNFC, seedWC1) {
		t.Error("NewSeed and NewSeedWithErrorChecking must agree on valid mnemonics")
	}
}

func TestIsMnemonicValid(t *testing.T) {
	validMnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	if !IsMnemonicValid(validMnemonic) {
		t.Errorf("IsMnemonicValid(%s) = false; want true", validMnemonic)
	}

	invalidMnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon invalid"
	if IsMnemonicValid(invalidMnemonic) {
		t.Errorf("IsMnemonicValid(%s) = true; want false", invalidMnemonic)
	}
}

// TestGetWordList tests the GetWordList function
func TestGetWordList(t *testing.T) {
	wordList := GetWordList()
	if len(wordList) != 2048 {
		t.Errorf("GetWordList should return 2048 words, got %d", len(wordList))
	}
}

// TestGetWordIndex tests the GetWordIndex function
func TestGetWordIndex(t *testing.T) {
	// Test with a valid word
	index, ok := GetWordIndex("abandon")
	if !ok {
		t.Error("GetWordIndex should find 'abandon'")
	}
	if index != 0 {
		t.Errorf("GetWordIndex('abandon') should return 0, got %d", index)
	}

	// Test with an invalid word
	_, ok = GetWordIndex("invalidword")
	if ok {
		t.Error("GetWordIndex should not find 'invalidword'")
	}
}

// TestMnemonicToByteArrayEdgeCases tests edge cases in MnemonicToByteArray
func TestMnemonicToByteArrayEdgeCases(t *testing.T) {
	// Test with valid mnemonic but different raw parameter values
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

	// Default output is the go-bip39-compatible checksummed form: 17 bytes.
	packed1, err := MnemonicToByteArray(mnemonic)
	if err != nil {
		t.Errorf("MnemonicToByteArray without raw parameter failed: %v", err)
	}

	// Explicit false behaves identically to omitting the parameter.
	packed2, err := MnemonicToByteArray(mnemonic, false)
	if err != nil {
		t.Errorf("MnemonicToByteArray with raw=false failed: %v", err)
	}

	// raw=true returns only the original entropy: 16 bytes.
	rawEntropy, err := MnemonicToByteArray(mnemonic, true)
	if err != nil {
		t.Errorf("MnemonicToByteArray with raw=true failed: %v", err)
	}

	if len(packed1) != 17 || len(packed2) != 17 {
		t.Errorf("default output length = %d/%d; want 17/17", len(packed1), len(packed2))
	}
	if !bytes.Equal(packed1, packed2) {
		t.Error("default call and raw=false should return identical results")
	}
	if len(rawEntropy) != 16 {
		t.Errorf("raw=true output length = %d; want 16", len(rawEntropy))
	}
	// The packed form starts with the shifted entropy stream; its tail must not
	// be confused with raw entropy.
	if bytes.Equal(packed1[:16], rawEntropy) && rawEntropy[0] != 0x00 {
		t.Error("default output prefix unexpectedly equals raw entropy for this vector")
	}
}

// TestNewSeedWithErrorCheckingError tests the error case in NewSeedWithErrorChecking
func TestNewSeedWithErrorCheckingError(t *testing.T) {
	// Test with an invalid mnemonic that should cause MnemonicToByteArray to return an error
	invalidMnemonic := "invalid invalid invalid"
	_, err := NewSeedWithErrorChecking(invalidMnemonic, "password")
	if err == nil {
		t.Error("NewSeedWithErrorChecking should return an error for invalid mnemonic")
	}
}

// TestNewEntropyError tests the error case in NewEntropy
func TestNewEntropyError(t *testing.T) {
	// Test with invalid bit sizes that should cause ErrEntropyLength
	invalidBitSizes := []int{127, 129, 160, 192, 224, 256, 257, 300}

	for _, bitSize := range invalidBitSizes {
		// Only test the ones that should actually fail
		if bitSize < 128 || bitSize > 256 || bitSize%32 != 0 {
			_, err := NewEntropy(bitSize)
			if err != ErrEntropyLength {
				t.Errorf("NewEntropy(%d) should return ErrEntropyLength, got %v", bitSize, err)
			}
		}
	}

	// Test with valid bit sizes that should succeed
	validBitSizes := []int{128, 160, 192, 224, 256}

	for _, bitSize := range validBitSizes {
		entropy, err := NewEntropy(bitSize)
		if err != nil {
			t.Errorf("NewEntropy(%d) should not return an error, got %v", bitSize, err)
		}
		if len(entropy) != bitSize/8 {
			t.Errorf("NewEntropy(%d) should return %d bytes, got %d", bitSize, bitSize/8, len(entropy))
		}
	}
}

// TestMnemonicToByteArrayRawParameter tests the go-bip39-compatible semantics
// of the optional raw parameter
func TestMnemonicToByteArrayRawParameter(t *testing.T) {
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

	// Default call returns the checksummed form (17 bytes).
	packed1, err := MnemonicToByteArray(mnemonic)
	if err != nil {
		t.Errorf("MnemonicToByteArray without raw parameter failed: %v", err)
	}

	// Explicit false behaves identically to omitting the parameter.
	packed2, err := MnemonicToByteArray(mnemonic, false)
	if err != nil {
		t.Errorf("MnemonicToByteArray with raw=false failed: %v", err)
	}

	// raw=true returns only the original entropy (16 bytes), like go-bip39.
	rawEntropy, err := MnemonicToByteArray(mnemonic, true)
	if err != nil {
		t.Errorf("MnemonicToByteArray with raw=true failed: %v", err)
	}

	if len(packed1) != 17 || len(packed2) != 17 {
		t.Errorf("default output length = %d/%d; want 17/17", len(packed1), len(packed2))
	}
	if len(rawEntropy) != 16 {
		t.Errorf("raw=true output length = %d; want 16", len(rawEntropy))
	}

	for i := range packed1 {
		if packed1[i] != packed2[i] {
			t.Errorf("packed1[%d] != packed2[%d]: %x != %x", i, i, packed1[i], packed2[i])
		}
	}
}

// TestMnemonicChecksumMismatch tests the checksum verification mismatch scenario
// This test specifically covers the case where expectedChecksumValue != actualChecksumValue
func TestMnemonicChecksumMismatch(t *testing.T) {
	// Create a valid mnemonic first
	entropy, err := hex.DecodeString("00000000000000000000000000000000")
	if err != nil {
		t.Fatalf("Failed to decode entropy hex: %v", err)
	}

	validMnemonic, err := NewMnemonic(entropy)
	if err != nil {
		t.Fatalf("Failed to create valid mnemonic: %v", err)
	}

	// Test 1: Modify the last word to create a checksum mismatch
	words := strings.Fields(validMnemonic)
	originalLastWord := words[len(words)-1]

	// Replace the last word with a different valid word that will cause checksum mismatch
	// Using "art" instead of "about" (both are valid words but will create different checksums)
	words[len(words)-1] = "art"
	invalidMnemonic := strings.Join(words, " ")

	// This should fail with checksum mismatch error
	_, err = MnemonicToByteArray(invalidMnemonic)
	if err == nil {
		t.Error("MnemonicToByteArray should have failed with checksum mismatch")
	} else if err != ErrInvalidMnemonic {
		t.Errorf("Expected ErrInvalidMnemonic, got: %v", err)
	}

	// Test 2: Restore original word and verify it works
	words[len(words)-1] = originalLastWord
	validMnemonic2 := strings.Join(words, " ")
	_, err = MnemonicToByteArray(validMnemonic2)
	if err != nil {
		t.Errorf("Restored mnemonic should work: %v", err)
	}

	// Test 3: Create a more reliable checksum mismatch by modifying multiple words
	// This ensures we definitely trigger the checksum verification failure
	words = strings.Fields(validMnemonic)
	if len(words) >= 3 {
		// Change multiple words to ensure checksum mismatch
		words[0] = "zoo" // This should definitely cause checksum mismatch
		words[1] = "zoo"
		invalidChecksumMnemonic := strings.Join(words, " ")
		_, err = MnemonicToByteArray(invalidChecksumMnemonic)
		if err == nil {
			t.Error("Mnemonic with modified words should fail checksum verification")
		} else if err != ErrInvalidMnemonic {
			t.Errorf("Expected ErrInvalidMnemonic for modified words, got: %v", err)
		}
	}
}
