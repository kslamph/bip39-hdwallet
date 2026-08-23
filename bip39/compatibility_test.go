package bip39

import (
	"testing"
)

// TestCompatibilityFunctions tests that our compatibility functions work as expected
func TestCompatibilityFunctions(t *testing.T) {
	// Test that EntropyFromMnemonic matches the raw=true variant of
	// MnemonicToByteArray, mirroring go-bip39 where EntropyFromMnemonic returns
	// the original entropy (not the default checksummed form).
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

	rawEntropy, err := MnemonicToByteArray(mnemonic, true)
	if err != nil {
		t.Errorf("MnemonicToByteArray(raw=true) failed: %v", err)
	}

	entropy2, err2 := EntropyFromMnemonic(mnemonic)
	if err2 != nil {
		t.Errorf("EntropyFromMnemonic failed: %v", err2)
	}

	if string(rawEntropy) != string(entropy2) {
		t.Error("EntropyFromMnemonic and MnemonicToByteArray(raw=true) should return the same result")
	}

	// Test that GetWordList returns our wordlist
	wordList := GetWordList()
	if len(wordList) != 2048 {
		t.Errorf("GetWordList should return 2048 words, got %d", len(wordList))
	}

	// Test that GetWordIndex works
	index, ok := GetWordIndex("abandon")
	if !ok {
		t.Error("GetWordIndex should find 'abandon'")
	}
	if index != 0 {
		t.Errorf("GetWordIndex('abandon') should return 0, got %d", index)
	}

	// Test that NewSeedWithErrorChecking works
	seed, err := NewSeedWithErrorChecking(mnemonic, "TREZOR")
	if err != nil {
		t.Errorf("NewSeedWithErrorChecking failed: %v", err)
	}
	if len(seed) != 64 {
		t.Errorf("NewSeedWithErrorChecking should return 64-byte seed, got %d", len(seed))
	}
}
