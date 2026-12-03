package security

import (
	"bytes"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	params, err := DefaultKDFParams()
	if err != nil {
		t.Fatalf("DefaultKDFParams failed: %v", err)
	}
	// Use fast KDF params for unit test speed while testing exact logic.
	params.Time = 1
	params.MemoryKiB = 4096
	params.Threads = 1

	password := []byte("S3nh@M3str@Muit0F0rt3!")
	key, err := DeriveKey(password, params)
	if err != nil {
		t.Fatalf("DeriveKey failed: %v", err)
	}
	defer ZeroBytes(key)

	plaintext := []byte(`{"entries":[{"title":"GitHub","password":"secret"}]}`)
	encrypted, err := EncryptVault(key, params, plaintext)
	if err != nil {
		t.Fatalf("EncryptVault failed: %v", err)
	}

	decrypted, parsedParams, outKey, err := DecryptVault(password, encrypted)
	if err != nil {
		t.Fatalf("DecryptVault failed: %v", err)
	}
	defer ZeroBytes(outKey)

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted mismatch: got %q, want %q", decrypted, plaintext)
	}
	if parsedParams != params {
		t.Fatalf("parsed params mismatch")
	}
}

func TestDecryptFailsOnWrongPasswordAndTampering(t *testing.T) {
	params, err := DefaultKDFParams()
	if err != nil {
		t.Fatalf("DefaultKDFParams failed: %v", err)
	}
	params.Time = 1
	params.MemoryKiB = 4096
	params.Threads = 1

	password := []byte("Correct-Master-Pass-99!")
	key, err := DeriveKey(password, params)
	if err != nil {
		t.Fatalf("DeriveKey failed: %v", err)
	}
	defer ZeroBytes(key)

	encrypted, err := EncryptVault(key, params, []byte("top-secret-payload"))
	if err != nil {
		t.Fatalf("EncryptVault failed: %v", err)
	}

	// Wrong password
	if _, _, _, err := DecryptVault([]byte("Wrong-Master-Pass-99!"), encrypted); err == nil {
		t.Fatal("expected error for wrong password, got nil")
	}

	// Tamper ciphertext
	tamperedCipher := append([]byte(nil), encrypted...)
	tamperedCipher[len(tamperedCipher)-1] ^= 0xFF
	if _, _, _, err := DecryptVault(password, tamperedCipher); err == nil {
		t.Fatal("expected error for tampered ciphertext, got nil")
	}

	// Tamper header (AAD) - flip a bit in Salt
	tamperedHeader := append([]byte(nil), encrypted...)
	tamperedHeader[25] ^= 0x01
	if _, _, _, err := DecryptVault(password, tamperedHeader); err == nil {
		t.Fatal("expected error for tampered header AAD, got nil")
	}

	// Invalid magic
	badMagic := append([]byte(nil), encrypted...)
	badMagic[0] = 'X'
	if _, _, _, err := DecryptVault(password, badMagic); err != ErrInvalidFormat {
		t.Fatalf("expected ErrInvalidFormat, got %v", err)
	}

	// Truncated file
	if _, _, _, err := DecryptVault(password, encrypted[:20]); err != ErrInvalidFormat {
		t.Fatalf("expected ErrInvalidFormat for truncated input, got %v", err)
	}
}

func TestKDFParamBoundsValidation(t *testing.T) {
	params, _ := DefaultKDFParams()
	params.MemoryKiB = 1024 * 1024 * 4 // 4 GiB exceeds maxArgonMemoryKiB
	if err := params.Validate(); err != ErrInvalidKDFParams {
		t.Fatalf("expected ErrInvalidKDFParams for excessive memory, got %v", err)
	}
}

func TestZeroBytes(t *testing.T) {
	b := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ZeroBytes(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("byte at index %d not zeroed: %d", i, v)
		}
	}
}
