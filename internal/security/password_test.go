package security

import (
	"strings"
	"testing"
)

func TestGeneratePasswordClassesAndLength(t *testing.T) {
	opts := PasswordOptions{
		Length:           24,
		UseLower:         true,
		UseUpper:         true,
		UseDigits:        true,
		UseSymbols:       true,
		ExcludeAmbiguous: true,
	}

	pw, err := GeneratePassword(opts)
	if err != nil {
		t.Fatalf("GeneratePassword failed: %v", err)
	}
	if len(pw) != 24 {
		t.Fatalf("expected length 24, got %d", len(pw))
	}

	var hasLower, hasUpper, hasDigit, hasSym bool
	for _, r := range pw {
		if strings.ContainsRune(ambiguousChars, r) {
			t.Fatalf("found ambiguous char %q in %q", r, pw)
		}
		switch {
		case strings.ContainsRune(lowerChars, r):
			hasLower = true
		case strings.ContainsRune(upperChars, r):
			hasUpper = true
		case strings.ContainsRune(digitChars, r):
			hasDigit = true
		case strings.ContainsRune(symbolChars, r):
			hasSym = true
		}
	}
	if !hasLower || !hasUpper || !hasDigit || !hasSym {
		t.Fatalf("password %q missing one of required character classes", pw)
	}
}

func TestValidateMasterPassword(t *testing.T) {
	if err := ValidateMasterPassword([]byte("short")); err == nil {
		t.Fatal("expected error for short master password")
	}
	if err := ValidateMasterPassword([]byte("aaaaaaaaaaaa")); err == nil {
		t.Fatal("expected error for weak single-class master password")
	}
	if err := ValidateMasterPassword([]byte("M3uC0fr3S3gur0!2026")); err != nil {
		t.Fatalf("expected strong master password to pass, got: %v", err)
	}
}
