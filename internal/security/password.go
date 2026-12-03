package security

import (
	"crypto/rand"
	"errors"
	"math"
	"math/big"
	"strings"
	"unicode"
)

const (
	lowerChars     = "abcdefghijklmnopqrstuvwxyz"
	upperChars     = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digitChars     = "0123456789"
	symbolChars    = "!@#$%^&*()-_=+[]{}|;:,.<>?/"
	ambiguousChars = "0O1lI"
)

// PasswordOptions configures CSPRNG password generation.
type PasswordOptions struct {
	Length           int
	UseLower         bool
	UseUpper         bool
	UseDigits        bool
	UseSymbols       bool
	ExcludeAmbiguous bool
}

// DefaultPasswordOptions returns strong default options (20 chars, all classes).
func DefaultPasswordOptions() PasswordOptions {
	return PasswordOptions{
		Length:           20,
		UseLower:         true,
		UseUpper:         true,
		UseDigits:        true,
		UseSymbols:       true,
		ExcludeAmbiguous: false,
	}
}

// GeneratePassword generates a cryptographically random password using crypto/rand.
// It guarantees at least one character from each enabled class and shuffles with Fisher-Yates.
func GeneratePassword(opts PasswordOptions) (string, error) {
	if opts.Length < 4 || opts.Length > 128 {
		return "", errors.New("o tamanho da senha deve estar entre 4 e 128 caracteres")
	}

	filterAmbiguous := func(s string) string {
		if !opts.ExcludeAmbiguous {
			return s
		}
		var b strings.Builder
		for _, r := range s {
			if !strings.ContainsRune(ambiguousChars, r) {
				b.WriteRune(r)
			}
		}
		return b.String()
	}

	var sets []string
	if opts.UseLower {
		if s := filterAmbiguous(lowerChars); len(s) > 0 {
			sets = append(sets, s)
		}
	}
	if opts.UseUpper {
		if s := filterAmbiguous(upperChars); len(s) > 0 {
			sets = append(sets, s)
		}
	}
	if opts.UseDigits {
		if s := filterAmbiguous(digitChars); len(s) > 0 {
			sets = append(sets, s)
		}
	}
	if opts.UseSymbols {
		if s := filterAmbiguous(symbolChars); len(s) > 0 {
			sets = append(sets, s)
		}
	}

	if len(sets) == 0 {
		return "", errors.New("selecione pelo menos um tipo de caractere")
	}
	if opts.Length < len(sets) {
		return "", errors.New("tamanho insuficiente para incluir todas as classes selecionadas")
	}

	var pool strings.Builder
	for _, s := range sets {
		pool.WriteString(s)
	}
	allChars := pool.String()

	result := make([]byte, opts.Length)

	// Guarantee at least one character from each selected class.
	for i, s := range sets {
		idx, err := randInt(len(s))
		if err != nil {
			return "", err
		}
		result[i] = s[idx]
	}

	// Fill remaining positions from the combined pool.
	for i := len(sets); i < opts.Length; i++ {
		idx, err := randInt(len(allChars))
		if err != nil {
			return "", err
		}
		result[i] = allChars[idx]
	}

	// Fisher-Yates shuffle using crypto/rand.
	for i := len(result) - 1; i > 0; i-- {
		j, err := randInt(i + 1)
		if err != nil {
			return "", err
		}
		result[i], result[j] = result[j], result[i]
	}

	pw := string(result)
	ZeroBytes(result)
	return pw, nil
}

func randInt(max int) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}

// PasswordStrength represents an assessment of password quality.
type PasswordStrength struct {
	EntropyBits float64
	Label       string
	Score       int // 0..4
}

// EvaluatePasswordStrength estimates entropy bits and assigns a strength score (0..4).
func EvaluatePasswordStrength(pw string) PasswordStrength {
	if len(pw) == 0 {
		return PasswordStrength{EntropyBits: 0, Label: "Vazia", Score: 0}
	}

	var hasLower, hasUpper, hasDigit, hasSymbol bool
	var runeCount int
	unique := make(map[rune]struct{})
	for _, r := range pw {
		runeCount++
		unique[r] = struct{}{}
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}

	poolSize := 0
	classCount := 0
	if hasLower {
		poolSize += 26
		classCount++
	}
	if hasUpper {
		poolSize += 26
		classCount++
	}
	if hasDigit {
		poolSize += 10
		classCount++
	}
	if hasSymbol {
		poolSize += 32
		classCount++
	}
	if poolSize == 0 {
		poolSize = 26
	}

	// Penalize low character diversity (e.g. "aaaaaaaaaaaa").
	effectiveLen := float64(runeCount)
	if len(unique) <= 3 || float64(len(unique)) < effectiveLen*0.4 {
		effectiveLen = float64(len(unique))
	}
	entropy := effectiveLen * math.Log2(float64(poolSize))

	var score int
	var label string
	switch {
	case entropy < 35 || len(unique) <= 4:
		score = 1
		label = "Fraca"
	case entropy < 55 || classCount < 2:
		score = 2
		label = "Razoável"
	case entropy < 80:
		score = 3
		label = "Forte"
	default:
		score = 4
		label = "Muito Forte"
	}

	return PasswordStrength{
		EntropyBits: math.Round(entropy*10) / 10,
		Label:       label,
		Score:       score,
	}
}

// ValidateMasterPassword ensures the master password is not empty.
// Weak passwords are allowed; use CheckMasterPasswordWarning to warn the user.
func ValidateMasterPassword(pw []byte) error {
	if len(pw) == 0 {
		return errors.New("a senha mestra não pode ser vazia")
	}
	return nil
}

// CheckMasterPasswordWarning returns a warning message if the master password is weak or short,
// or an empty string if it meets recommended security standards.
func CheckMasterPasswordWarning(pw []byte) string {
	if len(pw) < 12 {
		return "Aviso: esta senha mestra tem menos de 12 caracteres e é considerada INSEGURA."
	}
	strength := EvaluatePasswordStrength(string(pw))
	if strength.Score < 3 {
		return "Aviso: esta senha mestra é previsível/fraca e é considerada INSEGURA (recomendado misturar maiúsculas, minúsculas, números ou símbolos)."
	}
	return ""
}
