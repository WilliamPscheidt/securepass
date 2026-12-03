package security

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// MagicHeader identifies a GoPassword encrypted vault file.
	MagicHeader = "GOPASSV1"
	// CurrentVersion is the current binary vault format version.
	CurrentVersion uint16 = 1
	// KDFArgon2id identifies Argon2id as the key derivation function.
	KDFArgon2id uint8 = 1

	// SaltSize is the length in bytes of the random KDF salt.
	SaltSize = 32
	// KeySize is the length in bytes of the derived XChaCha20-Poly1305 key.
	KeySize = chacha20poly1305.KeySize
	// NonceSize is the length in bytes of the XChaCha20-Poly1305 nonce.
	NonceSize = chacha20poly1305.NonceSizeX

	// HeaderSize is the fixed byte size of the serialized vault header:
	// Magic(8) + Version(2) + KDFType(1) + Time(4) + Memory(4) + Threads(1) + Salt(32) = 52.
	HeaderSize = 8 + 2 + 1 + 4 + 4 + 1 + SaltSize

	// Default Argon2id parameters (exceeds OWASP minimum recommendations).
	DefaultArgonTime      uint32 = 4
	DefaultArgonMemoryKiB uint32 = 64 * 1024 // 64 MiB
	DefaultArgonThreads   uint8  = 4

	// Safety bounds for KDF parameters when opening untrusted vault files.
	minArgonTime      uint32 = 1
	maxArgonTime      uint32 = 100
	minArgonMemoryKiB uint32 = 1024      // 1 MiB
	maxArgonMemoryKiB uint32 = 1024 * 1024 // 1 GiB
	minArgonThreads   uint8  = 1
	maxArgonThreads   uint8  = 64
)

var (
	ErrInvalidFormat      = errors.New("formato de arquivo de cofre inválido")
	ErrUnsupportedVersion = errors.New("versão de cofre não suportada")
	ErrInvalidKDFParams   = errors.New("parâmetros de KDF inválidos ou fora dos limites seguros")
	ErrDecryptionFailed   = errors.New("falha na descriptografia: senha incorreta ou arquivo adulterado")
)

// KDFParams holds the Argon2id parameters and salt stored in the vault header.
type KDFParams struct {
	Version   uint16
	KDFType   uint8
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
	Salt      [SaltSize]byte
}

// DefaultKDFParams generates fresh KDF parameters with a cryptographically random salt.
func DefaultKDFParams() (KDFParams, error) {
	var params KDFParams
	params.Version = CurrentVersion
	params.KDFType = KDFArgon2id
	params.Time = DefaultArgonTime
	params.MemoryKiB = DefaultArgonMemoryKiB
	params.Threads = DefaultArgonThreads

	salt, err := RandomBytes(SaltSize)
	if err != nil {
		return params, fmt.Errorf("erro ao gerar salt aleatório: %w", err)
	}
	copy(params.Salt[:], salt)
	ZeroBytes(salt)
	return params, nil
}

// Validate checks that the KDF parameters are within safe bounds.
func (p KDFParams) Validate() error {
	if p.Version != CurrentVersion {
		return ErrUnsupportedVersion
	}
	if p.KDFType != KDFArgon2id {
		return ErrInvalidKDFParams
	}
	if p.Time < minArgonTime || p.Time > maxArgonTime {
		return ErrInvalidKDFParams
	}
	if p.MemoryKiB < minArgonMemoryKiB || p.MemoryKiB > maxArgonMemoryKiB {
		return ErrInvalidKDFParams
	}
	if p.Threads < minArgonThreads || p.Threads > maxArgonThreads {
		return ErrInvalidKDFParams
	}
	return nil
}

// MarshalHeader serializes the vault header into a fixed 52-byte slice.
func (p KDFParams) MarshalHeader() []byte {
	buf := make([]byte, HeaderSize)
	copy(buf[0:8], MagicHeader)
	binary.BigEndian.PutUint16(buf[8:10], p.Version)
	buf[10] = p.KDFType
	binary.BigEndian.PutUint32(buf[11:15], p.Time)
	binary.BigEndian.PutUint32(buf[15:19], p.MemoryKiB)
	buf[19] = p.Threads
	copy(buf[20:52], p.Salt[:])
	return buf
}

// UnmarshalHeader parses and validates a 52-byte vault header.
func UnmarshalHeader(data []byte) (KDFParams, error) {
	var p KDFParams
	if len(data) < HeaderSize {
		return p, ErrInvalidFormat
	}
	if string(data[0:8]) != MagicHeader {
		return p, ErrInvalidFormat
	}
	p.Version = binary.BigEndian.Uint16(data[8:10])
	p.KDFType = data[10]
	p.Time = binary.BigEndian.Uint32(data[11:15])
	p.MemoryKiB = binary.BigEndian.Uint32(data[15:19])
	p.Threads = data[19]
	copy(p.Salt[:], data[20:52])

	if err := p.Validate(); err != nil {
		return p, err
	}
	return p, nil
}

// DeriveKey derives a 32-byte encryption key from the master password using Argon2id.
func DeriveKey(password []byte, params KDFParams) ([]byte, error) {
	if len(password) == 0 {
		return nil, errors.New("a senha mestra não pode ser vazia")
	}
	if err := params.Validate(); err != nil {
		return nil, err
	}
	key := argon2.IDKey(password, params.Salt[:], params.Time, params.MemoryKiB, params.Threads, KeySize)
	return key, nil
}

// EncryptVault encrypts plaintext using XChaCha20-Poly1305 with a fresh 24-byte random nonce
// and binds the serialized header as Associated Authenticated Data (AAD).
func EncryptVault(key []byte, params KDFParams, plaintext []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, errors.New("tamanho de chave inválido")
	}
	if err := params.Validate(); err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("erro ao inicializar AEAD: %w", err)
	}

	header := params.MarshalHeader()
	nonce, err := RandomBytes(NonceSize)
	if err != nil {
		return nil, fmt.Errorf("erro ao gerar nonce: %w", err)
	}
	defer ZeroBytes(nonce)

	out := make([]byte, 0, HeaderSize+NonceSize+len(plaintext)+aead.Overhead())
	out = append(out, header...)
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, plaintext, header)
	return out, nil
}

// DecryptVault parses the vault header, derives the key from password, and decrypts/authenticates the payload.
// Returns the plaintext, parsed KDFParams, and derived key (caller must ZeroBytes the key when done).
func DecryptVault(password []byte, data []byte) ([]byte, KDFParams, []byte, error) {
	minSize := HeaderSize + NonceSize + chacha20poly1305.Overhead
	if len(data) < minSize {
		return nil, KDFParams{}, nil, ErrInvalidFormat
	}

	params, err := UnmarshalHeader(data[:HeaderSize])
	if err != nil {
		return nil, KDFParams{}, nil, err
	}

	key, err := DeriveKey(password, params)
	if err != nil {
		return nil, KDFParams{}, nil, err
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		ZeroBytes(key)
		return nil, KDFParams{}, nil, fmt.Errorf("erro ao inicializar AEAD: %w", err)
	}

	header := data[:HeaderSize]
	nonce := data[HeaderSize : HeaderSize+NonceSize]
	ciphertext := data[HeaderSize+NonceSize:]

	plaintext, err := aead.Open(nil, nonce, ciphertext, header)
	if err != nil {
		ZeroBytes(key)
		return nil, KDFParams{}, nil, ErrDecryptionFailed
	}

	return plaintext, params, key, nil
}

// RandomBytes returns n cryptographically secure random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

// ZeroBytes overwrites a byte slice with zeros to minimize secret lifetime in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
