package vault

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"gopassword/internal/security"
)

var (
	ErrVaultLocked = errors.New("o cofre está bloqueado")
	ErrVaultExists = errors.New("já existe um arquivo de cofre neste caminho")
)

// Session represents an unlocked vault in memory.
// All sensitive material is zeroed when Lock() is called.
type Session struct {
	mu     sync.Mutex
	path   string
	params security.KDFParams
	key    []byte
	data   *VaultData
	locked bool
}

// CreateVault creates a new encrypted vault at path using the given master password.
func CreateVault(path string, masterPassword []byte) (*Session, error) {
	if err := security.ValidateMasterPassword(masterPassword); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err == nil {
		return nil, ErrVaultExists
	}

	params, err := security.DefaultKDFParams()
	if err != nil {
		return nil, err
	}

	key, err := security.DeriveKey(masterPassword, params)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	data := &VaultData{
		Version:   1,
		CreatedAt: now,
		UpdatedAt: now,
		Entries:   []Entry{},
	}

	s := &Session{
		path:   path,
		params: params,
		key:    key,
		data:   data,
		locked: false,
	}

	if err := s.Save(); err != nil {
		s.Lock()
		return nil, err
	}

	return s, nil
}

// OpenVault reads, authenticates, and decrypts an existing vault file.
func OpenVault(path string, masterPassword []byte) (*Session, error) {
	if len(masterPassword) == 0 {
		return nil, errors.New("informe a senha mestra")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("erro ao ler o arquivo do cofre: %w", err)
	}

	plaintext, params, key, err := security.DecryptVault(masterPassword, raw)
	if err != nil {
		return nil, err
	}
	defer security.ZeroBytes(plaintext)

	var data VaultData
	if err := json.Unmarshal(plaintext, &data); err != nil {
		security.ZeroBytes(key)
		return nil, fmt.Errorf("conteúdo do cofre corrompido: %w", err)
	}
	if data.Entries == nil {
		data.Entries = []Entry{}
	}

	return &Session{
		path:   path,
		params: params,
		key:    key,
		data:   &data,
		locked: false,
	}, nil
}

// Path returns the vault file path.
func (s *Session) Path() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.path
}

// IsLocked reports whether the session has been locked.
func (s *Session) IsLocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.locked
}

// Data returns a snapshot copy of the vault data or an error if locked.
func (s *Session) Data() (*VaultData, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locked || s.data == nil {
		return nil, ErrVaultLocked
	}
	return s.data, nil
}

// Save encrypts the current vault state with a fresh random nonce and writes it atomically.
func (s *Session) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.locked || s.data == nil || len(s.key) != security.KeySize {
		return ErrVaultLocked
	}

	s.data.UpdatedAt = time.Now().UTC()
	plaintext, err := json.Marshal(s.data)
	if err != nil {
		return fmt.Errorf("erro ao serializar cofre: %w", err)
	}
	defer security.ZeroBytes(plaintext)

	encrypted, err := security.EncryptVault(s.key, s.params, plaintext)
	if err != nil {
		return fmt.Errorf("erro ao criptografar cofre: %w", err)
	}

	if err := atomicWriteFile(s.path, encrypted); err != nil {
		return fmt.Errorf("erro ao salvar arquivo do cofre: %w", err)
	}
	return nil
}

// ChangeMasterPassword verifies the current password, derives a new key with a fresh salt,
// re-encrypts the vault atomically, and zeros the previous key.
func (s *Session) ChangeMasterPassword(currentPassword, newPassword []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.locked || s.data == nil || len(s.key) != security.KeySize {
		return ErrVaultLocked
	}
	if err := security.ValidateMasterPassword(newPassword); err != nil {
		return err
	}

	// Verify current password using constant-time comparison against derived key.
	checkKey, err := security.DeriveKey(currentPassword, s.params)
	if err != nil {
		return err
	}
	match := subtle.ConstantTimeCompare(checkKey, s.key) == 1
	security.ZeroBytes(checkKey)
	if !match {
		return errors.New("senha mestra atual incorreta")
	}

	newParams, err := security.DefaultKDFParams()
	if err != nil {
		return err
	}
	newKey, err := security.DeriveKey(newPassword, newParams)
	if err != nil {
		return err
	}

	s.data.UpdatedAt = time.Now().UTC()
	plaintext, err := json.Marshal(s.data)
	if err != nil {
		security.ZeroBytes(newKey)
		return fmt.Errorf("erro ao serializar cofre: %w", err)
	}
	defer security.ZeroBytes(plaintext)

	encrypted, err := security.EncryptVault(newKey, newParams, plaintext)
	if err != nil {
		security.ZeroBytes(newKey)
		return fmt.Errorf("erro ao criptografar cofre: %w", err)
	}

	if err := atomicWriteFile(s.path, encrypted); err != nil {
		security.ZeroBytes(newKey)
		return fmt.Errorf("erro ao salvar arquivo do cofre: %w", err)
	}

	security.ZeroBytes(s.key)
	s.key = newKey
	s.params = newParams
	return nil
}

// Lock wipes the encryption key and clears all decrypted entries from memory.
func (s *Session) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.key != nil {
		security.ZeroBytes(s.key)
		s.key = nil
	}
	if s.data != nil {
		for i := range s.data.Entries {
			s.data.Entries[i] = Entry{}
		}
		s.data.Entries = nil
		s.data = nil
	}
	s.locked = true
}

// atomicWriteFile writes data to a unique temporary file in the same directory,
// fsyncs it to disk, and atomically renames it over targetPath.
func atomicWriteFile(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	randSuffixBytes, err := security.RandomBytes(8)
	if err != nil {
		return err
	}
	tmpName := fmt.Sprintf(".%s.tmp.%s", filepath.Base(targetPath), hex.EncodeToString(randSuffixBytes))
	tmpPath := filepath.Join(dir, tmpName)

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
