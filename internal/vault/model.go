package vault

import (
	"encoding/hex"
	"strings"
	"time"

	"gopassword/internal/security"
)

// DefaultCategories lists the built-in entry categories.
var DefaultCategories = []string{
	"Login",
	"Banco/Cartão",
	"Chave API",
	"Nota Segura",
	"Outro",
}

// Entry represents a single credential or secret stored in the vault.
type Entry struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	URL       string    `json:"url"`
	Category  string    `json:"category"`
	Notes     string    `json:"notes"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// VaultData is the plaintext JSON payload encrypted inside the .gpv file.
type VaultData struct {
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Entries   []Entry   `json:"entries"`
}

// NewEntryID generates a cryptographically random 128-bit hex identifier.
func NewEntryID() (string, error) {
	b, err := security.RandomBytes(16)
	if err != nil {
		return "", err
	}
	defer security.ZeroBytes(b)
	return hex.EncodeToString(b), nil
}

// FilterEntries returns entries matching the query (case-insensitive) and category.
func (v *VaultData) FilterEntries(query, category string) []Entry {
	if v == nil {
		return nil
	}
	q := strings.ToLower(strings.TrimSpace(query))
	cat := strings.TrimSpace(category)

	var out []Entry
	for _, e := range v.Entries {
		if cat != "" && cat != "Todas" && e.Category != cat {
			continue
		}
		if q != "" {
			match := strings.Contains(strings.ToLower(e.Title), q) ||
				strings.Contains(strings.ToLower(e.Username), q) ||
				strings.Contains(strings.ToLower(e.URL), q) ||
				strings.Contains(strings.ToLower(e.Category), q) ||
				strings.Contains(strings.ToLower(e.Notes), q)
			if !match {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

// UpsertEntry adds a new entry or updates an existing one by ID.
func (v *VaultData) UpsertEntry(entry Entry) error {
	now := time.Now().UTC()
	if entry.ID == "" {
		id, err := NewEntryID()
		if err != nil {
			return err
		}
		entry.ID = id
		entry.CreatedAt = now
		entry.UpdatedAt = now
		v.Entries = append(v.Entries, entry)
	} else {
		found := false
		for i := range v.Entries {
			if v.Entries[i].ID == entry.ID {
				entry.CreatedAt = v.Entries[i].CreatedAt
				entry.UpdatedAt = now
				v.Entries[i] = entry
				found = true
				break
			}
		}
		if !found {
			entry.CreatedAt = now
			entry.UpdatedAt = now
			v.Entries = append(v.Entries, entry)
		}
	}
	v.UpdatedAt = now
	return nil
}

// DeleteEntry removes an entry by ID. Returns true if found and removed.
func (v *VaultData) DeleteEntry(id string) bool {
	for i := range v.Entries {
		if v.Entries[i].ID == id {
			// Clear sensitive fields in slice element before removing.
			v.Entries[i] = Entry{}
			v.Entries = append(v.Entries[:i], v.Entries[i+1:]...)
			v.UpdatedAt = time.Now().UTC()
			return true
		}
	}
	return false
}
