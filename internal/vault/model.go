package vault

import (
	"encoding/hex"
	"sort"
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
	Folder    string    `json:"folder,omitempty"`
	Notes     string    `json:"notes"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// VaultData is the plaintext JSON payload encrypted inside the .gpv file.
type VaultData struct {
	Version     int               `json:"version"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
	Folders     []string          `json:"folders,omitempty"`
	FolderIcons map[string]string `json:"folder_icons,omitempty"`
	Entries     []Entry           `json:"entries"`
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

// FilterEntries returns entries matching the query (case-insensitive), category, and folder.
func (v *VaultData) FilterEntries(query, category, folder string) []Entry {
	if v == nil {
		return nil
	}
	q := strings.ToLower(strings.TrimSpace(query))
	cat := strings.TrimSpace(category)
	fld := strings.TrimSpace(folder)

	var out []Entry
	for _, e := range v.Entries {
		if cat != "" && cat != "Todas" && e.Category != cat {
			continue
		}
		if fld != "" && fld != "Todas" {
			if fld == "Sem Pasta" {
				if strings.TrimSpace(e.Folder) != "" {
					continue
				}
			} else if e.Folder != fld {
				continue
			}
		}
		if q != "" {
			match := strings.Contains(strings.ToLower(e.Title), q) ||
				strings.Contains(strings.ToLower(e.Username), q) ||
				strings.Contains(strings.ToLower(e.URL), q) ||
				strings.Contains(strings.ToLower(e.Category), q) ||
				strings.Contains(strings.ToLower(e.Folder), q) ||
				strings.Contains(strings.ToLower(e.Notes), q)
			if !match {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

// EnsureFolder adds a custom folder if valid and not already present.
func (v *VaultData) EnsureFolder(name string) bool {
	if v == nil {
		return false
	}
	clean := strings.TrimSpace(name)
	if clean == "" || clean == "Todas" || clean == "Sem Pasta" {
		return false
	}
	for _, f := range v.Folders {
		if strings.EqualFold(f, clean) {
			return false
		}
	}
	v.Folders = append(v.Folders, clean)
	sort.Slice(v.Folders, func(i, j int) bool {
		return strings.ToLower(v.Folders[i]) < strings.ToLower(v.Folders[j])
	})
	v.UpdatedAt = time.Now().UTC()
	return true
}

// RenameFolder renames an existing folder and updates all entries assigned to it.
func (v *VaultData) RenameFolder(oldName, newName string) bool {
	if v == nil {
		return false
	}
	oldClean := strings.TrimSpace(oldName)
	newClean := strings.TrimSpace(newName)
	if oldClean == "" || newClean == "" || newClean == "Todas" || newClean == "Sem Pasta" {
		return false
	}
	for _, f := range v.Folders {
		if strings.EqualFold(f, newClean) && f != oldClean {
			return false
		}
	}
	found := false
	for i, f := range v.Folders {
		if f == oldClean {
			v.Folders[i] = newClean
			found = true
			break
		}
	}
	if !found {
		return false
	}
	for i := range v.Entries {
		if v.Entries[i].Folder == oldClean {
			v.Entries[i].Folder = newClean
		}
	}
	if v.FolderIcons != nil {
		if icon, ok := v.FolderIcons[oldClean]; ok {
			delete(v.FolderIcons, oldClean)
			v.FolderIcons[newClean] = icon
		}
	}
	sort.Slice(v.Folders, func(i, j int) bool {
		return strings.ToLower(v.Folders[i]) < strings.ToLower(v.Folders[j])
	})
	v.UpdatedAt = time.Now().UTC()
	return true
}

// DeleteFolder removes a folder and moves its entries back to unfiled (shown under "Todas").
func (v *VaultData) DeleteFolder(name string) bool {
	if v == nil {
		return false
	}
	clean := strings.TrimSpace(name)
	found := false
	for i, f := range v.Folders {
		if f == clean {
			v.Folders = append(v.Folders[:i], v.Folders[i+1:]...)
			found = true
			break
		}
	}
	if !found {
		return false
	}
	for i := range v.Entries {
		if v.Entries[i].Folder == clean {
			v.Entries[i].Folder = ""
		}
	}
	if v.FolderIcons != nil {
		delete(v.FolderIcons, clean)
	}
	v.UpdatedAt = time.Now().UTC()
	return true
}

// SetFolderIcon assigns a Font Awesome icon name to a folder.
func (v *VaultData) SetFolderIcon(folder, iconName string) {
	if v == nil {
		return
	}
	clean := strings.TrimSpace(folder)
	if clean == "" || clean == "Todas" {
		return
	}
	if v.FolderIcons == nil {
		v.FolderIcons = make(map[string]string)
	}
	if strings.TrimSpace(iconName) == "" {
		delete(v.FolderIcons, clean)
	} else {
		v.FolderIcons[clean] = strings.TrimSpace(iconName)
	}
	v.UpdatedAt = time.Now().UTC()
}

// GetFolderIcon returns the custom icon name for a folder, or "" if unset.
func (v *VaultData) GetFolderIcon(folder string) string {
	if v == nil || v.FolderIcons == nil {
		return ""
	}
	return v.FolderIcons[folder]
}

// FolderCount returns the number of entries in a given folder ("Todas" or "Sem Pasta" supported).
func (v *VaultData) FolderCount(folder string) int {
	if v == nil {
		return 0
	}
	if folder == "" || folder == "Todas" {
		return len(v.Entries)
	}
	count := 0
	for _, e := range v.Entries {
		if folder == "Sem Pasta" {
			if strings.TrimSpace(e.Folder) == "" {
				count++
			}
		} else if e.Folder == folder {
			count++
		}
	}
	return count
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
