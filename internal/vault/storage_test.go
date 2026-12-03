package vault

import (
	"path/filepath"
	"testing"
)

func TestVaultLifecycleAndChangeMasterPassword(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "test_vault.gpv")

	master1 := []byte("M3str@S3nh@F0rt3#2026")
	sess, err := CreateVault(vaultPath, master1)
	if err != nil {
		t.Fatalf("CreateVault failed: %v", err)
	}

	data, err := sess.Data()
	if err != nil {
		t.Fatalf("Data failed: %v", err)
	}

	err = data.UpsertEntry(Entry{
		Title:    "GitHub",
		Username: "dev@example.com",
		Password: "ghp_SuperSecretToken123!",
		URL:      "https://github.com",
		Category: "Login",
		Notes:    "2FA enabled",
	})
	if err != nil {
		t.Fatalf("UpsertEntry failed: %v", err)
	}

	if err := sess.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	sess.Lock()
	if !sess.IsLocked() {
		t.Fatal("expected session to be locked")
	}
	if _, err := sess.Data(); err != ErrVaultLocked {
		t.Fatalf("expected ErrVaultLocked after Lock(), got %v", err)
	}

	// Reopen with wrong password must fail.
	if _, err := OpenVault(vaultPath, []byte("WrongPassword123!")); err == nil {
		t.Fatal("expected OpenVault to fail with wrong password")
	}

	// Reopen with correct password.
	sess2, err := OpenVault(vaultPath, master1)
	if err != nil {
		t.Fatalf("OpenVault failed: %v", err)
	}
	defer sess2.Lock()

	data2, err := sess2.Data()
	if err != nil {
		t.Fatalf("Data2 failed: %v", err)
	}
	if len(data2.Entries) != 1 || data2.Entries[0].Title != "GitHub" {
		t.Fatalf("unexpected entries after reopen: %+v", data2.Entries)
	}

	// Change master password.
	master2 := []byte("N0v@S3nh@M3str@#9988!")
	if err := sess2.ChangeMasterPassword([]byte("wrong-current"), master2); err == nil {
		t.Fatal("expected ChangeMasterPassword to fail with wrong current password")
	}
	if err := sess2.ChangeMasterPassword(master1, master2); err != nil {
		t.Fatalf("ChangeMasterPassword failed: %v", err)
	}
	sess2.Lock()

	// Old password must no longer work.
	if _, err := OpenVault(vaultPath, master1); err == nil {
		t.Fatal("expected old master password to fail after change")
	}

	// New password must work and preserve entries.
	sess3, err := OpenVault(vaultPath, master2)
	if err != nil {
		t.Fatalf("OpenVault with new password failed: %v", err)
	}
	defer sess3.Lock()

	data3, _ := sess3.Data()
	if len(data3.Entries) != 1 || data3.Entries[0].Password != "ghp_SuperSecretToken123!" {
		t.Fatalf("entries corrupted after password change: %+v", data3.Entries)
	}
}

func TestVaultFolders(t *testing.T) {
	v := &VaultData{}
	if !v.EnsureFolder("Trabalho") {
		t.Fatal("expected EnsureFolder Trabalho to succeed")
	}
	if v.EnsureFolder("trabalho") {
		t.Fatal("expected duplicate case-insensitive folder to be rejected")
	}
	if v.EnsureFolder("Todas") || v.EnsureFolder("Sem Pasta") {
		t.Fatal("expected reserved folder names to be rejected")
	}

	_ = v.UpsertEntry(Entry{Title: "AWS", Category: "Login", Folder: "Trabalho"})
	_ = v.UpsertEntry(Entry{Title: "Personal", Category: "Login", Folder: ""})

	if got := len(v.FilterEntries("", "Todas", "Trabalho")); got != 1 {
		t.Fatalf("expected 1 entry in Trabalho, got %d", got)
	}
	if got := len(v.FilterEntries("", "Todas", "Sem Pasta")); got != 1 {
		t.Fatalf("expected 1 entry in Sem Pasta, got %d", got)
	}

	if !v.RenameFolder("Trabalho", "Empresa") {
		t.Fatal("expected RenameFolder to succeed")
	}
	if got := len(v.FilterEntries("", "Todas", "Empresa")); got != 1 {
		t.Fatalf("expected 1 entry in Empresa after rename, got %d", got)
	}

	if !v.DeleteFolder("Empresa") {
		t.Fatal("expected DeleteFolder to succeed")
	}
	if got := len(v.FilterEntries("", "Todas", "Sem Pasta")); got != 2 {
		t.Fatalf("expected 2 entries in Sem Pasta after DeleteFolder, got %d", got)
	}
}
