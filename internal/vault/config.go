package vault

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// AppConfig stores non-sensitive user preferences.
type AppConfig struct {
	LastVaultPath        string `json:"last_vault_path"`
	AutoLockMinutes      int    `json:"auto_lock_minutes"`
	ClipboardClearSecs   int    `json:"clipboard_clear_secs"`
}

// DefaultConfig returns safe default preferences.
func DefaultConfig() AppConfig {
	return AppConfig{
		AutoLockMinutes:    5,
		ClipboardClearSecs: 30,
	}
}

func configFilePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "GoPassword", "config.json"), nil
}

// LoadConfig loads preferences from the user's config directory, returning defaults if missing.
func LoadConfig() AppConfig {
	cfg := DefaultConfig()
	p, err := configFilePath()
	if err != nil {
		return cfg
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal(b, &cfg)
	if cfg.AutoLockMinutes <= 0 {
		cfg.AutoLockMinutes = 5
	}
	if cfg.ClipboardClearSecs <= 0 {
		cfg.ClipboardClearSecs = 30
	}
	return cfg
}

// SaveConfig persists non-sensitive preferences to disk.
func SaveConfig(cfg AppConfig) error {
	p, err := configFilePath()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(p, b)
}
