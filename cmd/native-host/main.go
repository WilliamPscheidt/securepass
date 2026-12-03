package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"strings"

	"gopassword/internal/security"
	"gopassword/internal/vault"
)

const maxMessageSize = 1024 * 1024 // 1 MiB

type request struct {
	Action           string `json:"action"`
	VaultPath        string `json:"vault_path,omitempty"`
	Password         string `json:"password,omitempty"`
	Domain           string `json:"domain,omitempty"`
	ID               string `json:"id,omitempty"`
	Length           int    `json:"length,omitempty"`
	UseLower         bool   `json:"use_lower,omitempty"`
	UseUpper         bool   `json:"use_upper,omitempty"`
	UseDigits        bool   `json:"use_digits,omitempty"`
	UseSymbols       bool   `json:"use_symbols,omitempty"`
	ExcludeAmbiguous bool   `json:"exclude_ambiguous,omitempty"`
}

type entrySummary struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Username string `json:"username"`
	URL      string `json:"url"`
	Category string `json:"category"`
	Matched  bool   `json:"matched"`
}

type response struct {
	OK        bool           `json:"ok"`
	Error     string         `json:"error,omitempty"`
	Unlocked  bool           `json:"unlocked"`
	VaultPath string         `json:"vault_path,omitempty"`
	Entries   []entrySummary `json:"entries,omitempty"`
	Username  string         `json:"username,omitempty"`
	Password  string         `json:"password,omitempty"`
	Generated string         `json:"generated,omitempty"`
}

func main() {
	var session *vault.Session
	defer func() {
		if session != nil {
			session.Lock()
		}
	}()

	cfg := vault.LoadConfig()

	for {
		msgBytes, err := readNativeMessage(os.Stdin)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			_ = writeNativeMessage(os.Stdout, response{OK: false, Error: err.Error()})
			return
		}

		var req request
		if err := json.Unmarshal(msgBytes, &req); err != nil {
			security.ZeroBytes(msgBytes)
			_ = writeNativeMessage(os.Stdout, response{OK: false, Error: "mensagem JSON inválida"})
			continue
		}
		security.ZeroBytes(msgBytes)

		resp := handleRequest(&session, &cfg, req)
		_ = writeNativeMessage(os.Stdout, resp)
	}
}

func handleRequest(session **vault.Session, cfg *vault.AppConfig, req request) response {
	switch req.Action {
	case "status":
		unlocked := *session != nil && !(*session).IsLocked()
		vp := cfg.LastVaultPath
		if unlocked {
			vp = (*session).Path()
		}
		return response{OK: true, Unlocked: unlocked, VaultPath: vp}

	case "unlock":
		vp := strings.TrimSpace(req.VaultPath)
		if vp == "" {
			vp = cfg.LastVaultPath
		}
		if vp == "" {
			return response{OK: false, Error: "informe o caminho do arquivo .gpv"}
		}
		pw := []byte(req.Password)
		req.Password = ""
		defer security.ZeroBytes(pw)

		if *session != nil {
			(*session).Lock()
			*session = nil
		}

		sess, err := vault.OpenVault(vp, pw)
		if err != nil {
			return response{OK: false, Error: err.Error()}
		}
		*session = sess
		cfg.LastVaultPath = vp
		_ = vault.SaveConfig(*cfg)
		return response{OK: true, Unlocked: true, VaultPath: vp}

	case "lock":
		if *session != nil {
			(*session).Lock()
			*session = nil
		}
		return response{OK: true, Unlocked: false}

	case "list":
		if *session == nil || (*session).IsLocked() {
			return response{OK: false, Unlocked: false, Error: "cofre bloqueado"}
		}
		data, err := (*session).Data()
		if err != nil {
			return response{OK: false, Unlocked: false, Error: err.Error()}
		}
		domain := strings.ToLower(strings.TrimSpace(req.Domain))
		summaries := make([]entrySummary, 0, len(data.Entries))
		for _, e := range data.Entries {
			summaries = append(summaries, entrySummary{
				ID:       e.ID,
				Title:    e.Title,
				Username: e.Username,
				URL:      e.URL,
				Category: e.Category,
				Matched:  domainMatches(domain, e.URL),
			})
		}
		return response{
			OK:        true,
			Unlocked:  true,
			VaultPath: (*session).Path(),
			Entries:   summaries,
		}

	case "get_secret":
		if *session == nil || (*session).IsLocked() {
			return response{OK: false, Unlocked: false, Error: "cofre bloqueado"}
		}
		data, err := (*session).Data()
		if err != nil {
			return response{OK: false, Unlocked: false, Error: err.Error()}
		}
		for _, e := range data.Entries {
			if e.ID == req.ID {
				return response{
					OK:       true,
					Unlocked: true,
					Username: e.Username,
					Password: e.Password,
				}
			}
		}
		return response{OK: false, Unlocked: true, Error: "entrada não encontrada"}

	case "generate_password":
		opts := security.PasswordOptions{
			Length:           req.Length,
			UseLower:         req.UseLower,
			UseUpper:         req.UseUpper,
			UseDigits:        req.UseDigits,
			UseSymbols:       req.UseSymbols,
			ExcludeAmbiguous: req.ExcludeAmbiguous,
		}
		if opts.Length == 0 {
			opts = security.DefaultPasswordOptions()
		}
		pw, err := security.GeneratePassword(opts)
		if err != nil {
			return response{OK: false, Error: err.Error()}
		}
		return response{OK: true, Unlocked: *session != nil && !(*session).IsLocked(), Generated: pw}

	default:
		return response{OK: false, Error: "ação desconhecida"}
	}
}

func domainMatches(activeDomain, entryURL string) bool {
	if activeDomain == "" || entryURL == "" {
		return false
	}
	s := strings.TrimSpace(entryURL)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	return host == activeDomain || strings.HasSuffix(activeDomain, "."+host) || strings.HasSuffix(host, "."+activeDomain)
}

func readNativeMessage(r io.Reader) ([]byte, error) {
	var length uint32
	if err := binary.Read(r, binary.LittleEndian, &length); err != nil {
		return nil, err
	}
	if length == 0 || length > maxMessageSize {
		return nil, errors.New("tamanho de mensagem inválido")
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeNativeMessage(w io.Writer, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	defer security.ZeroBytes(b)

	if err := binary.Write(w, binary.LittleEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
