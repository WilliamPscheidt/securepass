package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"gopassword/internal/security"
	"gopassword/internal/vault"
)

// Controller manages the GoPassword desktop application state and UI.
type Controller struct {
	app    fyne.App
	window fyne.Window
	cfg    vault.AppConfig

	mu             sync.Mutex
	session        *vault.Session
	currentPath    string
	failedAttempts int
	lockedUntil    time.Time

	lastActivity      time.Time
	lastCopiedSecret  string
	clipboardExpireAt time.Time

	// Main vault UI state
	filteredEntries []vault.Entry
	folderItems     []string
	selectedID      string
	searchQuery     string
	categoryFilter  string
	folderFilter    string
	editingEntry    *vault.Entry // non-nil when creating/editing an entry

	folderList      *widget.List
	iconFolderBtn   *widget.Button
	renameFolderBtn *widget.Button
	delFolderBtn    *widget.Button
	entryList       *widget.List
	detailBox       *fyne.Container
	statusLabel     *widget.Label
	timerLabel      *widget.Label
	clipLabel       *widget.Label

	favicons   *faviconCache
	stopTicker chan struct{}
}

// NewController creates a new UI controller and initializes the main window.
func NewController(app fyne.App) *Controller {
	app.Settings().SetTheme(&GoPasswordTheme{})
	win := app.NewWindow("GoPassword — Cofre de Senhas Blindado")
	win.Resize(fyne.NewSize(1160, 700))
	win.CenterOnScreen()

	cfg := vault.LoadConfig()
	c := &Controller{
		app:            app,
		window:         win,
		cfg:            cfg,
		categoryFilter: "Todas",
		folderFilter:   "Todas",
		lastActivity:   time.Now(),
		favicons:       newFaviconCache(),
		stopTicker:     make(chan struct{}),
	}

	win.SetCloseIntercept(func() {
		c.clearClipboardIfSecret()
		c.lockSessionOnly()
		close(c.stopTicker)
		win.Close()
	})

	go c.runBackgroundTicker()

	if cfg.LastVaultPath != "" {
		if _, err := os.Stat(cfg.LastVaultPath); err == nil {
			c.currentPath = cfg.LastVaultPath
			c.showUnlockScreen("")
			return c
		}
	}
	c.showWelcomeScreen()
	return c
}

// Run displays the window and starts the Fyne event loop.
func (c *Controller) Run() {
	c.window.ShowAndRun()
}

func (c *Controller) touchActivity() {
	c.mu.Lock()
	c.lastActivity = time.Now()
	c.mu.Unlock()
}

func (c *Controller) lockSessionOnly() {
	c.mu.Lock()
	sess := c.session
	c.session = nil
	c.selectedID = ""
	c.editingEntry = nil
	c.filteredEntries = nil
	c.mu.Unlock()

	if sess != nil {
		sess.Lock()
	}
}

func (c *Controller) lockVault(reason string) {
	c.clearClipboardIfSecret()
	c.lockSessionOnly()
	c.showUnlockScreen(reason)
}

func (c *Controller) copySecret(secret string) {
	c.touchActivity()
	cb := c.window.Clipboard()
	cb.SetContent(secret)

	c.mu.Lock()
	c.lastCopiedSecret = secret
	c.clipboardExpireAt = time.Now().Add(time.Duration(c.cfg.ClipboardClearSecs) * time.Second)
	c.mu.Unlock()
}

func (c *Controller) clearClipboardIfSecret() {
	c.mu.Lock()
	secret := c.lastCopiedSecret
	c.lastCopiedSecret = ""
	c.clipboardExpireAt = time.Time{}
	c.mu.Unlock()

	if secret == "" {
		return
	}
	cb := c.window.Clipboard()
	if cb.Content() == secret {
		cb.SetContent("")
	}
}

func (c *Controller) runBackgroundTicker() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.stopTicker:
			return
		case <-ticker.C:
			c.mu.Lock()
			sess := c.session
			lastAct := c.lastActivity
			autoLockDur := time.Duration(c.cfg.AutoLockMinutes) * time.Minute
			clipExp := c.clipboardExpireAt
			hasSecret := c.lastCopiedSecret != ""
			c.mu.Unlock()

			now := time.Now()

			// Auto-clear clipboard if expired.
			if hasSecret && !clipExp.IsZero() && now.After(clipExp) {
				fyne.Do(func() {
					c.clearClipboardIfSecret()
					if c.clipLabel != nil {
						c.clipLabel.SetText("")
					}
				})
			} else if hasSecret && !clipExp.IsZero() {
				rem := int(time.Until(clipExp).Seconds())
				if rem < 0 {
					rem = 0
				}
				fyne.Do(func() {
					if c.clipLabel != nil {
						c.clipLabel.SetText(fmt.Sprintf("Área de transferência limpa em %ds", rem))
					}
				})
			} else {
				fyne.Do(func() {
					if c.clipLabel != nil && c.clipLabel.Text != "" {
						c.clipLabel.SetText("")
					}
				})
			}

			// Auto-lock vault on inactivity.
			if sess != nil && !sess.IsLocked() {
				elapsed := now.Sub(lastAct)
				if elapsed >= autoLockDur {
					fyne.Do(func() {
						c.lockVault("Cofre bloqueado automaticamente por inatividade.")
					})
				} else {
					rem := autoLockDur - elapsed
					mins := int(rem.Minutes())
					secs := int(rem.Seconds()) % 60
					fyne.Do(func() {
						if c.timerLabel != nil {
							c.timerLabel.SetText(fmt.Sprintf("Bloqueio automático: %02d:%02d", mins, secs))
						}
					})
				}
			}
		}
	}
}

// ============================================================================
// WELCOME SCREEN
// ============================================================================

func (c *Controller) showWelcomeScreen() {
	title := widget.NewLabelWithStyle("GoPassword", fyne.TextAlignCenter, fyne.TextStyle{Bold: true})
	subtitle := widget.NewLabelWithStyle(
		"Cofre de Senhas Desktop • Argon2id + XChaCha20-Poly1305 • Escrita Atômica",
		fyne.TextAlignCenter,
		fyne.TextStyle{Italic: true},
	)

	createBtn := widget.NewButtonWithIcon("Criar Novo Cofre (.gpv)", theme.DocumentCreateIcon(), func() {
		fd := dialog.NewFileSave(func(uc fyne.URIWriteCloser, err error) {
			if err != nil {
				dialog.ShowError(err, c.window)
				return
			}
			if uc == nil {
				return
			}
			path := uc.URI().Path()
			_ = uc.Close()
			_ = os.Remove(path) // FileSave creates an empty placeholder; CreateVault will create it atomically.
			if !strings.HasSuffix(strings.ToLower(path), ".gpv") {
				path += ".gpv"
			}
			c.showCreateVaultDialog(path)
		}, c.window)
		fd.SetFileName("meu_cofre.gpv")
		fd.SetFilter(storage.NewExtensionFileFilter([]string{".gpv"}))
		fd.Show()
	})
	createBtn.Importance = widget.HighImportance

	openBtn := widget.NewButtonWithIcon("Abrir Cofre Existente (.gpv)", theme.FolderOpenIcon(), func() {
		fd := dialog.NewFileOpen(func(rc fyne.URIReadCloser, err error) {
			if err != nil {
				dialog.ShowError(err, c.window)
				return
			}
			if rc == nil {
				return
			}
			path := rc.URI().Path()
			_ = rc.Close()
			c.currentPath = path
			c.cfg.LastVaultPath = path
			_ = vault.SaveConfig(c.cfg)
			c.showUnlockScreen("")
		}, c.window)
		fd.SetFilter(storage.NewExtensionFileFilter([]string{".gpv"}))
		fd.Show()
	})

	buttons := container.NewVBox(createBtn, openBtn)
	if c.cfg.LastVaultPath != "" {
		if _, err := os.Stat(c.cfg.LastVaultPath); err == nil {
			lastBtn := widget.NewButtonWithIcon(
				"Abrir último cofre: "+filepath.Base(c.cfg.LastVaultPath),
				theme.HistoryIcon(),
				func() {
					c.currentPath = c.cfg.LastVaultPath
					c.showUnlockScreen("")
				},
			)
			buttons.Add(lastBtn)
		}
	}

	infoCard := widget.NewCard(
		"Arquitetura de Segurança",
		"Zero exposição em disco ou rede",
		widget.NewLabel(
			"• Derivação de chave: Argon2id (64 MiB, 4 iterações, 4 threads, salt aleatório de 256 bits)\n"+
				"• Criptografia autenticada: XChaCha20-Poly1305 com nonce de 192 bits e cabeçalho autenticado (AAD)\n"+
				"• Proteção de memória: chaves e segredos zerados ao bloquear ou fechar\n"+
				"• Proteção contra força bruta e limpeza automática da área de transferência",
		),
	)

	content := container.NewCenter(
		container.NewVBox(
			title,
			subtitle,
			widget.NewSeparator(),
			buttons,
			infoCard,
		),
	)
	c.window.SetContent(container.NewPadded(content))
}

func (c *Controller) showCreateVaultDialog(path string) {
	pwEntry := widget.NewPasswordEntry()
	pwEntry.SetPlaceHolder("Mínimo 12 caracteres (letras, números e símbolos)")
	confirmEntry := widget.NewPasswordEntry()
	confirmEntry.SetPlaceHolder("Repita a senha mestra")

	strengthLabel := widget.NewLabel("Força: Vazia")
	pwEntry.OnChanged = func(s string) {
		st := security.EvaluatePasswordStrength(s)
		suffix := ""
		if s != "" && security.CheckMasterPasswordWarning([]byte(s)) != "" {
			suffix = " — ⚠ Insegura"
		}
		strengthLabel.SetText(fmt.Sprintf("Força: %s (%.1f bits de entropia)%s", st.Label, st.EntropyBits, suffix))
	}

	form := container.NewVBox(
		widget.NewLabel("Arquivo: "+path),
		widget.NewLabel("Senha Mestra:"),
		pwEntry,
		strengthLabel,
		widget.NewLabel("Confirmar Senha Mestra:"),
		confirmEntry,
	)

	d := dialog.NewCustomConfirm("Criar Novo Cofre", "Criar e Criptografar", "Cancelar", form, func(ok bool) {
		if !ok {
			return
		}
		if pwEntry.Text != confirmEntry.Text {
			dialog.ShowError(fmt.Errorf("as senhas não coincidem"), c.window)
			return
		}
		pwBytes := []byte(pwEntry.Text)
		pwEntry.SetText("")
		confirmEntry.SetText("")

		if err := security.ValidateMasterPassword(pwBytes); err != nil {
			security.ZeroBytes(pwBytes)
			dialog.ShowError(err, c.window)
			return
		}

		startCreate := func() {
			progress := dialog.NewCustomWithoutButtons("Criptografando...", widget.NewLabel("Derivando chave Argon2id e criando cofre..."), c.window)
			progress.Show()

			go func() {
				sess, err := vault.CreateVault(path, pwBytes)
				security.ZeroBytes(pwBytes)
				fyne.Do(func() {
					progress.Hide()
					if err != nil {
						dialog.ShowError(err, c.window)
						return
					}
					c.mu.Lock()
					c.session = sess
					c.currentPath = path
					c.failedAttempts = 0
					c.lastActivity = time.Now()
					c.mu.Unlock()

					c.cfg.LastVaultPath = path
					_ = vault.SaveConfig(c.cfg)
					c.showVaultScreen()
				})
			}()
		}

		if warn := security.CheckMasterPasswordWarning(pwBytes); warn != "" {
			dialog.ShowConfirm("Aviso de Senha Insegura", warn+"\n\nDeseja criar o cofre mesmo assim?", func(proceed bool) {
				if !proceed {
					security.ZeroBytes(pwBytes)
					return
				}
				startCreate()
			}, c.window)
			return
		}

		startCreate()
	}, c.window)
	d.Resize(fyne.NewSize(480, 320))
	d.Show()
}

// ============================================================================
// UNLOCK SCREEN
// ============================================================================

func (c *Controller) showUnlockScreen(notice string) {
	title := widget.NewLabelWithStyle("Desbloquear Cofre", fyne.TextAlignCenter, fyne.TextStyle{Bold: true})
	pathLabel := widget.NewLabelWithStyle(c.currentPath, fyne.TextAlignCenter, fyne.TextStyle{Monospace: true})

	statusLbl := widget.NewLabel(notice)
	statusLbl.Alignment = fyne.TextAlignCenter

	pwEntry := widget.NewPasswordEntry()
	pwEntry.SetPlaceHolder("Digite sua senha mestra")

	var unlockBtn *widget.Button
	attemptUnlock := func() {
		c.mu.Lock()
		waitUntil := c.lockedUntil
		c.mu.Unlock()

		if time.Now().Before(waitUntil) {
			rem := int(time.Until(waitUntil).Seconds()) + 1
			statusLbl.SetText(fmt.Sprintf("Aguarde %ds antes de tentar novamente.", rem))
			return
		}
		if pwEntry.Text == "" {
			statusLbl.SetText("Informe a senha mestra.")
			return
		}

		pwBytes := []byte(pwEntry.Text)
		pwEntry.SetText("")
		unlockBtn.Disable()
		statusLbl.SetText("Verificando senha e derivando chave (Argon2id)...")

		go func(p string) {
			sess, err := vault.OpenVault(p, pwBytes)
			security.ZeroBytes(pwBytes)

			fyne.Do(func() {
				unlockBtn.Enable()
				if err != nil {
					c.mu.Lock()
					c.failedAttempts++
					delaySec := 1 << (c.failedAttempts - 1)
					if delaySec > 30 {
						delaySec = 30
					}
					c.lockedUntil = time.Now().Add(time.Duration(delaySec) * time.Second)
					c.mu.Unlock()

					statusLbl.SetText(fmt.Sprintf("Falha ao desbloquear: %v (aguarde %ds)", err, delaySec))
					return
				}

				c.mu.Lock()
				c.session = sess
				c.failedAttempts = 0
				c.lockedUntil = time.Time{}
				c.lastActivity = time.Now()
				c.mu.Unlock()

				c.showVaultScreen()
			})
		}(c.currentPath)
	}

	unlockBtn = widget.NewButtonWithIcon("Desbloquear", theme.ConfirmIcon(), attemptUnlock)
	unlockBtn.Importance = widget.HighImportance
	pwEntry.OnSubmitted = func(_ string) {
		attemptUnlock()
	}

	switchBtn := widget.NewButtonWithIcon("Trocar / Criar Cofre", theme.FolderOpenIcon(), func() {
		c.showWelcomeScreen()
	})

	box := container.NewVBox(
		title,
		pathLabel,
		widget.NewSeparator(),
		pwEntry,
		unlockBtn,
		switchBtn,
		statusLbl,
	)

	c.window.SetContent(container.NewCenter(container.NewGridWrap(fyne.NewSize(460, 280), box)))
	c.window.Canvas().Focus(pwEntry)
}

// ============================================================================
// MAIN VAULT SCREEN
// ============================================================================

func (c *Controller) showVaultScreen() {
	c.touchActivity()

	searchEntry := widget.NewEntry()
	searchEntry.SetPlaceHolder("Buscar por título, usuário, URL ou notas...")
	searchEntry.Text = c.searchQuery
	searchEntry.OnChanged = func(s string) {
		c.touchActivity()
		c.searchQuery = s
		c.refreshEntries()
	}

	cats := append([]string{"Todas"}, vault.DefaultCategories...)
	catSelect := widget.NewSelect(cats, func(val string) {
		c.touchActivity()
		c.categoryFilter = val
		c.refreshEntries()
	})
	catSelect.SetSelected(c.categoryFilter)

	newBtn := widget.NewButtonWithIcon("Nova Entrada", theme.ContentAddIcon(), func() {
		c.touchActivity()
		defaultFolder := ""
		if c.folderFilter != "" && c.folderFilter != "Todas" {
			defaultFolder = c.folderFilter
		}
		c.editingEntry = &vault.Entry{Category: "Login", Folder: defaultFolder}
		c.refreshDetailPanel()
	})
	newBtn.Importance = widget.HighImportance

	genBtn := widget.NewButtonWithIcon("Gerador", theme.ViewRefreshIcon(), func() {
		c.touchActivity()
		c.showPasswordGeneratorDialog(nil)
	})

	chgPwBtn := widget.NewButtonWithIcon("Senha Mestra", theme.SettingsIcon(), func() {
		c.touchActivity()
		c.showChangeMasterPasswordDialog()
	})

	cfgBtn := widget.NewButtonWithIcon("Tempo", theme.HistoryIcon(), func() {
		c.touchActivity()
		c.showSettingsDialog()
	})

	lockBtn := widget.NewButtonWithIcon("Bloquear", theme.LogoutIcon(), func() {
		c.lockVault("Cofre bloqueado manualmente.")
	})
	lockBtn.Importance = widget.DangerImportance

	toolbar := container.NewBorder(
		nil, nil,
		container.NewHBox(newBtn, genBtn),
		container.NewHBox(catSelect, chgPwBtn, cfgBtn, lockBtn),
		searchEntry,
	)

	// Left Sidebar: Folders
	newFolderBtn := widget.NewButtonWithIcon("", theme.FolderNewIcon(), func() {
		c.touchActivity()
		c.showCreateFolderDialog(nil)
	})
	folderHeader := container.NewBorder(
		nil, nil,
		widget.NewLabelWithStyle("PASTAS", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		newFolderBtn,
	)

	c.folderList = widget.NewList(
		func() int {
			return len(c.folderItems)
		},
		func() fyne.CanvasObject {
			icon := widget.NewIcon(theme.FolderIcon())
			name := widget.NewLabel("Pasta")
			count := widget.NewLabelWithStyle("0", fyne.TextAlignTrailing, fyne.TextStyle{Monospace: true})
			return container.NewBorder(nil, nil, icon, count, name)
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id < 0 || id >= len(c.folderItems) {
				return
			}
			fName := c.folderItems[id]
			border := obj.(*fyne.Container)
			nameLbl := border.Objects[0].(*widget.Label)
			iconWidget := border.Objects[1].(*widget.Icon)
			countLbl := border.Objects[2].(*widget.Label)

			nameLbl.SetText(fName)

			cnt := 0
			customIcon := ""
			c.mu.Lock()
			sess := c.session
			c.mu.Unlock()
			if sess != nil {
				if data, err := sess.Data(); err == nil {
					cnt = data.FolderCount(fName)
					customIcon = data.GetFolderIcon(fName)
				}
			}

			if fName == "Todas" {
				iconWidget.SetResource(theme.HomeIcon())
			} else {
				iconWidget.SetResource(getFolderIconResource(customIcon))
			}
			countLbl.SetText(strconv.Itoa(cnt))
		},
	)
	c.folderList.OnSelected = func(id widget.ListItemID) {
		c.touchActivity()
		if id >= 0 && id < len(c.folderItems) {
			c.folderFilter = c.folderItems[id]
			c.updateFolderActionButtons()
			c.refreshEntries()
		}
	}

	c.iconFolderBtn = widget.NewButtonWithIcon("Ícone", theme.ColorPaletteIcon(), func() {
		c.touchActivity()
		if c.folderFilter == "" || c.folderFilter == "Todas" {
			return
		}
		target := c.folderFilter
		currentIcon := ""
		c.mu.Lock()
		sess := c.session
		c.mu.Unlock()
		if sess != nil {
			if data, err := sess.Data(); err == nil {
				currentIcon = data.GetFolderIcon(target)
			}
		}
		c.showFolderIconPickerDialog(currentIcon, func(iconName string) {
			c.mu.Lock()
			sess := c.session
			c.mu.Unlock()
			if sess == nil {
				return
			}
			data, err := sess.Data()
			if err != nil {
				return
			}
			data.SetFolderIcon(target, iconName)
			if err := sess.Save(); err != nil {
				dialog.ShowError(err, c.window)
				return
			}
			c.refreshFolders()
		})
	})

	c.renameFolderBtn = widget.NewButtonWithIcon("", theme.DocumentCreateIcon(), func() {
		c.touchActivity()
		if c.folderFilter != "" && c.folderFilter != "Todas" {
			c.showRenameFolderDialog(c.folderFilter)
		}
	})
	c.delFolderBtn = widget.NewButtonWithIcon("", theme.DeleteIcon(), func() {
		c.touchActivity()
		if c.folderFilter == "" || c.folderFilter == "Todas" {
			return
		}
		target := c.folderFilter
		dialog.ShowConfirm(
			"Excluir Pasta",
			fmt.Sprintf("Excluir a pasta '%s'?\nAs senhas dentro dela não serão apagadas e continuarão visíveis em 'Todas'.", target),
			func(ok bool) {
				if !ok {
					return
				}
				c.mu.Lock()
				sess := c.session
				c.mu.Unlock()
				if sess == nil {
					return
				}
				data, err := sess.Data()
				if err != nil {
					return
				}
				data.DeleteFolder(target)
				if err := sess.Save(); err != nil {
					dialog.ShowError(err, c.window)
					return
				}
				c.folderFilter = "Todas"
				c.refreshFolders()
				c.refreshEntries()
				c.refreshDetailPanel()
			},
			c.window,
		)
	})
	c.updateFolderActionButtons()

	folderSidebar := container.NewBorder(
		container.NewVBox(folderHeader, widget.NewSeparator()),
		container.NewHBox(c.iconFolderBtn, layout.NewSpacer(), c.renameFolderBtn, c.delFolderBtn),
		nil, nil,
		c.folderList,
	)

	// Middle Column: Entry List
	c.entryList = widget.NewList(
		func() int {
			return len(c.filteredEntries)
		},
		func() fyne.CanvasObject {
			icon := newSiteIconWidget(nil, 28)
			title := widget.NewLabelWithStyle("Título", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
			sub := widget.NewLabel("usuário • categoria")
			return container.NewBorder(nil, nil, container.NewCenter(icon), nil, container.NewVBox(title, sub))
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			if id < 0 || id >= len(c.filteredEntries) {
				return
			}
			e := c.filteredEntries[id]
			border := obj.(*fyne.Container)
			textBox := border.Objects[0].(*fyne.Container)
			textBox.Objects[0].(*widget.Label).SetText(e.Title)
			metaParts := []string{}
			if e.Username != "" {
				metaParts = append(metaParts, e.Username)
			}
			if e.Folder != "" {
				metaParts = append(metaParts, "📁 "+e.Folder)
			} else {
				metaParts = append(metaParts, e.Category)
			}
			textBox.Objects[1].(*widget.Label).SetText(strings.Join(metaParts, " • "))

			iconCenter := border.Objects[1].(*fyne.Container)
			img := iconCenter.Objects[0].(*canvas.Image)
			res := c.favicons.getOrFetch(e.URL, func() {
				if c.entryList != nil {
					c.entryList.Refresh()
				}
			})
			if res == nil {
				res = theme.ComputerIcon()
			}
			if img.Resource != res {
				img.Resource = res
				img.Refresh()
			}
		},
	)
	c.entryList.OnSelected = func(id widget.ListItemID) {
		c.touchActivity()
		if id >= 0 && id < len(c.filteredEntries) {
			c.selectedID = c.filteredEntries[id].ID
			c.editingEntry = nil
			c.refreshDetailPanel()
		}
	}

	c.detailBox = container.NewVBox()
	detailScroll := container.NewVScroll(c.detailBox)

	rightSplit := container.NewHSplit(c.entryList, container.NewPadded(detailScroll))
	rightSplit.Offset = 0.35

	mainSplit := container.NewHSplit(folderSidebar, rightSplit)
	mainSplit.Offset = 0.20

	c.statusLabel = widget.NewLabel("")
	c.timerLabel = widget.NewLabel("")
	c.clipLabel = widget.NewLabel("")

	statusBar := container.NewHBox(
		c.statusLabel,
		layout.NewSpacer(),
		c.clipLabel,
		widget.NewSeparator(),
		c.timerLabel,
	)

	root := container.NewBorder(
		container.NewPadded(toolbar),
		container.NewPadded(statusBar),
		nil, nil,
		mainSplit,
	)

	c.window.SetContent(root)
	c.refreshFolders()
	c.refreshEntries()
	c.refreshDetailPanel()
}

func (c *Controller) updateFolderActionButtons() {
	isCustom := c.folderFilter != "" && c.folderFilter != "Todas"
	if c.iconFolderBtn != nil {
		if isCustom {
			c.iconFolderBtn.Enable()
		} else {
			c.iconFolderBtn.Disable()
		}
	}
	if c.renameFolderBtn != nil {
		if isCustom {
			c.renameFolderBtn.Enable()
		} else {
			c.renameFolderBtn.Disable()
		}
	}
	if c.delFolderBtn != nil {
		if isCustom {
			c.delFolderBtn.Enable()
		} else {
			c.delFolderBtn.Disable()
		}
	}
}

func (c *Controller) refreshFolders() {
	c.mu.Lock()
	sess := c.session
	c.mu.Unlock()
	if sess == nil {
		return
	}
	data, err := sess.Data()
	if err != nil {
		return
	}

	items := []string{"Todas"}
	items = append(items, data.Folders...)
	c.folderItems = items

	if c.folderList != nil {
		c.folderList.Refresh()
		for i, item := range c.folderItems {
			if item == c.folderFilter {
				c.folderList.Select(i)
				break
			}
		}
	}
	c.updateFolderActionButtons()
}

func (c *Controller) refreshEntries() {
	c.mu.Lock()
	sess := c.session
	c.mu.Unlock()
	if sess == nil {
		return
	}
	data, err := sess.Data()
	if err != nil {
		return
	}

	c.filteredEntries = data.FilterEntries(c.searchQuery, c.categoryFilter, c.folderFilter)
	if c.entryList != nil {
		c.entryList.Refresh()
	}
	if c.folderList != nil {
		c.folderList.Refresh()
	}
	if c.statusLabel != nil {
		c.statusLabel.SetText(fmt.Sprintf("%s • %d entrada(s) • %d pasta(s)", filepath.Base(c.currentPath), len(data.Entries), len(data.Folders)))
	}
}

func (c *Controller) findSelectedEntry() *vault.Entry {
	if c.selectedID == "" {
		return nil
	}
	c.mu.Lock()
	sess := c.session
	c.mu.Unlock()
	if sess == nil {
		return nil
	}
	data, err := sess.Data()
	if err != nil {
		return nil
	}
	for i := range data.Entries {
		if data.Entries[i].ID == c.selectedID {
			e := data.Entries[i]
			return &e
		}
	}
	return nil
}

func (c *Controller) refreshDetailPanel() {
	if c.detailBox == nil {
		return
	}
	c.detailBox.Objects = nil

	if c.editingEntry != nil {
		c.renderEditor(c.editingEntry)
		c.detailBox.Refresh()
		return
	}

	entry := c.findSelectedEntry()
	if entry == nil {
		c.detailBox.Add(container.NewCenter(
			widget.NewLabel("Selecione uma entrada à esquerda ou clique em 'Nova Entrada'."),
		))
		c.detailBox.Refresh()
		return
	}

	titleLbl := widget.NewLabelWithStyle(entry.Title, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	catLbl := widget.NewLabel("Categoria: " + entry.Category)

	userVal := widget.NewEntry()
	userVal.SetText(entry.Username)
	userVal.Disable()
	copyUserBtn := widget.NewButtonWithIcon("Copiar", theme.ContentCopyIcon(), func() {
		c.touchActivity()
		c.window.Clipboard().SetContent(entry.Username)
	})

	pwMasked := true
	pwVal := widget.NewEntry()
	pwVal.SetText(strings.Repeat("•", 14))
	pwVal.Disable()

	togglePwBtn := widget.NewButtonWithIcon("Mostrar", theme.VisibilityIcon(), nil)
	togglePwBtn.OnTapped = func() {
		c.touchActivity()
		pwMasked = !pwMasked
		if pwMasked {
			pwVal.SetText(strings.Repeat("•", 14))
			togglePwBtn.SetText("Mostrar")
		} else {
			pwVal.SetText(entry.Password)
			togglePwBtn.SetText("Ocultar")
		}
	}

	copyPwBtn := widget.NewButtonWithIcon("Copiar Senha", theme.ContentCopyIcon(), func() {
		c.copySecret(entry.Password)
	})
	copyPwBtn.Importance = widget.HighImportance

	urlVal := widget.NewEntry()
	urlVal.SetText(entry.URL)
	urlVal.Disable()

	notesVal := widget.NewMultiLineEntry()
	notesVal.SetText(entry.Notes)
	notesVal.SetMinRowsVisible(4)
	notesVal.Disable()

	metaLbl := widget.NewLabel(fmt.Sprintf(
		"Criado: %s   |   Atualizado: %s",
		entry.CreatedAt.Local().Format("02/01/2006 15:04"),
		entry.UpdatedAt.Local().Format("02/01/2006 15:04"),
	))

	editBtn := widget.NewButtonWithIcon("Editar", theme.DocumentCreateIcon(), func() {
		c.touchActivity()
		copyEntry := *entry
		c.editingEntry = &copyEntry
		c.refreshDetailPanel()
	})

	deleteBtn := widget.NewButtonWithIcon("Excluir", theme.DeleteIcon(), func() {
		c.touchActivity()
		dialog.ShowConfirm(
			"Excluir Entrada",
			fmt.Sprintf("Tem certeza que deseja excluir '%s'? Esta ação não pode ser desfeita.", entry.Title),
			func(ok bool) {
				if !ok {
					return
				}
				c.mu.Lock()
				sess := c.session
				c.mu.Unlock()
				if sess == nil {
					return
				}
				data, err := sess.Data()
				if err != nil {
					return
				}
				data.DeleteEntry(entry.ID)
				if err := sess.Save(); err != nil {
					dialog.ShowError(err, c.window)
					return
				}
				c.selectedID = ""
				c.refreshEntries()
				c.refreshDetailPanel()
			},
			c.window,
		)
	})
	deleteBtn.Importance = widget.DangerImportance

	siteRes := c.favicons.getOrFetch(entry.URL, func() {
		if c.selectedID == entry.ID && c.editingEntry == nil {
			c.refreshDetailPanel()
		}
	})
	siteIcon := newSiteIconWidget(siteRes, 36)
	headerLeft := container.NewHBox(container.NewCenter(siteIcon), titleLbl)

	_ = catLbl
	metaSubtitle := "Categoria: " + entry.Category
	if entry.Folder != "" {
		metaSubtitle += "   |   Pasta: " + entry.Folder
	}
	c.detailBox.Add(container.NewBorder(nil, nil, headerLeft, container.NewHBox(editBtn, deleteBtn)))
	c.detailBox.Add(widget.NewLabel(metaSubtitle))
	c.detailBox.Add(widget.NewSeparator())
	c.detailBox.Add(widget.NewLabel("Usuário / E-mail"))
	c.detailBox.Add(container.NewBorder(nil, nil, nil, copyUserBtn, userVal))
	c.detailBox.Add(widget.NewLabel("Senha"))
	c.detailBox.Add(container.NewBorder(nil, nil, nil, container.NewHBox(togglePwBtn, copyPwBtn), pwVal))
	c.detailBox.Add(widget.NewLabel("URL / Site"))
	c.detailBox.Add(urlVal)
	c.detailBox.Add(widget.NewLabel("Notas Seguras"))
	c.detailBox.Add(notesVal)
	c.detailBox.Add(widget.NewSeparator())
	c.detailBox.Add(metaLbl)

	c.detailBox.Refresh()
}

func (c *Controller) renderEditor(entry *vault.Entry) {
	heading := "Nova Entrada"
	if entry.ID != "" {
		heading = "Editar Entrada"
	}

	titleEntry := widget.NewEntry()
	titleEntry.SetPlaceHolder("Ex: Banco, GitHub, Servidor Produção")
	titleEntry.SetText(entry.Title)

	catSelect := widget.NewSelect(vault.DefaultCategories, nil)
	if entry.Category != "" {
		catSelect.SetSelected(entry.Category)
	} else {
		catSelect.SetSelected("Login")
	}

	folderOptions := []string{"Nenhuma"}
	c.mu.Lock()
	sess := c.session
	c.mu.Unlock()
	if sess != nil {
		if data, err := sess.Data(); err == nil {
			folderOptions = append(folderOptions, data.Folders...)
		}
	}
	folderSelect := widget.NewSelect(folderOptions, nil)
	if entry.Folder != "" {
		folderSelect.SetSelected(entry.Folder)
	} else {
		folderSelect.SetSelected("Nenhuma")
	}
	addFolderInlineBtn := widget.NewButtonWithIcon("", theme.FolderNewIcon(), func() {
		c.touchActivity()
		c.showCreateFolderDialog(func(newFolder string) {
			folderOptions = append(folderOptions, newFolder)
			folderSelect.Options = folderOptions
			folderSelect.SetSelected(newFolder)
			folderSelect.Refresh()
		})
	})

	userEntry := widget.NewEntry()
	userEntry.SetPlaceHolder("usuario@exemplo.com")
	userEntry.SetText(entry.Username)

	pwEntry := widget.NewPasswordEntry()
	pwEntry.SetPlaceHolder("Senha da conta")
	pwEntry.SetText(entry.Password)

	strengthLbl := widget.NewLabel("")
	updateStrength := func(s string) {
		st := security.EvaluatePasswordStrength(s)
		strengthLbl.SetText(fmt.Sprintf("Força: %s (%.1f bits)", st.Label, st.EntropyBits))
	}
	updateStrength(entry.Password)
	pwEntry.OnChanged = func(s string) {
		c.touchActivity()
		updateStrength(s)
	}

	genInlineBtn := widget.NewButtonWithIcon("Gerar", theme.ViewRefreshIcon(), func() {
		c.touchActivity()
		c.showPasswordGeneratorDialog(func(generated string) {
			pwEntry.SetText(generated)
			updateStrength(generated)
		})
	})

	urlEntry := widget.NewEntry()
	urlEntry.SetPlaceHolder("https://...")
	urlEntry.SetText(entry.URL)

	notesEntry := widget.NewMultiLineEntry()
	notesEntry.SetPlaceHolder("Códigos de recuperação, perguntas de segurança, observações...")
	notesEntry.SetMinRowsVisible(4)
	notesEntry.SetText(entry.Notes)

	saveBtn := widget.NewButtonWithIcon("Salvar no Cofre", theme.DocumentSaveIcon(), func() {
		c.touchActivity()
		if strings.TrimSpace(titleEntry.Text) == "" {
			dialog.ShowError(fmt.Errorf("o título é obrigatório"), c.window)
			return
		}
		c.mu.Lock()
		sess := c.session
		c.mu.Unlock()
		if sess == nil {
			return
		}
		data, err := sess.Data()
		if err != nil {
			dialog.ShowError(err, c.window)
			return
		}

		chosenFolder := folderSelect.Selected
		if chosenFolder == "Nenhuma" {
			chosenFolder = ""
		}

		updated := vault.Entry{
			ID:       entry.ID,
			Title:    strings.TrimSpace(titleEntry.Text),
			Username: strings.TrimSpace(userEntry.Text),
			Password: pwEntry.Text,
			URL:      strings.TrimSpace(urlEntry.Text),
			Category: catSelect.Selected,
			Folder:   chosenFolder,
			Notes:    notesEntry.Text,
		}
		if err := data.UpsertEntry(updated); err != nil {
			dialog.ShowError(err, c.window)
			return
		}
		if err := sess.Save(); err != nil {
			dialog.ShowError(err, c.window)
			return
		}

		if updated.ID == "" && len(data.Entries) > 0 {
			updated.ID = data.Entries[len(data.Entries)-1].ID
		}
		c.selectedID = updated.ID
		c.editingEntry = nil
		c.refreshFolders()
		c.refreshEntries()
		c.refreshDetailPanel()
	})
	saveBtn.Importance = widget.HighImportance

	cancelBtn := widget.NewButtonWithIcon("Cancelar", theme.CancelIcon(), func() {
		c.touchActivity()
		c.editingEntry = nil
		c.refreshDetailPanel()
	})

	c.detailBox.Add(widget.NewLabelWithStyle(heading, fyne.TextAlignLeading, fyne.TextStyle{Bold: true}))
	c.detailBox.Add(widget.NewSeparator())
	c.detailBox.Add(widget.NewLabel("Título *"))
	c.detailBox.Add(titleEntry)
	c.detailBox.Add(container.NewGridWithColumns(2,
		container.NewVBox(widget.NewLabel("Categoria"), catSelect),
		container.NewVBox(widget.NewLabel("Pasta"), container.NewBorder(nil, nil, nil, addFolderInlineBtn, folderSelect)),
	))
	c.detailBox.Add(widget.NewLabel("Usuário / E-mail"))
	c.detailBox.Add(userEntry)
	c.detailBox.Add(widget.NewLabel("Senha"))
	c.detailBox.Add(container.NewBorder(nil, nil, nil, genInlineBtn, pwEntry))
	c.detailBox.Add(strengthLbl)
	c.detailBox.Add(widget.NewLabel("URL / Site"))
	c.detailBox.Add(urlEntry)
	c.detailBox.Add(widget.NewLabel("Notas Seguras"))
	c.detailBox.Add(notesEntry)
	c.detailBox.Add(container.NewHBox(saveBtn, cancelBtn))
}

func (c *Controller) showCreateFolderDialog(onCreated func(string)) {
	nameEntry := widget.NewEntry()
	nameEntry.SetPlaceHolder("Ex: Trabalho, Bancos, Pessoal")
	selectedIcon := "folder"
	iconPreview := widget.NewIcon(getFolderIconResource(selectedIcon))
	iconNameLbl := widget.NewLabel(selectedIcon)

	pickIconBtn := widget.NewButtonWithIcon("Escolher Ícone Font Awesome...", theme.ColorPaletteIcon(), func() {
		c.showFolderIconPickerDialog(selectedIcon, func(chosen string) {
			selectedIcon = chosen
			iconPreview.SetResource(getFolderIconResource(chosen))
			iconNameLbl.SetText(chosen)
		})
	})

	d := dialog.NewCustomConfirm("Nova Pasta", "Criar", "Cancelar", container.NewVBox(
		widget.NewLabel("Nome da Pasta:"),
		nameEntry,
		widget.NewLabel("Ícone da Pasta:"),
		container.NewHBox(iconPreview, iconNameLbl, layout.NewSpacer(), pickIconBtn),
	), func(ok bool) {
		if !ok {
			return
		}
		name := strings.TrimSpace(nameEntry.Text)
		if name == "" {
			return
		}
		c.mu.Lock()
		sess := c.session
		c.mu.Unlock()
		if sess == nil {
			return
		}
		data, err := sess.Data()
		if err != nil {
			return
		}
		if !data.EnsureFolder(name) {
			dialog.ShowError(fmt.Errorf("nome de pasta inválido ou já existente"), c.window)
			return
		}
		data.SetFolderIcon(name, selectedIcon)
		if err := sess.Save(); err != nil {
			dialog.ShowError(err, c.window)
			return
		}
		c.refreshFolders()
		c.refreshEntries()
		if onCreated != nil {
			onCreated(name)
		}
	}, c.window)
	d.Resize(fyne.NewSize(420, 230))
	d.Show()
}

func (c *Controller) showFolderIconPickerDialog(currentIcon string, onPicked func(string)) {
	searchEntry := widget.NewEntry()
	searchEntry.SetPlaceHolder("Buscar ícone Font Awesome (ex: lock, bank, code, cloud)...")

	grid := container.NewGridWithColumns(6)
	var d dialog.Dialog

	populate := func(query string) {
		grid.Objects = nil
		q := strings.ToLower(strings.TrimSpace(query))
		for _, item := range faIconsList {
			if q != "" && !strings.Contains(item.Name, q) {
				continue
			}
			iconItem := item
			btn := widget.NewButtonWithIcon("", iconItem.Resource, func() {
				if d != nil {
					d.Hide()
				}
				if onPicked != nil {
					onPicked(iconItem.Name)
				}
			})
			if iconItem.Name == currentIcon {
				btn.Importance = widget.HighImportance
			}
			grid.Add(container.NewVBox(
				btn,
				widget.NewLabelWithStyle(iconItem.Name, fyne.TextAlignCenter, fyne.TextStyle{}),
			))
		}
		grid.Refresh()
	}

	populate("")
	searchEntry.OnChanged = populate

	scroll := container.NewVScroll(grid)
	scroll.SetMinSize(fyne.NewSize(520, 320))

	body := container.NewBorder(
		container.NewVBox(searchEntry, widget.NewSeparator()),
		nil, nil, nil,
		scroll,
	)

	d = dialog.NewCustom("Selecionar Ícone (Font Awesome)", "Fechar", body, c.window)
	d.Resize(fyne.NewSize(560, 430))
	d.Show()
}

func (c *Controller) showRenameFolderDialog(oldName string) {
	nameEntry := widget.NewEntry()
	nameEntry.SetText(oldName)
	d := dialog.NewCustomConfirm("Renomear Pasta", "Salvar", "Cancelar", container.NewVBox(
		widget.NewLabel("Novo nome da pasta:"),
		nameEntry,
	), func(ok bool) {
		if !ok {
			return
		}
		newName := strings.TrimSpace(nameEntry.Text)
		c.mu.Lock()
		sess := c.session
		c.mu.Unlock()
		if sess == nil {
			return
		}
		data, err := sess.Data()
		if err != nil {
			return
		}
		if !data.RenameFolder(oldName, newName) {
			dialog.ShowError(fmt.Errorf("nome inválido ou pasta já existe"), c.window)
			return
		}
		if err := sess.Save(); err != nil {
			dialog.ShowError(err, c.window)
			return
		}
		c.folderFilter = newName
		c.refreshFolders()
		c.refreshEntries()
		c.refreshDetailPanel()
	}, c.window)
	d.Resize(fyne.NewSize(380, 170))
	d.Show()
}

// ============================================================================
// DIALOGS: PASSWORD GENERATOR, CHANGE MASTER PASSWORD, SETTINGS
// ============================================================================

func (c *Controller) showPasswordGeneratorDialog(onUse func(string)) {
	opts := security.DefaultPasswordOptions()

	preview := widget.NewEntry()
	strengthLbl := widget.NewLabel("")

	regenerate := func() {
		pw, err := security.GeneratePassword(opts)
		if err != nil {
			preview.SetText("")
			strengthLbl.SetText("Erro: " + err.Error())
			return
		}
		preview.SetText(pw)
		st := security.EvaluatePasswordStrength(pw)
		strengthLbl.SetText(fmt.Sprintf("Força: %s (%.1f bits)", st.Label, st.EntropyBits))
	}

	lenLbl := widget.NewLabel(fmt.Sprintf("Comprimento: %d", opts.Length))
	lenSlider := widget.NewSlider(8, 64)
	lenSlider.Step = 1
	lenSlider.Value = float64(opts.Length)
	lenSlider.OnChanged = func(v float64) {
		opts.Length = int(v)
		lenLbl.SetText(fmt.Sprintf("Comprimento: %d", opts.Length))
		regenerate()
	}

	lowerChk := widget.NewCheck("Minúsculas (a-z)", func(b bool) { opts.UseLower = b; regenerate() })
	lowerChk.Checked = opts.UseLower
	upperChk := widget.NewCheck("Maiúsculas (A-Z)", func(b bool) { opts.UseUpper = b; regenerate() })
	upperChk.Checked = opts.UseUpper
	digitChk := widget.NewCheck("Números (0-9)", func(b bool) { opts.UseDigits = b; regenerate() })
	digitChk.Checked = opts.UseDigits
	symChk := widget.NewCheck("Símbolos (!@#$...)", func(b bool) { opts.UseSymbols = b; regenerate() })
	symChk.Checked = opts.UseSymbols
	ambigChk := widget.NewCheck("Excluir ambíguos (0, O, 1, l, I)", func(b bool) { opts.ExcludeAmbiguous = b; regenerate() })
	ambigChk.Checked = opts.ExcludeAmbiguous

	regenBtn := widget.NewButtonWithIcon("Gerar Nova", theme.ViewRefreshIcon(), regenerate)
	copyBtn := widget.NewButtonWithIcon("Copiar", theme.ContentCopyIcon(), func() {
		if preview.Text != "" {
			c.copySecret(preview.Text)
		}
	})

	regenerate()

	body := container.NewVBox(
		preview,
		strengthLbl,
		container.NewHBox(regenBtn, copyBtn),
		widget.NewSeparator(),
		lenLbl,
		lenSlider,
		lowerChk,
		upperChk,
		digitChk,
		symChk,
		ambigChk,
	)

	if onUse != nil {
		d := dialog.NewCustomConfirm("Gerador de Senhas CSPRNG", "Usar esta Senha", "Fechar", body, func(ok bool) {
			if ok && preview.Text != "" {
				onUse(preview.Text)
			}
		}, c.window)
		d.Resize(fyne.NewSize(460, 420))
		d.Show()
	} else {
		d := dialog.NewCustom("Gerador de Senhas CSPRNG", "Fechar", body, c.window)
		d.Resize(fyne.NewSize(460, 420))
		d.Show()
	}
}

func (c *Controller) showChangeMasterPasswordDialog() {
	currEntry := widget.NewPasswordEntry()
	currEntry.SetPlaceHolder("Senha mestra atual")
	newEntry := widget.NewPasswordEntry()
	newEntry.SetPlaceHolder("Nova senha mestra (mín. 12 caracteres)")
	confEntry := widget.NewPasswordEntry()
	confEntry.SetPlaceHolder("Confirme a nova senha mestra")

	strengthLbl := widget.NewLabel("Força: Vazia")
	newEntry.OnChanged = func(s string) {
		st := security.EvaluatePasswordStrength(s)
		suffix := ""
		if s != "" && security.CheckMasterPasswordWarning([]byte(s)) != "" {
			suffix = " — ⚠ Insegura"
		}
		strengthLbl.SetText(fmt.Sprintf("Força: %s (%.1f bits)%s", st.Label, st.EntropyBits, suffix))
	}

	form := container.NewVBox(
		widget.NewLabel("Senha Mestra Atual:"),
		currEntry,
		widget.NewLabel("Nova Senha Mestra:"),
		newEntry,
		strengthLbl,
		widget.NewLabel("Confirmar Nova Senha Mestra:"),
		confEntry,
	)

	d := dialog.NewCustomConfirm("Alterar Senha Mestra", "Alterar e Re-criptografar", "Cancelar", form, func(ok bool) {
		if !ok {
			return
		}
		if newEntry.Text != confEntry.Text {
			dialog.ShowError(fmt.Errorf("as novas senhas não coincidem"), c.window)
			return
		}
		currBytes := []byte(currEntry.Text)
		newBytes := []byte(newEntry.Text)
		currEntry.SetText("")
		newEntry.SetText("")
		confEntry.SetText("")

		c.mu.Lock()
		sess := c.session
		c.mu.Unlock()
		if sess == nil {
			security.ZeroBytes(currBytes)
			security.ZeroBytes(newBytes)
			return
		}

		if err := security.ValidateMasterPassword(newBytes); err != nil {
			security.ZeroBytes(currBytes)
			security.ZeroBytes(newBytes)
			dialog.ShowError(err, c.window)
			return
		}

		startChange := func() {
			progress := dialog.NewCustomWithoutButtons("Re-criptografando...", widget.NewLabel("Gerando novo salt e re-criptografando cofre..."), c.window)
			progress.Show()

			go func() {
				err := sess.ChangeMasterPassword(currBytes, newBytes)
				security.ZeroBytes(currBytes)
				security.ZeroBytes(newBytes)
				fyne.Do(func() {
					progress.Hide()
					if err != nil {
						dialog.ShowError(err, c.window)
						return
					}
					dialog.ShowInformation("Sucesso", "Senha mestra alterada e cofre re-criptografado com novo salt e nonce.", c.window)
				})
			}()
		}

		if warn := security.CheckMasterPasswordWarning(newBytes); warn != "" {
			dialog.ShowConfirm("Aviso de Senha Insegura", warn+"\n\nDeseja alterar para esta senha mesmo assim?", func(proceed bool) {
				if !proceed {
					security.ZeroBytes(currBytes)
					security.ZeroBytes(newBytes)
					return
				}
				startChange()
			}, c.window)
			return
		}

		startChange()
	}, c.window)
	d.Resize(fyne.NewSize(460, 340))
	d.Show()
}

func (c *Controller) showSettingsDialog() {
	lockEntry := widget.NewEntry()
	lockEntry.SetText(strconv.Itoa(c.cfg.AutoLockMinutes))

	clipEntry := widget.NewEntry()
	clipEntry.SetText(strconv.Itoa(c.cfg.ClipboardClearSecs))

	form := container.NewVBox(
		widget.NewLabel("Bloqueio automático por inatividade (minutos):"),
		lockEntry,
		widget.NewLabel("Limpeza automática da área de transferência (segundos):"),
		clipEntry,
	)

	d := dialog.NewCustomConfirm("Configurações de Segurança", "Salvar", "Cancelar", form, func(ok bool) {
		if !ok {
			return
		}
		mins, err1 := strconv.Atoi(strings.TrimSpace(lockEntry.Text))
		secs, err2 := strconv.Atoi(strings.TrimSpace(clipEntry.Text))
		if err1 != nil || mins < 1 || mins > 120 {
			dialog.ShowError(fmt.Errorf("tempo de bloqueio deve ser entre 1 e 120 minutos"), c.window)
			return
		}
		if err2 != nil || secs < 5 || secs > 300 {
			dialog.ShowError(fmt.Errorf("tempo de limpeza deve ser entre 5 e 300 segundos"), c.window)
			return
		}
		c.mu.Lock()
		c.cfg.AutoLockMinutes = mins
		c.cfg.ClipboardClearSecs = secs
		c.mu.Unlock()
		_ = vault.SaveConfig(c.cfg)
		c.touchActivity()
	}, c.window)
	d.Resize(fyne.NewSize(420, 240))
	d.Show()
}
