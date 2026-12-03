package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"golang.org/x/sys/windows/registry"

	"gopassword/internal/ui"
)

//go:embed payload/GoPassword.exe
var binApp []byte

//go:embed payload/GoPasswordNativeHost.exe
var binNativeHost []byte

//go:embed payload/icon.ico
var binIconICO []byte

//go:embed payload/icon.png
var binIconPNG []byte

//go:embed all:payload/edge-extension
var edgeExtFS embed.FS

const (
	appName    = "GoPassword"
	appVersion = "1.0.0"
	publisher  = "WilliamPscheidt"
	uninstKey  = `Software\Microsoft\Windows\CurrentVersion\Uninstall\GoPassword`
	edgeKey    = `Software\Microsoft\Edge\NativeMessagingHosts\com.gopassword.vault`
)

func main() {
	for _, arg := range os.Args[1:] {
		if arg == "--uninstall" {
			runUninstallerUI()
			return
		}
	}
	runInstallerUI()
}

func defaultInstallDir() string {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		localAppData = filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Local")
	}
	return filepath.Join(localAppData, "Programs", appName)
}

func runInstallerUI() {
	a := app.NewWithID("com.gopassword.installer")
	a.Settings().SetTheme(&ui.GoPasswordTheme{})
	a.SetIcon(fyne.NewStaticResource("icon.png", binIconPNG))

	win := a.NewWindow("GoPassword — Instalador para Windows")
	win.Resize(fyne.NewSize(560, 440))
	win.CenterOnScreen()

	title := widget.NewLabelWithStyle("Instalador do GoPassword v"+appVersion, fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	desc := widget.NewLabel("Cofre de senhas seguro com Argon2id + XChaCha20-Poly1305 e extensão para Microsoft Edge.")
	desc.Wrapping = fyne.TextWrapWord

	dirEntry := widget.NewEntry()
	dirEntry.SetText(defaultInstallDir())

	desktopChk := widget.NewCheck("Criar atalho na Área de Trabalho", nil)
	desktopChk.Checked = true

	startMenuChk := widget.NewCheck("Criar atalho no Menu Iniciar", nil)
	startMenuChk.Checked = true

	launchChk := widget.NewCheck("Abrir GoPassword ao concluir a instalação", nil)
	launchChk.Checked = true

	edgeIDEntry := widget.NewEntry()
	edgeIDEntry.SetPlaceHolder("Opcional: ID da extensão Edge (ex: pcafpoilheim...)")

	statusLbl := widget.NewLabel("")
	progressBar := widget.NewProgressBar()
	progressBar.Hide()

	var installBtn *widget.Button
	installBtn = widget.NewButtonWithIcon("Instalar GoPassword", theme.ConfirmIcon(), func() {
		targetDir := strings.TrimSpace(dirEntry.Text)
		if targetDir == "" {
			dialog.ShowError(fmt.Errorf("informe a pasta de instalação"), win)
			return
		}
		installBtn.Disable()
		progressBar.Show()
		progressBar.SetValue(0.1)
		statusLbl.SetText("Instalando arquivos...")

		go func() {
			err := performInstall(
				targetDir,
				desktopChk.Checked,
				startMenuChk.Checked,
				strings.TrimSpace(edgeIDEntry.Text),
				func(p float64, msg string) {
					fyne.Do(func() {
						progressBar.SetValue(p)
						statusLbl.SetText(msg)
					})
				},
			)
			fyne.Do(func() {
				installBtn.Enable()
				if err != nil {
					progressBar.Hide()
					statusLbl.SetText("Erro na instalação.")
					dialog.ShowError(err, win)
					return
				}
				progressBar.SetValue(1.0)
				statusLbl.SetText("Instalação concluída com sucesso!")
				dialog.ShowInformation("Sucesso", "GoPassword instalado em:\n"+targetDir, win)
				if launchChk.Checked {
					exePath := filepath.Join(targetDir, "GoPassword.exe")
					cmd := exec.Command(exePath)
					cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000008} // DETACHED_PROCESS
					_ = cmd.Start()
				}
				win.Close()
			})
		}()
	})
	installBtn.Importance = widget.HighImportance

	cancelBtn := widget.NewButtonWithIcon("Cancelar", theme.CancelIcon(), func() {
		win.Close()
	})

	content := container.NewVBox(
		title,
		desc,
		widget.NewSeparator(),
		widget.NewLabel("Pasta de Instalação:"),
		dirEntry,
		desktopChk,
		startMenuChk,
		launchChk,
		widget.NewLabel("ID da Extensão Microsoft Edge (opcional):"),
		edgeIDEntry,
		widget.NewSeparator(),
		progressBar,
		statusLbl,
		container.NewHBox(installBtn, cancelBtn),
	)

	win.SetContent(container.NewPadded(content))
	win.ShowAndRun()
}

func performInstall(targetDir string, createDesktop, createStartMenu bool, edgeExtID string, onProgress func(float64, string)) error {
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return fmt.Errorf("erro ao criar pasta de destino: %w", err)
	}
	assetsDir := filepath.Join(targetDir, "assets")
	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		return err
	}

	onProgress(0.25, "Extraindo GoPassword.exe...")
	if err := os.WriteFile(filepath.Join(targetDir, "GoPassword.exe"), binApp, 0o755); err != nil {
		return fmt.Errorf("erro ao gravar GoPassword.exe: %w", err)
	}

	onProgress(0.45, "Extraindo GoPasswordNativeHost.exe...")
	if err := os.WriteFile(filepath.Join(targetDir, "GoPasswordNativeHost.exe"), binNativeHost, 0o755); err != nil {
		return fmt.Errorf("erro ao gravar GoPasswordNativeHost.exe: %w", err)
	}

	if err := os.WriteFile(filepath.Join(assetsDir, "icon.ico"), binIconICO, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "icon.png"), binIconPNG, 0o644); err != nil {
		return err
	}

	onProgress(0.6, "Extraindo extensão do Microsoft Edge...")
	if err := extractEmbedDir(edgeExtFS, "payload/edge-extension", filepath.Join(targetDir, "edge-extension")); err != nil {
		return fmt.Errorf("erro ao extrair extensão Edge: %w", err)
	}

	onProgress(0.75, "Criando desinstalador...")
	selfExe, err := os.Executable()
	if err == nil {
		if selfBytes, err := os.ReadFile(selfExe); err == nil {
			_ = os.WriteFile(filepath.Join(targetDir, "Uninstall.exe"), selfBytes, 0o755)
		}
	}

	exePath := filepath.Join(targetDir, "GoPassword.exe")
	icoPath := filepath.Join(assetsDir, "icon.ico")

	onProgress(0.85, "Criando atalhos...")
	if createDesktop {
		desktopDir := filepath.Join(os.Getenv("USERPROFILE"), "Desktop")
		_ = createShortcut(filepath.Join(desktopDir, "GoPassword.lnk"), exePath, targetDir, icoPath)
	}
	if createStartMenu {
		startDir := filepath.Join(os.Getenv("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", appName)
		_ = os.MkdirAll(startDir, 0o755)
		_ = createShortcut(filepath.Join(startDir, "GoPassword.lnk"), exePath, targetDir, icoPath)
	}

	if edgeExtID != "" {
		onProgress(0.92, "Registrando host nativo do Edge...")
		_ = registerEdgeNativeHost(targetDir, edgeExtID)
	}

	onProgress(0.96, "Registrando no Windows...")
	if err := registerUninstallEntry(targetDir, icoPath); err != nil {
		return fmt.Errorf("erro ao registrar desinstalador: %w", err)
	}

	return nil
}

func extractEmbedDir(fsys embed.FS, srcRoot, dstRoot string) error {
	return fs.WalkDir(fsys, srcRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dstRoot, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := fsys.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

func createShortcut(lnkPath, targetExe, workDir, iconPath string) error {
	script := fmt.Sprintf(
		`$s = (New-Object -ComObject WScript.Shell).CreateShortcut('%s'); $s.TargetPath = '%s'; $s.WorkingDirectory = '%s'; $s.IconLocation = '%s'; $s.Save()`,
		escapePS(lnkPath), escapePS(targetExe), escapePS(workDir), escapePS(iconPath),
	)
	cmd := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}

func escapePS(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

func registerEdgeNativeHost(targetDir, extID string) error {
	manifestPath := filepath.Join(targetDir, "edge-extension", "native-host", "com.gopassword.vault.json")
	_ = os.MkdirAll(filepath.Dir(manifestPath), 0o755)
	manifest := map[string]any{
		"name":            "com.gopassword.vault",
		"description":     "GoPassword Native Messaging Host",
		"path":            filepath.Join(targetDir, "GoPasswordNativeHost.exe"),
		"type":            "stdio",
		"allowed_origins": []string{"chrome-extension://" + extID + "/"},
	}
	b, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(manifestPath, b, 0o644); err != nil {
		return err
	}

	k, _, err := registry.CreateKey(registry.CURRENT_USER, edgeKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue("", manifestPath)
}

func registerUninstallEntry(targetDir, icoPath string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, uninstKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	_ = k.SetStringValue("DisplayName", appName)
	_ = k.SetStringValue("DisplayVersion", appVersion)
	_ = k.SetStringValue("Publisher", publisher)
	_ = k.SetStringValue("DisplayIcon", icoPath)
	_ = k.SetStringValue("InstallLocation", targetDir)
	_ = k.SetStringValue("UninstallString", fmt.Sprintf(`"%s" --uninstall`, filepath.Join(targetDir, "Uninstall.exe")))
	_ = k.SetDWordValue("NoModify", 1)
	_ = k.SetDWordValue("NoRepair", 1)
	return nil
}

func runUninstallerUI() {
	a := app.NewWithID("com.gopassword.uninstaller")
	a.Settings().SetTheme(&ui.GoPasswordTheme{})
	a.SetIcon(fyne.NewStaticResource("icon.png", binIconPNG))

	win := a.NewWindow("Desinstalar GoPassword")
	win.Resize(fyne.NewSize(420, 180))
	win.CenterOnScreen()

	lbl := widget.NewLabel("Deseja desinstalar o GoPassword do seu computador?\nSeus arquivos de cofre (.gpv) NÃO serão apagados.")
	lbl.Wrapping = fyne.TextWrapWord

	uninstBtn := widget.NewButtonWithIcon("Desinstalar", theme.DeleteIcon(), func() {
		selfExe, _ := os.Executable()
		installDir := filepath.Dir(selfExe)

		// Stop running instances.
		killCmd := exec.Command("taskkill", "/F", "/IM", "GoPassword.exe")
		killCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = killCmd.Run()

		killHost := exec.Command("taskkill", "/F", "/IM", "GoPasswordNativeHost.exe")
		killHost.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = killHost.Run()

		// Remove shortcuts & registry entries.
		_ = os.Remove(filepath.Join(os.Getenv("USERPROFILE"), "Desktop", "GoPassword.lnk"))
		_ = os.RemoveAll(filepath.Join(os.Getenv("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", appName))
		_ = registry.DeleteKey(registry.CURRENT_USER, uninstKey)
		_ = registry.DeleteKey(registry.CURRENT_USER, edgeKey)

		// Schedule delayed removal of installDir after this process exits.
		cmd := exec.Command("cmd", "/c", fmt.Sprintf(`timeout /t 2 /nobreak >nul & rmdir /s /q "%s"`, installDir))
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x00000008}
		_ = cmd.Start()

		// Ensure io.Discard referenced if needed
		_ = io.Discard
		win.Close()
	})
	uninstBtn.Importance = widget.DangerImportance

	cancelBtn := widget.NewButton("Cancelar", func() {
		win.Close()
	})

	win.SetContent(container.NewPadded(container.NewVBox(
		lbl,
		widget.NewSeparator(),
		container.NewHBox(uninstBtn, cancelBtn),
	)))
	win.ShowAndRun()
}
