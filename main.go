package main

import (
	_ "embed"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"

	"gopassword/internal/ui"
)

//go:embed assets/icon.png
var appIconPNG []byte

func main() {
	fyneApp := app.NewWithID("com.gopassword.vault")
	fyneApp.SetIcon(fyne.NewStaticResource("icon.png", appIconPNG))
	controller := ui.NewController(fyneApp)
	controller.Run()
}
