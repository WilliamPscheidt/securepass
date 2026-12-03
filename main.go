package main

import (
	"fyne.io/fyne/v2/app"

	"gopassword/internal/ui"
)

func main() {
	fyneApp := app.NewWithID("com.gopassword.vault")
	controller := ui.NewController(fyneApp)
	controller.Run()
}
