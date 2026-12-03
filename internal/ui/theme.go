package ui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

// GoPasswordTheme provides a high-contrast dark security theme.
type GoPasswordTheme struct{}

var _ fyne.Theme = (*GoPasswordTheme)(nil)

func (t *GoPasswordTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	switch name {
	case theme.ColorNameBackground:
		return color.NRGBA{R: 15, G: 23, B: 42, A: 255} // Slate 900
	case theme.ColorNameOverlayBackground:
		return color.NRGBA{R: 30, G: 41, B: 59, A: 255} // Slate 800
	case theme.ColorNameInputBackground:
		return color.NRGBA{R: 30, G: 41, B: 59, A: 255}
	case theme.ColorNameButton:
		return color.NRGBA{R: 51, G: 65, B: 85, A: 255} // Slate 700
	case theme.ColorNamePrimary:
		return color.NRGBA{R: 16, G: 185, B: 129, A: 255} // Emerald 500
	case theme.ColorNameHover:
		return color.NRGBA{R: 71, G: 85, B: 105, A: 180}
	case theme.ColorNameSelection:
		return color.NRGBA{R: 16, G: 185, B: 129, A: 80}
	case theme.ColorNameForeground:
		return color.NRGBA{R: 241, G: 245, B: 249, A: 255} // Slate 100
	case theme.ColorNamePlaceHolder:
		return color.NRGBA{R: 148, G: 163, B: 184, A: 255} // Slate 400
	case theme.ColorNameSeparator:
		return color.NRGBA{R: 51, G: 65, B: 85, A: 255}
	case theme.ColorNameError:
		return color.NRGBA{R: 239, G: 68, B: 68, A: 255} // Red 500
	case theme.ColorNameSuccess:
		return color.NRGBA{R: 34, G: 197, B: 94, A: 255} // Green 500
	case theme.ColorNameWarning:
		return color.NRGBA{R: 245, G: 158, B: 11, A: 255} // Amber 500
	default:
		return theme.DefaultTheme().Color(name, theme.VariantDark)
	}
}

func (t *GoPasswordTheme) Font(style fyne.TextStyle) fyne.Resource {
	return theme.DefaultTheme().Font(style)
}

func (t *GoPasswordTheme) Icon(name fyne.ThemeIconName) fyne.Resource {
	return theme.DefaultTheme().Icon(name)
}

func (t *GoPasswordTheme) Size(name fyne.ThemeSizeName) float32 {
	switch name {
	case theme.SizeNamePadding:
		return 6
	case theme.SizeNameInnerPadding:
		return 10
	case theme.SizeNameInputRadius:
		return 6
	default:
		return theme.DefaultTheme().Size(name)
	}
}
