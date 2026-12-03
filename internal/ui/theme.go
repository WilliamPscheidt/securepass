package ui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

var (
	colorBgObsidian  = color.NRGBA{R: 11, G: 17, B: 32, A: 255}   // #0B1120
	colorSurfaceCard = color.NRGBA{R: 17, G: 24, B: 39, A: 255}   // #111827
	colorInputBg     = color.NRGBA{R: 30, G: 41, B: 59, A: 255}   // #1E293B
	colorBorderSub   = color.NRGBA{R: 51, G: 65, B: 85, A: 255}   // #334155
	colorEmerald     = color.NRGBA{R: 16, G: 185, B: 129, A: 255} // #10B981
	colorTextPrimary = color.NRGBA{R: 248, G: 250, B: 252, A: 255}
	colorTextMuted   = color.NRGBA{R: 148, G: 163, B: 184, A: 255}
)

// GoPasswordTheme provides a modern dark obsidian & emerald security theme.
type GoPasswordTheme struct{}

var _ fyne.Theme = (*GoPasswordTheme)(nil)

func (t *GoPasswordTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	switch name {
	case theme.ColorNameBackground:
		return colorBgObsidian
	case theme.ColorNameOverlayBackground:
		return colorSurfaceCard
	case theme.ColorNameMenuBackground:
		return colorSurfaceCard
	case theme.ColorNameInputBackground:
		return colorInputBg
	case theme.ColorNameInputBorder:
		return colorBorderSub
	case theme.ColorNameButton:
		return colorInputBg
	case theme.ColorNamePrimary:
		return colorEmerald
	case theme.ColorNameFocus:
		return color.NRGBA{R: 16, G: 185, B: 129, A: 180}
	case theme.ColorNameHover:
		return color.NRGBA{R: 51, G: 65, B: 85, A: 180}
	case theme.ColorNameSelection:
		return color.NRGBA{R: 16, G: 185, B: 129, A: 65}
	case theme.ColorNameForeground:
		return colorTextPrimary
	case theme.ColorNamePlaceHolder:
		return colorTextMuted
	case theme.ColorNameSeparator:
		return colorBorderSub
	case theme.ColorNameError:
		return color.NRGBA{R: 239, G: 68, B: 68, A: 255}
	case theme.ColorNameSuccess:
		return color.NRGBA{R: 34, G: 197, B: 94, A: 255}
	case theme.ColorNameWarning:
		return color.NRGBA{R: 245, G: 158, B: 11, A: 255}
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
		return 7
	case theme.SizeNameInnerPadding:
		return 10
	case theme.SizeNameInputRadius:
		return 8
	case theme.SizeNameSelectionRadius:
		return 8
	case theme.SizeNameText:
		return 14
	default:
		return theme.DefaultTheme().Size(name)
	}
}
