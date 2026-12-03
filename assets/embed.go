package assets

import "embed"

// FontAwesomeFS embeds Font Awesome 6 Free Solid SVG icons.
//
//go:embed fa/*.svg
var FontAwesomeFS embed.FS
