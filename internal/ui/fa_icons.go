package ui

import (
	"io/fs"
	"path"
	"sort"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"

	"gopassword/assets"
)

type faIconEntry struct {
	Name     string
	Resource fyne.Resource
}

var (
	faIconsMap  map[string]fyne.Resource
	faIconsList []faIconEntry
)

func init() {
	faIconsMap = make(map[string]fyne.Resource)
	entries, err := fs.ReadDir(assets.FontAwesomeFS, "fa")
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".svg") {
			continue
		}
		data, err := assets.FontAwesomeFS.ReadFile(path.Join("fa", e.Name()))
		if err != nil || len(data) == 0 {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".svg")
		res := theme.NewThemedResource(fyne.NewStaticResource("fa_"+e.Name(), data))
		faIconsMap[name] = res
		faIconsList = append(faIconsList, faIconEntry{
			Name:     name,
			Resource: res,
		})
	}
	sort.Slice(faIconsList, func(i, j int) bool {
		return faIconsList[i].Name < faIconsList[j].Name
	})
}

// getFolderIconResource returns the themed Font Awesome resource for iconName,
// or falls back to the default Fyne folder icon.
func getFolderIconResource(iconName string) fyne.Resource {
	if iconName != "" {
		if res, ok := faIconsMap[iconName]; ok {
			return res
		}
	}
	return theme.FolderIcon()
}
