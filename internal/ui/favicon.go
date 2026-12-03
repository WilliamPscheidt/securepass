package ui

import (
	"bytes"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/theme"
)

const (
	maxFaviconBytes = 256 * 1024 // 256 KiB safety cap
	faviconTimeout  = 3 * time.Second
)

// faviconCache stores downloaded site icons in memory keyed by hostname.
type faviconCache struct {
	mu      sync.Mutex
	icons   map[string]fyne.Resource
	pending map[string]bool
	failed  map[string]bool
	client  *http.Client
}

func newFaviconCache() *faviconCache {
	return &faviconCache{
		icons:   make(map[string]fyne.Resource),
		pending: make(map[string]bool),
		failed:  make(map[string]bool),
		client: &http.Client{
			Timeout: faviconTimeout,
		},
	}
}

// extractHost parses a URL (adding https:// if scheme is omitted) and returns a safe public hostname.
func extractHost(rawURL string) string {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
		return ""
	}
	return host
}

// getOrFetch returns a cached fyne.Resource for the URL's host, or triggers an async fetch
// and invokes onReady on the Fyne UI thread when available.
func (fc *faviconCache) getOrFetch(rawURL string, onReady func()) fyne.Resource {
	host := extractHost(rawURL)
	if host == "" {
		return nil
	}

	fc.mu.Lock()
	if res, ok := fc.icons[host]; ok {
		fc.mu.Unlock()
		return res
	}
	if fc.pending[host] || fc.failed[host] {
		fc.mu.Unlock()
		return nil
	}
	fc.pending[host] = true
	fc.mu.Unlock()

	go func(h string) {
		res := fc.downloadFavicon(h)
		fc.mu.Lock()
		delete(fc.pending, h)
		if res != nil {
			fc.icons[h] = res
		} else {
			fc.failed[h] = true
		}
		fc.mu.Unlock()

		if res != nil && onReady != nil {
			fyne.Do(onReady)
		}
	}(host)

	return nil
}

func (fc *faviconCache) downloadFavicon(host string) fyne.Resource {
	candidates := []string{
		"https://www.google.com/s2/favicons?domain=" + url.QueryEscape(host) + "&sz=64",
		"https://" + host + "/favicon.ico",
	}

	for _, target := range candidates {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "GoPassword/1.0")

		resp, err := fc.client.Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			continue
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxFaviconBytes))
		_ = resp.Body.Close()
		if err != nil || len(data) == 0 {
			continue
		}

		// Verify it's a valid decodable image (or ICO) before caching.
		if _, _, err := image.DecodeConfig(bytes.NewReader(data)); err == nil {
			return fyne.NewStaticResource("favicon_"+host, data)
		}
	}
	return nil
}

// newSiteIconWidget creates a fixed-size icon image using either the cached favicon or a fallback.
func newSiteIconWidget(res fyne.Resource, size float32) *canvas.Image {
	if res == nil {
		res = theme.ComputerIcon()
	}
	img := canvas.NewImageFromResource(res)
	img.FillMode = canvas.ImageFillContain
	img.SetMinSize(fyne.NewSize(size, size))
	return img
}
