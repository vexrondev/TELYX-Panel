// Package web embeds the administrator sign-in page and control panel.
package web

import (
	"embed"
	"io/fs"
)

//go:embed login.html panel.html vendor
var pages embed.FS

func Assets() fs.FS {
	return pages
}
