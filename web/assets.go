// Package web embeds the administrator sign-in page and control panel.
package web

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
)

//go:embed login.html panel.html vendor
var pages embed.FS

var panelRevision = func() string {
	hash := sha256.New()
	for _, name := range []string{"login.html", "panel.html"} {
		page, err := pages.ReadFile(name)
		if err != nil {
			panic(err)
		}
		digest := sha256.Sum256(page)
		_, _ = hash.Write(digest[:])
	}
	return hex.EncodeToString(hash.Sum(nil))
}()

func Assets() fs.FS {
	return pages
}

// PanelRevision identifies the sign-in and control panel pages embedded in this build.
func PanelRevision() string {
	return panelRevision
}
