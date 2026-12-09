package agent

import (
	"os"
	"path/filepath"
	"regexp"
)

var (
	brewCellar = regexp.MustCompile(`^(.*)/Cellar/([^/]+)/[^/]+/(.+)$`)
	scoopApps  = regexp.MustCompile(`(?i)^(.*[\\/]apps[\\/][^\\/]+[\\/])[^\\/]+([\\/].+)$`)
)

// StablePath turns the path of a package manager's versioned copy into the
// path that keeps working after an upgrade: Homebrew's opt link instead of
// the Cellar folder (which `brew upgrade` deletes), Scoop's "current"
// folder instead of the version folder. Other paths come back unchanged.
func StablePath(p string) string {
	var alt string
	if m := brewCellar.FindStringSubmatch(filepath.ToSlash(p)); m != nil {
		alt = filepath.FromSlash(m[1] + "/opt/" + m[2] + "/" + m[3])
	} else if m := scoopApps.FindStringSubmatch(p); m != nil {
		alt = m[1] + "current" + m[2]
	}
	if alt == "" {
		return p
	}
	if _, err := os.Stat(alt); err != nil {
		return p
	}
	return alt
}
