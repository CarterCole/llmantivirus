//go:build darwin

package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// ResurrectorLabel names the launchd job that revives the guardians.
const ResurrectorLabel = "com.cartertech.llmantivirus.guard"

func resurrectorPlist() (string, string) {
	if os.Geteuid() == 0 {
		return "/Library/LaunchDaemons/" + ResurrectorLabel + ".plist", "system"
	}
	return config.Expand("~/Library/LaunchAgents/" + ResurrectorLabel + ".plist"), fmt.Sprintf("gui/%d", os.Getuid())
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// installResurrector registers a launchd job that runs `guard --ensure`
// every 20 seconds while the session lasts.
func installResurrector(d Dir) error {
	path, domain := resurrectorPlist()
	home := filepath.Dir(string(d))
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>` + ResurrectorLabel + `</string>
  <key>ProgramArguments</key><array>
    <string>` + xmlEscape(d.Bin()) + `</string><string>guard</string><string>--ensure</string>
    <string>--home</string><string>` + xmlEscape(home) + `</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>20</integer>
  <key>ProcessType</key><string>Interactive</string>
</dict></plist>
`
	if b, err := os.ReadFile(path); err == nil && string(b) == plist {
		return nil
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(plist), 0o644); err != nil {
		return err
	}
	sysutil.Run(10*time.Second, "/bin/launchctl", "bootout", domain+"/"+ResurrectorLabel)
	if r := sysutil.Run(10*time.Second, "/bin/launchctl", "bootstrap", domain, path); !r.OK() {
		return fmt.Errorf("launchctl bootstrap: %s", sysutil.Trim(r.Stderr, 160))
	}
	return nil
}

func removeResurrector() error {
	path, domain := resurrectorPlist()
	sysutil.Run(10*time.Second, "/bin/launchctl", "bootout", domain+"/"+ResurrectorLabel)
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// lockFile sets the user-immutable flag so the copy can't be deleted or
// overwritten without first clearing it.
func lockFile(p string) { sysutil.Run(5*time.Second, "/usr/bin/chflags", "uchg", p) }

func unlockFile(p string) { sysutil.Run(5*time.Second, "/usr/bin/chflags", "nouchg", p) }
