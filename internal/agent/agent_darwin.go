//go:build darwin

// Package agent installs llmantivirus as a login item that keeps the
// monitor running (a LaunchAgent on macOS, a scheduled task on Windows).
package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// Label is the LaunchAgent label.
const Label = "com.cartertech.llmantivirus"

// Path is where the LaunchAgent lives.
func Path() string { return config.Expand("~/Library/LaunchAgents/" + Label + ".plist") }

func esc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// Install writes and loads the LaunchAgent.
func Install(exe string, args []string) (string, error) {
	logs := config.Expand("~/Library/Logs/llmantivirus")
	_ = os.MkdirAll(logs, 0o755)
	var argXML strings.Builder
	for _, a := range append([]string{exe}, args...) {
		argXML.WriteString("    <string>" + esc(a) + "</string>\n")
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>` + Label + `</string>
  <key>ProgramArguments</key><array>
` + argXML.String() + `  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>` + esc(filepath.Join(logs, "llmantivirus.log")) + `</string>
  <key>StandardErrorPath</key><string>` + esc(filepath.Join(logs, "llmantivirus.log")) + `</string>
</dict></plist>
`
	_ = os.MkdirAll(filepath.Dir(Path()), 0o755)
	if err := os.WriteFile(Path(), []byte(plist), 0o644); err != nil {
		return "", err
	}
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	sysutil.Run(10*time.Second, "/bin/launchctl", "bootout", domain+"/"+Label)
	if r := sysutil.Run(10*time.Second, "/bin/launchctl", "bootstrap", domain, Path()); !r.OK() {
		return "", fmt.Errorf("launchctl bootstrap: %s", sysutil.Trim(r.Stderr, 200))
	}
	return "Installed and started LaunchAgent " + Path() + " (logs in " + logs + ")", nil
}

// Uninstall unloads and removes the LaunchAgent.
func Uninstall() (string, error) {
	sysutil.Run(10*time.Second, "/bin/launchctl", "bootout", fmt.Sprintf("gui/%d/%s", os.Getuid(), Label))
	if err := os.Remove(Path()); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	return "Removed LaunchAgent " + Path(), nil
}

// Installed reports whether the agent is installed.
func Installed() bool { _, err := os.Stat(Path()); return err == nil }
