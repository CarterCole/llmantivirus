// Package trayctl finds and starts the tray (menu-bar) app, which is how
// llmantivirus pops up alerts on macOS and Windows.
package trayctl

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/selfid"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// Info is the running tray's record.
type Info struct {
	PID int `json:"pid"`
}

// Path is the tray's record file.
func Path(home string) string { return filepath.Join(home, "tray.json") }

// LockPath is the tray's single-instance lock.
func LockPath(home string) string { return filepath.Join(home, "tray.lock") }

// Claimant is the live PID recorded as the tray (0 for none).
func Claimant(home string) int {
	var i Info
	b, err := os.ReadFile(Path(home))
	if err == nil && json.Unmarshal(b, &i) == nil && i.PID > 0 && sysutil.Alive(i.PID) {
		return i.PID
	}
	return 0
}

// Running reports a live tray for this home folder: the recorded PID must
// be llmantivirus's own code running as `tray`, so a fake record can't
// make alerts go quiet.
func Running(home string) bool {
	pid := Claimant(home)
	if pid == 0 {
		return false
	}
	ok, _ := selfid.VerifyRole(int32(pid), "tray")
	return ok
}

// Announce records this process as the tray.
func Announce(home string) {
	b, _ := json.Marshal(Info{PID: os.Getpid()})
	_ = os.WriteFile(Path(home), b, 0o600)
}

// Supported reports whether a tray can be shown here: macOS or Windows,
// in a logged-in desktop session (not over SSH or as a system service).
func Supported() bool {
	switch runtime.GOOS {
	case "darwin":
		r := sysutil.Run(3*time.Second, "/bin/launchctl", "managername")
		return strings.TrimSpace(r.Stdout) == "Aqua"
	case "windows":
		return os.Getenv("SESSIONNAME") != "" || os.Getenv("USERPROFILE") != ""
	}
	return false
}

var (
	mu        sync.Mutex
	lastSpawn time.Time
)

// Ensure starts the tray for cfg's home folder if it isn't running. It
// reports whether a tray is (or is being) shown.
func Ensure(cfg *config.Config) bool {
	if Running(cfg.Home) {
		return true
	}
	if !Supported() {
		return false
	}
	mu.Lock()
	defer mu.Unlock()
	if time.Since(lastSpawn) < 10*time.Second {
		return true // just started one
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	args := []string{"tray"}
	if cfg.Loaded && cfg.Path != "" {
		args = append(args, "--config", cfg.Path)
	}
	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(), "LLMANTIVIRUS_HOME="+cfg.Home)
	sysutil.Detach(cmd)
	if cmd.Start() != nil {
		return false
	}
	_ = cmd.Process.Release()
	lastSpawn = time.Now()
	return true
}
