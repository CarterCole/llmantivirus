//go:build !windows && !(darwin && cgo)

package presence

import (
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

func desktop() bool {
	return runtime.GOOS == "linux" && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "")
}

// confirm uses polkit's password dialog on a Linux desktop.
func confirm(string) error {
	if !desktop() {
		return ErrUnavailable
	}
	if _, err := exec.LookPath("pkexec"); err != nil {
		return ErrUnavailable
	}
	if sysutil.Run(Timeout, "pkexec", "/bin/true").OK() {
		return nil
	}
	return ErrDenied
}

func method() string {
	if _, err := exec.LookPath("pkexec"); err == nil && desktop() {
		return "your password (polkit)"
	}
	return ""
}

var _ = time.Second
