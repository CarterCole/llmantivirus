//go:build windows

package guard

import (
	"fmt"
	"path/filepath"
	"syscall"
	"time"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// ResurrectorTask names the scheduled task that revives the guardians.
const ResurrectorTask = `\llmantivirus\guard`

// installResurrector registers a scheduled task that runs `guard --ensure`
// every minute while the session lasts.
func installResurrector(d Dir) error {
	home := filepath.Dir(string(d))
	tr := fmt.Sprintf(`"%s" guard --ensure --home "%s"`, d.Bin(), home)
	args := []string{"/create", "/tn", ResurrectorTask, "/sc", "minute", "/mo", "1", "/tr", tr, "/f"}
	if config.IsAdmin() {
		args = append(args, "/rl", "highest")
	}
	if r := sysutil.Run(20*time.Second, "schtasks.exe", args...); !r.OK() {
		return fmt.Errorf("schtasks: %s", sysutil.Trim(r.Stderr+r.Stdout, 160))
	}
	return nil
}

func removeResurrector() error {
	sysutil.Run(20*time.Second, "schtasks.exe", "/delete", "/tn", ResurrectorTask, "/f")
	return nil
}

func lockFile(p string) {
	if u, err := syscall.UTF16PtrFromString(p); err == nil {
		_ = syscall.SetFileAttributes(u, syscall.FILE_ATTRIBUTE_READONLY)
	}
}

func unlockFile(p string) {
	if u, err := syscall.UTF16PtrFromString(p); err == nil {
		_ = syscall.SetFileAttributes(u, syscall.FILE_ATTRIBUTE_NORMAL)
	}
}
