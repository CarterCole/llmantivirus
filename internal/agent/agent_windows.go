//go:build windows

// Package agent installs llmantivirus as a login item that keeps the
// monitor running (a LaunchAgent on macOS, a scheduled task on Windows).
package agent

import (
	"fmt"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// Task is the scheduled task's name.
const Task = `\llmantivirus\monitor`

// Path names the task.
func Path() string { return "scheduled task " + Task }

// Install registers a task that starts the monitor at logon, and starts it now.
func Install(exe string, args []string) (string, error) {
	tr := `"` + exe + `" ` + strings.Join(args, " ")
	if r := sysutil.Run(20*time.Second, "schtasks.exe", "/create", "/tn", Task, "/sc", "onlogon", "/tr", tr, "/rl", "limited", "/f"); !r.OK() {
		return "", fmt.Errorf("schtasks: %s", sysutil.Trim(r.Stderr+r.Stdout, 200))
	}
	sysutil.Run(20*time.Second, "schtasks.exe", "/run", "/tn", Task)
	return "Installed and started " + Path(), nil
}

// Uninstall removes the task.
func Uninstall() (string, error) {
	sysutil.Run(20*time.Second, "schtasks.exe", "/end", "/tn", Task)
	if r := sysutil.Run(20*time.Second, "schtasks.exe", "/delete", "/tn", Task, "/f"); !r.OK() {
		return "", fmt.Errorf("schtasks: %s", sysutil.Trim(r.Stderr+r.Stdout, 200))
	}
	return "Removed " + Path(), nil
}

// Installed reports whether the task exists.
func Installed() bool {
	return sysutil.Run(20*time.Second, "schtasks.exe", "/query", "/tn", Task).OK()
}
