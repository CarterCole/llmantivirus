//go:build !windows

package sysutil

import (
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

func hideWindow(cmd *exec.Cmd) {}

// Detach makes a child survive its parent and the terminal.
func Detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// Alive reports whether a PID exists (including ones we may not signal).
func Alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := unix.Kill(pid, 0)
	return err == nil || err == unix.EPERM
}

// IgnoreTermination makes SIGINT/SIGTERM/SIGHUP harmless (used by guardians).
func IgnoreTermination() []os.Signal {
	return []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}
}

// TryLock takes an exclusive, non-blocking lock on f. The OS drops it when
// the process dies, however it dies.
func TryLock(f *os.File) bool {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil
}

// Unlock releases TryLock.
func Unlock(f *os.File) { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }
