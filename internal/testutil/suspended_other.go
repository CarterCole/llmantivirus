//go:build !windows

package testutil

import (
	"slices"

	"github.com/shirou/gopsutil/v4/process"
)

// Suspended reports whether pid is stopped (SIGSTOP).
func Suspended(pid int32) bool {
	p, err := process.NewProcess(pid)
	if err != nil {
		return false
	}
	st, _ := p.Status()
	return slices.Contains(st, process.Stop)
}
