//go:build !windows

package guard

import (
	"os"
	"syscall"
)

// ownedByRoot reports a file created by root (sudo already asked the person).
func ownedByRoot(p string) bool {
	st, err := os.Stat(p)
	if err != nil {
		return false
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && s.Uid == 0
}
