//go:build darwin

package persist

import (
	"os"
	"syscall"
)

func birthTime(st os.FileInfo) float64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return float64(s.Birthtimespec.Sec)
	}
	return float64(st.ModTime().Unix())
}
