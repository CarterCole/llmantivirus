//go:build windows

package persist

import (
	"os"
	"syscall"
	"time"
)

func birthTime(st os.FileInfo) float64 {
	if d, ok := st.Sys().(*syscall.Win32FileAttributeData); ok {
		return float64(time.Unix(0, d.CreationTime.Nanoseconds()).Unix())
	}
	return float64(st.ModTime().Unix())
}
