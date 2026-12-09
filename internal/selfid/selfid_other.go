//go:build !darwin

package selfid

import (
	"fmt"
	"os"
	"runtime"

	"github.com/shirou/gopsutil/v4/process"
)

// Of reads a running process's identity: the SHA-256 of its running image
// (/proc/PID/exe on Linux, which stays the launched file even if the path
// is replaced; Windows keeps a running program's file from being changed).
func Of(pid int32) (Identity, error) {
	id := Identity{PID: pid, Signed: "unknown"}
	if p, err := process.NewProcess(pid); err == nil {
		id.Exe, _ = p.Exe()
	}
	src := id.Exe
	if runtime.GOOS == "linux" {
		src = fmt.Sprintf("/proc/%d/exe", pid)
	}
	h, err := FileHash(src)
	if err != nil {
		return id, err
	}
	id.SHA256 = h
	return id, nil
}

func ofFile(path string) (Identity, error) {
	if _, err := os.Stat(path); err != nil {
		return Identity{}, err
	}
	h, err := FileHash(path)
	return Identity{Exe: path, SHA256: h, Signed: "unknown"}, err
}
