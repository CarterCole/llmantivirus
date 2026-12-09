//go:build windows

package testutil

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var suspendThread = windows.NewLazySystemDLL("kernel32.dll").NewProc("SuspendThread")

// Suspended reports whether every thread of pid is suspended (Windows
// doesn't report a process state, so this reads each thread's suspend
// count: suspend it once more, note the previous count, resume it).
func Suspended(pid int32) bool {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snap)
	te := windows.ThreadEntry32{}
	te.Size = uint32(unsafe.Sizeof(te))
	n := 0
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != uint32(pid) {
			continue
		}
		h, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
		if err != nil {
			return false
		}
		prev, _, _ := suspendThread.Call(uintptr(h))
		_, _ = windows.ResumeThread(h)
		_ = windows.CloseHandle(h)
		if prev == 0 || uint32(prev) == 0xFFFFFFFF {
			return false
		}
		n++
	}
	return n > 0
}
