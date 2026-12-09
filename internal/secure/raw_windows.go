//go:build windows

package secure

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var procRegSetValueExW = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegSetValueExW")

// setRaw writes a value with an exact type and bytes.
func setRaw(k registry.Key, name string, typ uint32, data []byte) error {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var d uintptr
	if len(data) > 0 {
		d = uintptr(unsafe.Pointer(&data[0]))
	}
	r, _, _ := procRegSetValueExW.Call(uintptr(k), uintptr(unsafe.Pointer(p)), 0, uintptr(typ), d, uintptr(len(data)))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}
