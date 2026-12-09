//go:build windows

package secret

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

func dpapi(in []byte, protect bool) ([]byte, error) {
	src := windows.DataBlob{Size: uint32(len(in)), Data: &in[0]}
	var out windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&src, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&src, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func load(home string) ([]byte, string, error) {
	k, err := fileKey(home, func(b []byte) ([]byte, error) { return dpapi(b, true) }, func(b []byte) ([]byte, error) { return dpapi(b, false) })
	return k, "a DPAPI-encrypted file for this Windows account (" + home + ")", err
}

// restrict limits the key file to its owner, Administrators and SYSTEM
// (folders under ProgramData are readable by every user by default).
func restrict(p string) {
	sysutil.Run(20*time.Second, "icacls", p, "/inheritance:r", "/grant:r", "*S-1-5-32-544:F", "*S-1-5-18:F", "*S-1-3-4:F")
}

// Delete forgets the cached key.
func Delete(home string) {
	mu.Lock()
	delete(cache, home)
	delete(failed, home)
	mu.Unlock()
}
