//go:build darwin && cgo

package tray

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Cocoa -framework WebKit
#include <stdlib.h>
#include "tray_darwin.h"
*/
import "C"

import (
	"runtime"
	"unsafe"
)

func init() { runtime.LockOSThread() } // Cocoa's run loop must own the main thread

var readyFn func()

//export llmavTrayReady
func llmavTrayReady() {
	if readyFn != nil {
		go readyFn()
	}
}

func cstr(s string, f func(*C.char)) {
	c := C.CString(s)
	defer C.free(unsafe.Pointer(c))
	f(c)
}

type platform struct{}

func (platform) run(ready func()) error {
	readyFn = ready
	C.llmavTrayRun()
	return nil
}

func (platform) setState(level int, tip string) {
	cstr(tip, func(c *C.char) { C.llmavTraySetState(C.int(level), c) })
}

func (platform) setURLs(popup, full string) {
	p, f := C.CString(popup), C.CString(full)
	defer C.free(unsafe.Pointer(p))
	defer C.free(unsafe.Pointer(f))
	C.llmavTraySetURLs(p, f)
}

// popup opens the popover at url (title and body are for trays that show
// a balloon instead).
func (platform) popup(url, title, body string) { cstr(url, func(c *C.char) { C.llmavTrayPopup(c) }) }

func (platform) quit() { C.llmavTrayQuit() }
