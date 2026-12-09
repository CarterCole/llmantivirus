//go:build windows

package tray

import (
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/CarterCole/llmantivirus/internal/alerts"
)

var (
	user32             = windows.NewLazySystemDLL("user32.dll")
	shell32            = windows.NewLazySystemDLL("shell32.dll")
	kernel32           = windows.NewLazySystemDLL("kernel32.dll")
	pRegisterClassExW  = user32.NewProc("RegisterClassExW")
	pCreateWindowExW   = user32.NewProc("CreateWindowExW")
	pDefWindowProcW    = user32.NewProc("DefWindowProcW")
	pGetMessageW       = user32.NewProc("GetMessageW")
	pTranslateMessage  = user32.NewProc("TranslateMessage")
	pDispatchMessageW  = user32.NewProc("DispatchMessageW")
	pPostMessageW      = user32.NewProc("PostMessageW")
	pPostQuitMessage   = user32.NewProc("PostQuitMessage")
	pLoadIconW         = user32.NewProc("LoadIconW")
	pCreatePopupMenu   = user32.NewProc("CreatePopupMenu")
	pAppendMenuW       = user32.NewProc("AppendMenuW")
	pTrackPopupMenu    = user32.NewProc("TrackPopupMenu")
	pDestroyMenu       = user32.NewProc("DestroyMenu")
	pSetForeground     = user32.NewProc("SetForegroundWindow")
	pGetCursorPos      = user32.NewProc("GetCursorPos")
	pShellNotifyIconW  = shell32.NewProc("Shell_NotifyIconW")
	pGetModuleHandleW  = kernel32.NewProc("GetModuleHandleW")
	pRegisterWindowMsg = user32.NewProc("RegisterWindowMessageW")
)

const (
	wmDestroy       = 0x0002
	wmLButtonUp     = 0x0202
	wmRButtonUp     = 0x0205
	wmApp           = 0x8000
	wmTray          = wmApp + 1
	wmWake          = wmApp + 2
	ninBalloonClick = 0x0400 + 5
	nimAdd          = 0
	nimModify       = 1
	nimDelete       = 2
	nifMessage      = 0x01
	nifIcon         = 0x02
	nifTip          = 0x04
	nifInfo         = 0x10
	niifInfo        = 0x01
	niifWarning     = 0x02
	niifError       = 0x03
	idiError        = 32513
	idiWarning      = 32515
	idiInformation  = 32516
	idiShield       = 32518
	tpmRightButton  = 0x0002
	tpmReturnCmd    = 0x0100
	mfSeparator     = 0x0800
	cmdShow         = 1
	cmdQuit         = 2
)

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type point struct{ X, Y int32 }

type msg struct {
	HWnd    windows.HWND
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
	Private uint32
}

type notifyIconData struct {
	Size            uint32
	HWnd            windows.HWND
	ID              uint32
	Flags           uint32
	CallbackMessage uint32
	Icon            windows.Handle
	Tip             [128]uint16
	State           uint32
	StateMask       uint32
	Info            [256]uint16
	Version         uint32
	InfoTitle       [64]uint16
	InfoFlags       uint32
	GUID            windows.GUID
	BalloonIcon     windows.Handle
}

// win holds the tray's state; the window procedure runs on the locked
// main thread, other goroutines hand it work through pending + wmWake.
var win struct {
	mu        sync.Mutex
	hwnd      windows.HWND
	level     int
	tip       string
	popupURL  string
	fullURL   string
	balloon   *balloon
	clickURL  string
	taskbarRe uint32
}

type balloon struct{ url, title, body string }

func copyUTF16(dst []uint16, s string) {
	u, _ := windows.UTF16FromString(s)
	n := copy(dst[:len(dst)-1], u)
	dst[n] = 0
}

func icon(level int) windows.Handle {
	id := map[int]uintptr{LevelOff: idiInformation, LevelOK: idiShield, LevelAttention: idiWarning, LevelAttack: idiError}[level]
	h, _, _ := pLoadIconW.Call(0, id)
	return windows.Handle(h)
}

func notify(op uint32, flags uint32, b *balloon) {
	nid := notifyIconData{HWnd: win.hwnd, ID: 1, Flags: flags | nifMessage | nifIcon | nifTip, CallbackMessage: wmTray,
		Icon: icon(win.level)}
	nid.Size = uint32(unsafe.Sizeof(nid))
	copyUTF16(nid.Tip[:], win.tip)
	if b != nil {
		nid.Flags |= nifInfo
		copyUTF16(nid.InfoTitle[:], b.title)
		copyUTF16(nid.Info[:], b.body)
		nid.InfoFlags = niifWarning
		if win.level == LevelAttack {
			nid.InfoFlags = niifError
		}
	}
	pShellNotifyIconW.Call(uintptr(op), uintptr(unsafe.Pointer(&nid)))
}

func showMenu() {
	m, _, _ := pCreatePopupMenu.Call()
	if m == 0 {
		return
	}
	defer pDestroyMenu.Call(m)
	open, _ := windows.UTF16PtrFromString("Open llmantivirus")
	quit, _ := windows.UTF16PtrFromString("Quit llmantivirus tray")
	pAppendMenuW.Call(m, 0, cmdShow, uintptr(unsafe.Pointer(open)))
	pAppendMenuW.Call(m, mfSeparator, 0, 0)
	pAppendMenuW.Call(m, 0, cmdQuit, uintptr(unsafe.Pointer(quit)))
	var pt point
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForeground.Call(uintptr(win.hwnd))
	cmd, _, _ := pTrackPopupMenu.Call(m, tpmReturnCmd|tpmRightButton, uintptr(pt.X), uintptr(pt.Y), 0, uintptr(win.hwnd), 0)
	switch cmd {
	case cmdShow:
		alerts.OpenURL(win.fullURL)
	case cmdQuit:
		notify(nimDelete, 0, nil)
		pPostQuitMessage.Call(0)
	}
}

func wndProc(hwnd, message, wparam, lparam uintptr) uintptr {
	switch uint32(message) {
	case wmTray:
		switch uint32(lparam) {
		case wmLButtonUp:
			win.mu.Lock()
			u := win.fullURL
			win.mu.Unlock()
			alerts.OpenURL(u)
		case wmRButtonUp:
			showMenu()
		case ninBalloonClick:
			win.mu.Lock()
			u := win.clickURL
			win.mu.Unlock()
			alerts.OpenURL(u)
		}
		return 0
	case wmWake:
		win.mu.Lock()
		b := win.balloon
		win.balloon = nil
		if b != nil {
			win.clickURL = b.url
		}
		win.mu.Unlock()
		notify(nimModify, 0, b)
		return 0
	case wmDestroy:
		notify(nimDelete, 0, nil)
		pPostQuitMessage.Call(0)
		return 0
	}
	if win.taskbarRe != 0 && uint32(message) == win.taskbarRe {
		notify(nimAdd, 0, nil) // Explorer restarted: put the icon back
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, message, wparam, lparam)
	return r
}

type platform struct{}

func (platform) run(ready func()) error {
	runtime.LockOSThread()
	inst, _, _ := pGetModuleHandleW.Call(0)
	cls, _ := windows.UTF16PtrFromString("llmantivirusTray")
	wc := wndClassEx{WndProc: windows.NewCallback(wndProc), Instance: windows.Handle(inst), ClassName: cls}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if r, _, err := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return err
	}
	title, _ := windows.UTF16PtrFromString("llmantivirus")
	h, _, err := pCreateWindowExW.Call(0, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(title)), 0, 0, 0, 0, 0, 0, 0, inst, 0)
	if h == 0 {
		return err
	}
	tb, _ := windows.UTF16PtrFromString("TaskbarCreated")
	re, _, _ := pRegisterWindowMsg.Call(uintptr(unsafe.Pointer(tb)))
	win.mu.Lock()
	win.hwnd = windows.HWND(h)
	win.taskbarRe = uint32(re)
	win.tip = "llmantivirus"
	win.mu.Unlock()
	notify(nimAdd, 0, nil)
	go ready()
	var m msg
	for {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return nil
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func wake() {
	if win.hwnd != 0 {
		pPostMessageW.Call(uintptr(win.hwnd), wmWake, 0, 0)
	}
}

func (platform) setState(level int, tip string) {
	win.mu.Lock()
	win.level, win.tip = level, tip
	win.mu.Unlock()
	wake()
}

func (platform) setURLs(popup, full string) {
	win.mu.Lock()
	win.popupURL, win.fullURL = popup, full
	win.mu.Unlock()
}

// popup shows a balloon from the tray icon; clicking it opens the incident.
func (platform) popup(url, title, body string) {
	win.mu.Lock()
	full := win.fullURL
	if i := len(win.popupURL); i > 0 && len(url) >= i && url[:i] == win.popupURL {
		url = full + url[i:] // the full dashboard at the same incident
	}
	win.balloon = &balloon{url: url, title: title, body: body}
	win.mu.Unlock()
	wake()
}

func (platform) quit() {
	if win.hwnd != 0 {
		pPostMessageW.Call(uintptr(win.hwnd), wmDestroy, 0, 0)
	}
}
