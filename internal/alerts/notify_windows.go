//go:build windows

package alerts

import (
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// Notify does nothing on Windows: alerts pop up from the notification-area
// icon (see package tray).
func Notify(title, subtitle, body, incident string) {}

// OpenURL opens a URL in the default browser.
func OpenURL(u string) { sysutil.Run(10*time.Second, "rundll32.exe", "url.dll,FileProtocolHandler", u) }
