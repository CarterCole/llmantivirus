//go:build darwin

package alerts

import (
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// Notify does nothing on macOS: alerts pop up from the menu-bar icon (see
// package tray), never Notification Center.
func Notify(title, subtitle, body, incident string) {}

// OpenURL opens a URL or file in the default app.
func OpenURL(u string) { sysutil.Run(10*time.Second, "/usr/bin/open", u) }
