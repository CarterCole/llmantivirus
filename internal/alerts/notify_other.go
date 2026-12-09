//go:build !darwin && !windows

package alerts

import (
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// Notify uses notify-send when available.
func Notify(title, subtitle, body, incident string) {
	if sysutil.Which("notify-send") {
		sysutil.Run(10*time.Second, "notify-send", title, subtitle+"\n"+body)
	}
}

// OpenURL opens a URL with xdg-open.
func OpenURL(u string) { sysutil.Run(10*time.Second, "xdg-open", u) }
