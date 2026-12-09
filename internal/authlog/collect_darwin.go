//go:build darwin

package authlog

import (
	"bufio"
	"encoding/json"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// Collect reads sshd's messages from the unified log since the given time.
func Collect(since time.Time) ([]Event, error) {
	r := sysutil.Run(90*time.Second, "/usr/bin/log", "show", "--style", "ndjson", "--start", since.Format("2006-01-02 15:04:05"),
		"--predicate", `process BEGINSWITH "sshd"`)
	var out []Event
	sc := bufio.NewScanner(strings.NewReader(r.Stdout))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		var e struct {
			Timestamp string `json:"timestamp"`
			Message   string `json:"eventMessage"`
		}
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.Message == "" {
			continue
		}
		t, err := time.Parse("2006-01-02 15:04:05.000000-0700", e.Timestamp)
		if err != nil {
			t = time.Now()
		}
		if ev, ok := Parse(e.Message, t); ok {
			out = append(out, ev)
		}
	}
	return out, nil
}

// Enabled reports whether Remote Login (SSH) is turned on.
func Enabled() bool {
	r := sysutil.Run(5*time.Second, "/bin/launchctl", "print-disabled", "system")
	for _, line := range strings.Split(r.Stdout, "\n") {
		if strings.Contains(line, `"com.openssh.sshd"`) {
			return strings.Contains(line, "enabled") || strings.Contains(line, "false")
		}
	}
	return false
}
