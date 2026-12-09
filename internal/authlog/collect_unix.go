//go:build !darwin && !windows

package authlog

import (
	"bufio"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// Collect reads sshd's messages from the systemd journal, or from
// /var/log/auth.log or /var/log/secure.
func Collect(since time.Time) ([]Event, error) {
	if sysutil.Which("journalctl") {
		r := sysutil.Run(90*time.Second, "journalctl", "-o", "json", "--no-pager", "--since", "@"+strconv.FormatInt(since.Unix(), 10),
			"_COMM=sshd", "+", "_COMM=sshd-session")
		if r.OK() && strings.TrimSpace(r.Stdout) != "" {
			var out []Event
			sc := bufio.NewScanner(strings.NewReader(r.Stdout))
			sc.Buffer(make([]byte, 1024*1024), 1024*1024)
			for sc.Scan() {
				var e map[string]any
				if json.Unmarshal(sc.Bytes(), &e) != nil {
					continue
				}
				msg, _ := e["MESSAGE"].(string)
				us, _ := strconv.ParseInt(str(e["__REALTIME_TIMESTAMP"]), 10, 64)
				if ev, ok := Parse(msg, time.UnixMicro(us)); ok {
					out = append(out, ev)
				}
			}
			return out, nil
		}
	}
	for _, p := range []string{"/var/log/auth.log", "/var/log/secure"} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		defer f.Close()
		var out []Event
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if !strings.Contains(line, "sshd") {
				continue
			}
			t := syslogTime(line)
			if t.Before(since) {
				continue
			}
			if ev, ok := Parse(line, t); ok {
				out = append(out, ev)
			}
		}
		return out, nil
	}
	return nil, nil
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// syslogTime reads an RFC 3339 or classic "Dec  9 07:12:00" timestamp.
func syslogTime(line string) time.Time {
	if f := strings.Fields(line); len(f) > 0 {
		if t, err := time.Parse(time.RFC3339Nano, f[0]); err == nil {
			return t
		}
	}
	if len(line) >= 15 {
		if t, err := time.ParseInLocation("Jan _2 15:04:05", line[:15], time.Local); err == nil {
			now := time.Now()
			t = t.AddDate(now.Year(), 0, 0)
			if t.After(now.Add(24 * time.Hour)) {
				t = t.AddDate(-1, 0, 0)
			}
			return t
		}
	}
	return time.Now()
}

// Enabled is always true here: reading the login logs is cheap.
func Enabled() bool { return true }
