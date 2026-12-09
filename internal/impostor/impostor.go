// Package impostor finds programs posing as parts of llmantivirus: fake
// tray, dashboard or guardian records (which could silence alerts, put a
// fake page in the alert popup, or stop real guardians from being
// replaced), and other programs holding llmantivirus's lock files.
package impostor

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/CarterCole/llmantivirus/internal/alerts"
	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/selfid"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
	"github.com/CarterCole/llmantivirus/internal/trayctl"
)

// Claim is a process caught posing as llmantivirus.
type Claim struct {
	PID  int32
	What string
}

// Find checks every place another program could pose as llmantivirus.
func Find(cfg *config.Config) []Claim {
	var out []Claim
	add := func(pid int32, format string, a ...any) {
		if pid > 0 && pid != int32(os.Getpid()) {
			out = append(out, Claim{pid, fmt.Sprintf(format, a...)})
		}
	}
	if pid := trayctl.Claimant(cfg.Home); pid != 0 && fresh(trayctl.Path(cfg.Home), pid) {
		if ok, why := selfid.VerifyRole(int32(pid), "tray"); !ok {
			add(int32(pid), "pid %d is recorded as llmantivirus's alert tray but isn't it (%s): this would silence alerts", pid, why)
		}
	}
	if pid, url := alerts.DashboardClaim(cfg.Home); pid != 0 && sysutil.Alive(pid) && fresh(filepath.Join(cfg.Home, "dashboard.json"), pid) {
		port := alerts.DashboardPort(url)
		if ok, why := selfid.Verify(int32(pid)); !ok {
			add(int32(pid), "pid %d is recorded as llmantivirus's dashboard but isn't llmantivirus (%s)", pid, why)
		} else if port != 0 && !selfid.Listens(int32(pid), port) {
			if owner := selfid.PortOwner(port); owner != 0 {
				if ok, _ := selfid.Verify(owner); !ok {
					add(owner, "pid %d serves %s, which is recorded as llmantivirus's dashboard: a fake page for the alert popup", owner, url)
				}
			}
		}
	}
	members := filepath.Join(cfg.GuardDir(), "members")
	ents, _ := os.ReadDir(members)
	for _, e := range ents {
		var h struct {
			PID int   `json:"pid"`
			TS  int64 `json:"ts"`
		}
		b, err := os.ReadFile(filepath.Join(members, e.Name()))
		if err != nil || json.Unmarshal(b, &h) != nil || !sysutil.Alive(h.PID) || time.Now().Unix()-h.TS > 15 {
			continue
		}
		if ok, why := selfid.VerifyRole(int32(h.PID), "guard", "--member"); !ok {
			add(int32(h.PID), "pid %d writes heartbeats as an under-attack guardian but isn't one (%s): this would stop real guardians being replaced", h.PID, why)
		}
	}
	for _, lock := range []string{trayctl.LockPath(cfg.Home), filepath.Join(cfg.GuardDir(), "leader.lock"), filepath.Join(cfg.GuardDir(), "spawn.lock")} {
		for _, pid := range Holders(lock) {
			if ok, why := selfid.Verify(pid); !ok {
				add(pid, "pid %d holds llmantivirus's lock file %s but isn't llmantivirus (%s): this would block the real one", pid, filepath.Base(lock), why)
			}
		}
	}
	return out
}

// fresh reports whether a record naming pid was written while that process
// was running. A record older than the process is stale (its writer died
// and the PID was reused), so it is removed rather than blamed on whoever
// has the PID now.
func fresh(record string, pid int) bool {
	st, err := os.Stat(record)
	if err != nil {
		return false
	}
	p, err := process.NewProcess(int32(pid))
	if err != nil {
		return false
	}
	created, err := p.CreateTime()
	if err != nil {
		return true
	}
	if st.ModTime().Add(2 * time.Second).Before(time.UnixMilli(created)) {
		_ = os.Remove(record)
		return false
	}
	return true
}

// Holders lists the processes that have a file open (macOS and Linux).
func Holders(path string) []int32 {
	if runtime.GOOS == "windows" {
		return nil
	}
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	r := sysutil.Run(10*time.Second, "lsof", "-t", "--", path)
	var out []int32
	for _, f := range strings.Fields(r.Stdout) {
		if n, err := strconv.Atoi(f); err == nil {
			out = append(out, int32(n))
		}
	}
	return out
}
