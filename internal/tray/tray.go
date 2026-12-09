// Package tray is the menu-bar (macOS) / notification-area (Windows) icon.
// It is how llmantivirus alerts: the icon shows the protection status, and
// a new incident pops up its panel (macOS) or a balloon from the icon
// (Windows) with the details and the Approve / Dismiss / Undo buttons.
package tray

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/alerts"
	"github.com/CarterCole/llmantivirus/internal/app"
	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/dashboard"
	"github.com/CarterCole/llmantivirus/internal/guard"
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/scan"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
	"github.com/CarterCole/llmantivirus/internal/trayctl"
)

// ErrRunning means another tray already serves this home folder.
var ErrRunning = errors.New("the llmantivirus tray is already running")

// Icon levels.
const (
	LevelOff       = 0 // nothing is monitoring
	LevelOK        = 1 // monitoring, nothing pending
	LevelAttention = 2 // incidents need a decision
	LevelAttack    = 3 // under-attack mode
)

type tray struct {
	a    *app.App
	own  *dashboard.Dashboard
	p    platform
	last string // last state, to avoid redundant updates
}

// Run shows the tray until the user quits it. It must be called from the
// main goroutine.
func Run(cfg *config.Config) error {
	lock, err := os.OpenFile(trayctl.LockPath(cfg.Home), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if !sysutil.TryLock(lock) {
		return ErrRunning
	}
	trayctl.Announce(cfg.Home)
	defer os.Remove(trayctl.Path(cfg.Home))
	a, err := app.Build(cfg, false)
	if err != nil {
		return err
	}
	a.Alerter.Quiet = true
	// Its own dashboard serves the panel whenever no monitor is running.
	own := dashboard.New(a, cfg.DashboardPort+40)
	own.Private = true
	own.ScanFn = func() {
		scan.Run(context.Background(), a, []string{config.Expand("~/Downloads")}, scan.Options{Processes: true, Persistence: true, Network: true})
	}
	if err := own.Start(); err != nil {
		return err
	}
	defer own.Stop()
	t := &tray{a: a, own: own}
	return t.p.run(t.loop)
}

func (t *tray) urls() (popup, full string) {
	base := alerts.LiveDashboard(t.a.Cfg.Home)
	if base == "" {
		base = t.own.URL()
	}
	if strings.Contains(base, "?") {
		return base + "&popup=1", base
	}
	return base + "?popup=1", base
}

func (t *tray) refresh() {
	live := guard.Dir(t.a.Cfg.GuardDir()).Live()
	counts := t.a.Store.Counts()
	pending := counts[model.StatusNeedsApproval] + counts[model.StatusOpen]
	monitoring := alerts.LiveDashboard(t.a.Cfg.Home) != ""
	level, tip := LevelOff, "llmantivirus: not monitoring (start it with: llmantivirus monitor)"
	switch {
	case len(live) > 0:
		level, tip = LevelAttack, fmt.Sprintf("llmantivirus: UNDER ATTACK mode, %d guardians running", len(live))
	case pending > 0:
		level, tip = LevelAttention, fmt.Sprintf("llmantivirus: %d incident(s) need your decision", pending)
	case monitoring:
		level, tip = LevelOK, "llmantivirus: protecting this computer"
	}
	if pending > 0 && level == LevelAttack {
		tip += fmt.Sprintf("; %d incident(s) need your decision", pending)
	}
	popup, full := t.urls()
	if s := fmt.Sprint(level, tip, popup); s != t.last {
		t.last = s
		t.p.setState(level, tip)
		t.p.setURLs(popup, full)
	}
}

func (t *tray) show(id, title, body string) {
	popup, _ := t.urls()
	if id != "" {
		popup += "#" + id
	}
	t.p.popup(popup, title, body)
}

func (t *tray) handle(e alerts.Event) {
	switch {
	case e.Type == "incident" && !e.Update && e.Incident != nil:
		inc := e.Incident
		t.show(inc.ID, "llmantivirus: "+alerts.Headline(inc), inc.Verdict.ThreatName+" — "+inc.Finding.Title)
	case e.Type == "log" && e.Level == "error" && (strings.HasPrefix(e.Message, "ATTACK") || strings.HasPrefix(e.Message, "SETTINGS") || strings.HasPrefix(e.Message, "STOP")):
		t.show("", "llmantivirus: under attack", e.Message)
	case e.Type == "test":
		t.show("", "llmantivirus", "Popups from the tray icon are working.")
	}
}

// loop follows events.jsonl (written by every llmantivirus process) and
// keeps the icon current.
func (t *tray) loop() {
	path := t.a.Cfg.EventsPath()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	// Show what happened in the moments before the tray started (it is
	// usually started by the alert it should show).
	recentFrom(f, time.Now().Add(-45*time.Second), t.handle)
	r := bufio.NewReader(f)
	var partial string
	lastRefresh := time.Time{}
	for {
		line, err := r.ReadString('\n')
		if err == nil {
			line = partial + line
			partial = ""
			var e alerts.Event
			if json.Unmarshal([]byte(line), &e) == nil {
				t.handle(e)
			}
			continue
		}
		partial += line
		if time.Since(lastRefresh) > 3*time.Second {
			lastRefresh = time.Now()
			t.refresh()
		}
		time.Sleep(400 * time.Millisecond)
	}
}

// recentFrom replays the last events newer than since (the latest incident
// only), leaving f at the end.
func recentFrom(f *os.File, since time.Time, fn func(alerts.Event)) {
	st, err := f.Stat()
	if err != nil {
		return
	}
	start := max(0, st.Size()-256*1024)
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return
	}
	b, _ := io.ReadAll(f)
	var latest *alerts.Event
	for _, line := range strings.Split(string(b), "\n") {
		var e alerts.Event
		if json.Unmarshal([]byte(line), &e) != nil || e.TS < float64(since.Unix()) {
			continue
		}
		if (e.Type == "incident" && !e.Update) || e.Type == "test" {
			latest = &e
		}
	}
	if latest != nil {
		fn(*latest)
	}
}
