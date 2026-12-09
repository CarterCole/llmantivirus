// Package alerts tells the user what happened: the terminal, an append-only
// events.jsonl log (which the under-attack console and other guardians tail),
// desktop notifications, critical pop-ups and the live dashboard feed.
package alerts

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/model"
)

// Event is one line of events.jsonl and one dashboard message.
type Event struct {
	Type     string          `json:"type"` // log, incident, status
	TS       float64         `json:"ts"`
	Level    string          `json:"level,omitempty"`
	Message  string          `json:"message,omitempty"`
	Update   bool            `json:"update,omitempty"`
	Incident *model.Incident `json:"incident,omitempty"`
	PID      int             `json:"pid,omitempty"` // which llmantivirus process wrote it
}

// Activity is the one-line form shown in the dashboard's activity log.
type Activity struct {
	TS      float64 `json:"ts"`
	Level   string  `json:"level"`
	Message string  `json:"message"`
}

// ActivityLine returns the one-line form of an event, if it has one.
func ActivityLine(e Event) (Activity, bool) {
	switch {
	case e.Type == "log":
		return Activity{e.TS, e.Level, e.Message}, true
	case e.Type == "incident" && !e.Update && e.Incident != nil:
		return Activity{e.TS, "warning", fmt.Sprintf("Incident %s: %s (%s)", e.Incident.ID, e.Incident.Title, e.Incident.Status)}, true
	}
	return Activity{}, false
}

// Bus fans live events out to dashboard subscribers.
type Bus struct {
	mu     sync.Mutex
	subs   map[chan Event]bool
	recent []Activity
}

// NewBus makes an empty bus.
func NewBus() *Bus { return &Bus{subs: map[chan Event]bool{}} }

// Publish sends an event to every subscriber without blocking.
func (b *Bus) Publish(e Event) {
	if e.TS == 0 {
		e.TS = model.Now()
	}
	b.mu.Lock()
	if a, ok := ActivityLine(e); ok {
		b.recent = append(b.recent, a)
		if len(b.recent) > 150 {
			b.recent = b.recent[len(b.recent)-150:]
		}
	}
	for ch := range b.subs {
		select {
		case ch <- e:
		default:
		}
	}
	b.mu.Unlock()
}

// Subscribe returns a channel of events.
func (b *Bus) Subscribe() chan Event {
	ch := make(chan Event, 200)
	b.mu.Lock()
	b.subs[ch] = true
	b.mu.Unlock()
	return ch
}

// Unsubscribe stops a subscription.
func (b *Bus) Unsubscribe(ch chan Event) {
	b.mu.Lock()
	delete(b.subs, ch)
	b.mu.Unlock()
}

// Recent returns activity so far, oldest first.
func (b *Bus) Recent() []Activity {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Activity(nil), b.recent...)
}

// Terminal styling.
const (
	Reset = "\033[0m"
	Dim   = "\033[2m"
	Bold  = "\033[1m"
)

var sevColor = map[string]string{"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[1;33m", "low": "\033[36m", "info": "\033[37m"}
var statusIcon = map[string]string{"done": "✔", "dry_run": "◌", "skipped": "–", "failed": "✘"}

// Alerter writes alerts everywhere they should go.
type Alerter struct {
	cfg          *config.Config
	Bus          *Bus
	Console      bool // print to Out
	Out          io.Writer
	Color        bool
	DashboardURL string
	Quiet        bool                     // no desktop notifications (followers in under-attack mode)
	Incidents    func() []*model.Incident // for the report a click opens
	Tray         func() bool              // starts the tray if needed; true when one shows alerts
	mu           sync.Mutex
}

// New builds an alerter.
func New(cfg *config.Config, bus *Bus, console bool) *Alerter {
	if bus == nil {
		bus = NewBus()
	}
	appHome = cfg.Home
	if exe, err := os.Executable(); err == nil {
		appExe = exe
	}
	return &Alerter{cfg: cfg, Bus: bus, Console: console, Out: os.Stdout, Color: isTerminal(os.Stdout)}
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == ""
}

// C colours text when colour is on.
func (a *Alerter) C(code, text string) string {
	if !a.Color {
		return text
	}
	return code + text + Reset
}

func (a *Alerter) write(e Event) {
	e.PID = os.Getpid()
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	f, err := os.OpenFile(a.cfg.EventsPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	f.Close()
}

// Info logs a line.
func (a *Alerter) Info(level, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	e := Event{Type: "log", Level: level, Message: msg, TS: model.Now()}
	a.write(e)
	a.Bus.Publish(e)
	if a.Console {
		color := map[string]string{"warning": "\033[33m", "error": "\033[31m", "action": "\033[32m"}[level]
		if color == "" {
			color = Dim
		}
		a.mu.Lock()
		fmt.Fprintln(a.Out, a.C(color, "["+time.Now().Format("15:04:05")+"] "+msg))
		a.mu.Unlock()
	}
}

// Incident reports a new or updated incident.
func (a *Alerter) Incident(inc *model.Incident, update bool) {
	e := Event{Type: "incident", Update: update, Incident: inc, TS: model.Now()}
	a.write(e)
	a.Bus.Publish(e)
	if a.Console {
		a.mu.Lock()
		fmt.Fprintln(a.Out, Render(inc, a.C))
		a.mu.Unlock()
	}
	if a.cfg.Notify && !a.Quiet {
		go a.notify(inc)
	}
}

// Headline is the one-line status of an incident.
func Headline(inc *model.Incident) string {
	v := inc.Verdict
	switch inc.Status {
	case model.StatusMitigated:
		return "Threat neutralized"
	case model.StatusPartial:
		return "Threat partly contained"
	case model.StatusNeedsApproval:
		if v.Verdict == "malicious" {
			return "Threat found — your approval needed"
		}
		return "Suspicious activity — review needed"
	case model.StatusDryRun:
		return "Threat found (dry run — nothing changed)"
	}
	if v.Verdict == "malicious" {
		return "Threat detected"
	}
	return "Suspicious activity detected"
}

// Who names the source of a verdict.
func Who(v model.Verdict) string {
	switch v.Source {
	case "llm":
		return "AI analyst (" + v.Model + ")"
	case "cache":
		return "AI analyst (cached verdict)"
	case "signature":
		return "signature match"
	case "heuristic":
		return "llmantivirus rules"
	}
	return v.Source
}

// Render formats an incident for a terminal.
func Render(inc *model.Incident, c func(code, text string) string) string {
	v, f := inc.Verdict, inc.Finding
	var b strings.Builder
	fmt.Fprintf(&b, "\n%s %s: %s  %s\n", c(sevColor[inc.Severity], " "+strings.ToUpper(inc.Severity)+" "), c(Bold, Headline(inc)), v.ThreatName, c(Dim, inc.ID))
	fmt.Fprintf(&b, "  %s\n", f.Title)
	fmt.Fprintf(&b, "  Verdict: %s (%.0f%% confidence, %s) · rule score %d/100\n", v.Verdict, v.Confidence*100, Who(v), f.Score())
	if v.Summary != "" {
		fmt.Fprintf(&b, "  Why: %s\n", v.Summary)
	}
	if v.InjectionDetected {
		b.WriteString(c("\033[35m", "  ⚠ The sample contained text trying to manipulate the AI analyst.") + "\n")
	}
	for _, n := range inc.Notes {
		fmt.Fprintf(&b, "  %s\n", c("\033[33m", "! "+n))
	}
	if len(inc.Actions) > 0 {
		b.WriteString(c(Bold, "  What llmantivirus did:") + "\n")
		for _, a := range inc.Actions {
			fmt.Fprintf(&b, "    %s %s\n", statusIcon[a.Status], a.Detail)
		}
	}
	if pend := Pending(inc); len(pend) > 0 {
		b.WriteString(c(Bold, "  Recommended actions (not yet taken):") + "\n")
		for _, p := range pend {
			fmt.Fprintf(&b, "    • %s\n", p)
		}
		fmt.Fprintf(&b, "    Approve with: llmantivirus incidents approve %s\n", inc.ID)
	}
	if len(v.UserSteps) > 0 {
		b.WriteString(c(Bold, "  What you should do:") + "\n")
		for i, s := range v.UserSteps {
			fmt.Fprintf(&b, "    %d. %s\n", i+1, s)
		}
	}
	for _, a := range inc.Actions {
		if a.Reversible && a.Status == "done" {
			b.WriteString(c(Dim, "  False alarm? Undo with: llmantivirus incidents revert "+inc.ID) + "\n")
			break
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// Pending lists planned actions that haven't run.
func Pending(inc *model.Incident) []string {
	done := map[string]bool{}
	for _, a := range inc.Actions {
		if a.Status == "done" && a.Action != model.ActSuspendProcess {
			done[a.Action+a.Target] = true
		}
	}
	var out []string
	for _, p := range inc.Planned {
		if done[p.Action+p.Target] {
			continue
		}
		if art := inc.Finding.Artifact(p.Target); art != nil {
			out = append(out, strings.ReplaceAll(p.Action, "_", " ")+" → "+art.Describe())
		}
	}
	if inc.Status == model.StatusMitigated {
		return nil
	}
	return out
}

// notify pops the alert up from the tray icon (the tray follows
// events.jsonl), starting the tray if needed; where there is no tray it
// falls back to a desktop notification.
func (a *Alerter) notify(inc *model.Incident) {
	if a.Tray != nil && a.Tray() {
		return
	}
	title, sub, body := notifyBody(inc)
	Notify(title, sub, body, inc.ID)
}

// Test pops up a test alert from the tray icon. It reports whether a tray
// is available.
func (a *Alerter) Test() bool {
	ok := a.Tray != nil && a.Tray()
	e := Event{Type: "test", TS: model.Now(), Message: "test alert"}
	a.write(e)
	a.Bus.Publish(e)
	if !ok {
		Notify("llmantivirus test alert", "", "Alerts are working.", "")
	}
	return ok
}
