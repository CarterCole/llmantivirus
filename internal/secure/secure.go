// Package secure implements `llmantivirus --secure`: an interactive
// lockdown. Every step explains the risk, shows the current and proposed
// setting and needs a yes before anything changes. The exact original
// values are saved first, and `secure --restore` puts them back and checks
// that they read back identical.
package secure

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/config"
)

// Value is one setting exactly as found: whether it existed, its type and
// its data, so it can be put back byte for byte.
type Value struct {
	Exists bool   `json:"exists"`
	Type   string `json:"type,omitempty"`
	Data   string `json:"data,omitempty"`
}

// Step is one lockdown change.
type Step struct {
	ID     string
	Title  string
	Why    string // the risk, in plain English
	Admin  bool   // needs sudo / Administrator
	Advice string // set for checks that only tell the user what to do
	// Ask defaults to No: for changes that might break something the user
	// relies on (they still get recommended, with the reason).
	CarefulDefault bool
	// State reports whether it is already secure, and the current and
	// proposed settings in words.
	State func() (ok bool, now, want string)
	// Save reads the exact values Apply will change.
	Save    func() (map[string]Value, error)
	Apply   func() error
	Restore func(orig map[string]Value) error
	// Warn returns extra caution for the prompt ("" for none).
	Warn func() string
	// Interactive steps run a system tool that asks for the user's password.
	Interactive bool
}

// Change is a step that was applied, with what it replaced.
type Change struct {
	ID       string           `json:"id"`
	Title    string           `json:"title"`
	At       float64          `json:"at"`
	Was      string           `json:"was"`
	Now      string           `json:"now"`
	Original map[string]Value `json:"original"`
	Status   string           `json:"status"` // applying, applied, restored, failed
	Restored float64          `json:"restored,omitempty"`
	Admin    bool             `json:"admin,omitempty"`
}

// Record is the list of changes, kept where only the account that made
// them can write.
type Record struct {
	path    string
	Changes []*Change `json:"changes"`
}

// RecordPath is where changes are recorded: the system-wide folder for
// administrator changes, the user's own folder otherwise.
func RecordPath(home string) string { return filepath.Join(home, "secure.json") }

func loadRecord(path string) *Record {
	r := &Record{path: path}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, r)
	}
	return r
}

func (r *Record) save() error {
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	tmp := r.path + ".tmp"
	// Readable by everyone (it only holds settings, and the original
	// values of files that are themselves world-readable), so that
	// `secure --status` works without sudo.
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, r.path)
}

// steps is replaced in tests.
var steps = Steps

// records returns the records this process can see: its own, the
// system-wide one (administrator changes), and when it runs under sudo,
// the invoking user's.
func records(cfg *config.Config) []*Record {
	paths := []string{RecordPath(cfg.Home)}
	if sys := RecordPath(systemHome()); sys != paths[0] {
		paths = append(paths, sys)
	}
	if u := os.Getenv("SUDO_USER"); u != "" && runtime.GOOS != "windows" {
		if acct, err := user.Lookup(u); err == nil {
			var p string
			if runtime.GOOS == "darwin" {
				p = filepath.Join(acct.HomeDir, "Library", "Application Support", "llmantivirus")
			} else {
				p = filepath.Join(acct.HomeDir, ".local", "share", "llmantivirus")
			}
			if p != cfg.Home {
				paths = append(paths, RecordPath(p))
			}
		}
	}
	var out []*Record
	for _, p := range paths {
		out = append(out, loadRecord(p))
	}
	return out
}

// systemHome is where an administrator's llmantivirus keeps its state.
func systemHome() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(os.Getenv("ProgramData"), "llmantivirus")
	case "darwin":
		return "/Library/Application Support/llmantivirus"
	}
	return "/var/lib/llmantivirus"
}

// UI is the terminal conversation.
type UI struct {
	In    *bufio.Reader
	Out   io.Writer
	Color func(code, s string) string
}

func (u *UI) say(format string, a ...any) { fmt.Fprintf(u.Out, format+"\n", a...) }

// ask returns y, n or q.
func (u *UI) ask(q string, def bool) string {
	hint := "[y/N/q]"
	if def {
		hint = "[Y/n/q]"
	}
	for {
		fmt.Fprintf(u.Out, "  %s %s ", q, hint)
		line, err := u.In.ReadString('\n')
		a := strings.ToLower(strings.TrimSpace(line))
		switch {
		case a == "" && err == nil && def, a == "y", a == "yes":
			return "y"
		case a == "" && err == nil, a == "n", a == "no":
			return "n"
		case a == "q", a == "quit", err != nil:
			return "q"
		}
	}
}

// ErrNotInteractive means there is nobody to ask.
var ErrNotInteractive = errors.New("--secure asks before every change, so it needs an interactive terminal")

// Run walks through the lockdown. only limits it to some step IDs.
func Run(cfg *config.Config, ui *UI, interactive bool, only []string) error {
	if !interactive {
		return ErrNotInteractive
	}
	rec := loadRecord(RecordPath(cfg.Home))
	steps := steps()
	admin := config.IsAdmin()
	c := ui.Color
	ui.say("%s", c("\033[1m", "llmantivirus --secure: lock down this "+machine()))
	ui.say("Each change is explained and needs your OK. The original settings are saved first, so")
	ui.say("%s puts everything back exactly as it was.", c("\033[1m", "llmantivirus secure --restore"))
	if !admin {
		ui.say(c("\033[33m", "Not running as administrator: system-wide settings will be listed but skipped (%s to include them)."), sudoHint())
	}
	ui.say("")
	var applied, skippedAdmin, declined, already int
	for i, s := range steps {
		if len(only) > 0 && !slices.Contains(only, s.ID) {
			continue
		}
		ok, now, want := s.State()
		head := fmt.Sprintf("[%d/%d] %s", i+1, len(steps), s.Title)
		if ok {
			already++
			ui.say("%s %s %s", c("\033[32m", "✔"), head, c("\033[2m", "("+now+")"))
			continue
		}
		if s.Advice != "" {
			ui.say("%s %s", c("\033[33m", "!"), head)
			ui.say("    Now: %s", now)
			ui.say("    %s", wrap(s.Why, 4))
			ui.say("    What to do: %s", wrap(s.Advice, 4))
			ui.say("")
			continue
		}
		if s.Admin && !admin {
			skippedAdmin++
			ui.say("%s %s %s", c("\033[33m", "–"), head, c("\033[2m", "(now: "+now+"; needs administrator rights, skipped)"))
			continue
		}
		ui.say("%s %s", c("\033[1;36m", "?"), c("\033[1m", head))
		ui.say("    Why: %s", wrap(s.Why, 9))
		ui.say("    Now: %s  →  Proposed: %s", c("\033[33m", now), c("\033[32m", want))
		if s.Warn != nil {
			if w := s.Warn(); w != "" {
				ui.say("    %s %s", c("\033[1;33m", "Caution:"), wrap(w, 13))
			}
		}
		if s.Interactive {
			ui.say("    %s", c("\033[2m", "(the system will ask for your login password itself)"))
		}
		switch ui.ask("Apply this change?", !s.CarefulDefault) {
		case "q":
			ui.say("Stopped. Nothing else was changed.")
			return summary(ui, applied, declined, skippedAdmin, already)
		case "n":
			declined++
			ui.say("")
			continue
		}
		orig, err := s.Save()
		if err != nil {
			ui.say("    %s couldn't read the current setting exactly (%v), so it was left alone.", c("\033[31m", "✘"), err)
			continue
		}
		ch := &Change{ID: s.ID, Title: s.Title, At: float64(time.Now().Unix()), Was: now, Now: want, Original: orig, Status: "applying", Admin: s.Admin}
		rec.Changes = append(rec.Changes, ch)
		if err := rec.save(); err != nil { // never change anything we can't put back
			rec.Changes = rec.Changes[:len(rec.Changes)-1]
			ui.say("    %s couldn't save the original setting (%v), so nothing was changed.", c("\033[31m", "✘"), err)
			continue
		}
		err = s.Apply()
		okNow, nowAfter, _ := s.State()
		if err != nil || !okNow {
			why := "it didn't take effect"
			if err != nil {
				why = err.Error()
			}
			// Undo anything half-done.
			_ = s.Restore(orig)
			ch.Status = "failed"
			_ = rec.save()
			ui.say("    %s couldn't change it: %s (left as it was)", c("\033[31m", "✘"), why)
			ui.say("")
			continue
		}
		ch.Status, ch.Now = "applied", nowAfter
		_ = rec.save()
		applied++
		ui.say("    %s done: %s", c("\033[32m", "✔"), nowAfter)
		ui.say("")
	}
	return summary(ui, applied, declined, skippedAdmin, already)
}

func summary(ui *UI, applied, declined, skippedAdmin, already int) error {
	ui.say("%d change(s) applied, %d declined, %d already secure, %d skipped (need administrator rights).", applied, declined, already, skippedAdmin)
	if applied > 0 {
		ui.say("Undo them any time with: llmantivirus secure --restore")
	}
	if skippedAdmin > 0 {
		ui.say("For the skipped ones: %s", sudoHint())
	}
	return nil
}

// Check reports every step's current state and changes nothing.
func Check(ui *UI) (weak int) {
	c := ui.Color
	for _, s := range steps() {
		ok, now, want := s.State()
		switch {
		case ok:
			ui.say("%s %-20s %s %s", c("\033[32m", "✔"), s.ID, s.Title, c("\033[2m", "("+now+")"))
		default:
			weak++
			extra := ""
			if s.Advice != "" {
				extra = ", change it yourself"
			} else if s.Admin {
				extra = ", needs admin"
			}
			ui.say("%s %-20s %s %s", c("\033[33m", "✘"), s.ID, s.Title, c("\033[33m", "(now: "+now+"; recommended: "+want+extra+")"))
		}
	}
	return weak
}

// Status lists the recorded changes.
func Status(cfg *config.Config, ui *UI) {
	n := 0
	for _, r := range records(cfg) {
		for _, ch := range r.Changes {
			n++
			when := time.Unix(int64(ch.At), 0).Format("Jan 2 15:04")
			ui.say("%-9s %s  %s: %s → %s", ch.Status, when, ch.Title, ch.Was, ch.Now)
		}
	}
	if n == 0 {
		ui.say("llmantivirus --secure hasn't changed anything on this computer.")
	}
}

// Restore puts back the original settings of every applied change (or
// only the given IDs), newest first, after asking.
func Restore(cfg *config.Config, ui *UI, interactive bool, only []string, confirm func() error) error {
	if !interactive {
		return errors.New("restore asks before changing anything, so it needs an interactive terminal")
	}
	byID := map[string]Step{}
	for _, s := range steps() {
		byID[s.ID] = s
	}
	type item struct {
		r  *Record
		ch *Change
	}
	var todo []item
	for _, r := range records(cfg) {
		for i := len(r.Changes) - 1; i >= 0; i-- {
			ch := r.Changes[i]
			if (ch.Status == "applied" || ch.Status == "applying") && (len(only) == 0 || slices.Contains(only, ch.ID)) {
				todo = append(todo, item{r, ch})
			}
		}
	}
	c := ui.Color
	if len(todo) == 0 {
		ui.say("Nothing to restore: no changes from llmantivirus --secure are in place.")
		return nil
	}
	ui.say("%s", c("\033[1m", "These settings will go back to exactly what they were before llmantivirus --secure:"))
	for i, it := range todo {
		ui.say("  %d. %s: %s → back to %s  %s", i+1, it.ch.Title, it.ch.Now, it.ch.Was, c("\033[2m", "(changed "+time.Unix(int64(it.ch.At), 0).Format("Jan 2 15:04")+")"))
	}
	if ui.ask("Restore them?", false) != "y" {
		ui.say("Nothing was changed.")
		return nil
	}
	if confirm != nil {
		if err := confirm(); err != nil {
			ui.say("Nothing was changed: %v", err)
			return err
		}
	}
	admin := config.IsAdmin()
	failed := 0
	for _, it := range todo {
		s, ok := byID[it.ch.ID]
		if !ok {
			ui.say("  %s %s: this version of llmantivirus doesn't know how to restore it", c("\033[31m", "✘"), it.ch.Title)
			failed++
			continue
		}
		if s.Admin && !admin {
			ui.say("  %s %s: needs administrator rights (%s)", c("\033[33m", "–"), it.ch.Title, sudoHint())
			failed++
			continue
		}
		if it.ch.Status == "applied" {
			if okNow, nowDesc, _ := s.State(); !okNow {
				ui.say("  %s %s was changed again since (now: %s).", c("\033[33m", "!"), it.ch.Title, nowDesc)
				if ui.ask("Put back the original anyway?", false) != "y" {
					continue
				}
			}
		}
		if err := s.Restore(it.ch.Original); err != nil {
			ui.say("  %s %s: %v", c("\033[31m", "✘"), it.ch.Title, err)
			failed++
			continue
		}
		after, err := s.Save()
		if err == nil && !maps.EqualFunc(after, it.ch.Original, func(a, b Value) bool { return a == b }) {
			ui.say("  %s %s: restored, but it reads back differently (%v, was %v)", c("\033[33m", "!"), it.ch.Title, after, it.ch.Original)
		} else {
			ui.say("  %s %s: back to %s (verified identical to the original)", c("\033[32m", "✔"), it.ch.Title, it.ch.Was)
		}
		it.ch.Status, it.ch.Restored = "restored", float64(time.Now().Unix())
		if err := it.r.save(); err != nil {
			ui.say("    (couldn't update %s: %v)", it.r.path, err)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d setting(s) couldn't be restored", failed)
	}
	return nil
}

func machine() string {
	switch runtime.GOOS {
	case "darwin":
		return "Mac"
	case "windows":
		return "PC"
	}
	return "computer"
}

func sudoHint() string {
	if runtime.GOOS == "windows" {
		return "run llmantivirus --secure from an Administrator terminal"
	}
	return "run: sudo llmantivirus --secure"
}

// wrap indents continuation lines of a long paragraph.
func wrap(s string, indent int) string {
	words := strings.Fields(s)
	var b strings.Builder
	col := indent
	for i, w := range words {
		if i > 0 {
			if col+len(w)+1 > 100 {
				b.WriteString("\n" + strings.Repeat(" ", indent))
				col = indent
			} else {
				b.WriteString(" ")
				col++
			}
		}
		b.WriteString(w)
		col += len(w)
	}
	return b.String()
}

func fileValue(p string) (map[string]Value, error) {
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return map[string]Value{p: {}}, nil
	}
	if err != nil {
		return nil, err
	}
	return map[string]Value{p: {Exists: true, Type: "file", Data: string(b)}}, nil
}

func restoreFile(p string, orig map[string]Value) error {
	v, ok := orig[p]
	if !ok {
		return nil
	}
	if !v.Exists {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return os.WriteFile(p, []byte(v.Data), 0o644)
}
