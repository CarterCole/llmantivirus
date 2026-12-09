// Package authlog watches remote logins (SSH everywhere, plus Remote
// Desktop on Windows): brute-force attempts, a success after many
// failures, logins from addresses never seen before, and root logins.
package authlog

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/CarterCole/llmantivirus/internal/model"
)

// Event is one login attempt.
type Event struct {
	Time    time.Time
	Kind    string // fail, accept
	User    string
	IP      string
	Method  string // password, publickey, keyboard-interactive, rdp, ...
	Service string // ssh, rdp
	Invalid bool   // the user name doesn't exist
	Raw     string
}

var (
	reFail    = regexp.MustCompile(`Failed (\S+) for (invalid user )?(\S*) from ([0-9a-fA-F:.]+) port \d+`)
	reAccept  = regexp.MustCompile(`Accepted (\S+) for (\S+) from ([0-9a-fA-F:.]+) port \d+`)
	reInvalid = regexp.MustCompile(`Invalid user (\S*) from ([0-9a-fA-F:.]+)`)
	reMaxAuth = regexp.MustCompile(`maximum authentication attempts exceeded for (invalid user )?(\S*) from ([0-9a-fA-F:.]+)`)
	rePAM     = regexp.MustCompile(`authentication (?:error|failure).*?(?:user=|for )(\S+).*?(?:rhost=| from )([0-9a-fA-F:.]+)`)
)

// Parse reads an OpenSSH log message (the same wording on macOS, Linux
// and Windows).
func Parse(msg string, t time.Time) (Event, bool) {
	e := Event{Time: t, Service: "ssh", Raw: strings.TrimSpace(msg)}
	switch {
	case reAccept.MatchString(msg):
		m := reAccept.FindStringSubmatch(msg)
		e.Kind, e.Method, e.User, e.IP = "accept", m[1], m[2], m[3]
	case reFail.MatchString(msg):
		m := reFail.FindStringSubmatch(msg)
		e.Kind, e.Method, e.Invalid, e.User, e.IP = "fail", m[1], m[2] != "", m[3], m[4]
	case reMaxAuth.MatchString(msg):
		m := reMaxAuth.FindStringSubmatch(msg)
		e.Kind, e.Invalid, e.User, e.IP = "fail", m[1] != "", m[2], m[3]
	case reInvalid.MatchString(msg):
		m := reInvalid.FindStringSubmatch(msg)
		e.Kind, e.Invalid, e.User, e.IP = "fail", true, m[1], m[2]
	case rePAM.MatchString(msg):
		m := rePAM.FindStringSubmatch(msg)
		e.Kind, e.Method, e.User, e.IP = "fail", "password", m[1], m[2]
	default:
		return e, false
	}
	if net.ParseIP(e.IP) == nil {
		return e, false
	}
	return e, true
}

// Public reports an internet address (not loopback, private or link-local).
func Public(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil || p.IsLoopback() || p.IsPrivate() || p.IsLinkLocalUnicast() || p.IsUnspecified() {
		return false
	}
	_, cgnat, _ := net.ParseCIDR("100.64.0.0/10")
	return !cgnat.Contains(p)
}

// Thresholds.
const (
	BruteForce      = 10 // failures from one address in the window
	HeavyBruteForce = 30
	FailsBeforeHit  = 5 // failures before a success makes it suspicious
)

// Watcher remembers recent attempts and addresses that have logged in.
type Watcher struct {
	mu     sync.Mutex
	path   string // known sources file
	known  map[string]float64
	recent []Event
	window time.Duration
}

// NewWatcher keeps its list of known sources in dir.
func NewWatcher(dir string) *Watcher {
	w := &Watcher{path: filepath.Join(dir, "login_sources.json"), known: map[string]float64{}, window: 15 * time.Minute}
	if b, err := os.ReadFile(w.path); err == nil {
		_ = json.Unmarshal(b, &w.known)
	}
	return w
}

func (w *Watcher) save() {
	b, _ := json.MarshalIndent(w.known, "", "  ")
	_ = os.WriteFile(w.path, b, 0o600)
}

// Known reports whether ip has logged in successfully before.
func (w *Watcher) Known(ip string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.known[ip]
	return ok
}

type stats struct {
	fails, invalid int
	users          map[string]int
	first, last    time.Time
	services       map[string]bool
	samples        []string
}

// Add takes new events and returns findings about them. learn records
// successful sources as known (false for a one-off scan of old logs, so
// that an attacker's login isn't learned as normal before it's reported).
func (w *Watcher) Add(events []Event, now time.Time, learn bool) []*model.Finding {
	w.mu.Lock()
	defer w.mu.Unlock()
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
	w.recent = append(w.recent, events...)
	cut := now.Add(-w.window)
	k := 0
	for _, e := range w.recent {
		if !e.Time.Before(cut) {
			w.recent[k] = e
			k++
		}
	}
	w.recent = w.recent[:k]
	byIP := map[string]*stats{}
	for _, e := range w.recent {
		if e.Kind != "fail" {
			continue
		}
		s := byIP[e.IP]
		if s == nil {
			s = &stats{users: map[string]int{}, services: map[string]bool{}, first: e.Time}
			byIP[e.IP] = s
		}
		s.fails++
		if e.Invalid {
			s.invalid++
		}
		s.users[e.User]++
		s.services[e.Service] = true
		s.last = e.Time
		if len(s.samples) < 5 {
			s.samples = append(s.samples, e.Raw)
		}
	}
	var out []*model.Finding
	for ip, s := range byIP {
		if s.fails < BruteForce {
			continue
		}
		score := 60
		if s.fails >= HeavyBruteForce {
			score = 75
		}
		f := finding("bruteforce", ip, fmt.Sprintf("Login attack from %s", ip), s.last)
		f.Hits = append(f.Hits, model.Hit{Rule: "authlog.bruteforce", Score: score,
			Detail: fmt.Sprintf("%d failed %s logins from %s in %s (%d for user names that don't exist), trying %s",
				s.fails, svcList(s.services), ip, s.last.Sub(s.first).Round(time.Second), s.invalid, topUsers(s.users))})
		if Public(ip) {
			f.Hits = append(f.Hits, model.Hit{Rule: "authlog.public_source", Score: 10, Detail: ip + " is an internet address"})
		}
		f.Evidence["attempts"] = map[string]any{"failures": s.fails, "invalid_users": s.invalid, "users": s.users,
			"first": s.first.Format(time.RFC3339), "last": s.last.Format(time.RFC3339), "samples": s.samples}
		out = append(out, f)
	}
	changed := false
	for _, e := range events {
		if e.Kind != "accept" {
			continue
		}
		f := finding("login", e.IP+"|"+e.User+"|"+e.Time.Format(time.RFC3339), fmt.Sprintf("%s login as %s from %s", strings.ToUpper(e.Service), e.User, e.IP), e.Time)
		f.Evidence["login"] = map[string]any{"user": e.User, "from": e.IP, "method": e.Method, "service": e.Service,
			"time": e.Time.Format(time.RFC3339), "log": e.Raw}
		if s := byIP[e.IP]; s != nil && s.fails >= FailsBeforeHit {
			f.Hits = append(f.Hits, model.Hit{Rule: "authlog.login_after_failures", Score: 70,
				Detail: fmt.Sprintf("%s logged in as %s after %d failed attempts from the same address", e.IP, e.User, s.fails)})
		}
		_, seen := w.known[e.IP]
		if !seen {
			if Public(e.IP) {
				f.Hits = append(f.Hits, model.Hit{Rule: "authlog.new_source", Score: 40,
					Detail: fmt.Sprintf("first login ever seen from internet address %s", e.IP)})
			} else {
				f.Hits = append(f.Hits, model.Hit{Rule: "authlog.new_local_source", Score: 10,
					Detail: fmt.Sprintf("first login seen from local address %s", e.IP)})
			}
		}
		if e.User == "root" || strings.EqualFold(e.User, "administrator") {
			f.Hits = append(f.Hits, model.Hit{Rule: "authlog.root_login", Score: 20, Detail: "logged in directly as " + e.User})
		}
		if e.Method == "password" && Public(e.IP) {
			f.Hits = append(f.Hits, model.Hit{Rule: "authlog.password_from_internet", Score: 10,
				Detail: "password login from the internet (keys are much harder to guess)"})
		}
		if learn && !seen {
			w.known[e.IP] = float64(e.Time.Unix())
			changed = true
		}
		if f.Score() > 0 {
			out = append(out, f)
		}
	}
	if changed {
		w.save()
	}
	return out
}

func finding(kind, key, title string, at time.Time) *model.Finding {
	ip := strings.SplitN(key, "|", 2)[0]
	f := &model.Finding{Kind: model.KindLogin, Key: "login:" + kind + ":" + key, CacheKey: "login:" + kind + ":" + ip,
		Title: title, Evidence: map[string]any{"observed": at.Format(time.RFC3339)}}
	f.AddArtifact(model.Artifact{Kind: model.KindEndpoint, Label: "remote login source " + ip, Address: ip})
	return f
}

func svcList(m map[string]bool) string {
	var s []string
	for k := range m {
		s = append(s, strings.ToUpper(k))
	}
	sort.Strings(s)
	return strings.Join(s, "/")
}

func topUsers(m map[string]int) string {
	type kv struct {
		k string
		v int
	}
	var xs []kv
	for k, v := range m {
		xs = append(xs, kv{k, v})
	}
	sort.Slice(xs, func(i, j int) bool { return xs[i].v > xs[j].v || xs[i].v == xs[j].v && xs[i].k < xs[j].k })
	var s []string
	for i, x := range xs {
		if i == 6 {
			s = append(s, fmt.Sprintf("and %d more", len(xs)-6))
			break
		}
		s = append(s, fmt.Sprintf("%q×%d", x.k, x.v))
	}
	return strings.Join(s, ", ")
}

// HasBaseline reports whether the known-sources list exists yet.
func (w *Watcher) HasBaseline() bool {
	_, err := os.Stat(w.path)
	return err == nil
}

// Baseline learns the sources of past successful logins without reporting
// them, except those that came after a run of failures.
func (w *Watcher) Baseline(events []Event) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fails := map[string]int{}
	for _, e := range events {
		if e.Kind == "fail" {
			fails[e.IP]++
		} else if e.Kind == "accept" && fails[e.IP] < FailsBeforeHit {
			if _, ok := w.known[e.IP]; !ok {
				w.known[e.IP] = float64(e.Time.Unix())
			}
		}
	}
	w.save()
}
