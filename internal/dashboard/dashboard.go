// Package dashboard serves the local web dashboard: 127.0.0.1 only, a
// random per-run token on every API call, Host and Origin checks against
// DNS rebinding and cross-site requests, and server-sent events for live
// activity.
package dashboard

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/CarterCole/llmantivirus/internal/presence"
	"github.com/CarterCole/llmantivirus/internal/secret"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/CarterCole/llmantivirus/internal/alerts"
	"github.com/CarterCole/llmantivirus/internal/app"
	"github.com/CarterCole/llmantivirus/internal/model"
)

//go:embed index.html
var indexHTML string

// Version is set by the CLI.
var Version = "dev"

var idRE = regexp.MustCompile(`^/api/(incidents|quarantine)/([A-Za-z0-9\-]{3,40})/(approve|dismiss|revert|restore)$`)

// Dashboard is the web UI.
type Dashboard struct {
	a         *app.App
	Port      int
	Token     string
	Monitor   func() any // monitor snapshot, nil when not monitoring
	ScanFn    func()     // quick scan, nil when scanning isn't offered
	Guardians func() int // live guardian count in under-attack mode
	Private   bool       // don't advertise it to `llmantivirus open` (the tray's own)
	// Confirm asks the person at the computer before an action that lowers
	// protection (presence.Confirm; replaced in tests).
	Confirm  func(reason string) error
	scanning atomic.Bool
	srv      *http.Server
}

// New builds a dashboard for a on port.
func New(a *app.App, port int) *Dashboard {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return &Dashboard{a: a, Port: port, Token: base64.RawURLEncoding.EncodeToString(b), Confirm: presence.Confirm}
}

// BaseURL is the dashboard's address without its page key.
func (d *Dashboard) BaseURL() string { return fmt.Sprintf("http://127.0.0.1:%d/", d.Port) }

// URL is the address that opens the page: with a key only llmantivirus
// can compute (see secret.PageKey), so other programs can't load the page
// and read its API token.
func (d *Dashboard) URL() string {
	if k := d.pageKey(); k != "" {
		return d.BaseURL() + "?k=" + k
	}
	return d.BaseURL()
}

func (d *Dashboard) pageKey() string { return secret.PageKey(d.a.Cfg.Home, os.Getpid(), d.Port) }

// Start listens on the first free port from d.Port.
func (d *Dashboard) Start() error {
	var ln net.Listener
	var err error
	for p := d.Port; p < d.Port+20; p++ {
		if ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
			d.Port = p
			break
		}
	}
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.handle)
	d.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = d.srv.Serve(ln) }()
	if !d.Private {
		alerts.AnnounceDashboard(d.a.Cfg.Home, d.BaseURL())
	}
	return nil
}

// Stop shuts the server down.
func (d *Dashboard) Stop() {
	if d.srv != nil {
		alerts.WithdrawDashboard(d.a.Cfg.Home)
		_ = d.srv.Close()
	}
}

func (d *Dashboard) hostOK(r *http.Request) bool {
	return r.Host == fmt.Sprintf("127.0.0.1:%d", d.Port) || r.Host == fmt.Sprintf("localhost:%d", d.Port)
}

func (d *Dashboard) tokenOK(t string) bool {
	return t != "" && subtle.ConstantTimeCompare([]byte(t), []byte(d.Token)) == 1
}

func send(w http.ResponseWriter, code int, ctype string, body []byte) {
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

func sendJSON(w http.ResponseWriter, code int, v any) {
	b, _ := json.Marshal(v)
	send(w, code, "application/json", b)
}

func (d *Dashboard) handle(w http.ResponseWriter, r *http.Request) {
	if !d.hostOK(r) {
		send(w, 403, "text/plain", []byte("forbidden host"))
		return
	}
	switch r.Method {
	case http.MethodGet:
		switch r.URL.Path {
		case "/":
			if k := d.pageKey(); k != "" && subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("k")), []byte(k)) != 1 {
				send(w, 403, "text/plain; charset=utf-8", []byte("Open the llmantivirus dashboard from its tray icon, or run: llmantivirus open\n"))
				return
			}
			send(w, 200, "text/html; charset=utf-8", []byte(strings.ReplaceAll(indexHTML, "__LLMAV_TOKEN__", d.Token)))
		case "/api/state":
			if !d.tokenOK(r.Header.Get("X-LLMAV-Token")) {
				sendJSON(w, 403, map[string]string{"error": "bad token"})
				return
			}
			sendJSON(w, 200, d.State())
		case "/api/events":
			if !d.tokenOK(r.URL.Query().Get("token")) {
				sendJSON(w, 403, map[string]string{"error": "bad token"})
				return
			}
			d.events(w, r)
		default:
			sendJSON(w, 404, map[string]string{"error": "not found"})
		}
	case http.MethodPost:
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
			sendJSON(w, 403, map[string]string{"error": "forbidden origin"})
			return
		}
		if !d.tokenOK(r.Header.Get("X-LLMAV-Token")) {
			sendJSON(w, 403, map[string]string{"error": "bad token"})
			return
		}
		d.post(w, r)
	default:
		sendJSON(w, 405, map[string]string{"error": "method not allowed"})
	}
}

func (d *Dashboard) post(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/scan" {
		if d.ScanFn == nil || !d.scanning.CompareAndSwap(false, true) {
			sendJSON(w, 200, map[string]any{"ok": false, "error": "a scan is already running"})
			return
		}
		go func() {
			defer func() {
				d.scanning.Store(false)
				d.a.Bus.Publish(alerts.Event{Type: "status"})
			}()
			d.a.Bus.Publish(alerts.Event{Type: "status"})
			d.ScanFn()
		}()
		sendJSON(w, 200, map[string]any{"ok": true})
		return
	}
	m := idRE.FindStringSubmatch(r.URL.Path)
	if m == nil {
		sendJSON(w, 404, map[string]string{"error": "not found"})
		return
	}
	var (
		inc *model.Incident
		err error
	)
	if reason := map[string]string{
		"incidents/dismiss":  "dismiss incident " + m[2] + " and undo what was done to contain it",
		"incidents/revert":   "undo the actions taken for incident " + m[2],
		"quarantine/restore": "restore quarantined item " + m[2] + " to where it came from",
	}[m[1]+"/"+m[3]]; reason != "" && d.Confirm != nil {
		if err := d.Confirm(reason); err != nil {
			msg := "not confirmed in person, so nothing was changed"
			if errors.Is(err, presence.ErrUnavailable) {
				msg = "this needs confirming in person and there's no way to ask here: use the llmantivirus command in a terminal"
			}
			sendJSON(w, 403, map[string]any{"ok": false, "error": msg})
			return
		}
	}
	switch m[1] + "/" + m[3] {
	case "incidents/approve":
		inc, err = d.a.Engine.Approve(m[2])
	case "incidents/dismiss":
		inc, err = d.a.Engine.Dismiss(m[2])
	case "incidents/revert":
		inc, err = d.a.Engine.Revert(m[2])
	case "quarantine/restore":
		var detail string
		if detail, err = d.a.Responder.Restore(m[2], false); err == nil {
			d.a.Alerter.Info("info", "%s (from quarantine item %s)", detail, m[2])
			sendJSON(w, 200, map[string]any{"ok": true, "detail": detail})
			return
		}
	default:
		sendJSON(w, 404, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		sendJSON(w, 400, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	sendJSON(w, 200, map[string]any{"ok": true, "incident": IncidentView(inc)})
}

func (d *Dashboard) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		sendJSON(w, 500, map[string]string{"error": "streaming unsupported"})
		return
	}
	ch := d.a.Bus.Subscribe()
	defer d.a.Bus.Unsubscribe(ch)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	fmt.Fprint(w, "retry: 3000\n\n")
	fl.Flush()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-ch:
			ev := map[string]any{"type": e.Type, "ts": e.TS, "level": e.Level, "message": e.Message, "update": e.Update}
			if e.Incident != nil {
				ev["incident"] = IncidentView(e.Incident)
			}
			b, _ := json.Marshal(ev)
			fmt.Fprintf(w, "data: %s\n\n", b)
		case <-tick.C:
			fmt.Fprint(w, ": ping\n\n")
		}
		fl.Flush()
	}
}

// trim shortens long strings and lists for the browser.
func trim(v any, limit int) any {
	switch x := v.(type) {
	case string:
		if len(x) > limit {
			return x[:limit] + fmt.Sprintf("… [%d more characters]", len(x)-limit)
		}
	case map[string]any:
		for k, val := range x {
			x[k] = trim(val, limit)
		}
	case []any:
		if len(x) > 60 {
			x = x[:60]
		}
		for i := range x {
			x[i] = trim(x[i], limit)
		}
		return x
	}
	return v
}

// IncidentView is an incident as the dashboard sees it (with the score).
func IncidentView(inc *model.Incident) any {
	b, _ := json.Marshal(inc)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if f, ok := m["finding"].(map[string]any); ok {
		f["score"] = inc.Finding.Score()
	}
	return trim(m, 1500)
}

// State is everything the page shows.
func (d *Dashboard) State() map[string]any {
	a := d.a
	incs := []any{} // never null: the page calls .filter on these
	for _, inc := range a.Store.ListIncidents(150) {
		incs = append(incs, IncidentView(inc))
	}
	q := []map[string]any{}
	for _, e := range a.Vault.List() {
		q = append(q, map[string]any{"id": e.ID, "kind": e.Kind, "original_path": e.OriginalPath, "label": e.Label,
			"incident": e.Incident, "reason": e.Reason, "quarantined_at": e.At, "state": e.State, "sha256": e.SHA256})
	}
	var mon any
	if d.Monitor != nil {
		mon = d.Monitor()
	}
	guardians := 0
	if d.Guardians != nil {
		guardians = d.Guardians()
	}
	return map[string]any{
		"status": map[string]any{
			"version": Version, "mode": a.Cfg.Mode, "dry_run": a.Cfg.DryRun, "monitoring": d.Monitor != nil, "monitor": mon,
			"scanning": d.scanning.Load(), "can_scan": d.ScanFn != nil, "under_attack": a.Cfg.UnderAttack, "guardians": guardians,
			"llm": map[string]any{"available": a.Analyst.Available(), "model": a.Analyst.Describe(), "reason": a.Analyst.DisabledReason(),
				"stats": a.Analyst.Stats()},
			"counts": a.Store.Counts(), "watch_paths": a.Cfg.WatchPaths, "network": a.Firewall.State(),
		},
		"incidents":  incs,
		"quarantine": q,
		"activity":   nonNil(a.Bus.Recent()),
	}
}

func nonNil[T any](xs []T) []T {
	if xs == nil {
		return []T{}
	}
	return xs
}
