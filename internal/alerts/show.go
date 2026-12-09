package alerts

import (
	"encoding/json"
	"github.com/CarterCole/llmantivirus/internal/secret"
	"github.com/CarterCole/llmantivirus/internal/selfid"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/report"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// Where a notification click goes: notifications only carry an incident ID,
// and `llmantivirus open ID` decides at click time (the dashboard that
// raised the alert may have stopped by then).
var (
	appHome string // llmantivirus home folder
	appExe  string // this binary, run on click as `exe open ID`
)

var incidentIDRE = regexp.MustCompile(`INC-[A-Za-z0-9\-]{4,40}`)

// ParseOpenTarget pulls an incident ID out of a click argument such as
// "llmantivirus:open/INC-261209-77fbd2" ("" if there is none).
func ParseOpenTarget(arg string) string { return incidentIDRE.FindString(arg) }

type dashboardFile struct {
	PID int    `json:"pid"`
	URL string `json:"url"`
}

func dashboardPath(home string) string { return filepath.Join(home, "dashboard.json") }

// AnnounceDashboard records a running dashboard so clicks can find it.
func AnnounceDashboard(home, url string) {
	b, _ := json.Marshal(dashboardFile{PID: os.Getpid(), URL: url})
	_ = os.WriteFile(dashboardPath(home), b, 0o600)
}

// WithdrawDashboard removes the record when the dashboard stops.
func WithdrawDashboard(home string) {
	var d dashboardFile
	if b, err := os.ReadFile(dashboardPath(home)); err == nil && json.Unmarshal(b, &d) == nil && d.PID == os.Getpid() {
		_ = os.Remove(dashboardPath(home))
	}
}

// DashboardClaim is the recorded dashboard's PID and URL, unverified.
func DashboardClaim(home string) (int, string) {
	var d dashboardFile
	b, err := os.ReadFile(dashboardPath(home))
	if err != nil || json.Unmarshal(b, &d) != nil {
		return 0, ""
	}
	return d.PID, d.URL
}

// DashboardPort is the port in a dashboard URL (0 if it isn't one).
func DashboardPort(url string) int {
	rest, ok := strings.CutPrefix(url, "http://127.0.0.1:")
	if !ok {
		return 0
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	n, err := strconv.Atoi(rest)
	if err != nil {
		return 0
	}
	return n
}

// LiveDashboard returns the URL of a running dashboard, or "". The record
// is only believed if its PID is llmantivirus's own code and that process
// is the one listening on the URL's port: otherwise anything that can write
// the file could put its own page in the alert popup.
func LiveDashboard(home string) string {
	var d dashboardFile
	b, err := os.ReadFile(dashboardPath(home))
	if err != nil || json.Unmarshal(b, &d) != nil || DashboardPort(d.URL) == 0 || !sysutil.Alive(d.PID) {
		return ""
	}
	if ok, _ := selfid.Verify(int32(d.PID)); !ok || !selfid.Listens(int32(d.PID), DashboardPort(d.URL)) {
		return ""
	}
	base, _, _ := strings.Cut(d.URL, "?")
	if k := secret.PageKey(home, d.PID, DashboardPort(base)); k != "" {
		return base + "?k=" + k
	}
	return base
}

// Show opens the incident: in the live dashboard when one is running,
// otherwise as an HTML report of recent incidents with this one first.
func Show(home, id string, incidents []*model.Incident) (string, error) {
	if u := LiveDashboard(home); u != "" {
		if id != "" {
			u += "#" + id
		}
		OpenURL(u)
		return u, nil
	}
	p, err := report.Write(filepath.Join(home, "reports"), incidents, id)
	if err != nil {
		return "", err
	}
	OpenURL(p)
	return p, nil
}

func notifyBody(inc *model.Incident) (title, sub, body string) {
	var done []string
	for _, x := range inc.Actions {
		if x.Status == "done" && len(done) < 3 {
			done = append(done, strings.SplitN(x.Label, ":", 2)[0])
		}
	}
	switch {
	case len(done) > 0:
		body = strings.Join(done, "; ") + ". Click for details and next steps."
	case len(inc.Planned) > 0:
		body = "Waiting for your decision. Click to review and approve or dismiss."
	default:
		body = inc.Verdict.Summary
	}
	sub = inc.Verdict.ThreatName + " — " + inc.Finding.Title
	return "llmantivirus: " + Headline(inc), sysutil.Trim(sub, 120), sysutil.Trim(body, 240)
}

func clean(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, s))
}
