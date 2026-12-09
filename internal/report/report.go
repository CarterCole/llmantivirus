// Package report writes a self-contained HTML page of incidents, opened
// when a notification is clicked and no dashboard is running.
package report

import (
	"html/template"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/model"
)

var page = template.Must(template.New("r").Funcs(template.FuncMap{
	"when": func(ts float64) string { return time.Unix(int64(ts), 0).Format("Mon Jan 2 15:04:05") },
	"verb": func(s string) string { return strings.ReplaceAll(s, "_", " ") },
	"pct":  func(f float64) int { return int(f*100 + 0.5) },
	"icon": func(s string) string {
		return map[string]string{"done": "✔", "failed": "✘", "skipped": "–", "dry_run": "○"}[s]
	},
}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>llmantivirus incidents</title>
<style>
 :root { color-scheme: light dark; --bg:#0f1115; --panel:#171a21; --line:#272b35; --text:#e7e9ee; --muted:#8c93a3; --red:#ff5d5d; --amber:#ffb547; --blue:#6aa8ff; --green:#3ecf8e; }
 @media (prefers-color-scheme: light) { :root { --bg:#f6f7f9; --panel:#fff; --line:#e3e6eb; --text:#16181d; --muted:#5f6675; } }
 body { margin:0; background:var(--bg); color:var(--text); font:15px/1.5 -apple-system, "Segoe UI", system-ui, sans-serif; }
 main { max-width: 860px; margin: 0 auto; padding: 28px 20px 60px; }
 h1 { font-size: 22px; margin: 0 0 4px; } .sub { color: var(--muted); margin-bottom: 22px; }
 .card { background:var(--panel); border:1px solid var(--line); border-left:4px solid var(--muted); border-radius:12px; padding:16px 18px; margin:14px 0; }
 .card.critical { border-left-color:var(--red); } .card.high { border-left-color:#ff8a5b; } .card.medium { border-left-color:var(--amber); } .card.low { border-left-color:var(--blue); }
 .card.focus { box-shadow: 0 0 0 2px var(--blue); }
 .top { display:flex; gap:10px; align-items:baseline; flex-wrap:wrap; } .title { font-weight:600; font-size:16px; }
 .pill { font-size:12px; padding:2px 8px; border-radius:99px; border:1px solid var(--line); color:var(--muted); }
 .meta { color:var(--muted); font-size:13px; } h3 { font-size:13px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); margin:14px 0 4px; }
 ul, ol { margin:4px 0; padding-left:22px; } code { background:var(--bg); border:1px solid var(--line); border-radius:6px; padding:1px 6px; font-size:13px; }
 .done { color:var(--green); } .failed { color:var(--red); }
</style></head><body><main>
<h1>llmantivirus incidents</h1>
<div class="sub">Written {{when .Now}}. Start <code>llmantivirus monitor</code> for the live dashboard with approve and undo buttons.</div>
{{if not .Incidents}}<p>No incidents yet.</p>{{end}}
{{range .Incidents}}
<section class="card {{.Severity}}{{if eq .ID $.Focus}} focus{{end}}" id="{{.ID}}">
 <div class="top"><span class="title">{{.Title}}</span><span class="pill">{{.Status}}</span><span class="pill">{{.Severity}}</span></div>
 <div class="meta">{{.ID}} · {{when .Created}} · {{.Verdict.Verdict}} ({{pct .Verdict.Confidence}}% confidence, {{.Verdict.Source}}{{if .Verdict.Model}}: {{.Verdict.Model}}{{end}})</div>
 {{if .Verdict.Summary}}<p>{{.Verdict.Summary}}</p>{{end}}
 {{if .Actions}}<h3>What llmantivirus did</h3><ul>{{range .Actions}}<li class="{{.Status}}">{{icon .Status}} {{.Detail}}</li>{{end}}</ul>{{end}}
 {{if .Verdict.UserSteps}}<h3>What you should do</h3><ol>{{range .Verdict.UserSteps}}<li>{{.}}</li>{{end}}</ol>{{end}}
 {{if .Finding.Hits}}<h3>Evidence</h3><ul>{{range .Finding.Hits}}<li>{{.Detail}} <span class="meta">({{.Rule}}, +{{.Score}})</span></li>{{end}}</ul>{{end}}
 {{if .Verdict.Reasoning}}<h3>Analyst reasoning</h3><p>{{.Verdict.Reasoning}}</p>{{end}}
 <h3>Commands</h3>
 <ul>{{if eq .Status "needs_approval" "open"}}<li><code>llmantivirus incidents approve {{.ID}}</code> finish the planned actions{{range .Planned}} ({{verb .Action}}){{end}}</li>
 <li><code>llmantivirus incidents dismiss {{.ID}}</code> it's a false alarm</li>{{end}}
 {{if eq .Status "mitigated" "partial"}}<li><code>llmantivirus incidents revert {{.ID}}</code> undo everything (false alarm)</li>{{end}}
 <li><code>llmantivirus incidents show {{.ID}}</code></li></ul>
</section>
{{end}}
</main></body></html>
`))

// Write renders incidents (focus first) to dir/incidents.html.
func Write(dir string, incs []*model.Incident, focus string) (string, error) {
	incs = slices.Clone(incs)
	slices.SortStableFunc(incs, func(a, b *model.Incident) int {
		switch {
		case a.ID == focus:
			return -1
		case b.ID == focus:
			return 1
		}
		return 0
	})
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	p := filepath.Join(dir, "incidents.html")
	f, err := os.OpenFile(p+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	err = page.Execute(f, map[string]any{"Incidents": incs, "Focus": focus, "Now": float64(time.Now().Unix())})
	f.Close()
	if err != nil {
		return "", err
	}
	return p, os.Rename(p+".tmp", p)
}
