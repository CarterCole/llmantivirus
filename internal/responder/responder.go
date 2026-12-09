// Package responder turns a verdict into concrete, validated, mostly
// reversible actions: firewall blocks, closed ports, disabled persistence,
// paused or killed processes and quarantined files.
package responder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/CarterCole/llmantivirus/internal/collect"
	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/fileinfo"
	"github.com/CarterCole/llmantivirus/internal/firewall"
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/persist"
	"github.com/CarterCole/llmantivirus/internal/safety"
	"github.com/CarterCole/llmantivirus/internal/store"
	"github.com/CarterCole/llmantivirus/internal/vault"
)

// Verbs label each action.
var Verbs = map[string]string{
	model.ActBlockRemote:        "Block address",
	model.ActCloseListener:      "Close port",
	model.ActDisablePersistence: "Disable startup entry",
	model.ActSuspendProcess:     "Pause process",
	model.ActKillProcess:        "Kill process",
	model.ActQuarantineFile:     "Quarantine",
}

// Responder runs actions.
type Responder struct {
	cfg    *config.Config
	safety *safety.Safety
	vault  *vault.Vault
	store  *store.Store
	fw     *firewall.Firewall
}

// New builds a responder.
func New(cfg *config.Config, s *safety.Safety, v *vault.Vault, st *store.Store, fw *firewall.Firewall) *Responder {
	return &Responder{cfg: cfg, safety: s, vault: v, store: st, fw: fw}
}

func elevate(id string) string {
	if runtime.GOOS == "windows" {
		return "run `llmantivirus incidents approve " + id + "` from an Administrator prompt"
	}
	return "run: sudo llmantivirus incidents approve " + id
}

// Playbook is full containment: everything the finding can act on.
func (r *Responder) Playbook(f *model.Finding) []model.ProposedAction {
	var acts []model.ProposedAction
	for _, a := range f.Artifacts {
		switch a.Kind {
		case model.KindEndpoint:
			if r.cfg.BlockRemotes || f.Kind == model.KindLogin {
				acts = append(acts, model.ProposedAction{Action: model.ActBlockRemote, Target: a.ID, Reason: "cut its connection to the outside"})
			}
		case model.KindListener:
			if r.cfg.CloseListeners {
				acts = append(acts, model.ProposedAction{Action: model.ActCloseListener, Target: a.ID, Reason: "stop others connecting in"})
			}
		case model.KindPersistence:
			acts = append(acts, model.ProposedAction{Action: model.ActDisablePersistence, Target: a.ID, Reason: "stop it from starting again"})
		case model.KindProcess:
			acts = append(acts, model.ProposedAction{Action: model.ActKillProcess, Target: a.ID, Reason: "stop the running threat"})
		case model.KindFile:
			acts = append(acts, model.ProposedAction{Action: model.ActQuarantineFile, Target: a.ID, Reason: "neutralise the file on disk"})
		}
	}
	return acts
}

// Plan validates the analyst's actions (or builds the playbook) and orders them.
func (r *Responder) Plan(f *model.Finding, v *model.Verdict) []model.ProposedAction {
	if v.Verdict == "benign" {
		return nil
	}
	var valid []model.ProposedAction
	for _, a := range v.Actions {
		if art := f.Artifact(a.Target); art != nil && model.ActionKind[a.Action] == art.Kind {
			if (a.Action == model.ActBlockRemote && !r.cfg.BlockRemotes && f.Kind != model.KindLogin) || (a.Action == model.ActCloseListener && !r.cfg.CloseListeners) {
				continue
			}
			valid = append(valid, a)
		}
	}
	if (v.Source == "signature" || v.Source == "heuristic") && v.Verdict == "malicious" || len(valid) == 0 {
		valid = r.Playbook(f) // suspicious ones are offered to the user, never run without approval
	}
	killed := map[string]bool{}
	for _, a := range valid {
		if a.Action == model.ActKillProcess {
			killed[a.Target] = true
		}
	}
	slices.SortStableFunc(valid, func(a, b model.ProposedAction) int { return model.OrderIndex(a.Action) - model.OrderIndex(b.Action) })
	seen := map[string]bool{}
	var plan []model.ProposedAction
	for _, a := range valid {
		if a.Action == model.ActSuspendProcess && killed[a.Target] {
			continue
		}
		if !seen[a.Action+"|"+a.Target] {
			seen[a.Action+"|"+a.Target] = true
			plan = append(plan, a)
		}
	}
	return plan
}

// Reversible keeps only actions that can be undone (kill becomes pause).
func Reversible(plan []model.ProposedAction) []model.ProposedAction {
	var out []model.ProposedAction
	for _, p := range plan {
		if p.Action == model.ActKillProcess {
			p = model.ProposedAction{Action: model.ActSuspendProcess, Target: p.Target, Reason: "paused pending your review"}
		}
		out = append(out, p)
	}
	return out
}

// ShouldAutoAct decides whether a plan runs without asking.
func (r *Responder) ShouldAutoAct(f *model.Finding, v *model.Verdict) bool {
	if r.cfg.Mode != "auto" || v.Verdict != "malicious" {
		return false
	}
	switch v.Source {
	case "signature":
		return true
	case "llm", "cache":
		return v.Confidence >= r.cfg.AutoActConfidence
	case "heuristic":
		return f.Score() >= r.cfg.HeuristicAutoActScore
	}
	return false
}

// Execute runs actions in order. block adds quarantined hashes to the blocklist.
func (r *Responder) Execute(inc *model.Incident, acts []model.ProposedAction, block bool) []model.ActionResult {
	acts = slices.Clone(acts)
	slices.SortStableFunc(acts, func(a, b model.ProposedAction) int { return model.OrderIndex(a.Action) - model.OrderIndex(b.Action) })
	var out []model.ActionResult
	for _, act := range acts {
		art := inc.Finding.Artifact(act.Target)
		if art == nil {
			continue
		}
		label := Verbs[act.Action] + ": " + art.Describe()
		if r.cfg.DryRun {
			out = append(out, model.ActionResult{Action: act.Action, Target: act.Target, Label: label, Status: "dry_run",
				Detail: "Dry run — would " + strings.ToLower(Verbs[act.Action]) + " " + art.Describe(), At: model.Now()})
			continue
		}
		res := r.run(act.Action, art, inc, block)
		res.Action, res.Target, res.Label, res.At = act.Action, act.Target, label, model.Now()
		out = append(out, res)
	}
	return out
}

func (r *Responder) run(action string, art *model.Artifact, inc *model.Incident, block bool) (res model.ActionResult) {
	defer func() {
		if p := recover(); p != nil { // one failure must not stop the rest of the containment
			res = model.ActionResult{Status: "failed", Detail: fmt.Sprintf("unexpected error: %v", p)}
		}
	}()
	switch action {
	case model.ActBlockRemote:
		return r.blockRemote(art, inc)
	case model.ActCloseListener:
		return r.closeListener(art, inc)
	case model.ActDisablePersistence:
		return r.disablePersistence(art, inc)
	case model.ActSuspendProcess:
		return r.suspend(art)
	case model.ActKillProcess:
		return r.kill(art)
	case model.ActQuarantineFile:
		return r.quarantine(art, inc, block)
	}
	return model.ActionResult{Status: "skipped", Detail: "unknown action"}
}

func failed(err error, inc *model.Incident) model.ActionResult {
	if errors.Is(err, firewall.ErrNeedsAdmin) || errors.Is(err, persist.ErrNeedsAdmin) {
		return model.ActionResult{Status: "failed", Detail: "needs administrator rights: " + elevate(inc.ID)}
	}
	return model.ActionResult{Status: "failed", Detail: err.Error()}
}

func (r *Responder) blockRemote(art *model.Artifact, inc *model.Incident) model.ActionResult {
	d, err := r.fw.BlockRemote(art.Address, inc.Verdict.ThreatName, inc.ID)
	if err != nil {
		return failed(err, inc)
	}
	return model.ActionResult{Status: "done", Detail: d, Reversible: true}
}

func (r *Responder) closeListener(art *model.Artifact, inc *model.Incident) model.ActionResult {
	d, err := r.fw.ClosePort(art.Proto, art.Port, inc.Verdict.ThreatName, inc.ID)
	if err != nil {
		return failed(err, inc)
	}
	return model.ActionResult{Status: "done", Detail: d, Reversible: true}
}

func isOwnPersistence(art *model.Artifact) bool {
	s := strings.ToLower(art.Location + " " + art.Label)
	return strings.Contains(s, "com.cartertech.llmantivirus") || strings.Contains(s, `\llmantivirus`) || art.Label == "llmantivirus"
}

func (r *Responder) disablePersistence(art *model.Artifact, inc *model.Incident) model.ActionResult {
	if isOwnPersistence(art) {
		return model.ActionResult{Status: "skipped", Detail: "refused: it is llmantivirus's own startup entry"}
	}
	if art.Path != "" {
		if _, err := os.Lstat(art.Path); err != nil {
			return model.ActionResult{Status: "skipped", Detail: "the startup entry is already gone"}
		}
		if why := r.safety.ProtectPath(art.Path); why != "" {
			return model.ActionResult{Status: "skipped", Detail: "refused: " + why}
		}
	}
	o, err := persist.Disable(*art, r.vault, inc.ID, inc.Verdict.ThreatName)
	if err != nil {
		return failed(err, inc)
	}
	st := "done"
	if strings.Contains(o.Detail, "already gone") {
		st = "skipped"
	}
	return model.ActionResult{Status: st, Detail: o.Detail, VaultID: o.VaultID, Reversible: o.Reversible}
}

func (r *Responder) proc(art *model.Artifact) (*process.Process, string) {
	p, err := process.NewProcess(art.PID)
	if err != nil {
		return nil, "process already exited"
	}
	if ct, err := p.CreateTime(); err != nil || (art.CreateTime != 0 && abs(ct-art.CreateTime) > 1000) {
		return nil, "process already exited (its PID now belongs to another program)"
	}
	pr, ok := collect.Describe(p, false)
	if !ok {
		return nil, "process already exited"
	}
	if why := r.safety.ProtectProcess(pr, false); why != "" {
		return nil, "refused: " + why
	}
	return p, ""
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

// descendants returns children (recursively) that may be touched.
func (r *Responder) descendants(p *process.Process) []*process.Process {
	var out []*process.Process
	kids, _ := p.Children()
	for _, k := range kids {
		pr, ok := collect.Describe(k, false)
		if !ok || r.safety.ProtectProcess(pr, true) != "" {
			continue
		}
		out = append(out, k)
		out = append(out, r.descendants(k)...)
	}
	return out
}

func (r *Responder) suspend(art *model.Artifact) model.ActionResult {
	p, why := r.proc(art)
	if p == nil {
		return model.ActionResult{Status: "skipped", Detail: why}
	}
	tree := append([]*process.Process{p}, r.descendants(p)...)
	if err := p.Suspend(); err != nil {
		return model.ActionResult{Status: "failed", Detail: fmt.Sprintf("Couldn't pause pid %d (%s): %v", art.PID, art.Label, err)}
	}
	for _, x := range tree[1:] {
		_ = x.Suspend()
	}
	return model.ActionResult{Status: "done", Reversible: true,
		Detail: fmt.Sprintf("Paused pid %d (%s) and %d child process(es); it can be resumed if this is a false alarm", art.PID, art.Label, len(tree)-1)}
}

func (r *Responder) kill(art *model.Artifact) model.ActionResult {
	p, why := r.proc(art)
	if p == nil {
		return model.ActionResult{Status: "skipped", Detail: why}
	}
	kids := r.descendants(p)
	// Freeze the whole tree first so nothing can spawn replacements mid-kill.
	for _, x := range append([]*process.Process{p}, kids...) {
		_ = x.Suspend()
	}
	for i := len(kids) - 1; i >= 0; i-- {
		_ = kids[i].Kill()
	}
	if err := p.Kill(); err != nil {
		if running, _ := p.IsRunning(); running {
			hint := "re-run llmantivirus with sudo"
			if runtime.GOOS == "windows" {
				hint = "re-run llmantivirus as Administrator"
			}
			return model.ActionResult{Status: "failed", Detail: fmt.Sprintf("couldn't kill pid %d: %v (%s)", art.PID, err, hint)}
		}
	}
	if !waitDead(p, 3*time.Second) {
		return model.ActionResult{Status: "failed", Detail: fmt.Sprintf("pid %d did not exit", art.PID)}
	}
	d := fmt.Sprintf("Killed pid %d (%s)", art.PID, art.Label)
	if len(kids) > 0 {
		d += fmt.Sprintf(" and %d child process(es)", len(kids))
	}
	return model.ActionResult{Status: "done", Detail: d}
}

// waitDead waits for a killed process to go. A zombie counts as dead: it
// can't run, it is only waiting for its parent to collect its exit status.
func waitDead(p *process.Process, timeout time.Duration) bool {
	end := time.Now().Add(timeout)
	for {
		running, err := p.IsRunningWithContext(context.Background())
		if err != nil || !running {
			return true
		}
		if st, err := p.Status(); err == nil && slices.Contains(st, process.Zombie) {
			return true
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (r *Responder) quarantine(art *model.Artifact, inc *model.Incident, block bool) model.ActionResult {
	if art.Path == "" {
		return model.ActionResult{Status: "skipped", Detail: "no file"}
	}
	if _, err := os.Lstat(art.Path); err != nil {
		return model.ActionResult{Status: "skipped", Detail: "file is already gone"}
	}
	if why := r.safety.ProtectPath(art.Path); why != "" {
		return model.ActionResult{Status: "skipped", Detail: "refused: " + why}
	}
	note := ""
	if art.SHA256 != "" {
		if cur, err := fileinfo.SHA256(art.Path); err == nil && cur != "" && cur != art.SHA256 {
			note = " (the file changed since it was analysed)"
		}
	}
	e, err := r.vault.Quarantine(art.Path, inc.ID, inc.Verdict.ThreatName, model.KindFile, art.SHA256, nil)
	if err != nil {
		if os.IsPermission(err) {
			return failed(persist.ErrNeedsAdmin, inc)
		}
		return model.ActionResult{Status: "failed", Detail: err.Error()}
	}
	if block && art.SHA256 != "" {
		r.store.SetHash(art.SHA256, "block", inc.ID+": "+inc.Verdict.ThreatName)
	}
	return model.ActionResult{Status: "done", Detail: fmt.Sprintf("Moved %s to the quarantine vault as %s%s", art.Path, e.ID, note),
		Reversible: true, VaultID: e.ID}
}

// Restore puts one vault item back.
func (r *Responder) Restore(id string, force bool) (string, error) {
	e, err := r.vault.Get(id)
	if err != nil {
		return "", err
	}
	if e.Kind == model.KindPersistence {
		return persist.Restore(r.vault, e)
	}
	dst, err := r.vault.Restore(id, force)
	if err != nil {
		return "", err
	}
	if e.SHA256 != "" {
		r.store.SetHash(e.SHA256, "allow", "restored from "+id)
	}
	return "Restored " + dst, nil
}

// Revert undoes everything reversible for an incident; allowlist also marks
// its files as known-good (the user says it was a false alarm).
func (r *Responder) Revert(inc *model.Incident, allowlist bool) []string {
	var notes []string
	for _, res := range inc.Actions {
		if res.Status != "done" {
			continue
		}
		art := inc.Finding.Artifact(res.Target)
		switch {
		case res.VaultID != "":
			if d, err := r.Restore(res.VaultID, true); err != nil {
				notes = append(notes, fmt.Sprintf("Couldn't restore %s: %v", res.VaultID, err))
			} else {
				notes = append(notes, d)
			}
		case res.Action == model.ActSuspendProcess && art != nil:
			if p, err := process.NewProcess(art.PID); err == nil {
				for _, x := range append([]*process.Process{p}, r.descendants(p)...) {
					_ = x.Resume()
				}
				notes = append(notes, fmt.Sprintf("Resumed pid %d", art.PID))
			} else {
				notes = append(notes, "The paused process no longer exists")
			}
		case res.Action == model.ActBlockRemote && art != nil:
			if d, err := r.fw.Unblock(art.Address); err == nil {
				notes = append(notes, d)
			} else {
				notes = append(notes, "Couldn't unblock "+art.Address+": "+err.Error())
			}
		case res.Action == model.ActCloseListener && art != nil:
			if d, err := r.fw.OpenPort(art.Proto, art.Port); err == nil {
				notes = append(notes, d)
			} else {
				notes = append(notes, "Couldn't reopen the port: "+err.Error())
			}
		case res.Action == ActIsolate:
			if d, err := r.fw.Reconnect(); err == nil {
				notes = append(notes, d)
			}
		case res.Action == model.ActKillProcess:
			notes = append(notes, res.Label+" can't be undone; restart the program if you need it")
		}
	}
	if allowlist {
		for _, a := range inc.Finding.Artifacts {
			if a.SHA256 != "" {
				r.store.SetHash(a.SHA256, "allow", "false alarm: "+inc.ID)
			}
		}
	}
	return notes
}

// ActIsolate is the engine's network-isolation step (not an analyst action).
const ActIsolate = "isolate_network"
