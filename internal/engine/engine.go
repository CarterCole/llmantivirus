// Package engine is the decision pipeline shared by scans and the monitor:
// finding → verdict (signature / cached / LLM / rules) → plan → act → alert.
package engine

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/CarterCole/llmantivirus/internal/alerts"
	"github.com/CarterCole/llmantivirus/internal/analyst"
	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/firewall"
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/responder"
	"github.com/CarterCole/llmantivirus/internal/store"
)

type threat struct{ name, category string }

var ruleThreats = map[string]threat{
	"sig.eicar":                    {"EICAR antivirus test file", "test_file"},
	"sig.blocklist":                {"Previously confirmed threat", "unknown"},
	"content.cryptominer":          {"Cryptocurrency miner", "cryptominer"},
	"content.reverse_shell":        {"Reverse shell / backdoor", "backdoor"},
	"net.shell_connection":         {"Reverse shell", "backdoor"},
	"authlog.login_after_failures": {"Break-in after password guessing", "backdoor"},
	"authlog.bruteforce":           {"Password-guessing attack on remote login", "hacktool"},
	"authlog.new_source":           {"Remote login from a new internet address", "unknown"},
	"authlog.root_login":           {"Direct root login", "unknown"},
	"net.shell_listener":           {"Bind shell", "backdoor"},
	"net.bind_shell_tool":          {"Backdoor listener", "backdoor"},
	"net.backdoor_port":            {"Possible remote-access trojan", "rat"},
	"content.password_phish":       {"Password-phishing script", "infostealer"},
	"content.keychain_access":      {"Possible infostealer (Keychain)", "infostealer"},
	"content.credential_dump":      {"Credential dumping", "infostealer"},
	"content.browser_data":         {"Possible infostealer (browser data)", "infostealer"},
	"content.wallet_data":          {"Possible crypto-wallet stealer", "infostealer"},
	"proc.credential_files":        {"Possible infostealer", "infostealer"},
	"proc.masquerade":              {"Process impersonating the system", "trojan"},
	"self.impostor":                {"Program impersonating llmantivirus", "trojan"},
	"proc.fake_apple":              {"Fake macOS system process", "trojan"},
	"proc.fake_vendor":             {"App impersonating a known publisher", "trojan"},
	"persist.program.fake_vendor":  {"Startup item impersonating a known publisher", "persistence"},
	"launchd.apple_impersonation":  {"Fake Apple launch agent", "persistence"},
	"persist.task_impersonation":   {"Fake Microsoft scheduled task", "persistence"},
	"persist.ifeo_debugger":        {"Image File Execution Options hijack", "persistence"},
	"persist.wmi_subscription":     {"WMI persistence", "persistence"},
	"persist.winlogon":             {"Winlogon hijack", "persistence"},
	"persist.hosts_hijack":         {"Hosts-file hijack", "trojan"},
	"persist.defender_exclusion":   {"Defender exclusion planted", "trojan"},
	"net.arp_gateway_shared":       {"Router impersonation (ARP spoofing)", "unknown"},
	"net.arp_gateway_changed":      {"Router impersonation (ARP spoofing)", "unknown"},
	"net.dns_private_answer":       {"DNS hijacking", "unknown"},
	"net.dns_zone_redirect":        {"DNS redirect for a sensitive domain", "trojan"},
	"net.dns_nxdomain_hijack":      {"DNS server rewrites answers", "unknown"},
	"rootkit.hidden_process":       {"Hidden process (rootkit)", "rootkit"},
	"rootkit.hidden_from_tools":    {"Process hidden from system tools", "rootkit"},
	"rootkit.hidden_service":       {"Hidden service (rootkit)", "rootkit"},
	"rootkit.dyld_global":          {"Code injected into every app", "rootkit"},
	"rootkit.dyld_injected":        {"Code injection", "rootkit"},
	"rootkit.syscall_hook":         {"Hooked system calls (rootkit)", "rootkit"},
	"rootkit.interpose":            {"Library replacing system functions", "rootkit"},
	"rootkit.auth_plugin_unsigned": {"Unsigned login plugin", "rootkit"},
	"rootkit.auth_plugin_login":    {"Third-party code in the login window", "infostealer"},
	"rootkit.auth_plugin_missing":  {"Login rule calls a missing plugin", "unknown"},
	"rootkit.system_extension":     {"System extension with deep access", "unknown"},
	"rootkit.trusted_root":         {"Added trusted root certificate", "adware"},
	"rootkit.defender_policy":      {"Defender disabled by policy", "trojan"},
	"rootkit.defender_disabled":    {"Defender switched off", "trojan"},
	"content.download_exec":        {"Download-and-execute dropper", "dropper"},
	"content.ransomware":           {"Possible ransomware", "ransomware"},
	"content.backup_destruction":   {"Backup destruction (ransomware)", "ransomware"},
	"content.ssh_backdoor":         {"SSH backdoor", "backdoor"},
	"content.tcc_tamper":           {"Privacy-control tampering", "trojan"},
	"content.gatekeeper_bypass":    {"Gatekeeper bypass", "dropper"},
	"content.defender_tamper":      {"Defender tampering", "trojan"},
	"content.amsi_bypass":          {"AMSI bypass", "trojan"},
	"file.double_extension":        {"Disguised executable", "trojan"},
}

var hitSteps = map[string]string{
	"sig.eicar":                    "Nothing to worry about: this is the standard antivirus test file, and catching it shows llmantivirus works.",
	"content.password_phish":       "If you typed your password into an unexpected pop-up recently, change your login password now.",
	"content.keychain_access":      "Change your login password and the passwords stored in your Keychain, starting with email and banking.",
	"content.credential_dump":      "Change your Windows password and any passwords saved on this PC, starting with email and banking.",
	"content.browser_data":         "Change passwords saved in your browser, sign out of all web sessions, and turn on two-factor authentication.",
	"proc.credential_files":        "Change passwords saved in your browser, sign out of all web sessions, and turn on two-factor authentication.",
	"content.wallet_data":          "Move any cryptocurrency to a new wallet created on a clean device; treat the old seed phrase as stolen.",
	"content.reverse_shell":        "Someone may have had remote control of this computer. If you didn't start this, review recent activity and change your passwords from another device.",
	"authlog.login_after_failures": "Someone guessed their way in: change that account's password now, check ~/.ssh/authorized_keys for keys you didn't add, and turn off password logins (llmantivirus --secure can do it).",
	"authlog.bruteforce":           "Someone is guessing passwords: if you don't log in remotely, turn off Remote Login / Remote Desktop (llmantivirus --secure can do it); otherwise use keys instead of passwords.",
	"authlog.new_source":           "If this wasn't you, change that account's password and check ~/.ssh/authorized_keys for keys you didn't add.",
	"net.shell_connection":         "Someone may have had remote control of this computer. If you didn't start this, review recent activity and change your passwords from another device.",
	"net.shell_listener":           "Something opened a remote-control door on this computer. Check your router for port-forwarding rules you didn't add.",
	"net.bind_shell_tool":          "Something opened a remote-control door on this computer. Check your router for port-forwarding rules you didn't add.",
	"content.cryptominer":          "Miners usually arrive with pirated or cracked software: remove the app it came with.",
	"content.ssh_backdoor":         "Open ~/.ssh/authorized_keys and remove any key you don't recognise.",
	"content.tcc_tamper":           "Review System Settings → Privacy & Security and revoke access for apps you don't recognise.",
	"content.gatekeeper_bypass":    "Keep Gatekeeper on: run `sudo spctl --global-enable` in Terminal.",
	"content.ransomware":           "Disconnect backup drives now; restore affected files from a backup once the threat is gone.",
	"content.backup_destruction":   "Disconnect backup drives now; restore affected files from a backup once the threat is gone.",
	"rootkit.hidden_process":       "A hidden process means the system itself may be tampered with: back up your files and consider reinstalling the OS.",
	"rootkit.hidden_service":       "A hidden service means the system itself may be tampered with: back up your files and consider reinstalling Windows.",
	"rootkit.syscall_hook":         "Hooked system calls mean the system itself may be tampered with: back up your files and reinstall macOS from Recovery.",
	"rootkit.auth_plugin_login":    "If your organisation didn't install a sign-in tool, change your login password once the plugin is gone.",
	"rootkit.trusted_root":         "Until the certificate is gone, don't sign in to banking or email on this Mac: the padlock can't be trusted.",
	"persist.hosts_hijack":         "Clear your browser cache and check that sign-in pages show the right address before typing passwords.",
	"net.arp_gateway_shared":       "Someone on this network may be reading your traffic: disconnect from it (turn Wi-Fi off) and don't sign in to anything until you're on a network you trust or a VPN.",
	"net.arp_gateway_changed":      "Someone on this network may be reading your traffic: disconnect from it (turn Wi-Fi off) and don't sign in to anything until you're on a network you trust or a VPN.",
	"net.dns_private_answer":       "On hotel, airport or café Wi-Fi, finish the network's sign-in page in a browser; anywhere else, don't sign in to anything on this network and check the DNS servers set in your router.",
	"net.dns_zone_redirect":        "If you didn't set up this DNS redirect (a VPN or work profile can), remove it, then clear your browser cache.",
	"net.dns_nxdomain_hijack":      "Your DNS server rewrites failed lookups: check the DNS servers set in your router, or use a trusted DNS service (1.1.1.1, 8.8.8.8, 9.9.9.9).",
	"content.defender_tamper":      "Open Windows Security and make sure Real-time protection and Tamper Protection are on.",
	"rootkit.defender_disabled":    "Open Windows Security and make sure Real-time protection and Tamper Protection are on.",
	"file.double_extension":        "Don't open files whose name hides a second extension (like invoice.pdf.exe); delete the download it came from.",
}

func genericSteps() []string {
	if runtime.GOOS == "windows" {
		return []string{"Uninstall the program or delete the download this came from, then empty the Recycle Bin.",
			"Check Task Manager → Startup apps for anything you don't recognise.",
			"Keep Windows updated (Settings → Windows Update) so Defender has current signatures."}
	}
	return []string{"Delete the app, disk image or download this came from, and empty the Trash.",
		"Check System Settings → General → Login Items & Extensions for anything you don't recognise.",
		"Keep macOS updated (System Settings → General → Software Update) so XProtect has current signatures."}
}

func ranked(f *model.Finding) []model.Hit {
	hs := slices.Clone(f.Hits)
	slices.SortStableFunc(hs, func(a, b model.Hit) int {
		if a.Signature != b.Signature {
			if a.Signature {
				return -1
			}
			return 1
		}
		return b.Score - a.Score
	})
	return hs
}

// RuleSteps are the advice for a finding's strongest rules.
func RuleSteps(f *model.Finding) []string {
	var steps []string
	for _, h := range ranked(f) {
		if s, ok := hitSteps[h.Rule]; ok && !slices.Contains(steps, s) {
			steps = append(steps, s)
		}
	}
	if !f.HasRule("sig.eicar") && f.Kind != "network" {
		for _, s := range genericSteps() {
			if !slices.Contains(steps, s) {
				steps = append(steps, s)
			}
		}
	}
	if len(steps) > 5 {
		steps = steps[:5]
	}
	return steps
}

// RuleVerdict judges from rules alone (signatures, or when no LLM is available).
func RuleVerdict(f *model.Finding, cfg *config.Config) model.Verdict {
	hs := ranked(f)
	name, cat := "Suspicious item", "unknown"
	var top *model.Hit
	for i := range hs {
		if t, ok := ruleThreats[hs[i].Rule]; ok {
			name, cat, top = t.name, t.category, &hs[i]
			break
		}
	}
	if top == nil && len(hs) > 0 {
		top = &hs[0]
		switch f.Kind {
		case "rootkit":
			name, cat = "System protection tampered with", "rootkit"
		case "network":
			name = "Network interception"
		}
	}
	var reasons []string
	for _, h := range hs {
		if h.Score > 0 && len(reasons) < 3 {
			reasons = append(reasons, h.Detail)
		}
	}
	reason := strings.Join(reasons, "; ")
	score := f.Score()
	v := model.Verdict{ThreatName: name, Category: cat, Reasoning: reason}
	switch {
	case f.Signature():
		v.Verdict, v.Confidence, v.Source = "malicious", 1, "signature"
		v.Summary = "Signature match."
		if top != nil {
			v.Summary = "Signature match: " + top.Detail
		}
	case score >= cfg.HeuristicAutoActScore:
		v.Verdict, v.Source = "malicious", "heuristic"
		v.Confidence = min(0.95, 0.75+float64(score-cfg.HeuristicAutoActScore)/50)
		v.Summary = "Several strong malware indicators: " + reason
	case score >= cfg.AlertMinScore:
		v.Verdict, v.Confidence, v.Source = "suspicious", float64(score)/100, "heuristic"
		v.Summary = "Matched llmantivirus's rules: " + reason
	default:
		v.Verdict, v.Confidence, v.Source = "benign", 1-float64(score)/100, "heuristic"
		v.Summary = "Below llmantivirus's alert threshold."
	}
	if v.Verdict != "benign" {
		v.UserSteps = RuleSteps(f)
	}
	return v
}

// Severity grades an incident.
func Severity(f *model.Finding, v model.Verdict) string {
	switch {
	case v.Category == "test_file":
		return "low"
	case v.Verdict == "malicious" && v.Confidence >= 0.85:
		return "critical"
	case v.Verdict == "malicious":
		return "high"
	case v.Verdict == "suspicious" && (f.Score() >= 40 || v.Source == "llm" || v.Source == "cache"):
		return "medium"
	case v.Verdict == "suspicious":
		return "low"
	}
	return "info"
}

// Outcome is an incident's status after its actions.
func Outcome(acts []model.ActionResult) string {
	if len(acts) == 0 {
		return model.StatusOpen
	}
	done, gone := 0, 0
	for _, a := range acts {
		if a.Status == "dry_run" {
			return model.StatusDryRun
		}
		if a.Status == "done" {
			done++
			gone++
		} else if a.Status == "skipped" && strings.Contains(a.Detail, "already") {
			gone++
		}
	}
	switch {
	case gone == len(acts):
		return model.StatusMitigated
	case done > 0:
		return model.StatusPartial
	}
	return model.StatusOpen
}

// Engine runs the pipeline.
type Engine struct {
	cfg       *config.Config
	store     *store.Store
	analyst   *analyst.Analyst
	responder *responder.Responder
	alerter   *alerts.Alerter
	fw        *firewall.Firewall
	// LLMLocal: the analyst doesn't need the internet (local model or rules
	// only), so cutting the machine off the network costs nothing.
	LLMLocal bool
	// LLMAllow are addresses isolation must keep reachable (the model server).
	LLMAllow []string

	mu       sync.Mutex
	inflight map[string]bool
}

// New builds an engine.
func New(cfg *config.Config, st *store.Store, a *analyst.Analyst, r *responder.Responder, al *alerts.Alerter, fw *firewall.Firewall) *Engine {
	return &Engine{cfg: cfg, store: st, analyst: a, responder: r, alerter: al, fw: fw, inflight: map[string]bool{}}
}

// Judge produces a verdict for a finding.
func (e *Engine) Judge(ctx context.Context, f *model.Finding) model.Verdict {
	if f.Signature() {
		return RuleVerdict(f, e.cfg)
	}
	if v := e.store.CachedVerdict(f.CacheKey, float64(e.cfg.VerdictCacheDays)); v != nil {
		return *v
	}
	if e.analyst.Available() && f.Score() >= e.cfg.LLMMinScore {
		v, why := e.analyst.Analyze(ctx, f)
		if v != nil {
			if v.Verdict == "benign" && (v.InjectionDetected || f.Score() >= e.cfg.HeuristicAutoActScore) {
				// Defence in depth: a "benign" call that contradicts very strong
				// rules (or came with a manipulation attempt) is surfaced, not trusted.
				v.Verdict, v.Confidence = "suspicious", 0.5
				extra := ""
				if v.InjectionDetected {
					extra = " and the sample tried to manipulate the analyst"
				}
				v.Summary = "The AI analyst judged this benign, but llmantivirus's rules strongly disagree" + extra + ". " + v.Summary
			}
			if v.Verdict != "benign" && len(v.UserSteps) == 0 {
				v.UserSteps = RuleSteps(f)
			}
			e.store.CacheVerdict(f.CacheKey, *v)
			return *v
		}
		if why != "" {
			e.alerter.Info("warning", "AI analysis unavailable for %s (%s); using rules", f.Title, why)
		}
	}
	return RuleVerdict(f, e.cfg)
}

// Process runs one finding through the pipeline. It returns the incident
// it created, or nil when nothing needed reporting.
func (e *Engine) Process(ctx context.Context, f *model.Finding) *model.Incident {
	if f.Score() < min(e.cfg.LLMMinScore, e.cfg.AlertMinScore) && !f.Signature() {
		return nil
	}
	e.mu.Lock()
	if e.inflight[f.Key] {
		e.mu.Unlock()
		return nil
	}
	e.inflight[f.Key] = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.inflight, f.Key)
		e.mu.Unlock()
	}()

	prior := e.store.LatestForKey(f.Key)
	reappeared := false
	if prior != nil {
		switch {
		case (prior.Status == model.StatusMitigated || prior.Status == model.StatusPartial) && len(f.Artifacts) > 0:
			reappeared = true // it was removed, yet the detector sees it again
		case prior.Status != model.StatusDryRun:
			return nil // already reported, dismissed or reverted
		}
	}
	v := e.Judge(ctx, f)
	if v.Verdict == "benign" {
		return nil
	}
	planned := e.responder.Plan(f, &v)
	now := model.Now()
	inc := &model.Incident{ID: model.NewIncidentID(), Created: now, Updated: now, Status: model.StatusOpen,
		Severity: Severity(f, v), Title: v.ThreatName + ": " + f.Title, Finding: *f, Verdict: v, Planned: planned}
	if reappeared {
		inc.Notes = append(inc.Notes, fmt.Sprintf("This came back after llmantivirus removed it (%s); something else is reinstalling it.", prior.ID))
		if v.Verdict == "malicious" && v.Category != "test_file" {
			inc.Severity = "critical"
		}
		step := "It came back after removal: run a full `llmantivirus scan` and look for another startup entry that reinstalls it."
		if !slices.Contains(inc.Verdict.UserSteps, step) {
			inc.Verdict.UserSteps = append([]string{step}, inc.Verdict.UserSteps...)
		}
	}
	switch {
	case len(planned) > 0 && e.responder.ShouldAutoAct(f, &inc.Verdict):
		inc.Actions = e.responder.Execute(inc, planned, true)
		inc.Status = Outcome(inc.Actions)
	case len(planned) > 0 && e.cfg.UnderAttack && e.cfg.Mode == "auto":
		// Under attack, contain suspicious findings right away with steps
		// that can all be undone; killing and quarantine wait for the user.
		var safe []model.ProposedAction
		for _, p := range responder.Reversible(planned) {
			if p.Action != model.ActQuarantineFile {
				safe = append(safe, p)
			}
		}
		inc.Actions = e.responder.Execute(inc, safe, false)
		inc.Status = model.StatusNeedsApproval
		inc.Notes = append(inc.Notes, "Under-attack mode: contained with reversible steps; approve to finish the job or dismiss to undo.")
	case len(planned) > 0:
		inc.Status = model.StatusNeedsApproval
		if e.cfg.Mode == "auto" && e.cfg.SuspendSuspicious {
			var pauses []model.ProposedAction
			for _, p := range planned {
				if p.Action == model.ActKillProcess || p.Action == model.ActSuspendProcess {
					pauses = append(pauses, model.ProposedAction{Action: model.ActSuspendProcess, Target: p.Target, Reason: "paused pending your review"})
				}
			}
			if len(pauses) > 0 {
				inc.Actions = e.responder.Execute(inc, pauses, false)
			}
		}
	}
	if r := e.maybeIsolate(inc); r != nil {
		inc.Actions = append([]model.ActionResult{*r}, inc.Actions...)
	}
	e.store.SaveIncident(inc)
	e.alerter.Incident(inc, false)
	return inc
}

func exfiltrating(inc *model.Incident) bool {
	switch inc.Verdict.Category {
	case "infostealer", "backdoor", "rat", "ransomware", "rootkit":
		return true
	}
	for _, a := range inc.Finding.Artifacts {
		if a.Kind == model.KindEndpoint || a.Kind == model.KindListener {
			return true
		}
	}
	return inc.Finding.HasRule("content.exfiltration")
}

// maybeIsolate cuts the machine off the network when, under attack, a
// confirmed threat is sending data out or taking remote control, and doing
// so won't cut off the analyst.
func (e *Engine) maybeIsolate(inc *model.Incident) *model.ActionResult {
	if !e.cfg.UnderAttack || !e.cfg.AutoIsolate || e.cfg.DryRun || e.fw == nil || inc.Verdict.Verdict != "malicious" ||
		inc.Verdict.Category == "test_file" || !exfiltrating(inc) || e.fw.State().Isolated {
		return nil
	}
	res := &model.ActionResult{Action: responder.ActIsolate, Label: "Cut this computer off the network", At: model.Now()}
	if !e.LLMLocal {
		res.Status = "skipped"
		res.Detail = "Didn't cut the internet because the AI analyst runs in the cloud; blocked the threat's own addresses instead. " +
			"Run `llmantivirus network isolate` to cut everything (analysis then falls back to rules)."
		return res
	}
	d, err := e.fw.Isolate(e.LLMAllow, inc.ID+": "+inc.Verdict.ThreatName)
	if err != nil {
		res.Status, res.Detail = "failed", "Couldn't isolate the network: "+err.Error()
		if errors.Is(err, firewall.ErrNeedsAdmin) {
			res.Detail = "Couldn't isolate the network: needs administrator rights"
		}
		return res
	}
	res.Status, res.Detail, res.Reversible = "done", d, true
	e.alerter.Info("action", "%s", d)
	return res
}

func (e *Engine) get(id string) (*model.Incident, error) {
	inc, err := e.store.GetIncident(id)
	if err != nil || inc == nil {
		return nil, fmt.Errorf("no incident %s", id)
	}
	return inc, nil
}

// Approve runs an incident's remaining planned actions.
func (e *Engine) Approve(id string) (*model.Incident, error) {
	inc, err := e.get(id)
	if err != nil {
		return nil, err
	}
	switch inc.Status {
	case model.StatusNeedsApproval, model.StatusOpen, model.StatusPartial, model.StatusDryRun:
	default:
		return nil, fmt.Errorf("%s is %s; nothing to approve", id, inc.Status)
	}
	done := map[string]bool{}
	var kept []model.ActionResult
	for _, a := range inc.Actions {
		if a.Status == "done" && a.Action != model.ActSuspendProcess {
			done[a.Action+"|"+a.Target] = true
			kept = append(kept, a)
		}
	}
	var todo []model.ProposedAction
	for _, p := range inc.Planned {
		if !done[p.Action+"|"+p.Target] {
			todo = append(todo, p)
		}
	}
	if len(todo) == 0 {
		todo = e.responder.Playbook(&inc.Finding)
	}
	inc.Actions = append(kept, e.responder.Execute(inc, todo, true)...)
	inc.Status = Outcome(inc.Actions)
	inc.Updated = model.Now()
	inc.Notes = append(inc.Notes, "Approved by the user at "+time.Now().Format("2006-01-02 15:04"))
	e.store.SaveIncident(inc)
	e.alerter.Incident(inc, true)
	return inc, nil
}

// Dismiss closes an incident. Containment that ran while it waited for
// approval (paused processes, blocks, disabled entries) is undone; a finished
// mitigation is left in place.
func (e *Engine) Dismiss(id string) (*model.Incident, error) {
	inc, err := e.get(id)
	if err != nil {
		return nil, err
	}
	if inc.Status == model.StatusNeedsApproval {
		inc.Notes = append(inc.Notes, e.responder.Revert(inc, false)...)
	}
	inc.Status = model.StatusDismissed
	inc.Updated = model.Now()
	inc.Notes = append(inc.Notes, "Dismissed by the user; llmantivirus won't alert on this exact item again.")
	e.store.SaveIncident(inc)
	e.alerter.Incident(inc, true)
	return inc, nil
}

// Revert marks an incident a false alarm and undoes what it can.
func (e *Engine) Revert(id string) (*model.Incident, error) {
	inc, err := e.get(id)
	if err != nil {
		return nil, err
	}
	inc.Notes = append(inc.Notes, e.responder.Revert(inc, true)...)
	inc.Status = model.StatusReverted
	inc.Updated = model.Now()
	inc.Notes = append(inc.Notes, "Marked as a false alarm: restored what could be restored and allowlisted its files.")
	e.store.ForgetVerdict(inc.Finding.CacheKey)
	e.store.SaveIncident(inc)
	e.alerter.Incident(inc, true)
	return inc, nil
}
