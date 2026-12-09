// Package detect turns what the collectors see (files, processes, sockets,
// persistence entries) into scored Findings with the artifacts a response
// could act on.
package detect

import (
	"bufio"
	"crypto/sha1"
	_ "embed"
	"encoding/hex"
	"fmt"
	"github.com/CarterCole/llmantivirus/internal/selfid"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/collect"
	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/fileinfo"
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/persist"
	"github.com/CarterCole/llmantivirus/internal/rules"
	"github.com/CarterCole/llmantivirus/internal/safety"
	"github.com/CarterCole/llmantivirus/internal/store"
)

//go:embed sha256.txt
var builtinHashes string

var hex64 = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

func parseHashes(text string, into map[string]bool) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		f := strings.Fields(strings.SplitN(sc.Text(), "#", 2)[0])
		if len(f) > 0 && hex64.MatchString(f[0]) {
			into[strings.ToLower(f[0])] = true
		}
	}
}

func short(s string) string {
	h := sha1.Sum([]byte(s))
	return hex.EncodeToString(h[:6])
}

var digits = regexp.MustCompile(`\d+`)

// Detector scores what it is shown.
type Detector struct {
	cfg          *config.Config
	safety       *safety.Safety
	store        *store.Store
	trusted      map[string]bool
	blocklist    map[string]bool
	allowHashes  map[string]bool
	allowSigners map[string]bool
}

// New builds a detector.
func New(cfg *config.Config, s *safety.Safety, st *store.Store) *Detector {
	d := &Detector{cfg: cfg, safety: s, store: st, trusted: map[string]bool{}, blocklist: map[string]bool{},
		allowHashes: map[string]bool{}, allowSigners: map[string]bool{}}
	for _, t := range cfg.TrustedDotdirs {
		d.trusted[t] = true
	}
	parseHashes(builtinHashes, d.blocklist)
	if b, err := os.ReadFile(cfg.BlocklistPath()); err == nil {
		parseHashes(string(b), d.blocklist)
	}
	for _, h := range cfg.AllowHashes {
		d.allowHashes[strings.ToLower(h)] = true
	}
	for _, s := range cfg.AllowSigners {
		d.allowSigners[s] = true
	}
	return d
}

// HashStatus returns "allow", "block" or "".
func (d *Detector) HashStatus(sha string) string {
	if sha == "" {
		return ""
	}
	sha = strings.ToLower(sha)
	if d.allowHashes[sha] {
		return "allow"
	}
	if d.store != nil {
		if s, _ := d.store.HashStatus(sha); s != "" {
			return s
		}
	}
	if d.blocklist[sha] {
		return "block"
	}
	return ""
}

// gate applies hash and signer allow/block lists. false drops the finding.
func (d *Detector) gate(hits *[]model.Hit, infos ...*fileinfo.Info) bool {
	for _, in := range infos {
		if in == nil {
			continue
		}
		switch d.HashStatus(in.SHA256) {
		case "allow":
			return false
		case "block":
			*hits = append(*hits, model.Hit{Rule: "sig.blocklist", Score: 100, Signature: true,
				Detail: in.Name + " matches a file already confirmed malicious"})
		}
		if in.Signature != nil && in.Signature.Valid && (d.allowSigners[in.Signature.TeamID] || d.allowSigners[in.Signature.Signer]) {
			return false
		}
	}
	return true
}

func score(hits []model.Hit) (int, bool) {
	f := model.Finding{Hits: hits}
	return f.Score(), f.Signature()
}

func publicInfo(in *fileinfo.Info, keepText bool) map[string]any {
	if in == nil {
		return nil
	}
	m := map[string]any{"path": in.Path, "name": in.Name, "exists": in.Exists, "size": in.Size, "sha256": in.SHA256,
		"type": in.Type, "executable": in.Executable, "hidden": in.Hidden, "entropy": fmt.Sprintf("%.2f", in.Entropy),
		"modified": store.Stamp(in.Modified)}
	if in.Signature != nil {
		m["signature"] = in.Signature
	}
	if in.Origin != "" {
		m["downloaded_from"] = in.Origin
	}
	if in.Gatekeeper != "" {
		m["gatekeeper"] = in.Gatekeeper
	}
	if in.MainExe != "" {
		m["main_executable"] = in.MainExe
	}
	if keepText {
		if in.Text != "" {
			m["text"] = in.Text
		}
		if len(in.Strings) > 0 {
			m["strings"] = in.Strings
		}
	}
	return m
}

// running finds processes whose executable is one of paths.
func running(procs []rules.Proc, paths ...string) []rules.Proc {
	var out []rules.Proc
	for _, p := range procs {
		for _, x := range paths {
			if x != "" && (p.Exe == x || strings.EqualFold(p.Exe, x) && runtime.GOOS == "windows" || strings.HasPrefix(p.Exe, x+"/Contents/")) {
				out = append(out, p)
				break
			}
		}
		if len(out) >= 5 {
			break
		}
	}
	return out
}

func procArtifact(p rules.Proc) model.Artifact {
	label := p.Name
	if label == "" {
		label = filepath.Base(p.Exe)
	}
	return model.Artifact{Kind: model.KindProcess, Label: label, PID: p.PID, CreateTime: p.Create, Path: p.Exe}
}

// ------------------------------------------------------------------ files

// CheckFile inspects one file or app bundle.
func (d *Detector) CheckFile(path string, deep bool, procs []rules.Proc) *model.Finding {
	if d.safety.SkipScan(path) {
		return nil
	}
	in := fileinfo.Inspect(path, d.cfg.MaxSampleBytes, deep)
	if in == nil || !in.Exists || (in.IsDir && !in.IsBundle) {
		return nil
	}
	hits := rules.FileHits(in, d.trusted)
	if !d.gate(&hits, in) || len(hits) == 0 {
		return nil
	}
	if sc, sig := score(hits); sc <= 0 && !sig {
		return nil
	}
	f := &model.Finding{Kind: model.KindFile, Key: "file:" + path + ":" + in.SHA256, CacheKey: "file:" + in.SHA256,
		Title: "File " + in.Name, Hits: hits}
	if in.SHA256 == "" {
		f.CacheKey = "file:" + path
	}
	if in.IsBundle {
		f.Title = "App " + in.Name
	}
	f.AddArtifact(model.Artifact{Kind: model.KindFile, Label: in.Name, Path: path, SHA256: in.SHA256})
	var running5 []map[string]any
	for _, p := range running(procs, path, in.MainExe) {
		f.AddArtifact(procArtifact(p))
		running5 = append(running5, map[string]any{"pid": p.PID, "name": p.Name})
	}
	f.Evidence = map[string]any{"file": publicInfo(in, true), "running_processes": running5}
	return f
}

// -------------------------------------------------------------- processes

var browserMarkers = []string{"Google Chrome", "Chromium", "Firefox", "Safari", "Brave", "Microsoft Edge", "msedge", "Arc.app",
	"Vivaldi", "Opera", "Orion", "Zen Browser", "1Password", "Bitwarden", "Dashlane", "Keychain Access", "chrome.exe", "firefox.exe"}

var bindShellTools = map[string]bool{"nc": true, "ncat": true, "netcat": true, "socat": true, "nc.exe": true, "ncat.exe": true, "socat.exe": true}
var shells = map[string]bool{"bash": true, "sh": true, "zsh": true, "dash": true, "ksh": true, "tcsh": true, "csh": true, "fish": true,
	"cmd.exe": true, "powershell.exe": true, "pwsh.exe": true, "pwsh": true}

// NetworkHits judges a process's sockets: bind shells, reverse shells, RAT
// listeners and mining-pool connections.
func NetworkHits(p rules.Proc, conns []collect.Conn, trusted map[string]bool) []model.Hit {
	var hits []model.Hit
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(p.Exe, `\`, "/")))
	if base == "" || base == "." {
		base = strings.ToLower(p.Name)
	}
	loc := rules.Location(p.Exe, trusted)
	flagged := loc.Temp || loc.Hidden || loc.Downloads || loc.Volume
	for _, c := range conns {
		switch {
		case c.Listening() && c.Exposed():
			switch {
			case bindShellTools[base]:
				hits = append(hits, model.Hit{Rule: "net.bind_shell_tool", Score: 50,
					Detail: fmt.Sprintf("%s is listening on %s port %d for connections from other machines (bind shell / backdoor)", base, strings.ToUpper(c.Proto), c.LocalPort)})
			case shells[base]:
				hits = append(hits, model.Hit{Rule: "net.shell_listener", Score: 65,
					Detail: fmt.Sprintf("a command shell (%s) owns a listening %s port %d: a bind shell", base, strings.ToUpper(c.Proto), c.LocalPort)})
			case flagged:
				hits = append(hits, model.Hit{Rule: "net.listener_unusual_location", Score: 25,
					Detail: fmt.Sprintf("a program in an unusual folder is listening on port %d", c.LocalPort)})
			}
			if rules.BackdoorPorts[c.LocalPort] {
				hits = append(hits, model.Hit{Rule: "net.backdoor_port", Score: 30,
					Detail: fmt.Sprintf("listening on port %d, a classic backdoor / RAT port", c.LocalPort)})
			}
		case c.Status == "ESTABLISHED" && c.RemoteIP != "" && !isLoopback(c.RemoteIP):
			if shells[base] {
				hits = append(hits, model.Hit{Rule: "net.shell_connection", Score: 60,
					Detail: fmt.Sprintf("a command shell (%s) is itself connected to %s: a reverse shell", base, c.Remote())})
			}
			if bindShellTools[base] && c.PublicRemote() {
				hits = append(hits, model.Hit{Rule: "net.netcat_connection", Score: 35,
					Detail: fmt.Sprintf("%s is connected to %s on the internet", base, c.Remote())})
			}
			if rules.MinerPorts[c.RemotePort] && c.PublicRemote() {
				hits = append(hits, model.Hit{Rule: "proc.miner_port", Score: 25,
					Detail: fmt.Sprintf("connected to %s, a port typical of mining pools / C2", c.Remote())})
			}
			if flagged && c.PublicRemote() {
				hits = append(hits, model.Hit{Rule: "net.unusual_location_outbound", Score: 15,
					Detail: fmt.Sprintf("a program in an unusual folder is talking to %s", c.Remote())})
			}
		}
	}
	return hits
}

func isLoopback(ip string) bool {
	return strings.HasPrefix(ip, "127.") || ip == "::1" || ip == "localhost"
}

// CheckProcess judges one process. deep=true also inspects files and
// sockets even when the cheap checks found nothing.
func (d *Detector) CheckProcess(p rules.Proc, conns []collect.Conn, deep bool) *model.Finding {
	return d.CheckProcessWith(p, conns, deep)
}

// CheckProcessWith is CheckProcess with extra evidence found elsewhere
// (for example, a process posing as part of llmantivirus).
func (d *Detector) CheckProcessWith(p rules.Proc, conns []collect.Conn, deep bool, extra ...model.Hit) *model.Finding {
	if d.safety.ProtectedPID(p.PID) {
		return nil
	}
	if p.Exe != "" && d.safety.InHome(p.Exe) && !selfid.FileIsUs(p.Exe) {
		extra = append(extra, model.Hit{Rule: "self.impostor", Score: 65,
			Detail: "runs from llmantivirus's own folder but isn't llmantivirus's code: " + p.Exe})
	}
	if len(extra) == 0 && (d.safety.IsSelfExe(p.Exe) || p.Exe != "" && d.safety.SkipScan(p.Exe)) {
		return nil
	}
	if rules.IsInterpreter(p.Exe) {
		for i, a := range p.Cmdline {
			if i > 0 && i < 3 && strings.ContainsAny(a, `/\`) && d.safety.SkipScan(a) {
				return nil
			}
		}
	}
	mine := []collect.Conn{}
	for _, c := range conns {
		if c.PID == p.PID {
			mine = append(mine, c)
		}
	}
	hits := rules.ProcessHits(p, d.trusted)
	hits = append(hits, extra...)
	hits = append(hits, claimHits("proc", p.PID, p.Name, p.Exe, "")...)
	hits = append(hits, NetworkHits(p, mine, d.trusted)...)
	if sc, sig := score(hits); !deep && sc <= 0 && !sig {
		return nil
	}
	det := collect.ProcessDetails(p.PID, conns)
	var exeInfo, scriptInfo *fileinfo.Info
	if p.Exe != "" && !rules.IsSystemPath(p.Exe) {
		exeInfo = fileinfo.Inspect(p.Exe, d.cfg.MaxSampleBytes, false)
		if exeInfo.Signature != nil && !exeInfo.Signature.Valid {
			exeInfo.Signature = fileinfo.RunningSignature(p.PID, p.Exe)
		}
		loc := rules.Location(p.Exe, d.trusted)
		hits = append(hits, rules.SignatureHits("proc", exeInfo.Signature, loc.Temp || loc.Hidden || loc.Downloads || loc.Volume)...)
	}
	if rules.IsInterpreter(p.Exe) || rules.IsInterpreter(p.Name) {
		if s := rules.ScriptArgument(p.Cmdline); s != "" && strings.ContainsAny(s, `/\`) && !rules.IsSystemPath(s) {
			if st, err := os.Stat(s); err == nil && !st.IsDir() {
				scriptInfo = fileinfo.Inspect(s, d.cfg.MaxSampleBytes, false)
				hits = append(hits, rules.ContentHits(scriptInfo.Text, "script "+scriptInfo.Name)...)
			}
		}
	}
	if len(det.CredFiles) > 0 {
		browser := false
		for _, m := range browserMarkers {
			if strings.Contains(p.Exe, m) {
				browser = true
			}
		}
		if !browser {
			hits = append(hits, model.Hit{Rule: "proc.credential_files", Score: 45, Detail: "has browser / keychain / wallet credential files open: " + det.CredFiles[0]})
		}
	}
	hits = dropTrust(hits)
	if !d.gate(&hits, exeInfo, scriptInfo) {
		return nil
	}
	if sc, sig := score(hits); sc <= 0 && !sig {
		return nil
	}
	name := p.Name
	if name == "" {
		name = filepath.Base(p.Exe)
	}
	cmd := p.CmdText()
	norm := digits.ReplaceAllString(cmd, "#")
	exeKey, scriptKey := p.Exe, ""
	if exeInfo != nil && exeInfo.SHA256 != "" {
		exeKey = exeInfo.SHA256
	}
	if scriptInfo != nil {
		scriptKey = scriptInfo.SHA256
	}
	exeOrName := p.Exe
	if exeOrName == "" {
		exeOrName = name
	}
	f := &model.Finding{Kind: model.KindProcess, Key: "proc:" + exeOrName + ":" + short(norm),
		CacheKey: "proc:" + exeKey + ":" + scriptKey + ":" + short(norm), Title: fmt.Sprintf("Process %s (pid %d)", name, p.PID), Hits: hits}
	f.AddArtifact(procArtifact(p))
	if exeInfo != nil && exeInfo.Exists && !rules.IsInterpreter(p.Exe) {
		f.AddArtifact(model.Artifact{Kind: model.KindFile, Label: filepath.Base(p.Exe), Path: p.Exe, SHA256: exeInfo.SHA256})
	}
	if scriptInfo != nil && scriptInfo.Exists {
		f.AddArtifact(model.Artifact{Kind: model.KindFile, Label: scriptInfo.Name, Path: scriptInfo.Path, SHA256: scriptInfo.SHA256})
	}
	addNetArtifacts(f, p, mine)
	f.Evidence = map[string]any{
		"process": map[string]any{"pid": p.PID, "ppid": p.PPID, "name": name, "exe": p.Exe, "cmdline": sysutilTrim(cmd, 4000),
			"user": p.User, "cpu_percent": fmt.Sprintf("%.0f", p.CPU), "started": time.UnixMilli(p.Create).Format("2006-01-02 15:04:05")},
		"details":    det,
		"executable": publicInfo(exeInfo, false),
		"script":     publicInfo(scriptInfo, true),
	}
	return f
}

func sysutilTrim(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// addNetArtifacts offers the remotes a process talks to and the ports it
// listens on as things a response can block or close.
func addNetArtifacts(f *model.Finding, p rules.Proc, conns []collect.Conn) {
	remotes, listeners := 0, 0
	for _, c := range conns {
		switch {
		case c.Listening() && c.Exposed() && listeners < 5:
			listeners++
			f.AddArtifact(model.Artifact{Kind: model.KindListener, Label: p.Name, Address: c.LocalIP, Port: c.LocalPort, Proto: c.Proto,
				PID: p.PID, Extra: map[string]any{"pid": p.PID}})
		case c.Status == "ESTABLISHED" && c.PublicRemote() && remotes < 5:
			remotes++
			f.AddArtifact(model.Artifact{Kind: model.KindEndpoint, Label: fmt.Sprintf("%s ↔ %s", p.Name, c.Remote()), Address: c.RemoteIP,
				Port: c.RemotePort, Proto: c.Proto, Extra: map[string]any{"pid": p.PID}})
		}
	}
}

// ------------------------------------------------------------ persistence

var mechTitles = map[string]string{"launchd": "Launch item", "cron_line": "Cron job", "profile_line": "Shell profile line",
	"hosts_entry": "Hosts file entry", "login_hook": "Login hook", "periodic": "Periodic script", "emond": "Event Monitor rule",
	"auth_plugin": "Authorization plugin", "kext": "Kernel extension", "sudoers": "sudoers rule", "ssh_key": "SSH authorized key",
	"run_key": "Run key", "startup_folder": "Startup folder item", "winlogon": "Winlogon setting", "boot_execute": "BootExecute entry",
	"ifeo": "Image File Execution Options hijack", "appinit": "AppInit DLL", "lsa_package": "LSA package", "lsa_setting": "LSA setting",
	"cmd_autorun": "cmd AutoRun", "netsh_helper": "netsh helper", "com_hijack": "COM hijack", "service": "Service", "driver": "Driver",
	"scheduled_task": "Scheduled task", "wmi_subscription": "WMI subscription", "defender_exclusion": "Defender exclusion"}

// claimHits checks that a program claiming to be from Apple or a known
// vendor (by its name, its app bundle or its launch label) is signed by
// them. Signatures are cached per file, so this is cheap after the first look.
func claimHits(prefix string, pid int32, name, exe, label string) []model.Hit {
	if exe == "" || rules.WebAppShim(exe) {
		return nil
	}
	var out []model.Hit
	if runtime.GOOS == "darwin" && !rules.SIPProtected(exe) && (rules.CoreProcessName(name) || rules.CoreProcessName(filepath.Base(exe))) {
		out = append(out, rules.AppleClaimHits(name, exe, fileinfo.RunningSignature(pid, exe))...)
	}
	if v, claim := rules.ClaimedVendor(name, exe, label); v != nil && !rules.IsSystemPath(exe) {
		out = append(out, rules.VendorHits(prefix, v, claim, fileinfo.RunningSignature(pid, exe))...)
	}
	return out
}

// ClaimHits is claimHits for the signers report.
func ClaimHits(pid int32, name, exe string) []model.Hit { return claimHits("proc", pid, name, exe, "") }

// dropTrust removes the credit for a valid signature when the signer
// isn't who the program claims to be.
func dropTrust(hits []model.Hit) []model.Hit {
	fake := false
	for _, h := range hits {
		if strings.HasSuffix(h.Rule, ".fake_vendor") || h.Rule == "proc.fake_apple" || h.Rule == "self.impostor" {
			fake = true
		}
	}
	if !fake {
		return hits
	}
	out := hits[:0]
	for _, h := range hits {
		if !strings.HasSuffix(h.Rule, ".trusted_signer") && !strings.HasSuffix(h.Rule, ".platform_signed") {
			out = append(out, h)
		}
	}
	return out
}

// CheckPersistence judges one persistence entry and what it launches.
func (d *Detector) CheckPersistence(it persist.Item, procs []rules.Proc) *model.Finding {
	if it.FileBacked && d.safety.SkipScan(it.Location) {
		return nil
	}
	hits := append([]model.Hit{}, it.Hits...)
	if it.Program != "" {
		switch {
		case d.safety.InHome(it.Program):
			// Our own guardian resurrector points here; anything else
			// starting a program from our folder is hiding behind us.
			if selfid.FileIsUs(it.Program) {
				return nil
			}
			hits = append(hits, model.Hit{Rule: "self.impostor", Score: 65,
				Detail: "starts a program from llmantivirus's own folder that isn't llmantivirus's code: " + it.Program})
		case d.safety.IsSelfExe(it.Program) || d.safety.IsSelfPath(it.Program):
			return nil
		}
		if !rules.IsInterpreter(it.Program) {
			hits = append(hits, claimHits("persist.program", 0, "", it.Program, it.Label)...)
		}
	}
	hits = append(hits, rules.ContentHits(it.Command, "the startup command")...)
	var progInfo, scriptInfo *fileinfo.Info
	if it.Program != "" {
		hits = append(hits, rules.LocationHits("persist.program", "The program it starts", it.Program,
			rules.LocScores{Temp: 40, Hidden: 30, Downloads: 20, Volume: 20, AppData: 15}, d.trusted)...)
		if !rules.IsSystemPath(it.Program) && !rules.IsInterpreter(it.Program) {
			progInfo = fileinfo.Inspect(it.Program, d.cfg.MaxSampleBytes, false)
			if !progInfo.Exists {
				hits = append(hits, model.Hit{Rule: "persist.missing_program", Score: 5, Detail: "the program it starts no longer exists: " + it.Program})
			} else {
				homebrew := strings.HasPrefix(it.Program, "/opt/homebrew/") || strings.HasPrefix(it.Program, "/usr/local/") || strings.HasPrefix(it.Label, "homebrew.")
				if !homebrew {
					loc := rules.Location(it.Program, d.trusted)
					hits = append(hits, rules.SignatureHits("persist.program", progInfo.Signature, loc.Temp || loc.Hidden || loc.Downloads)...)
				}
				if progInfo.Scriptish {
					hits = append(hits, rules.ContentHits(progInfo.Text, "started script "+progInfo.Name)...)
				}
				if len(progInfo.Strings) > 0 {
					hits = append(hits, rules.ContentHits(strings.Join(progInfo.Strings, "\n"), "strings in "+progInfo.Name)...)
				}
			}
		}
	}
	if it.Script != "" {
		hits = append(hits, rules.LocationHits("persist.script", "The script it runs", it.Script,
			rules.LocScores{Temp: 30, Hidden: 25, Downloads: 15, AppData: 10}, d.trusted)...)
		if st, err := os.Stat(it.Script); err == nil && !st.IsDir() && !rules.IsSystemPath(it.Script) {
			scriptInfo = fileinfo.Inspect(it.Script, d.cfg.MaxSampleBytes, false)
			hits = append(hits, rules.ContentHits(scriptInfo.Text, "started script "+scriptInfo.Name)...)
		}
	}
	if !d.gate(&hits, progInfo, scriptInfo) {
		return nil
	}
	if sc, sig := score(hits); sc <= 0 && !sig {
		return nil
	}
	title := mechTitles[it.Mechanism]
	if title == "" {
		title = it.Mechanism
	}
	ps, ss := "", ""
	if progInfo != nil {
		ps = progInfo.SHA256
	}
	if scriptInfo != nil {
		ss = scriptInfo.SHA256
	}
	f := &model.Finding{Kind: model.KindPersistence, Key: "persist:" + it.Key() + ":" + it.Fingerprint,
		CacheKey: "persist:" + it.Mechanism + ":" + it.Fingerprint + ":" + ps + ":" + ss, Title: title + " " + it.Label, Hits: hits}
	if it.Actionable {
		f.AddArtifact(it.Artifact())
	}
	var watched []string
	for _, in := range []*fileinfo.Info{progInfo, scriptInfo} {
		if in != nil && in.Exists && (!in.IsDir || in.IsBundle) {
			f.AddArtifact(model.Artifact{Kind: model.KindFile, Label: in.Name, Path: in.Path, SHA256: in.SHA256})
			watched = append(watched, in.Path)
		}
	}
	for _, p := range running(procs, watched...) {
		f.AddArtifact(procArtifact(p))
	}
	f.Evidence = map[string]any{"entry": it, "program": publicInfo(progInfo, true), "script": publicInfo(scriptInfo, true)}
	return f
}
