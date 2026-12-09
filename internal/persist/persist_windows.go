//go:build windows

package persist

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/fileinfo"
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/rules"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
	"github.com/CarterCole/llmantivirus/internal/vault"
)

var hives = map[string]registry.Key{"HKCU": registry.CURRENT_USER, "HKLM": registry.LOCAL_MACHINE}

// Registry locations whose values each start a program.
var runKeys = []string{
	`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
	`HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`,
	`HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`,
	`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`,
	`HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`,
	`HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`,
	`HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`,
	`HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce`,
}

// StartupDirs are the Startup folders.
func StartupDirs() []string {
	return []string{
		config.Expand(`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`),
		config.Expand(`%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp`),
	}
}

// LaunchDirs are the folders the monitor watches for new persistence files.
func LaunchDirs() []string { return StartupDirs() }

func splitKey(full string) (registry.Key, string, string) {
	i := strings.Index(full, `\`)
	return hives[full[:i]], full[:i], full[i+1:]
}

type regValue struct {
	Name  string
	Type  uint32
	Str   string
	Multi []string
	Int   uint64
}

func (v regValue) text() string {
	switch v.Type {
	case registry.MULTI_SZ:
		return strings.Join(v.Multi, " | ")
	case registry.DWORD, registry.QWORD:
		return fmt.Sprint(v.Int)
	}
	return v.Str
}

func readValue(k registry.Key, name string) (regValue, bool) {
	_, typ, err := k.GetValue(name, nil)
	if err != nil {
		return regValue{}, false
	}
	rv := regValue{Name: name, Type: typ}
	switch typ {
	case registry.SZ, registry.EXPAND_SZ:
		rv.Str, _, _ = k.GetStringValue(name)
	case registry.MULTI_SZ:
		rv.Multi, _, _ = k.GetStringsValue(name)
	case registry.DWORD, registry.QWORD:
		rv.Int, _, _ = k.GetIntegerValue(name)
	default:
		return rv, false
	}
	return rv, true
}

func readValues(full string) []regValue {
	root, _, path := splitKey(full)
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadValueNames(0)
	var out []regValue
	for _, n := range names {
		if v, ok := readValue(k, n); ok {
			out = append(out, v)
		}
	}
	return out
}

func readOne(full, name string) (regValue, bool) {
	root, _, path := splitKey(full)
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return regValue{}, false
	}
	defer k.Close()
	return readValue(k, name)
}

func subKeys(full string) []string {
	root, _, path := splitKey(full)
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	n, _ := k.ReadSubKeyNames(0)
	return n
}

// SplitCommand separates a Windows command line into program and arguments.
func SplitCommand(cmd string) (string, []string) {
	cmd = strings.TrimSpace(config.Expand(cmd))
	var prog, rest string
	switch {
	case strings.HasPrefix(cmd, `"`):
		if j := strings.Index(cmd[1:], `"`); j >= 0 {
			prog, rest = cmd[1:j+1], cmd[j+2:]
		} else {
			prog = strings.Trim(cmd, `"`)
		}
	default:
		low := strings.ToLower(cmd)
		cut := -1
		for _, ext := range []string{".exe", ".com", ".bat", ".cmd", ".scr", ".dll"} {
			if i := strings.Index(low, ext); i >= 0 && (cut < 0 || i+len(ext) < cut) {
				cut = i + len(ext)
			}
		}
		if cut > 0 {
			prog, rest = cmd[:cut], cmd[cut:]
		} else if f := strings.Fields(cmd); len(f) > 0 {
			prog, rest = f[0], strings.TrimPrefix(cmd, f[0])
		}
	}
	args := []string{prog}
	inq, cur := false, strings.Builder{}
	for _, r := range strings.TrimSpace(rest) {
		switch {
		case r == '"':
			inq = !inq
		case r == ' ' && !inq:
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	if !strings.ContainsAny(prog, `\/`) && prog != "" {
		if !strings.Contains(prog, ".") {
			prog += ".exe"
		}
		if p := filepath.Join(config.Expand(`%SystemRoot%\System32`), prog); exists(p) {
			prog = p
		}
	}
	return prog, args
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// fillCommand sets Program / Script / Inline from a command line.
func (it *Item) fillCommand(cmd, rulePrefix string) {
	it.Command = cmd
	prog, args := SplitCommand(cmd)
	it.Program = prog
	base := strings.ToLower(filepath.Base(prog))
	switch {
	case base == "rundll32.exe" && len(args) > 1:
		it.Script = strings.SplitN(args[1], ",", 2)[0]
	case base == "regsvr32.exe" || base == "mshta.exe":
		it.Hits = append(it.Hits, model.Hit{Rule: rulePrefix + ".lolbin", Score: 30, Detail: "starts through " + base + ", a common malware launcher"})
		if s := rules.ScriptArgument(args); s != "" {
			it.Script = s
		}
	case rules.IsInterpreter(prog):
		if rules.HasInlineCode(args) {
			it.Inline = true
			it.Hits = append(it.Hits, model.Hit{Rule: rulePrefix + ".inline_script", Score: 20, Detail: "runs inline script code at startup"})
		} else if s := rules.ScriptArgument(args); s != "" {
			it.Script = s
		}
	}
	for _, ch := range rules.ContentHits(cmd, "command") {
		it.Hits = append(it.Hits, ch)
	}
}

func regItem(mech, key string, v regValue, scope string) Item {
	it := Item{Mechanism: mech, Label: v.Name, Location: key, Scope: scope, Actionable: true,
		Text: v.text(), Fingerprint: fingerprint(key, v.Name, v.text()),
		Extra: map[string]any{"name": v.Name, "value": v.text(), "reg_type": v.Type}}
	if v.Name == "" {
		it.Label = "(Default)"
	}
	return it
}

func scopeOf(key string) string {
	if strings.HasPrefix(key, "HKCU") {
		return "user"
	}
	return "system"
}

// Enumerate lists persistence on this PC.
func Enumerate(o Options) []Item {
	var out []Item
	for _, key := range runKeys {
		for _, v := range readValues(key) {
			it := regItem("run_key", key, v, scopeOf(key))
			it.fillCommand(v.text(), "run_key")
			out = append(out, it)
		}
	}
	for _, d := range StartupDirs() {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if strings.EqualFold(e.Name(), "desktop.ini") {
				continue
			}
			p := filepath.Join(d, e.Name())
			created, modified := fileTimes(p)
			it := Item{Mechanism: "startup_folder", Label: e.Name(), Location: p, Program: p, Scope: map[bool]string{true: "user", false: "system"}[strings.HasPrefix(p, config.Expand("~"))],
				Created: created, Modified: modified, FileBacked: true, Actionable: true, Fingerprint: fingerprint(p, fmt.Sprint(modified)), Extra: map[string]any{}}
			if t := shortcutTarget(p); t != "" {
				it.fillCommand(t, "startup")
				it.Extra["target"] = t
			}
			it.Hits = append(it.Hits, RecentHit("startup", created)...)
			out = append(out, it)
		}
	}
	out = append(out, winlogonItems()...)
	out = append(out, ifeoItems()...)
	out = append(out, appInitItems()...)
	out = append(out, lsaItems()...)
	out = append(out, autorunItems()...)
	out = append(out, netshItems()...)
	out = append(out, comHijackItems()...)
	out = append(out, serviceItems()...)
	out = append(out, taskItems()...)
	out = append(out, wmiItems()...)
	out = append(out, defenderExclusionItems()...)
	out = append(out, ProfileItems(config.ExpandAll(o.ShellProfiles))...)
	out = append(out, HostsItems(config.Expand(`%SystemRoot%\System32\drivers\etc\hosts`))...)
	return out
}

func shortcutTarget(p string) string {
	if !strings.EqualFold(filepath.Ext(p), ".lnk") {
		return ""
	}
	r := sysutil.PowerShell(10*time.Second, `$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:LLMAV_PATH); "$($s.TargetPath) $($s.Arguments)"`, "LLMAV_PATH="+p)
	return strings.TrimSpace(r.Stdout)
}

const winlogonKey = `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon`

func winlogonItems() []Item {
	var out []Item
	defaults := map[string]string{"Shell": "explorer.exe", "Userinit": `C:\Windows\system32\userinit.exe,`}
	for _, key := range []string{winlogonKey, `HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon`} {
		for name, def := range defaults {
			v, ok := readOne(key, name)
			if !ok {
				continue
			}
			val := strings.TrimSpace(v.Str)
			norm := strings.ToLower(strings.TrimSuffix(val, ","))
			if norm == strings.ToLower(strings.TrimSuffix(def, ",")) || (name == "Userinit" && norm == "userinit.exe") {
				continue
			}
			it := regItem("winlogon", key, v, scopeOf(key))
			it.Extra["default"] = def
			it.fillCommand(strings.Split(val, ",")[0], "winlogon")
			it.Hits = append(it.Hits, model.Hit{Rule: "persist.winlogon", Score: 50,
				Detail: fmt.Sprintf("Winlogon %s was changed to %q (default %q)", name, val, def)})
			out = append(out, it)
		}
	}
	if v, ok := readOne(`HKLM\System\CurrentControlSet\Control\Session Manager`, "BootExecute"); ok {
		for _, s := range v.Multi {
			if s != "" && !strings.EqualFold(s, "autocheck autochk *") {
				it := regItem("boot_execute", `HKLM\System\CurrentControlSet\Control\Session Manager`, v, "system")
				it.Extra["entry"] = s
				it.Extra["name"] = "BootExecute:" + s
				it.Hits = append(it.Hits, model.Hit{Rule: "persist.boot_execute", Score: 40, Detail: "runs at boot before Windows starts: " + s})
				out = append(out, it)
			}
		}
	}
	return out
}

func ifeoItems() []Item {
	var out []Item
	base := `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
	for _, exe := range subKeys(base) {
		key := base + `\` + exe
		if v, ok := readOne(key, "Debugger"); ok && strings.TrimSpace(v.Str) != "" {
			it := regItem("ifeo", key, v, "system")
			it.Label = exe + " Debugger"
			it.fillCommand(v.Str, "ifeo")
			sc := 45
			if rules.IsSecurityTool(exe) {
				sc = 70
			}
			it.Hits = append(it.Hits, model.Hit{Rule: "persist.ifeo_debugger", Score: sc,
				Detail: fmt.Sprintf("starting %s runs %s instead (Image File Execution Options hijack)", exe, v.Str)})
			out = append(out, it)
		}
	}
	sp := `HKLM\Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit`
	for _, exe := range subKeys(sp) {
		key := sp + `\` + exe
		if v, ok := readOne(key, "MonitorProcess"); ok && v.Str != "" {
			it := regItem("ifeo", key, v, "system")
			it.Label = exe + " MonitorProcess"
			it.fillCommand(v.Str, "ifeo")
			it.Hits = append(it.Hits, model.Hit{Rule: "persist.silent_exit", Score: 45, Detail: fmt.Sprintf("runs %s whenever %s exits", v.Str, exe)})
			out = append(out, it)
		}
	}
	return out
}

func appInitItems() []Item {
	var out []Item
	for _, key := range []string{`HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows`, `HKLM\Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows`} {
		v, ok := readOne(key, "AppInit_DLLs")
		if !ok || strings.TrimSpace(v.Str) == "" {
			continue
		}
		load, _ := readOne(key, "LoadAppInit_DLLs")
		it := regItem("appinit", key, v, "system")
		it.Program = strings.Fields(strings.ReplaceAll(v.Str, ",", " "))[0]
		sc := 25
		if load.Int == 1 {
			sc = 55
		}
		it.Hits = append(it.Hits, model.Hit{Rule: "persist.appinit_dlls", Score: sc, Detail: "AppInit_DLLs loads " + v.Str + " into every GUI program"})
		out = append(out, it)
	}
	return out
}

var lsaDefaults = map[string]bool{"": true, "kerberos": true, "msv1_0": true, "schannel": true, "wdigest": true, "tspkg": true,
	"pku2u": true, "cloudap": true, "negoexts": true, "livessp": true, "scecli": true, "rassfm": true}

func lsaItems() []Item {
	var out []Item
	key := `HKLM\System\CurrentControlSet\Control\Lsa`
	for _, name := range []string{"Security Packages", "Authentication Packages", "Notification Packages"} {
		v, ok := readOne(key, name)
		if !ok {
			continue
		}
		for _, pkg := range v.Multi {
			p := strings.ToLower(strings.Trim(pkg, `"`))
			if lsaDefaults[p] {
				continue
			}
			it := regItem("lsa_package", key, v, "system")
			it.Label = name + ": " + pkg
			it.Extra["name"] = name + ":" + pkg
			it.Extra["value_name"] = name
			it.Extra["entry"] = pkg
			it.Program = config.Expand(`%SystemRoot%\System32\` + pkg + ".dll")
			it.Hits = append(it.Hits, model.Hit{Rule: "persist.lsa_package", Score: 35,
				Detail: fmt.Sprintf("non-default LSA %s entry %q (loaded into the login process, can steal passwords)", strings.ToLower(name), pkg)})
			out = append(out, it)
		}
	}
	if v, ok := readOne(`HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential"); ok && v.Int == 1 {
		it := regItem("lsa_setting", `HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest`, v, "system")
		it.Hits = append(it.Hits, model.Hit{Rule: "persist.wdigest", Score: 45, Detail: "WDigest is set to keep plain-text passwords in memory (a credential-theft setup)"})
		it.Extra["default_int"] = 0
		out = append(out, it)
	}
	return out
}

func autorunItems() []Item {
	var out []Item
	for _, key := range []string{`HKCU\Software\Microsoft\Command Processor`, `HKLM\Software\Microsoft\Command Processor`} {
		if v, ok := readOne(key, "AutoRun"); ok && strings.TrimSpace(v.Str) != "" {
			it := regItem("cmd_autorun", key, v, scopeOf(key))
			it.fillCommand(v.Str, "cmd_autorun")
			it.Hits = append(it.Hits, model.Hit{Rule: "persist.cmd_autorun", Score: 40, Detail: "every cmd.exe window first runs " + v.Str})
			out = append(out, it)
		}
	}
	return out
}

func netshItems() []Item {
	var out []Item
	key := `HKLM\Software\Microsoft\NetSh`
	for _, v := range readValues(key) {
		dll := v.Str
		if !strings.ContainsAny(dll, `\/`) {
			if exists(filepath.Join(config.Expand(`%SystemRoot%\System32`), dll)) {
				continue
			}
		} else if rules.IsSystemPath(dll) {
			continue
		}
		it := regItem("netsh_helper", key, v, "system")
		it.Program = dll
		it.Hits = append(it.Hits, model.Hit{Rule: "persist.netsh_helper", Score: 45, Detail: "netsh helper DLL outside Windows: " + dll})
		out = append(out, it)
	}
	return out
}

func comHijackItems() []Item {
	var out []Item
	base := `HKCU\Software\Classes\CLSID`
	for _, clsid := range subKeys(base) {
		for _, srv := range []string{"InprocServer32", "LocalServer32"} {
			key := base + `\` + clsid + `\` + srv
			v, ok := readOne(key, "")
			if !ok || strings.TrimSpace(v.Str) == "" {
				continue
			}
			prog, _ := SplitCommand(v.Str)
			loc := rules.Location(prog, nil)
			shadow := len(subKeys(`HKLM\Software\Classes\CLSID\`+clsid)) > 0
			if !shadow && !loc.Temp && !loc.Hidden && !loc.Downloads {
				continue
			}
			it := regItem("com_hijack", key, v, "user")
			it.Label = clsid + " " + srv
			it.Program = prog
			if shadow {
				it.Hits = append(it.Hits, model.Hit{Rule: "persist.com_hijack", Score: 45,
					Detail: fmt.Sprintf("per-user registration overrides the system COM object %s with %s", clsid, prog)})
			}
			out = append(out, it)
		}
	}
	return out
}

func serviceItems() []Item {
	var out []Item
	base := `HKLM\System\CurrentControlSet\Services`
	for _, name := range subKeys(base) {
		key := base + `\` + name
		img, ok := readOne(key, "ImagePath")
		if !ok || img.Str == "" {
			continue
		}
		start, _ := readOne(key, "Start")
		typ, _ := readOne(key, "Type")
		if start.Int > 2 { // only boot / system / automatic start
			continue
		}
		cmd := img.Str
		if strings.HasPrefix(strings.ToLower(cmd), `\systemroot\`) {
			cmd = config.Expand(`%SystemRoot%`) + cmd[len(`\SystemRoot`):]
		} else if strings.HasPrefix(strings.ToLower(cmd), `system32\`) {
			cmd = config.Expand(`%SystemRoot%\`) + cmd
		} else if strings.HasPrefix(cmd, `\??\`) {
			cmd = cmd[4:]
		}
		prog, args := SplitCommand(cmd)
		isDriver := typ.Int == 1 || typ.Int == 2
		if rules.IsSystemPath(prog) && !rules.IsInterpreter(prog) {
			continue
		}
		it := regItem("service", key, img, "system")
		it.Label = name
		it.Extra["name"] = name
		it.Extra["start"] = start.Int
		it.Extra["driver"] = isDriver
		it.fillCommand(cmd, "service")
		if isDriver {
			it.Mechanism = "driver"
			sig := fileinfo.CodeSignature(prog)
			if sig != nil && (sig.Status == "unsigned" || !sig.Valid) {
				it.Hits = append(it.Hits, model.Hit{Rule: "persist.unsigned_driver", Score: 50, Detail: "kernel driver " + name + " is not validly signed"})
			}
		}
		if rules.IsInterpreter(prog) {
			it.Hits = append(it.Hits, model.Hit{Rule: "persist.script_service", Score: 30, Detail: fmt.Sprintf("service %s runs a script interpreter: %s", name, strings.Join(args, " "))})
		}
		out = append(out, it)
	}
	return out
}

type taskInfo struct {
	Path    string   `json:"Path"`
	Name    string   `json:"Name"`
	State   string   `json:"State"`
	Author  string   `json:"Author"`
	Hidden  bool     `json:"Hidden"`
	Actions []string `json:"Actions"`
}

func taskItems() []Item {
	r := sysutil.PowerShell(60*time.Second, `Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } | ForEach-Object {
  [pscustomobject]@{ Path=$_.TaskPath; Name=$_.TaskName; State=[string]$_.State; Author=[string]$_.Author; Hidden=[bool]$_.Settings.Hidden;
    Actions=@($_.Actions | Where-Object { $_.Execute } | ForEach-Object { ("""" + $_.Execute + """ " + $_.Arguments).Trim() }) } } | ConvertTo-Json -Compress -Depth 3`)
	if !r.OK() {
		return nil
	}
	var tasks []taskInfo
	if err := json.Unmarshal([]byte(strings.TrimSpace(r.Stdout)), &tasks); err != nil {
		var one taskInfo
		if json.Unmarshal([]byte(strings.TrimSpace(r.Stdout)), &one) != nil {
			return nil
		}
		tasks = []taskInfo{one}
	}
	var out []Item
	for _, t := range tasks {
		if len(t.Actions) == 0 {
			continue
		}
		prog, _ := SplitCommand(t.Actions[0])
		microsoft := strings.HasPrefix(t.Path, `\Microsoft\`)
		if microsoft && rules.IsSystemPath(prog) && !rules.IsInterpreter(prog) {
			continue
		}
		full := t.Path + t.Name
		it := Item{Mechanism: "scheduled_task", Label: full, Location: full, Scope: "system", Actionable: true,
			Text: strings.Join(t.Actions, "\n"), Fingerprint: fingerprint(full, strings.Join(t.Actions, "|")),
			Extra: map[string]any{"name": t.Name, "task_path": t.Path, "author": t.Author}}
		it.fillCommand(t.Actions[0], "task")
		if t.Hidden {
			it.Hits = append(it.Hits, model.Hit{Rule: "persist.hidden_task", Score: 25, Detail: "scheduled task is marked hidden"})
		}
		if microsoft {
			it.Hits = append(it.Hits, model.Hit{Rule: "persist.task_impersonation", Score: 35,
				Detail: "task sits in the \\Microsoft\\ folder but runs a program outside Windows: " + prog})
		}
		out = append(out, it)
	}
	return out
}

type wmiConsumer struct {
	Name     string `json:"Name"`
	Class    string `json:"Class"`
	Command  string `json:"Command"`
	Script   string `json:"Script"`
	Filter   string `json:"Filter"`
	Query    string `json:"Query"`
	Bindings int    `json:"Bindings"`
}

func wmiItems() []Item {
	r := sysutil.PowerShell(30*time.Second, `$b = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue)
@(Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue | Where-Object {
  $_.CimClass.CimClassName -in 'CommandLineEventConsumer','ActiveScriptEventConsumer' } | ForEach-Object {
  $c = $_; $bind = @($b | Where-Object { $_.Consumer.Name -eq $c.Name })
  $f = if ($bind) { Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | Where-Object { $_.Name -eq $bind[0].Filter.Name } } else { $null }
  [pscustomobject]@{ Name=$c.Name; Class=$c.CimClass.CimClassName; Command=[string]$c.CommandLineTemplate; Script=[string]$c.ScriptText;
    Filter=[string]$f.Name; Query=[string]$f.Query; Bindings=$bind.Count } }) | ConvertTo-Json -Compress -Depth 3`)
	out := strings.TrimSpace(r.Stdout)
	if !r.OK() || out == "" {
		return nil
	}
	if !strings.HasPrefix(out, "[") {
		out = "[" + out + "]"
	}
	var cs []wmiConsumer
	if json.Unmarshal([]byte(out), &cs) != nil {
		return nil
	}
	var items []Item
	for _, c := range cs {
		body := c.Command
		if body == "" {
			body = c.Script
		}
		it := Item{Mechanism: "wmi_subscription", Label: c.Class + " " + c.Name, Location: `root\subscription`, Scope: "system", Actionable: true,
			Text: sysutil.Trim(body+"\nfilter: "+c.Query, 2000), Fingerprint: fingerprint(c.Name, body, c.Query),
			Extra: map[string]any{"name": c.Name, "class": c.Class, "filter": c.Filter, "query": c.Query, "body": body}}
		if c.Command != "" {
			it.fillCommand(c.Command, "wmi")
		} else {
			it.Inline = true
			for _, h := range rules.ContentHits(c.Script, "script") {
				it.Hits = append(it.Hits, h)
			}
		}
		sc := 35
		if c.Bindings > 0 {
			sc = 55
		}
		it.Hits = append(it.Hits, model.Hit{Rule: "persist.wmi_subscription", Score: sc,
			Detail: fmt.Sprintf("WMI event subscription runs code on %q (a fileless persistence trick)", c.Query)})
		items = append(items, it)
	}
	return items
}

func defenderExclusionItems() []Item {
	r := sysutil.PowerShell(30*time.Second, `$p = Get-MpPreference; [pscustomobject]@{ Path=@($p.ExclusionPath); Process=@($p.ExclusionProcess); Extension=@($p.ExclusionExtension) } | ConvertTo-Json -Compress`)
	if !r.OK() {
		return nil
	}
	var ex map[string][]string
	if json.Unmarshal([]byte(strings.TrimSpace(r.Stdout)), &ex) != nil {
		return nil
	}
	var out []Item
	for kind, vals := range ex {
		for _, val := range vals {
			if val == "" || strings.HasPrefix(val, "N/A") {
				continue
			}
			sc := 25
			loc := rules.Location(val, nil)
			low := strings.ToLower(val)
			if loc.Temp || loc.AppData || loc.Downloads || len(strings.Trim(val, `:\`)) <= 1 || low == `c:\users` || kind == "Extension" && (low == ".exe" || low == "exe" || low == ".dll" || low == ".ps1") {
				sc = 55
			}
			out = append(out, Item{Mechanism: "defender_exclusion", Label: kind + " exclusion " + val, Location: "Defender", Scope: "system",
				Actionable: true, Fingerprint: fingerprint(kind, val), Extra: map[string]any{"name": kind + ":" + val, "kind": kind, "value": val},
				Hits: []model.Hit{{Rule: "persist.defender_exclusion", Score: sc, Detail: fmt.Sprintf("Microsoft Defender is told not to scan %s %s", strings.ToLower(kind), val)}}})
		}
	}
	return out
}

// ------------------------------------------------------------ disable / restore

func isAdmin() bool { return config.IsAdmin() }

func backupReg(v *vault.Vault, art model.Artifact, incident, reason string, rv regValue, extra map[string]any) (*vault.Entry, error) {
	if extra == nil {
		extra = map[string]any{}
	}
	extra["mechanism"] = art.Mechanism
	extra["key"] = art.Location
	extra["value_name"] = rv.Name
	extra["reg_type"] = rv.Type
	extra["str"] = rv.Str
	extra["multi"] = rv.Multi
	extra["int"] = rv.Int
	return v.Backup(model.KindPersistence, art.Mechanism, art.Location, art.Label, incident, reason, nil, extra)
}

func openWrite(full string) (registry.Key, error) {
	root, _, path := splitKey(full)
	k, err := registry.OpenKey(root, path, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil && os.IsPermission(err) {
		return k, ErrNeedsAdmin
	}
	if err != nil && strings.Contains(err.Error(), "Access is denied") {
		return k, ErrNeedsAdmin
	}
	return k, err
}

func writeValue(k registry.Key, rv regValue) error {
	switch rv.Type {
	case registry.SZ:
		return k.SetStringValue(rv.Name, rv.Str)
	case registry.EXPAND_SZ:
		return k.SetExpandStringValue(rv.Name, rv.Str)
	case registry.MULTI_SZ:
		return k.SetStringsValue(rv.Name, rv.Multi)
	case registry.DWORD:
		return k.SetDWordValue(rv.Name, uint32(rv.Int))
	case registry.QWORD:
		return k.SetQWordValue(rv.Name, rv.Int)
	}
	return fmt.Errorf("unsupported registry type %d", rv.Type)
}

// Disable removes a persistence entry, backing it up in the vault.
func Disable(art model.Artifact, v *vault.Vault, incident, reason string) (Outcome, error) {
	name, _ := art.Extra["name"].(string)
	switch art.Mechanism {
	case "startup_folder":
		e, err := v.Quarantine(art.Location, incident, reason, model.KindPersistence, "", map[string]any{"mechanism": art.Mechanism})
		if err != nil {
			return Outcome{}, err
		}
		return Outcome{Detail: "Moved " + art.Label + " out of the Startup folder into the quarantine vault as " + e.ID, VaultID: e.ID, Reversible: true}, nil
	case "run_key", "ifeo", "cmd_autorun", "netsh_helper", "com_hijack", "appinit", "winlogon", "lsa_setting", "defender_policy":
		valueName := name
		if art.Mechanism == "ifeo" {
			valueName = "Debugger"
			if strings.Contains(art.Location, "SilentProcessExit") {
				valueName = "MonitorProcess"
			}
		}
		if art.Mechanism == "com_hijack" {
			valueName = ""
		}
		if art.Mechanism == "appinit" {
			valueName = "AppInit_DLLs"
		}
		rv, ok := readOne(art.Location, valueName)
		if !ok {
			return Outcome{Detail: "the registry value is already gone"}, nil
		}
		if strings.HasPrefix(art.Location, "HKLM") && !isAdmin() {
			return Outcome{}, ErrNeedsAdmin
		}
		e, err := backupReg(v, art, incident, reason, rv, nil)
		if err != nil {
			return Outcome{}, err
		}
		k, err := openWrite(art.Location)
		if err != nil {
			return Outcome{}, err
		}
		defer k.Close()
		var detail string
		switch art.Mechanism {
		case "winlogon":
			def, _ := art.Extra["default"].(string)
			err = k.SetStringValue(valueName, def)
			detail = fmt.Sprintf("Reset Winlogon %s to the Windows default %q", valueName, def)
		case "appinit":
			err = k.SetStringValue("AppInit_DLLs", "")
			if err == nil {
				_ = k.SetDWordValue("LoadAppInit_DLLs", 0)
			}
			detail = "Cleared AppInit_DLLs and turned AppInit loading off"
		case "lsa_setting":
			err = k.SetDWordValue(valueName, 0)
			detail = "Turned WDigest plain-text password caching back off"
		default:
			err = k.DeleteValue(valueName)
			detail = fmt.Sprintf("Deleted %s from %s", art.Label, art.Location)
		}
		if err != nil {
			return Outcome{}, err
		}
		return Outcome{Detail: detail + " (backup " + e.ID + ")", VaultID: e.ID, Reversible: true}, nil
	case "lsa_package", "boot_execute":
		if !isAdmin() {
			return Outcome{}, ErrNeedsAdmin
		}
		valueName, _ := art.Extra["value_name"].(string)
		if art.Mechanism == "boot_execute" {
			valueName = "BootExecute"
		}
		entry, _ := art.Extra["entry"].(string)
		rv, ok := readOne(art.Location, valueName)
		if !ok {
			return Outcome{Detail: "the registry value is already gone"}, nil
		}
		e, err := backupReg(v, art, incident, reason, rv, nil)
		if err != nil {
			return Outcome{}, err
		}
		var kept []string
		for _, s := range rv.Multi {
			if s != entry {
				kept = append(kept, s)
			}
		}
		k, err := openWrite(art.Location)
		if err != nil {
			return Outcome{}, err
		}
		defer k.Close()
		if err := k.SetStringsValue(valueName, kept); err != nil {
			return Outcome{}, err
		}
		return Outcome{Detail: fmt.Sprintf("Removed %q from %s; restart Windows to unload it (backup %s)", entry, valueName, e.ID), VaultID: e.ID, Reversible: true}, nil
	case "service", "driver":
		if !isAdmin() {
			return Outcome{}, ErrNeedsAdmin
		}
		rv, ok := readOne(art.Location, "Start")
		if !ok {
			return Outcome{Detail: "the service is already gone"}, nil
		}
		e, err := backupReg(v, art, incident, reason, rv, map[string]any{"service": name})
		if err != nil {
			return Outcome{}, err
		}
		sysutil.Run(30*time.Second, "sc.exe", "stop", name)
		k, err := openWrite(art.Location)
		if err != nil {
			return Outcome{}, err
		}
		defer k.Close()
		if err := k.SetDWordValue("Start", 4); err != nil {
			return Outcome{}, err
		}
		return Outcome{Detail: fmt.Sprintf("Stopped the %s service and set it to Disabled (backup %s)", name, e.ID), VaultID: e.ID, Reversible: true}, nil
	case "scheduled_task":
		if !isAdmin() {
			return Outcome{}, ErrNeedsAdmin
		}
		tpath, _ := art.Extra["task_path"].(string)
		env := []string{"LLMAV_TASK=" + name, "LLMAV_TASKPATH=" + tpath}
		x := sysutil.PowerShell(30*time.Second, `Export-ScheduledTask -TaskName $env:LLMAV_TASK -TaskPath $env:LLMAV_TASKPATH`, env...)
		if !x.OK() {
			return Outcome{}, fmt.Errorf("couldn't export the task: %s", sysutil.Trim(x.Stderr, 160))
		}
		e, err := v.Backup(model.KindPersistence, "scheduled_task", art.Location, art.Label, incident, reason, []byte(x.Stdout),
			map[string]any{"mechanism": "scheduled_task", "name": name, "task_path": tpath})
		if err != nil {
			return Outcome{}, err
		}
		d := sysutil.PowerShell(30*time.Second, `Stop-ScheduledTask -TaskName $env:LLMAV_TASK -TaskPath $env:LLMAV_TASKPATH -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $env:LLMAV_TASK -TaskPath $env:LLMAV_TASKPATH -Confirm:$false`, env...)
		if !d.OK() {
			return Outcome{}, fmt.Errorf("couldn't remove the task: %s", sysutil.Trim(d.Stderr, 160))
		}
		return Outcome{Detail: "Stopped and deleted scheduled task " + art.Location + " (definition saved as " + e.ID + ")", VaultID: e.ID, Reversible: true}, nil
	case "wmi_subscription":
		if !isAdmin() {
			return Outcome{}, ErrNeedsAdmin
		}
		e, err := v.Backup(model.KindPersistence, "wmi_subscription", art.Location, art.Label, incident, reason, nil, art.Extra)
		if err != nil {
			return Outcome{}, err
		}
		filter, _ := art.Extra["filter"].(string)
		r := sysutil.PowerShell(30*time.Second, `$n=$env:LLMAV_NAME; $f=$env:LLMAV_FILTER
Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | Where-Object { $_.Consumer.Name -eq $n } | Remove-CimInstance
Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | Where-Object { $_.Name -eq $n } | Remove-CimInstance
if ($f) { Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | Where-Object { $_.Name -eq $f } | Remove-CimInstance }`,
			"LLMAV_NAME="+name, "LLMAV_FILTER="+filter)
		if !r.OK() {
			return Outcome{}, fmt.Errorf("couldn't remove the WMI subscription: %s", sysutil.Trim(r.Stderr, 160))
		}
		return Outcome{Detail: "Removed WMI subscription " + name + " (its filter and binding too); details saved as " + e.ID, VaultID: e.ID}, nil
	case "defender_exclusion":
		if !isAdmin() {
			return Outcome{}, ErrNeedsAdmin
		}
		kind, _ := art.Extra["kind"].(string)
		val, _ := art.Extra["value"].(string)
		e, err := v.Backup(model.KindPersistence, "defender_exclusion", "Defender", art.Label, incident, reason, nil, map[string]any{"mechanism": "defender_exclusion", "kind": kind, "value": val})
		if err != nil {
			return Outcome{}, err
		}
		r := sysutil.PowerShell(30*time.Second, `$a=@{}; $a["Exclusion"+$env:LLMAV_KIND]=$env:LLMAV_VAL; Remove-MpPreference @a`, "LLMAV_KIND="+kind, "LLMAV_VAL="+val)
		if !r.OK() {
			return Outcome{}, fmt.Errorf("couldn't remove the exclusion: %s", sysutil.Trim(r.Stderr, 160))
		}
		return Outcome{Detail: "Removed the Defender " + strings.ToLower(kind) + " exclusion for " + val + " so Defender scans it again", VaultID: e.ID, Reversible: true}, nil
	case "profile_line", "ssh_key":
		return commentOutLine(v, art, incident, disabledMarker)
	case "hosts_entry":
		if !isAdmin() {
			return Outcome{}, ErrNeedsAdmin
		}
		return commentOutLine(v, art, incident, disabledMarker)
	}
	return Outcome{}, fmt.Errorf("don't know how to disable %s entries", art.Mechanism)
}

// Restore puts a disabled entry back.
func Restore(v *vault.Vault, e *vault.Entry) (string, error) {
	mech, _ := e.Extra["mechanism"].(string)
	if mech == "" {
		mech = e.Mechanism
	}
	switch mech {
	case "startup_folder":
		dst, err := v.Restore(e.ID, false)
		return "Restored " + dst, err
	case "run_key", "ifeo", "cmd_autorun", "netsh_helper", "com_hijack", "appinit", "winlogon", "lsa_setting", "defender_policy", "lsa_package", "boot_execute", "service", "driver":
		rv := regValue{Name: str(e.Extra, "value_name"), Str: str(e.Extra, "str"), Multi: strList(e.Extra["multi"])}
		if f, ok := e.Extra["reg_type"].(float64); ok {
			rv.Type = uint32(f)
		}
		if f, ok := e.Extra["int"].(float64); ok {
			rv.Int = uint64(f)
		}
		key := str(e.Extra, "key")
		k, err := openWrite(key)
		if err != nil {
			return "", err
		}
		defer k.Close()
		if err := writeValue(k, rv); err != nil {
			return "", err
		}
		if mech == "appinit" {
			_ = k.SetDWordValue("LoadAppInit_DLLs", 1)
		}
		return "Restored " + key + `\` + rv.Name, v.MarkRestored(e.ID)
	case "scheduled_task":
		xml, err := v.Payload(e.ID)
		if err != nil {
			return "", err
		}
		tmp := filepath.Join(os.TempDir(), "llmav-task-"+e.ID+".xml")
		if err := os.WriteFile(tmp, xml, 0o600); err != nil {
			return "", err
		}
		defer os.Remove(tmp)
		r := sysutil.PowerShell(30*time.Second, `Register-ScheduledTask -TaskName $env:LLMAV_TASK -TaskPath $env:LLMAV_TASKPATH -Xml (Get-Content -Raw $env:LLMAV_XML) | Out-Null`,
			"LLMAV_TASK="+str(e.Extra, "name"), "LLMAV_TASKPATH="+str(e.Extra, "task_path"), "LLMAV_XML="+tmp)
		if !r.OK() {
			return "", fmt.Errorf("couldn't re-register the task: %s", sysutil.Trim(r.Stderr, 160))
		}
		return "Re-registered scheduled task " + e.OriginalPath, v.MarkRestored(e.ID)
	case "defender_exclusion":
		r := sysutil.PowerShell(30*time.Second, `$a=@{}; $a["Exclusion"+$env:LLMAV_KIND]=$env:LLMAV_VAL; Add-MpPreference @a`,
			"LLMAV_KIND="+str(e.Extra, "kind"), "LLMAV_VAL="+str(e.Extra, "value"))
		if !r.OK() {
			return "", fmt.Errorf("couldn't add the exclusion back: %s", sysutil.Trim(r.Stderr, 160))
		}
		return "Put the Defender exclusion back", v.MarkRestored(e.ID)
	case "profile_line", "hosts_entry", "ssh_key":
		if err := uncommentLine(e); err != nil {
			return "", err
		}
		return "Re-enabled the line in " + e.OriginalPath, v.MarkRestored(e.ID)
	case "wmi_subscription":
		return "", fmt.Errorf("WMI subscriptions can't be restored automatically; the saved definition is in %s", e.ID)
	}
	return "", fmt.Errorf("can't restore %s entries", mech)
}
