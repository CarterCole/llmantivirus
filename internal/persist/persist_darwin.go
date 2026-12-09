//go:build darwin

package persist

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/fileinfo"
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/rules"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
	"github.com/CarterCole/llmantivirus/internal/vault"
)

// LaunchDirs are the launchd folders we watch.
func LaunchDirs() []string {
	return []string{config.Expand("~/Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"}
}

// Enumerate lists persistence on this Mac.
func Enumerate(o Options) []Item {
	var out []Item
	for _, d := range LaunchDirs() {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".plist") {
				out = append(out, ReadLaunchItem(filepath.Join(d, e.Name())))
			}
		}
	}
	out = append(out, cronItems()...)
	out = append(out, ProfileItems(config.ExpandAll(o.ShellProfiles))...)
	out = append(out, HostsItems("/etc/hosts")...)
	out = append(out, loginHookItems()...)
	out = append(out, fileDirItems("periodic", []string{"/etc/periodic/daily", "/etc/periodic/weekly", "/etc/periodic/monthly", "/usr/local/etc/periodic"},
		defaultPeriodic, 25, "non-standard periodic maintenance script (runs as root on a schedule)")...)
	out = append(out, fileDirItems("emond", []string{"/etc/emond.d/rules"}, map[string]bool{"SampleRules.plist": true}, 45,
		"Event Monitor (emond) rule: a rarely used, abuse-prone way to run commands")...)
	// StagedPlugins is Apple's staging folder, not a plugin.
	out = append(out, fileDirItems("auth_plugin", []string{"/Library/Security/SecurityAgentPlugins"}, map[string]bool{"StagedPlugins": true}, 0, "")...)
	out = append(out, fileDirItems("kext", []string{"/Library/Extensions"}, nil, 0, "")...)
	out = append(out, fileDirItems("sudoers", []string{"/private/etc/sudoers.d"}, nil, 0, "")...)
	out = append(out, sshKeyItems()...)
	return out
}

var defaultPeriodic = map[string]bool{"110.clean-tmps": true, "130.clean-msgs": true, "140.clean-rwho": true, "199.rotate-fax": true,
	"310.accounting": true, "400.status-disks": true, "420.status-network": true, "430.status-uptime": true, "999.local": true,
	"310.locate": true, "320.whatis": true, "200.accounting": true}

// ReadLaunchItem parses a launchd plist.
func ReadLaunchItem(path string) Item {
	name := filepath.Base(path)
	scope := "user"
	if !strings.HasPrefix(path, config.Expand("~")) {
		scope = "system"
	}
	created, modified := fileTimes(path)
	it := Item{Mechanism: "launchd", Label: strings.TrimSuffix(name, ".plist"), Location: path, Scope: scope,
		Created: created, Modified: modified, FileBacked: true, Actionable: true, Extra: map[string]any{}}
	if st, err := os.Lstat(path); err == nil && st.Mode().Perm()&0o002 != 0 {
		it.Hits = append(it.Hits, model.Hit{Rule: "launchd.world_writable", Score: 15, Detail: "launch item is writable by any user"})
	}
	if strings.HasPrefix(name, ".") {
		it.Hits = append(it.Hits, model.Hit{Rule: "launchd.hidden_plist", Score: 30, Detail: "hidden launch item file: " + name})
	}
	it.Hits = append(it.Hits, RecentHit("launchd", created)...)
	r := sysutil.Run(5*time.Second, "/usr/bin/plutil", "-convert", "xml1", "-o", "-", path)
	if !r.OK() {
		it.Hits = append(it.Hits, model.Hit{Rule: "launchd.malformed", Score: 15, Detail: "launch item could not be parsed: " + sysutil.Trim(r.Stderr, 80)})
		it.Fingerprint = fingerprint(path, fmt.Sprint(modified))
		return it
	}
	it.Text = sysutil.Trim(r.Stdout, 4000)
	it.Fingerprint = fingerprint(r.Stdout)
	v, err := parsePlistXML([]byte(r.Stdout))
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		it.Hits = append(it.Hits, model.Hit{Rule: "launchd.malformed", Score: 15, Detail: "launch item is not a dictionary"})
		return it
	}
	if l := str(m, "Label"); l != "" {
		it.Label = l
	}
	args := strList(m["ProgramArguments"])
	prog := str(m, "Program")
	if prog == "" && len(args) > 0 {
		prog = args[0]
	}
	it.Program = prog
	it.Command = strings.Join(args, " ")
	if it.Command == "" {
		it.Command = prog
	}
	it.Extra["run_at_load"] = truthy(m["RunAtLoad"])
	it.Extra["keep_alive"] = truthy(m["KeepAlive"])
	if (strings.HasPrefix(it.Label, "com.apple.") || strings.HasPrefix(name, "com.apple.")) && !strings.HasPrefix(path, "/System/") {
		it.Hits = append(it.Hits, model.Hit{Rule: "launchd.apple_impersonation", Score: 50,
			Detail: fmt.Sprintf("claims to be an Apple job (%s) outside /System", it.Label)})
	}
	if env, ok := m["EnvironmentVariables"].(map[string]any); ok {
		for k, val := range env {
			if k == "DYLD_INSERT_LIBRARIES" || k == "DYLD_LIBRARY_PATH" || k == "DYLD_FRAMEWORK_PATH" {
				it.Hits = append(it.Hits, model.Hit{Rule: "launchd.dyld_injection", Score: 55,
					Detail: fmt.Sprintf("injects code into the program with %s=%v", k, val)})
			}
		}
	}
	if rules.IsInterpreter(prog) && len(args) > 0 {
		if rules.HasInlineCode(args) {
			it.Inline = true
			it.Hits = append(it.Hits, model.Hit{Rule: "launchd.inline_script", Score: 20, Detail: "runs inline shell/interpreter code at login"})
		} else if s := rules.ScriptArgument(args); s != "" {
			it.Script = s
		}
	}
	return it
}

func cronItems() []Item {
	r := sysutil.Run(5*time.Second, "/usr/bin/crontab", "-l")
	if !r.OK() || strings.TrimSpace(r.Stdout) == "" {
		return nil
	}
	tmp := filepath.Join(os.TempDir(), fmt.Sprintf("llmav-cron-%d", os.Getpid()))
	if os.WriteFile(tmp, []byte(r.Stdout), 0o600) != nil {
		return nil
	}
	defer os.Remove(tmp)
	items := lineItems("cron_line", tmp, "user", nil)
	for i := range items {
		items[i].Location = "crontab"
		items[i].Label = strings.Replace(items[i].Label, filepath.Base(tmp), "crontab", 1)
	}
	return items
}

func loginHookItems() []Item {
	var out []Item
	for _, k := range []string{"LoginHook", "LogoutHook"} {
		r := sysutil.Run(5*time.Second, "/usr/bin/defaults", "read", "com.apple.loginwindow", k)
		val := strings.TrimSpace(r.Stdout)
		if !r.OK() || val == "" {
			continue
		}
		out = append(out, Item{Mechanism: "login_hook", Label: k, Location: "com.apple.loginwindow", Command: val, Program: val,
			Scope: "user", Actionable: true, Fingerprint: fingerprint(k, val), Extra: map[string]any{"name": k, "value": val},
			Hits: []model.Hit{{Rule: "persist.login_hook", Score: 40, Detail: k + " runs " + val + " (a deprecated mechanism malware uses)"}}})
	}
	return out
}

// fileDirItems lists files in system persistence folders.
func fileDirItems(mech string, dirs []string, skip map[string]bool, score int, why string) []Item {
	var out []Item
	for _, d := range dirs {
		ents, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if skip[e.Name()] || strings.HasPrefix(e.Name(), ".DS_Store") {
				continue
			}
			p := filepath.Join(d, e.Name())
			created, modified := fileTimes(p)
			it := Item{Mechanism: mech, Label: e.Name(), Location: p, Program: p, Scope: "system", Created: created, Modified: modified,
				FileBacked: true, Actionable: true, Fingerprint: fingerprint(p, fmt.Sprint(modified)), Extra: map[string]any{}}
			if score > 0 {
				it.Hits = append(it.Hits, model.Hit{Rule: "persist." + mech, Score: score, Detail: why + ": " + p})
			}
			switch mech {
			case "kext", "auth_plugin":
				sig := fileinfo.CodeSignature(p)
				if sig != nil {
					it.Extra["signature"] = sig
					if sig.Status == "unsigned" || sig.Status == "adhoc" || !sig.Valid {
						it.Hits = append(it.Hits, model.Hit{Rule: "persist." + mech + "_unsigned", Score: 45,
							Detail: fmt.Sprintf("%s %s is %s-signed", mech, e.Name(), sig.Status)})
					}
				}
				it.Program = ""
			case "sudoers":
				if b, err := os.ReadFile(p); err == nil {
					it.Text = sysutil.Trim(string(b), 1000)
					if strings.Contains(string(b), "NOPASSWD") && strings.Contains(string(b), "ALL") {
						it.Hits = append(it.Hits, model.Hit{Rule: "persist.sudoers_nopasswd", Score: 25,
							Detail: "sudoers rule grants password-less root: " + p})
					}
				}
				it.Program = ""
			}
			it.Hits = append(it.Hits, RecentHit("persist."+mech, created)...)
			out = append(out, it)
		}
	}
	return out
}

func sshKeyItems() []Item {
	p := config.Expand("~/.ssh/authorized_keys")
	return lineItems("ssh_key", p, "user", func(line string) []model.Hit {
		if strings.Contains(line, "command=") && (strings.Contains(line, "curl") || strings.Contains(line, "/tmp/")) {
			return []model.Hit{{Rule: "persist.ssh_forced_command", Score: 40, Detail: "authorized key runs a forced command"}}
		}
		return nil
	})
}

func launchDomain(art model.Artifact) string {
	if strings.Contains(art.Location, "/LaunchDaemons/") {
		return "system"
	}
	return fmt.Sprintf("gui/%d", os.Getuid())
}

func needsRoot(path string) bool {
	return os.Geteuid() != 0 && !strings.HasPrefix(path, config.Expand("~"))
}

// Disable removes a persistence entry, backing it up in the vault.
func Disable(art model.Artifact, v *vault.Vault, incident, reason string) (Outcome, error) {
	switch art.Mechanism {
	case "launchd":
		if needsRoot(art.Location) {
			return Outcome{}, ErrNeedsAdmin
		}
		domain := launchDomain(art)
		label := art.Label
		loaded := sysutil.Run(5*time.Second, "/bin/launchctl", "print", domain+"/"+label).OK()
		if loaded {
			sysutil.Run(15*time.Second, "/bin/launchctl", "bootout", domain+"/"+label)
		}
		e, err := v.Quarantine(art.Location, incident, reason, model.KindPersistence, "", map[string]any{
			"mechanism": "launchd", "was_loaded": loaded, "domain": domain, "label": label})
		if err != nil {
			return Outcome{}, err
		}
		d := "Moved " + art.Location + " to the quarantine vault as " + e.ID
		if loaded {
			d = "Unloaded " + label + " from launchd and moved its plist to the quarantine vault as " + e.ID
		}
		return Outcome{Detail: d + " so it can't start again", VaultID: e.ID, Reversible: true}, nil
	case "periodic", "emond", "auth_plugin", "sudoers", "kext":
		if needsRoot(art.Location) {
			return Outcome{}, ErrNeedsAdmin
		}
		extra := map[string]any{"mechanism": art.Mechanism}
		if art.Mechanism == "kext" {
			if id := kextBundleID(art.Location); id != "" {
				sysutil.Run(30*time.Second, "/usr/bin/kmutil", "unload", "-b", id)
				extra["bundle_id"] = id
			}
		}
		e, err := v.Quarantine(art.Location, incident, reason, model.KindPersistence, "", extra)
		if err != nil {
			return Outcome{}, err
		}
		d := fmt.Sprintf("Moved %s to the quarantine vault as %s", art.Location, e.ID)
		if art.Mechanism == "kext" {
			d += "; restart the Mac to finish removing the kernel extension"
		}
		return Outcome{Detail: d, VaultID: e.ID, Reversible: true}, nil
	case "cron_line":
		line, _ := art.Extra["line_text"].(string)
		r := sysutil.Run(5*time.Second, "/usr/bin/crontab", "-l")
		if !r.OK() {
			return Outcome{Detail: "the crontab is already gone"}, nil
		}
		var kept []string
		found := false
		for _, ln := range strings.Split(r.Stdout, "\n") {
			if ln == line && !found {
				found = true
				continue
			}
			kept = append(kept, ln)
		}
		if !found {
			return Outcome{Detail: "the cron entry is already gone"}, nil
		}
		e, err := v.Backup(model.KindPersistence, "cron_line", "crontab", art.Label, incident, reason, []byte(r.Stdout), map[string]any{"line_text": line})
		if err != nil {
			return Outcome{}, err
		}
		if w := sysutil.RunEnv(10*time.Second, nil, []byte(strings.Join(kept, "\n")), "/usr/bin/crontab", "-"); !w.OK() {
			return Outcome{}, fmt.Errorf("crontab: %s", sysutil.Trim(w.Stderr, 120))
		}
		return Outcome{Detail: "Removed the cron entry (backup " + e.ID + ")", VaultID: e.ID, Reversible: true}, nil
	case "profile_line":
		return commentOutLine(v, art, incident, disabledMarker)
	case "hosts_entry", "ssh_key":
		if art.Mechanism == "hosts_entry" && os.Geteuid() != 0 {
			return Outcome{}, ErrNeedsAdmin
		}
		return commentOutLine(v, art, incident, disabledMarker)
	case "login_hook":
		name, _ := art.Extra["name"].(string)
		val, _ := art.Extra["value"].(string)
		e, err := v.Backup(model.KindPersistence, "login_hook", "com.apple.loginwindow", name, incident, reason, nil, map[string]any{"name": name, "value": val})
		if err != nil {
			return Outcome{}, err
		}
		if r := sysutil.Run(5*time.Second, "/usr/bin/defaults", "delete", "com.apple.loginwindow", name); !r.OK() {
			return Outcome{}, fmt.Errorf("defaults: %s", sysutil.Trim(r.Stderr, 120))
		}
		return Outcome{Detail: "Removed the " + name + " (" + val + ")", VaultID: e.ID, Reversible: true}, nil
	}
	return Outcome{}, fmt.Errorf("don't know how to disable %s entries", art.Mechanism)
}

func kextBundleID(path string) string {
	r := sysutil.Run(5*time.Second, "/usr/bin/plutil", "-extract", "CFBundleIdentifier", "raw", "-o", "-", filepath.Join(path, "Contents", "Info.plist"))
	return strings.TrimSpace(r.Stdout)
}

// Restore puts a disabled entry back.
func Restore(v *vault.Vault, e *vault.Entry) (string, error) {
	mech, _ := e.Extra["mechanism"].(string)
	if mech == "" {
		mech = e.Mechanism
	}
	switch mech {
	case "launchd":
		dst, err := v.Restore(e.ID, false)
		if err != nil {
			return "", err
		}
		if loaded, _ := e.Extra["was_loaded"].(bool); loaded {
			domain, _ := e.Extra["domain"].(string)
			sysutil.Run(15*time.Second, "/bin/launchctl", "bootstrap", domain, dst)
		}
		return "Restored " + dst, nil
	case "periodic", "emond", "auth_plugin", "sudoers", "kext":
		dst, err := v.Restore(e.ID, false)
		if err != nil {
			return "", err
		}
		return "Restored " + dst, nil
	case "cron_line":
		line, _ := e.Extra["line_text"].(string)
		cur := sysutil.Run(5*time.Second, "/usr/bin/crontab", "-l").Stdout
		if !strings.HasSuffix(cur, "\n") && cur != "" {
			cur += "\n"
		}
		if r := sysutil.RunEnv(10*time.Second, nil, []byte(cur+line+"\n"), "/usr/bin/crontab", "-"); !r.OK() {
			return "", fmt.Errorf("crontab: %s", r.Stderr)
		}
		return "Put the cron entry back", v.MarkRestored(e.ID)
	case "profile_line", "hosts_entry", "ssh_key":
		if err := uncommentLine(e); err != nil {
			return "", err
		}
		return "Re-enabled the line in " + e.OriginalPath, v.MarkRestored(e.ID)
	case "login_hook":
		name, _ := e.Extra["name"].(string)
		val, _ := e.Extra["value"].(string)
		if r := sysutil.Run(5*time.Second, "/usr/bin/defaults", "write", "com.apple.loginwindow", name, val); !r.OK() {
			return "", fmt.Errorf("defaults: %s", r.Stderr)
		}
		return "Restored the " + name, v.MarkRestored(e.ID)
	}
	return "", fmt.Errorf("can't restore %s entries", mech)
}
