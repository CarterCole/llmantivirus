//go:build darwin

package rootkit

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

const (
	toolName = "ps"
	altName  = "libproc"
)

func toolPIDs() map[int]bool {
	r := sysutil.Run(10*time.Second, "/bin/ps", "-axo", "pid=")
	if !r.OK() {
		return nil
	}
	m := map[int]bool{}
	for _, f := range strings.Fields(r.Stdout) {
		if n, err := strconv.Atoi(f); err == nil {
			m[n] = true
		}
	}
	return m
}

func pidRange(map[int]bool) (int, int) { return 99999, 1 }

func ignorePID(pid int) bool { return pid <= 0 || pid == os.Getpid() }

func platformChecks() []model.Finding {
	var out []model.Finding
	if r := sysutil.Run(10*time.Second, "/usr/bin/csrutil", "status"); r.OK() {
		s := strings.ToLower(r.Stdout)
		switch {
		case strings.Contains(s, "status: disabled"):
			out = append(out, finding("sip", "System Integrity Protection is off",
				model.Hit{Rule: "rootkit.sip_disabled", Score: 30, Detail: "SIP is disabled, so malware can modify protected system files and load unsigned code"},
				map[string]any{"csrutil": strings.TrimSpace(r.Stdout), "user_steps": []string{
					"If you didn't turn SIP off on purpose, restart into Recovery (hold the power button on Apple silicon), open Terminal and run: csrutil enable"}}))
		case strings.Contains(s, "custom configuration"):
			out = append(out, finding("sip", "System Integrity Protection is partly off",
				model.Hit{Rule: "rootkit.sip_partial", Score: 20, Detail: "SIP has a custom configuration with some protections turned off"},
				map[string]any{"csrutil": strings.TrimSpace(r.Stdout)}))
		}
	}
	if r := sysutil.Run(10*time.Second, "/usr/sbin/spctl", "--status"); strings.Contains(r.Stdout+r.Stderr, "assessments disabled") {
		out = append(out, finding("gatekeeper", "Gatekeeper is off",
			model.Hit{Rule: "rootkit.gatekeeper_disabled", Score: 25, Detail: "Gatekeeper is disabled, so unsigned downloaded apps run without a warning"},
			map[string]any{"user_steps": []string{"Turn Gatekeeper back on: sudo spctl --global-enable (or System Settings → Privacy & Security)"}}))
	}
	if r := sysutil.Run(5*time.Second, "/bin/launchctl", "getenv", "DYLD_INSERT_LIBRARIES"); strings.TrimSpace(r.Stdout) != "" {
		lib := strings.TrimSpace(r.Stdout)
		out = append(out, finding("launchd_dyld", "Code injected into every new app",
			model.Hit{Rule: "rootkit.dyld_global", Score: 70, Detail: "launchd sets DYLD_INSERT_LIBRARIES=" + lib + " for every program it starts"},
			map[string]any{"library": lib, "user_steps": []string{"Run: launchctl unsetenv DYLD_INSERT_LIBRARIES, then restart the Mac"}},
			model.Artifact{Kind: model.KindFile, Path: lib, Label: filepath.Base(lib)}))
	}
	for _, p := range []string{"/etc/launchd.conf", config("~/.launchd.conf")} {
		if _, err := os.Stat(p); err == nil {
			out = append(out, finding("launchd_conf:"+p, "launchd.conf present",
				model.Hit{Rule: "rootkit.launchd_conf", Score: 40, Detail: p + " exists; modern macOS ignores it, but malware still drops it to run commands at boot"},
				nil, model.Artifact{Kind: model.KindFile, Path: p, Label: filepath.Base(p)}))
		}
	}
	out = append(out, kextFindings()...)
	out = append(out, dyldProcessFindings()...)
	out = append(out, pamFindings()...)
	out = append(out, syscallHookFindings()...)
	out = append(out, interposeFindings()...)
	out = append(out, authPluginFindings()...)
	out = append(out, systemExtensionFindings()...)
	out = append(out, trustedRootFindings()...)
	return out
}

func config(p string) string {
	h, _ := os.UserHomeDir()
	return strings.Replace(p, "~", h, 1)
}

func kextFindings() []model.Finding {
	r := sysutil.Run(30*time.Second, "/usr/bin/kmutil", "showloaded", "--list-only", "--sort")
	if !r.OK() {
		return nil
	}
	known := map[string]bool{}
	for _, dir := range []string{"/Library/Extensions", "/Library/StagedExtensions/Library/Extensions", "/Library/Apple/System/Library/Extensions"} {
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			id := sysutil.Run(5*time.Second, "/usr/bin/plutil", "-extract", "CFBundleIdentifier", "raw", "-o", "-",
				filepath.Join(dir, e.Name(), "Contents", "Info.plist"))
			if s := strings.TrimSpace(id.Stdout); s != "" {
				known[s] = true
			}
		}
	}
	var out []model.Finding
	sc := bufio.NewScanner(strings.NewReader(r.Stdout))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 {
			continue
		}
		name := f[5]
		if strings.HasPrefix(name, "com.apple.") || !strings.Contains(name, ".") || known[name] {
			continue
		}
		out = append(out, finding("kext:"+name, "Kernel extension from an unknown place",
			model.Hit{Rule: "rootkit.kext_unknown", Score: 45, Detail: "third-party kernel extension " + name + " is loaded but isn't installed in /Library/Extensions"},
			map[string]any{"kext": name, "user_steps": []string{"Check what installed " + name + "; unload it with: sudo kmutil unload -b " + name}}))
	}
	return out
}

func benignInjection(lib string) bool {
	for _, p := range []string{"/Applications/Xcode", "/Library/Developer/", "/usr/lib/", "/System/", "/usr/local/lib/libgmalloc"} {
		if strings.HasPrefix(lib, p) {
			return true
		}
	}
	return lib == ""
}

func dyldProcessFindings() []model.Finding {
	ps, err := process.Processes()
	if err != nil {
		return nil
	}
	var out []model.Finding
	for _, p := range ps {
		env, err := p.Environ()
		if err != nil {
			continue
		}
		for _, kv := range env {
			if !strings.HasPrefix(kv, "DYLD_INSERT_LIBRARIES=") {
				continue
			}
			lib := strings.SplitN(kv, "=", 2)[1]
			first := strings.Split(lib, ":")[0]
			if benignInjection(first) {
				continue
			}
			name, _ := p.Name()
			exe, _ := p.Exe()
			ct, _ := p.CreateTime()
			out = append(out, finding("dyld:"+strconv.Itoa(int(p.Pid))+":"+first, "Code injected into "+name,
				model.Hit{Rule: "rootkit.dyld_injected", Score: 55, Detail: name + " was started with DYLD_INSERT_LIBRARIES=" + lib + " (code injection)"},
				map[string]any{"pid": p.Pid, "library": lib},
				model.Artifact{Kind: model.KindProcess, PID: p.Pid, CreateTime: ct, Path: exe, Label: name},
				model.Artifact{Kind: model.KindFile, Path: first, Label: filepath.Base(first)}))
			break
		}
	}
	return out
}

func pamFindings() []model.Finding {
	ents, _ := os.ReadDir("/etc/pam.d")
	var out []model.Finding
	for _, e := range ents {
		p := filepath.Join("/etc/pam.d", e.Name())
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, ln := range strings.Split(string(b), "\n") {
			f := strings.Fields(ln)
			if len(f) < 3 || strings.HasPrefix(f[0], "#") {
				continue
			}
			mod := f[2]
			if strings.HasPrefix(f[1], "[") {
				for i, x := range f {
					if strings.HasSuffix(x, "]") && i+1 < len(f) {
						mod = f[i+1]
						break
					}
				}
			}
			if !strings.Contains(mod, "/") {
				continue
			}
			ok := false
			for _, pre := range []string{"/usr/lib/pam/", "/usr/local/lib/pam/", "/opt/homebrew/lib/pam/", "/opt/homebrew/opt/"} {
				if strings.HasPrefix(mod, pre) {
					ok = true
				}
			}
			if ok {
				continue
			}
			out = append(out, finding("pam:"+p+":"+mod, "Unusual login module in "+e.Name(),
				model.Hit{Rule: "rootkit.pam_module", Score: 50, Detail: p + " loads " + mod + " into the login / sudo process (a way to steal or bypass passwords)"},
				map[string]any{"line": ln, "user_steps": []string{"Review " + p + "; if you didn't add " + mod + ", remove that line with sudo (keep a Terminal open as root while testing so you can't lock yourself out)"}},
				model.Artifact{Kind: model.KindFile, Path: mod, Label: filepath.Base(mod)}))
		}
	}
	return out
}
