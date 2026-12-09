// Package safety decides what llmantivirus must never touch: itself, the
// shell that started it, core OS processes and files, top-level folders and
// anything on the user's allowlist. Every destructive action asks it first.
package safety

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"github.com/CarterCole/llmantivirus/internal/collect"
	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/fileinfo"
	"github.com/CarterCole/llmantivirus/internal/rules"
)

// Safety holds the protected sets.
type Safety struct {
	selfPaths  []string
	allow      []string
	neverTouch map[string]bool
	selfExe    string
	home       string

	mu        sync.RWMutex
	protected map[int32]bool
}

func norm(p string) string {
	p = config.Expand(p)
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	} else if a, err := filepath.Abs(p); err == nil {
		p = a
	}
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return filepath.Clean(p)
}

// New builds the protected sets for cfg.
func New(cfg *config.Config) *Safety {
	s := &Safety{neverTouch: map[string]bool{}, protected: collect.SelfAndAncestors()}
	if exe, err := os.Executable(); err == nil {
		s.selfExe = norm(exe)
		s.selfPaths = append(s.selfPaths, s.selfExe)
		// A source checkout holds test fixtures with fake malware strings.
		for _, d := range []string{filepath.Dir(exe), filepath.Dir(filepath.Dir(exe))} {
			if b, err := os.ReadFile(filepath.Join(d, "go.mod")); err == nil && strings.Contains(string(b), "module github.com/CarterCole/llmantivirus") {
				s.selfPaths = append(s.selfPaths, norm(d))
			}
		}
	}
	if wd, err := os.Getwd(); err == nil {
		if b, err := os.ReadFile(filepath.Join(wd, "go.mod")); err == nil && strings.Contains(string(b), "module github.com/CarterCole/llmantivirus") {
			s.selfPaths = append(s.selfPaths, norm(wd))
		}
	}
	s.home = norm(cfg.Home)
	s.selfPaths = append(s.selfPaths, s.home, norm(config.ConfigDir()))
	for _, p := range config.ExpandAll(cfg.AllowPaths) {
		s.allow = append(s.allow, norm(p))
	}
	var never []string
	if runtime.GOOS == "windows" {
		never = []string{`C:\`, `C:\Windows`, `C:\Users`, `C:\Program Files`, `C:\Program Files (x86)`, `C:\ProgramData`,
			"%USERPROFILE%", `%USERPROFILE%\Downloads`, `%USERPROFILE%\Desktop`, `%USERPROFILE%\Documents`, "%APPDATA%", "%LOCALAPPDATA%",
			"%TEMP%", `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`}
	} else {
		never = []string{"/", "/Users", "/Applications", "/Library", "/tmp", "/private/tmp", "/Users/Shared", "/Volumes", "/private",
			"/var", "/opt", "/usr", "/etc", "~", "~/Library", "~/Downloads", "~/Desktop", "~/Documents", "~/Library/LaunchAgents",
			"~/Applications", "/Library/LaunchAgents", "/Library/LaunchDaemons"}
	}
	for _, p := range never {
		s.neverTouch[norm(p)] = true
	}
	return s
}

func within(p string, roots []string) bool {
	for _, r := range roots {
		if p == r || strings.HasPrefix(p, r+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// IsSelfPath reports llmantivirus's own files.
func (s *Safety) IsSelfPath(p string) bool { return p != "" && within(norm(p), s.selfPaths) }

// InHome reports a path inside llmantivirus's own data folder (where its
// guardians' protected copy lives, and where nothing else should run from).
func (s *Safety) InHome(p string) bool {
	return p != "" && s.home != "" && within(norm(p), []string{s.home})
}

// IsAllowlisted reports a path on the user's allowlist.
func (s *Safety) IsAllowlisted(p string) bool { return p != "" && within(norm(p), s.allow) }

// SkipScan reports paths the scanner ignores entirely.
func (s *Safety) SkipScan(p string) bool {
	return s.IsSelfPath(p) || s.IsAllowlisted(p) || vaultItemRE.MatchString(filepath.ToSlash(p))
}

// vaultItemRE matches files inside any llmantivirus quarantine vault (an
// older install or another data folder): they're already neutralised.
var vaultItemRE = regexp.MustCompile(`/quarantine/Q-[0-9a-f]{10}(/|$)`)

// ProtectPath returns why a path must not be quarantined ("" if it may be).
func (s *Safety) ProtectPath(p string) string {
	if p == "" {
		return "no path"
	}
	n := norm(p)
	switch {
	case s.neverTouch[n]:
		return "it is a top-level system or home folder"
	case rules.IsSystemPath(n) || rules.IsSystemPath(config.Expand(p)):
		return "it is a protected operating-system file"
	case s.IsSelfPath(n):
		return "it belongs to llmantivirus itself"
	case s.IsAllowlisted(n):
		return "it is on your allowlist"
	}
	if st, err := os.Lstat(config.Expand(p)); err == nil && st.IsDir() && !fileinfo.IsBundle(p) {
		return "it is an ordinary folder (llmantivirus only quarantines files and app bundles)"
	}
	return ""
}

// Protect adds a PID that must never be touched (another guardian).
func (s *Safety) Protect(pid int32) {
	s.mu.Lock()
	s.protected[pid] = true
	s.mu.Unlock()
}

// Unprotect removes a PID added with Protect.
func (s *Safety) Unprotect(pid int32) {
	s.mu.Lock()
	delete(s.protected, pid)
	s.mu.Unlock()
}

// ProtectedPID reports self, ancestors, guardians and PID 0/1/4.
func (s *Safety) ProtectedPID(pid int32) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.protected[pid]
}

// IsSelfExe reports a process running this same llmantivirus binary.
func (s *Safety) IsSelfExe(exe string) bool {
	return exe != "" && s.selfExe != "" && norm(exe) == s.selfExe
}

// ProtectProcess returns why a process must not be suspended or killed
// ("" if it may be). descendant=true is for children of a process already
// judged malicious: they are attacker-controlled even when they run a system
// binary (e.g. /usr/bin/curl spawned by a stealer), so only the core rules apply.
func (s *Safety) ProtectProcess(p rules.Proc, descendant bool) string {
	if s.ProtectedPID(p.PID) {
		return "it is llmantivirus itself, its parent shell, or a core system process"
	}
	if s.IsSelfExe(p.Exe) || strings.EqualFold(strings.TrimSuffix(p.Name, ".exe"), "llmantivirus") {
		return "it is another llmantivirus process"
	}
	if p.Exe != "" && s.IsAllowlisted(p.Exe) {
		return "its program is on your allowlist"
	}
	core := rules.CoreProcessName(p.Name) || rules.CoreProcessName(filepath.Base(p.Exe))
	if core && (p.Exe == "" || rules.IsSystemPath(p.Exe)) {
		return "it is a core operating-system process"
	}
	if descendant {
		return ""
	}
	if p.Exe != "" && rules.IsSystemPath(p.Exe) {
		if rules.IsInterpreter(p.Exe) {
			if rules.HasInlineCode(p.Cmdline) || rules.ScriptArgument(p.Cmdline) != "" {
				return "" // the script, not the interpreter, is the threat
			}
			return "it is an interactive system shell"
		}
		if rules.IsLOLBin(p.Exe) {
			return "" // nc, curl, certutil... run as a payload
		}
		return "it is an operating-system process"
	}
	if p.Exe == "" && p.PID < 100 {
		return "it is a low-numbered system process llmantivirus cannot inspect"
	}
	return ""
}
