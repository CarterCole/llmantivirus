// Package scan runs on-demand scans of processes, persistence, sockets,
// the router and DNS, rootkit checks and files, and feeds the findings
// through the engine.
package scan

import (
	"context"
	"github.com/CarterCole/llmantivirus/internal/authlog"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/CarterCole/llmantivirus/internal/app"
	"github.com/CarterCole/llmantivirus/internal/collect"
	"github.com/CarterCole/llmantivirus/internal/fileinfo"
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/netsec"
	"github.com/CarterCole/llmantivirus/internal/persist"
	"github.com/CarterCole/llmantivirus/internal/rootkit"
	"github.com/CarterCole/llmantivirus/internal/rules"
	"github.com/CarterCole/llmantivirus/internal/safety"
)

// SkipDirs are folders full of tooling, never worth walking.
var SkipDirs = map[string]bool{"node_modules": true, ".git": true, "__pycache__": true, ".venv": true, "venv": true,
	"site-packages": true, ".Trash": true, "Caches": true, ".cache": true, ".npm": true, ".cargo": true, ".rustup": true,
	"DerivedData": true, ".gradle": true, ".m2": true, "go": true, "$Recycle.Bin": true, "WinSxS": true}

var candidateExts = map[string]bool{".sh": true, ".bash": true, ".zsh": true, ".command": true, ".tool": true, ".py": true,
	".rb": true, ".pl": true, ".js": true, ".mjs": true, ".applescript": true, ".scpt": true, ".ps1": true, ".psm1": true,
	".bat": true, ".cmd": true, ".vbs": true, ".vbe": true, ".jse": true, ".wsf": true, ".hta": true, ".php": true,
	".terminal": true, ".plist": true, ".dylib": true, ".so": true, ".pkg": true, ".mpkg": true, ".jar": true, ".dmg": true,
	".exe": true, ".dll": true, ".scr": true, ".com": true, ".msi": true, ".lnk": true, ".sys": true, ".reg": true,
	".iso": true, ".img": true, ".desktop": true, ".appimage": true}

// IsCandidate is a cheap pre-filter: only programs, scripts and tiny files
// are worth inspecting.
func IsCandidate(path string, d fs.FileInfo) bool {
	if d == nil {
		var err error
		if d, err = os.Lstat(path); err != nil {
			return false
		}
	}
	if !d.Mode().IsRegular() {
		return false
	}
	name := d.Name()
	if candidateExts[strings.ToLower(filepath.Ext(name))] || rules.DoubleExtension(name) {
		return true
	}
	if d.Mode().Perm()&0o111 != 0 || d.Size() <= 4096 {
		return true
	}
	if filepath.Ext(name) == "" && d.Size() > 0 {
		f, err := os.Open(path)
		if err != nil {
			return false
		}
		head := make([]byte, 4)
		n, _ := f.Read(head)
		f.Close()
		t := fileinfo.DetectType(head[:n], name)
		return t == "macho" || t == "pe" || t == "elf" || strings.HasPrefix(string(head[:n]), "#!")
	}
	return false
}

// BundleRoot maps a path inside an app bundle to the bundle itself.
func BundleRoot(path string) string {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for i, p := range parts {
		if fileinfo.IsBundle(p) {
			return filepath.FromSlash(strings.Join(parts[:i+1], "/"))
		}
	}
	return path
}

// Walk yields candidate files and bundles under root.
func Walk(root string, s *safety.Safety, maxFiles int, newer time.Time, fn func(string)) {
	st, err := os.Stat(root)
	if err != nil {
		return
	}
	if !st.IsDir() || fileinfo.IsBundle(root) {
		fn(root)
		return
	}
	count := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p == root {
				return nil
			}
			if s.SkipScan(p) || SkipDirs[d.Name()] {
				return fs.SkipDir
			}
			if fileinfo.IsBundle(d.Name()) {
				if info, err := d.Info(); err == nil && !info.ModTime().Before(newer) {
					fn(p)
				}
				return fs.SkipDir
			}
			return nil
		}
		count++
		if maxFiles > 0 && count > maxFiles {
			return fs.SkipAll
		}
		info, err := d.Info()
		if err != nil || info.ModTime().Before(newer) {
			return nil
		}
		if IsCandidate(p, info) {
			fn(p)
		}
		return nil
	})
}

// Options picks what a scan covers.
type Options struct {
	Processes, Persistence, Network, Rootkit, Volumes, Logins bool
	Newer                                                     time.Time
	Progress                                                  func(string)
}

// Report summarises a scan.
type Report struct {
	Started, Finished time.Time
	Processes         int
	Persistence       int
	Files             int
	Logins            int // remote login attempts read
	Findings          []*model.Finding
	Incidents         []*model.Incident
}

func parallel[T any](items []T, n int, fn func(T) *model.Finding) []*model.Finding {
	var mu sync.Mutex
	var out []*model.Finding
	ch := make(chan T)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range ch {
				if f := fn(it); f != nil {
					mu.Lock()
					out = append(out, f)
					mu.Unlock()
				}
			}
		}()
	}
	for _, it := range items {
		ch <- it
	}
	close(ch)
	wg.Wait()
	return out
}

// MountedVolumes lists removable / external volumes.
func MountedVolumes() []string {
	var out []string
	if ents, err := os.ReadDir("/Volumes"); err == nil {
		for _, e := range ents {
			p := filepath.Join("/Volumes", e.Name())
			if r, err := filepath.EvalSymlinks(p); err == nil && r == "/" {
				continue // the boot volume
			}
			out = append(out, p)
		}
	}
	return out
}

// Collect gathers findings.
func Collect(a *app.App, paths []string, o Options, rep *Report) []*model.Finding {
	say := o.Progress
	if say == nil {
		say = func(string) {}
	}
	var out []*model.Finding
	var procs []rules.Proc
	var conns []collect.Conn
	if o.Processes || o.Persistence || o.Network {
		procs = collect.Processes(o.Processes)
	}
	if o.Network || o.Processes {
		conns = collect.Connections()
	}
	if o.Processes {
		say("Checking running processes and their network connections…")
		rep.Processes = len(procs)
		out = append(out, parallel(procs, 8, func(p rules.Proc) *model.Finding { return a.Detector.CheckProcess(p, conns, false) })...)
	}
	if o.Persistence {
		say("Checking startup entries (launch agents, services, tasks, Run keys, cron, profiles, hosts)…")
		items := persist.Enumerate(persist.Options{ShellProfiles: a.Cfg.ShellProfiles})
		rep.Persistence = len(items)
		out = append(out, parallel(items, 8, func(it persist.Item) *model.Finding { return a.Detector.CheckPersistence(it, procs) })...)
	}
	if o.Network {
		say("Checking the router and DNS for interception (ARP spoofing, DNS hijacking and redirects)…")
		out = append(out, netsec.NewWatcher(a.Cfg.Home).Check(context.Background(), time.Now(), true).Findings...)
	}
	if o.Rootkit {
		say("Looking for rootkits and disabled protections…")
		for _, f := range rootkit.Check() {
			out = append(out, &f)
		}
	}
	if o.Logins && authlog.Enabled() {
		say("Reading the last day of remote logins (SSH" + map[bool]string{true: ", Remote Desktop", false: ""}[runtime.GOOS == "windows"] + ")…")
		w := authlog.NewWatcher(a.Cfg.Home)
		evs, _ := authlog.Collect(time.Now().Add(-24 * time.Hour))
		if !w.HasBaseline() {
			older, _ := authlog.Collect(time.Now().Add(-7 * 24 * time.Hour))
			w.Baseline(older)
		}
		out = append(out, w.Add(evs, time.Now(), true)...)
		rep.Logins = len(evs)
	}
	roots := slices.Clone(paths)
	if o.Volumes && a.Cfg.WatchVolumes {
		roots = append(roots, MountedVolumes()...)
	}
	var files []string
	for _, r := range roots {
		if _, err := os.Stat(r); err != nil {
			continue
		}
		say("Scanning " + r + "…")
		Walk(r, a.Safety, a.Cfg.MaxScanFiles, o.Newer, func(p string) { files = append(files, p) })
	}
	rep.Files = len(files)
	out = append(out, parallel(files, 8, func(p string) *model.Finding { return a.Detector.CheckFile(p, true, procs) })...)
	return out
}

var priority = map[string]int{model.KindPersistence: 0, "rootkit": 1, netsec.Kind: 1, model.KindProcess: 2, model.KindListener: 2, model.KindFile: 3}

// Alive reports whether an artifact still exists.
func Alive(x model.Artifact) bool {
	switch x.Kind {
	case model.KindProcess:
		p, err := process.NewProcess(x.PID)
		if err != nil {
			return false
		}
		ct, err := p.CreateTime()
		return err == nil && (x.CreateTime == 0 || abs(ct-x.CreateTime) <= 1000)
	case model.KindFile:
		_, err := os.Lstat(x.Path)
		return err == nil
	}
	return true
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

// Handle runs findings through the engine, most complete containment first.
func Handle(ctx context.Context, a *app.App, fs []*model.Finding) []*model.Incident {
	slices.SortStableFunc(fs, func(x, y *model.Finding) int {
		if d := priority[x.Kind] - priority[y.Kind]; d != 0 {
			return d
		}
		return y.Score() - x.Score()
	})
	var out []*model.Incident
	for _, f := range fs {
		if len(f.Artifacts) > 0 && !slices.ContainsFunc(f.Artifacts, Alive) {
			continue // already removed while handling a related finding
		}
		if inc := a.Engine.Process(ctx, f); inc != nil {
			out = append(out, inc)
		}
	}
	return out
}

// Run does a whole scan.
func Run(ctx context.Context, a *app.App, paths []string, o Options) *Report {
	rep := &Report{Started: time.Now()}
	rep.Findings = Collect(a, paths, o, rep)
	threshold := min(a.Cfg.LLMMinScore, a.Cfg.AlertMinScore)
	n := 0
	for _, f := range rep.Findings {
		if f.Score() >= threshold || f.Signature() {
			n++
		}
	}
	if o.Progress != nil && n > 0 {
		o.Progress(fmtAnalysing(n, a))
	}
	rep.Incidents = Handle(ctx, a, rep.Findings)
	rep.Finished = time.Now()
	return rep
}

func fmtAnalysing(n int, a *app.App) string {
	who := "llmantivirus's rules"
	if a.Analyst.Available() {
		who = a.Analyst.Describe()
	}
	s := "s"
	if n == 1 {
		s = ""
	}
	return "Analysing " + strconv.Itoa(n) + " suspicious item" + s + " with " + who + "…"
}
