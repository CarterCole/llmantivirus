// Package monitor is continuous protection: it watches new processes, new
// network listeners and connections, the router and DNS, startup entries,
// rootkit signs, new files in the watched folders and newly mounted disks.
package monitor

import (
	"context"
	"fmt"
	"github.com/CarterCole/llmantivirus/internal/authlog"
	"github.com/CarterCole/llmantivirus/internal/impostor"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/CarterCole/llmantivirus/internal/app"
	"github.com/CarterCole/llmantivirus/internal/collect"
	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/netsec"
	"github.com/CarterCole/llmantivirus/internal/persist"
	"github.com/CarterCole/llmantivirus/internal/rootkit"
	"github.com/CarterCole/llmantivirus/internal/rules"
	"github.com/CarterCole/llmantivirus/internal/scan"
)

var ignoredSuffixes = []string{".crdownload", ".download", ".part", ".partial", ".swp", ".tmp", ".ds_store", "-journal", "-wal", "-shm"}

// Snapshot is the monitor's status for the dashboard.
type Snapshot struct {
	Uptime       float64 `json:"uptime"`
	Queue        int     `json:"queue"`
	Processes    int64   `json:"processes"`
	FilesChecked int64   `json:"files_checked"`
	WatchedDirs  int64   `json:"watched_dirs"`
	Listeners    int64   `json:"listeners"`
	LastSweep    float64 `json:"last_sweep"`
}

// Monitor runs the loops.
type Monitor struct {
	a        *app.App
	cfg      *config.Config
	findings chan *model.Finding
	started  time.Time

	mu      sync.Mutex
	pending map[string]time.Time // debounced file paths
	conns   []collect.Conn
	sweep   chan struct{} // run the persistence check now

	procs, files, dirs, listeners atomic.Int64
	lastSweep                     atomic.Int64
}

// New builds a monitor.
func New(a *app.App) *Monitor {
	return &Monitor{a: a, cfg: a.Cfg, findings: make(chan *model.Finding, 1000), pending: map[string]time.Time{},
		sweep: make(chan struct{}, 1), started: time.Now()}
}

// Snapshot reports status.
func (m *Monitor) Snapshot() Snapshot {
	return Snapshot{Uptime: time.Since(m.started).Seconds(), Queue: len(m.findings), Processes: m.procs.Load(),
		FilesChecked: m.files.Load(), WatchedDirs: m.dirs.Load(), Listeners: m.listeners.Load(), LastSweep: float64(m.lastSweep.Load())}
}

func every(ctx context.Context, secs float64, fn func()) { everyOr(ctx, secs, nil, fn) }

// everyOr runs fn every secs seconds, or sooner when trigger fires.
func everyOr(ctx context.Context, secs float64, trigger <-chan struct{}, fn func()) {
	d := time.Duration(max(secs, 0.5) * float64(time.Second))
	for {
		fn()
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		case <-trigger:
		}
	}
}

// Run starts every loop and blocks until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	a := m.a
	mode := m.cfg.Mode
	if m.cfg.DryRun {
		mode += ", dry run"
	}
	if m.cfg.UnderAttack {
		mode += ", UNDER ATTACK"
	}
	a.Alerter.Info("info", "llmantivirus monitor starting (pid %d; mode: %s; analyst: %s)", os.Getpid(), mode, a.Analyst.Describe())
	var wg sync.WaitGroup
	start := func(name string, fn func(context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					a.Alerter.Info("error", "internal error in %s: %v", name, r)
				}
			}()
			fn(ctx)
		}()
	}
	for i := range 3 {
		start(fmt.Sprintf("worker %d", i), m.worker)
	}
	start("baseline", m.baseline)
	start("files", m.fileLoop)
	if m.cfg.ScanProcesses {
		start("processes", m.processLoop)
	}
	if m.cfg.ScanNetwork {
		start("network", m.networkLoop)
		start("router and DNS", m.lanLoop)
	}
	if m.cfg.ScanPersistence {
		start("persistence", m.persistenceLoop)
	}
	if m.cfg.ScanRootkit {
		start("rootkit", m.rootkitLoop)
	}
	if m.cfg.ScanLogins {
		start("logins", m.loginLoop)
	}
	start("impostors", m.impostorLoop)
	if m.cfg.WatchVolumes {
		start("volumes", m.volumeLoop)
	}
	<-ctx.Done()
	wg.Wait()
	a.Alerter.Info("info", "llmantivirus monitor stopped (pid %d)", os.Getpid())
}

// Enqueue queues a finding for judgement.
func (m *Monitor) Enqueue(f *model.Finding) {
	if f == nil || (f.Score() < min(m.cfg.LLMMinScore, m.cfg.AlertMinScore) && !f.Signature()) {
		return
	}
	select {
	case m.findings <- f:
	default:
		m.a.Alerter.Info("warning", "finding queue full; dropped %s", f.Title)
	}
}

func (m *Monitor) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-m.findings:
			scan.Handle(ctx, m.a, []*model.Finding{f})
		}
	}
}

func (m *Monitor) baseline(ctx context.Context) {
	newer := time.Now().AddDate(0, 0, -m.cfg.RecentDays)
	rep := &scan.Report{}
	fs := scan.Collect(m.a, config.ExpandAll(m.cfg.WatchPaths), scan.Options{Newer: newer}, rep)
	for _, f := range fs {
		m.Enqueue(f)
	}
	m.a.Alerter.Info("info", "Baseline check of recently changed files done (%d checked, %d flagged by rules)", rep.Files, len(fs))
}

// ------------------------------------------------------------- processes

type procID struct {
	pid    int32
	create int64
}

func (m *Monitor) processLoop(ctx context.Context) {
	seen := map[procID]bool{}
	hot := map[procID]bool{}
	first := true
	every(ctx, m.cfg.ProcessInterval, func() {
		pids, err := process.Pids()
		if err != nil {
			return
		}
		cur := map[procID]bool{}
		for _, pid := range pids {
			p, err := process.NewProcess(pid)
			if err != nil {
				continue
			}
			ct, _ := p.CreateTime()
			id := procID{pid, ct}
			cur[id] = true
			if seen[id] && !first {
				continue
			}
			seen[id] = true
			pr, ok := collect.Describe(p, false)
			if !ok {
				continue
			}
			m.Enqueue(m.a.Detector.CheckProcess(pr, m.snapshotConns(), false))
		}
		// CPU hogs (miners) are checked once each.
		if !first {
			for _, pr := range collect.Processes(true) {
				id := procID{pr.PID, pr.Create}
				if pr.CPU > 80 && !hot[id] {
					hot[id] = true
					m.Enqueue(m.a.Detector.CheckProcess(pr, m.snapshotConns(), true))
				}
			}
		}
		for id := range seen {
			if !cur[id] {
				delete(seen, id)
				delete(hot, id)
			}
		}
		first = false
		m.procs.Store(int64(len(cur)))
		m.lastSweep.Store(time.Now().Unix())
	})
}

// --------------------------------------------------------------- network

func (m *Monitor) snapshotConns() []collect.Conn {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.conns
}

func (m *Monitor) networkLoop(ctx context.Context) {
	known := map[string]bool{} // pid:create:listen-port or pid:create:remote-ip
	first := true
	every(ctx, m.cfg.NetworkInterval, func() {
		conns := collect.Connections()
		m.mu.Lock()
		m.conns = conns
		m.mu.Unlock()
		changed := map[int32]bool{}
		listeners := 0
		cur := map[string]bool{}
		creates := map[int32]int64{}
		for _, c := range conns {
			var k string
			switch {
			case c.Listening() && c.Exposed():
				listeners++
				k = fmt.Sprintf("L:%s:%d", c.Proto, c.LocalPort)
			case c.Status == "ESTABLISHED" && c.RemoteIP != "" && !strings.HasPrefix(c.RemoteIP, "127.") && c.RemoteIP != "::1":
				k = "R:" + c.RemoteIP
			default:
				continue
			}
			ct, ok := creates[c.PID]
			if !ok {
				if p, err := process.NewProcess(c.PID); err == nil {
					ct, _ = p.CreateTime()
				}
				creates[c.PID] = ct
			}
			key := fmt.Sprintf("%d:%d:%s", c.PID, ct, k)
			cur[key] = true
			if !known[key] {
				known[key] = true
				changed[c.PID] = true
				if !first && strings.HasPrefix(k, "L:") && m.cfg.UnderAttack {
					name := "?"
					if pr, ok := collect.Get(c.PID); ok {
						name = pr.Name
					}
					m.a.Alerter.Info("warning", "New network listener: %s (pid %d) on %s port %d", name, c.PID, strings.ToUpper(c.Proto), c.LocalPort)
				}
			}
		}
		for k := range known {
			if !cur[k] {
				delete(known, k)
			}
		}
		m.listeners.Store(int64(listeners))
		for pid := range changed {
			if pr, ok := collect.Get(pid); ok {
				m.Enqueue(m.a.Detector.CheckProcess(pr, conns, false))
			}
		}
		first = false
	})
}

// lanLoop watches the router's hardware address (ARP spoofing) and the
// DNS settings every 30 seconds, and asks the DNS servers test questions
// when they change or every half hour.
func (m *Monitor) lanLoop(ctx context.Context) {
	w := netsec.NewWatcher(m.cfg.Home)
	secs := 30.0
	if m.cfg.UnderAttack {
		secs = 10
	}
	every(ctx, secs, func() {
		for _, f := range w.Check(ctx, time.Now(), false).Findings {
			m.Enqueue(f)
		}
	})
}

// ----------------------------------------------------------- persistence

func (m *Monitor) persistenceLoop(ctx context.Context) {
	state := map[string]string{}
	first := true
	everyOr(ctx, m.cfg.PersistenceInterval, m.sweep, func() {
		items := persist.Enumerate(persist.Options{ShellProfiles: m.cfg.ShellProfiles})
		var procs []rules.Proc
		for _, it := range items {
			k := it.Key()
			if state[k] == it.Fingerprint {
				continue
			}
			isNew := state[k] == ""
			state[k] = it.Fingerprint
			if !first {
				verb := "changed"
				if isNew {
					verb = "added"
				}
				m.a.Alerter.Info("warning", "Startup entry %s: %s", verb, it.Describe())
			}
			if procs == nil {
				procs = collect.Processes(false)
			}
			m.Enqueue(m.a.Detector.CheckPersistence(it, procs))
		}
		first = false
	})
}

func (m *Monitor) rootkitLoop(ctx context.Context) {
	every(ctx, m.cfg.RootkitInterval, func() {
		for _, f := range rootkit.Check() {
			m.Enqueue(&f)
		}
	})
}

// ----------------------------------------------------------------- disks

// impostorLoop looks for programs posing as parts of llmantivirus, and
// treats each as an attack on the antivirus itself.
func (m *Monitor) impostorLoop(ctx context.Context) {
	seen := map[string]bool{}
	every(ctx, 15, func() {
		for _, c := range impostor.Find(m.cfg) {
			key := fmt.Sprint(c.PID, c.What)
			if seen[key] {
				continue
			}
			seen[key] = true
			pr, ok := collect.Get(c.PID)
			if !ok {
				continue
			}
			m.a.Alerter.Info("error", "ATTACK: %s", c.What)
			if f := m.a.Detector.CheckProcessWith(pr, m.snapshotConns(), true,
				model.Hit{Rule: "self.impostor", Score: 80, Detail: c.What}); f != nil {
				m.Enqueue(f)
			}
		}
	})
}

// loginLoop reads new remote-login attempts (SSH, Remote Desktop).
func (m *Monitor) loginLoop(ctx context.Context) {
	w := authlog.NewWatcher(m.cfg.Home)
	if !w.HasBaseline() && authlog.Enabled() {
		// First run: learn where logins normally come from, quietly.
		evs, _ := authlog.Collect(time.Now().Add(-7 * 24 * time.Hour))
		w.Baseline(evs)
	}
	last := time.Now().Add(-10 * time.Minute)
	secs := 60.0
	if m.cfg.UnderAttack {
		secs = 15
	}
	every(ctx, secs, func() {
		if !authlog.Enabled() {
			return
		}
		now := time.Now()
		evs, err := authlog.Collect(last)
		if err != nil {
			return
		}
		last = now
		for _, f := range w.Add(evs, now, true) {
			m.Enqueue(f)
		}
	})
}

func (m *Monitor) volumeLoop(ctx context.Context) {
	have := map[string]bool{}
	for _, v := range scan.MountedVolumes() {
		have[v] = true
	}
	every(ctx, 5, func() {
		cur := map[string]bool{}
		for _, v := range scan.MountedVolumes() {
			cur[v] = true
			if have[v] {
				continue
			}
			m.a.Alerter.Info("info", "New disk mounted: %s — scanning it", v)
			go scan.Walk(v, m.a.Safety, 5000, time.Time{}, func(p string) {
				m.files.Add(1)
				m.Enqueue(m.a.Detector.CheckFile(p, true, nil))
			})
		}
		have = cur
	})
}

// ----------------------------------------------------------------- files

type entry struct {
	size int64
	mod  time.Time
}

// fileLoop polls directory modification times (a file being created,
// renamed or deleted changes its folder's mtime), then diffs the changed
// folders. Portable and cgo-free; new files are seen within FileInterval.
func (m *Monitor) fileLoop(ctx context.Context) {
	roots := config.ExpandAll(m.cfg.WatchPaths)
	for _, d := range persist.LaunchDirs() {
		if !slices.Contains(roots, d) {
			roots = append(roots, d)
		}
	}
	dirs := map[string]time.Time{}
	contents := map[string]map[string]entry{}
	const maxDirs = 4000
	var track func(dir string, depth int)
	track = func(dir string, depth int) {
		if len(dirs) >= maxDirs || depth > 6 || m.a.Safety.SkipScan(dir) {
			return
		}
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			return
		}
		dirs[dir] = st.ModTime()
		ents, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		snap := map[string]entry{}
		for _, e := range ents {
			info, err := e.Info()
			if err != nil {
				continue
			}
			snap[e.Name()] = entry{info.Size(), info.ModTime()}
			if e.IsDir() && !scan.SkipDirs[e.Name()] && !strings.HasSuffix(strings.ToLower(e.Name()), ".app") {
				track(filepath.Join(dir, e.Name()), depth+1)
			}
		}
		contents[dir] = snap
	}
	for _, r := range roots {
		track(r, 0)
	}
	m.dirs.Store(int64(len(dirs)))
	var watched []string
	for _, r := range roots {
		if _, ok := dirs[r]; ok {
			watched = append(watched, r)
		}
	}
	m.a.Alerter.Info("info", "Watching %d folder(s) under %s", len(dirs), strings.Join(watched, ", "))
	every(ctx, m.cfg.FileInterval, func() {
		now := time.Now()
		for dir, mt := range dirs {
			st, err := os.Stat(dir)
			if err != nil {
				delete(dirs, dir)
				delete(contents, dir)
				continue
			}
			if st.ModTime().Equal(mt) {
				continue
			}
			dirs[dir] = st.ModTime()
			old := contents[dir]
			ents, _ := os.ReadDir(dir)
			snap := map[string]entry{}
			for _, e := range ents {
				info, err := e.Info()
				if err != nil {
					continue
				}
				en := entry{info.Size(), info.ModTime()}
				snap[e.Name()] = en
				if prev, ok := old[e.Name()]; ok && prev == en {
					continue
				}
				p := filepath.Join(dir, e.Name())
				if e.IsDir() && !fileinfoBundle(e.Name()) {
					if _, ok := dirs[p]; !ok && !scan.SkipDirs[e.Name()] {
						track(p, 1)
						scan.Walk(p, m.a.Safety, 2000, time.Time{}, func(f string) { m.touch(f, now) })
					}
					continue
				}
				m.touch(p, now)
			}
			contents[dir] = snap
		}
		m.dirs.Store(int64(len(dirs)))
		m.flush(now)
	})
}

func fileinfoBundle(name string) bool {
	return slices.Contains([]string{".app", ".pkg", ".bundle", ".plugin"}, strings.ToLower(filepath.Ext(name)))
}

func (m *Monitor) touch(p string, now time.Time) {
	low := strings.ToLower(p)
	for _, s := range ignoredSuffixes {
		if strings.HasSuffix(low, s) {
			return
		}
	}
	root := scan.BundleRoot(p)
	if m.a.Safety.SkipScan(root) {
		return
	}
	m.mu.Lock()
	m.pending[root] = now.Add(2 * time.Second) // let downloads and writes settle
	m.mu.Unlock()
}

func (m *Monitor) flush(now time.Time) {
	m.mu.Lock()
	var due []string
	for p, t := range m.pending {
		if !t.After(now) {
			due = append(due, p)
			delete(m.pending, p)
		}
	}
	m.mu.Unlock()
	launch := persist.LaunchDirs()
	for _, p := range due {
		st, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if slices.Contains(launch, filepath.Dir(p)) {
			m.a.Alerter.Info("warning", "Startup file written: %s", p)
			select {
			case m.sweep <- struct{}{}:
			default:
			}
		}
		if st.IsDir() && !fileinfoBundle(p) {
			continue
		}
		if st.IsDir() || scan.IsCandidate(p, st) {
			m.files.Add(1)
			m.Enqueue(m.a.Detector.CheckFile(p, true, nil))
		}
	}
}
