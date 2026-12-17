// Package guard implements --im-under-attack: several redundant guardian
// processes protect the machine and each other.
//
//   - Each guardian is a detached process running a protected copy of the
//     binary. They ignore Ctrl-C, SIGTERM and SIGHUP; SIGKILL can't be
//     ignored, which is why there are several.
//   - An OS file lock elects one leader, which runs the monitor (with the
//     aggressive under-attack policy) and the dashboard. When the leader
//     dies the OS releases the lock and a follower takes over within a second.
//   - Every guardian writes a heartbeat. When one disappears without a stop
//     request, the others report it as an attack and start a replacement.
//   - A launchd job (macOS) or scheduled task (Windows) revives the group if
//     every guardian is killed at once.
//   - Only `llmantivirus stop`, which knows the secret token in the guard
//     folder, shuts them down.
package guard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/CarterCole/llmantivirus/internal/presence"
	"github.com/CarterCole/llmantivirus/internal/seal"
	"github.com/CarterCole/llmantivirus/internal/secret"
	"github.com/CarterCole/llmantivirus/internal/selfid"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/CarterCole/llmantivirus/internal/app"
	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/dashboard"
	"github.com/CarterCole/llmantivirus/internal/monitor"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
	"github.com/CarterCole/llmantivirus/internal/trayctl"
)

// Settings are shared by every guardian (and the resurrector).
type Settings struct {
	Config    string `json:"config,omitempty"`
	Home      string `json:"home"`
	Guardians int    `json:"guardians"`
	DryRun    bool   `json:"dry_run,omitempty"`
	NoLLM     bool   `json:"no_llm,omitempty"`
	NoRevive  bool   `json:"no_resurrector,omitempty"`
	Started   int64  `json:"started"`
	// Env holds the overrides from the environment of the command that
	// started the guardians (config.CaptureEnv). Guardians run in the
	// background and ignore their own environment, which another program
	// could have set; signed, these can't be changed.
	Env map[string]string `json:"env,omitempty"`
	// SealHome is where the approved copy of the config is kept (see
	// package seal), so every guardian checks the same one.
	SealHome string `json:"seal_home,omitempty"`
	// MAC signs the rest with llmantivirus's secret key, so a program that
	// edits this file (to switch the guardians to dry run, say) is caught.
	MAC string `json:"mac,omitempty"`
}

func (s Settings) sign(home string) string {
	s.MAC = ""
	b, _ := json.Marshal(s)
	return secret.MAC(home, "guard-settings", string(b))
}

// ErrSettingsTampered means the settings file wasn't written by llmantivirus.
var ErrSettingsTampered = errors.New("the guardians' settings were changed outside llmantivirus")

// Heartbeat is one guardian's status file.
type Heartbeat struct {
	PID     int    `json:"pid"`
	Started int64  `json:"started"`
	TS      int64  `json:"ts"`
	Leader  bool   `json:"leader"`
	URL     string `json:"dashboard,omitempty"`
}

// Dir is the guard folder layout.
type Dir string

func (d Dir) path(p ...string) string { return filepath.Join(append([]string{string(d)}, p...)...) }
func (d Dir) Members() string         { return d.path("members") }
func (d Dir) Token() string           { return d.path("token") }
func (d Dir) StopFile() string        { return d.path("stop") }
func (d Dir) SettingsFile() string    { return d.path("settings.json") }
func (d Dir) LeaderLock() string      { return d.path("leader.lock") }
func (d Dir) SpawnLock() string       { return d.path("spawn.lock") }
func (d Dir) Bin() string {
	if runtime.GOOS == "windows" {
		return d.path("bin", "llmantivirus.exe")
	}
	return d.path("bin", "llmantivirus")
}

func (d Dir) home() string { return filepath.Dir(string(d)) }

// StopConfirmFile holds the leader's signed confirmation of a stop.
func (d Dir) StopConfirmFile() string { return d.path("stop.ok") }

// LoadSettings reads the shared settings. If their signature doesn't
// match, it returns ErrSettingsTampered with safe settings instead: full
// protection, the default config, at least three guardians.
func (d Dir) LoadSettings() (Settings, error) {
	var s Settings
	b, err := os.ReadFile(d.SettingsFile())
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, err
	}
	if _, err := secret.Key(d.home()); err == nil && !secret.Check(d.home(), "guard-settings", s.MAC, func() string {
		c := s
		c.MAC = ""
		b, _ := json.Marshal(c)
		return string(b)
	}()) {
		return Settings{Home: d.home(), Guardians: max(3, min(s.Guardians, 8)), Started: s.Started}, ErrSettingsTampered
	}
	return s, nil
}

// stopPending reports a stop request carrying the right token (not yet
// confirmed), and the token.
func (d Dir) stopPending() (string, bool) {
	tok, err := os.ReadFile(d.Token())
	if err != nil {
		return "", false
	}
	stop, err := os.ReadFile(d.StopFile())
	t := strings.TrimSpace(string(tok))
	return t, err == nil && t != "" && strings.TrimSpace(string(stop)) == t
}

// StopRequested reports a stop that was confirmed: the leader asked the
// person at the computer and signed the confirmation with llmantivirus's
// secret key, which other programs can't read. (Where there is no key, a
// request with the right token is enough, as before.)
func (d Dir) StopRequested() bool {
	tok, ok := d.stopPending()
	if !ok {
		return false
	}
	if _, err := secret.Key(d.home()); err != nil {
		// No key here: the token is enough. But while the keychain is still
		// asking whether llmantivirus may use its key, wait for the answer.
		return !errors.Is(err, secret.ErrWaiting)
	}
	b, _ := os.ReadFile(d.StopConfirmFile())
	return secret.Check(d.home(), "guard-stop", strings.TrimSpace(string(b)), tok)
}

// confirmStop asks the person at the computer whether the guardians should
// stop. A request written by root (sudo, which already asked) needs no
// second prompt.
func confirmStop(d Dir) (bool, string) {
	if ownedByRoot(d.StopFile()) {
		return true, "requested as root"
	}
	err := presence.Confirm("stop the under-attack guardians and end their protection")
	switch {
	case err == nil:
		return true, "confirmed with " + presence.Method()
	case errors.Is(err, presence.ErrUnavailable):
		return true, "there's no way to ask in person here, so the stop token was accepted"
	}
	return false, err.Error()
}

// handleStop runs on the leader: a pending request is confirmed in person
// (in the background, so heartbeats continue) or refused.
func handleStop(a *app.App, d Dir, prompting *atomic.Bool, refusedUntil *atomic.Int64) {
	tok, pending := d.stopPending()
	if !pending || d.StopRequested() || prompting.Load() {
		return
	}
	if _, err := secret.Key(d.home()); errors.Is(err, secret.ErrWaiting) {
		return // the confirmation can't be signed until the keychain answers
	}
	if time.Now().Unix() < refusedUntil.Load() {
		_ = os.Remove(d.StopFile())
		return
	}
	prompting.Store(true)
	a.Alerter.Info("info", "A request to stop the guardians arrived: asking you to confirm (%s)", presence.Method())
	go func() {
		defer prompting.Store(false)
		ok, how := confirmStop(d)
		if ok {
			mac := secret.MAC(d.home(), "guard-stop", tok)
			if err := os.WriteFile(d.StopConfirmFile(), []byte(mac), 0o600); err == nil {
				a.Alerter.Info("action", "Stop confirmed (%s): the guardians are shutting down", how)
				return
			}
		}
		_ = os.Remove(d.StopFile())
		refusedUntil.Store(time.Now().Add(30 * time.Second).Unix())
		a.Alerter.Info("error", "STOP REFUSED: a request to stop the guardians wasn't confirmed in person (%s), so they keep running. If you didn't ask, something tried to switch off llmantivirus.", how)
	}()
}

// Live returns the heartbeats of running guardians.
func (d Dir) Live() []Heartbeat {
	live, _ := d.Scan()
	return live
}

// Scan splits the fresh heartbeats into real guardians (llmantivirus's own
// code running as `guard --member`) and impostors.
func (d Dir) Scan() (live, impostors []Heartbeat) {
	ents, _ := os.ReadDir(d.Members())
	var out []Heartbeat
	for _, e := range ents {
		var h Heartbeat
		b, err := os.ReadFile(filepath.Join(d.Members(), e.Name()))
		if err != nil || json.Unmarshal(b, &h) != nil {
			continue
		}
		if sysutil.Alive(h.PID) && time.Now().Unix()-h.TS < 15 {
			if ok, _ := selfid.VerifyRole(int32(h.PID), "guard", "--member"); ok {
				out = append(out, h)
			} else {
				impostors = append(impostors, h)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started < out[j].Started })
	return out, impostors
}

func randToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Prepare sets the guard folder up for a new session: settings, a fresh
// token, a protected copy of this binary.
func Prepare(cfg *config.Config, s Settings) (Dir, error) {
	d := Dir(cfg.GuardDir())
	if err := os.MkdirAll(d.Members(), 0o700); err != nil {
		return d, err
	}
	_ = os.Remove(d.StopFile())
	_ = os.Remove(d.StopConfirmFile())
	if len(d.Live()) == 0 {
		if err := os.WriteFile(d.Token(), []byte(randToken()), 0o600); err != nil {
			return d, err
		}
	}
	s.Started = time.Now().Unix()
	s.SealHome = seal.Dir()
	s.MAC = s.sign(d.home())
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := os.WriteFile(d.SettingsFile(), b, 0o600); err != nil {
		return d, err
	}
	return d, installBinary(d)
}

// installBinary copies the running executable into the guard folder and
// locks it, so deleting the installed binary doesn't stop the guardians.
func installBinary(d Dir) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	dst := d.Bin()
	if same(self, dst) {
		return nil
	}
	_ = os.MkdirAll(filepath.Dir(dst), 0o700)
	unlockFile(dst)
	src, err := os.Open(self)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, src); err != nil {
		out.Close()
		return err
	}
	out.Close()
	if err := os.Rename(tmp, dst); err != nil {
		// A running guardian on Windows keeps its exe open; keep the old copy.
		_ = os.Remove(tmp)
		if _, statErr := os.Stat(dst); statErr == nil {
			return nil
		}
		return err
	}
	_ = os.Chmod(dst, 0o555)
	lockFile(dst)
	return nil
}

func same(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

// Tampered lists protected copies that were found replaced (and restored).
var Tampered []string

// Spawn starts one detached guardian.
func Spawn(d Dir) (int, error) {
	if !selfid.FileIsUs(d.Bin()) {
		// Someone replaced the protected copy: put ours back before
		// starting anything from it.
		if err := installBinary(d); err != nil || !selfid.FileIsUs(d.Bin()) {
			return 0, fmt.Errorf("the protected copy %s isn't llmantivirus's code and couldn't be replaced: %v", d.Bin(), err)
		}
		Tampered = append(Tampered, d.Bin())
	}
	cmd := exec.Command(d.Bin(), "guard", "--member", "--home", filepath.Dir(string(d)))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	sysutil.Detach(cmd)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	// A placeholder heartbeat so nobody else spawns for this slot meanwhile.
	writeHeartbeat(d, Heartbeat{PID: pid, Started: time.Now().Unix(), TS: time.Now().Unix()})
	return pid, nil
}

func writeHeartbeat(d Dir, h Heartbeat) {
	b, _ := json.Marshal(h)
	p := filepath.Join(d.Members(), strconv.Itoa(h.PID)+".json")
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, p)
	}
}

// Ensure tops the group up to the configured size (used by the resurrector
// and at start-up). It returns the PIDs it started.
func Ensure(d Dir, s Settings) ([]int, error) {
	if d.StopRequested() {
		return nil, nil
	}
	f, err := os.OpenFile(d.SpawnLock(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if !sysutil.TryLock(f) {
		return nil, nil // someone else is spawning
	}
	defer sysutil.Unlock(f)
	var started []int
	for n := len(d.Live()); n < s.Guardians; n++ {
		pid, err := Spawn(d)
		if err != nil {
			return started, err
		}
		started = append(started, pid)
	}
	return started, nil
}

// Member is the guardian process main loop.
func Member(home string) error {
	d := Dir(filepath.Join(home, "guard"))
	// Heartbeats go stale after 15s, so never wait long for the keychain.
	secret.Wait = 2 * time.Second
	s, err := d.LoadSettings()
	tampered := errors.Is(err, ErrSettingsTampered)
	if err != nil && !tampered {
		return fmt.Errorf("no under-attack session in %s: %w", home, err)
	}
	signal.Ignore(sysutil.IgnoreTermination()...)
	if s.SealHome != "" {
		seal.Home = s.SealHome
	}
	cfg, err := config.LoadFile(s.Config)
	if err != nil {
		return err
	}
	cfg, sealed := seal.Apply(cfg)
	// The starter's overrides, from the signed settings (this process's own
	// environment was cleared at start-up).
	for k, v := range s.Env {
		if slices.Contains(config.EnvVars, k) {
			_ = os.Setenv(k, v)
		}
	}
	cfg.ApplyEnv()
	if err := cfg.Validate(); err != nil {
		return err
	}
	cfg.Home = s.Home
	cfg.Guardians = s.Guardians
	cfg.DryRun = cfg.DryRun || s.DryRun
	if s.NoLLM {
		cfg.UseLLM = false
	}
	if s.NoRevive {
		cfg.Resurrector = false
	}
	cfg.ApplyUnderAttack()
	a, err := app.Build(cfg, false)
	if err != nil {
		return err
	}
	a.Alerter.Quiet = true // only the leader notifies
	if tampered {
		a.Alerter.Info("error", "ATTACK: the guardians' settings file was changed outside llmantivirus; ignoring it and running with full protection")
	}
	if n := sealed.Note(cfg.Path); n != "" {
		a.Alerter.Info("error", "%s", n)
	}
	var prompting atomic.Bool
	var refusedUntil atomic.Int64
	me := Heartbeat{PID: os.Getpid(), Started: time.Now().Unix()}
	defer os.Remove(filepath.Join(d.Members(), strconv.Itoa(me.PID)+".json"))
	lock, err := os.OpenFile(d.LeaderLock(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	var stopLeader func()
	gone := map[int]bool{}
	spawns := []time.Time{}
	a.Alerter.Info("info", "Guardian pid %d started", me.PID)
	for tick := 0; ; tick++ {
		if d.StopRequested() {
			if stopLeader != nil {
				stopLeader()
				_ = removeResurrector()
				a.Alerter.Info("info", "Stop requested: guardians are shutting down (leader pid %d)", me.PID)
			}
			return nil
		}
		if stopLeader == nil && sysutil.TryLock(lock) {
			me.Leader = true
			stopLeader, me.URL = lead(a, d)
			a.Alerter.Quiet = false
			a.Alerter.Info("action", "Guardian pid %d is now the leader: monitoring with the under-attack policy%s", me.PID, urlNote(me.URL))
		}
		if me.Leader {
			handleStop(a, d, &prompting, &refusedUntil)
		}
		me.TS = time.Now().Unix()
		writeHeartbeat(d, me)
		if tick%2 == 0 {
			spawns = watchPeers(a, d, s, me, gone, spawns)
		}
		if me.Leader && tick%10 == 0 && a.Cfg.Notify {
			trayctl.Ensure(a.Cfg) // the alert icon comes back if something kills it
		}
		time.Sleep(time.Second)
	}
}

func urlNote(u string) string {
	if u == "" {
		return ""
	}
	return "; dashboard at " + u
}

// lead starts the monitor and dashboard; it returns a stop function.
func lead(a *app.App, d Dir) (func(), string) {
	ctx, cancel := context.WithCancel(context.Background())
	m := monitor.New(a)
	go m.Run(ctx)
	url := ""
	if a.Cfg.Dashboard {
		db := dashboard.New(a, a.Cfg.DashboardPort)
		db.Monitor = func() any { return m.Snapshot() }
		db.Guardians = func() int { return len(d.Live()) }
		if err := db.Start(); err == nil {
			a.Alerter.DashboardURL = db.BaseURL() // the keyed link stays out of files
			url = db.BaseURL()
			go func() { <-ctx.Done(); db.Stop() }()
		}
	}
	if a.Cfg.Resurrector {
		if err := installResurrector(d); err != nil {
			a.Alerter.Info("warning", "Couldn't install the resurrector (guardians won't be revived if all are killed at once): %v", err)
		}
	}
	return cancel, url
}

// watchPeers notices guardians that vanished and replaces them.
func watchPeers(a *app.App, d Dir, s Settings, me Heartbeat, gone map[int]bool, spawns []time.Time) []time.Time {
	ents, _ := os.ReadDir(d.Members())
	for _, e := range ents {
		pid, err := strconv.Atoi(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil || pid == me.PID || gone[pid] {
			continue
		}
		var h Heartbeat
		b, _ := os.ReadFile(filepath.Join(d.Members(), e.Name()))
		_ = json.Unmarshal(b, &h)
		if sysutil.Alive(pid) && time.Now().Unix()-h.TS < 15 {
			continue
		}
		gone[pid] = true
		if os.Remove(filepath.Join(d.Members(), e.Name())) == nil && !d.StopRequested() {
			role := "guardian"
			if h.Leader {
				role = "leader guardian"
			}
			a.Alerter.Info("error", "ATTACK: %s pid %d was killed without a stop request; replacing it", role, pid)
		}
	}
	live := len(d.Live())
	if live >= s.Guardians || d.StopRequested() {
		return spawns
	}
	cut := time.Now().Add(-time.Minute)
	var recent []time.Time
	for _, t := range spawns {
		if t.After(cut) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= 12 {
		if len(recent) == 12 {
			a.Alerter.Info("error", "Guardians are being killed faster than they can be replaced; slowing down respawns")
		}
		return recent
	}
	pids, err := Ensure(d, s)
	if err != nil {
		a.Alerter.Info("error", "Couldn't start a replacement guardian: %v", err)
	}
	for _, p := range Tampered {
		a.Alerter.Info("error", "ATTACK: the guardians' protected copy %s was replaced with other code; put llmantivirus back", p)
	}
	Tampered = nil
	for _, p := range pids {
		a.Alerter.Info("action", "Started replacement guardian pid %d (%d/%d running)", p, live+1, s.Guardians)
		live++
		recent = append(recent, time.Now())
	}
	return recent
}

// Stop asks every guardian to exit and removes the resurrector.
func Stop(cfg *config.Config, wait time.Duration) (int, error) {
	d := Dir(cfg.GuardDir())
	tok, err := os.ReadFile(d.Token())
	if err != nil {
		return 0, fmt.Errorf("no under-attack session found in %s", cfg.GuardDir())
	}
	if err := os.WriteFile(d.StopFile(), tok, 0o600); err != nil {
		return 0, err
	}
	n := len(d.Live())
	end := time.Now().Add(wait)
	for time.Now().Before(end) && len(d.Live()) > 0 {
		time.Sleep(200 * time.Millisecond)
	}
	if left := d.Live(); len(left) > 0 {
		if _, pending := d.stopPending(); !pending {
			return n, fmt.Errorf("the stop wasn't confirmed, so the %d guardian(s) keep running", len(left))
		}
		return n, fmt.Errorf("%d guardian(s) didn't stop: %v", len(left), left)
	}
	unlockFile(d.Bin())
	return n, nil
}
