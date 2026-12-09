package impostor_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/impostor"
	"github.com/CarterCole/llmantivirus/internal/testutil"
	"github.com/CarterCole/llmantivirus/internal/trayctl"
)

func TestMain(m *testing.M) { testutil.Main(m) }

func start(t *testing.T, name string, args ...string) int {
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	time.Sleep(300 * time.Millisecond)
	return cmd.Process.Pid
}

func TestFindsImpostors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sleep and sh")
	}
	home := t.TempDir()
	cfg := &config.Config{Home: home}
	_ = os.MkdirAll(filepath.Join(cfg.GuardDir(), "members"), 0o700)

	// Nothing recorded: nothing found.
	if got := impostor.Find(cfg); len(got) != 0 {
		t.Fatalf("clean home: %+v", got)
	}
	stranger := start(t, "sleep", "30")
	// A fake tray record (would silence alerts).
	b, _ := json.Marshal(trayctl.Info{PID: stranger})
	_ = os.WriteFile(trayctl.Path(home), b, 0o600)
	// Our own code, but not running as the tray, doesn't count either.
	twin := testutil.Victim(t)
	// A fake guardian heartbeat.
	hb, _ := json.Marshal(map[string]any{"pid": twin.Process.Pid, "ts": time.Now().Unix()})
	_ = os.WriteFile(filepath.Join(cfg.GuardDir(), "members", fmt.Sprint(twin.Process.Pid)+".json"), hb, 0o600)
	// A stranger holding the leader lock.
	lock := filepath.Join(cfg.GuardDir(), "leader.lock")
	_ = os.WriteFile(lock, nil, 0o600)
	holder := start(t, "/bin/sh", "-c", "exec 3<\"$0\"; exec sleep 30", lock)

	got := impostor.Find(cfg)
	want := map[int]string{stranger: "alert tray", twin.Process.Pid: "guardian", holder: "lock file"}
	for pid, what := range want {
		found := false
		for _, c := range got {
			if int(c.PID) == pid && strings.Contains(c.What, what) {
				found = true
			}
		}
		if !found {
			t.Errorf("missed pid %d (%s) in %+v", pid, what, got)
		}
	}
	if trayctl.Running(home) {
		t.Error("a fake tray record must not count as a running tray")
	}
}

func TestStaleRecordIsNotBlamed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sleep")
	}
	home := t.TempDir()
	cfg := &config.Config{Home: home}
	// A tray record left behind long ago, whose PID now belongs to an
	// unrelated program that started later.
	innocent := start(t, "sleep", "30")
	b, _ := json.Marshal(trayctl.Info{PID: innocent})
	_ = os.WriteFile(trayctl.Path(home), b, 0o600)
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(trayctl.Path(home), old, old)
	if got := impostor.Find(cfg); len(got) != 0 {
		t.Fatalf("a stale record blamed pid %d: %+v", innocent, got)
	}
	if _, err := os.Stat(trayctl.Path(home)); !os.IsNotExist(err) {
		t.Error("the stale record should be cleaned up")
	}
}
