// Package testutil builds a throwaway llmantivirus for tests.
package testutil

import (
	"context"
	"github.com/CarterCole/llmantivirus/internal/presence"
	"github.com/CarterCole/llmantivirus/internal/secret"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/CarterCole/llmantivirus/internal/analyst"
	"github.com/CarterCole/llmantivirus/internal/app"
	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/engine"
)

// Fake is an analyst backend that returns a canned answer.
type Fake struct {
	Answer string
	Calls  int
}

func (f *Fake) Judge(context.Context, string, string) (string, string, [2]int64, error) {
	f.Calls++
	return f.Answer, "fake-model", [2]int64{100, 50}, nil
}

func (f *Fake) Name() string { return "fake model" }

// App builds an app in a temporary home with notifications off. With a
// non-nil backend the analyst uses it.
func App(t *testing.T, b analyst.Backend, tweak func(*config.Config)) *app.App {
	t.Helper()
	cfg := config.Default()
	cfg.Home = t.TempDir()
	cfg.UseLLM = false
	cfg.Notify = false
	cfg.ModalAlerts = false
	cfg.Dashboard = false
	if tweak != nil {
		tweak(cfg)
	}
	a, err := app.Build(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	a.Alerter.Quiet = true
	if b != nil {
		a.Analyst = analyst.NewWithBackend(cfg, b)
		a.Engine = engine.New(cfg, a.Store, a.Analyst, a.Responder, a.Alerter, a.Firewall)
	}
	return a
}

// Main runs a test package; a copy of the test binary started by Victim
// just sleeps instead.
func init() {
	// Tests never touch the login keychain or show a Touch ID prompt.
	secret.ForceFile = true
	presence.Override = func(string) error { return nil }
}

func Main(m *testing.M) {
	if os.Getenv("LLMAV_TEST_SLEEPER") == "1" {
		time.Sleep(2 * time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Victim starts a harmless long-running process from a temporary folder: a
// copy of the test binary that only sleeps (the package's TestMain must call
// Main). System binaries are protected, and macOS kills copies of them.
func Victim(t *testing.T) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	name := "evil-sleeper"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	exe := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(exe, src, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), "LLMAV_TEST_SLEEPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	time.Sleep(300 * time.Millisecond)
	if cmd.ProcessState != nil {
		t.Fatal("victim exited at once")
	}
	return cmd
}
