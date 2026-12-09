package detect_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/CarterCole/llmantivirus/internal/collect"
	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/testutil"
)

func TestMain(m *testing.M) { testutil.Main(m) }

// run copies this test binary to rel under dir and starts it as a sleeper.
func run(t *testing.T, dir, rel string) int32 {
	self, _ := os.Executable()
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, rel)
	_ = os.MkdirAll(filepath.Dir(exe), 0o755)
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), "LLMAV_TEST_SLEEPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	time.Sleep(400 * time.Millisecond)
	return int32(cmd.Process.Pid)
}

func TestFakeVendorApp(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS bundles")
	}
	a := testutil.App(t, nil, nil)
	pid := run(t, t.TempDir(), "Slack.app/Contents/MacOS/Slack")
	pr, ok := collect.Get(pid)
	if !ok {
		t.Fatal("no process")
	}
	f := a.Detector.CheckProcess(pr, nil, false)
	if f == nil {
		t.Fatal("an ad-hoc signed program posing as Slack wasn't flagged")
	}
	found := false
	for _, h := range f.Hits {
		if h.Rule == "proc.fake_vendor" {
			found = true
			t.Log(h.Detail)
		}
	}
	if !found {
		t.Errorf("no proc.fake_vendor hit: %+v", f.Hits)
	}
}

func TestStrangerInOurFolder(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("needs the go tool to build a stranger")
	}
	var home string
	a := testutil.App(t, nil, func(c *config.Config) { home = c.Home })
	ids := func(pid int32) map[string]bool {
		pr, ok := collect.Get(pid)
		if !ok {
			t.Fatal("no process")
		}
		m := map[string]bool{}
		if f := a.Detector.CheckProcess(pr, nil, true); f != nil {
			for _, h := range f.Hits {
				m[h.Rule] = true
			}
		}
		return m
	}
	// Our own code in our folder is the guardians' protected copy: fine.
	own := filepath.Join("guard", "bin", "llmantivirus")
	if runtime.GOOS == "windows" {
		own += ".exe"
	}
	if ids(run(t, home, own))["self.impostor"] {
		t.Error("our own protected copy flagged as an impostor")
	}
	// Different code dropped into our folder is hiding behind us.
	src := t.TempDir()
	_ = os.WriteFile(filepath.Join(src, "main.go"), []byte("package main\nimport \"time\"\nfunc main() { time.Sleep(time.Minute) }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(src, "go.mod"), []byte("module stranger\n"), 0o644)
	exe := filepath.Join(home, "guard", "bin", "helper")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	build := exec.Command(gobin, "build", "-o", exe, ".")
	build.Dir = src
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("couldn't build: %v %s", err, out)
	}
	cmd := exec.Command(exe)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	time.Sleep(300 * time.Millisecond)
	if !ids(int32(cmd.Process.Pid))["self.impostor"] {
		t.Error("a stranger running from our folder wasn't flagged")
	}
}
