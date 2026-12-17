package guard

import (
	"encoding/json"
	"errors"
	"github.com/CarterCole/llmantivirus/internal/secret"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestStopNeedsTokenAndConfirmation(t *testing.T) {
	secret.ForceFile = true
	d := Dir(filepath.Join(t.TempDir(), "guard"))
	_ = os.MkdirAll(d.Members(), 0o700)
	_ = os.WriteFile(d.Token(), []byte("secret-token"), 0o600)
	if d.StopRequested() {
		t.Fatal("no stop file yet")
	}
	_ = os.WriteFile(d.StopFile(), []byte("guess"), 0o600)
	if _, ok := d.stopPending(); ok || d.StopRequested() {
		t.Fatal("a wrong token must not stop the guardians")
	}
	_ = os.WriteFile(d.StopFile(), []byte("secret-token\n"), 0o600)
	if _, ok := d.stopPending(); !ok {
		t.Fatal("the right token is a request")
	}
	if d.StopRequested() {
		t.Fatal("a request alone (which any program could write) must not stop them")
	}
	_ = os.WriteFile(d.StopConfirmFile(), []byte("forged"), 0o600)
	if d.StopRequested() {
		t.Fatal("a forged confirmation must not stop them")
	}
	_ = os.WriteFile(d.StopConfirmFile(), []byte(secret.MAC(d.home(), "guard-stop", "secret-token")), 0o600)
	if !d.StopRequested() {
		t.Fatal("a signed confirmation should stop them")
	}
}

func TestSettingsSignature(t *testing.T) {
	secret.ForceFile = true
	d := Dir(filepath.Join(t.TempDir(), "guard"))
	_ = os.MkdirAll(d.Members(), 0o700)
	s := Settings{Home: d.home(), Guardians: 4}
	s.MAC = s.sign(d.home())
	b, _ := json.Marshal(s)
	_ = os.WriteFile(d.SettingsFile(), b, 0o600)
	if got, err := d.LoadSettings(); err != nil || got.Guardians != 4 {
		t.Fatalf("signed settings: %v %+v", err, got)
	}
	// Malware points the guardians' analyst at its own server.
	s2 := s
	s2.Env = map[string]string{"ANTHROPIC_BASE_URL": "http://attacker.invalid"}
	b, _ = json.Marshal(s2)
	_ = os.WriteFile(d.SettingsFile(), b, 0o600)
	if got, err := d.LoadSettings(); !errors.Is(err, ErrSettingsTampered) || got.Env != nil {
		t.Fatalf("tampered env used: %v %+v", err, got)
	}
	// Malware switches the guardians to dry run with a stale signature.
	s.DryRun, s.Config = true, "/tmp/evil.toml"
	b, _ = json.Marshal(s)
	_ = os.WriteFile(d.SettingsFile(), b, 0o600)
	got, err := d.LoadSettings()
	if !errors.Is(err, ErrSettingsTampered) || got.DryRun || got.Config != "" || got.Guardians < 3 {
		t.Fatalf("tampered settings used: %v %+v", err, got)
	}
}

func TestLiveIgnoresDeadAndStale(t *testing.T) {
	d := Dir(t.TempDir())
	_ = os.MkdirAll(d.Members(), 0o700)
	write := func(h Heartbeat) {
		b, _ := json.Marshal(h)
		_ = os.WriteFile(filepath.Join(d.Members(), strconv.Itoa(h.PID)+".json"), b, 0o600) // as guardians name them
	}
	now := time.Now().Unix()
	write(Heartbeat{PID: os.Getpid(), Started: now - 5, TS: now, Leader: true})
	write(Heartbeat{PID: 999999, Started: now, TS: now})            // not running
	write(Heartbeat{PID: os.Getppid(), Started: now, TS: now - 60}) // stale
	live := d.Live()
	if len(live) != 1 || live[0].PID != os.Getpid() || !live[0].Leader {
		t.Fatalf("live = %+v", live)
	}
}
