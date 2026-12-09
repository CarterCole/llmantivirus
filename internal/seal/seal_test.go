package seal

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/secret"
)

func TestSeal(t *testing.T) {
	secret.ForceFile = true
	t.Setenv("LLMANTIVIRUS_HOME", t.TempDir())
	path := filepath.Join(t.TempDir(), "config.toml")
	write := func(s string) { _ = os.WriteFile(path, []byte(s), 0o600) }
	write("mode = \"auto\"\n")
	cfg, _ := config.Load(path)
	if _, res := Apply(cfg); !res.Sealed {
		t.Fatal("first use should seal")
	}
	// A comment doesn't matter.
	write("# hello\nmode = \"auto\"\n")
	cfg, _ = config.Load(path)
	if _, res := Apply(cfg); len(res.Changed) != 0 || res.Tampered {
		t.Fatalf("comment counted as a change: %+v", res)
	}
	// Malware allowlists itself and turns on dry run: ignored until approved.
	write("mode = \"auto\"\ndry_run = true\nallow_paths = [\"/tmp/evil\"]\n")
	cfg, _ = config.Load(path)
	got, res := Apply(cfg)
	if !reflect.DeepEqual(res.Changed, []string{"allow_paths", "dry_run"}) || got.DryRun || len(got.AllowPaths) != 0 {
		t.Fatalf("changes applied without approval: %+v dry=%v allow=%v", res, got.DryRun, got.AllowPaths)
	}
	if res.Note(path) == "" {
		t.Error("no note")
	}
	// Approve: now they count.
	if err := Approve(path); err != nil {
		t.Fatal(err)
	}
	got, res = Apply(cfg)
	if len(res.Changed) != 0 || !got.DryRun {
		t.Fatalf("approved settings not used: %+v", res)
	}
	// Forging the seal is detected.
	b, _ := os.ReadFile(file(path))
	_ = os.WriteFile(file(path), append(b[:len(b)-10], []byte("xxxxxxxxx}")...), 0o600)
	got, res = Apply(cfg)
	if !res.Tampered {
		t.Error("forged seal not detected")
	}
	if got.DryRun || len(got.AllowPaths) != 0 {
		t.Error("a broken seal must not let the current file through: defaults expected")
	}
}
