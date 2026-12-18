package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/rules"
	_ "github.com/CarterCole/llmantivirus/internal/testutil" // keys in files, never the login keychain
)

func TestScanExit(t *testing.T) {
	inc := func(verdict, status string) *model.Incident {
		return &model.Incident{Status: status, Verdict: model.Verdict{Verdict: verdict}}
	}
	for _, tc := range []struct {
		name string
		incs []*model.Incident
		want int
	}{
		{"clean", nil, 0},
		{"suspicious", []*model.Incident{inc("suspicious", model.StatusNeedsApproval)}, 1},
		{"malicious", []*model.Incident{inc("malicious", model.StatusMitigated)}, 2},
		{"malicious after suspicious", []*model.Incident{inc("suspicious", model.StatusOpen), inc("malicious", model.StatusMitigated)}, 2},
		{"suspicious after malicious", []*model.Incident{inc("malicious", model.StatusMitigated), inc("suspicious", model.StatusOpen)}, 2},
		{"dry run still counts", []*model.Incident{inc("malicious", model.StatusDryRun)}, 2},
		{"unknown verdict is suspicious", []*model.Incident{inc("unsure", model.StatusOpen)}, 1},
		{"benign", []*model.Incident{inc("benign", model.StatusOpen)}, 0},
	} {
		if got := scanExit(tc.incs); got != tc.want {
			t.Errorf("%s: scanExit = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// scanCmd runs cmdScan with stdout and stderr captured.
func scanCmd(t *testing.T, args ...string) (err error, stdout string) {
	t.Helper()
	dir := t.TempDir()
	out, _ := os.Create(filepath.Join(dir, "stdout"))
	errf, _ := os.Create(filepath.Join(dir, "stderr"))
	defer out.Close() // Windows can't delete the temp dir while these are open
	defer errf.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = out, errf
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	err = cmdScan(args)
	b, _ := os.ReadFile(out.Name())
	return err, string(b)
}

func exitCode(err error) int {
	var st exitStatus
	switch {
	case err == nil:
		return 0
	case errors.As(err, &st):
		return int(st)
	}
	return 1 // main's error path
}

// TestScanExitCodes runs whole scans of one folder, with every other check
// off, in a throwaway home.
func TestScanExitCodes(t *testing.T) {
	t.Setenv("LLMANTIVIRUS_HOME", t.TempDir())
	cfg := filepath.Join(t.TempDir(), "config.toml")
	settings := strings.Join([]string{
		"scan_processes = false", "scan_persistence = false", "scan_network = false",
		"scan_rootkit = false", "scan_logins = false", "watch_volumes = false", "watch_paths = []",
		"use_llm = false", "notify = false", "modal_alerts = false", "dashboard = false",
	}, "\n")
	if err := os.WriteFile(cfg, []byte(settings+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := []string{"--config", cfg, "--dry-run", "--no-llm", dir}

	for _, extra := range [][]string{nil, {"--json"}} {
		if err, out := scanCmd(t, append(base, extra...)...); exitCode(err) != 0 {
			t.Fatalf("clean folder %v: exit %d (%v)\n%s", extra, exitCode(err), err, out)
		}
	}

	eicar := filepath.Join(dir, "llmantivirus-eicar-test.com")
	if err := os.WriteFile(eicar, rules.EICAR, 0o644); err != nil {
		t.Fatal(err)
	}
	err, out := scanCmd(t, base...)
	if exitCode(err) != 2 {
		t.Fatalf("EICAR: exit %d (%v), want 2\n%s", exitCode(err), err, out)
	}
	err, out = scanCmd(t, append(base, "--json")...)
	if exitCode(err) != 2 {
		t.Fatalf("EICAR --json: exit %d (%v), want 2\n%s", exitCode(err), err, out)
	}
	var rep struct{ Incidents []model.Incident }
	if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil || len(rep.Incidents) == 0 {
		t.Fatalf("--json output has no incidents (%v):\n%s", jerr, out)
	}
	if _, err := os.Stat(eicar); err != nil {
		t.Fatalf("a dry run removed the test file: %v", err)
	}

	// A bad flag fails as an error (1), not as exit 2 ("threat found").
	if err, _ := scanCmd(t, "--no-such-flag"); exitCode(err) != 1 {
		t.Errorf("bad flag: exit %d (%v), want 1", exitCode(err), err)
	}
	if err, _ := scanCmd(t, "-h"); exitCode(err) != 0 {
		t.Errorf("-h: exit %d (%v), want 0", exitCode(err), err)
	}
}
