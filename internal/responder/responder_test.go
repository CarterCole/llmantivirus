package responder_test

import (
	"os"
	"testing"
	"time"

	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/testutil"
	"github.com/shirou/gopsutil/v4/process"
)

func TestMain(m *testing.M) { testutil.Main(m) }

func incidentFor(arts ...model.Artifact) *model.Incident {
	return &model.Incident{ID: "INC-test", Finding: model.Finding{Kind: model.KindProcess, Artifacts: arts},
		Verdict: model.Verdict{ThreatName: "Test"}}
}

func TestKillsAProcess(t *testing.T) {
	a := testutil.App(t, nil, nil)
	v := testutil.Victim(t)
	inc := incidentFor(model.Artifact{ID: "A1", Kind: model.KindProcess, PID: int32(v.Process.Pid), Label: "evil-sleeper"})
	res := a.Responder.Execute(inc, []model.ProposedAction{{Action: model.ActKillProcess, Target: "A1"}}, false)
	if len(res) != 1 || res[0].Status != "done" {
		t.Fatalf("%+v", res)
	}
	done := make(chan struct{})
	go func() { _ = v.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("process still running")
	}
}

func TestNeverKillsItself(t *testing.T) {
	a := testutil.App(t, nil, nil)
	inc := incidentFor(
		model.Artifact{ID: "A1", Kind: model.KindProcess, PID: int32(os.Getpid()), Label: "me"},
		model.Artifact{ID: "A2", Kind: model.KindProcess, PID: int32(os.Getppid()), Label: "my parent"},
		model.Artifact{ID: "A3", Kind: model.KindProcess, PID: 1, Label: "init"},
	)
	res := a.Responder.Execute(inc, []model.ProposedAction{{Action: model.ActKillProcess, Target: "A1"},
		{Action: model.ActKillProcess, Target: "A2"}, {Action: model.ActKillProcess, Target: "A3"}}, false)
	for _, r := range res {
		if r.Status == "done" {
			t.Errorf("killed a protected process: %+v", r)
		}
	}
	if ok, _ := process.PidExists(int32(os.Getppid())); !ok {
		t.Fatal("parent is gone")
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	a := testutil.App(t, nil, nil)
	a.Cfg.DryRun = true
	v := testutil.Victim(t)
	inc := incidentFor(model.Artifact{ID: "A1", Kind: model.KindProcess, PID: int32(v.Process.Pid), Label: "evil-sleeper"})
	res := a.Responder.Execute(inc, []model.ProposedAction{{Action: model.ActKillProcess, Target: "A1"}}, false)
	if res[0].Status != "dry_run" {
		t.Fatalf("%+v", res)
	}
	if ok, _ := process.PidExists(int32(v.Process.Pid)); !ok {
		t.Fatal("dry run killed the process")
	}
}

func TestRefusesSystemAndHomeFolders(t *testing.T) {
	a := testutil.App(t, nil, nil)
	home, _ := os.UserHomeDir()
	for _, p := range []string{"/bin/ls", home, a.Cfg.Home + "/config.toml"} {
		inc := incidentFor(model.Artifact{ID: "A1", Kind: model.KindFile, Path: p})
		res := a.Responder.Execute(inc, []model.ProposedAction{{Action: model.ActQuarantineFile, Target: "A1"}}, false)
		if res[0].Status == "done" {
			t.Fatalf("quarantined protected path %s", p)
		}
	}
}
