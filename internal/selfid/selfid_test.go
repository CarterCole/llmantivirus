package selfid_test

import (
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/CarterCole/llmantivirus/internal/selfid"
	"github.com/CarterCole/llmantivirus/internal/testutil"
)

func TestMain(m *testing.M) { testutil.Main(m) }

func TestCopyOfUsVerifies(t *testing.T) {
	me := selfid.Self()
	if me.SHA256 == "" && me.CDHash == "" {
		t.Fatalf("no identity for ourselves: %+v", me)
	}
	// A copy of this binary under another name and path is still us.
	twin := testutil.Victim(t)
	if ok, why := selfid.Verify(int32(twin.Process.Pid)); !ok {
		t.Errorf("a copy of our own code should verify: %s", why)
	}
	exe, _ := os.Executable()
	if !selfid.FileIsUs(exe) || !selfid.FileIsUs(twin.Path) {
		t.Error("our own file should match")
	}
}

func TestOtherProgramIsNotUs(t *testing.T) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("ping", "-n", "30", "127.0.0.1")
	} else {
		cmd = exec.Command("sleep", "30")
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	time.Sleep(200 * time.Millisecond)
	ok, why := selfid.Verify(int32(cmd.Process.Pid))
	if ok || why == "" {
		t.Errorf("another program verified as us (%q)", why)
	}
	if selfid.FileIsUs(cmd.Path) {
		t.Errorf("%s matched our file", cmd.Path)
	}
	if ok, _ := selfid.Verify(999999); ok {
		t.Error("a missing pid verified")
	}
}

func TestMatch(t *testing.T) {
	me := selfid.Identity{CDHash: "aa", SHA256: "11", TeamID: "TEAM123", Ident: "com.cartertech.llmantivirus", Signed: "developer"}
	cases := []struct {
		peer selfid.Identity
		ok   bool
	}{
		{selfid.Identity{CDHash: "aa"}, true},
		{selfid.Identity{CDHash: "bb", TeamID: "TEAM123", Ident: "com.cartertech.llmantivirus", Signed: "developer"}, true}, // a signed upgrade
		{selfid.Identity{CDHash: "bb", TeamID: "TEAM123", Ident: "com.cartertech.llmantivirus", Signed: "invalid"}, false},
		{selfid.Identity{CDHash: "bb", TeamID: "EVIL999", Ident: "com.cartertech.llmantivirus", Signed: "developer"}, false},
		{selfid.Identity{CDHash: "bb", SHA256: "11"}, false}, // with a CDHash, the file hash alone isn't enough
	}
	for i, c := range cases {
		if ok, _ := selfid.Match(me, c.peer); ok != c.ok {
			t.Errorf("case %d: got %v", i, ok)
		}
	}
	unsigned := selfid.Identity{SHA256: "11", Signed: "unsigned"}
	if ok, _ := selfid.Match(unsigned, selfid.Identity{SHA256: "11"}); !ok {
		t.Error("unsigned builds match by hash")
	}
}
