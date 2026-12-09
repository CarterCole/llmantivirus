package secure

import (
	"bufio"
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/CarterCole/llmantivirus/internal/config"
)

// fake is a setting kept in memory.
type fake struct {
	v        Value
	applyErr error
	halfDone bool // Apply changes the value then fails
}

func (f *fake) step(id string) Step {
	return Step{ID: id, Title: "setting " + id, Why: "because",
		State: func() (bool, string, string) {
			if f.v.Exists && f.v.Data == "secure" {
				return true, "secure", "secure"
			}
			if !f.v.Exists {
				return false, "unset", "secure"
			}
			return false, f.v.Data, "secure"
		},
		Save: func() (map[string]Value, error) { return map[string]Value{"v": f.v}, nil },
		Apply: func() error {
			if f.applyErr != nil {
				if f.halfDone {
					f.v = Value{Exists: true, Type: "string", Data: "half"}
				}
				return f.applyErr
			}
			f.v = Value{Exists: true, Type: "string", Data: "secure"}
			return nil
		},
		Restore: func(o map[string]Value) error { f.v = o["v"]; return nil }}
}

func ui(input string) (*UI, *bytes.Buffer) {
	var out bytes.Buffer
	return &UI{In: bufio.NewReader(strings.NewReader(input)), Out: &out, Color: func(_, s string) string { return s }}, &out
}

func TestApplyAndRestoreExactly(t *testing.T) {
	a := &fake{v: Value{Exists: true, Type: "string", Data: "weak"}}
	b := &fake{} // absent originally: restore must remove it again
	c := &fake{v: Value{Exists: true, Type: "string", Data: "weak"}}
	steps = func() []Step { return []Step{a.step("a"), b.step("b"), c.step("c")} }
	defer func() { steps = Steps }()
	cfg := &config.Config{Home: t.TempDir()}

	u, out := ui("y\ny\nn\n")
	if err := Run(cfg, u, true, nil); err != nil {
		t.Fatal(err)
	}
	if a.v.Data != "secure" || b.v.Data != "secure" || c.v.Data != "weak" {
		t.Fatalf("after apply: a=%v b=%v c=%v\n%s", a.v, b.v, c.v, out)
	}
	if !strings.Contains(out.String(), "Now: weak  →  Proposed: secure") || !strings.Contains(out.String(), "Why: because") {
		t.Errorf("each step should explain itself and show now/proposed:\n%s", out)
	}
	u, out = ui("")
	Status(cfg, u)
	if strings.Count(out.String(), "applied") != 2 {
		t.Errorf("status:\n%s", out)
	}

	u, out = ui("y\n")
	if err := Restore(cfg, u, true, nil, nil); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if a.v != (Value{Exists: true, Type: "string", Data: "weak"}) || b.v != (Value{}) {
		t.Fatalf("not restored exactly: a=%v b=%v\n%s", a.v, b.v, out)
	}
	if strings.Count(out.String(), "verified identical") != 2 {
		t.Errorf("restore should verify:\n%s", out)
	}
	// Restoring twice is a no-op.
	u, out = ui("y\n")
	_ = Restore(cfg, u, true, nil, nil)
	if !strings.Contains(out.String(), "Nothing to restore") {
		t.Errorf("second restore:\n%s", out)
	}
}

func TestDefaultNoAndQuit(t *testing.T) {
	a := &fake{v: Value{Exists: true, Data: "weak"}}
	b := &fake{v: Value{Exists: true, Data: "weak"}}
	sa, sb := a.step("a"), b.step("b")
	sa.CarefulDefault = true // Enter means no
	steps = func() []Step { return []Step{sa, sb} }
	defer func() { steps = Steps }()
	cfg := &config.Config{Home: t.TempDir()}
	u, _ := ui("\nq\n")
	_ = Run(cfg, u, true, nil)
	if a.v.Data != "weak" || b.v.Data != "weak" {
		t.Fatalf("nothing should change: %v %v", a.v, b.v)
	}
	if err := Run(cfg, u, false, nil); !errors.Is(err, ErrNotInteractive) {
		t.Errorf("must refuse without a terminal: %v", err)
	}
}

func TestFailedApplyIsRolledBack(t *testing.T) {
	a := &fake{v: Value{Exists: true, Data: "weak"}, applyErr: errors.New("denied"), halfDone: true}
	steps = func() []Step { return []Step{a.step("a")} }
	defer func() { steps = Steps }()
	cfg := &config.Config{Home: t.TempDir()}
	u, out := ui("y\n")
	_ = Run(cfg, u, true, nil)
	if a.v.Data != "weak" {
		t.Fatalf("half-applied change not rolled back: %v", a.v)
	}
	if !strings.Contains(out.String(), "left as it was") {
		t.Errorf("%s", out)
	}
	u, out = ui("y\n")
	_ = Restore(cfg, u, true, nil, nil)
	if !strings.Contains(out.String(), "Nothing to restore") {
		t.Errorf("a failed change shouldn't be restorable: %s", out)
	}
}
