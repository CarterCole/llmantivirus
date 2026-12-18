// Package rootkit looks for signs that something is hiding on the machine or
// has switched off the operating system's own protections: processes that
// only some views can see, hooked system calls, code injected into every
// program, kernel and system extensions, login plugins, added root
// certificates, disabled SIP / Gatekeeper / Defender, test-signing.
package rootkit

import (
	"context"
	"fmt"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// Check runs every rootkit / tamper check for this OS.
func Check() []model.Finding {
	var out []model.Finding
	out = append(out, hiddenProcessFindings()...)
	out = append(out, platformChecks()...)
	for i := range out {
		out[i].Kind = "rootkit"
		if out[i].CacheKey == "" {
			out[i].CacheKey = out[i].Key
		}
		if out[i].Evidence == nil {
			out[i].Evidence = map[string]any{}
		}
	}
	return out
}

func finding(key, title string, hit model.Hit, evidence map[string]any, arts ...model.Artifact) model.Finding {
	f := model.Finding{Kind: "rootkit", Key: "rootkit:" + key, Title: title, Evidence: evidence, Hits: []model.Hit{hit}}
	for _, a := range arts {
		f.AddArtifact(a)
	}
	return f
}

func pidSet() map[int]bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pids, err := process.PidsWithContext(ctx)
	if err != nil {
		return nil
	}
	m := make(map[int]bool, len(pids))
	for _, p := range pids {
		m[int(p)] = true
	}
	return m
}

// hiddenProcessFindings compares views of the process table: the kernel's
// process list (via gopsutil), the system's own tool (ps / tasklist), a
// second kernel interface where the OS has one (libproc on macOS) and
// probing every possible PID directly. A process that answers a direct probe
// but is missing from every list, twice in a row, is hiding.
func hiddenProcessFindings() []model.Finding {
	api := pidSet()
	tool := toolPIDs()
	if api == nil || tool == nil {
		return nil
	}
	alt := altPIDs() // nil where there's no second kernel interface
	maxPID, step := pidRange(api)
	var candidates []int
	for pid := step; pid <= maxPID; pid += step {
		if !api[pid] && !tool[pid] && !alt[pid] && !ignorePID(pid) && sysutil.Alive(pid) {
			candidates = append(candidates, pid)
		}
	}
	// Processes the kernel lists but the system tool doesn't: a tampered
	// ps / tasklist or a user-mode hook.
	var fromTool []int
	for pid := range api {
		if !tool[pid] && !ignorePID(pid) {
			fromTool = append(fromTool, pid)
		}
	}
	// Processes one kernel interface shows and the other hides: a hook on
	// the process-list call.
	var fromAlt []int
	for pid := range alt {
		if !api[pid] && !ignorePID(pid) {
			fromAlt = append(fromAlt, pid)
		}
	}
	if len(candidates) == 0 && len(fromTool) == 0 && len(fromAlt) == 0 {
		return nil
	}
	time.Sleep(700 * time.Millisecond)
	api2, tool2, alt2 := pidSet(), toolPIDs(), altPIDs()
	var out []model.Finding
	for _, pid := range candidates {
		if api2[pid] || tool2[pid] || alt2[pid] || !sysutil.Alive(pid) {
			continue
		}
		out = append(out, hiddenFinding(pid, "is invisible to both the process list and "+toolName,
			"rootkit.hidden_process", 75))
	}
	for _, pid := range fromAlt {
		if api2[pid] || !alt2[pid] {
			continue
		}
		out = append(out, hiddenFinding(pid, "is missing from the kernel's process list but "+altName+" still shows it",
			"rootkit.hidden_process", 75))
	}
	for _, pid := range fromTool {
		if !api2[pid] || tool2[pid] {
			continue
		}
		out = append(out, hiddenFinding(pid, "is hidden from "+toolName+" but the kernel still lists it",
			"rootkit.hidden_from_tools", 60))
	}
	return out
}

func hiddenFinding(pid int, how, rule string, score int) model.Finding {
	art := model.Artifact{Kind: model.KindProcess, PID: int32(pid), Label: fmt.Sprintf("hidden process %d", pid)}
	ev := map[string]any{"pid": pid}
	if p, err := process.NewProcess(int32(pid)); err == nil {
		if exe, err := p.Exe(); err == nil && exe != "" {
			art.Path = exe
			art.Label = exe
			ev["exe"] = exe
		}
		if ct, err := p.CreateTime(); err == nil {
			art.CreateTime = ct
		}
		if cl, err := p.Cmdline(); err == nil {
			ev["cmdline"] = cl
		}
	}
	return finding(fmt.Sprintf("hidden:%d:%d", pid, art.CreateTime), fmt.Sprintf("Hidden process %d", pid),
		model.Hit{Rule: rule, Score: score, Detail: fmt.Sprintf("process %d %s, a classic rootkit trick", pid, how)}, ev, art)
}
