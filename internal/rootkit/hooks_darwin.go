//go:build darwin

package rootkit

import (
	"debug/macho"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// symInfo is one entry point as this process sees it.
type symInfo struct {
	Name        string
	Want        int    // the syscall number a raw stub must load; -1 for a C function
	Addr        uint64 // libsystem_kernel's own definition (stubs) or the global lookup (functions)
	Image       string // image containing Addr
	Global      uint64 // what dlsym(RTLD_DEFAULT) returns: what every caller actually gets
	GlobalImage string
	Code        []byte // the first bytes at Addr
}

// altPIDs is the third process-table view: libproc.
func altPIDs() map[int]bool { return libprocPIDs() }

// systemImage reports whether code at this path is part of macOS itself:
// on the sealed system volume or in the dyld shared cache.
func systemImage(p string) bool {
	for _, pre := range []string{"/usr/lib/", "/System/", "/usr/libexec/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
		"/Library/Apple/", "/private/var/db/dyld/", "/System/Volumes/Preboot/Cryptexes/",
		"/private/var/run/com.apple.security.cryptexd/", "/Library/Developer/CoreSimulator/Volumes/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------- instructions

func le32(b []byte, i int) uint32 {
	if len(b) < i+4 {
		return 0
	}
	return binary.LittleEndian.Uint32(b[i:])
}

// stubProblem checks a raw system-call stub against the shape
// libsystem_kernel uses for one. "" means it's intact.
//
//	arm64:  [setup without branches, e.g. clearing errno] mov x16, #N ; svc #0x80
//	x86_64: [setup] mov eax, 0x2000000+N ; [mov r10, rcx] ; syscall
func stubProblem(arch string, code []byte, want int) string {
	if j := entryJumpKind(arch, code); j != "" {
		return "starts with " + j
	}
	switch arch {
	case "arm64":
		for i := 0; i+4 <= len(code); i += 4 {
			in := le32(code, i)
			if in&0xFFE0001F == 0xD2800010 { // movz x16, #imm16
				n := int(in>>5) & 0xFFFF
				switch {
				case n != want:
					return fmt.Sprintf("makes system call %d instead of %d", n, want)
				case le32(code, i+4) != 0xD4001001: // svc #0x80
					return "doesn't trap into the kernel right after loading the call number"
				}
				return ""
			}
			if isBranch(in) {
				return "branches before making the system call"
			}
		}
	case "amd64":
		// x86 can't be scanned instruction by instruction without a decoder,
		// so look for the exact byte sequence; setup before it (clearing
		// errno, reserving stack) varies. A hook overwrites the entry, which
		// entryJumpKind has already checked.
		for i := 0; i+7 <= len(code); i++ {
			if code[i] != 0xB8 || code[i+4] != 0x02 || code[i+3] != 0 {
				continue
			}
			j := i + 5
			if j+3 <= len(code) && code[j] == 0x49 && code[j+1] == 0x89 && code[j+2] == 0xCA { // mov r10, rcx
				j += 3
			}
			if j+2 > len(code) || code[j] != 0x0F || code[j+1] != 0x05 { // syscall
				continue
			}
			if n := int(le32(code, i+1)); n != 0x2000000|want {
				return fmt.Sprintf("makes system call %#x instead of %#x", n, 0x2000000|want)
			}
			return ""
		}
	default:
		return ""
	}
	return "isn't the system's syscall stub"
}

// entryJumpKind names a jump or breakpoint at a function's entry that only
// a hook (or a debugger) would put there. On arm64 it looks past the
// pointer-authentication and branch-target markers a function may start with.
func entryJumpKind(arch string, code []byte) string {
	switch arch {
	case "arm64":
		i := 0
		for i < 8 && isLanding(le32(code, i)) {
			i += 4
		}
		in, next := le32(code, i), le32(code, i+4)
		switch {
		case in&0xFC000000 == 0x14000000:
			return "a jump"
		case isBranchReg(in):
			return "an indirect jump"
		case in&0xBF000000 == 0x18000000 && isBranchReg(next): // ldr xN, =addr ; br xN
			return "a trampoline (load address, jump)"
		case in&0xFFE0001F == 0xD4200000: // brk
			return "a breakpoint"
		}
	case "amd64":
		switch {
		case len(code) >= 1 && (code[0] == 0xE9 || code[0] == 0xEB):
			return "a jump"
		case len(code) >= 2 && code[0] == 0xFF && code[1] == 0x25:
			return "an indirect jump"
		case len(code) >= 12 && code[0] == 0x48 && code[1] == 0xB8 && code[10] == 0xFF && code[11] == 0xE0: // movabs rax ; jmp rax
			return "a trampoline (load address, jump)"
		case len(code) >= 6 && code[0] == 0x68 && code[5] == 0xC3: // push imm32 ; ret
			return "a trampoline (push, return)"
		case len(code) >= 1 && code[0] == 0xCC:
			return "a breakpoint"
		}
	}
	return ""
}

func isLanding(in uint32) bool {
	switch in {
	case 0xD503237F, 0xD503233F, // pacibsp, paciasp
		0xD503241F, 0xD503245F, 0xD503249F, 0xD50324DF: // bti, bti c, bti j, bti jc
		return true
	}
	return false
}

// isBranch matches every arm64 instruction that can leave straight-line code.
func isBranch(in uint32) bool {
	return in&0x7C000000 == 0x14000000 || // b, bl
		in&0xFF000010 == 0x54000000 || // b.cond
		in&0x7E000000 == 0x34000000 || // cbz, cbnz
		in&0x7E000000 == 0x36000000 || // tbz, tbnz
		in&0xFFFFFC1F == 0xD65F0000 || // ret
		isBranchReg(in)
}

// isBranchReg matches br/blr and their authenticated forms.
func isBranchReg(in uint32) bool {
	return in&0xFFFFFC1F == 0xD61F0000 || in&0xFFFFFC1F == 0xD63F0000 || in&0xFEFFF800 == 0xD61F0800
}

// directJumpTarget is where an entry-point jump goes, when it's direct.
func directJumpTarget(arch string, code []byte, pc uint64) (uint64, bool) {
	switch arch {
	case "arm64":
		i := 0
		for i < 8 && isLanding(le32(code, i)) {
			i += 4
		}
		if in := le32(code, i); in&0xFC000000 == 0x14000000 {
			off := int64(int32(in<<6) >> 6)
			return pc + uint64(i) + uint64(off*4), true
		}
	case "amd64":
		if len(code) >= 5 && code[0] == 0xE9 {
			return pc + 5 + uint64(int64(int32(le32(code, 1)))), true
		}
		if len(code) >= 2 && code[0] == 0xEB {
			return pc + 2 + uint64(int64(int8(code[1]))), true
		}
	}
	return 0, false
}

// ------------------------------------------------------- syscall hooks

type hook struct {
	Symbol  string `json:"symbol"`
	Problem string `json:"problem"`
	Image   string `json:"image,omitempty"` // where the hook's code lives, when known
}

// hooksIn judges every entry point. A function in a system library may
// jump into another system library (the shared cache links them directly);
// what it may not do is reach code outside macOS, or code no image owns.
func hooksIn(arch string, syms []symInfo, image func(uint64) string) []hook {
	// Code no image owns is never allowed: that's where trampolines live.
	allowed := func(img string) bool { return img != "" && (systemImage(img) || benignInjection(img)) }
	var out []hook
	for _, s := range syms {
		if s.Global != 0 && s.Global != s.Addr && !allowed(s.GlobalImage) {
			out = append(out, hook{s.Name, "is replaced (interposed) by code in " + orUnknown(s.GlobalImage), s.GlobalImage})
			continue
		}
		if !systemImage(s.Image) {
			if !allowed(s.Image) {
				out = append(out, hook{s.Name, "resolves outside the system libraries, to " + orUnknown(s.Image), s.Image})
			}
			continue
		}
		if s.Want >= 0 {
			if p := stubProblem(arch, s.Code, s.Want); p != "" {
				t, _ := targetImage(arch, s, image)
				out = append(out, hook{s.Name, p, t})
			}
			continue
		}
		if j := entryJumpKind(arch, s.Code); j != "" {
			t, direct := targetImage(arch, s, image)
			if direct && allowed(t) {
				continue // a tail call into another system library
			}
			if direct {
				j += " to " + orUnknown(t)
			}
			out = append(out, hook{s.Name, "starts with " + j, t})
		}
	}
	return out
}

// targetImage names the image a direct entry jump lands in ("" for memory
// no image owns); direct is false when there's no direct jump to follow.
func targetImage(arch string, s symInfo, image func(uint64) string) (img string, direct bool) {
	if t, ok := directJumpTarget(arch, s.Code, s.Addr); ok && image != nil {
		return image(t), true
	}
	return "", false
}

func orUnknown(img string) string {
	if img == "" {
		return "memory no library owns (a run-time trampoline)"
	}
	return img
}

// syscallHookFindings checks the system-call entry points inside this very
// process. A rootkit that injects code into every program, or patches the
// system libraries in memory, hooks them to hide what it does.
func syscallHookFindings() []model.Finding {
	hooks := hooksIn(runtime.GOARCH, symbols(), imageAt)
	if len(hooks) == 0 {
		return nil
	}
	var names, details []string
	var images []string
	for _, h := range hooks {
		names = append(names, h.Symbol)
		details = append(details, h.Symbol+" "+h.Problem)
		if h.Image != "" && !systemImage(h.Image) && !slices.Contains(images, h.Image) {
			images = append(images, h.Image)
		}
	}
	slices.Sort(names)
	var arts []model.Artifact
	for _, img := range images {
		arts = append(arts, model.Artifact{Kind: model.KindFile, Path: img, Label: filepath.Base(img)})
	}
	return []model.Finding{finding("syscall_hook:"+strings.Join(names, ",")+":"+strings.Join(images, ","),
		"System calls are hooked",
		model.Hit{Rule: "rootkit.syscall_hook", Score: 80, Detail: fmt.Sprintf("%d system-call entry point(s) in llmantivirus's own process don't run the system's code: %s",
			len(hooks), sysutil.Trim(strings.Join(details, "; "), 600))},
		map[string]any{"hooks": hooks, "user_steps": []string{
			"Something is intercepting system calls, the classic way a rootkit hides. Back up your documents, then erase and reinstall macOS from Recovery.",
			"Change your passwords from another device afterwards."}},
		arts...)}
}

// ------------------------------------------------------------ interpose

type lsofProc struct {
	Cmd   string
	Files []string // mapped program text: the executable, dyld, libraries
}

// parseLsof reads `lsof -F pcn -d txt`.
func parseLsof(out string) map[int]*lsofProc {
	m := map[int]*lsofProc{}
	var cur *lsofProc
	for _, ln := range strings.Split(out, "\n") {
		if ln == "" {
			continue
		}
		switch v := ln[1:]; ln[0] {
		case 'p':
			pid, err := strconv.Atoi(v)
			if err != nil {
				cur = nil
				continue
			}
			cur = &lsofProc{}
			m[pid] = cur
		case 'c':
			if cur != nil {
				cur.Cmd = v
			}
		case 'n':
			if cur != nil && strings.HasPrefix(v, "/") {
				cur.Files = append(cur.Files, v)
			}
		}
	}
	return m
}

type machoState struct {
	size  int64
	mtime time.Time
	has   bool
}

var (
	interposeMu    sync.Mutex
	interposeCache = map[string]machoState{}
)

// hasInterpose reports whether a Mach-O file (thin or universal) carries a
// dyld __interpose table: a list of system functions it replaces in every
// program that loads it. Results are cached by size and modification time.
func hasInterpose(path string) bool {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	interposeMu.Lock()
	c, ok := interposeCache[path]
	interposeMu.Unlock()
	if ok && c.size == st.Size() && c.mtime.Equal(st.ModTime()) {
		return c.has
	}
	has := machoInterposes(path)
	interposeMu.Lock()
	interposeCache[path] = machoState{st.Size(), st.ModTime(), has}
	interposeMu.Unlock()
	return has
}

func machoInterposes(path string) bool {
	check := func(f *macho.File) bool {
		for _, s := range f.Sections {
			if s.Name == "__interpose" {
				return true
			}
		}
		return false
	}
	if ff, err := macho.OpenFat(path); err == nil {
		defer ff.Close()
		for _, a := range ff.Arches {
			if check(a.File) {
				return true
			}
		}
		return false
	}
	f, err := macho.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return check(f)
}

// interposeFindings looks at every library mapped into the processes lsof
// can see (all of them when running as root) plus this process's own
// images, and reports non-system ones that interpose functions.
func interposeFindings() []model.Finding {
	users := map[string][]int{}
	cmds := map[int]string{}
	if r := sysutil.Run(30*time.Second, "/usr/sbin/lsof", "-n", "-P", "-F", "pcn", "-d", "txt"); r.Stdout != "" {
		for pid, p := range parseLsof(r.Stdout) {
			cmds[pid] = p.Cmd
			for _, f := range p.Files {
				if !slices.Contains(users[f], pid) {
					users[f] = append(users[f], pid)
				}
			}
		}
	}
	me := os.Getpid()
	for _, img := range selfInterposers() {
		if !slices.Contains(users[img], me) {
			users[img] = append(users[img], me)
		}
	}
	var paths []string
	for p := range users {
		if !systemImage(p) && !benignInjection(p) && hasInterpose(p) {
			paths = append(paths, p)
		}
	}
	slices.Sort(paths)
	var out []model.Finding
	for _, p := range paths {
		pids := users[p]
		slices.Sort(pids)
		var who []string
		arts := []model.Artifact{{Kind: model.KindFile, Path: p, Label: filepath.Base(p)}}
		for i, pid := range pids {
			name := cmds[pid]
			if pid == me {
				name = "llmantivirus"
			}
			who = append(who, fmt.Sprintf("%s (%d)", name, pid))
			if i < 3 && pid != me {
				a := model.Artifact{Kind: model.KindProcess, PID: int32(pid), Label: name}
				if pr, err := process.NewProcess(int32(pid)); err == nil {
					a.Path, _ = pr.Exe()
					a.CreateTime, _ = pr.CreateTime()
				}
				arts = append(arts, a)
			}
		}
		out = append(out, finding("interpose:"+p, "Library that replaces system functions: "+filepath.Base(p),
			model.Hit{Rule: "rootkit.interpose", Score: 50, Detail: p + " carries a dyld __interpose table, so it swaps system functions for its own in every program that loads it; loaded into " +
				sysutil.Trim(strings.Join(who, ", "), 300)},
			map[string]any{"library": p, "loaded_by": who, "user_steps": []string{
				"Find out which app installed " + filepath.Base(p) + "; if you don't recognise it, delete that app and restart the Mac."}},
			arts...))
	}
	return out
}
