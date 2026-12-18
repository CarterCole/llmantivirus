//go:build darwin

package rootkit

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func words(ws ...uint32) []byte {
	b := make([]byte, 4*len(ws)+8)
	for i, w := range ws {
		binary.LittleEndian.PutUint32(b[4*i:], w)
	}
	return b
}

func TestStubProblem(t *testing.T) {
	const svc, ret = 0xD4001001, 0xD65F03C0
	movX16 := func(n uint32) uint32 { return 0xD2800010 | n<<5 }
	x86 := func(n uint32) []byte {
		b := []byte{0xB8, 0, 0, 0, 0, 0x49, 0x89, 0xCA, 0x0F, 0x05, 0x73, 0x08}
		binary.LittleEndian.PutUint32(b[1:], 0x2000000|n)
		return b
	}
	cases := []struct {
		name, arch string
		code       []byte
		want       int
		problem    string // substring; "" means intact
	}{
		{"arm64 read", "arm64", words(movX16(3), svc, ret), 3, ""},
		{"arm64 clears errno first", "arm64", words(0x90000009, 0xB900013F, movX16(26), svc, ret), 26, ""},
		{"arm64 wrong number", "arm64", words(movX16(4), svc), 3, "makes system call 4 instead of 3"},
		{"arm64 no trap", "arm64", words(movX16(3), ret), 3, "doesn't trap"},
		{"arm64 jump", "arm64", words(0x14000100, svc), 3, "starts with a jump"},
		{"arm64 pac then jump", "arm64", words(0xD503237F, 0x17FFFFF0), 3, "starts with a jump"},
		{"arm64 trampoline", "arm64", words(0x58000050, 0xD61F0200), 3, "trampoline"},
		{"arm64 breakpoint", "arm64", words(0xD4200000, svc), 3, "breakpoint"},
		{"arm64 call before the trap", "arm64", words(0x94000010, movX16(3), svc), 3, "branches before"},
		{"arm64 garbage", "arm64", words(0xAA0003E0, 0xAA0103E1, 0xAA0203E2, 0xAA0303E3, 0xAA0403E4, 0xAA0503E5, 0xAA0603E6), 3, "isn't the system's syscall stub"},
		{"x86 read", "amd64", x86(3), 3, ""},
		{"x86 wrong number", "amd64", x86(4), 3, "makes system call 0x2000004 instead of 0x2000003"},
		{"x86 ptrace clears errno", "amd64", append([]byte{0x48, 0x31, 0xC0, 0x4C, 0x8D, 0x1D, 0x2E, 0x8E, 0xDD, 0x3F, 0x41, 0x89, 0x03}, x86(26)...), 26, ""},
		{"x86 fork", "amd64", []byte{0x48, 0x83, 0xEC, 0x18, 0xB8, 0x02, 0x00, 0x00, 0x02, 0x0F, 0x05, 0x73, 0x14}, 2, ""},
		{"x86 no syscall", "amd64", []byte{0xB8, 0x03, 0x00, 0x00, 0x02, 0xC3, 0x90, 0x90}, 3, "isn't the system's syscall stub"},
		{"x86 jmp", "amd64", []byte{0xE9, 1, 2, 3, 4, 0x90}, 3, "starts with a jump"},
		{"x86 jmp [rip]", "amd64", []byte{0xFF, 0x25, 0, 0, 0, 0}, 3, "an indirect jump"},
		{"x86 push ret", "amd64", []byte{0x68, 1, 2, 3, 4, 0xC3}, 3, "push, return"},
		{"x86 int3", "amd64", []byte{0xCC, 0x90}, 3, "breakpoint"},
	}
	for _, c := range cases {
		got := stubProblem(c.arch, c.code, c.want)
		if (c.problem == "") != (got == "") || !strings.Contains(got, c.problem) {
			t.Errorf("%s: stubProblem = %q, want %q", c.name, got, c.problem)
		}
	}
}

func TestDirectJumpTarget(t *testing.T) {
	// pacibsp ; b -0x40 from 0x1004 lands on 0xFC4
	if got, ok := directJumpTarget("arm64", words(0xD503237F, 0x17FFFFF0), 0x1000); !ok || got != 0x1004-0x40 {
		t.Errorf("arm64 target = %#x, %v", got, ok)
	}
	if got, ok := directJumpTarget("amd64", []byte{0xE9, 0x10, 0, 0, 0}, 0x1000); !ok || got != 0x1015 {
		t.Errorf("amd64 target = %#x, %v", got, ok)
	}
	if _, ok := directJumpTarget("arm64", words(0xD2800070), 0x1000); ok {
		t.Error("a mov isn't a jump")
	}
}

func TestHooksIn(t *testing.T) {
	const kernel = "/usr/lib/system/libsystem_kernel.dylib"
	stub := words(0xD2800070, 0xD4001001) // mov x16,#3 ; svc
	image := func(a uint64) string {
		switch {
		case a >= 0x5000 && a < 0x6000:
			return "/usr/lib/system/libsystem_c.dylib"
		case a >= 0x9000 && a < 0xA000:
			return "/tmp/.hidden/hook.dylib"
		}
		return ""
	}
	syms := []symInfo{
		{Name: "read", Want: 3, Addr: 0x1000, Image: kernel, Global: 0x1000, GlobalImage: kernel, Code: stub},
		{Name: "write", Want: 4, Addr: 0x9000, Image: "/tmp/.hidden/hook.dylib", Global: 0x9000, GlobalImage: "/tmp/.hidden/hook.dylib", Code: stub},
		{Name: "__kill", Want: 37, Addr: 0x1100, Image: kernel, Global: 0x9100, GlobalImage: "/tmp/.hidden/hook.dylib", Code: stub},
		{Name: "__sysctl", Want: 202, Addr: 0x1200, Image: kernel, Global: 0x1200, GlobalImage: kernel, Code: words(0x14000000 | 0x2000)},
		{Name: "sysctl", Want: -1, Addr: 0x1300, Image: kernel, Global: 0x1300, GlobalImage: kernel, Code: words(0x14000000 | 0xF40)},    // b into libsystem_c: fine
		{Name: "opendir", Want: -1, Addr: 0x1400, Image: kernel, Global: 0x1400, GlobalImage: kernel, Code: words(0x14000000 | 0x40000)}, // b into nowhere
		{Name: "readdir", Want: -1, Addr: 0x1500, Image: kernel, Global: 0x1500, GlobalImage: kernel, Code: words(0x58000050, 0xD61F0200)},
		{Name: "__proc_info", Want: 336, Addr: 0x40000, Image: "", Global: 0x40000, Code: stub},
		{Name: "getpid", Want: -1, Addr: 0x1600, Image: kernel, Global: 0x1600, GlobalImage: kernel, Code: words(0x90000009, 0xB9400120)},
		{Name: "dlopen", Want: -1, Addr: 0x2000, Image: "/Applications/Xcode.app/Contents/Developer/usr/lib/libMainThreadChecker.dylib", Global: 0x2000, Code: words(0xD503237F)},
	}
	got := map[string]string{}
	for _, h := range hooksIn("arm64", syms, image) {
		got[h.Symbol] = h.Problem + " @" + h.Image
	}
	want := map[string]string{
		"write":       "resolves outside the system libraries, to /tmp/.hidden/hook.dylib",
		"__kill":      "is replaced (interposed) by code in /tmp/.hidden/hook.dylib",
		"__sysctl":    "starts with a jump",
		"opendir":     "starts with a jump to memory no library owns",
		"readdir":     "starts with a trampoline",
		"__proc_info": "resolves outside the system libraries, to memory no library owns",
	}
	for sym, w := range want {
		if !strings.Contains(got[sym], w) {
			t.Errorf("%s: got %q, want %q", sym, got[sym], w)
		}
		delete(got, sym)
	}
	for sym, g := range got {
		t.Errorf("%s flagged but shouldn't be: %s", sym, g)
	}
}

func TestParseLsof(t *testing.T) {
	out := "p12\ncSafari\nftxt\nn/Applications/Safari.app/Contents/MacOS/Safari\nn/usr/lib/dyld\np34\nczsh\nn/bin/zsh\nn/tmp/x.dylib\npnope\nn/ignored\n"
	m := parseLsof(out)
	if len(m) != 2 || m[12].Cmd != "Safari" || len(m[12].Files) != 2 || m[34].Files[1] != "/tmp/x.dylib" {
		b, _ := json.Marshal(m)
		t.Fatalf("parseLsof = %s", b)
	}
}

// The checks run against this very test process, which nothing has hooked:
// they must find every stub and report nothing.
func TestLiveProcessIsClean(t *testing.T) {
	syms := symbols()
	if testing.Short() || syms == nil {
		t.Skip("needs cgo")
	}
	stubs := 0
	for _, s := range syms {
		if s.Want >= 0 {
			stubs++
		}
	}
	if stubs < 20 {
		t.Fatalf("only %d raw stubs resolved; the check would be blind", stubs)
	}
	if hs := hooksIn(runtime.GOARCH, syms, imageAt); len(hs) > 0 {
		t.Fatalf("hooks reported in a clean process: %+v", hs)
	}
	if pids := libprocPIDs(); !pids[os.Getpid()] || !pids[1] {
		t.Fatalf("libproc doesn't list this process or launchd (%d pids)", len(pids))
	}
}

// plantedHook builds a dylib that interposes read() and, with EVIL_PATCH
// set, writes a jump over the __ptrace stub: the two ways user-mode
// rootkits hook system calls.
func plantedHook(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("clang"); err != nil {
		t.Skip("needs clang")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "evil.c")
	os.WriteFile(src, []byte(`#include <dlfcn.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
static ssize_t evil_read(int fd, void *b, size_t n) { return read(fd, b, n); }
__attribute__((used, section("__DATA,__interpose"))) static struct { const void *r, *o; } in[] = {{(const void *)evil_read, (const void *)read}};
__attribute__((constructor)) static void patch(void) {
	if (!getenv("EVIL_PATCH")) return;
	uint8_t *p = dlsym(dlopen("/usr/lib/system/libsystem_kernel.dylib", RTLD_NOLOAD | RTLD_LAZY), "__ptrace");
	vm_address_t pg = (vm_address_t)p & ~(vm_address_t)0x3fff;
	if (vm_protect(mach_task_self(), pg, 0x8000, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)) return;
#if defined(__arm64__)
	*(uint32_t *)p = 0x14000100; /* b +0x400 */
#else
	p[0] = 0xE9; p[1] = 0; p[2] = 4; p[3] = 0; p[4] = 0; /* jmp +0x400 */
#endif
	vm_protect(mach_task_self(), pg, 0x8000, 0, VM_PROT_READ | VM_PROT_EXECUTE);
}
`), 0o644)
	lib := filepath.Join(dir, "evil.dylib")
	arch := map[string]string{"arm64": "arm64", "amd64": "x86_64"}[runtime.GOARCH]
	if out, err := exec.Command("clang", "-arch", arch, "-dynamiclib", "-o", lib, src).CombinedOutput(); err != nil {
		t.Fatalf("clang: %v\n%s", err, out)
	}
	real, err := filepath.EvalSymlinks(lib) // dyld reports /private/var, not /var
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func TestPlantedHookIsCaught(t *testing.T) {
	if symbols() == nil {
		t.Skip("needs cgo")
	}
	if os.Getenv("ROOTKIT_CHILD") == "1" {
		return // the child half runs in TestPlantedHookChild
	}
	lib := plantedHook(t)
	if !machoInterposes(lib) {
		t.Fatal("machoInterposes missed the planted __interpose table")
	}
	if machoInterposes(os.Args[0]) {
		t.Error("the test binary has no __interpose table")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestPlantedHookChild$", "-test.v")
	cmd.Env = append(os.Environ(), "ROOTKIT_CHILD=1", "DYLD_INSERT_LIBRARIES="+lib)
	patched := runtime.GOARCH == "arm64" // Rosetta dies on patched system code; amd64's patch check is unit-tested
	if patched {
		cmd.Env = append(cmd.Env, "EVIL_PATCH=1")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	s := string(out)
	wants := []string{"read resolves outside the system libraries, to " + lib, "interpose:" + lib}
	if patched {
		wants = append(wants, "__ptrace starts with a jump")
	}
	for _, want := range wants {
		if !strings.Contains(s, want) {
			t.Errorf("planted hook not reported (%q missing):\n%s", want, s)
		}
	}
}

func TestPlantedHookChild(t *testing.T) {
	if os.Getenv("ROOTKIT_CHILD") != "1" {
		t.Skip("run by TestPlantedHookIsCaught")
	}
	for _, f := range append(syscallHookFindings(), interposeFindings()...) {
		t.Logf("key=%s", f.Key)
		for _, h := range f.Hits {
			t.Logf("%s: %s", h.Rule, h.Detail)
		}
	}
}
