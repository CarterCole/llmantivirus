//go:build darwin && cgo

package rootkit

/*
#include <dlfcn.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>

static void *lk_kernel(void) {
	return dlopen("/usr/lib/system/libsystem_kernel.dylib", RTLD_NOLOAD | RTLD_LAZY);
}
static uintptr_t lk_sym(void *handle, const char *name) {
	return (uintptr_t)dlsym(handle ? handle : RTLD_DEFAULT, name);
}
static void lk_read(uintptr_t addr, unsigned char *dst, int n) {
	memcpy(dst, (const void *)addr, n);
}
static const char *lk_image(uintptr_t addr) {
	Dl_info di;
	if (addr && dladdr((const void *)addr, &di) && di.dli_fname) return di.dli_fname;
	return "";
}
static int lk_listpids(int *buf, int n) {
	return proc_listallpids(buf, n * (int)sizeof(int));
}
static unsigned long lk_interpose(uint32_t i) {
	const struct mach_header_64 *h = (const struct mach_header_64 *)_dyld_get_image_header(i);
	unsigned long sz = 0;
	if (!h) return 0;
	if (getsectiondata(h, "__DATA", "__interpose", &sz)) return sz;
	if (getsectiondata(h, "__DATA_CONST", "__interpose", &sz)) return sz;
	return 0;
}
*/
import "C"

import (
	"unsafe"
)

// The raw system-call stubs in libsystem_kernel that a hook would target to
// hide files, processes, sockets or a debugger, with the numbers they must
// load. Not exported on every release: missing ones are skipped.
var rawStubs = []struct {
	name string
	num  int
}{
	{"read", C.SYS_read}, {"write", C.SYS_write}, {"__open", C.SYS_open},
	{"__open_nocancel", C.SYS_open_nocancel}, {"__openat", C.SYS_openat}, {"close", C.SYS_close},
	{"__getdirentries64", C.SYS_getdirentries64}, {"getattrlistbulk", C.SYS_getattrlistbulk},
	{"__getattrlist", C.SYS_getattrlist}, {"__kill", C.SYS_kill}, {"__sysctl", C.SYS_sysctl},
	{"__sysctlbyname", C.SYS_sysctlbyname}, {"__proc_info", C.SYS_proc_info}, {"__ptrace", C.SYS_ptrace},
	{"__unlink", C.SYS_unlink}, {"__rename", C.SYS_rename}, {"__execve", C.SYS_execve},
	{"__posix_spawn", C.SYS_posix_spawn}, {"__fork", C.SYS_fork}, {"__connect", C.SYS_connect},
	{"__bind", C.SYS_bind}, {"__listen", C.SYS_listen}, {"__accept", C.SYS_accept},
	{"__sendto", C.SYS_sendto}, {"__recvfrom", C.SYS_recvfrom}, {"getuid", C.SYS_getuid},
	{"geteuid", C.SYS_geteuid}, {"__mmap", C.SYS_mmap}, {"__mprotect", C.SYS_mprotect},
}

// Entry points that are C functions (or Mach traps) rather than bare stubs:
// they must resolve into a system library and not start with a jump out of it.
var wrapperFuncs = []string{
	"open", "opendir", "readdir", "kill", "sysctl", "sysctlbyname", "getpid",
	"proc_listpids", "proc_listallpids", "proc_pidinfo", "proc_pidpath",
	"task_for_pid", "mach_msg", "mach_vm_read", "ptrace", "execve", "posix_spawn",
	"getdirentries", "stat", "lstat", "fstatat", "unlink", "connect", "csops",
	"dlopen", "dlsym",
}

// symbols resolves every checked entry point in this process.
func symbols() []symInfo {
	k := C.lk_kernel()
	if k == nil {
		return nil
	}
	var out []symInfo
	look := func(name string, num int) {
		cs := C.CString(name)
		defer C.free(unsafe.Pointer(cs))
		s := symInfo{Name: name, Want: num}
		if num >= 0 {
			s.Addr = uint64(C.lk_sym(k, cs))
		}
		s.Global = uint64(C.lk_sym(nil, cs))
		if num < 0 {
			s.Addr = s.Global
		}
		if s.Addr == 0 {
			return
		}
		s.Image, s.GlobalImage = imageAt(s.Addr), imageAt(s.Global)
		s.Code = make([]byte, 24) // dlsym found it in a loaded image, so it's mapped
		C.lk_read(C.uintptr_t(s.Addr), (*C.uchar)(unsafe.Pointer(&s.Code[0])), C.int(len(s.Code)))
		out = append(out, s)
	}
	for _, s := range rawStubs {
		look(s.name, s.num)
	}
	for _, w := range wrapperFuncs {
		look(w, -1)
	}
	return out
}

// imageAt names the loaded image containing addr ("" for memory no image
// owns, such as a trampoline allocated at run time).
func imageAt(addr uint64) string { return C.GoString(C.lk_image(C.uintptr_t(addr))) }

// libprocPIDs is the process table as proc_listallpids reports it: the
// proc_info system call, a different kernel path from sysctl(kern.proc),
// which both gopsutil and ps use.
func libprocPIDs() map[int]bool {
	n := int(C.lk_listpids(nil, 0))
	if n <= 0 {
		return nil
	}
	buf := make([]C.int, n+256)
	got := int(C.lk_listpids(&buf[0], C.int(len(buf))))
	if got <= 0 {
		return nil
	}
	m := make(map[int]bool, got)
	for _, p := range buf[:min(got, len(buf))] {
		m[int(p)] = true
	}
	return m
}

// selfInterposers lists images loaded into this process that carry a dyld
// __interpose table, independently of lsof.
func selfInterposers() []string {
	var out []string
	for i := C.uint32_t(0); i < C._dyld_image_count(); i++ {
		if C.lk_interpose(i) > 0 {
			out = append(out, C.GoString(C._dyld_get_image_name(i)))
		}
	}
	return out
}
