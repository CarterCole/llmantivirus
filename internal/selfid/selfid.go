// Package selfid tells llmantivirus's own processes apart from impostors.
//
// A name, a path or a PID file proves nothing: malware can copy all of
// them. What it can't copy is the code. A peer counts as llmantivirus only
// when its running code matches ours: the same code-directory hash on
// macOS (the kernel's hash of the code actually executing), the same
// SHA-256 of the running image elsewhere, or (for signed releases, so an
// upgrade still matches) a valid signature from the same publisher.
package selfid

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	psnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

// Identity describes a program's code.
type Identity struct {
	PID    int32  `json:"pid,omitempty"`
	Exe    string `json:"exe"`
	SHA256 string `json:"sha256,omitempty"`
	CDHash string `json:"cdhash,omitempty"`     // macOS: hash of the running code
	TeamID string `json:"team_id,omitempty"`    // macOS: Developer ID team
	Ident  string `json:"identifier,omitempty"` // macOS: signing identifier
	Signer string `json:"signer,omitempty"`     // Windows: Authenticode signer thumbprint
	Signed string `json:"signed"`               // developer, adhoc, unsigned, unknown
}

// Short is a one-line description.
func (i Identity) Short() string {
	s := i.Signed
	switch {
	case i.TeamID != "":
		s += " (team " + i.TeamID + ")"
	case i.Signer != "":
		s += " (signer " + i.Signer + ")"
	}
	if i.CDHash != "" {
		return s + ", CDHash " + i.CDHash
	}
	if len(i.SHA256) >= 16 {
		return s + ", SHA-256 " + i.SHA256[:16] + "…"
	}
	return s
}

var (
	selfOnce sync.Once
	self     Identity
)

// Self is this program's identity.
func Self() Identity {
	selfOnce.Do(func() {
		id, err := Of(int32(os.Getpid()))
		if err != nil || (id.SHA256 == "" && id.CDHash == "") {
			exe, _ := os.Executable()
			id.Exe = exe
			id.SHA256, _ = FileHash(exe)
		}
		if id.Signer == "" {
			id.Signer = signer(id.Exe)
		}
		self = id
	})
	return self
}

// FileHash is the SHA-256 of a file.
func FileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type cached struct {
	ok  bool
	why string
	at  time.Time
}

var (
	mu        sync.Mutex
	verified  = map[string]cached{}
	fileCache = map[string]string{}
)

func procKey(pid int32) string {
	p, err := process.NewProcess(pid)
	if err != nil {
		return ""
	}
	ct, _ := p.CreateTime()
	return fmt.Sprintf("%d:%d", pid, ct)
}

// Verify reports whether pid is running llmantivirus's code, and if not, why.
func Verify(pid int32) (bool, string) {
	if pid <= 0 {
		return false, "no process"
	}
	if pid == int32(os.Getpid()) {
		return true, ""
	}
	key := procKey(pid)
	if key == "" {
		return false, fmt.Sprintf("pid %d isn't running", pid)
	}
	mu.Lock()
	c, hit := verified[key]
	mu.Unlock()
	if hit && (c.ok || time.Since(c.at) < 5*time.Second) {
		return c.ok, c.why
	}
	peer, err := Of(pid)
	if err == nil && Self().Signer != "" && peer.Signer == "" {
		peer.Signer = signer(peer.Exe)
	}
	ok, why := false, ""
	if err != nil {
		why = fmt.Sprintf("couldn't read pid %d's code: %v", pid, err)
	} else {
		ok, why = Match(Self(), peer)
	}
	mu.Lock()
	if len(verified) > 4096 {
		verified = map[string]cached{}
	}
	verified[key] = cached{ok, why, time.Now()}
	mu.Unlock()
	return ok, why
}

// Match decides whether peer runs the same code as me.
func Match(me, peer Identity) (bool, string) {
	switch {
	case me.CDHash != "" && peer.CDHash == me.CDHash:
		return true, ""
	case me.CDHash == "" && me.SHA256 != "" && peer.SHA256 == me.SHA256:
		return true, ""
	case me.TeamID != "" && peer.TeamID == me.TeamID && peer.Ident == me.Ident && peer.Signed == "developer":
		return true, "" // another release from the same publisher
	case me.Signer != "" && peer.Signer == me.Signer:
		return true, ""
	}
	what := peer.Exe
	if what == "" {
		what = fmt.Sprintf("pid %d", peer.PID)
	}
	if me.CDHash != "" {
		got := peer.CDHash
		if got == "" {
			got = "none (" + peer.Signed + ")"
		}
		return false, fmt.Sprintf("%s (pid %d) is not llmantivirus's code: its CDHash is %s, ours is %s", what, peer.PID, got, me.CDHash)
	}
	return false, fmt.Sprintf("%s (pid %d) is not llmantivirus's code: its SHA-256 differs from ours", what, peer.PID)
}

// FileIsUs reports whether the program file at path is this build of
// llmantivirus.
func FileIsUs(path string) bool {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return false
	}
	if r, err := filepath.EvalSymlinks(path); err == nil {
		path = r
	}
	key := fmt.Sprintf("%s|%d|%d", path, st.Size(), st.ModTime().UnixNano())
	mu.Lock()
	h, ok := fileCache[key]
	mu.Unlock()
	if !ok {
		h, _ = FileHash(path)
		mu.Lock()
		fileCache[key] = h
		mu.Unlock()
	}
	me := Self()
	if h != "" && h == me.SHA256 {
		return true
	}
	if me.CDHash != "" || me.TeamID != "" || me.Signer != "" {
		if id, err := ofFile(path); err == nil {
			if me.Signer != "" {
				id.Signer = signer(path)
			}
			ok, _ := Match(me, id)
			return ok
		}
	}
	return false
}

// VerifyRole is Verify plus a check that the process was started as the
// given llmantivirus subcommand (for example "tray", or "guard --member"),
// so a record can't borrow the PID of some other llmantivirus process.
func VerifyRole(pid int32, args ...string) (bool, string) {
	if ok, why := Verify(pid); !ok {
		return false, why
	}
	if pid == int32(os.Getpid()) {
		return true, ""
	}
	p, err := process.NewProcess(pid)
	if err != nil {
		return false, err.Error()
	}
	cmd, err := p.CmdlineSlice()
	if err != nil || len(cmd) < len(args)+1 {
		return false, fmt.Sprintf("pid %d isn't running as llmantivirus %v", pid, args)
	}
	for i, a := range args {
		if cmd[i+1] != a {
			return false, fmt.Sprintf("pid %d is llmantivirus %v, not %v", pid, cmd[1:], args)
		}
	}
	return true, ""
}

// Listens reports whether pid has a listening TCP socket on port.
func Listens(pid int32, port int) bool {
	cs, err := psnet.ConnectionsPid("tcp", pid)
	if err != nil {
		return false
	}
	for _, c := range cs {
		if c.Status == "LISTEN" && int(c.Laddr.Port) == port {
			return true
		}
	}
	return false
}

// PortOwner returns the PID listening on a local TCP port (0 if none).
func PortOwner(port int) int32 {
	cs, err := psnet.Connections("tcp")
	if err != nil {
		return 0
	}
	for _, c := range cs {
		if c.Status == "LISTEN" && int(c.Laddr.Port) == port {
			return c.Pid
		}
	}
	return 0
}
