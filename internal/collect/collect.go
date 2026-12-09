// Package collect gathers live facts: processes, their families, open
// network sockets.
package collect

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"github.com/CarterCole/llmantivirus/internal/rules"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

func ctx(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// Processes lists running processes (cheap fields only).
func Processes(withCPU bool) []rules.Proc {
	c, cancel := ctx(20 * time.Second)
	defer cancel()
	ps, err := process.ProcessesWithContext(c)
	if err != nil {
		return nil
	}
	out := make([]rules.Proc, 0, len(ps))
	for _, p := range ps {
		if pr, ok := Describe(p, withCPU); ok {
			out = append(out, pr)
		}
	}
	return out
}

// Describe reads one process's cheap fields.
func Describe(p *process.Process, withCPU bool) (rules.Proc, bool) {
	c, cancel := ctx(3 * time.Second)
	defer cancel()
	name, err := p.NameWithContext(c)
	if err != nil {
		return rules.Proc{}, false
	}
	pr := rules.Proc{PID: p.Pid, Name: name}
	pr.PPID, _ = p.PpidWithContext(c)
	pr.Exe, _ = p.ExeWithContext(c)
	pr.Cmdline, _ = p.CmdlineSliceWithContext(c)
	pr.User, _ = p.UsernameWithContext(c)
	pr.Create, _ = p.CreateTimeWithContext(c)
	if withCPU {
		pr.CPU, _ = p.CPUPercentWithContext(c)
	}
	return pr, true
}

// Get looks up one PID.
func Get(pid int32) (rules.Proc, bool) {
	p, err := process.NewProcess(pid)
	if err != nil {
		return rules.Proc{}, false
	}
	return Describe(p, false)
}

// Conn is one socket.
type Conn struct {
	PID        int32  `json:"pid"`
	Proto      string `json:"proto"` // tcp or udp
	LocalIP    string `json:"local_ip"`
	LocalPort  int    `json:"local_port"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	Status     string `json:"status,omitempty"`
}

// Listening reports a listening TCP socket or a bound, unconnected UDP socket.
func (c Conn) Listening() bool {
	if c.Proto == "tcp" {
		return c.Status == "LISTEN"
	}
	return c.RemoteIP == "" || c.RemoteIP == "*" || c.RemoteIP == "0.0.0.0" || c.RemoteIP == "::"
}

// Exposed reports a listener reachable from other machines.
func (c Conn) Exposed() bool {
	ip := net.ParseIP(strings.Trim(c.LocalIP, "[]"))
	return c.LocalIP == "*" || c.LocalIP == "" || (ip != nil && !ip.IsLoopback())
}

// Remote is "ip:port".
func (c Conn) Remote() string { return net.JoinHostPort(c.RemoteIP, fmt.Sprint(c.RemotePort)) }

// PublicRemote reports an established connection to a non-private address.
func (c Conn) PublicRemote() bool {
	ip := net.ParseIP(c.RemoteIP)
	return ip != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast()
}

// Connections lists TCP and UDP sockets with their owning PIDs.
func Connections() []Conn {
	c, cancel := ctx(30 * time.Second)
	defer cancel()
	cs, err := gnet.ConnectionsWithContext(c, "inet")
	if err != nil {
		return nil
	}
	out := make([]Conn, 0, len(cs))
	for _, s := range cs {
		proto := "tcp"
		if s.Type == 2 { // SOCK_DGRAM
			proto = "udp"
		}
		out = append(out, Conn{PID: s.Pid, Proto: proto, LocalIP: s.Laddr.IP, LocalPort: int(s.Laddr.Port),
			RemoteIP: s.Raddr.IP, RemotePort: int(s.Raddr.Port), Status: s.Status})
	}
	return out
}

// ByPID groups connections by owner.
func ByPID(cs []Conn) map[int32][]Conn {
	m := map[int32][]Conn{}
	for _, c := range cs {
		m[c.PID] = append(m[c.PID], c)
	}
	return m
}

// Details is the deep view used when a process is under suspicion.
type Details struct {
	Parents     []string `json:"parents"`
	Children    []string `json:"children"`
	Connections []Conn   `json:"connections,omitempty"`
	CredFiles   []string `json:"credential_files_open,omitempty"`
	Cwd         string   `json:"cwd,omitempty"`
	Threads     int32    `json:"threads,omitempty"`
	RSSMB       uint64   `json:"rss_mb,omitempty"`
}

var credMarkers = []string{"/Library/Keychains/", "Login Data", "/Cookies", "Cookies.binarycookies", "key4.db", "logins.json",
	"Web Data", "Local State", "exodus.wallet", "/Electrum/wallets", "/.ssh/id_", "/.aws/credentials", "/.config/gcloud",
	`\Microsoft\Credentials\`, `\Microsoft\Protect\`, `\Network\Cookies`}

// ProcessDetails gathers the family tree, sockets and open credential files.
func ProcessDetails(pid int32, conns []Conn) Details {
	var d Details
	p, err := process.NewProcess(pid)
	if err != nil {
		return d
	}
	c, cancel := ctx(10 * time.Second)
	defer cancel()
	cur := p
	for i := 0; i < 8; i++ {
		par, err := cur.ParentWithContext(c)
		if err != nil || par == nil || par.Pid == cur.Pid {
			break
		}
		name, _ := par.NameWithContext(c)
		exe, _ := par.ExeWithContext(c)
		d.Parents = append(d.Parents, fmt.Sprintf("%s (pid %d) %s", name, par.Pid, exe))
		if par.Pid <= 1 {
			break
		}
		cur = par
	}
	if kids, err := p.ChildrenWithContext(c); err == nil {
		for _, k := range kids {
			cmd, _ := k.CmdlineWithContext(c)
			d.Children = append(d.Children, fmt.Sprintf("pid %d: %s", k.Pid, sysutil.Trim(cmd, 200)))
		}
	}
	for _, cn := range conns {
		if cn.PID == pid {
			d.Connections = append(d.Connections, cn)
		}
	}
	d.Cwd, _ = p.CwdWithContext(c)
	d.Threads, _ = p.NumThreadsWithContext(c)
	if mi, err := p.MemoryInfoWithContext(c); err == nil && mi != nil {
		d.RSSMB = mi.RSS >> 20
	}
	for _, f := range openFiles(pid) {
		for _, m := range credMarkers {
			if strings.Contains(f, m) {
				d.CredFiles = append(d.CredFiles, f)
				break
			}
		}
	}
	return d
}

func openFiles(pid int32) []string {
	if runtime.GOOS == "darwin" {
		r := sysutil.Run(10*time.Second, "/usr/sbin/lsof", "-n", "-P", "-p", fmt.Sprint(pid), "-Fn")
		var out []string
		for _, ln := range strings.Split(r.Stdout, "\n") {
			if strings.HasPrefix(ln, "n/") {
				out = append(out, ln[1:])
			}
		}
		return out
	}
	p, err := process.NewProcess(pid)
	if err != nil {
		return nil
	}
	c, cancel := ctx(10 * time.Second)
	defer cancel()
	fs, err := p.OpenFilesWithContext(c)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Path)
	}
	return out
}

// SelfAndAncestors are PIDs that must never be touched.
func SelfAndAncestors() map[int32]bool {
	m := map[int32]bool{0: true, 1: true, int32(os.Getpid()): true}
	p, err := process.NewProcess(int32(os.Getpid()))
	for err == nil && p != nil {
		par, perr := p.Parent()
		if perr != nil || par == nil || m[par.Pid] {
			break
		}
		m[par.Pid] = true
		p = par
	}
	if runtime.GOOS == "windows" {
		m[4] = true // System
	}
	return m
}
