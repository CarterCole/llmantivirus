// Package firewall blocks remote addresses, closes listening ports to the
// outside and can cut the machine off the network entirely (keeping only
// loopback, DHCP and the addresses llmantivirus itself needs, such as a
// local model server). macOS uses a pf anchor; Windows uses netsh advfirewall.
// Every change is recorded in a state file so it can be listed and undone.
package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/model"
)

// Entry is one blocked remote address.
type Entry struct {
	Address  string  `json:"address"`
	Reason   string  `json:"reason"`
	Incident string  `json:"incident,omitempty"`
	At       float64 `json:"at"`
}

// PortEntry is one listening port closed to inbound traffic.
type PortEntry struct {
	Proto    string  `json:"proto"`
	Port     int     `json:"port"`
	Reason   string  `json:"reason"`
	Incident string  `json:"incident,omitempty"`
	At       float64 `json:"at"`
}

// State is what llmantivirus has changed.
type State struct {
	Blocks      []Entry           `json:"blocks"`
	Ports       []PortEntry       `json:"ports"`
	Isolated    bool              `json:"isolated"`
	IsolatedAt  float64           `json:"isolated_at,omitempty"`
	Allow       []string          `json:"allow,omitempty"`
	Reason      string            `json:"reason,omitempty"`
	PFToken     string            `json:"pf_token,omitempty"`
	SavedPolicy map[string]string `json:"saved_policy,omitempty"`
}

// ErrNeedsAdmin: firewall changes need root / Administrator.
var ErrNeedsAdmin = errors.New("needs administrator rights (run with sudo, or from an elevated prompt)")

// Firewall manages llmantivirus's rules.
type Firewall struct {
	dir       string
	mu        sync.Mutex
	Protected map[string]bool // addresses that must never be blocked
}

// New opens the firewall state in dir.
func New(dir string) *Firewall {
	return &Firewall{dir: dir, Protected: map[string]bool{}}
}

func (f *Firewall) path() string { return filepath.Join(f.dir, "firewall.json") }

// State returns the recorded state.
func (f *Firewall) State() State {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.load()
}

func (f *Firewall) load() State {
	var s State
	if b, err := os.ReadFile(f.path()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func (f *Firewall) save(s State) error {
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := f.path() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path())
}

// Available reports whether this machine's firewall can be driven, and why not.
func Available() (bool, string) {
	if !config.IsAdmin() {
		return false, "firewall changes need administrator rights"
	}
	return available()
}

func cleanIP(s string) (string, error) {
	s = strings.Trim(strings.TrimSpace(s), "[]")
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), nil
	}
	if _, n, err := net.ParseCIDR(s); err == nil {
		return n.String(), nil
	}
	return "", fmt.Errorf("%q is not an IP address", s)
}

// Never blocks loopback, link-local multicast and the like.
func unblockable(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		_, n, err := net.ParseCIDR(ip)
		if err != nil {
			return true
		}
		ones, bits := n.Mask.Size()
		return n.IP.IsLoopback() || n.IP.IsUnspecified() || ones < bits/2
	}
	return p.IsLoopback() || p.IsUnspecified() || p.IsMulticast() || p.Equal(net.IPv4bcast)
}

// BlockRemote stops all traffic to and from an address and drops existing
// connections to it.
func (f *Firewall) BlockRemote(addr, reason, incident string) (string, error) {
	ip, err := cleanIP(addr)
	if err != nil {
		return "", err
	}
	if unblockable(ip) || f.Protected[ip] {
		return "", fmt.Errorf("won't block %s: llmantivirus or the network needs it", ip)
	}
	if !config.IsAdmin() {
		return "", ErrNeedsAdmin
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.load()
	if slices.ContainsFunc(s.Blocks, func(e Entry) bool { return e.Address == ip }) {
		return "already blocked " + ip, nil
	}
	s.Blocks = append(s.Blocks, Entry{Address: ip, Reason: reason, Incident: incident, At: model.Now()})
	if err := apply(&s, change{op: "block", addr: ip}); err != nil {
		return "", err
	}
	n := dropConnections(ip)
	d := "Blocked all traffic to and from " + ip
	if n > 0 {
		d += fmt.Sprintf(" and cut %d open connection(s)", n)
	}
	return d, f.save(s)
}

// Unblock removes a block.
func (f *Firewall) Unblock(addr string) (string, error) {
	ip, err := cleanIP(addr)
	if err != nil {
		return "", err
	}
	if !config.IsAdmin() {
		return "", ErrNeedsAdmin
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.load()
	i := slices.IndexFunc(s.Blocks, func(e Entry) bool { return e.Address == ip })
	if i < 0 {
		return ip + " wasn't blocked", nil
	}
	s.Blocks = slices.Delete(s.Blocks, i, i+1)
	if err := apply(&s, change{op: "unblock", addr: ip}); err != nil {
		return "", err
	}
	return "Unblocked " + ip, f.save(s)
}

// ClosePort blocks inbound traffic to a local listening port.
func (f *Firewall) ClosePort(proto string, port int, reason, incident string) (string, error) {
	proto = strings.ToLower(proto)
	if proto != "tcp" && proto != "udp" {
		return "", fmt.Errorf("unknown protocol %q", proto)
	}
	if port <= 0 || port > 65535 {
		return "", fmt.Errorf("bad port %d", port)
	}
	if f.Protected[fmt.Sprintf("%s/%d", proto, port)] {
		return "", fmt.Errorf("won't close %s port %d: llmantivirus or remote access needs it", proto, port)
	}
	if !config.IsAdmin() {
		return "", ErrNeedsAdmin
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.load()
	if slices.ContainsFunc(s.Ports, func(p PortEntry) bool { return p.Proto == proto && p.Port == port }) {
		return fmt.Sprintf("%s port %d is already closed to the network", strings.ToUpper(proto), port), nil
	}
	s.Ports = append(s.Ports, PortEntry{Proto: proto, Port: port, Reason: reason, Incident: incident, At: model.Now()})
	if err := apply(&s, change{op: "port", proto: proto, port: port}); err != nil {
		return "", err
	}
	return fmt.Sprintf("Closed %s port %d to the network (nothing outside this machine can connect to it)", strings.ToUpper(proto), port), f.save(s)
}

// OpenPort removes a port block.
func (f *Firewall) OpenPort(proto string, port int) (string, error) {
	if !config.IsAdmin() {
		return "", ErrNeedsAdmin
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.load()
	proto = strings.ToLower(proto)
	i := slices.IndexFunc(s.Ports, func(p PortEntry) bool { return p.Proto == proto && p.Port == port })
	if i < 0 {
		return "that port wasn't closed", nil
	}
	s.Ports = slices.Delete(s.Ports, i, i+1)
	if err := apply(&s, change{op: "unport", proto: proto, port: port}); err != nil {
		return "", err
	}
	return fmt.Sprintf("Reopened %s port %d", strings.ToUpper(proto), port), f.save(s)
}

// Isolate cuts the machine off the network except for allow (IP addresses
// llmantivirus needs, such as a local model server) plus loopback and DHCP.
// An SSH session the command came from stays connected.
func (f *Firewall) Isolate(allow []string, reason string) (string, error) {
	if !config.IsAdmin() {
		return "", ErrNeedsAdmin
	}
	var ips []string
	for _, a := range allow {
		if ip, err := cleanIP(a); err == nil {
			ips = append(ips, ip)
		}
	}
	if c := sshClient(); c != "" {
		ips = append(ips, c)
	}
	slices.Sort(ips)
	ips = slices.Compact(ips)
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.load()
	if s.Isolated {
		return "already isolated from the network", nil
	}
	s.Isolated, s.IsolatedAt, s.Allow, s.Reason = true, model.Now(), ips, reason
	if err := apply(&s, change{op: "isolate"}); err != nil {
		s.Isolated = false
		return "", err
	}
	d := "Cut this computer off the network"
	if len(ips) > 0 {
		d += " (still allowed: " + strings.Join(ips, ", ") + ")"
	}
	return d + ". Run `llmantivirus network reconnect` to undo", f.save(s)
}

// Reconnect undoes Isolate.
func (f *Firewall) Reconnect() (string, error) {
	if !config.IsAdmin() {
		return "", ErrNeedsAdmin
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.load()
	if !s.Isolated {
		return "not isolated", nil
	}
	s.Isolated, s.Allow, s.Reason = false, nil, ""
	if err := apply(&s, change{op: "reconnect"}); err != nil {
		return "", err
	}
	return "Reconnected this computer to the network (individual blocks stay in place)", f.save(s)
}

// Clear removes every rule llmantivirus added.
func (f *Firewall) Clear() (string, error) {
	if !config.IsAdmin() {
		return "", ErrNeedsAdmin
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.load()
	n := len(s.Blocks) + len(s.Ports)
	wasIso := s.Isolated
	old := s
	s = State{PFToken: old.PFToken, SavedPolicy: old.SavedPolicy}
	if err := apply(&s, change{op: "clear", old: &old}); err != nil {
		return "", err
	}
	d := fmt.Sprintf("Removed %d llmantivirus firewall rule(s)", n)
	if wasIso {
		d += " and reconnected to the network"
	}
	return d, f.save(State{})
}

type change struct {
	op    string
	addr  string
	proto string
	port  int
	old   *State
}

func sshClient() string {
	if c := strings.Fields(os.Getenv("SSH_CLIENT")); len(c) > 0 {
		if ip, err := cleanIP(c[0]); err == nil {
			return ip
		}
	}
	return ""
}

// HostIPs resolves a URL or host to IP addresses (for allow / protect lists).
func HostIPs(hostOrURL string) []string {
	h := hostOrURL
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	h = strings.SplitN(h, "/", 2)[0]
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	if h == "" {
		return nil
	}
	if ip := net.ParseIP(h); ip != nil {
		return []string{ip.String()}
	}
	addrs, err := net.LookupHost(h)
	if err != nil {
		return nil
	}
	return addrs
}

// IsLocal reports whether every address is loopback or private (a model
// server on this machine or the LAN), so isolation won't cut off the LLM.
func IsLocal(ips []string) bool {
	if len(ips) == 0 {
		return false
	}
	for _, s := range ips {
		ip := net.ParseIP(s)
		if ip == nil || !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || isCGNAT(ip)) {
			return false
		}
	}
	return true
}

// Tailscale and other CGNAT-range VPN addresses (100.64.0.0/10).
func isCGNAT(ip net.IP) bool {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n.Contains(ip)
}
