//go:build windows

package firewall

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
	"unsafe"

	gnet "github.com/shirou/gopsutil/v4/net"
	"golang.org/x/sys/windows"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

const prefix = "llmantivirus"

func available() (bool, string) {
	if !sysutil.Which("powershell.exe") {
		return false, "PowerShell not found"
	}
	return true, ""
}

func ps(script string, env ...string) error {
	r := sysutil.PowerShell(60*time.Second, script, env...)
	if !r.OK() {
		return fmt.Errorf("windows firewall: %s", sysutil.Trim(r.Stderr+r.Stdout, 240))
	}
	return nil
}

const newRule = `New-NetFirewallRule -DisplayName $env:LLMAV_NAME -Group 'llmantivirus' -Direction $env:LLMAV_DIR -Action $env:LLMAV_ACTION`

func addRule(name, dir, action string, extra string, env ...string) error {
	env = append(env, "LLMAV_NAME="+name, "LLMAV_DIR="+dir, "LLMAV_ACTION="+action)
	return ps(newRule+" "+extra+" | Out-Null", env...)
}

func removeRules(pattern string) {
	_ = ps(`Get-NetFirewallRule -DisplayName $env:LLMAV_PAT -ErrorAction SilentlyContinue | Remove-NetFirewallRule`, "LLMAV_PAT="+pattern)
}

type profile struct {
	Name    string `json:"Name"`
	Enabled int    `json:"Enabled"`
}

// ensureEnabled turns any switched-off firewall profile back on (malware
// often disables the firewall) and remembers how it was.
func ensureEnabled(s *State) {
	r := sysutil.PowerShell(30*time.Second, `@(Get-NetFirewallProfile | Select-Object Name,@{n='Enabled';e={[int]$_.Enabled}}) | ConvertTo-Json -Compress`)
	var profs []profile
	if json.Unmarshal([]byte(strings.TrimSpace(r.Stdout)), &profs) != nil {
		return
	}
	for _, p := range profs {
		if p.Enabled == 1 {
			continue
		}
		if s.SavedPolicy == nil {
			s.SavedPolicy = map[string]string{}
		}
		if _, ok := s.SavedPolicy[p.Name]; !ok {
			s.SavedPolicy[p.Name] = "off"
		}
		_ = ps(`Set-NetFirewallProfile -Name $env:LLMAV_P -Enabled True`, "LLMAV_P="+p.Name)
	}
}

func restoreProfiles(s *State) {
	for name, v := range s.SavedPolicy {
		if v == "off" {
			_ = ps(`Set-NetFirewallProfile -Name $env:LLMAV_P -Enabled False`, "LLMAV_P="+name)
		}
	}
	s.SavedPolicy = nil
}

// complement returns the IPv4 ranges that exclude the allowed addresses, so
// one block rule can cover everything else (block rules beat allow rules, so
// an allow rule planted by malware can't punch through).
func complement(allow []string) string {
	var xs []uint32
	for _, a := range allow {
		if ip := net.ParseIP(a).To4(); ip != nil {
			xs = append(xs, binary.BigEndian.Uint32(ip))
		}
	}
	sort.Slice(xs, func(i, j int) bool { return xs[i] < xs[j] })
	str := func(v uint32) string {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, v)
		return net.IP(b).String()
	}
	var parts []string
	lo := uint64(0)
	for _, x := range xs {
		if uint64(x) > lo {
			parts = append(parts, str(uint32(lo))+"-"+str(x-1))
		}
		lo = uint64(x) + 1
	}
	if lo <= 0xFFFFFFFF {
		parts = append(parts, str(uint32(lo))+"-255.255.255.255")
	}
	parts = append(parts, "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
	return strings.Join(parts, ",")
}

func apply(s *State, ch change) error {
	switch ch.op {
	case "block":
		ensureEnabled(s)
		for _, d := range []string{"Outbound", "Inbound"} {
			if err := addRule(prefix+" block "+ch.addr, d, "Block", "-RemoteAddress $env:LLMAV_IP", "LLMAV_IP="+ch.addr); err != nil {
				return err
			}
		}
	case "unblock":
		removeRules(prefix + " block " + ch.addr)
	case "port":
		ensureEnabled(s)
		return addRule(fmt.Sprintf("%s listener %s %d", prefix, ch.proto, ch.port), "Inbound", "Block",
			"-Protocol $env:LLMAV_PROTO -LocalPort $env:LLMAV_PORT", "LLMAV_PROTO="+strings.ToUpper(ch.proto), fmt.Sprintf("LLMAV_PORT=%d", ch.port))
	case "unport":
		removeRules(fmt.Sprintf("%s listener %s %d", prefix, ch.proto, ch.port))
	case "isolate":
		ensureEnabled(s)
		ranges := complement(s.Allow)
		for _, d := range []string{"Outbound", "Inbound"} {
			if err := addRule(prefix+" isolate", d, "Block", "-RemoteAddress ($env:LLMAV_RANGES -split ',')", "LLMAV_RANGES="+ranges); err != nil {
				removeRules(prefix + " isolate")
				return err
			}
		}
		n := 0
		for _, c := range tcpConns() {
			if !contains(s.Allow, c.Raddr.IP) && c.Raddr.IP != "127.0.0.1" {
				n += dropConn(c)
			}
		}
	case "reconnect":
		removeRules(prefix + " isolate")
	case "clear":
		removeRules(prefix + " *")
		restoreProfiles(s)
	}
	return nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

var procSetTcpEntry = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("SetTcpEntry")

type mibTCPRow struct{ State, LocalAddr, LocalPort, RemoteAddr, RemotePort uint32 }

func tcpConns() []gnet.ConnectionStat {
	cs, _ := gnet.Connections("tcp4")
	var out []gnet.ConnectionStat
	for _, c := range cs {
		if c.Status == "ESTABLISHED" && c.Raddr.IP != "" {
			out = append(out, c)
		}
	}
	return out
}

func dropConn(c gnet.ConnectionStat) int {
	addr := func(s string) uint32 {
		ip := net.ParseIP(s).To4()
		if ip == nil {
			return 0
		}
		return binary.LittleEndian.Uint32(ip) // network byte order in memory
	}
	port := func(p uint32) uint32 { return (p>>8)&0xff | (p&0xff)<<8 }
	row := mibTCPRow{State: 12, LocalAddr: addr(c.Laddr.IP), LocalPort: port(c.Laddr.Port), RemoteAddr: addr(c.Raddr.IP), RemotePort: port(c.Raddr.Port)}
	if r, _, _ := procSetTcpEntry.Call(uintptr(unsafe.Pointer(&row))); r == 0 {
		return 1
	}
	return 0
}

// dropConnections resets established TCP connections to ip (Windows Firewall
// rules only stop new connections).
func dropConnections(ip string) int {
	n := 0
	for _, c := range tcpConns() {
		if c.Raddr.IP == ip {
			n += dropConn(c)
		}
	}
	return n
}
