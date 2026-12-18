//go:build !darwin && !windows

package netsec

import (
	"os"
	"path/filepath"
)

// dnsmasq's configuration, including NetworkManager's private copy.
var dnsmasqFiles = []string{"/etc/dnsmasq.conf", "/etc/dnsmasq.d/*", "/etc/NetworkManager/dnsmasq.d/*",
	"/etc/NetworkManager/dnsmasq-shared.d/*"}

func read() State {
	var st State
	if b, err := os.ReadFile("/proc/net/route"); err == nil {
		st.Gateway, st.Iface = ParseProcRoute(string(b))
	}
	st.LocalIP = ifaceIPv4(st.Iface)
	if b, err := os.ReadFile("/proc/net/arp"); err == nil {
		st.Neighbors = ParseProcArp(string(b))
	}
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		st.Resolvers = ParseResolvConf(string(b))
	}
	for _, pat := range dnsmasqFiles {
		ms, _ := filepath.Glob(pat)
		for _, p := range ms {
			if b, err := os.ReadFile(p); err == nil {
				st.Zones = append(st.Zones, ParseDnsmasq(string(b), p)...)
			}
		}
	}
	return st
}
