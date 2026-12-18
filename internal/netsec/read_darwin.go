//go:build darwin

package netsec

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

func read() State {
	var st State
	st.Gateway, st.Iface = ParseRouteGet(sysutil.Run(5*time.Second, "/sbin/route", "-n", "get", "default").Stdout)
	st.LocalIP = ifaceIPv4(st.Iface)
	st.Neighbors = ParseArpAn(sysutil.Run(5*time.Second, "/usr/sbin/arp", "-an").Stdout)
	// The router's address as recorded when the network connected: readable
	// even when macOS hides the live ARP table from this program.
	g := ParseScutilDict(sysutil.RunEnv(5*time.Second, nil, []byte("show State:/Network/Global/IPv4\n"), "/usr/sbin/scutil").Stdout)
	if sid := g["PrimaryService"]; sid != "" && !strings.ContainsAny(sid, " /\n") {
		v := ParseScutilDict(sysutil.RunEnv(5*time.Second, nil, []byte("show State:/Network/Service/"+sid+"/IPv4\n"), "/usr/sbin/scutil").Stdout)
		if v["ARPResolvedIPAddress"] == st.Gateway {
			st.ConnectMAC = v["ARPResolvedHardwareAddress"]
		}
	}
	st.Resolvers, st.Zones = ParseScutilDNS(sysutil.Run(5*time.Second, "/usr/sbin/scutil", "--dns").Stdout)
	for i, z := range st.Zones {
		p := filepath.Join("/etc/resolver", z.Domain)
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			st.Zones[i].Source, st.Zones[i].File = p, true
		} else {
			st.Zones[i].Source = "network settings (a VPN, configuration profile or app)"
		}
	}
	return st
}
