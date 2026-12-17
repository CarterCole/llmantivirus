package netsec

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Parsers for each system's tools and files. They live outside the
// per-OS files so the tests run everywhere.

// ParseRouteGet reads macOS `route -n get default`.
func ParseRouteGet(out string) (gateway, iface string) {
	for _, ln := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(ln), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "gateway":
			if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
				gateway = a.String()
			}
		case "interface":
			iface = strings.TrimSpace(v)
		}
	}
	return gateway, iface
}

var arpLineRE = regexp.MustCompile(`\(([0-9a-fA-F.:]+)\) at (\S+) on (\S+)(.*)$`)

// ParseArpAn reads macOS / BSD `arp -an`.
func ParseArpAn(out string) []Neighbor {
	var ns []Neighbor
	for _, ln := range strings.Split(out, "\n") {
		m := arpLineRE.FindStringSubmatch(ln)
		if m == nil || NormMAC(m[2]) == "" {
			continue
		}
		ns = append(ns, Neighbor{IP: m[1], MAC: NormMAC(m[2]), Iface: m[3], Permanent: strings.Contains(m[4], "permanent")})
	}
	return ns
}

// ParseScutilDNS reads macOS `scutil --dns`: the default DNS servers, and
// the domains sent to their own servers. Only the first section counts
// (the second repeats it per interface).
func ParseScutilDNS(out string) (resolvers []string, zones []Zone) {
	type block struct {
		domain  string
		servers []string
	}
	var blocks []block
	var cur *block
	for _, ln := range strings.Split(out, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "DNS configuration (") {
			break
		}
		if strings.HasPrefix(t, "resolver #") {
			blocks = append(blocks, block{})
			cur = &blocks[len(blocks)-1]
			continue
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case k == "domain":
			cur.domain = strings.TrimSuffix(v, ".")
		case strings.HasPrefix(k, "nameserver["):
			cur.servers = append(cur.servers, v)
		}
	}
	for _, b := range blocks {
		switch {
		case b.domain == "":
			resolvers = append(resolvers, b.servers...)
		case len(b.servers) > 0:
			zones = append(zones, Zone{Domain: b.domain, Servers: b.servers})
		}
	}
	return resolvers, zones
}

// ParseProcRoute reads Linux /proc/net/route for the default route with
// the lowest metric.
func ParseProcRoute(out string) (gateway, iface string) {
	best := -1
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, _ := strconv.ParseUint(f[3], 16, 32)
		metric, _ := strconv.Atoi(f[6])
		if flags&0x2 == 0 || (best >= 0 && metric >= best) {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		gateway, iface, best = net.IPv4(b[3], b[2], b[1], b[0]).String(), f[0], metric
	}
	return gateway, iface
}

// ParseProcArp reads Linux /proc/net/arp.
func ParseProcArp(out string) []Neighbor {
	var ns []Neighbor
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[0] == "IP" {
			continue
		}
		flags, _ := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if flags&0x2 == 0 || NormMAC(f[3]) == "" { // ATF_COM: the entry is complete
			continue
		}
		ns = append(ns, Neighbor{IP: f[0], MAC: NormMAC(f[3]), Iface: f[5], Permanent: flags&0x4 != 0})
	}
	return ns
}

// ParseResolvConf reads the nameserver lines of /etc/resolv.conf.
func ParseResolvConf(out string) []string {
	var ns []string
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) >= 2 && f[0] == "nameserver" {
			ns = append(ns, f[1])
		}
	}
	return ns
}

// ParseDnsmasq reads dnsmasq's per-domain settings: server=/a.com/b.com/1.2.3.4
// sends lookups for those domains to a server; address=/a.com/1.2.3.4
// answers every name under them with one address.
func ParseDnsmasq(out, source string) []Zone {
	var zs []Zone
	for _, ln := range strings.Split(out, "\n") {
		t := strings.TrimSpace(ln)
		k, v, ok := strings.Cut(t, "=")
		if !ok || (k != "server" && k != "address" && k != "local") || !strings.HasPrefix(v, "/") {
			continue
		}
		parts := strings.Split(v[1:], "/")
		if len(parts) < 2 {
			continue
		}
		target := parts[len(parts)-1]
		if i := strings.IndexAny(target, "#@"); i >= 0 {
			target = target[:i]
		}
		if target == "" || k == "local" {
			continue // answered locally or never forwarded: nothing redirected
		}
		for _, d := range parts[:len(parts)-1] {
			if d == "" || d == "#" {
				continue
			}
			z := Zone{Domain: d, Source: source}
			if k == "address" {
				z.Answer = target
			} else {
				z.Servers = []string{target}
			}
			zs = append(zs, z)
		}
	}
	return zs
}

// ifaceIPv4 is the first IPv4 address of an interface.
func ifaceIPv4(name string) string {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	return ""
}

// MIB_IPNETROW: index, address length, 8 address bytes, IPv4 address, type.
const ipNetRowSize = 24

// parseIPNetTable reads a MIB_IPNETTABLE.
func parseIPNetTable(buf []byte) []Neighbor {
	if len(buf) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(buf))
	var ns []Neighbor
	for i := range n {
		row := buf[4+i*ipNetRowSize:]
		if len(row) < ipNetRowSize {
			break
		}
		alen := int(binary.LittleEndian.Uint32(row[4:]))
		typ := binary.LittleEndian.Uint32(row[20:])
		if alen != 6 || typ == 2 { // 2: invalid
			continue
		}
		mac := NormMAC(fmt.Sprintf("%x:%x:%x:%x:%x:%x", row[8], row[9], row[10], row[11], row[12], row[13]))
		if mac == "" {
			continue
		}
		ns = append(ns, Neighbor{IP: net.IP(row[16:20]).String(), MAC: mac,
			Iface: strconv.Itoa(int(binary.LittleEndian.Uint32(row))), Permanent: typ == 4})
	}
	return ns
}

// ParseScutilDict reads the top-level "key : value" lines of a scutil
// "show" dictionary.
func ParseScutilDict(out string) map[string]string {
	m := map[string]string{}
	for _, ln := range strings.Split(out, "\n") {
		if !strings.HasPrefix(ln, "  ") || strings.HasPrefix(ln, "   ") {
			continue
		}
		if k, v, ok := strings.Cut(strings.TrimSpace(ln), " : "); ok && !strings.HasPrefix(v, "<") {
			m[k] = v
		}
	}
	return m
}
