package netsec

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/CarterCole/llmantivirus/internal/model"
)

const arpOut = `? (192.168.86.1) at 7c:2e:bd:77:df:11 on en0 ifscope [ethernet]
? (192.168.86.21) at 70:2a:d5:8c:2e:3 on en0 ifscope [ethernet]
? (192.168.86.40) at (incomplete) on en0 ifscope [ethernet]
? (192.168.86.229) at 4a:8b:e8:82:d2:44 on en0 ifscope permanent [ethernet]
? (192.168.97.0) at 86:2f:57:4a:7c:68 on bridge104 ifscope permanent [bridge]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
`

const scutilOut = `
DNS configuration

resolver #1
  search domain[0] : tail1234.ts.net
  nameserver[0] : 100.100.100.100
  nameserver[1] : fd7a:115c:a1e0::53
  if_index : 59 (utun10)
  flags    : Supplemental, Request A records, Request AAAA records
  order    : 101400

resolver #2
  nameserver[0] : 192.168.86.1
  if_index : 14 (en0)
  flags    : Request A records
  order    : 200000

resolver #3
  domain   : lan.
  nameserver[0] : 100.100.100.100

resolver #4
  domain   : local
  flags    : Request A records

resolver #5
  domain   : apple.com
  nameserver[0] : 203.0.113.9

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.86.1
  if_index : 14 (en0)
`

func TestParseMac(t *testing.T) {
	gw, ifc := ParseRouteGet("   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.86.1\n  interface: en0\n")
	if gw != "192.168.86.1" || ifc != "en0" {
		t.Fatalf("route: %q %q", gw, ifc)
	}
	if gw, _ := ParseRouteGet("    gateway: index: 26\n  interface: utun3\n"); gw != "" {
		t.Errorf("a VPN's link gateway isn't a router address: %q", gw)
	}
	ns := ParseArpAn(arpOut)
	if len(ns) != 5 {
		t.Fatalf("want 5 complete entries, got %+v", ns)
	}
	if ns[1].MAC != "70:2a:d5:8c:2e:03" {
		t.Errorf("short groups are padded: %q", ns[1].MAC)
	}
	if !ns[2].Permanent || ns[3].Iface != "bridge104" {
		t.Errorf("flags: %+v", ns)
	}
	res, zones := ParseScutilDNS(scutilOut)
	if !slices.Equal(res, []string{"100.100.100.100", "fd7a:115c:a1e0::53", "192.168.86.1"}) {
		t.Errorf("resolvers: %v", res)
	}
	if len(zones) != 2 || zones[0].Domain != "lan" || zones[1].Domain != "apple.com" || zones[1].Servers[0] != "203.0.113.9" {
		t.Errorf("zones (mDNS's local has no server and is skipped): %+v", zones)
	}
}

func TestParseLinux(t *testing.T) {
	route := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
		"eth0\t00000000\t FE01A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	route = strings.Replace(route, "\t FE01A8C0", "\tFE01A8C0", 1)
	if gw, ifc := ParseProcRoute(route); gw != "192.168.1.254" || ifc != "eth0" {
		t.Errorf("lowest-metric default route: %q %q", gw, ifc)
	}
	arp := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.168.1.254    0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n" +
		"192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n" +
		"192.168.1.7      0x1         0x6         11:22:33:44:55:66     *        eth0\n"
	ns := ParseProcArp(arp)
	if len(ns) != 2 || ns[0].MAC != "aa:bb:cc:dd:ee:ff" || !ns[1].Permanent {
		t.Errorf("proc arp: %+v", ns)
	}
	if got := ParseResolvConf("# x\nnameserver 127.0.0.53\noptions edns0\nnameserver 1.1.1.1\n"); !slices.Equal(got, []string{"127.0.0.53", "1.1.1.1"}) {
		t.Errorf("resolv.conf: %v", got)
	}
	zs := ParseDnsmasq("server=/corp.example/10.0.0.53\naddress=/paypal.com/www.paypal.com/203.0.113.5\nlocal=/lan/\nserver=8.8.8.8\n# server=/x.com/1.1.1.1\n", "/etc/dnsmasq.d/x.conf")
	if len(zs) != 3 || zs[0].Servers[0] != "10.0.0.53" || zs[1].Answer != "203.0.113.5" || zs[2].Domain != "www.paypal.com" {
		t.Errorf("dnsmasq: %+v", zs)
	}
}

func TestParseIPNetTable(t *testing.T) {
	row := func(idx uint32, mac []byte, ip [4]byte, typ uint32) []byte {
		b := make([]byte, ipNetRowSize)
		binary.LittleEndian.PutUint32(b, idx)
		binary.LittleEndian.PutUint32(b[4:], uint32(len(mac)))
		copy(b[8:], mac)
		copy(b[16:], ip[:])
		binary.LittleEndian.PutUint32(b[20:], typ)
		return b
	}
	buf := binary.LittleEndian.AppendUint32(nil, 3)
	buf = append(buf, row(7, []byte{0xaa, 0xbb, 0x0c, 0xdd, 0xee, 0x0f}, [4]byte{192, 168, 1, 1}, 3)...)
	buf = append(buf, row(7, []byte{0, 0, 0, 0, 0, 0}, [4]byte{192, 168, 1, 2}, 3)...)
	buf = append(buf, row(9, []byte{1, 2, 3, 4, 5, 6}, [4]byte{10, 0, 0, 1}, 4)...)
	ns := parseIPNetTable(buf)
	if len(ns) != 2 || ns[0] != (Neighbor{IP: "192.168.1.1", MAC: "aa:bb:0c:dd:ee:0f", Iface: "7"}) || !ns[1].Permanent {
		t.Errorf("ipnettable: %+v", ns)
	}
	if parseIPNetTable(buf[:30]) != nil && len(parseIPNetTable(buf[:30])) != 1 {
		t.Error("a short buffer must not be read past its end")
	}
}

func TestNormMAC(t *testing.T) {
	for in, want := range map[string]string{"7C-2E-BD-77-DF-11": "7c:2e:bd:77:df:11", "0:1b:2:3:4:5": "00:1b:02:03:04:05",
		"(incomplete)": "", "00:00:00:00:00:00": "", "1:2:3:4:5": "", "zz:2:3:4:5:6": ""} {
		if got := NormMAC(in); got != want {
			t.Errorf("NormMAC(%q) = %q, want %q", in, got, want)
		}
	}
}

// ------------------------------------------------------------------ ARP

const router, routerMAC, spoofMAC = "192.168.86.1", "7c:2e:bd:77:df:11", "de:ad:be:ef:00:01"

func lan(gwMAC string, extra ...Neighbor) State {
	st := State{Iface: "en0", LocalIP: "192.168.86.229", Gateway: router,
		Neighbors: append([]Neighbor{{IP: router, MAC: gwMAC, Iface: "en0"}, {IP: "192.168.86.21", MAC: "70:2a:d5:8c:2e:03", Iface: "en0"},
			{IP: "192.168.86.229", MAC: "4a:8b:e8:82:d2:44", Iface: "en0", Permanent: true}}, extra...)}
	finish(&st)
	return st
}

func watcher(t *testing.T, states ...State) (*Watcher, func(time.Time) Report) {
	w := NewWatcher(t.TempDir())
	i := 0
	w.read = func() State { s := states[min(i, len(states)-1)]; i++; return s }
	w.probe = func(context.Context, []string) []Probe { return nil }
	return w, func(now time.Time) Report { return w.Check(context.Background(), now, false) }
}

func rules(fs []*model.Finding) []string {
	var out []string
	for _, f := range fs {
		for _, h := range f.Hits {
			out = append(out, h.Rule)
		}
	}
	slices.Sort(out)
	return out
}

func TestARPQuietNetwork(t *testing.T) {
	_, check := watcher(t, lan(routerMAC))
	t0 := time.Now()
	for i := range 5 {
		if r := check(t0.Add(time.Duration(i) * 30 * time.Second)); len(r.Findings) != 0 {
			t.Fatalf("a steady network raised %v", rules(r.Findings))
		}
	}
}

func TestARPSpoofWhileConnected(t *testing.T) {
	spoofed := lan(spoofMAC, Neighbor{IP: "192.168.86.66", MAC: spoofMAC, Iface: "en0"})
	_, check := watcher(t, lan(routerMAC), spoofed)
	t0 := time.Now()
	check(t0)
	r := check(t0.Add(30 * time.Second))
	got := rules(r.Findings)
	want := []string{"net.arp_gateway_changed", "net.arp_gateway_shared", "net.arp_gateway_unfamiliar"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	f := r.Findings[0]
	if f.Score() < 90 || f.Kind != Kind || len(f.Artifacts) != 0 {
		t.Errorf("score %d kind %s artifacts %v", f.Score(), f.Kind, f.Artifacts)
	}
	if !strings.Contains(f.Hits[0].Detail, "192.168.86.66") {
		t.Errorf("detail should name the impersonator: %s", f.Hits[0].Detail)
	}
}

func TestARPSharedAloneAlerts(t *testing.T) {
	// Poisoned before llmantivirus ever looked: the impostor's own address
	// still gives it away.
	_, check := watcher(t, lan(spoofMAC, Neighbor{IP: "192.168.86.66", MAC: spoofMAC, Iface: "en0"}))
	r := check(time.Now())
	if got := rules(r.Findings); !slices.Equal(got, []string{"net.arp_gateway_shared"}) || r.Findings[0].Score() < 50 {
		t.Fatalf("got %v", got)
	}
}

func TestARPOtherNetworkSameAddress(t *testing.T) {
	// A café router at the same address as the home router, joined hours
	// later: worth a note, not an alert.
	cafe := lan("11:22:33:44:55:66")
	cafe.LocalIP = "192.168.86.40"
	w, check := watcher(t, lan(routerMAC), cafe)
	t0 := time.Now()
	check(t0)
	r := check(t0.Add(5 * time.Hour))
	if got := rules(r.Findings); !slices.Equal(got, []string{"net.arp_gateway_unfamiliar"}) || r.Findings[0].Score() >= 40 {
		t.Fatalf("got %v", got)
	}
	// After a week the new router is simply known (a replaced router).
	if r := check(t0.Add(Settle + 6*time.Hour)); len(r.Findings) != 0 {
		t.Errorf("a router seen for a week should be trusted, got %v", rules(r.Findings))
	}
	// And the record survives a restart.
	w2 := NewWatcher(filepath.Dir(w.path)) // not a "/" suffix: Windows paths use \
	if len(w2.known[router]) != 2 {
		t.Errorf("record not saved: %v", w2.known)
	}
}

func TestARPIgnoresOtherInterfacesAndMulticast(t *testing.T) {
	st := lan(routerMAC, Neighbor{IP: "192.168.97.0", MAC: routerMAC, Iface: "bridge104"},
		Neighbor{IP: "224.0.0.251", MAC: "01:00:5e:00:00:fb", Iface: "en0", Permanent: true})
	_, check := watcher(t, st)
	if r := check(time.Now()); len(r.Findings) != 0 {
		t.Errorf("got %v", rules(r.Findings))
	}
	_, check = watcher(t, State{Iface: "utun3", Gateway: ""})
	if r := check(time.Now()); len(r.Findings) != 0 {
		t.Errorf("no router (full-tunnel VPN): got %v", rules(r.Findings))
	}
}

// ------------------------------------------------------------------ zones

func TestZones(t *testing.T) {
	cases := []struct {
		z     Zone
		score int
	}{
		{Zone{Domain: "apple.com", Servers: []string{"203.0.113.9"}, Source: "/etc/resolver/apple.com", File: true}, 60},
		{Zone{Domain: "login.microsoftonline.com.", Servers: []string{"10.1.1.1"}, Source: "x"}, 60},
		{Zone{Domain: "paypal.com", Answer: "203.0.113.5", Source: "/etc/dnsmasq.d/x.conf"}, 60},
		{Zone{Domain: "com", Servers: []string{"203.0.113.9"}, Source: "x"}, 60},
		{Zone{Domain: "dev", Servers: []string{"127.0.0.1"}, Source: "/etc/resolver/dev", File: true}, 25},
		{Zone{Domain: "corp.example.com", Servers: []string{"10.0.0.53"}, Source: "vpn"}, 0},
		{Zone{Domain: "tail1234.ts.net", Servers: []string{"100.100.100.100"}, Source: "vpn"}, 0},
		{Zone{Domain: "lan", Servers: []string{"100.100.100.100"}, Source: "vpn"}, 0},
		{Zone{Domain: "86.168.192.in-addr.arpa", Servers: []string{"192.168.86.1"}, Source: "vpn"}, 0},
		{Zone{Domain: "test", Servers: []string{"127.0.0.1"}, Source: "/etc/resolver/test", File: true}, 0},
		{Zone{Domain: "apple.com", Source: "nothing set"}, 0},
	}
	for _, c := range cases {
		f := ZoneFinding(c.z, []string{"192.168.86.1"})
		got := 0
		if f != nil {
			got = f.Score()
		}
		if got != c.score {
			t.Errorf("%s → %v: score %d, want %d", c.z.Domain, c.z.Servers, got, c.score)
		}
	}
	f := ZoneFinding(cases[0].z, nil)
	if len(f.Artifacts) != 1 || f.Artifacts[0].Kind != model.KindFile || f.Artifacts[0].Path != "/etc/resolver/apple.com" {
		t.Errorf("an /etc/resolver file can be quarantined: %+v", f.Artifacts)
	}
	if f := ZoneFinding(cases[1].z, nil); len(f.Artifacts) != 0 {
		t.Error("a setting that isn't its own file has nothing to quarantine")
	}
}

// ------------------------------------------------------------------- DNS

type fakeDNS map[string][]string // name → answers; "!" = SERVFAIL, "x" = no reply

func (f fakeDNS) query(_ context.Context, _, name string) (dnsmessage.RCode, []netip.Addr, error) {
	ans, ok := f[name]
	if strings.HasPrefix(name, "nx-") {
		ans, ok = f["madeup"]
	}
	if !ok {
		return dnsmessage.RCodeNameError, nil, nil
	}
	if len(ans) == 1 && ans[0] == "x" {
		return 0, nil, errors.New("no answer")
	}
	if len(ans) == 1 && ans[0] == "!" {
		return dnsmessage.RCodeServerFailure, nil, nil
	}
	var out []netip.Addr
	for _, a := range ans {
		out = append(out, netip.MustParseAddr(a))
	}
	return dnsmessage.RCodeSuccess, out, nil
}

func honest() fakeDNS {
	return fakeDNS{"accounts.google.com": {"142.250.113.84"}, "appleid.apple.com": {"17.32.194.2"},
		"login.microsoftonline.com": {"20.190.151.7"}, "github.com": {"140.82.114.4"}}
}

func TestProbeHonestServer(t *testing.T) {
	d := honest()
	d["localtest.me"], d["10.0.0.1.sslip.io"], d["192.168.0.1.nip.io"] = []string{"127.0.0.1"}, []string{"10.0.0.1"}, []string{"192.168.0.1"}
	p := ProbeServer(context.Background(), "192.168.86.1", d.query)
	if !p.Answered || p.Rebinding != "allowed" || DNSFinding(p) != nil {
		t.Errorf("honest server without rebinding protection: %+v", p)
	}
	d = honest()
	d["localtest.me"], d["10.0.0.1.sslip.io"] = []string{}, []string{"!"}
	if p := ProbeServer(context.Background(), "9.9.9.9", d.query); p.Rebinding != "blocked" {
		t.Errorf("filtered private answers mean protection: %+v", p)
	}
	d["localtest.me"] = []string{"0.0.0.0"}
	if p := ProbeServer(context.Background(), "9.9.9.9", d.query); p.Rebinding != "blocked" {
		t.Errorf("0.0.0.0 is a blocker's answer, not a rebinding: %+v", p)
	}
}

func TestProbeHijackingServer(t *testing.T) {
	d := honest()
	d["madeup"] = []string{"92.242.140.21"}
	d["accounts.google.com"] = []string{"192.168.86.66"}
	p := ProbeServer(context.Background(), "192.168.86.1", d.query)
	f := DNSFinding(p)
	if f == nil || !slices.Equal(rules([]*model.Finding{f}), []string{"net.dns_nxdomain_hijack", "net.dns_private_answer"}) {
		t.Fatalf("got %+v", f)
	}
	if f.Score() < 75 || !strings.Contains(f.Hits[0].Detail, "accounts.google.com") {
		t.Errorf("score %d: %s", f.Score(), f.Hits[0].Detail)
	}
	d = honest()
	d["madeup"] = []string{"92.242.140.21"}
	if f := DNSFinding(ProbeServer(context.Background(), "x", d.query)); f == nil || f.Score() >= 40 {
		t.Errorf("an ISP's ad redirect alone stays below the alert line: %+v", f)
	}
}

func TestProbeUnreachable(t *testing.T) {
	d := fakeDNS{}
	for _, n := range append(append([]string{"madeup"}, probeSites...), rebindNames...) {
		d[n] = []string{"x"}
	}
	p := ProbeServer(context.Background(), "10.9.9.9", d.query)
	if p.Answered || p.Error == "" || p.Rebinding != "unknown" || DNSFinding(p) != nil {
		t.Errorf("got %+v", p)
	}
}

func TestParseAnswer(t *testing.T) {
	qn := dnsmessage.MustNewName("github.com.")
	reply := func(id uint16, name string, a [4]byte) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true})
		_ = b.StartQuestions()
		_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
		_ = b.StartAnswers()
		_ = b.CNAMEResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("lb.github.com.")})
		_ = b.AResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("lb.github.com."), Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.AResource{A: a})
		m, _ := b.Finish()
		return m
	}
	rc, addrs, ok := parseAnswer(reply(7, "GitHub.com.", [4]byte{140, 82, 114, 4}), 7, qn)
	if !ok || rc != dnsmessage.RCodeSuccess || len(addrs) != 1 || addrs[0].String() != "140.82.114.4" {
		t.Errorf("got %v %v %v", rc, addrs, ok)
	}
	if _, _, ok := parseAnswer(reply(8, "github.com.", [4]byte{1, 2, 3, 4}), 7, qn); ok {
		t.Error("a reply with another ID must be ignored")
	}
	if _, _, ok := parseAnswer(reply(7, "evil.com.", [4]byte{1, 2, 3, 4}), 7, qn); ok {
		t.Error("a reply to another question must be ignored")
	}
	if _, _, ok := parseAnswer([]byte{0, 7, 0x80}, 7, qn); ok {
		t.Error("garbage must be ignored")
	}
}

func TestCheckProbesWhenServersChange(t *testing.T) {
	a, b := lan(routerMAC), lan(routerMAC)
	a.Resolvers, b.Resolvers = []string{"192.168.86.1"}, []string{"203.0.113.53"}
	w, _ := watcher(t, a, a, b)
	n := 0
	w.probe = func(_ context.Context, s []string) []Probe { n++; return []Probe{{Server: s[0], Answered: true}} }
	t0 := time.Now()
	for i := range 3 {
		w.Check(context.Background(), t0.Add(time.Duration(i)*time.Minute), false)
	}
	if n != 2 {
		t.Errorf("probed %d times: want once at start and once when the servers changed", n)
	}
	w.Check(context.Background(), t0.Add(ProbeEvery+time.Hour), false)
	if n != 3 {
		t.Errorf("should probe again after %s", ProbeEvery)
	}
}

func TestReportRebinding(t *testing.T) {
	for want, ps := range map[string][]Probe{
		"allowed": {{Rebinding: "blocked"}, {Rebinding: "allowed"}},
		"blocked": {{Rebinding: "blocked"}, {Rebinding: "unknown"}},
		"unknown": {{Rebinding: "unknown"}},
	} {
		if got := (Report{Probes: ps}).Rebinding(); got != want {
			t.Errorf("%v → %s, want %s", ps, got, want)
		}
	}
}

func TestARPHiddenUsesConnectAddress(t *testing.T) {
	st := State{Iface: "en0", LocalIP: "192.168.86.229", Gateway: router, ConnectMAC: routerMAC,
		Neighbors: []Neighbor{{IP: "192.168.86.229", MAC: "4a:8b:e8:82:d2:44", Iface: "en0", Permanent: true}}}
	finish(&st)
	if st.ARPVisible || st.GatewayMAC != routerMAC {
		t.Fatalf("hidden table: %+v", st)
	}
	d := ParseScutilDict("<dictionary> {\n  ARPResolvedHardwareAddress : 7c:2e:bd:77:df:11\n  ARPResolvedIPAddress : 192.168.86.1\n  Addresses : <array> {\n    0 : 192.168.86.229\n  }\n}\n")
	if d["ARPResolvedHardwareAddress"] != routerMAC || d["ARPResolvedIPAddress"] != router || d["0"] != "" {
		t.Errorf("scutil dict: %v", d)
	}
	// Live table visible and disagreeing with the address at connect time.
	live := lan(spoofMAC)
	live.ConnectMAC = routerMAC
	finish(&live)
	_, check := watcher(t, live)
	if got := rules(check(time.Now()).Findings); !slices.Contains(got, "net.arp_gateway_changed") {
		t.Errorf("got %v", got)
	}
}
