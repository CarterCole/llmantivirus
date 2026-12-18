// Package netsec looks for interception on the local network and in DNS:
// a device answering for the router (ARP spoofing), DNS servers that
// rewrite answers, domains whose lookups are sent to their own DNS server
// (per-domain "zone" redirects), and DNS servers that let DNS rebinding
// through.
package netsec

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/persist"
)

// Kind is the finding kind for these checks.
const Kind = "network"

// Neighbor is one ARP-table entry: an address on the local network and the
// hardware address that answers for it.
type Neighbor struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Iface     string `json:"iface"`
	Permanent bool   `json:"permanent,omitempty"`
}

// Zone is a domain whose lookups go somewhere other than the normal DNS
// servers.
type Zone struct {
	Domain  string   `json:"domain"`
	Servers []string `json:"servers,omitempty"`
	Answer  string   `json:"answer,omitempty"` // one fixed address for every name in the domain (dnsmasq address=)
	Source  string   `json:"source"`           // the file or setting it comes from
	File    bool     `json:"file,omitempty"`   // Source is a file holding only this redirect (/etc/resolver/DOMAIN)
}

// State is how this computer reaches the network right now.
type State struct {
	Iface      string `json:"iface,omitempty"` // interface of the default route
	LocalIP    string `json:"local_ip,omitempty"`
	Gateway    string `json:"gateway,omitempty"` // the router
	GatewayMAC string `json:"gateway_mac,omitempty"`
	// ConnectMAC is the router's hardware address as the system recorded it
	// when the network connected (macOS's ARPResolvedHardwareAddress).
	ConnectMAC string `json:"router_mac_at_connect,omitempty"`
	// ARPVisible: the live ARP table could be read. macOS hides it from
	// programs without Local Network access; then only ConnectMAC is known.
	ARPVisible bool       `json:"arp_visible"`
	Neighbors  []Neighbor `json:"neighbors,omitempty"`
	Resolvers  []string   `json:"resolvers,omitempty"` // default DNS servers
	Zones      []Zone     `json:"zones,omitempty"`
}

// Read looks at the network now.
func Read() State {
	st := read()
	finish(&st)
	return st
}

// finish normalises hardware addresses and picks out the router's.
func finish(st *State) {
	for i := range st.Neighbors {
		st.Neighbors[i].MAC = NormMAC(st.Neighbors[i].MAC)
	}
	st.GatewayMAC, st.ARPVisible = "", false
	st.ConnectMAC = NormMAC(st.ConnectMAC)
	for _, n := range st.Neighbors {
		if (st.Iface == "" || n.Iface == st.Iface) && !n.Permanent {
			st.ARPVisible = true
		}
		if n.IP == st.Gateway && (st.Iface == "" || n.Iface == st.Iface) && n.MAC != "" && st.GatewayMAC == "" {
			st.GatewayMAC = n.MAC
		}
	}
	if st.GatewayMAC == "" {
		st.GatewayMAC = st.ConnectMAC
	}
	var res []string
	for _, r := range st.Resolvers {
		if r != "" && !slices.Contains(res, r) {
			res = append(res, r)
		}
	}
	st.Resolvers = res
}

// NormMAC writes a hardware address as six lowercase two-digit groups
// ("0:1b:2" and "00-1B-02" both become "00:1b:02"). It returns "" for
// anything else, and for incomplete or all-zero entries.
func NormMAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '-' })
	if len(parts) != 6 {
		return ""
	}
	zero := true
	for i, p := range parts {
		if len(p) == 0 || len(p) > 2 || strings.Trim(p, "0123456789abcdef") != "" {
			return ""
		}
		if len(p) == 1 {
			parts[i] = "0" + p
		}
		if parts[i] != "00" {
			zero = false
		}
	}
	if zero {
		return ""
	}
	return strings.Join(parts, ":")
}

// group reports a broadcast or multicast hardware address.
func group(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	b, err := strconv.ParseUint(mac[:2], 16, 8)
	return err == nil && b&1 == 1
}

// ------------------------------------------------------------- the watcher

// Report is what one check saw.
type Report struct {
	State    State            `json:"state"`
	Probes   []Probe          `json:"dns_probes,omitempty"`
	Findings []*model.Finding `json:"findings"`
}

// Rebinding sums up the DNS servers' rebinding protection: "allowed" if
// any lets it through, "blocked" if every one that answered blocks it,
// "unknown" if none could be asked.
func (r Report) Rebinding() string {
	out := "unknown"
	for _, p := range r.Probes {
		switch p.Rebinding {
		case "allowed":
			return "allowed"
		case "blocked":
			out = "blocked"
		}
	}
	return out
}

type sample struct {
	net, mac string
	at       time.Time
}

// Watcher checks the network repeatedly. It remembers each router's
// hardware address between checks, and on disk between runs.
type Watcher struct {
	mu        sync.Mutex
	path      string
	known     map[string]map[string]float64 // router address → hardware address → first seen (unix seconds)
	prev      *sample
	probed    time.Time
	probedFor string

	read  func() State
	probe func(context.Context, []string) []Probe
}

// Settle is how long a new hardware address for a router has to stay in
// use before llmantivirus treats it as that router's (a replaced router).
const Settle = 7 * 24 * time.Hour

// ProbeEvery is how often the monitor asks the DNS servers its test
// questions when nothing changed.
const ProbeEvery = 30 * time.Minute

// NewWatcher keeps its record of routers in dir.
func NewWatcher(dir string) *Watcher {
	w := &Watcher{path: filepath.Join(dir, "network_routers.json"), known: map[string]map[string]float64{}, read: Read, probe: ProbeAll}
	if b, err := os.ReadFile(w.path); err == nil {
		_ = json.Unmarshal(b, &w.known)
	}
	return w
}

func (w *Watcher) save() {
	b, _ := json.MarshalIndent(w.known, "", "  ")
	_ = os.WriteFile(w.path, b, 0o600)
}

// Check reads the network and returns what looks wrong. DNS servers are
// asked their test questions when probe is set, when they changed, or
// when ProbeEvery has passed.
func (w *Watcher) Check(ctx context.Context, now time.Time, probe bool) Report {
	st := w.read()
	w.mu.Lock()
	rep := Report{State: st}
	if f := w.arp(st, now); f != nil {
		rep.Findings = append(rep.Findings, f)
	}
	servers := strings.Join(st.Resolvers, ",")
	due := probe || servers != w.probedFor || now.Sub(w.probed) >= ProbeEvery
	w.mu.Unlock()
	for _, z := range st.Zones {
		if f := ZoneFinding(z, st.Resolvers); f != nil {
			rep.Findings = append(rep.Findings, f)
		}
	}
	if due && len(st.Resolvers) > 0 {
		rep.Probes = w.probe(ctx, st.Resolvers)
		w.mu.Lock()
		w.probed, w.probedFor = now, servers
		w.mu.Unlock()
		for _, p := range rep.Probes {
			if f := DNSFinding(p); f != nil {
				rep.Findings = append(rep.Findings, f)
			}
		}
	}
	return rep
}

// arp judges the router's hardware address. Called with w.mu held.
func (w *Watcher) arp(st State, now time.Time) *model.Finding {
	gw, mac := st.Gateway, st.GatewayMAC
	if gw == "" || mac == "" {
		w.prev = nil
		return nil
	}
	net := st.Iface + "|" + st.LocalIP + "|" + gw
	var hits []model.Hit
	ev := map[string]any{"router": gw, "router_mac": mac, "interface": st.Iface, "this_computer": st.LocalIP}

	var others []string
	for _, n := range st.Neighbors {
		if n.Iface == st.Iface && n.MAC == mac && n.IP != gw && !n.Permanent && !group(n.MAC) {
			others = append(others, n.IP)
		}
	}
	if len(others) > 0 {
		sort.Strings(others)
		ev["same_mac_as_router"] = others
		hits = append(hits, model.Hit{Rule: "net.arp_gateway_shared", Score: 50,
			Detail: fmt.Sprintf("the router (%s) and %s answer from the same hardware address %s: the sign of a device on "+
				"the network posing as the router to read your traffic (ARP spoofing), unless %s is the router's own second address",
				gw, strings.Join(others, ", "), mac, map[bool]string{true: "that", false: "one of those"}[len(others) == 1])})
	}

	if p := w.prev; p != nil && p.net == net && p.mac != mac && now.Sub(p.at) <= 3*time.Minute {
		ev["router_mac_before"] = p.mac
		hits = append(hits, model.Hit{Rule: "net.arp_gateway_changed", Score: 50,
			Detail: fmt.Sprintf("the router's hardware address changed from %s to %s while this computer stayed connected "+
				"(%s on %s): something on the network has started answering for the router", p.mac, mac, st.LocalIP, st.Iface)})
	}
	if st.ConnectMAC != "" && st.ConnectMAC != mac {
		ev["router_mac_at_connect"] = st.ConnectMAC
		hits = append(hits, model.Hit{Rule: "net.arp_gateway_changed", Score: 50,
			Detail: fmt.Sprintf("the router answered from %s when this computer connected, but from %s now: something on "+
				"the network has started answering for the router", st.ConnectMAC, mac)})
	}
	w.prev = &sample{net: net, mac: mac, at: now}

	seen := w.known[gw]
	if seen == nil {
		w.known[gw] = map[string]float64{mac: float64(now.Unix())}
		w.save()
	} else if _, ok := seen[mac]; !ok || !trusted(seen, mac, now) {
		var before []string
		for m := range seen {
			if trusted(seen, m, now) {
				before = append(before, m)
			}
		}
		sort.Strings(before)
		ev["router_macs_known"] = before
		hits = append(hits, model.Hit{Rule: "net.arp_gateway_unfamiliar", Score: 20,
			Detail: fmt.Sprintf("the router at %s answers from %s, not the hardware address seen there before (%s); expected "+
				"if this is a different network that uses the same router address, or a new router", gw, mac, strings.Join(before, ", "))})
		if !ok {
			seen[mac] = float64(now.Unix())
			prune(seen, now)
			w.save()
		}
	}
	if len(hits) == 0 {
		return nil
	}
	var rules []string
	for _, h := range hits {
		rules = append(rules, strings.TrimPrefix(h.Rule, "net.arp_gateway_"))
	}
	ev["neighbors"] = neighborsOn(st)
	ev["user_steps"] = arpSteps
	key := "net:arp:" + gw + ":" + mac + ":" + strings.Join(rules, "+")
	return &model.Finding{Kind: Kind, Key: key, CacheKey: key, Title: "Router " + gw + " on " + st.Iface, Evidence: ev, Hits: hits}
}

var arpSteps = []string{
	"If you just replaced your router or joined another network, this is expected: dismiss the alert.",
	"Otherwise, someone on this network may be reading your traffic: disconnect from it (turn Wi-Fi off) and don't sign in to anything until you're on a network you trust or a VPN.",
}

// trusted: the first hardware address seen for a router, or one that has
// been seen for longer than Settle.
func trusted(seen map[string]float64, mac string, now time.Time) bool {
	first, ok := seen[mac]
	if !ok {
		return false
	}
	if now.Sub(time.Unix(int64(first), 0)) >= Settle {
		return true
	}
	for _, t := range seen {
		if t < first {
			return false
		}
	}
	return true
}

// prune keeps the record of one router address small (travellers meet
// many routers at 192.168.1.1).
func prune(seen map[string]float64, now time.Time) {
	const keep = 32
	for len(seen) > keep {
		oldest, at := "", 0.0
		for m, t := range seen {
			if trusted(seen, m, now) && len(seen) > 1 && (oldest == "" || t < at) {
				oldest, at = m, t
			}
		}
		if oldest == "" {
			return
		}
		delete(seen, oldest)
	}
}

func neighborsOn(st State) []string {
	var out []string
	for _, n := range st.Neighbors {
		if n.Iface == st.Iface && !group(n.MAC) {
			out = append(out, n.IP+" "+n.MAC)
			if len(out) == 40 {
				break
			}
		}
	}
	return out
}

// ---------------------------------------------------------------- zones

// Domains that are never on the internet, so sending them to their own DNS
// server is normal (VPNs, local tools, reverse lookups).
var reservedZone = map[string]bool{"local": true, "localhost": true, "localdomain": true, "lan": true, "home": true,
	"internal": true, "intranet": true, "corp": true, "private": true, "test": true, "invalid": true, "example": true,
	"arpa": true, "onion": true, "alt": true, "home.arpa": true}

// Common public top-level domains: a redirect for one of these sends a
// whole slice of the internet to another DNS server.
var publicTLD = map[string]bool{}

func init() {
	for _, t := range strings.Fields(`com net org edu gov mil int io co ai app dev me info biz us uk ca au de fr jp cn ru in br
		it es nl se no ch eu tv cc xyz online site shop store cloud tech page google apple microsoft amazon bank money`) {
		publicTLD[t] = true
	}
}

func loopback(servers []string) bool {
	if len(servers) == 0 {
		return false
	}
	for _, s := range servers {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.IsLoopback() {
			return false
		}
	}
	return true
}

// ZoneFinding judges one per-domain DNS setting. Redirects for sign-in,
// update and security sites, and for whole public top-level domains, are
// flagged; VPN and company domains are normal.
func ZoneFinding(z Zone, defaults []string) *model.Finding {
	d := strings.ToLower(strings.Trim(z.Domain, ". "))
	if d == "" || reservedZone[d] || strings.HasSuffix(d, ".arpa") || strings.HasSuffix(d, ".local") {
		return nil
	}
	to := strings.Join(z.Servers, ", ")
	if z.Answer != "" {
		to = z.Answer
	}
	if to == "" {
		return nil
	}
	var hit model.Hit
	switch {
	case persist.SensitiveHost(d) && z.Answer != "":
		hit = model.Hit{Rule: "net.dns_zone_redirect", Score: 60,
			Detail: fmt.Sprintf("every name under %s is answered with %s by %s: a way to send you to fake sign-in or update sites", d, z.Answer, z.Source)}
	case persist.SensitiveHost(d):
		hit = model.Hit{Rule: "net.dns_zone_redirect", Score: 60,
			Detail: fmt.Sprintf("lookups for %s go to %s instead of your normal DNS servers (set in %s): a way to send you to fake sign-in or update sites", d, to, z.Source)}
	case !strings.Contains(d, ".") && publicTLD[d] && (loopback(z.Servers) || z.Answer != "" && loopback([]string{z.Answer})):
		hit = model.Hit{Rule: "net.dns_zone_redirect", Score: 25,
			Detail: fmt.Sprintf("every .%s name is looked up at %s on this computer (set in %s): usually a local development tool, but it hides the real .%s sites", d, to, z.Source, d)}
	case !strings.Contains(d, ".") && publicTLD[d]:
		hit = model.Hit{Rule: "net.dns_zone_redirect", Score: 60,
			Detail: fmt.Sprintf("every .%s name is looked up at %s instead of your normal DNS servers (set in %s)", d, to, z.Source)}
	default:
		return nil
	}
	key := "net:zone:" + d + ":" + to
	f := &model.Finding{Kind: Kind, Key: key, CacheKey: key, Title: "DNS for " + d + " redirected", Hits: []model.Hit{hit},
		Evidence: map[string]any{"domain": d, "servers": z.Servers, "answer": z.Answer, "set_in": z.Source, "normal_dns_servers": defaults,
			"user_steps": []string{"If you didn't set this up (a VPN or work profile can), remove it: " + removeHint(z)}}}
	if z.File {
		f.AddArtifact(model.Artifact{Kind: model.KindFile, Path: z.Source, Label: "DNS redirect for " + d})
	}
	return f
}

func removeHint(z Zone) string {
	switch {
	case z.File:
		return "delete " + z.Source + " (sudo rm " + z.Source + ")"
	case strings.HasPrefix(z.Source, `HKLM\`):
		return "delete the Name Resolution Policy rule at " + z.Source + " (or Group Policy → DNS Client → NRPT)"
	case strings.HasPrefix(z.Source, "/"):
		return "delete the line from " + z.Source + " and restart dnsmasq"
	}
	return "check System Settings → VPN and Privacy & Security → Profiles"
}

// SummaryHits lists a report's hits, strongest first, for display.
func SummaryHits(fs []*model.Finding) []model.Hit {
	var out []model.Hit
	for _, f := range fs {
		out = append(out, f.TopHits()...)
	}
	slices.SortStableFunc(out, func(a, b model.Hit) int { return b.Score - a.Score })
	return out
}
