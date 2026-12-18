package netsec

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/CarterCole/llmantivirus/internal/model"
)

// Sign-in and update sites whose answers must be internet addresses.
var probeSites = []string{"accounts.google.com", "appleid.apple.com", "login.microsoftonline.com", "github.com"}

// Public names that deliberately resolve to private addresses. A DNS server
// that protects against rebinding refuses to pass these answers on.
var rebindNames = []string{"localtest.me", "10.0.0.1.sslip.io", "192.168.0.1.nip.io"}

// Probe is what one DNS server said to the test questions.
type Probe struct {
	Server    string              `json:"server"`
	Answered  bool                `json:"answered"`
	MadeUp    string              `json:"made_up_name"`
	MadeUpTo  []string            `json:"made_up_answer,omitempty"`  // addresses given for a name that doesn't exist
	Private   map[string][]string `json:"private_answers,omitempty"` // sign-in site → private addresses
	Rebinding string              `json:"rebinding"`                 // allowed, blocked or unknown
	RebindBy  string              `json:"rebinding_name,omitempty"`  // the name that got through
	Error     string              `json:"error,omitempty"`
}

// QueryTimeout bounds each test question.
var QueryTimeout = 2500 * time.Millisecond

// ProbeAll asks up to three DNS servers the test questions, in parallel.
func ProbeAll(ctx context.Context, servers []string) []Probe {
	var use []string
	for _, s := range servers {
		a, err := netip.ParseAddr(s)
		if err != nil || a.IsUnspecified() || siteLocalDefault(a) {
			continue
		}
		use = append(use, s)
		if len(use) == 3 {
			break
		}
	}
	out := make([]Probe, len(use))
	var wg sync.WaitGroup
	for i, s := range use {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = ProbeServer(ctx, s, Query)
		}()
	}
	wg.Wait()
	return out
}

// Windows lists fec0:0:0:ffff::1-3 as DNS servers on adapters with no IPv6
// DNS: placeholders, not servers.
func siteLocalDefault(a netip.Addr) bool {
	return netip.MustParsePrefix("fec0::/10").Contains(a)
}

// QueryFunc asks server for the A records of name.
type QueryFunc func(ctx context.Context, server, name string) (dnsmessage.RCode, []netip.Addr, error)

// ProbeServer asks one server: a made-up name, the sign-in sites, and the
// rebinding test names.
func ProbeServer(ctx context.Context, server string, q QueryFunc) Probe {
	p := Probe{Server: server, MadeUp: madeUpName(), Rebinding: "unknown"}
	type result struct {
		name  string
		rcode dnsmessage.RCode
		addrs []netip.Addr
		err   error
	}
	names := append(append([]string{p.MadeUp}, probeSites...), rebindNames...)
	res := make([]result, len(names))
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rc, addrs, err := q(ctx, server, n)
			res[i] = result{n, rc, addrs, err}
		}()
	}
	wg.Wait()
	var errs []string
	for i, r := range res {
		if r.err != nil {
			if !strings.Contains(strings.Join(errs, "; "), r.err.Error()) {
				errs = append(errs, r.err.Error())
			}
			continue
		}
		p.Answered = true
		switch {
		case i == 0:
			for _, a := range r.addrs {
				p.MadeUpTo = append(p.MadeUpTo, a.String())
			}
		case i <= len(probeSites):
			for _, a := range r.addrs {
				if notInternet(a) && !a.IsUnspecified() {
					if p.Private == nil {
						p.Private = map[string][]string{}
					}
					p.Private[r.name] = append(p.Private[r.name], a.String())
				}
			}
		default:
			// SERVFAIL says nothing: the test name's own DNS may be down.
			if p.Rebinding == "allowed" || r.rcode == dnsmessage.RCodeServerFailure {
				continue
			}
			p.Rebinding = "blocked"
			for _, a := range r.addrs {
				if notInternet(a) && !a.IsUnspecified() {
					p.Rebinding, p.RebindBy = "allowed", r.name
				}
			}
		}
	}
	if !p.Answered && len(errs) > 0 {
		p.Error = errs[0]
	}
	return p
}

func madeUpName() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "nx-" + hex.EncodeToString(b) + ".com"
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// notInternet: loopback, private, link-local, CGNAT or unspecified.
func notInternet(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified() || cgnat.Contains(a)
}

// Query asks server (port 53, UDP) for name's A records, bypassing the
// hosts file and the system cache.
func Query(ctx context.Context, server, name string) (dnsmessage.RCode, []netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	qn, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return 0, nil, err
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: qn, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	msg, err := b.Finish()
	if err != nil {
		return 0, nil, err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	dl, _ := ctx.Deadline()
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(msg); err != nil {
		return 0, nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return 0, nil, fmt.Errorf("no answer from %s", server)
			}
			return 0, nil, err
		}
		rc, addrs, ok := parseAnswer(buf[:n], id, qn)
		if ok {
			return rc, addrs, nil
		}
	}
}

// parseAnswer reads a reply to our question; ok is false for anything else
// (a stray or forged packet with the wrong ID or question).
func parseAnswer(b []byte, id uint16, qn dnsmessage.Name) (dnsmessage.RCode, []netip.Addr, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || !h.Response || h.ID != id {
		return 0, nil, false
	}
	q, err := p.Question()
	if err != nil || !strings.EqualFold(q.Name.String(), qn.String()) || q.Type != dnsmessage.TypeA {
		return 0, nil, false
	}
	if err := p.SkipAllQuestions(); err != nil {
		return 0, nil, false
	}
	var addrs []netip.Addr
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return h.RCode, addrs, true
		}
		if ah.Type == dnsmessage.TypeA {
			r, err := p.AResource()
			if err != nil {
				break
			}
			addrs = append(addrs, netip.AddrFrom4(r.A))
		} else if err := p.SkipAnswer(); err != nil {
			break
		}
	}
	return h.RCode, addrs, true
}

// DNSFinding judges one server's answers.
func DNSFinding(p Probe) *model.Finding {
	var hits []model.Hit
	if len(p.Private) > 0 {
		var sites []string
		for s := range p.Private {
			sites = append(sites, s)
		}
		sort.Strings(sites)
		hits = append(hits, model.Hit{Rule: "net.dns_private_answer", Score: 50,
			Detail: fmt.Sprintf("DNS server %s sends %s to %s, an address on a private network instead of the real site: on "+
				"hotel, airport or café Wi-Fi that is usually its sign-in page; anywhere else DNS is being hijacked",
				p.Server, sites[0], strings.Join(p.Private[sites[0]], ", "))})
	}
	if len(p.MadeUpTo) > 0 {
		hits = append(hits, model.Hit{Rule: "net.dns_nxdomain_hijack", Score: 25,
			Detail: fmt.Sprintf("DNS server %s answers a name that doesn't exist (%s) with %s instead of saying it doesn't exist: "+
				"it rewrites failed lookups, as some internet providers do to show ads and attackers do to catch traffic",
				p.Server, p.MadeUp, strings.Join(p.MadeUpTo, ", "))})
	}
	if len(hits) == 0 {
		return nil
	}
	var rules []string
	for _, h := range hits {
		rules = append(rules, strings.TrimPrefix(h.Rule, "net.dns_"))
	}
	key := "net:dns:" + p.Server + ":" + strings.Join(rules, "+")
	return &model.Finding{Kind: Kind, Key: key, CacheKey: key, Title: "DNS server " + p.Server, Hits: hits,
		Evidence: map[string]any{"dns_server": p.Server, "made_up_name": p.MadeUp, "made_up_answer": p.MadeUpTo,
			"private_answers": p.Private, "user_steps": dnsSteps}}
}

var dnsSteps = []string{
	"On hotel, airport or café Wi-Fi, open a browser and finish the network's sign-in page, then check again.",
	"Otherwise, don't sign in to anything on this network; check the DNS servers set in your router, or use a VPN or a trusted DNS service (1.1.1.1, 8.8.8.8, 9.9.9.9).",
}
