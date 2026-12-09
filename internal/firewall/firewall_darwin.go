//go:build darwin

package firewall

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// The default /etc/pf.conf evaluates every "com.apple/*" anchor, so rules
// loaded here take effect without editing pf.conf.
const anchor = "com.apple/llmantivirus"

func available() (bool, string) {
	if _, err := os.Stat("/sbin/pfctl"); err != nil {
		return false, "pfctl not found"
	}
	return true, ""
}

func render(s *State) string {
	var b strings.Builder
	if len(s.Blocks) > 0 {
		var ips []string
		for _, e := range s.Blocks {
			ips = append(ips, e.Address)
		}
		fmt.Fprintf(&b, "table <llmav_block> persist { %s }\n", strings.Join(ips, ", "))
		b.WriteString("block drop out quick from any to <llmav_block>\n")
		b.WriteString("block drop in quick from <llmav_block> to any\n")
	}
	byProto := map[string][]string{}
	for _, p := range s.Ports {
		byProto[p.Proto] = append(byProto[p.Proto], fmt.Sprint(p.Port))
	}
	protos := make([]string, 0, len(byProto))
	for p := range byProto {
		protos = append(protos, p)
	}
	sort.Strings(protos)
	for _, p := range protos {
		fmt.Fprintf(&b, "block drop in quick on ! lo0 proto %s from any to any port { %s }\n", p, strings.Join(byProto[p], " "))
	}
	if s.Isolated {
		b.WriteString("pass quick on lo0 all\n")
		b.WriteString("pass out quick proto udp from any port 68 to any port 67 keep state\n")
		b.WriteString("pass in quick proto udp from any port 67 to any port 68\n")
		if len(s.Allow) > 0 {
			fmt.Fprintf(&b, "table <llmav_allow> persist { %s }\n", strings.Join(s.Allow, ", "))
			b.WriteString("pass out quick to <llmav_allow> flags any keep state\n")
			b.WriteString("pass in quick from <llmav_allow> flags any keep state\n")
		}
		b.WriteString("block drop quick all\n")
	}
	return b.String()
}

var tokenRE = regexp.MustCompile(`Token\s*:\s*(\d+)`)

func pfctl(stdin []byte, args ...string) sysutil.Result {
	return sysutil.RunEnv(20*time.Second, nil, stdin, "/sbin/pfctl", args...)
}

func apply(s *State, ch change) error {
	rules := render(s)
	if strings.TrimSpace(rules) == "" {
		pfctl(nil, "-a", anchor, "-F", "all")
		if s.PFToken != "" {
			pfctl(nil, "-X", s.PFToken)
			s.PFToken = ""
		}
		return nil
	}
	if r := pfctl([]byte(rules), "-a", anchor, "-f", "-"); !r.OK() {
		return fmt.Errorf("pfctl rejected the rules: %s", sysutil.Trim(r.Stderr, 200))
	}
	if s.PFToken == "" {
		r := pfctl(nil, "-E")
		if m := tokenRE.FindStringSubmatch(r.Stdout + r.Stderr); m != nil {
			s.PFToken = m[1]
		} else if !r.OK() {
			return fmt.Errorf("couldn't enable pf: %s", sysutil.Trim(r.Stderr, 200))
		}
	}
	switch ch.op {
	case "isolate":
		pfctl(nil, "-F", "states") // allowed flows re-establish through "flags any"
	case "port":
		pfctl(nil, "-k", "0.0.0.0/0", "-k", fmt.Sprintf("0.0.0.0/0 port %d", ch.port))
	}
	return nil
}

func dropConnections(ip string) int {
	wild := "0.0.0.0/0"
	if strings.Contains(ip, ":") {
		wild = "::/0"
	}
	pfctl(nil, "-k", wild, "-k", ip)
	pfctl(nil, "-k", ip)
	return 0
}
