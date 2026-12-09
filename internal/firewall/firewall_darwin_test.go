//go:build darwin

package firewall

import (
	"strings"
	"testing"
)

func TestRenderPF(t *testing.T) {
	s := &State{Blocks: []Entry{{Address: "203.0.113.50"}}, Ports: []PortEntry{{Proto: "tcp", Port: 4444}, {Proto: "udp", Port: 53535}}}
	r := render(s)
	for _, want := range []string{"table <llmav_block> persist { 203.0.113.50 }", "block drop out quick from any to <llmav_block>",
		"proto tcp from any to any port { 4444 }", "proto udp from any to any port { 53535 }"} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in\n%s", want, r)
		}
	}
	if strings.Contains(r, "block drop quick all") {
		t.Error("not isolated, yet blocks everything")
	}
	s = &State{Isolated: true, Allow: []string{"10.0.0.5"}}
	r = render(s)
	pass := strings.Index(r, "pass out quick to <llmav_allow>")
	block := strings.Index(r, "block drop quick all")
	if pass < 0 || block < 0 || pass > block || !strings.Contains(r, "pass quick on lo0") {
		t.Errorf("isolation rules wrong:\n%s", r)
	}
}

func TestLocalAddresses(t *testing.T) {
	if !IsLocal([]string{"127.0.0.1"}) || !IsLocal([]string{"192.168.1.20"}) || !IsLocal([]string{"100.101.102.103"}) {
		t.Error("local addresses not recognised")
	}
	if IsLocal([]string{"160.79.104.10"}) || IsLocal(nil) {
		t.Error("public address counted as local")
	}
}
