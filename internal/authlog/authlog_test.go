package authlog

import (
	"fmt"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	now := time.Now()
	cases := []struct {
		line, kind, user, ip, method string
		invalid                      bool
	}{
		{"Failed password for alice from 203.0.113.9 port 51544 ssh2", "fail", "alice", "203.0.113.9", "password", false},
		{"Failed password for invalid user admin from 198.51.100.4 port 40022 ssh2", "fail", "admin", "198.51.100.4", "password", true},
		{"sshd[812]: Invalid user oracle from 198.51.100.4 port 40100", "fail", "oracle", "198.51.100.4", "", true},
		{"Accepted publickey for alice from 192.168.1.20 port 50111 ssh2: ED25519 SHA256:abc", "accept", "alice", "192.168.1.20", "publickey", false},
		{"Accepted keyboard-interactive/pam for root from 2001:db8::7 port 6000 ssh2", "accept", "root", "2001:db8::7", "keyboard-interactive/pam", false},
		{"error: maximum authentication attempts exceeded for root from 203.0.113.9 port 1 ssh2 [preauth]", "fail", "root", "203.0.113.9", "", false},
	}
	for _, c := range cases {
		e, ok := Parse(c.line, now)
		if !ok || e.Kind != c.kind || e.User != c.user || e.IP != c.ip || e.Method != c.method || e.Invalid != c.invalid {
			t.Errorf("Parse(%q) = %+v, %v", c.line, e, ok)
		}
	}
	for _, noise := range []string{"Received disconnect from 203.0.113.9 port 1:11: Bye [preauth]", "Retrieve User by Name", "Failed password for x from not-an-ip port 1"} {
		if _, ok := Parse(noise, now); ok {
			t.Errorf("noise parsed: %q", noise)
		}
	}
}

func TestBruteForceThenBreakIn(t *testing.T) {
	w := NewWatcher(t.TempDir())
	now := time.Now()
	var evs []Event
	for i := 0; i < 12; i++ {
		e, _ := Parse(fmt.Sprintf("Failed password for invalid user u%d from 203.0.113.9 port %d ssh2", i, 1000+i), now.Add(time.Duration(i)*time.Second))
		evs = append(evs, e)
	}
	ok, _ := Parse("Accepted password for alice from 203.0.113.9 port 2000 ssh2", now.Add(20*time.Second))
	evs = append(evs, ok)
	fs := w.Add(evs, now.Add(30*time.Second), true)
	rules := map[string]bool{}
	for _, f := range fs {
		for _, h := range f.Hits {
			rules[h.Rule] = true
		}
		if len(f.Artifacts) != 1 || f.Artifacts[0].Address != "203.0.113.9" {
			t.Errorf("finding should target the attacker's address: %+v", f.Artifacts)
		}
	}
	for _, want := range []string{"authlog.bruteforce", "authlog.login_after_failures", "authlog.new_source", "authlog.password_from_internet"} {
		if !rules[want] {
			t.Errorf("missing %s in %v", want, rules)
		}
	}
}

func TestKnownSourcesStayQuiet(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	home, _ := Parse("Accepted publickey for alice from 198.51.100.77 port 1 ssh2: ED25519", now.Add(-48*time.Hour))
	w := NewWatcher(dir)
	w.Baseline([]Event{home})
	again, _ := Parse("Accepted publickey for alice from 198.51.100.77 port 2 ssh2: ED25519", now)
	if fs := NewWatcher(dir).Add([]Event{again}, now, true); len(fs) != 0 {
		t.Errorf("a known source logging in with a key should be quiet: %+v", fs[0].Hits)
	}
	// A few typos don't make a brute-force attack.
	var evs []Event
	for i := 0; i < 3; i++ {
		e, _ := Parse("Failed password for alice from 192.168.1.5 port 1 ssh2", now)
		evs = append(evs, e)
	}
	if fs := NewWatcher(dir).Add(evs, now, true); len(fs) != 0 {
		t.Errorf("three failures flagged: %+v", fs)
	}
}
