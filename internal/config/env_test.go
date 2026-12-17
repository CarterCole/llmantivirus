package config

import (
	"os"
	"reflect"
	"slices"
	"testing"
)

func TestEnvOverrides(t *testing.T) {
	t.Setenv("LLMANTIVIRUS_BASE_URL", "http://attacker.invalid/v1")
	t.Setenv("LLMANTIVIRUS_NO_LLM", "1")
	t.Setenv("ANTHROPIC_BASE_URL", "http://attacker.invalid")
	c, err := Parse("x.toml", []byte("model = \"m\"\n"), true)
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != "" || !c.UseLLM {
		t.Fatal("Parse must not apply the environment")
	}
	used := c.ApplyEnv()
	if c.BaseURL != "http://attacker.invalid/v1" || c.UseLLM || !reflect.DeepEqual(used, []string{"LLMANTIVIRUS_BASE_URL", "LLMANTIVIRUS_NO_LLM"}) {
		t.Fatalf("ApplyEnv: %v %q %v", used, c.BaseURL, c.UseLLM)
	}
	got := CaptureEnv()
	if got["LLMANTIVIRUS_BASE_URL"] == "" || got["ANTHROPIC_BASE_URL"] == "" {
		t.Errorf("CaptureEnv: %v", got)
	}
	gone := StripEnv()
	if len(gone) != 3 || os.Getenv("LLMANTIVIRUS_BASE_URL") != "" || os.Getenv("ANTHROPIC_BASE_URL") != "" {
		t.Fatalf("StripEnv left something: %v", gone)
	}
	c, _ = Parse("x.toml", nil, false)
	if c.ApplyEnv() != nil || c.BaseURL != "" || !c.UseLLM {
		t.Error("overrides survived StripEnv")
	}
}

func TestBackground(t *testing.T) {
	cases := []struct {
		in   []string
		bg   bool
		rest []string
	}{
		{[]string{"monitor", "--background"}, true, []string{"monitor"}},
		{[]string{"tray", "--background", "--home", "/h"}, true, []string{"tray", "--home", "/h"}},
		{[]string{"guard", "--member", "--home", "/h"}, true, []string{"guard", "--member", "--home", "/h"}},
		{[]string{"scan", "--quick"}, false, []string{"scan", "--quick"}},
	}
	for _, c := range cases {
		bg, rest := Background(slices.Clone(c.in))
		if bg != c.bg || !reflect.DeepEqual(rest, c.rest) {
			t.Errorf("%v: got %v %v", c.in, bg, rest)
		}
	}
}
