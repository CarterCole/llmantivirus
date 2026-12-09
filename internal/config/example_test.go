package config

import (
	"os"
	"reflect"
	"runtime"
	"testing"
)

// config.example.toml must parse, and on macOS (whose defaults it shows)
// match the built-in defaults exactly.
func TestExampleConfig(t *testing.T) {
	data, err := os.ReadFile("../../config.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse("config.example.toml", data, true)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "darwin" {
		return
	}
	d := Default()
	c.Path, c.Loaded, d.Path, d.Loaded = "", false, "", false
	if c.TrustedDotdirs == nil || len(c.TrustedDotdirs) == 0 {
		c.TrustedDotdirs = d.TrustedDotdirs
	}
	for _, p := range []*[]string{&c.AllowPaths, &c.AllowHashes, &c.AllowSigners} {
		if len(*p) == 0 {
			*p = nil
		}
	}
	if !reflect.DeepEqual(c, d) {
		t.Errorf("config.example.toml doesn't match the defaults:\n got %+v\nwant %+v", c, d)
	}
}
