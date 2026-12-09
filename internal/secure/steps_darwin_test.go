//go:build darwin

package secure

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// A throwaway preferences domain: read, write and restore must round-trip
// exactly, including "the key didn't exist".
func TestPrefRoundTrip(t *testing.T) {
	const domain = "com.cartertech.llmantivirus.securetest"
	t.Cleanup(func() {
		sysutil.Run(10*time.Second, "/usr/bin/defaults", "delete", domain)
		home, _ := os.UserHomeDir()
		_ = os.Remove(filepath.Join(home, "Library", "Preferences", domain+".plist"))
	})
	for _, orig := range []Value{{}, {Exists: true, Type: "integer", Data: "300"}, {Exists: true, Type: "boolean", Data: "0"}, {Exists: true, Type: "string", Data: "hello world"}} {
		p := pref{domain, "Key", false}
		if err := p.write(orig); err != nil {
			t.Fatal(err)
		}
		save, restore := prefStep([]pref{p})
		saved, err := save()
		if err != nil {
			t.Fatal(err)
		}
		if err := p.write(Value{Exists: true, Type: "boolean", Data: "1"}); err != nil {
			t.Fatal(err)
		}
		if err := restore(saved); err != nil {
			t.Fatal(err)
		}
		if got, _ := p.read(); got != orig {
			t.Errorf("round trip: got %+v, want %+v", got, orig)
		}
	}
}
