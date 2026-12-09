package secret

import (
	"bytes"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestFileStoreAndMAC(t *testing.T) {
	ForceFile = true
	defer func() { ForceFile = false }()
	home := t.TempDir()
	k, err := Key(home)
	if err != nil || len(k) != keyLen {
		t.Fatalf("key: %v %d", err, len(k))
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(home + "/secret.key"); st.Mode().Perm() != 0o600 {
			t.Errorf("key file mode %v", st.Mode().Perm())
		}
	}
	Delete(home) // forget the cache: must read back the same key
	k2, _ := Key(home)
	if !bytes.Equal(k, k2) {
		t.Fatal("key changed on reload")
	}
	m := MAC(home, "stop", "tok")
	if !Check(home, "stop", m, "tok") || Check(home, "stop", m, "tok2") || Check(home, "other", m, "tok") || Check(home, "stop", "", "tok") {
		t.Error("MAC checks wrong")
	}
	if Check(t.TempDir(), "stop", m, "tok") {
		t.Error("another home's key verified this MAC")
	}
}

// Uses the real login keychain: run with LLMAV_KEYCHAIN_TEST=1.
func TestKeychain(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Getenv("LLMAV_KEYCHAIN_TEST") != "1" {
		t.Skip("set LLMAV_KEYCHAIN_TEST=1 to use the login keychain")
	}
	home := t.TempDir()
	t.Cleanup(func() { Delete(home) })
	k, err := Key(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("kept in %s", Where(home))
	Delete(home) // removes the item: a new key next time
	mu.Lock()
	delete(cache, home)
	mu.Unlock()
	k2, err := Key(home)
	if err != nil || bytes.Equal(k, k2) {
		t.Fatalf("after delete: %v same=%v", err, bytes.Equal(k, k2))
	}
	mu.Lock()
	delete(cache, home)
	mu.Unlock()
	k3, _ := Key(home)
	if !bytes.Equal(k2, k3) {
		t.Fatal("keychain read back a different key")
	}
}

func TestKeychainPromptDoesNotHang(t *testing.T) {
	home := t.TempDir()
	release := make(chan struct{})
	loadHook = func() { <-release } // the keychain is asking; nobody answers yet
	defer func() { loadHook = nil }()
	ForceFile = true
	defer func() { ForceFile = false }()
	old := Wait
	Wait = 50 * time.Millisecond
	defer func() { Wait = old }()
	start := time.Now()
	if _, err := Key(home); err != ErrWaiting {
		t.Fatalf("first call: %v", err)
	}
	if _, err := Key(home); err != ErrWaiting || time.Since(start) > time.Second {
		t.Fatalf("second call should return at once: %v", err)
	}
	if MAC(home, "x") != "" {
		t.Error("a MAC without a key")
	}
	close(release) // the person clicked Allow
	deadline := time.Now().Add(2 * time.Second)
	for {
		if k, err := Key(home); err == nil && len(k) == keyLen {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the key never arrived after the answer")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
