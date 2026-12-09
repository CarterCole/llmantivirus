// Package secret keeps llmantivirus's own secret key and signs things with
// it, so that records only llmantivirus can produce (a confirmed stop, the
// approved settings, the dashboard's page key) can't be forged by other
// programs, even ones running as the same user.
//
// Where the key lives:
//   - macOS: the login keychain, in an item created by llmantivirus itself.
//     macOS lets only the program that created it read it silently; any
//     other program that tries gets a system prompt naming it. (As root, a
//     file only root can read.)
//   - Windows: a file encrypted with DPAPI for this account. That keeps it
//     from other accounts and from someone with the disk, though not from
//     other programs running as the same user.
//   - Linux: a file only its owner can read.
package secret

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const keyLen = 32

var (
	mu       sync.Mutex
	cache    = map[string][]byte{}
	where    = map[string]string{}
	inflight = map[string]chan struct{}{}
	failed   = map[string]failure{}
)

type failure struct {
	err   error
	until time.Time
}

// Wait is how long the first Key call waits for the keychain. After an
// upgrade of an unsigned build, macOS asks whether the new program may use
// the key, and nobody may be there to answer: llmantivirus then carries on
// without the key (as if there were none) and picks it up when the answer
// comes. Interactive commands can wait longer.
var Wait = 15 * time.Second

// loadHook stands in for a slow keychain prompt in tests.
var loadHook func()

// ErrWaiting means the keychain is still asking whether llmantivirus may
// use its key.
var ErrWaiting = errors.New("waiting for you to allow llmantivirus to use its key in the keychain prompt")

// retryAfter is how long a failed read (keychain locked, access refused)
// is remembered, so llmantivirus doesn't ask over and over.
const retryAfter = 2 * time.Minute

// Key returns the key for a home folder, creating it the first time. The
// first call waits up to Wait for the keychain; calls made while it is
// still asking return ErrWaiting at once.
func Key(home string) ([]byte, error) {
	mu.Lock()
	if k, ok := cache[home]; ok {
		mu.Unlock()
		return k, nil
	}
	if f, ok := failed[home]; ok && time.Now().Before(f.until) {
		mu.Unlock()
		return nil, f.err
	}
	if _, busy := inflight[home]; busy {
		mu.Unlock()
		return nil, ErrWaiting
	}
	done := make(chan struct{})
	inflight[home] = done
	mu.Unlock()
	go func() {
		if loadHook != nil {
			loadHook()
		}
		k, w, err := load(home)
		if err == nil && len(k) != keyLen {
			err = fmt.Errorf("the stored key is %d bytes, not %d", len(k), keyLen)
		}
		mu.Lock()
		if err == nil {
			cache[home], where[home] = k, w
			delete(failed, home)
		} else {
			failed[home] = failure{err, time.Now().Add(retryAfter)}
		}
		delete(inflight, home)
		mu.Unlock()
		close(done)
	}()
	select {
	case <-done:
		return Key(home)
	case <-time.After(Wait):
		return nil, ErrWaiting
	}
}

func Where(home string) string {
	mu.Lock()
	defer mu.Unlock()
	return where[home]
}

// MAC signs parts for a purpose. It returns "" when there is no key.
func MAC(home, purpose string, parts ...string) string {
	k, err := Key(home)
	if err != nil {
		return ""
	}
	h := hmac.New(sha256.New, k)
	h.Write([]byte(purpose))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// Check reports whether mac is the signature of parts for purpose.
func Check(home, purpose, mac string, parts ...string) bool {
	want := MAC(home, purpose, parts...)
	return want != "" && mac != "" && hmac.Equal([]byte(want), []byte(mac))
}

func newKey() []byte {
	k := make([]byte, keyLen)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}

// ForceFile keeps keys in files even where the keychain is available
// (tests). A variable, not an environment setting, so nothing outside the
// program can redirect the key.
var ForceFile bool

func useFile() bool { return ForceFile }

// fileKey keeps the key in home/secret.key, readable only by its owner.
// wrap/unwrap encrypt it at rest where the OS offers a way (DPAPI).
func fileKey(home string, wrap, unwrap func([]byte) ([]byte, error)) ([]byte, error) {
	p := filepath.Join(home, "secret.key")
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, err
	}
	for i := 0; i < 2; i++ {
		if b, err := os.ReadFile(p); err == nil {
			return unwrap(b)
		}
		k := newKey()
		blob, err := wrap(k)
		if err != nil {
			return nil, err
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue // another llmantivirus process made it first
		}
		if err != nil {
			return nil, err
		}
		_, err = f.Write(blob)
		f.Close()
		if err != nil {
			return nil, err
		}
		restrict(p)
		return k, nil
	}
	return nil, errors.New("couldn't create the key file")
}

func plain(b []byte) ([]byte, error) { return b, nil }

// PageKey opens a dashboard page: derived from the key, the serving
// process and its port, so only llmantivirus can make a working link.
// "" when there is no key.
func PageKey(home string, pid, port int) string {
	m := MAC(home, "dashboard-page", fmt.Sprint(pid), fmt.Sprint(port))
	if len(m) > 24 {
		return m[:24]
	}
	return m
}
