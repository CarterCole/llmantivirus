// Package presence asks the person at the computer to confirm, with Touch
// ID or their password on macOS, Windows Hello on Windows, or polkit on
// Linux, before llmantivirus does something that lowers protection.
// Programs can run llmantivirus's commands, but they can't touch a
// fingerprint sensor.
package presence

import (
	"errors"
	"sync"
	"time"
)

var (
	// ErrDenied means the person cancelled or failed to confirm.
	ErrDenied = errors.New("not confirmed in person")
	// ErrUnavailable means there's no way to ask here (no desktop session,
	// for example over SSH, or no Touch ID / Windows Hello / password UI).
	ErrUnavailable = errors.New("can't ask for confirmation here")
)

// Override replaces the prompt in tests. It is a variable rather than an
// environment setting so that nothing outside the program can switch the
// check off.
var Override func(reason string) error

// Timeout is how long to wait for the person.
var Timeout = 90 * time.Second

var mu sync.Mutex // one prompt at a time

// Confirm asks the person to confirm reason, which completes the sentence
// "llmantivirus is trying to …" (for example "stop the under-attack
// guardians").
func Confirm(reason string) error {
	if Override != nil {
		return Override(reason)
	}
	mu.Lock()
	defer mu.Unlock()
	return confirm(reason)
}

// Method describes how Confirm asks, for messages.
func Method() string { return method() }
