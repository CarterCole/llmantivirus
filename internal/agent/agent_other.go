//go:build !darwin && !windows

// Package agent installs llmantivirus as a login item that keeps the
// monitor running (a LaunchAgent on macOS, a scheduled task on Windows).
package agent

import "errors"

// Path names nothing here.
func Path() string { return "" }

// Install is not supported here.
func Install(string, []string) (string, error) {
	return "", errors.New("install-agent supports macOS and Windows; use a systemd user unit running `llmantivirus monitor`")
}

// Uninstall is not supported here.
func Uninstall() (string, error) { return "", errors.New("not supported on this system") }

// Installed is always false here.
func Installed() bool { return false }
