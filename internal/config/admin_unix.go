//go:build !windows

package config

import "os"

// IsAdmin reports whether we run as root.
func IsAdmin() bool { return os.Geteuid() == 0 }
