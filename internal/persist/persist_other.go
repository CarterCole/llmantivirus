//go:build !darwin && !windows

package persist

import (
	"fmt"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/vault"
)

// LaunchDirs is empty off macOS and Windows.
func LaunchDirs() []string { return nil }

// Enumerate checks only shell profiles and the hosts file on other systems.
func Enumerate(o Options) []Item {
	return append(ProfileItems(config.ExpandAll(o.ShellProfiles)), HostsItems("/etc/hosts")...)
}

// Disable comments out profile and hosts lines.
func Disable(art model.Artifact, v *vault.Vault, incident, reason string) (Outcome, error) {
	switch art.Mechanism {
	case "profile_line", "hosts_entry":
		return commentOutLine(v, art, incident, disabledMarker)
	}
	return Outcome{}, fmt.Errorf("don't know how to disable %s entries here", art.Mechanism)
}

// Restore re-enables a commented-out line.
func Restore(v *vault.Vault, e *vault.Entry) (string, error) {
	if err := uncommentLine(e); err != nil {
		return "", err
	}
	return "Re-enabled the line in " + e.OriginalPath, v.MarkRestored(e.ID)
}
