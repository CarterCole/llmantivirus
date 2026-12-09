//go:build !darwin && !windows

package secure

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

const sshDropIn = "/etc/ssh/sshd_config.d/000-llmantivirus.conf"

func run(args ...string) (string, error) {
	r := sysutil.Run(60*time.Second, args[0], args[1:]...)
	if !r.OK() {
		return "", fmt.Errorf("%s: %s", filepath.Base(args[0]), sysutil.Trim(strings.TrimSpace(r.Stderr+" "+r.Stdout), 200))
	}
	return strings.TrimSpace(r.Stdout), nil
}

func ufwOn() bool {
	s, _ := run("ufw", "status")
	return strings.Contains(s, "Status: active")
}

func sshdIncludes() bool {
	b, _ := os.ReadFile("/etc/ssh/sshd_config")
	return strings.Contains(string(b), "sshd_config.d")
}

func reloadSSH() {
	for _, u := range []string{"ssh", "sshd"} {
		if sysutil.Run(20*time.Second, "systemctl", "reload", u).OK() {
			return
		}
	}
}

// Steps is the Linux lockdown (firewall and SSH; the rest is advice).
func Steps() []Step {
	var out []Step
	if sysutil.Which("ufw") {
		out = append(out, Step{ID: "firewall", Title: "Firewall (ufw): deny unsolicited incoming connections", Admin: true, CarefulDefault: true,
			Why: "With the firewall off, every service listening on this machine is reachable from the network. ufw blocks incoming connections except the ones you allow (SSH is allowed first so you don't lock yourself out).",
			State: func() (bool, string, string) {
				if ufwOn() {
					return true, "on", "on"
				}
				return false, "off", "on (SSH still allowed)"
			},
			Save: func() (map[string]Value, error) {
				return map[string]Value{"ufw": {Exists: true, Data: fmt.Sprint(ufwOn())}}, nil
			},
			Apply: func() error {
				if _, err := run("ufw", "allow", "OpenSSH"); err != nil {
					if _, err := run("ufw", "allow", "22/tcp"); err != nil {
						return err
					}
				}
				_, err := run("ufw", "--force", "enable")
				return err
			},
			Restore: func(o map[string]Value) error {
				if o["ufw"].Data == "false" {
					_, err := run("ufw", "disable")
					return err
				}
				return nil
			}})
	}
	if sshdIncludes() {
		out = append(out, Step{ID: "ssh_passwords", Title: "SSH: keys only, no password logins", Admin: true, CarefulDefault: true,
			Why: "Password logins over SSH can be guessed by bots; SSH keys can't. This adds a small settings file that turns password logins off (key logins keep working).",
			State: func() (bool, string, string) {
				if _, err := os.Stat(sshDropIn); err == nil {
					return true, "keys only", "keys only"
				}
				t, _ := run("sshd", "-T")
				if strings.Contains(t, "passwordauthentication no") && strings.Contains(t, "kbdinteractiveauthentication no") {
					return true, "keys only", "keys only"
				}
				return false, "passwords allowed", "keys only"
			},
			Warn: func() string {
				return "Make sure your SSH key works (log in with it in a second terminal) before you close any SSH session."
			},
			Save: func() (map[string]Value, error) { return fileValue(sshDropIn) },
			Apply: func() error {
				if err := os.WriteFile(sshDropIn, []byte("# Added by llmantivirus --secure; undo with: llmantivirus secure --restore\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"), 0o644); err != nil {
					return err
				}
				reloadSSH()
				return nil
			},
			Restore: func(o map[string]Value) error {
				if err := restoreFile(sshDropIn, o); err != nil {
					return err
				}
				reloadSSH()
				return nil
			}})
	}
	out = append(out, Step{ID: "updates", Title: "Automatic security updates",
		Why:    "Most break-ins use bugs that already have fixes. Automatic security updates install them without waiting for you.",
		Advice: "Debian/Ubuntu: sudo apt install unattended-upgrades && sudo dpkg-reconfigure unattended-upgrades. Fedora: sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer",
		State: func() (bool, string, string) {
			for _, p := range []string{"/etc/apt/apt.conf.d/20auto-upgrades", "/etc/systemd/system/timers.target.wants/dnf-automatic-install.timer"} {
				if _, err := os.Stat(p); err == nil {
					return true, "on", "on"
				}
			}
			return false, "not set up", "on"
		}})
	return out
}
