//go:build darwin

package secure

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/authlog"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

const fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"

func out(args ...string) string {
	r := sysutil.Run(30*time.Second, args[0], args[1:]...)
	return strings.TrimSpace(r.Stdout + "\n" + r.Stderr)
}

func runErr(args ...string) error {
	r := sysutil.Run(60*time.Second, args[0], args[1:]...)
	if !r.OK() {
		return fmt.Errorf("%s: %s", filepath.Base(args[0]), sysutil.Trim(strings.TrimSpace(r.Stderr+" "+r.Stdout), 200))
	}
	return nil
}

// asUser runs a per-user command as the person who ran sudo, so their
// own preferences change rather than root's.
func asUser(args ...string) []string {
	if u := os.Getenv("SUDO_USER"); os.Geteuid() == 0 && u != "" {
		return append([]string{"/usr/bin/sudo", "-u", u}, args...)
	}
	return args
}

// ---- defaults (preferences) ----

type pref struct {
	domain, key string
	user        bool
}

var typeRE = regexp.MustCompile(`Type is (\w+)`)

func (p pref) cmd(args ...string) []string {
	c := append([]string{"/usr/bin/defaults"}, args...)
	if p.user {
		return asUser(c...)
	}
	return c
}

func (p pref) read() (Value, error) {
	t := out(p.cmd("read-type", p.domain, p.key)...)
	m := typeRE.FindStringSubmatch(t)
	if m == nil {
		if strings.Contains(t, "does not exist") || strings.Contains(t, "Could not find") || strings.Contains(t, "not found") {
			return Value{}, nil
		}
		return Value{}, fmt.Errorf("defaults read-type %s %s: %s", p.domain, p.key, sysutil.Trim(t, 120))
	}
	switch m[1] {
	case "boolean", "integer", "float", "string":
	default:
		return Value{}, fmt.Errorf("%s %s is a %s, which can't be restored exactly", p.domain, p.key, m[1])
	}
	return Value{Exists: true, Type: m[1], Data: out(p.cmd("read", p.domain, p.key)...)}, nil
}

func (p pref) write(v Value) error {
	if !v.Exists {
		r := sysutil.Run(30*time.Second, p.cmd("delete", p.domain, p.key)[0], p.cmd("delete", p.domain, p.key)[1:]...)
		if !r.OK() && !strings.Contains(r.Stderr, "does not exist") && !strings.Contains(r.Stderr, "Could not find") && !strings.Contains(r.Stderr, "not found") {
			return fmt.Errorf("defaults delete: %s", sysutil.Trim(r.Stderr, 160))
		}
		return nil
	}
	flag := map[string]string{"boolean": "-bool", "integer": "-int", "float": "-float", "string": "-string"}[v.Type]
	data := v.Data
	if v.Type == "boolean" {
		data = map[string]string{"1": "true", "0": "false"}[v.Data]
	}
	return runErr(p.cmd("write", p.domain, p.key, flag, data)...)
}

func prefStep(save []pref) (func() (map[string]Value, error), func(map[string]Value) error) {
	return func() (map[string]Value, error) {
			m := map[string]Value{}
			for _, p := range save {
				v, err := p.read()
				if err != nil {
					return nil, err
				}
				m[p.domain+" "+p.key] = v
			}
			return m, nil
		}, func(orig map[string]Value) error {
			for _, p := range save {
				if v, ok := orig[p.domain+" "+p.key]; ok {
					if err := p.write(v); err != nil {
						return err
					}
				}
			}
			return nil
		}
}

// ---- launchd services (Remote Login, Screen Sharing, ...) ----

type service struct{ label, plist string }

var disabledRE = regexp.MustCompile(`"([^"]+)" => (\w+)`)

// override reports launchd's enabled/disabled override for the service
// (an absent override means the plist's own default, off for these).
func (s service) override() bool {
	for _, m := range disabledRE.FindAllStringSubmatch(out("/bin/launchctl", "print-disabled", "system"), -1) {
		if m[1] == s.label {
			return m[2] == "enabled" || m[2] == "false"
		}
	}
	return false
}

// enabled: running now, or set to start.
func (s service) enabled() bool { return s.loaded() || s.override() }

func (s service) loaded() bool {
	return sysutil.Run(10*time.Second, "/bin/launchctl", "print", "system/"+s.label).OK()
}

func (s service) save() (map[string]Value, error) {
	return map[string]Value{s.label: {Exists: true, Type: fmt.Sprint(s.loaded()), Data: fmt.Sprint(s.override())}}, nil
}

func (s service) disable() error {
	if err := runErr("/bin/launchctl", "disable", "system/"+s.label); err != nil {
		return err
	}
	sysutil.Run(20*time.Second, "/bin/launchctl", "bootout", "system/"+s.label)
	return nil
}

func (s service) restore(orig map[string]Value) error {
	v, ok := orig[s.label]
	if !ok {
		return nil
	}
	if v.Data == "true" {
		if err := runErr("/bin/launchctl", "enable", "system/"+s.label); err != nil {
			return err
		}
	} else if err := runErr("/bin/launchctl", "disable", "system/"+s.label); err != nil {
		return err
	}
	if v.Type == "true" && !s.loaded() {
		return runErr("/bin/launchctl", "bootstrap", "system", s.plist)
	}
	if v.Type == "false" && s.loaded() {
		sysutil.Run(20*time.Second, "/bin/launchctl", "bootout", "system/"+s.label)
	}
	return nil
}

func serviceStep(id, title, why string, s service, careful bool, warn func() string) Step {
	return Step{ID: id, Title: title, Why: why, Admin: true, CarefulDefault: careful, Warn: warn,
		State: func() (bool, string, string) {
			if s.enabled() {
				return false, "on", "off"
			}
			return true, "off", "off"
		},
		Save: s.save, Apply: s.disable, Restore: s.restore}
}

var (
	sshd         = service{"com.openssh.sshd", "/System/Library/LaunchDaemons/ssh.plist"}
	screenShare  = service{"com.apple.screensharing", "/System/Library/LaunchDaemons/com.apple.screensharing.plist"}
	remoteEvents = service{"com.apple.AEServer", "/System/Library/LaunchDaemons/com.apple.eppc.plist"}
	fileShare    = service{"com.apple.smbd", "/System/Library/LaunchDaemons/com.apple.smbd.plist"}
)

// sshd uses the first value it reads, and reads sshd_config.d in name
// order, so this sorts first.
const sshDropIn = "/etc/ssh/sshd_config.d/000-llmantivirus.conf"

func sshLogins7d() (fails, accepts int) {
	evs, _ := authlog.Collect(time.Now().Add(-7 * 24 * time.Hour))
	for _, e := range evs {
		if e.Kind == "fail" {
			fails++
		} else {
			accepts++
		}
	}
	return
}

func overSSH() string {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_CLIENT") != "" {
		return "You are connected over SSH right now. This session keeps running, but new SSH logins will be refused."
	}
	return ""
}

func authorizedKeys() int {
	home, _ := os.UserHomeDir()
	if u := os.Getenv("SUDO_USER"); u != "" {
		home = "/Users/" + u
	}
	b, err := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
	if err != nil {
		return 0
	}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			n++
		}
	}
	return n
}

// ---- screen lock ----

var lockRE = regexp.MustCompile(`screenLock (?:delay is (immediate|\d+ seconds)|is (off))`)

func screenLock() string {
	m := lockRE.FindStringSubmatch(out(asUser("/usr/sbin/sysadminctl", "-screenLock", "status")...))
	switch {
	case m == nil:
		return "unknown"
	case m[2] != "":
		return "off"
	}
	return m[1]
}

func setScreenLock(v string) error {
	arg := strings.TrimSuffix(v, " seconds")
	c := exec.Command(asUser("/usr/sbin/sysadminctl", "-screenLock", arg, "-password", "-")[0], asUser("/usr/sbin/sysadminctl", "-screenLock", arg, "-password", "-")[1:]...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr // sysadminctl asks for the password itself
	return c.Run()
}

// Steps is the macOS lockdown.
func Steps() []Step {
	updates := []pref{{"/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled", false},
		{"/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticDownload", false},
		{"/Library/Preferences/com.apple.SoftwareUpdate", "ConfigDataInstall", false},
		{"/Library/Preferences/com.apple.SoftwareUpdate", "CriticalUpdateInstall", false}}
	updSave, updRestore := prefStep(updates)
	ext := pref{"NSGlobalDomain", "AppleShowAllExtensions", true}
	extSave, extRestore := prefStep([]pref{ext})
	fwState := func() string {
		return regexp.MustCompile(`State = (\d)`).FindStringSubmatch(out(fw, "--getglobalstate") + "State = ?")[1]
	}
	stealthOn := func() bool {
		s := strings.ToLower(out(fw, "--getstealthmode"))
		return strings.Contains(s, "enabled") || strings.Contains(s, " on")
	}
	return []Step{
		{ID: "firewall", Title: "Firewall: refuse unwanted incoming connections", Admin: true,
			Why: "The macOS firewall stops apps you haven't approved from accepting connections from the network: the door remote-access trojans and worms use. Apps you've already allowed keep working, and macOS asks before letting a new one in.",
			State: func() (bool, string, string) {
				s := fwState()
				return s == "1" || s == "2", map[string]string{"0": "off", "1": "on", "2": "on (blocking everything)"}[s], "on"
			},
			Save: func() (map[string]Value, error) {
				return map[string]Value{"globalstate": {Exists: true, Data: fwState()}}, nil
			},
			Apply: func() error { return runErr(fw, "--setglobalstate", "on") },
			Restore: func(o map[string]Value) error {
				switch o["globalstate"].Data {
				case "0":
					return runErr(fw, "--setglobalstate", "off")
				case "2":
					_ = runErr(fw, "--setglobalstate", "on")
					return runErr(fw, "--setblockall", "on")
				}
				return runErr(fw, "--setglobalstate", "on")
			}},
		{ID: "stealth", Title: "Stealth mode: don't answer network probes", Admin: true,
			Why: "With stealth mode on, this Mac doesn't reply to pings and port scans from the network, so attackers scanning a café or office network can't see it's there.",
			State: func() (bool, string, string) {
				if stealthOn() {
					return true, "on", "on"
				}
				return false, "off", "on"
			},
			Save: func() (map[string]Value, error) {
				return map[string]Value{"stealth": {Exists: true, Data: fmt.Sprint(stealthOn())}}, nil
			},
			Apply: func() error { return runErr(fw, "--setstealthmode", "on") },
			Restore: func(o map[string]Value) error {
				return runErr(fw, "--setstealthmode", map[string]string{"true": "on", "false": "off"}[o["stealth"].Data])
			}},
		{ID: "gatekeeper", Title: "Gatekeeper: only run apps that Apple has checked", Admin: true,
			Why: "Gatekeeper blocks downloaded apps that aren't signed and notarized by a known developer. It's the main thing stopping fake installers and cracked apps from running malware.",
			State: func() (bool, string, string) {
				if strings.Contains(out("/usr/sbin/spctl", "--status"), "enabled") {
					return true, "on", "on"
				}
				return false, "off", "on"
			},
			Save: func() (map[string]Value, error) {
				return map[string]Value{"assessments": {Exists: true, Data: fmt.Sprint(strings.Contains(out("/usr/sbin/spctl", "--status"), "enabled"))}}, nil
			},
			Apply: func() error {
				if err := runErr("/usr/sbin/spctl", "--global-enable"); err != nil {
					return runErr("/usr/sbin/spctl", "--master-enable")
				}
				return nil
			},
			Restore: func(o map[string]Value) error {
				if o["assessments"].Data == "true" {
					return nil
				}
				if err := runErr("/usr/sbin/spctl", "--global-disable"); err != nil {
					return fmt.Errorf("%v (macOS may ask you to confirm in System Settings → Privacy & Security)", err)
				}
				return nil
			}},
		serviceStep("remote_login", "Remote Login (SSH): turn it off unless you use it",
			"Remote Login lets anyone on the network try to log in to this Mac over SSH. Password-guessing bots try this constantly; if you don't log in remotely, turning it off removes the target.",
			sshd, true, func() string {
				f, a := sshLogins7d()
				w := fmt.Sprintf("In the last 7 days there were %d successful and %d failed SSH logins.", a, f)
				if a > 0 {
					w += " Someone does use it: say no if that's you."
				}
				if s := overSSH(); s != "" {
					w += " " + s
				}
				return w
			}),
		{ID: "ssh_passwords", Title: "SSH: keys only, no password logins", Admin: true,
			Why: "If Remote Login stays on, password logins can be guessed by bots; SSH keys can't. This adds a small settings file that turns password logins off (your key logins keep working).",
			State: func() (bool, string, string) {
				if !sshd.enabled() {
					return true, "Remote Login is off", "keys only"
				}
				if _, err := os.Stat(sshDropIn); err == nil {
					return true, "keys only", "keys only"
				}
				t := out("/usr/sbin/sshd", "-T")
				if strings.Contains(t, "passwordauthentication no") && strings.Contains(t, "kbdinteractiveauthentication no") {
					return true, "keys only", "keys only"
				}
				return false, "passwords allowed", "keys only"
			},
			Warn: func() string {
				if authorizedKeys() == 0 {
					return "You have no SSH keys in ~/.ssh/authorized_keys: after this, nobody (including you) can log in over SSH until you add one. Say no unless that's what you want."
				}
				return "Before closing any SSH session, check you can still log in with your key in a new one."
			},
			Save: func() (map[string]Value, error) { return fileValue(sshDropIn) },
			Apply: func() error {
				_ = os.MkdirAll(filepath.Dir(sshDropIn), 0o755)
				return os.WriteFile(sshDropIn, []byte("# Added by llmantivirus --secure; undo with: llmantivirus secure --restore\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"), 0o644)
			},
			Restore: func(o map[string]Value) error { return restoreFile(sshDropIn, o) }},
		serviceStep("screen_sharing", "Screen Sharing: turn it off unless you use it",
			"Screen Sharing lets someone on the network see and control this Mac after logging in. Scammers and attackers use it for hands-on control; turn it off if you don't share your screen remotely.",
			screenShare, true, nil),
		serviceStep("remote_apple_events", "Remote Apple Events: off",
			"Remote Apple Events lets other computers send commands to apps on this Mac. Almost nobody needs it, and it's a way to run actions remotely.",
			remoteEvents, false, nil),
		serviceStep("file_sharing", "File Sharing: turn it off unless you use it",
			"File Sharing (SMB) exposes shared folders to the network. If you don't share files from this Mac, turning it off closes a common target for worms and password guessing.",
			fileShare, true, nil),
		{ID: "guest", Title: "Guest account: off", Admin: true,
			Why: "The guest account lets anyone with physical access log in without a password. Turning it off means using this Mac needs a real account.",
			State: func() (bool, string, string) {
				if strings.Contains(out("/usr/sbin/sysadminctl", "-guestAccount", "status"), "enabled") {
					return false, "on", "off"
				}
				return true, "off", "off"
			},
			Save: func() (map[string]Value, error) {
				return map[string]Value{"guest": {Exists: true, Data: fmt.Sprint(strings.Contains(out("/usr/sbin/sysadminctl", "-guestAccount", "status"), "enabled"))}}, nil
			},
			Apply: func() error { return runErr("/usr/sbin/sysadminctl", "-guestAccount", "off") },
			Restore: func(o map[string]Value) error {
				if o["guest"].Data == "true" {
					return runErr("/usr/sbin/sysadminctl", "-guestAccount", "on")
				}
				return nil
			}},
		{ID: "screen_lock", Title: "Ask for the password right after sleep or the screen saver", Interactive: true,
			Why: "If the screen locks only after a delay (or never), anyone who walks up to this Mac in that window gets in without a password.",
			State: func() (bool, string, string) {
				s := screenLock()
				if s == "immediate" || s == "unknown" || s == "5 seconds" {
					return true, s, "immediately"
				}
				return false, map[bool]string{true: "never", false: "after " + s}[s == "off"], "immediately"
			},
			Save: func() (map[string]Value, error) {
				return map[string]Value{"screenLock": {Exists: true, Data: screenLock()}}, nil
			},
			Apply:   func() error { return setScreenLock("immediate") },
			Restore: func(o map[string]Value) error { return setScreenLock(o["screenLock"].Data) }},
		{ID: "updates", Title: "Install security updates automatically", Admin: true,
			Why: "Apple ships malware signatures (XProtect) and urgent security fixes as small background updates. With these off, this Mac misses protection against new threats until someone updates by hand.",
			State: func() (bool, string, string) {
				m, err := updSave()
				if err != nil {
					return true, "unknown", "on"
				}
				var off []string
				for _, p := range updates {
					if v := m[p.domain+" "+p.key]; v.Exists && v.Data == "0" {
						off = append(off, p.key)
					}
				}
				if len(off) == 0 {
					return true, "on", "on"
				}
				return false, "off: " + strings.Join(off, ", "), "on"
			},
			Save: updSave,
			Apply: func() error {
				for _, p := range updates {
					if err := p.write(Value{Exists: true, Type: "boolean", Data: "1"}); err != nil {
						return err
					}
				}
				return nil
			},
			Restore: updRestore},
		{ID: "file_extensions", Title: "Always show file extensions in Finder",
			Why: "Malware hides behind names like invoice.pdf.app: with extensions hidden you only see \"invoice.pdf\". Showing them makes disguised apps obvious. (Takes effect when Finder restarts.)",
			State: func() (bool, string, string) {
				v, _ := ext.read()
				if v.Exists && v.Data == "1" {
					return true, "shown", "shown"
				}
				return false, "hidden", "shown"
			},
			Save: extSave,
			Apply: func() error {
				return ext.write(Value{Exists: true, Type: "boolean", Data: "1"})
			},
			Restore: extRestore},
		{ID: "filevault", Title: "FileVault disk encryption",
			Why:    "Without FileVault, anyone who takes this Mac (or its drive) can read every file without your password.",
			Advice: "Turn it on in System Settings → Privacy & Security → FileVault, and keep the recovery key somewhere safe. (llmantivirus doesn't do this for you because it involves your recovery key.)",
			State: func() (bool, string, string) {
				s := out("/usr/bin/fdesetup", "status")
				if strings.Contains(s, "FileVault is On") {
					return true, "on", "on"
				}
				return false, sysutil.Trim(s, 80), "on"
			}},
		{ID: "sip", Title: "System Integrity Protection",
			Why:    "SIP stops anything, even with administrator rights, from modifying macOS itself. With it off, malware can hide inside the system.",
			Advice: "Restart into Recovery (hold the power button), open Terminal and run: csrutil enable",
			State: func() (bool, string, string) {
				s := out("/usr/bin/csrutil", "status")
				if strings.Contains(s, "enabled.") {
					return true, "on", "on"
				}
				return false, sysutil.Trim(s, 80), "on"
			}},
		{ID: "auto_login", Title: "Automatic login",
			Why:    "With automatic login, turning this Mac on opens your account without a password, along with your saved passwords and files.",
			Advice: "Turn it off in System Settings → Users & Groups → Automatically log in as: Off.",
			State: func() (bool, string, string) {
				r := sysutil.Run(10*time.Second, "/usr/bin/defaults", "read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser")
				if !r.OK() || strings.TrimSpace(r.Stdout) == "" {
					return true, "off", "off"
				}
				return false, "on (" + strings.TrimSpace(r.Stdout) + ")", "off"
			}},
	}
}
