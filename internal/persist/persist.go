// Package persist finds and removes the ways programs get themselves started
// again: launch items, Run keys, services, scheduled tasks, cron, login hooks,
// shell profiles, hosts-file hijacks, WMI subscriptions and more.
package persist

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/rules"
	"github.com/CarterCole/llmantivirus/internal/vault"
)

// Item is one persistence entry.
type Item struct {
	Mechanism   string         `json:"mechanism"`
	Label       string         `json:"label"`
	Location    string         `json:"location"`
	Command     string         `json:"command,omitempty"`
	Program     string         `json:"program,omitempty"`
	Script      string         `json:"script,omitempty"`
	Inline      bool           `json:"inline_code,omitempty"`
	Scope       string         `json:"scope"` // user or system
	Created     float64        `json:"created,omitempty"`
	Modified    float64        `json:"modified,omitempty"`
	Fingerprint string         `json:"-"`
	Hits        []model.Hit    `json:"-"`
	Extra       map[string]any `json:"extra,omitempty"`
	Text        string         `json:"text,omitempty"` // definition excerpt (plist, task XML, value data)
	FileBacked  bool           `json:"-"`              // Location is a file that can be quarantined
	Actionable  bool           `json:"-"`              // Disable knows how to remove it
}

// Key identifies the item across scans.
func (it Item) Key() string {
	k := it.Mechanism + ":" + it.Location
	if n, ok := it.Extra["name"].(string); ok {
		k += ":" + n
	}
	if l, ok := it.Extra["line_text"].(string); ok {
		k += ":" + l
	}
	return k
}

// Artifact turns an item into an actionable artifact.
func (it Item) Artifact() model.Artifact {
	extra := map[string]any{}
	for k, v := range it.Extra {
		extra[k] = v
	}
	extra["scope"] = it.Scope
	return model.Artifact{Kind: model.KindPersistence, Label: it.Label, Mechanism: it.Mechanism, Location: it.Location,
		Path: pathIf(it.FileBacked, it.Location), Extra: extra}
}

func pathIf(ok bool, p string) string {
	if ok {
		return p
	}
	return ""
}

func fingerprint(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:8])
}

// Options controls enumeration.
type Options struct {
	ShellProfiles []string
}

// ErrNeedsAdmin is returned when an action needs root / Administrator.
var ErrNeedsAdmin = errors.New("needs administrator rights (run llmantivirus with sudo, or from an elevated prompt)")

// Outcome describes a disable.
type Outcome struct {
	Detail     string
	VaultID    string
	Reversible bool
}

func fileTimes(path string) (created, modified float64) {
	st, err := os.Lstat(path)
	if err != nil {
		return 0, 0
	}
	return birthTime(st), float64(st.ModTime().Unix())
}

// RecentHit flags entries created in the last 3 days.
func RecentHit(prefix string, created float64) []model.Hit {
	if created > 0 && time.Since(time.Unix(int64(created), 0)) < 72*time.Hour {
		return []model.Hit{{Rule: prefix + ".recent", Score: 10, Detail: "created in the last 3 days"}}
	}
	return nil
}

// ------------------------------------------------------------ line files

// lineItems turns suspicious lines of a text file into items.
func lineItems(mech, path, scope string, extraHits func(line string) []model.Hit) []Item {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	created, modified := fileTimes(path)
	var out []Item
	for i, ln := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		var hits []model.Hit
		for _, lh := range rules.LineHits(ln, filepath.Base(path)) {
			hits = append(hits, lh.Hits...)
		}
		if extraHits != nil {
			hits = append(hits, extraHits(ln)...)
		}
		if len(hits) == 0 {
			continue
		}
		out = append(out, Item{Mechanism: mech, Label: fmt.Sprintf("%s line %d", filepath.Base(path), i+1), Location: path,
			Command: ln, Scope: scope, Created: created, Modified: modified, Hits: hits, Actionable: true,
			Fingerprint: fingerprint(ln), Extra: map[string]any{"line": i + 1, "line_text": ln}})
	}
	return out
}

// Sensitive domains: redirecting these (in the hosts file or DNS) is an
// attack (phishing, blocking updates or security tools).
var sensitiveHostRE = regexp.MustCompile(`(?i)(^|\.)(apple\.com|icloud\.com|microsoft\.com|microsoftonline\.com|windowsupdate\.com|live\.com|office\.com|` +
	`google\.com|googleapis\.com|gstatic\.com|github\.com|githubusercontent\.com|anthropic\.com|claude\.ai|openai\.com|` +
	`paypal\.com|chase\.com|bankofamerica\.com|wellsfargo\.com|coinbase\.com|binance\.com|kraken\.com|metamask\.io|` +
	`malwarebytes\.com|kaspersky\.com|avast\.com|avg\.com|eset\.com|sophos\.com|crowdstrike\.com|sentinelone\.com|` +
	`virustotal\.com|objective-see\.org|mozilla\.org|update\.microsoft\.com|swscan\.apple\.com|mesu\.apple\.com|xp\.apple\.com)$`)

// SensitiveHost reports a sign-in, update, banking or security site (or a
// name under one): redirecting it is an attack.
func SensitiveHost(host string) bool { return sensitiveHostRE.MatchString(host) }

func hostsHits(line string) []model.Hit {
	f := strings.Fields(line)
	if len(f) < 2 || strings.HasPrefix(f[0], "#") {
		return nil
	}
	ip := f[0]
	for _, host := range f[1:] {
		if strings.HasPrefix(host, "#") {
			break
		}
		if !sensitiveHostRE.MatchString(host) || host == "localhost" {
			continue
		}
		if ip == "127.0.0.1" || ip == "0.0.0.0" || ip == "::1" || ip == "::" {
			return []model.Hit{{Rule: "persist.hosts_block", Score: 35,
				Detail: fmt.Sprintf("hosts file blocks %s (security, update or account site)", host)}}
		}
		return []model.Hit{{Rule: "persist.hosts_hijack", Score: 60,
			Detail: fmt.Sprintf("hosts file sends %s to %s (possible phishing or interception)", host, ip)}}
	}
	return nil
}

// HostsItems checks the hosts file.
func HostsItems(path string) []Item {
	return lineItems("hosts_entry", path, "system", hostsHits)
}

// ProfileItems checks shell / PowerShell profiles line by line.
func ProfileItems(paths []string) []Item {
	var out []Item
	for _, p := range paths {
		out = append(out, lineItems("profile_line", p, "user", nil)...)
	}
	return out
}

const disabledMarker = "# disabled by llmantivirus "

// commentOutLine disables a line in a text file and backs up the original.
func commentOutLine(v *vault.Vault, art model.Artifact, incident string, comment string) (Outcome, error) {
	path := art.Location
	line, _ := art.Extra["line_text"].(string)
	b, err := os.ReadFile(path)
	if err != nil {
		return Outcome{}, err
	}
	lines := strings.Split(string(b), "\n")
	found := false
	for i, ln := range lines {
		if ln == line {
			lines[i] = comment + incident + ": " + ln
			found = true
			break
		}
	}
	if !found {
		return Outcome{Detail: "the line is already gone"}, nil
	}
	e, err := v.Backup(model.KindPersistence, art.Mechanism, path, art.Label, incident, "line commented out", b,
		map[string]any{"line_text": line, "comment": comment})
	if err != nil {
		return Outcome{}, err
	}
	st, _ := os.Stat(path)
	mode := os.FileMode(0o644)
	if st != nil {
		mode = st.Mode().Perm()
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), mode); err != nil {
		if os.IsPermission(err) {
			return Outcome{}, ErrNeedsAdmin
		}
		return Outcome{}, err
	}
	return Outcome{Detail: fmt.Sprintf("Commented out %s in %s", art.Label, path), VaultID: e.ID, Reversible: true}, nil
}

// uncommentLine reverses commentOutLine.
func uncommentLine(e *vault.Entry) error {
	line, _ := e.Extra["line_text"].(string)
	comment, _ := e.Extra["comment"].(string)
	b, err := os.ReadFile(e.OriginalPath)
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	for i, ln := range lines {
		if strings.HasPrefix(ln, comment+e.Incident+": ") && strings.HasSuffix(ln, line) {
			lines[i] = line
			st, _ := os.Stat(e.OriginalPath)
			return os.WriteFile(e.OriginalPath, []byte(strings.Join(lines, "\n")), st.Mode().Perm())
		}
	}
	return fmt.Errorf("couldn't find the disabled line in %s", e.OriginalPath)
}

// Describe is a one-line summary for evidence.
func (it Item) Describe() string {
	s := it.Mechanism + " " + it.Label
	if it.Command != "" {
		s += ": " + it.Command
	}
	return s
}
