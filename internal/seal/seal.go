// Package seal keeps a signed copy of the settings you approved, so a
// program that edits config.toml (to allowlist itself, switch to dry run,
// or point the AI analyst at its own server) doesn't change what
// llmantivirus does. Changes take effect after `llmantivirus config
// approve`, which asks for Touch ID / your password.
//
// The signature uses llmantivirus's own secret key (see package secret),
// so the approved copy can't be forged. The seal is kept in the default
// home folder, which the config file can't redirect.
package seal

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"

	"github.com/BurntSushi/toml"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/secret"
)

type record struct {
	Path    string `json:"path"`
	Exists  bool   `json:"exists"`
	Content string `json:"content"` // base64
	MAC     string `json:"mac"`
}

// Result says what Apply found.
type Result struct {
	Sealed   bool     // this run sealed the settings for the first time
	Changed  []string // settings that differ from the approved ones
	Tampered bool     // the seal itself was edited
	NoKey    error    // no secret key here, so nothing could be checked
}

// Note is a one-line message for the log, or "".
func (r Result) Note(path string) string {
	switch {
	case r.Tampered:
		return fmt.Sprintf("SETTINGS: the approved copy of %s was tampered with, so llmantivirus is running with its built-in defaults. Check the file, then run: llmantivirus config approve", path)
	case len(r.Changed) > 0:
		return fmt.Sprintf("SETTINGS: %s was changed outside llmantivirus (%v). Running with the settings you last approved; if you made this change, run: llmantivirus config approve", path, r.Changed)
	}
	return ""
}

// Home is the folder that keeps the seals and the key that signs them:
// the default home folder, which the config file can't redirect. Guardians
// set it from their signed settings.
var Home = ""

func home() string {
	if Home != "" {
		return Home
	}
	return config.DefaultHome()
}

// Dir is where the seals are kept.
func Dir() string { return home() }

func file(path string) string {
	h := sha256.Sum256([]byte(path))
	return filepath.Join(home(), "seals", hex.EncodeToString(h[:8])+".json")
}

func current(path string) ([]byte, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return b, err == nil, err
}

func mac(r record) string {
	return secret.MAC(home(), "config-seal", r.Path, fmt.Sprint(r.Exists), r.Content)
}

func load(path string) (*record, error) {
	b, err := os.ReadFile(file(path))
	if err != nil {
		return nil, err
	}
	var r record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Approve seals the config file as it is now.
func Approve(path string) error {
	data, exists, err := current(path)
	if err != nil {
		return err
	}
	if _, err := secret.Key(home()); err != nil {
		return fmt.Errorf("no secret key to sign with: %w", err)
	}
	r := record{Path: path, Exists: exists, Content: base64.StdEncoding.EncodeToString(data)}
	r.MAC = mac(r)
	b, _ := json.MarshalIndent(r, "", "  ")
	if err := os.MkdirAll(filepath.Dir(file(path)), 0o700); err != nil {
		return err
	}
	tmp := file(path) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file(path))
}

// Approved returns the approved content of the config file.
func Approved(path string) (data []byte, exists bool, err error) {
	r, err := load(path)
	if err != nil {
		return nil, false, err
	}
	if !secret.Check(home(), "config-seal", r.MAC, r.Path, fmt.Sprint(r.Exists), r.Content) {
		return nil, false, errors.New("the seal's signature doesn't match")
	}
	data, err = base64.StdEncoding.DecodeString(r.Content)
	return data, r.Exists, err
}

// Apply checks cfg's file against the approved copy. The first time, it
// approves the file as it is. If the file changed since, it returns the
// approved settings instead (with the same environment overrides) and the
// names of the settings that changed.
func Apply(cfg *config.Config) (*config.Config, Result) {
	var res Result
	if cfg.Path == "" {
		return cfg, res
	}
	if _, err := secret.Key(home()); err != nil {
		res.NoKey = err
		return cfg, res
	}
	data, exists, err := current(cfg.Path)
	if err != nil {
		return cfg, res
	}
	if _, err := os.Stat(file(cfg.Path)); errors.Is(err, os.ErrNotExist) {
		if Approve(cfg.Path) == nil {
			res.Sealed = true
		}
		return cfg, res
	}
	appr, apprExists, err := Approved(cfg.Path)
	if err != nil {
		// Someone broke the seal. Trusting the current file would let them
		// in, so run with the built-in defaults until it's approved again.
		res.Tampered = true
		if def, err := config.Parse(cfg.Path, nil, false); err == nil {
			return def, res
		}
		return cfg, res
	}
	if apprExists == exists && string(appr) == string(data) {
		return cfg, res
	}
	res.Changed = Diff(appr, data)
	if len(res.Changed) == 0 {
		return cfg, res // only comments or formatting changed
	}
	old, err := config.Parse(cfg.Path, appr, apprExists)
	if err != nil {
		return cfg, res
	}
	return old, res
}

// Diff lists the top-level settings that differ between two config files.
func Diff(a, b []byte) []string {
	var ma, mb map[string]any
	_, _ = toml.Decode(string(a), &ma)
	_, _ = toml.Decode(string(b), &mb)
	seen := map[string]bool{}
	var out []string
	for _, m := range []map[string]any{ma, mb} {
		for k := range m {
			if !seen[k] && !reflect.DeepEqual(ma[k], mb[k]) {
				out = append(out, k)
			}
			seen[k] = true
		}
	}
	sort.Strings(out)
	return out
}
