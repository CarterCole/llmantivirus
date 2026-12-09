// Package vault is the reversible quarantine: files are moved (never deleted)
// into a private folder with a record of where they came from. Settings that
// aren't files (registry values, crontab lines, scheduled tasks) are backed up
// here before they're removed.
package vault

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"time"
)

var idRE = regexp.MustCompile(`^Q-[0-9a-f]{10}$`)

// Entry describes one vault item.
type Entry struct {
	ID           string         `json:"id"`
	Kind         string         `json:"kind"` // file, persistence, ...
	Mechanism    string         `json:"mechanism,omitempty"`
	OriginalPath string         `json:"original_path"`
	Label        string         `json:"label,omitempty"`
	Incident     string         `json:"incident"`
	Reason       string         `json:"reason"`
	SHA256       string         `json:"sha256,omitempty"`
	At           float64        `json:"at"`
	Mode         uint32         `json:"mode,omitempty"`
	HasPayload   bool           `json:"has_payload"`
	State        string         `json:"state"` // quarantined, restored, purged
	Extra        map[string]any `json:"extra,omitempty"`
}

// Vault manages the quarantine folder.
type Vault struct{ Root string }

// New opens a vault at root.
func New(root string) *Vault {
	_ = os.MkdirAll(root, 0o700)
	return &Vault{Root: root}
}

func newID() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return "Q-" + hex.EncodeToString(b)
}

func (v *Vault) dir(id string) string { return filepath.Join(v.Root, id) }

func (v *Vault) save(e *Entry) error {
	b, _ := json.MarshalIndent(e, "", "  ")
	return os.WriteFile(filepath.Join(v.dir(e.ID), "meta.json"), b, 0o600)
}

// Quarantine moves path into the vault and locks it.
func (v *Vault) Quarantine(path, incident, reason, kind, sha string, extra map[string]any) (*Entry, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	e := &Entry{ID: newID(), Kind: kind, OriginalPath: path, Incident: incident, Reason: reason, SHA256: sha,
		At: float64(time.Now().Unix()), Mode: uint32(st.Mode().Perm()), HasPayload: true, State: "quarantined", Extra: extra}
	if e.Extra == nil {
		e.Extra = map[string]any{}
	}
	e.Extra["moved"] = true
	if err := os.MkdirAll(v.dir(e.ID), 0o700); err != nil {
		return nil, err
	}
	dst := filepath.Join(v.dir(e.ID), "payload")
	if err := move(path, dst); err != nil {
		_ = os.RemoveAll(v.dir(e.ID))
		return nil, err
	}
	lock(dst)
	if err := v.save(e); err != nil {
		return nil, err
	}
	return e, nil
}

// Backup records something that isn't a file (or a copy of one) so it can be
// put back later. payload may be nil.
func (v *Vault) Backup(kind, mechanism, original, label, incident, reason string, payload []byte, extra map[string]any) (*Entry, error) {
	e := &Entry{ID: newID(), Kind: kind, Mechanism: mechanism, OriginalPath: original, Label: label, Incident: incident,
		Reason: reason, At: float64(time.Now().Unix()), State: "quarantined", Extra: extra}
	if err := os.MkdirAll(v.dir(e.ID), 0o700); err != nil {
		return nil, err
	}
	if payload != nil {
		e.HasPayload = true
		if err := os.WriteFile(filepath.Join(v.dir(e.ID), "payload"), payload, 0o600); err != nil {
			return nil, err
		}
	}
	return e, v.save(e)
}

// Get reads an entry.
func (v *Vault) Get(id string) (*Entry, error) {
	if !idRE.MatchString(id) {
		return nil, fmt.Errorf("not a vault id: %s", id)
	}
	b, err := os.ReadFile(filepath.Join(v.dir(id), "meta.json"))
	if err != nil {
		return nil, fmt.Errorf("no vault item %s", id)
	}
	var e Entry
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// Payload reads a backup payload.
func (v *Vault) Payload(id string) ([]byte, error) {
	if !idRE.MatchString(id) {
		return nil, fmt.Errorf("not a vault id: %s", id)
	}
	p := filepath.Join(v.dir(id), "payload")
	unlock(p, 0o600)
	defer lock(p)
	return os.ReadFile(p)
}

// List returns all entries, newest first.
func (v *Vault) List() []*Entry {
	ents, _ := os.ReadDir(v.Root)
	var out []*Entry
	for _, d := range ents {
		if e, err := v.Get(d.Name()); err == nil {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At > out[j].At })
	return out
}

// Restore moves a quarantined file back. With force, an existing file at the
// original path is kept and the restored copy gets a suffix.
func (v *Vault) Restore(id string, force bool) (string, error) {
	e, err := v.Get(id)
	if err != nil {
		return "", err
	}
	if e.State != "quarantined" {
		return "", fmt.Errorf("%s is %s", id, e.State)
	}
	if moved, _ := e.Extra["moved"].(bool); !moved {
		return "", fmt.Errorf("%s is a %s backup; restore it through its incident", id, e.Kind)
	}
	dst := e.OriginalPath
	if _, err := os.Lstat(dst); err == nil {
		if !force {
			return "", fmt.Errorf("%s exists again; restore with force to keep both", dst)
		}
		dst = dst + ".restored-" + id
	}
	src := filepath.Join(v.dir(id), "payload")
	unlock(src, fs.FileMode(e.Mode))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	if err := move(src, dst); err != nil {
		lock(src)
		return "", err
	}
	_ = os.Chmod(dst, fs.FileMode(e.Mode))
	e.State = "restored"
	return dst, v.save(e)
}

// MarkRestored records that a non-file backup was put back.
func (v *Vault) MarkRestored(id string) error {
	e, err := v.Get(id)
	if err != nil {
		return err
	}
	e.State = "restored"
	return v.save(e)
}

// Purge deletes an item for good.
func (v *Vault) Purge(id string) error {
	if _, err := v.Get(id); err != nil {
		return err
	}
	p := filepath.Join(v.dir(id), "payload")
	unlock(p, 0o700)
	_ = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
		if err == nil {
			_ = os.Chmod(path, 0o700)
		}
		return nil
	})
	return os.RemoveAll(v.dir(id))
}

func lock(p string) {
	if runtime.GOOS == "windows" {
		_ = os.Chmod(p, 0o400)
		return
	}
	_ = os.Chmod(p, 0) // top level only: keeps a bundle's own permissions intact
}

func unlock(p string, mode fs.FileMode) {
	if mode == 0 {
		mode = 0o600
	}
	st, err := os.Lstat(p)
	if err == nil && st.IsDir() {
		mode |= 0o700
	} else {
		mode |= 0o600
	}
	_ = os.Chmod(p, mode)
}

// move renames, falling back to copy+delete across volumes.
func move(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := copyTree(src, dst); err != nil {
		_ = os.RemoveAll(dst)
		return err
	}
	return os.RemoveAll(src)
}

func copyTree(src, dst string) error {
	st, err := os.Lstat(src)
	if err != nil {
		return err
	}
	switch {
	case st.Mode()&os.ModeSymlink != 0:
		t, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(t, dst)
	case st.IsDir():
		if err := os.MkdirAll(dst, st.Mode().Perm()|0o700); err != nil {
			return err
		}
		ents, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if err := copyTree(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return os.Chmod(dst, st.Mode().Perm())
	default:
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, st.Mode().Perm()|0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
		return os.Chmod(dst, st.Mode().Perm())
	}
}

// ErrNotFile is returned when a non-file entry is restored as a file.
var ErrNotFile = errors.New("not a file entry")
