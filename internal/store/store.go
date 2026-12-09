// Package store keeps incidents, cached verdicts and hash lists as JSON files.
package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/CarterCole/llmantivirus/internal/model"
)

var idRE = regexp.MustCompile(`^INC-\d{6}-[0-9a-f]{6}$`)

type cached struct {
	Verdict model.Verdict `json:"verdict"`
	At      float64       `json:"at"`
}

type hashes struct {
	Block map[string]string `json:"block"`
	Allow map[string]string `json:"allow"`
}

// Store is safe for concurrent use.
type Store struct {
	dir      string
	mu       sync.Mutex
	byKey    map[string]string // finding key -> newest incident id
	verdicts map[string]cached
	hashes   hashes
}

// Open loads (or creates) a store in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "items"), 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, byKey: map[string]string{}, verdicts: map[string]cached{},
		hashes: hashes{Block: map[string]string{}, Allow: map[string]string{}}}
	_ = readJSON(filepath.Join(dir, "verdicts.json"), &s.verdicts)
	_ = readJSON(filepath.Join(dir, "hashes.json"), &s.hashes)
	if s.hashes.Block == nil {
		s.hashes.Block = map[string]string{}
	}
	if s.hashes.Allow == nil {
		s.hashes.Allow = map[string]string{}
	}
	incs, _ := s.all()
	sort.Slice(incs, func(i, j int) bool { return incs[i].Created < incs[j].Created })
	for _, inc := range incs {
		s.byKey[inc.Finding.Key] = inc.ID
	}
	return s, nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Store) all() ([]*model.Incident, error) {
	ents, err := os.ReadDir(filepath.Join(s.dir, "items"))
	if err != nil {
		return nil, err
	}
	var out []*model.Incident
	for _, e := range ents {
		if filepath.Ext(e.Name()) != ".json" {
			continue
		}
		var inc model.Incident
		if readJSON(filepath.Join(s.dir, "items", e.Name()), &inc) == nil {
			out = append(out, &inc)
		}
	}
	return out, nil
}

// SaveIncident writes an incident.
func (s *Store) SaveIncident(inc *model.Incident) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inc.Updated = model.Now()
	s.byKey[inc.Finding.Key] = inc.ID
	return writeJSON(filepath.Join(s.dir, "items", inc.ID+".json"), inc)
}

// GetIncident reads one incident.
func (s *Store) GetIncident(id string) (*model.Incident, error) {
	if !idRE.MatchString(id) {
		return nil, errors.New("not an incident id: " + id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var inc model.Incident
	if err := readJSON(filepath.Join(s.dir, "items", id+".json"), &inc); err != nil {
		return nil, errors.New("no incident " + id)
	}
	return &inc, nil
}

// ListIncidents returns the newest first.
func (s *Store) ListIncidents(limit int) []*model.Incident {
	s.mu.Lock()
	incs, _ := s.all()
	s.mu.Unlock()
	sort.Slice(incs, func(i, j int) bool { return incs[i].Created > incs[j].Created })
	if limit > 0 && len(incs) > limit {
		incs = incs[:limit]
	}
	return incs
}

// LatestForKey returns the newest incident about the same thing.
func (s *Store) LatestForKey(key string) *model.Incident {
	s.mu.Lock()
	id, ok := s.byKey[key]
	s.mu.Unlock()
	if !ok {
		return nil
	}
	inc, err := s.GetIncident(id)
	if err != nil {
		return nil
	}
	return inc
}

// Counts tallies incidents by status.
func (s *Store) Counts() map[string]int {
	out := map[string]int{}
	for _, inc := range s.ListIncidents(0) {
		out[inc.Status]++
	}
	return out
}

// CacheVerdict remembers a verdict for identical content.
func (s *Store) CacheVerdict(key string, v model.Verdict) {
	if key == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.verdicts[key] = cached{Verdict: v, At: model.Now()}
	_ = writeJSON(filepath.Join(s.dir, "verdicts.json"), s.verdicts)
}

// CachedVerdict returns a fresh cached verdict.
func (s *Store) CachedVerdict(key string, maxAgeDays float64) *model.Verdict {
	if key == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.verdicts[key]
	if !ok || model.Now()-c.At > maxAgeDays*86400 {
		return nil
	}
	v := c.Verdict
	v.Source = "cache"
	return &v
}

// ForgetVerdict drops a cached verdict (after a false alarm).
func (s *Store) ForgetVerdict(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.verdicts, key)
	_ = writeJSON(filepath.Join(s.dir, "verdicts.json"), s.verdicts)
}

// SetHash puts a hash on the block or allow list (removing it from the other).
func (s *Store) SetHash(sha, list, reason string) {
	if sha == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if list == "block" {
		s.hashes.Block[sha] = reason
		delete(s.hashes.Allow, sha)
	} else {
		s.hashes.Allow[sha] = reason
		delete(s.hashes.Block, sha)
	}
	_ = writeJSON(filepath.Join(s.dir, "hashes.json"), s.hashes)
}

// HashStatus returns "block", "allow" or "".
func (s *Store) HashStatus(sha string) (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.hashes.Allow[sha]; ok {
		return "allow", r
	}
	if r, ok := s.hashes.Block[sha]; ok {
		return "block", r
	}
	return "", ""
}

// Stamp formats a float timestamp.
func Stamp(t float64) string {
	return time.Unix(int64(t), 0).Format("2006-01-02 15:04")
}
