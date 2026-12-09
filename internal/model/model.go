// Package model holds the data that flows through llmantivirus:
// findings from the detectors, verdicts from the analyst, and incidents.
package model

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Hit is one rule match. Scores add up per finding (one score per rule).
type Hit struct {
	Rule      string `json:"rule"`
	Score     int    `json:"score"`
	Detail    string `json:"detail"`
	Signature bool   `json:"signature,omitempty"`
}

// Artifact kinds: things on the machine an action can target.
const (
	KindProcess     = "process"
	KindFile        = "file"
	KindPersistence = "persistence"
	KindEndpoint    = "endpoint" // a remote address the machine talks to
	KindListener    = "listener" // a local port something listens on
	KindLogin       = "login"    // remote login attempts (SSH, Remote Desktop)
)

// Artifact is something llmantivirus could act on. The analyst only ever
// refers to artifacts by ID, so it can't invent targets.
type Artifact struct {
	ID         string         `json:"id"`
	Kind       string         `json:"kind"`
	Label      string         `json:"label"`
	Path       string         `json:"path,omitempty"`
	PID        int32          `json:"pid,omitempty"`
	CreateTime int64          `json:"create_time,omitempty"` // ms since epoch, guards against PID reuse
	SHA256     string         `json:"sha256,omitempty"`
	Mechanism  string         `json:"mechanism,omitempty"` // persistence: launchd, cron, run_key, service, ...
	Location   string         `json:"location,omitempty"`  // persistence: plist path, registry key, task path
	Address    string         `json:"address,omitempty"`   // endpoint: IP; listener: bind address
	Port       int            `json:"port,omitempty"`
	Proto      string         `json:"proto,omitempty"`
	Extra      map[string]any `json:"extra,omitempty"`
}

// Describe is a short human label.
func (a Artifact) Describe() string {
	switch a.Kind {
	case KindProcess:
		return fmt.Sprintf("%s (pid %d)", a.Label, a.PID)
	case KindEndpoint:
		if a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.Address, a.Port)
		}
		return a.Address
	case KindListener:
		return fmt.Sprintf("%s port %d (%s)", strings.ToUpper(a.Proto), a.Port, a.Label)
	}
	if a.Path != "" {
		return a.Path
	}
	if a.Location != "" {
		return a.Location
	}
	return a.Label
}

// Finding is what a detector saw, before anyone has judged it.
type Finding struct {
	Kind      string         `json:"kind"` // file, process, persistence, listener, rootkit
	Key       string         `json:"key"`  // stable identity of the thing (path, pid+start, registry value)
	CacheKey  string         `json:"cache_key"`
	Title     string         `json:"title"`
	Evidence  map[string]any `json:"evidence"`
	Hits      []Hit          `json:"hits"`
	Artifacts []Artifact     `json:"artifacts"`
}

// Score is the sum of each rule's best match, clamped to 0..100.
func (f *Finding) Score() int {
	best := map[string]int{}
	seen := map[string]bool{}
	for _, h := range f.Hits {
		if !seen[h.Rule] || h.Score > best[h.Rule] {
			best[h.Rule] = h.Score
			seen[h.Rule] = true
		}
	}
	total := 0
	for _, s := range best {
		total += s
	}
	return max(0, min(100, total))
}

// Signature reports whether a definitive signature matched.
func (f *Finding) Signature() bool {
	for _, h := range f.Hits {
		if h.Signature {
			return true
		}
	}
	return false
}

// Artifact looks an artifact up by ID.
func (f *Finding) Artifact(id string) *Artifact {
	for i := range f.Artifacts {
		if f.Artifacts[i].ID == id {
			return &f.Artifacts[i]
		}
	}
	return nil
}

// AddArtifact appends an artifact with the next ID (A1, A2, ...) and returns the ID.
func (f *Finding) AddArtifact(a Artifact) string {
	for _, have := range f.Artifacts {
		if have.Kind == a.Kind && have.Path == a.Path && have.PID == a.PID && have.Location == a.Location &&
			have.Address == a.Address && have.Port == a.Port && have.Mechanism == a.Mechanism {
			return have.ID
		}
	}
	a.ID = fmt.Sprintf("A%d", len(f.Artifacts)+1)
	f.Artifacts = append(f.Artifacts, a)
	return a.ID
}

// TopHits returns hits sorted by score, best first.
func (f *Finding) TopHits() []Hit {
	hs := append([]Hit(nil), f.Hits...)
	sort.SliceStable(hs, func(i, j int) bool {
		if hs[i].Signature != hs[j].Signature {
			return hs[i].Signature
		}
		return hs[i].Score > hs[j].Score
	})
	return hs
}

// HasRule reports whether any hit is from the named rule.
func (f *Finding) HasRule(rule string) bool {
	for _, h := range f.Hits {
		if h.Rule == rule {
			return true
		}
	}
	return false
}

// Actions an incident can take. The analyst may only pick from these.
const (
	ActDisablePersistence = "disable_persistence"
	ActSuspendProcess     = "suspend_process"
	ActKillProcess        = "kill_process"
	ActQuarantineFile     = "quarantine_file"
	ActBlockRemote        = "block_remote"
	ActCloseListener      = "close_listener"
)

// ActionKind maps each action to the artifact kind it targets.
var ActionKind = map[string]string{
	ActDisablePersistence: KindPersistence,
	ActSuspendProcess:     KindProcess,
	ActKillProcess:        KindProcess,
	ActQuarantineFile:     KindFile,
	ActBlockRemote:        KindEndpoint,
	ActCloseListener:      KindListener,
}

// ActionOrder: cut the network, stop restarts, stop processes, then clean files.
var ActionOrder = []string{ActBlockRemote, ActCloseListener, ActDisablePersistence, ActSuspendProcess,
	ActKillProcess, ActQuarantineFile}

// OrderIndex gives an action's position in ActionOrder.
func OrderIndex(action string) int {
	for i, a := range ActionOrder {
		if a == action {
			return i
		}
	}
	return len(ActionOrder)
}

// ProposedAction is one step of a response plan.
type ProposedAction struct {
	Action string `json:"action"`
	Target string `json:"target"`
	Reason string `json:"reason"`
}

// Verdict is the judgment on a finding.
type Verdict struct {
	Verdict           string           `json:"verdict"` // malicious, suspicious, benign
	Confidence        float64          `json:"confidence"`
	ThreatName        string           `json:"threat_name"`
	Category          string           `json:"category"`
	Summary           string           `json:"summary"`
	Reasoning         string           `json:"reasoning"`
	Mitre             []string         `json:"mitre,omitempty"`
	Actions           []ProposedAction `json:"actions,omitempty"`
	UserSteps         []string         `json:"user_steps,omitempty"`
	Source            string           `json:"source"` // signature, heuristic, llm, cache
	Model             string           `json:"model,omitempty"`
	InjectionDetected bool             `json:"injection_detected,omitempty"`
}

// ActionResult is what happened when an action ran.
type ActionResult struct {
	Action     string  `json:"action"`
	Target     string  `json:"target"`
	Label      string  `json:"label"`
	Status     string  `json:"status"` // done, skipped, failed, dry_run
	Detail     string  `json:"detail"`
	Reversible bool    `json:"reversible,omitempty"`
	VaultID    string  `json:"vault_id,omitempty"`
	At         float64 `json:"at"`
}

// Incident statuses.
const (
	StatusMitigated     = "mitigated"
	StatusPartial       = "partial"
	StatusNeedsApproval = "needs_approval"
	StatusOpen          = "open"
	StatusDismissed     = "dismissed"
	StatusReverted      = "reverted"
	StatusDryRun        = "dry_run"
)

// Incident ties a finding to its verdict and the response.
type Incident struct {
	ID       string           `json:"id"`
	Created  float64          `json:"created"`
	Updated  float64          `json:"updated"`
	Status   string           `json:"status"`
	Severity string           `json:"severity"`
	Title    string           `json:"title"`
	Finding  Finding          `json:"finding"`
	Verdict  Verdict          `json:"verdict"`
	Planned  []ProposedAction `json:"planned,omitempty"`
	Actions  []ActionResult   `json:"actions,omitempty"`
	Notes    []string         `json:"notes,omitempty"`
}

// NewIncidentID returns an ID like INC-261208-6fa2bb.
func NewIncidentID() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return "INC-" + time.Now().Format("060102") + "-" + hex.EncodeToString(b)
}

// Now is the current time as float seconds (the JSON timestamp format).
func Now() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}
