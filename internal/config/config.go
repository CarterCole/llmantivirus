// Package config loads llmantivirus settings from TOML, the environment and flags.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// Config is every setting. TOML keys match the `toml` tags; all are optional.
type Config struct {
	// response policy
	Mode                  string  `toml:"mode"`    // "auto": act on confirmed threats; "monitor": alert only
	DryRun                bool    `toml:"dry_run"` // plan and report but change nothing
	AutoActConfidence     float64 `toml:"auto_act_confidence"`
	HeuristicAutoActScore int     `toml:"heuristic_auto_act_score"`
	SuspendSuspicious     bool    `toml:"suspend_suspicious"`

	// analyst
	UseLLM             bool    `toml:"use_llm"`
	Provider           string  `toml:"provider"` // "anthropic" (Claude, or an Anthropic-compatible router) or "openai" (OpenAI-compatible: Ollama, LM Studio, llama.cpp, vLLM, routers)
	Model              string  `toml:"model"`
	Effort             string  `toml:"effort"`
	BaseURL            string  `toml:"base_url"`     // custom endpoint (router or local model server)
	APIKeyEnv          string  `toml:"api_key_env"`  // name of the env var holding the key
	APIKeyFile         string  `toml:"api_key_file"` // or a file holding just the key (keep it 0600)
	LLMTimeoutSeconds  int     `toml:"llm_timeout_seconds"`
	LLMMinScore        int     `toml:"llm_min_score"`
	AlertMinScore      int     `toml:"alert_min_score"`
	MaxLLMCallsPerHour int     `toml:"max_llm_calls_per_hour"`
	MaxSampleBytes     int     `toml:"max_sample_bytes"`
	Redact             bool    `toml:"redact"`
	VerdictCacheDays   float64 `toml:"verdict_cache_days"`

	// what to watch
	WatchPaths          []string `toml:"watch_paths"`
	ShellProfiles       []string `toml:"shell_profiles"`
	ScanProcesses       bool     `toml:"scan_processes"`
	ScanPersistence     bool     `toml:"scan_persistence"`
	ScanNetwork         bool     `toml:"scan_network"`
	ScanRootkit         bool     `toml:"scan_rootkit"`
	ScanLogins          bool     `toml:"scan_logins"` // SSH / Remote Desktop login attempts
	WatchVolumes        bool     `toml:"watch_volumes"`
	ProcessInterval     float64  `toml:"process_interval"`
	PersistenceInterval float64  `toml:"persistence_interval"`
	NetworkInterval     float64  `toml:"network_interval"`
	RootkitInterval     float64  `toml:"rootkit_interval"`
	FileInterval        float64  `toml:"file_interval"`
	RecentDays          int      `toml:"recent_days"`
	MaxScanFiles        int      `toml:"max_scan_files"`
	TrustedDotdirs      []string `toml:"trusted_dotdirs"`

	// network containment
	BlockRemotes   bool `toml:"block_remotes"`   // allow block_remote actions (firewall rules)
	CloseListeners bool `toml:"close_listeners"` // allow close_listener actions
	AutoIsolate    bool `toml:"auto_isolate"`    // under attack: cut the internet when data is leaving

	// under attack
	Guardians   int  `toml:"guardians"`   // redundant copies in --im-under-attack mode
	Resurrector bool `toml:"resurrector"` // launchd job / scheduled task that revives the guardians if all are killed

	// alerts and UI
	Notify        bool `toml:"notify"`
	ModalAlerts   bool `toml:"modal_alerts"`
	Dashboard     bool `toml:"dashboard"`
	DashboardPort int  `toml:"dashboard_port"`

	// allowlists
	AllowPaths   []string `toml:"allow_paths"`
	AllowHashes  []string `toml:"allow_hashes"`
	AllowSigners []string `toml:"allow_signers"` // Apple team IDs or Windows signer names

	Home string `toml:"home"`

	// Runtime-only (not read from the file).
	UnderAttack bool   `toml:"-"`
	Path        string `toml:"-"`
	Loaded      bool   `toml:"-"`
}

// Default returns the defaults for this OS.
func Default() *Config {
	c := &Config{
		Mode:                  "auto",
		Resurrector:           true,
		ScanLogins:            true,
		AutoActConfidence:     0.85,
		HeuristicAutoActScore: 90,
		UseLLM:                true,
		Provider:              "anthropic",
		Model:                 "claude-opus-5-5",
		Effort:                "medium",
		LLMTimeoutSeconds:     120,
		LLMMinScore:           40,
		AlertMinScore:         50,
		MaxLLMCallsPerHour:    40,
		MaxSampleBytes:        24000,
		Redact:                true,
		VerdictCacheDays:      14,
		ScanProcesses:         true,
		ScanPersistence:       true,
		ScanNetwork:           true,
		ScanRootkit:           true,
		WatchVolumes:          true,
		ProcessInterval:       3,
		PersistenceInterval:   30,
		NetworkInterval:       10,
		RootkitInterval:       300,
		FileInterval:          2,
		RecentDays:            7,
		MaxScanFiles:          50000,
		BlockRemotes:          true,
		CloseListeners:        true,
		AutoIsolate:           true,
		Guardians:             3,
		Notify:                true,
		ModalAlerts:           true,
		Dashboard:             true,
		DashboardPort:         8765,
	}
	if runtime.GOOS == "windows" {
		c.WatchPaths = []string{`~\Downloads`, `~\Desktop`, `%TEMP%`, `%PUBLIC%`, `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`}
		c.ShellProfiles = []string{`~\Documents\WindowsPowerShell\profile.ps1`, `~\Documents\PowerShell\Microsoft.PowerShell_profile.ps1`}
	} else {
		c.WatchPaths = []string{"~/Downloads", "~/Desktop", "/tmp", "/Users/Shared", "~/Library/LaunchAgents"}
		c.ShellProfiles = []string{"~/.zshrc", "~/.zprofile", "~/.zshenv", "~/.zlogin", "~/.bashrc", "~/.bash_profile", "~/.profile"}
	}
	c.Home = DefaultHome()
	return c
}

// DefaultHome is where incidents, the vault and logs live.
func DefaultHome() string {
	if v := os.Getenv("LLMANTIVIRUS_HOME"); v != "" {
		return Expand(v)
	}
	switch runtime.GOOS {
	case "windows":
		if IsAdmin() {
			return filepath.Join(os.Getenv("ProgramData"), "llmantivirus")
		}
		return filepath.Join(os.Getenv("LOCALAPPDATA"), "llmantivirus")
	case "darwin":
		if os.Geteuid() == 0 {
			return "/Library/Application Support/llmantivirus"
		}
		return Expand("~/Library/Application Support/llmantivirus")
	}
	if os.Geteuid() == 0 {
		return "/var/lib/llmantivirus"
	}
	return Expand("~/.local/share/llmantivirus")
}

// ConfigDir holds config.toml and the user blocklist.
func ConfigDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("APPDATA"), "llmantivirus")
	}
	return Expand("~/.config/llmantivirus")
}

// DefaultPath is the config file location.
func DefaultPath() string {
	if v := os.Getenv("LLMANTIVIRUS_CONFIG"); v != "" {
		return Expand(v)
	}
	return filepath.Join(ConfigDir(), "config.toml")
}

// Load reads the config file (if any) and applies environment overrides.
func Load(path string) (*Config, error) {
	c, err := LoadFile(path)
	if err != nil {
		return nil, err
	}
	c.ApplyEnv()
	return c, c.Validate()
}

// LoadFile reads the config file (if any) without environment overrides.
func LoadFile(path string) (*Config, error) {
	if path == "" {
		path = DefaultPath()
	}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return Parse(path, data, err == nil)
}

// Parse builds a config from a file's content (exists false: no file, so
// the defaults). Environment overrides are applied separately (ApplyEnv).
func Parse(path string, data []byte, exists bool) (*Config, error) {
	c := Default()
	c.Path = path
	if exists {
		md, err := toml.Decode(string(data), c)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if und := md.Undecoded(); len(und) > 0 {
			keys := make([]string, 0, len(und))
			for _, k := range und {
				keys = append(keys, k.String())
			}
			sort.Strings(keys)
			return nil, fmt.Errorf("%s: unknown setting(s): %s", path, strings.Join(keys, ", "))
		}
		c.Loaded = true
	}
	c.Home = Expand(c.Home)
	return c, c.Validate()
}

// EnvVars are the environment variables that change what llmantivirus
// does or where the AI analyst's requests go: llmantivirus's own overrides,
// and the Anthropic SDK's. Background processes ignore them (see StripEnv).
var EnvVars = []string{
	"LLMANTIVIRUS_HOME", "LLMANTIVIRUS_CONFIG", "LLMANTIVIRUS_MODE", "LLMANTIVIRUS_PROVIDER",
	"LLMANTIVIRUS_MODEL", "LLMANTIVIRUS_BASE_URL", "LLMANTIVIRUS_NO_LLM",
	"ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS", "ANTHROPIC_CONFIG_DIR", "ANTHROPIC_PROFILE",
}

// ApplyEnv applies the LLMANTIVIRUS_* overrides from the environment and
// returns the names of those it used.
func (c *Config) ApplyEnv() []string {
	var used []string
	set := func(name string, f func(string)) {
		if v := os.Getenv(name); v != "" {
			f(v)
			used = append(used, name)
		}
	}
	set("LLMANTIVIRUS_MODE", func(v string) { c.Mode = v })
	set("LLMANTIVIRUS_PROVIDER", func(v string) { c.Provider = v })
	set("LLMANTIVIRUS_MODEL", func(v string) { c.Model = v })
	set("LLMANTIVIRUS_BASE_URL", func(v string) { c.BaseURL = v })
	set("LLMANTIVIRUS_NO_LLM", func(v string) {
		if v != "0" {
			c.UseLLM = false
		}
	})
	set("LLMANTIVIRUS_HOME", func(string) { c.Home = Expand(DefaultHome()) })
	return used
}

// CaptureEnv returns the values of EnvVars set now (except the home and
// config paths, which are passed on their own).
func CaptureEnv() map[string]string {
	m := map[string]string{}
	for _, k := range EnvVars {
		if k == "LLMANTIVIRUS_HOME" || k == "LLMANTIVIRUS_CONFIG" {
			continue
		}
		if v, ok := os.LookupEnv(k); ok {
			m[k] = v
		}
	}
	return m
}

// StripEnv removes EnvVars from this process's environment (and so from
// the programs it starts) and returns what it removed. Processes that
// llmantivirus starts on its own call it: another program can set these
// for a whole login session (launchctl setenv, HKCU\Environment), so
// background protection takes its settings only from the approved file.
func StripEnv() map[string]string {
	m := map[string]string{}
	for _, k := range EnvVars {
		if v, ok := os.LookupEnv(k); ok {
			m[k] = v
			_ = os.Unsetenv(k)
		}
	}
	return m
}

// BackgroundFlag marks a process llmantivirus started on its own.
const BackgroundFlag = "--background"

// Background reports whether a command line is a process llmantivirus
// started on its own (the login agent, the tray, the guardians and the
// resurrector), and returns the arguments without BackgroundFlag. A
// process whose parent is launchd or init counts too: that is how login
// agents installed without the flag run.
func Background(args []string) (bool, []string) {
	bg := false
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a == BackgroundFlag {
			bg = true
			continue
		}
		out = append(out, a)
	}
	if len(out) > 0 && out[0] == "guard" {
		bg = true
	}
	if runtime.GOOS != "windows" && os.Getppid() == 1 {
		bg = true
	}
	return bg, out
}

// Validate checks values that would otherwise fail later.
func (c *Config) Validate() error {
	if c.Mode != "auto" && c.Mode != "monitor" {
		return fmt.Errorf("mode must be \"auto\" or \"monitor\", not %q", c.Mode)
	}
	switch c.Provider {
	case "anthropic", "openai":
	default:
		return fmt.Errorf("provider must be \"anthropic\" or \"openai\", not %q", c.Provider)
	}
	if c.Guardians < 2 {
		c.Guardians = 2
	}
	if c.Guardians > 8 {
		c.Guardians = 8
	}
	return nil
}

// ApplyUnderAttack tightens the policy for --im-under-attack.
func (c *Config) ApplyUnderAttack() {
	c.UnderAttack = true
	c.Mode = "auto"
	c.DryRun = false
	c.AutoActConfidence = min(c.AutoActConfidence, 0.6)
	c.HeuristicAutoActScore = min(c.HeuristicAutoActScore, 70)
	c.LLMMinScore = min(c.LLMMinScore, 30)
	c.AlertMinScore = min(c.AlertMinScore, 40)
	c.MaxLLMCallsPerHour = max(c.MaxLLMCallsPerHour, 120)
	c.SuspendSuspicious = true
	c.ProcessInterval = min(c.ProcessInterval, 1.5)
	c.NetworkInterval = min(c.NetworkInterval, 4)
	c.PersistenceInterval = min(c.PersistenceInterval, 10)
	c.RootkitInterval = min(c.RootkitInterval, 60)
	c.BlockRemotes = true
	c.CloseListeners = true
}

func (c *Config) DBDir() string         { return filepath.Join(c.Home, "incidents") }
func (c *Config) VaultDir() string      { return filepath.Join(c.Home, "quarantine") }
func (c *Config) EventsPath() string    { return filepath.Join(c.Home, "events.jsonl") }
func (c *Config) GuardDir() string      { return filepath.Join(c.Home, "guard") }
func (c *Config) NetDir() string        { return filepath.Join(c.Home, "network") }
func (c *Config) BlocklistPath() string { return filepath.Join(ConfigDir(), "blocklist.txt") }

// EnsureDirs creates the private data folders.
func (c *Config) EnsureDirs() error {
	for _, d := range []string{c.Home, c.DBDir(), c.VaultDir(), c.NetDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		_ = os.Chmod(d, 0o700)
	}
	return nil
}

// Expand resolves ~ and environment variables ($VAR and %VAR%).
func Expand(p string) string {
	if p == "" {
		return p
	}
	if runtime.GOOS == "windows" {
		for {
			i := strings.Index(p, "%")
			if i < 0 {
				break
			}
			j := strings.Index(p[i+1:], "%")
			if j < 0 {
				break
			}
			name := p[i+1 : i+1+j]
			p = p[:i] + os.Getenv(name) + p[i+2+j:]
		}
	}
	p = os.ExpandEnv(p)
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, _ := os.UserHomeDir()
		p = filepath.Join(home, p[1:])
	}
	return filepath.Clean(p)
}

// ExpandAll expands a list of paths.
func ExpandAll(ps []string) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		if e := Expand(p); e != "" && e != "." {
			out = append(out, e)
		}
	}
	return out
}
