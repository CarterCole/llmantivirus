// Command llmantivirus is an LLM-assisted antivirus and threat monitor for
// macOS and Windows.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/CarterCole/llmantivirus/internal/collect"
	"github.com/CarterCole/llmantivirus/internal/detect"
	"github.com/CarterCole/llmantivirus/internal/fileinfo"
	"github.com/CarterCole/llmantivirus/internal/impostor"
	"github.com/CarterCole/llmantivirus/internal/presence"
	"github.com/CarterCole/llmantivirus/internal/seal"
	"github.com/CarterCole/llmantivirus/internal/secret"
	"github.com/CarterCole/llmantivirus/internal/selfid"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/CarterCole/llmantivirus/internal/agent"
	"github.com/CarterCole/llmantivirus/internal/alerts"
	"github.com/CarterCole/llmantivirus/internal/app"
	"github.com/CarterCole/llmantivirus/internal/authlog"
	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/dashboard"
	"github.com/CarterCole/llmantivirus/internal/firewall"
	"github.com/CarterCole/llmantivirus/internal/guard"
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/monitor"
	"github.com/CarterCole/llmantivirus/internal/netsec"
	"github.com/CarterCole/llmantivirus/internal/persist"
	"github.com/CarterCole/llmantivirus/internal/rootkit"
	"github.com/CarterCole/llmantivirus/internal/rules"
	"github.com/CarterCole/llmantivirus/internal/scan"
	"github.com/CarterCole/llmantivirus/internal/secure"
	"github.com/CarterCole/llmantivirus/internal/store"
	"github.com/CarterCole/llmantivirus/internal/tray"
	"github.com/CarterCole/llmantivirus/internal/trayctl"
)

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "dev"

const usage = `llmantivirus — an antivirus with a brain

Usage:
  llmantivirus scan [paths...]        scan processes, startup entries, network, rootkit signs and files
  llmantivirus monitor                watch continuously and respond to threats
  llmantivirus --im-under-attack      protect an actively compromised machine: redundant guardians,
                                      aggressive containment, live console (alias: under-attack)
  llmantivirus --secure               lock this computer down step by step: explains each change and
                                      asks first; saves the exact original settings
  llmantivirus secure --check|--status|--restore [--only ID,ID]
                                      what's weak / what was changed / put the originals back
  llmantivirus stop                   stop the under-attack guardians
  llmantivirus status                 what is running, what is blocked, open incidents
  llmantivirus incidents [list|show|approve|dismiss|revert] [ID]
  llmantivirus quarantine [list|restore|purge] [ID]
  llmantivirus network [status|block|unblock|close-port|open-port|isolate|reconnect|clear]
  llmantivirus network check          the router and DNS: ARP spoofing, DNS hijacking, per-domain DNS
                                      redirects, DNS rebinding protection
  llmantivirus config [show|approve]  the settings file, and approving changes to it (needs Touch ID)
  llmantivirus signers [--all]        who signed each running program; flags fakes and unsigned ones
  llmantivirus eicar [folder]         drop the harmless EICAR test file to check detection
  llmantivirus open [INCIDENT-ID]     show an incident (the live dashboard, or an HTML report)
  llmantivirus tray                   the menu-bar / notification-area icon that pops up alerts
                                      (started automatically by monitor and --im-under-attack)
  llmantivirus test-alert             pop up a test alert from the tray icon
  llmantivirus doctor                 check permissions, the AI analyst and the firewall
  llmantivirus install-agent          start the monitor at login (uninstall-agent removes it)
  llmantivirus version

Common flags: --config FILE, --dry-run, --no-llm, --json (scan, status, incidents)
AI analyst: Claude by default (ant auth login, or ANTHROPIC_API_KEY), or any OpenAI-compatible
server for free local models: provider = "openai", base_url = "http://127.0.0.1:1234/v1" in
config.toml (or LLMANTIVIRUS_PROVIDER / LLMANTIVIRUS_BASE_URL / LLMANTIVIRUS_MODEL).
`

func main() {
	if st, _ := os.Stdin.Stat(); st != nil && st.Mode()&os.ModeCharDevice != 0 {
		secret.Wait = 2 * time.Minute // someone is here to answer a keychain prompt
	}
	dashboard.Version = Version
	bg, args := config.Background(os.Args[1:])
	if bg {
		envIgnored = config.StripEnv()
	}
	if len(args) == 0 {
		fmt.Print(usage)
		return
	}
	cmd, rest := args[0], args[1:]
	if i := slices.Index(args, "--im-under-attack"); i >= 0 {
		cmd, rest = "under-attack", slices.Delete(slices.Clone(args), i, i+1)
	} else if i := slices.Index(args, "--secure"); i >= 0 {
		cmd, rest = "secure", slices.Delete(slices.Clone(args), i, i+1)
	}
	var err error
	switch cmd {
	case "scan":
		err = cmdScan(rest)
	case "monitor":
		err = cmdMonitor(rest)
	case "under-attack", "im-under-attack":
		err = cmdUnderAttack(rest)
	case "secure", "lockdown":
		err = cmdSecure(rest)
	case "stop":
		err = cmdStop(rest)
	case "status":
		err = cmdStatus(rest)
	case "incidents", "incident":
		err = cmdIncidents(rest)
	case "quarantine":
		err = cmdQuarantine(rest)
	case "network", "net":
		err = cmdNetwork(rest)
	case "config", "settings":
		err = cmdConfig(rest)
	case "signers", "signatures":
		err = cmdSigners(rest)
	case "eicar":
		err = cmdEicar(rest)
	case "test-alert":
		err = cmdTestAlert(rest)
	case "open", "show":
		err = cmdOpen(rest)
	case "doctor":
		err = cmdDoctor(rest)
	case "install-agent":
		err = cmdInstallAgent(rest)
	case "uninstall-agent":
		var msg string
		if err = confirmInPerson("stop starting the monitor at login"); err != nil {
			break
		}
		if msg, err = agent.Uninstall(); err == nil {
			fmt.Println(msg)
		}
	case "guard":
		err = cmdGuard(rest)
	case "tray":
		err = cmdTray(rest)
	case "version", "--version", "-v":
		fmt.Printf("llmantivirus %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		err = fmt.Errorf("unknown command %q (try: llmantivirus help)", cmd)
	}
	if err != nil {
		var st exitStatus
		if errors.As(err, &st) {
			os.Exit(int(st))
		}
		fmt.Fprintln(os.Stderr, "llmantivirus:", err)
		os.Exit(1)
	}
}

// exitStatus is an error that only sets the exit code: a command's result
// (scan's "threat found") or a failure already reported. main exits with
// it and prints nothing.
type exitStatus int

func (e exitStatus) Error() string { return "exit status " + strconv.Itoa(int(e)) }

// ------------------------------------------------------------------ common

type common struct {
	config  string
	dryRun  bool
	noLLM   bool
	jsonOut bool
}

func flags(name string, c *common) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.StringVar(&c.config, "config", "", "config file (default: "+config.DefaultPath()+")")
	fs.BoolVar(&c.dryRun, "dry-run", false, "decide but change nothing")
	fs.BoolVar(&c.noLLM, "no-llm", false, "rules only, no AI analyst")
	fs.BoolVar(&c.jsonOut, "json", false, "machine-readable output")
	return fs
}

// parse lets flags come after positional arguments too.
func parse(fs *flag.FlagSet, args []string) []string {
	pos, _ := parseArgs(fs, args) // flags' sets exit on a bad flag, so there is no error
	return pos
}

// parseArgs is parse for a flag set that returns its errors.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return pos, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// sealNote is the settings warning from the last load, logged by build.
var sealNote string

// envIgnored holds the overrides a background process removed from its
// environment (see config.StripEnv), reported by build.
var envIgnored map[string]string

func load(c *common) (*config.Config, error) {
	cfg, err := config.LoadFile(c.config)
	if err != nil {
		return nil, err
	}
	cfg, res := seal.Apply(cfg)
	if sealNote = res.Note(cfg.Path); sealNote != "" {
		fmt.Fprintln(os.Stderr, "llmantivirus:", sealNote)
	}
	// Overrides from the environment apply on top of the approved settings,
	// for commands you run (background processes have none: see main).
	used := cfg.ApplyEnv()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if os.Getenv("ANTHROPIC_BASE_URL") != "" && cfg.Provider == "anthropic" && cfg.BaseURL == "" {
		used = append(used, "ANTHROPIC_BASE_URL")
	}
	used = slices.DeleteFunc(used, func(n string) bool { return n == "LLMANTIVIRUS_HOME" })
	if st, _ := os.Stderr.Stat(); len(used) > 0 && st != nil && st.Mode()&os.ModeCharDevice != 0 {
		fmt.Fprintf(os.Stderr, "llmantivirus: using %s from the environment, not your settings file\n", strings.Join(used, ", "))
	}
	if c.dryRun {
		cfg.DryRun = true
	}
	if c.noLLM {
		cfg.UseLLM = false
	}
	return cfg, nil
}

func build(c *common, console bool) (*app.App, error) {
	cfg, err := load(c)
	if err != nil {
		return nil, err
	}
	a, err := app.Build(cfg, console)
	if err == nil && sealNote != "" {
		a.Alerter.Quiet = true // already printed
		a.Alerter.Info("error", "%s", sealNote)
		a.Alerter.Quiet = false
	}
	if err == nil {
		reportIgnoredEnv(a)
	}
	return a, err
}

// envOverrides lists the overrides set in this process's environment, and
// those set for the whole login session (launchctl setenv on macOS, the
// user environment in the registry on Windows), where programs started
// later, the login agent included, inherit them.
func envOverrides() (here, session []string) {
	for _, k := range config.EnvVars {
		if os.Getenv(k) != "" {
			here = append(here, k)
		}
		switch runtime.GOOS {
		case "darwin":
			if r := sysutil.Run(3*time.Second, "/bin/launchctl", "getenv", k); strings.TrimSpace(r.Stdout) != "" {
				session = append(session, k)
			}
		case "windows":
			if r := sysutil.Run(5*time.Second, "reg", "query", `HKCU\Environment`, "/v", k); r.OK() {
				session = append(session, k)
			}
		}
	}
	return here, session
}

func unsetHint(names []string) string {
	if runtime.GOOS == "windows" {
		return "remove them in System Properties → Environment Variables"
	}
	return "remove with: launchctl unsetenv " + names[0]
}

// reportIgnoredEnv tells you about overrides a background process found in
// its environment and ignored. llmantivirus's own variables set for a whole
// login session are a warning sign (pop-up); the SDK's are often set for
// other tools, so they are only logged.
func reportIgnoredEnv(a *app.App) {
	var own, sdk []string
	for _, k := range config.EnvVars {
		if _, ok := envIgnored[k]; !ok {
			continue
		}
		if strings.HasPrefix(k, "LLMANTIVIRUS_") {
			own = append(own, k)
		} else {
			sdk = append(sdk, k)
		}
	}
	where := "your login session's environment"
	switch runtime.GOOS {
	case "darwin":
		where = "your login session (see: launchctl getenv NAME)"
	case "windows":
		where = "your user environment (HKCU\\Environment)"
	}
	if len(own) > 0 {
		a.Alerter.Info("error", "SETTINGS: ignored %s, set for %s. Background protection only uses the settings file you approved; if you set these, put them in %s instead and run: llmantivirus config approve",
			strings.Join(own, ", "), where, a.Cfg.Path)
	}
	if len(sdk) > 0 {
		a.Alerter.Info("warning", "Ignored %s from %s: background protection talks to the analyst only as config.toml says", strings.Join(sdk, ", "), where)
	}
}

// confirmInPerson asks the person at the computer (Touch ID / password,
// Windows Hello) before something that lowers protection. Under sudo or an
// elevated prompt the system has already asked. Where no prompt can be
// shown, a terminal answer is the fallback.
func confirmInPerson(reason string) error {
	if config.IsAdmin() {
		return nil
	}
	err := presence.Confirm(reason)
	if err == nil {
		return nil
	}
	if !errors.Is(err, presence.ErrUnavailable) {
		return fmt.Errorf("not done: %v", err)
	}
	if st, _ := os.Stdin.Stat(); st != nil && st.Mode()&os.ModeCharDevice != 0 {
		fmt.Printf("llmantivirus is about to %s. Type yes to confirm: ", reason)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(strings.ToLower(line)) == "yes" {
			return nil
		}
		return errors.New("not confirmed")
	}
	return fmt.Errorf("this needs to be confirmed in person, and there's no way to ask here (%v); run it in a terminal on this computer", err)
}

func cmdConfig(args []string) error {
	var c common
	fs := flags("config", &c)
	pos := parse(fs, args)
	path := c.config
	if path == "" {
		path = config.DefaultPath()
	}
	verb := "show"
	if len(pos) > 0 {
		verb = pos[0]
	}
	cur, _ := os.ReadFile(path)
	appr, _, aerr := seal.Approved(path)
	changed := seal.Diff(appr, cur)
	switch verb {
	case "show", "status":
		fmt.Println("Settings file:", path)
		switch {
		case errors.Is(aerr, os.ErrNotExist):
			fmt.Println("Not sealed yet: llmantivirus seals it the next time it runs.")
		case aerr != nil:
			fmt.Println("The approved copy can't be verified:", aerr)
		case len(changed) == 0:
			fmt.Println("Matches the settings you approved.")
		default:
			fmt.Printf("Changed since you approved it: %s\nllmantivirus keeps using the approved settings until you run: llmantivirus config approve\n", strings.Join(changed, ", "))
		}
		if w := secret.Where(config.DefaultHome()); w != "" {
			fmt.Println("Signed with llmantivirus's key, kept in", w)
		}
		return nil
	case "approve":
		if aerr == nil && len(changed) == 0 {
			fmt.Println("Nothing to approve: the settings match what you approved.")
			return nil
		}
		if len(changed) > 0 {
			fmt.Println("Changed settings:", strings.Join(changed, ", "))
		}
		if err := confirmInPerson("approve changes to llmantivirus's settings (" + strings.Join(changed, ", ") + ")"); err != nil {
			return err
		}
		if err := seal.Approve(path); err != nil {
			return err
		}
		fmt.Println("Approved. Running llmantivirus processes pick the new settings up when they restart.")
		return nil
	}
	return fmt.Errorf("unknown config command %q (show, approve)", verb)
}

func cmdSigners(args []string) error {
	var c common
	fs := flags("signers", &c)
	all := fs.Bool("all", false, "include the operating system's own programs")
	parse(fs, args)
	paint := color()
	type row struct {
		Exe       string              `json:"exe"`
		Names     []string            `json:"names"`
		PIDs      []int32             `json:"pids"`
		Signature *fileinfo.Signature `json:"signature"`
		Problems  []string            `json:"problems,omitempty"`
		rank      int
	}
	byExe := map[string]*row{}
	for _, p := range collect.Processes(false) {
		if p.Exe == "" || (!*all && (rules.IsSystemPath(p.Exe) || rules.SIPProtected(p.Exe))) {
			continue
		}
		r := byExe[p.Exe]
		if r == nil {
			r = &row{Exe: p.Exe}
			byExe[p.Exe] = r
		}
		r.PIDs = append(r.PIDs, p.PID)
		if !slices.Contains(r.Names, p.Name) {
			r.Names = append(r.Names, p.Name)
		}
	}
	rank := map[string]int{"unsigned": 1, "adhoc": 2, "other": 3, "unknown": 3, "developer": 4, "store": 5, "platform": 6}
	var rows []*row
	for _, r := range byExe {
		r.Signature = fileinfo.RunningSignature(r.PIDs[0], r.Exe)
		if r.Signature == nil {
			continue
		}
		r.rank = rank[r.Signature.Status]
		if !r.Signature.Valid && r.Signature.Status != "unsigned" {
			r.Problems = append(r.Problems, "signature broken: "+r.Signature.Error)
			r.rank = 0
		}
		for _, h := range detect.ClaimHits(r.PIDs[0], r.Names[0], r.Exe) {
			r.Problems = append(r.Problems, h.Detail)
			r.rank = 0
		}
		rows = append(rows, r)
	}
	slices.SortFunc(rows, func(a, b *row) int {
		if a.rank != b.rank {
			return a.rank - b.rank
		}
		return strings.Compare(a.Exe, b.Exe)
	})
	me := selfid.Self()
	if c.jsonOut {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"self": me, "programs": rows})
	}
	fmt.Printf("llmantivirus itself: %s\n\n", me.Short())
	counts := map[string]int{}
	for _, r := range rows {
		sig := r.Signature
		who := sig.TeamID
		if sig.Signer != "" {
			who = strings.TrimPrefix(strings.TrimPrefix(sig.Signer, "Developer ID Application: "), "Apple Mac OS Application Signing")
		}
		if who == "" {
			who = "-"
		}
		status := sig.Status
		code := ""
		switch {
		case len(r.Problems) > 0:
			code, status = "\033[1;31m", "PROBLEM"
		case sig.Status == "unsigned" || sig.Status == "adhoc":
			code = "\033[33m"
		}
		counts[status]++
		fmt.Printf("%s  %-28s %3d  %s\n", paint(code, fmt.Sprintf("%-9s", status)), sysutil.Trim(who, 28), len(r.PIDs), r.Exe)
		for _, p := range r.Problems {
			fmt.Printf("           %s\n", paint("\033[31m", p))
		}
	}
	fmt.Printf("\n%d programs: %d problems, %d unsigned, %d ad-hoc signed, %d by a verified developer, %d from the App Store, %d by the OS vendor.\n",
		len(rows), counts["PROBLEM"], counts["unsigned"], counts["adhoc"], counts["developer"], counts["store"], counts["platform"])
	if !*all {
		fmt.Println("System programs are hidden; --all shows them too.")
	}
	return nil
}

func cmdSecure(args []string) error {
	var c common
	fs := flags("secure", &c)
	restore := fs.Bool("restore", false, "put back the original settings")
	status := fs.Bool("status", false, "list the changes --secure made")
	check := fs.Bool("check", false, "report what's weak, change nothing")
	only := fs.String("only", "", "comma-separated step IDs (see --check)")
	parse(fs, args)
	cfg, err := load(&c)
	if err != nil {
		return err
	}
	ui := &secure.UI{In: bufio.NewReader(os.Stdin), Out: os.Stdout, Color: color()}
	var ids []string
	for _, id := range strings.Split(*only, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	st, _ := os.Stdin.Stat()
	tty := st != nil && st.Mode()&os.ModeCharDevice != 0
	switch {
	case *status:
		secure.Status(cfg, ui)
		return nil
	case *check || c.dryRun:
		if n := secure.Check(ui); n > 0 {
			fmt.Printf("\n%d setting(s) could be stronger. Run llmantivirus --secure to go through them one by one.\n", n)
		}
		return nil
	case *restore:
		return secure.Restore(cfg, ui, tty, ids, func() error { return confirmInPerson("put back the original, weaker security settings") })
	}
	return secure.Run(cfg, ui, tty, ids)
}

func color() func(code, text string) string {
	st, err := os.Stdout.Stat()
	on := err == nil && st.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == ""
	return func(code, text string) string {
		if !on {
			return text
		}
		return code + text + alerts.Reset
	}
}

func interrupt() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func adminHint() string {
	if runtime.GOOS == "windows" {
		return "run from an Administrator prompt"
	}
	return "run with sudo"
}

// -------------------------------------------------------------------- scan

// scanExit is scan's exit code: 2 if it found a threat (a malicious
// verdict), 1 for suspicious items only, 0 when clean. What it found counts
// whether or not it was removed, so a dry run exits the same way.
func scanExit(incs []*model.Incident) int {
	code := 0
	for _, inc := range incs {
		switch inc.Verdict.Verdict {
		case "malicious":
			return 2
		case "benign":
		default: // suspicious, or any other verdict that still made an incident
			code = 1
		}
	}
	return code
}

func cmdScan(args []string) error {
	var c common
	fs := flags("scan", &c)
	fs.Init("scan", flag.ContinueOnError) // the flag package's exit 2 would read as "threat found"
	quick := fs.Bool("quick", false, "only processes, startup entries, network and Downloads")
	noFiles := fs.Bool("no-files", false, "skip the file scan")
	paths, err := parseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return exitStatus(1) // the flag package printed what was wrong
	}
	a, err := build(&c, !c.jsonOut)
	if err != nil {
		return err
	}
	if len(paths) == 0 && !*noFiles {
		paths = config.ExpandAll(a.Cfg.WatchPaths)
		if *quick {
			paths = config.ExpandAll([]string{"~/Downloads"})
		}
	}
	if *noFiles {
		paths = nil
	}
	cc := color()
	say := func(s string) {
		if !c.jsonOut {
			fmt.Println(cc(alerts.Dim, s))
		}
	}
	if !c.jsonOut {
		fmt.Printf("%s scan · analyst: %s%s\n", cc(alerts.Bold, "llmantivirus"), a.Analyst.Describe(), map[bool]string{true: " · dry run"}[a.Cfg.DryRun])
	}
	ctx, cancel := interrupt()
	defer cancel()
	rep := scan.Run(ctx, a, paths, scan.Options{Processes: a.Cfg.ScanProcesses, Persistence: a.Cfg.ScanPersistence,
		Network: a.Cfg.ScanNetwork, Rootkit: a.Cfg.ScanRootkit && !*quick, Volumes: !*quick && !*noFiles,
		Logins: a.Cfg.ScanLogins && !*quick, Progress: say})
	var result error
	if code := scanExit(rep.Incidents); code != 0 {
		result = exitStatus(code)
	}
	if c.jsonOut {
		if err := json.NewEncoder(os.Stdout).Encode(map[string]any{"processes": rep.Processes, "startup_entries": rep.Persistence,
			"files": rep.Files, "findings": len(rep.Findings), "incidents": rep.Incidents}); err != nil {
			return err
		}
		return result
	}
	fmt.Printf("\nChecked %d processes, %d startup entries, %d remote login attempts and %d files in %s.\n", rep.Processes, rep.Persistence, rep.Logins, rep.Files,
		rep.Finished.Sub(rep.Started).Round(100*time.Millisecond))
	if len(rep.Incidents) == 0 {
		fmt.Println(cc("\033[32m", "✔ No threats found."))
		return nil
	}
	fmt.Printf("%d incident(s). Review with: llmantivirus incidents\n", len(rep.Incidents))
	return result
}

// ----------------------------------------------------------------- monitor

func startDashboard(a *app.App, m *monitor.Monitor, scanFn func()) *dashboard.Dashboard {
	if !a.Cfg.Dashboard {
		return nil
	}
	d := dashboard.New(a, a.Cfg.DashboardPort)
	d.Monitor = func() any { return m.Snapshot() }
	d.ScanFn = scanFn
	if err := d.Start(); err != nil {
		a.Alerter.Info("warning", "Dashboard unavailable: %v", err)
		return nil
	}
	// The log and files get the plain address: the keyed link (which opens
	// the page) is shown only on this terminal, the tray and `llmantivirus open`.
	a.Alerter.DashboardURL = d.BaseURL()
	a.Alerter.Info("info", "Dashboard: %s (open it from the tray icon or with: llmantivirus open)", d.BaseURL())
	if st, _ := os.Stdout.Stat(); st != nil && st.Mode()&os.ModeCharDevice != 0 {
		fmt.Println("Open the dashboard:", d.URL())
	}
	return d
}

func cmdMonitor(args []string) error {
	var c common
	fs := flags("monitor", &c)
	noDash := fs.Bool("no-dashboard", false, "don't serve the web dashboard")
	parse(fs, args)
	a, err := build(&c, true)
	if err != nil {
		return err
	}
	if *noDash {
		a.Cfg.Dashboard = false
	}
	ctx, cancel := interrupt()
	defer cancel()
	if a.Cfg.Notify && trayctl.Ensure(a.Cfg) {
		a.Alerter.Info("info", "Alerts pop up from the llmantivirus icon in the %s", trayPlace())
	}
	m := monitor.New(a)
	d := startDashboard(a, m, func() {
		scan.Run(ctx, a, []string{config.Expand("~/Downloads")}, scan.Options{Processes: true, Persistence: true, Network: true})
	})
	if d != nil {
		defer d.Stop()
	}
	m.Run(ctx)
	return nil
}

// ------------------------------------------------------------ under attack

func cmdUnderAttack(args []string) error {
	var c common
	fs := flags("under-attack", &c)
	n := fs.Int("guardians", 0, "number of redundant guardian processes (2-8, default from config: 3)")
	noConsole := fs.Bool("no-console", false, "start the guardians and return")
	noRevive := fs.Bool("no-resurrector", false, "don't install the launchd job / scheduled task that revives the guardians")
	parse(fs, args)
	cfg, err := load(&c)
	if err != nil {
		return err
	}
	if *n > 0 {
		cfg.Guardians = *n
	}
	if *noRevive {
		cfg.Resurrector = false
	}
	_ = cfg.Validate()
	cc := color()
	fmt.Println(cc("\033[1;97;41m", "  UNDER ATTACK MODE  ") + " " + cc(alerts.Bold, "llmantivirus will fight back"))
	fmt.Println(`  • ` + strconv.Itoa(cfg.Guardians) + ` guardian processes watch each other; killing one makes the others replace it.
  • Threats are contained immediately: their network is cut, startup entries removed, processes
    killed and files quarantined. Suspicious items are paused and fenced off until you decide.
  • Rootkit checks, new listeners and new startup entries are checked continuously.`)
	if !config.IsAdmin() {
		fmt.Println(cc("\033[33m", "  ! Not running as administrator: firewall blocks, network isolation and system-wide startup\n    entries can't be changed. For full protection, stop this and "+adminHint()+"."))
	}
	a, err := app.Build(cfg, false)
	if err != nil {
		return err
	}
	fmt.Println("  • AI analyst: " + a.Analyst.Describe())
	if a.Engine.LLMLocal && cfg.AutoIsolate {
		fmt.Println("  • The analyst doesn't need the internet, so a confirmed data thief or remote-control tool will get\n    this computer cut off the network (undo: llmantivirus network reconnect).")
	} else if cfg.AutoIsolate {
		fmt.Println("  • The analyst runs in the cloud, so llmantivirus blocks a threat's own addresses instead of cutting\n    the whole network (llmantivirus network isolate does that, falling back to rules).")
	}
	cfgPath := c.config
	if cfgPath == "" && cfg.Loaded {
		cfgPath = cfg.Path
	}
	d, err := guard.Prepare(cfg, guard.Settings{Config: cfgPath, Home: cfg.Home, Guardians: cfg.Guardians, DryRun: c.dryRun, NoLLM: c.noLLM, Env: config.CaptureEnv(),
		NoRevive: !cfg.Resurrector})
	if err != nil {
		return fmt.Errorf("couldn't prepare the guardians: %w", err)
	}
	events, _ := os.OpenFile(cfg.EventsPath(), os.O_CREATE|os.O_RDONLY, 0o600)
	if events != nil {
		_, _ = events.Seek(0, io.SeekEnd)
		defer events.Close()
	}
	before := len(d.Live())
	pids, err := guard.Ensure(d, guard.Settings{Guardians: cfg.Guardians})
	if err != nil {
		return fmt.Errorf("couldn't start guardians: %w", err)
	}
	switch {
	case len(pids) > 0 && before > 0:
		fmt.Printf("  • %d guardian(s) were already running; started %d more (pids %v).\n", before, len(pids), pids)
	case len(pids) > 0:
		fmt.Printf("  • Started %d guardians (pids %v).\n", len(pids), pids)
	default:
		fmt.Printf("  • %d guardians are already running.\n", before)
	}
	fmt.Println("  Stop them with: " + cc(alerts.Bold, "llmantivirus stop"))
	if *noConsole || events == nil {
		fmt.Println("  Follow along with: llmantivirus status   (or the dashboard)")
		return nil
	}
	fmt.Println(cc(alerts.Dim, "\nLive console (Ctrl-C closes the console only; the guardians keep running)\n"))
	return console(cfg, d, events, cc)
}

func console(cfg *config.Config, d guard.Dir, f *os.File, cc func(string, string) string) error {
	ctx, cancel := interrupt()
	defer cancel()
	r := bufio.NewReader(f)
	var partial string
	lastStatus := time.Time{}
	fw := firewall.New(cfg.NetDir())
	for {
		select {
		case <-ctx.Done():
			fmt.Println(cc(alerts.Dim, "\nConsole closed. The guardians are still protecting this computer; stop them with: llmantivirus stop"))
			return nil
		default:
		}
		line, err := r.ReadString('\n')
		if err == nil {
			line = partial + line
			partial = ""
			var e alerts.Event
			if json.Unmarshal([]byte(line), &e) == nil {
				printEvent(e, cc)
			}
			continue
		}
		partial += line
		if time.Since(lastStatus) > 15*time.Second {
			lastStatus = time.Now()
			printGuardStatus(d, fw, cc)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func printEvent(e alerts.Event, cc func(string, string) string) {
	ts := time.Unix(int64(e.TS), 0).Format("15:04:05")
	switch e.Type {
	case "log":
		col := map[string]string{"warning": "\033[33m", "error": "\033[1;31m", "action": "\033[32m"}[e.Level]
		if col == "" {
			col = alerts.Dim
		}
		fmt.Println(cc(col, fmt.Sprintf("[%s] %s", ts, e.Message)))
	case "incident":
		if e.Incident != nil {
			if e.Update {
				fmt.Println(cc(alerts.Dim, fmt.Sprintf("[%s] %s is now %s", ts, e.Incident.ID, e.Incident.Status)))
				return
			}
			fmt.Println(alerts.Render(e.Incident, cc))
		}
	}
}

func printGuardStatus(d guard.Dir, fw *firewall.Firewall, cc func(string, string) string) {
	live := d.Live()
	leader := "none"
	for _, h := range live {
		if h.Leader {
			leader = strconv.Itoa(h.PID)
		}
	}
	st := fw.State()
	net := "network open"
	if st.Isolated {
		net = cc("\033[1;31m", "network ISOLATED")
	}
	extra := ""
	if len(st.Blocks)+len(st.Ports) > 0 {
		extra = fmt.Sprintf(", %d blocked address(es), %d closed port(s)", len(st.Blocks), len(st.Ports))
	}
	col := "\033[36m"
	if len(live) == 0 {
		col = "\033[1;31m"
	}
	fmt.Println(cc(col, fmt.Sprintf("── %d guardian(s) running, leader pid %s · %s%s ──", len(live), leader, net, extra)))
}

func cmdStop(args []string) error {
	var c common
	fs := flags("stop", &c)
	parse(fs, args)
	cfg, err := load(&c)
	if err != nil {
		return err
	}
	wait := 15 * time.Second
	if m := presence.Method(); m != "" && !config.IsAdmin() {
		fmt.Printf("Asking you to confirm with %s (the prompt comes from the llmantivirus guardians)…\n", m)
		wait = presence.Timeout + 15*time.Second
	}
	n, err := guard.Stop(cfg, wait)
	if err != nil {
		return err
	}
	fmt.Printf("Stopped %d guardian(s) and removed the resurrector.\n", n)
	st := firewall.New(cfg.NetDir()).State()
	if st.Isolated {
		fmt.Println("This computer is still cut off from the network. Reconnect with: llmantivirus network reconnect")
	}
	if len(st.Blocks)+len(st.Ports) > 0 {
		fmt.Printf("%d firewall block(s) stay in place: see llmantivirus network status\n", len(st.Blocks)+len(st.Ports))
	}
	return nil
}

func cmdGuard(args []string) error {
	fs := flag.NewFlagSet("guard", flag.ExitOnError)
	member := fs.Bool("member", false, "run as a guardian")
	ensure := fs.Bool("ensure", false, "top the guardians up (resurrector)")
	forget := fs.Bool("forget-key", false, "delete this home folder's secret key (uninstall)")
	home := fs.String("home", config.DefaultHome(), "llmantivirus home folder")
	_ = fs.Parse(args)
	switch {
	case *forget:
		secret.Delete(*home)
		return nil
	case *member:
		return guard.Member(*home)
	case *ensure:
		d := guard.Dir(filepath.Join(*home, "guard"))
		s, err := d.LoadSettings()
		if err != nil {
			return err
		}
		_, err = guard.Ensure(d, s)
		return err
	}
	return errors.New("guard is internal: use `llmantivirus --im-under-attack`")
}

// ------------------------------------------------------------------ status

func cmdStatus(args []string) error {
	var c common
	fs := flags("status", &c)
	parse(fs, args)
	a, err := build(&c, false)
	if err != nil {
		return err
	}
	live, fakes := guard.Dir(a.Cfg.GuardDir()).Scan()
	st := a.Firewall.State()
	counts := a.Store.Counts()
	if c.jsonOut {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"guardians": live, "network": st, "incidents": counts,
			"analyst": a.Analyst.Describe(), "agent_installed": agent.Installed()})
	}
	cc := color()
	fmt.Println(cc(alerts.Bold, "llmantivirus "+Version))
	for _, h := range fakes {
		_, why := selfid.VerifyRole(int32(h.PID), "guard", "--member")
		fmt.Println(cc("\033[1;31m", fmt.Sprintf("pid %d claims to be a guardian but isn't this build of llmantivirus: %s", h.PID, why)))
		fmt.Println("  (If you just upgraded, these are the old version's guardians: stop them with llmantivirus stop. Otherwise something is impersonating llmantivirus.)")
	}
	if len(live) > 0 {
		fmt.Println(cc("\033[1;31m", fmt.Sprintf("UNDER ATTACK mode: %d guardian(s) running", len(live))))
		for _, h := range live {
			role := "guardian"
			if h.Leader {
				role = "leader"
			}
			extra := ""
			if h.URL != "" {
				extra = " · dashboard " + h.URL
			}
			fmt.Printf("  pid %d (%s, up %s)%s\n", h.PID, role, time.Since(time.Unix(h.Started, 0)).Round(time.Second), extra)
		}
	} else {
		fmt.Println("Under-attack mode: off")
	}
	fmt.Printf("Login agent: %v · analyst: %s\n", agent.Installed(), a.Analyst.Describe())
	if st.Isolated {
		fmt.Println(cc("\033[1;31m", "Network: ISOLATED since "+store.Stamp(st.IsolatedAt)+" ("+st.Reason+")"))
	} else {
		fmt.Println("Network: open")
	}
	for _, b := range st.Blocks {
		fmt.Printf("  blocked %s — %s\n", b.Address, b.Reason)
	}
	for _, p := range st.Ports {
		fmt.Printf("  closed %s/%d — %s\n", p.Proto, p.Port, p.Reason)
	}
	fmt.Printf("Incidents: %d need review, %d neutralized, %d total\n", counts[model.StatusNeedsApproval]+counts[model.StatusOpen],
		counts[model.StatusMitigated]+counts[model.StatusPartial], total(counts))
	return nil
}

func total(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

// --------------------------------------------------------------- incidents

func cmdIncidents(args []string) error {
	var c common
	fs := flags("incidents", &c)
	all := fs.Bool("all", false, "include closed incidents")
	pos := parse(fs, args)
	a, err := build(&c, false)
	if err != nil {
		return err
	}
	verb := "list"
	if len(pos) > 0 {
		verb = pos[0]
	}
	need := func() (string, error) {
		if len(pos) < 2 {
			return "", fmt.Errorf("usage: llmantivirus incidents %s INCIDENT-ID", verb)
		}
		return pos[1], nil
	}
	cc := color()
	switch verb {
	case "list", "ls":
		incs := a.Store.ListIncidents(200)
		if c.jsonOut {
			return json.NewEncoder(os.Stdout).Encode(incs)
		}
		shown := 0
		for _, inc := range incs {
			if !*all && (inc.Status == model.StatusDismissed || inc.Status == model.StatusReverted) {
				continue
			}
			shown++
			fmt.Printf("%s  %-14s %-8s %s\n", cc(alerts.Dim, inc.ID), inc.Status, inc.Severity, inc.Title)
		}
		if shown == 0 {
			fmt.Println("No incidents.")
		}
		return nil
	case "show":
		id, err := need()
		if err != nil {
			return err
		}
		inc, err := a.Store.GetIncident(id)
		if err != nil || inc == nil {
			return fmt.Errorf("no incident %s", id)
		}
		if c.jsonOut {
			return json.NewEncoder(os.Stdout).Encode(inc)
		}
		fmt.Println(alerts.Render(inc, cc))
		fmt.Println(cc(alerts.Bold, "  Evidence rules:"))
		for _, h := range inc.Finding.Hits {
			fmt.Printf("    [%s %+d] %s\n", h.Rule, h.Score, h.Detail)
		}
		if inc.Verdict.Reasoning != "" {
			fmt.Println(cc(alerts.Bold, "  Analyst reasoning: ") + inc.Verdict.Reasoning)
		}
		return nil
	case "approve", "dismiss", "revert":
		id, err := need()
		if err != nil {
			return err
		}
		var inc *model.Incident
		switch verb {
		case "dismiss":
			err = confirmInPerson("dismiss incident " + id + " and undo what was done to contain it")
		case "revert":
			err = confirmInPerson("undo the actions taken for incident " + id)
		}
		if err != nil {
			return err
		}
		switch verb {
		case "approve":
			inc, err = a.Engine.Approve(id)
		case "dismiss":
			inc, err = a.Engine.Dismiss(id)
		default:
			inc, err = a.Engine.Revert(id)
		}
		if err != nil {
			return err
		}
		fmt.Println(alerts.Render(inc, cc))
		return nil
	}
	return fmt.Errorf("unknown incidents command %q", verb)
}

// -------------------------------------------------------------- quarantine

func cmdQuarantine(args []string) error {
	var c common
	fs := flags("quarantine", &c)
	force := fs.Bool("force", false, "restore even if something now exists at the original path")
	pos := parse(fs, args)
	a, err := build(&c, false)
	if err != nil {
		return err
	}
	verb := "list"
	if len(pos) > 0 {
		verb = pos[0]
	}
	switch verb {
	case "list", "ls":
		items := a.Vault.List()
		if c.jsonOut {
			return json.NewEncoder(os.Stdout).Encode(items)
		}
		if len(items) == 0 {
			fmt.Println("The quarantine vault is empty.")
		}
		for _, e := range items {
			fmt.Printf("%s  %-11s %s  %s  (%s)\n", e.ID, e.State, store.Stamp(e.At), e.OriginalPath, e.Reason)
		}
		return nil
	case "restore", "purge":
		if len(pos) < 2 {
			return fmt.Errorf("usage: llmantivirus quarantine %s ID", verb)
		}
		what := map[string]string{"restore": "restore quarantined item " + pos[1] + " to where it came from",
			"purge": "permanently delete quarantined item " + pos[1]}[verb]
		if err := confirmInPerson(what); err != nil {
			return err
		}
		if verb == "purge" {
			if err := a.Vault.Purge(pos[1]); err != nil {
				return err
			}
			fmt.Println("Permanently deleted the quarantined copy", pos[1])
			return nil
		}
		msg, err := a.Responder.Restore(pos[1], *force)
		if err != nil {
			return err
		}
		fmt.Println(msg)
		return nil
	}
	return fmt.Errorf("unknown quarantine command %q", verb)
}

// ----------------------------------------------------------------- network

func cmdNetwork(args []string) error {
	var c common
	fs := flags("network", &c)
	pos := parse(fs, args)
	a, err := build(&c, false)
	if err != nil {
		return err
	}
	fw := a.Firewall
	verb := "status"
	if len(pos) > 0 {
		verb = pos[0]
	}
	arg := func() (string, error) {
		if len(pos) < 2 {
			return "", fmt.Errorf("usage: llmantivirus network %s ARGUMENT", verb)
		}
		return pos[1], nil
	}
	port := func(s string) (string, int, error) {
		proto, p, ok := strings.Cut(s, "/")
		if !ok {
			proto, p = "tcp", s
		}
		n, err := strconv.Atoi(p)
		return proto, n, err
	}
	var msg string
	switch verb {
	case "status":
		st := fw.State()
		if c.jsonOut {
			return json.NewEncoder(os.Stdout).Encode(st)
		}
		ok, why := firewall.Available()
		fmt.Printf("Firewall control: %v %s\n", ok, why)
		if st.Isolated {
			fmt.Printf("ISOLATED since %s (%s); allowed: %v\n", store.Stamp(st.IsolatedAt), st.Reason, st.Allow)
		} else {
			fmt.Println("Not isolated.")
		}
		for _, b := range st.Blocks {
			fmt.Printf("blocked %-40s %s %s\n", b.Address, store.Stamp(b.At), b.Reason)
		}
		for _, p := range st.Ports {
			fmt.Printf("closed  %-40s %s %s\n", fmt.Sprintf("%s/%d", p.Proto, p.Port), store.Stamp(p.At), p.Reason)
		}
		return nil
	case "block", "unblock":
		ip, err := arg()
		if err != nil {
			return err
		}
		if verb == "block" {
			msg, err = fw.BlockRemote(ip, "blocked by the user", "")
		} else if err = confirmInPerson("unblock " + ip + " at the firewall"); err == nil {
			msg, err = fw.Unblock(ip)
		}
		if err != nil {
			return err
		}
	case "close-port", "open-port":
		s, err := arg()
		if err != nil {
			return err
		}
		proto, n, err := port(s)
		if err != nil {
			return fmt.Errorf("port should look like tcp/4444: %w", err)
		}
		if verb == "close-port" {
			msg, err = fw.ClosePort(proto, n, "closed by the user", "")
		} else if err = confirmInPerson(fmt.Sprintf("reopen port %s/%d", proto, n)); err == nil {
			msg, err = fw.OpenPort(proto, n)
		}
		if err != nil {
			return err
		}
	case "check":
		rep := netsec.NewWatcher(a.Cfg.Home).Check(context.Background(), time.Now(), true)
		if c.jsonOut {
			return json.NewEncoder(os.Stdout).Encode(map[string]any{"state": rep.State, "dns_probes": rep.Probes,
				"findings": rep.Findings, "rebinding": rep.Rebinding()})
		}
		printNetCheck(rep)
		return nil
	case "isolate":
		if !a.Engine.LLMLocal {
			fmt.Println("Note: the AI analyst runs in the cloud; while isolated, llmantivirus falls back to its rules.")
		}
		msg, err = fw.Isolate(a.Engine.LLMAllow, "isolated by the user")
		if err != nil {
			return err
		}
	case "reconnect":
		if err = confirmInPerson("reconnect this computer to the network"); err != nil {
			return err
		}
		if msg, err = fw.Reconnect(); err != nil {
			return err
		}
	case "clear":
		if err = confirmInPerson("remove every firewall block llmantivirus added"); err != nil {
			return err
		}
		if msg, err = fw.Clear(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown network command %q", verb)
	}
	a.Alerter.Info("action", "%s", msg)
	fmt.Println(msg)
	return nil
}

// printNetCheck shows what `network check` saw: the router, the DNS
// settings, each DNS server's answers to the test questions, and verdicts.
func printNetCheck(rep netsec.Report) {
	cc := color()
	st := rep.State
	if st.Gateway != "" {
		mac := st.GatewayMAC
		if mac == "" {
			mac = "an unknown hardware address"
		}
		fmt.Printf("Router        %s at %s on %s (this computer: %s)\n", st.Gateway, mac, st.Iface, st.LocalIP)
		if !st.ARPVisible {
			fmt.Println("              (as recorded when the network connected: macOS hides the live ARP table from llmantivirus,")
			fmt.Println("              so a device that starts posing as the router later isn't seen until you reconnect)")
		}
	} else {
		fmt.Println("Router        none found (no network, or all traffic goes through a VPN)")
	}
	fmt.Printf("DNS servers   %s\n", strings.Join(st.Resolvers, ", "))
	for i, z := range st.Zones {
		to := strings.Join(z.Servers, ", ")
		if z.Answer != "" {
			to = "always " + z.Answer
		}
		fmt.Printf("%s%s → %s (%s)\n", map[bool]string{true: "Per-domain    ", false: "              "}[i == 0], z.Domain, to, z.Source)
	}
	for _, p := range rep.Probes {
		var said []string
		if !p.Answered {
			said = append(said, "didn't answer ("+p.Error+")")
		} else {
			said = append(said, map[bool]string{true: "answers made-up names", false: "made-up names fail"}[len(p.MadeUpTo) > 0],
				map[bool]string{true: "sends sign-in sites to private addresses", false: "sign-in sites get internet addresses"}[len(p.Private) > 0],
				"rebinding "+p.Rebinding)
		}
		fmt.Printf("DNS server    %s: %s\n", p.Server, strings.Join(said, "; "))
	}
	fmt.Println()
	hits := netsec.SummaryHits(rep.Findings)
	if len(hits) == 0 {
		fmt.Println(cc("\033[32m", "✔") + " No sign of router impersonation (ARP spoofing), DNS hijacking or DNS redirects.")
	}
	for _, h := range hits {
		mark := cc("\033[33m", "!")
		if h.Score >= 50 {
			mark = cc("\033[31m", "✖")
		}
		fmt.Printf("%s %s%s (%s, %d)\n", mark, strings.ToUpper(h.Detail[:1]), h.Detail[1:], h.Rule, h.Score)
	}
	switch rep.Rebinding() {
	case "allowed":
		fmt.Println(cc("\033[33m", "!") + " No DNS rebinding protection: your DNS servers pass on private addresses for public names, so a web " +
			"page can reach services on this computer and your network that don't check the host name they were asked for. " +
			"A DNS service or router setting that blocks private answers (\"DNS rebind protection\") closes this.")
	case "blocked":
		fmt.Println(cc("\033[32m", "✔") + " Your DNS servers block DNS rebinding.")
	default:
		fmt.Println(cc("\033[33m", "!") + " Couldn't tell whether your DNS servers block DNS rebinding.")
	}
}

// ------------------------------------------------------------------- misc

func cmdEicar(args []string) error {
	dir := config.Expand("~/Downloads")
	if len(args) > 0 {
		dir = config.Expand(args[0])
	}
	p := filepath.Join(dir, "llmantivirus-eicar-test.com")
	if err := os.WriteFile(p, rules.EICAR, 0o644); err != nil {
		return err
	}
	fmt.Println("Wrote the harmless EICAR test file to", p)
	fmt.Println("A running monitor should quarantine it within seconds; or run: llmantivirus scan", dir)
	return nil
}

func cmdOpen(args []string) error {
	var c common
	fs := flags("open", &c)
	pos := parse(fs, args)
	a, err := build(&c, false)
	if err != nil {
		return err
	}
	id := ""
	if len(pos) > 0 {
		id = alerts.ParseOpenTarget(pos[0])
	}
	where, err := alerts.Show(a.Cfg.Home, id, a.Store.ListIncidents(50))
	if err != nil {
		return err
	}
	fmt.Println("Opened", where)
	return nil
}

func cmdTestAlert(args []string) error {
	var c common
	fs := flags("test-alert", &c)
	parse(fs, args)
	a, err := build(&c, false)
	if err != nil {
		return err
	}
	if a.Alerter.Test() {
		fmt.Println("Sent a test alert: it pops up from the llmantivirus icon in the " + trayPlace() + ".")
	} else {
		fmt.Println("There is no tray here (no desktop session, or this system isn't macOS/Windows); alerts go to the console and the dashboard.")
	}
	return nil
}

func trayPlace() string {
	if runtime.GOOS == "windows" {
		return "notification area"
	}
	return "menu bar"
}

func cmdTray(args []string) error {
	var c common
	fs := flags("tray", &c)
	home := fs.String("home", "", "llmantivirus home folder")
	parse(fs, args)
	if *home != "" {
		seal.Home = *home
	}
	cfg, err := load(&c)
	if err != nil {
		return err
	}
	if *home != "" {
		cfg.Home = *home
	}
	err = tray.Run(cfg)
	if errors.Is(err, tray.ErrRunning) {
		fmt.Println("The llmantivirus tray is already running.")
		return nil
	}
	return err
}

func cmdInstallAgent(args []string) error {
	var c common
	fs := flags("install-agent", &c)
	parse(fs, args)
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	exe = agent.StablePath(exe) // survives brew upgrade / scoop update
	margs := []string{"monitor", config.BackgroundFlag}
	if c.config != "" {
		margs = append(margs, "--config", c.config)
	}
	msg, err := agent.Install(exe, margs)
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

func cmdDoctor(args []string) error {
	var c common
	fs := flags("doctor", &c)
	parse(fs, args)
	a, err := build(&c, false)
	if err != nil {
		return err
	}
	cc := color()
	ok := func(good bool, what, detail string) {
		mark := cc("\033[32m", "✔")
		if !good {
			mark = cc("\033[33m", "!")
		}
		fmt.Printf("%s %s%s\n", mark, what, map[bool]string{true: " — " + detail}[detail != ""])
	}
	fmt.Printf("llmantivirus %s on %s/%s\n", Version, runtime.GOOS, runtime.GOARCH)
	ok(a.Cfg.Loaded, "Config", a.Cfg.Path+map[bool]string{false: " (not found; using defaults)"}[a.Cfg.Loaded])
	ok(true, "Data folder", a.Cfg.Home)
	ok(config.IsAdmin(), "Administrator rights", map[bool]string{false: "not elevated: firewall and system-wide startup entries are read-only (" + adminHint() + ")"}[config.IsAdmin()])
	fwOK, why := firewall.Available()
	ok(fwOK, "Firewall control", why)
	ok(a.Analyst.Available(), "AI analyst", a.Analyst.Describe())
	if a.Analyst.Available() {
		f := &model.Finding{Kind: model.KindFile, Key: "doctor", CacheKey: "doctor", Title: "File notes.txt",
			Hits:     []model.Hit{{Rule: "doctor.check", Score: 1, Detail: "connectivity check"}},
			Evidence: map[string]any{"file": map[string]any{"name": "notes.txt", "text": "shopping list: eggs, milk"}}}
		start := time.Now()
		v, why := a.Analyst.Analyze(context.Background(), f)
		switch {
		case v != nil && v.Verdict == "benign":
			ok(true, "AI analyst answers", fmt.Sprintf("correctly judged a harmless file benign in %s (%s)", time.Since(start).Round(100*time.Millisecond), v.Model))
		case v != nil:
			ok(false, "AI analyst answers", fmt.Sprintf("but called a harmless shopping list %s (%s): this model is likely too small to trust; "+
				"set model in config.toml (qwen3-4b-instruct, gemma-3 or llama-3.1-8b judged correctly in testing)", v.Verdict, v.Model))
		default:
			ok(false, "AI analyst answers", why)
		}
	}
	items := persist.Enumerate(persist.Options{ShellProfiles: a.Cfg.ShellProfiles})
	ok(len(items) > 0, "Startup entries readable", fmt.Sprintf("%d found", len(items)))
	rk := rootkit.Check()
	ok(len(rk) == 0, "Rootkit / tamper checks", fmt.Sprintf("%d finding(s)", len(rk)))
	for _, f := range rk {
		fmt.Printf("    %s: %s\n", f.Title, f.Hits[0].Detail)
	}
	nr := netsec.NewWatcher(a.Cfg.Home).Check(context.Background(), time.Now(), true)
	var serious []model.Hit
	for _, h := range netsec.SummaryHits(nr.Findings) {
		if h.Score >= a.Cfg.LLMMinScore {
			serious = append(serious, h)
		}
	}
	where := "router " + nr.State.Gateway
	if nr.State.Gateway == "" {
		where = "no router found"
	}
	ok(len(serious) == 0, "Router and DNS", fmt.Sprintf("%s, DNS %s: %d sign(s) of interception (llmantivirus network check)",
		where, strings.Join(nr.State.Resolvers, ", "), len(serious)))
	for _, h := range serious {
		fmt.Printf("    %s\n", h.Detail)
	}
	switch nr.Rebinding() {
	case "allowed":
		ok(false, "DNS rebinding protection", "none: web pages can reach services on your network by DNS rebinding (llmantivirus network check)")
	case "blocked":
		ok(true, "DNS rebinding protection", "your DNS servers block private answers for public names")
	default:
		ok(false, "DNS rebinding protection", "couldn't ask the DNS servers")
	}
	if authlog.Enabled() {
		evs, _ := authlog.Collect(time.Now().Add(-24 * time.Hour))
		fails, accepts := 0, 0
		for _, e := range evs {
			if e.Kind == "fail" {
				fails++
			} else {
				accepts++
			}
		}
		ok(fails < authlog.BruteForce, "Remote logins (last 24h)", fmt.Sprintf("%d failed, %d successful", fails, accepts))
	} else {
		ok(true, "Remote logins", "Remote Login (SSH) is off")
	}
	if _, err := secret.Key(a.Cfg.Home); err != nil {
		ok(false, "Secret key", err.Error()+" (stops, settings and dashboard links can't be signed here)")
	} else {
		ok(true, "Secret key", "kept in "+secret.Where(a.Cfg.Home))
	}
	if m := presence.Method(); m != "" {
		ok(true, "Confirm in person", m+" before stopping guardians, restoring from quarantine or undoing protections")
	} else {
		ok(true, "Confirm in person", "no prompt can be shown here (no desktop session), so commands ask in the terminal instead")
	}
	if appr, _, err := seal.Approved(a.Cfg.Path); err != nil {
		ok(false, "Settings seal", err.Error())
	} else if cur, _ := os.ReadFile(a.Cfg.Path); len(seal.Diff(appr, cur)) > 0 {
		ok(false, "Settings seal", "changed since you approved them: "+strings.Join(seal.Diff(appr, cur), ", ")+" (llmantivirus config approve)")
	} else {
		ok(true, "Settings seal", a.Cfg.Path+" matches what you approved")
	}
	if here, session := envOverrides(); len(session) > 0 {
		ok(false, "Environment", "set for your whole login session: "+strings.Join(session, ", ")+
			" (background protection ignores them; if you didn't set them, something else did. "+unsetHint(session)+")")
	} else if len(here) > 0 {
		ok(true, "Environment", "this command uses "+strings.Join(here, ", ")+" from your shell; background protection ignores them")
	} else {
		ok(true, "Environment", "no overrides: settings come from "+a.Cfg.Path)
	}
	me := selfid.Self()
	signNote := "unsigned builds are recognised by exact code hash; a Developer ID / Authenticode signature would also cover upgrades"
	if me.TeamID != "" || me.Signer != "" {
		signNote = "signed releases from the same publisher are recognised"
	}
	ok(me.CDHash != "" || me.SHA256 != "", "Own identity", me.Short()+" ("+signNote+")")
	if fakes := impostor.Find(a.Cfg); len(fakes) > 0 {
		for _, f := range fakes {
			ok(false, "Impersonation", f.What)
		}
	} else {
		ok(true, "Impersonation", "nothing is posing as llmantivirus's tray, dashboard, guardians or locks")
	}
	live := guard.Dir(a.Cfg.GuardDir()).Live()
	ok(true, "Under-attack guardians", fmt.Sprintf("%d running", len(live)))
	ok(agent.Installed(), "Login agent", map[bool]string{true: agent.Path(), false: "not installed (llmantivirus install-agent)"}[agent.Installed()])
	return nil
}
