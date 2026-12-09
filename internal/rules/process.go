package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/CarterCole/llmantivirus/internal/model"
)

// Proc is the cheap view of a process.
type Proc struct {
	PID     int32
	PPID    int32
	Name    string
	Exe     string
	Cmdline []string
	User    string
	CPU     float64
	Create  int64
}

// CmdText is the command line as one string.
func (p Proc) CmdText() string {
	if len(p.Cmdline) == 0 {
		return p.Name
	}
	return strings.Join(p.Cmdline, " ")
}

var interpreterRE = regexp.MustCompile(`(?i)^(sh|bash|zsh|dash|ksh|tcsh|csh|fish|osascript|node|php|tclsh|pwsh|powershell|cmd|wscript|cscript|mshta|python[0-9.]*w?|Python|perl[0-9.]*|ruby[0-9.]*|deno|bun)(\.exe)?$`)

// IsInterpreter reports whether a program runs scripts.
func IsInterpreter(exeOrName string) bool {
	return interpreterRE.MatchString(filepath.Base(strings.ReplaceAll(exeOrName, `\`, "/")))
}

// InlineFlags mean "the code is on the command line or stdin", not in a file.
var InlineFlags = map[string]bool{"-c": true, "-e": true, "-E": true, "-m": true, "-": true,
	"/c": true, "/k": true, "-command": true, "-encodedcommand": true, "-enc": true, "-ec": true}

// ScriptArgument is the script file an interpreter runs, or "" for inline code.
func ScriptArgument(cmdline []string) string {
	for i := 1; i < len(cmdline); i++ {
		a := cmdline[i]
		la := strings.ToLower(a)
		if InlineFlags[la] {
			return ""
		}
		if la == "-file" || la == "/e:jscript" || la == "/e:vbscript" {
			continue
		}
		if strings.HasPrefix(a, "-") || (runtime.GOOS == "windows" && strings.HasPrefix(a, "/") && len(a) <= 4) {
			continue
		}
		return a
	}
	return ""
}

// HasInlineCode reports whether an interpreter is given code inline.
func HasInlineCode(cmdline []string) bool {
	for _, a := range cmdline[min(1, len(cmdline)):] {
		if InlineFlags[strings.ToLower(a)] {
			return true
		}
	}
	return false
}

// SystemPrefixes are OS-owned locations (never quarantined).
func SystemPrefixes() []string {
	if runtime.GOOS == "windows" {
		win := strings.ToLower(os.Getenv("SystemRoot"))
		if win == "" {
			win = `c:\windows`
		}
		return []string{win + `\system32\`, win + `\syswow64\`, win + `\winsxs\`, win + `\servicing\`, win + `\explorer.exe`,
			win + `\systemapps\`, `c:\program files\windowsapps\`, `c:\program files\windows defender\`, `c:\programdata\microsoft\windows defender\`}
	}
	return []string{"/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/usr/share/", "/bin/", "/sbin/",
		"/Library/Apple/", "/private/var/db/", "/Library/Developer/CommandLineTools/", "/Applications/Xcode.app/"}
}

// IsSystemPath reports whether path belongs to the OS.
func IsSystemPath(path string) bool {
	if path == "" {
		return false
	}
	lp := path
	if runtime.GOOS == "windows" {
		lp = strings.ToLower(path)
	}
	return hasAnyPrefix(lp, SystemPrefixes())
}

var macCoreNames = map[string]bool{}
var winCoreNames = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`launchd kernel_task WindowServer loginwindow Finder Dock SystemUIServer mds mds_stores mdworker
		mdworker_shared syslogd configd coreaudiod cfprefsd distnoted trustd securityd opendirectoryd notifyd powerd bluetoothd
		airportd sharingd softwareupdated CoreServicesUIAgent UserEventAgent xpcproxy kextd diskarbitrationd fseventsd logd usbd
		nsurlsessiond identityservicesd rapportd ControlCenter NotificationCenter XProtect XProtectPluginService MRT syspolicyd tccd
		amfid apsd cloudd bird akd accountsd lsd iconservicesagent universalaccessd WiFiAgent locationd timed symptomsd
		mediaanalysisd photoanalysisd softwareupdate`) {
		macCoreNames[n] = true
	}
	for _, n := range strings.Fields(`svchost.exe lsass.exe csrss.exe winlogon.exe services.exe smss.exe wininit.exe explorer.exe
		spoolsv.exe taskhostw.exe dllhost.exe conhost.exe lsm.exe runtimebroker.exe sihost.exe ctfmon.exe dwm.exe fontdrvhost.exe
		searchindexer.exe msmpeng.exe audiodg.exe wmiprvse.exe taskmgr.exe`) {
		winCoreNames[n] = true
	}
}

// CoreProcessName reports whether a name belongs to a core OS process
// (masquerade target, and never killed when it really is the OS's).
func CoreProcessName(name string) bool {
	if runtime.GOOS == "windows" {
		return winCoreNames[strings.ToLower(name)]
	}
	return macCoreNames[name] || strings.HasPrefix(name, "com.apple.")
}

func legitCoreLocation(exe string) bool {
	if runtime.GOOS == "windows" {
		return IsSystemPath(exe)
	}
	return hasAnyPrefix(exe, []string{"/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/", "/Applications/", "/Library/Developer/", "/private/var/db/"})
}

var standardPrefixes = func() []string {
	if runtime.GOOS == "windows" {
		return []string{`c:\program files\`, `c:\program files (x86)\`, `c:\windows\`}
	}
	return []string{"/Applications/", "/System/", "/usr/", "/bin/", "/sbin/", "/Library/", "/opt/homebrew/", "/opt/local/",
		home + "/Applications/", home + "/Library/"}
}()

// MinerPorts are typical mining-pool / C2 ports.
var MinerPorts = map[int]bool{3333: true, 4444: true, 5555: true, 7777: true, 8888: true, 9999: true, 14433: true, 14444: true, 45560: true, 45700: true}

// BackdoorPorts are ports classic RATs and bind shells listen on.
var BackdoorPorts = map[int]bool{1337: true, 31337: true, 4444: true, 4445: true, 5554: true, 6666: true, 6667: true, 6969: true,
	12345: true, 12346: true, 20034: true, 27374: true, 54321: true, 65000: true, 1234: true, 9001: false}

// ProcessHits are the cheap checks run on every new process.
func ProcessHits(p Proc, trusted map[string]bool) []model.Hit {
	var hits []model.Hit
	cmd := p.CmdText()
	hits = append(hits, ContentHits(cmd, "the command line")...)
	miner := false
	for _, h := range hits {
		if h.Rule == "content.cryptominer" {
			miner = true
		}
	}
	base := p.Name
	if p.Exe != "" {
		base = filepath.Base(p.Exe)
	}
	if !miner {
		hits = append(hits, ContentHits(base, "the program name")...)
	}
	if p.Exe != "" {
		hits = append(hits, LocationHits("proc", "The running program", p.Exe,
			LocScores{Temp: 35, Hidden: 25, Downloads: 15, Translocated: 10, Volume: 10, AppData: 10}, trusted)...)
		if _, err := os.Stat(p.Exe); os.IsNotExist(err) && !strings.HasPrefix(p.Exe, "/System/Volumes/Preboot") {
			hits = append(hits, model.Hit{Rule: "proc.deleted_exe", Score: 30, Detail: "the program's file was deleted after it started: " + p.Exe})
		}
	}
	if (CoreProcessName(p.Name) || CoreProcessName(base)) && p.Exe != "" && !legitCoreLocation(p.Exe) {
		hits = append(hits, model.Hit{Rule: "proc.masquerade", Score: 55, Detail: fmt.Sprintf("named like a system process (%s) but runs from %s", p.Name, p.Exe)})
	}
	if IsInterpreter(p.Exe) || IsInterpreter(p.Name) {
		if script := ScriptArgument(p.Cmdline); script != "" && strings.ContainsAny(script, `/\`) {
			if st, err := os.Stat(script); err == nil && !st.IsDir() {
				hits = append(hits, LocationHits("proc.script", "The script being run", script,
					LocScores{Temp: 30, Hidden: 25, Downloads: 15, Volume: 15, AppData: 10}, trusted)...)
			}
		}
		if HasInlineCode(p.Cmdline) && len(cmd) > 400 {
			hits = append(hits, model.Hit{Rule: "proc.long_inline_code", Score: 10, Detail: fmt.Sprintf("interpreter is running %d characters of inline code", len(cmd))})
		}
	}
	lexe := p.Exe
	if runtime.GOOS == "windows" {
		lexe = strings.ToLower(lexe)
	}
	if p.CPU > 80 && p.Exe != "" && !hasAnyPrefix(lexe, standardPrefixes) {
		hits = append(hits, model.Hit{Rule: "proc.high_cpu", Score: 15, Detail: fmt.Sprintf("using %.0f%% CPU from a non-standard location", p.CPU)})
	}
	return hits
}

// LOLBins are system tools attackers run as payloads; when one is flagged
// it may be killed even though it lives in a system folder.
var LOLBins = map[string]bool{"nc": true, "ncat": true, "netcat": true, "socat": true, "curl": true, "wget": true,
	"osascript": true, "python": true, "python3": true, "perl": true, "ruby": true, "bash": true, "sh": true, "zsh": true,
	"powershell.exe": true, "pwsh.exe": true, "cmd.exe": true, "mshta.exe": true, "wscript.exe": true, "cscript.exe": true,
	"rundll32.exe": true, "regsvr32.exe": true, "certutil.exe": true, "bitsadmin.exe": true, "nc.exe": true, "ncat.exe": true}

// IsLOLBin reports whether a program is a living-off-the-land tool.
func IsLOLBin(exe string) bool {
	b := filepath.Base(strings.ReplaceAll(exe, `\`, "/"))
	return LOLBins[b] || LOLBins[strings.ToLower(b)] || IsInterpreter(b)
}

var securityToolRE = regexp.MustCompile(`(?i)^(msmpeng|mssense|sensecncproxy|nissrv|securityhealthservice|securityhealthsystray|mpcmdrun|` +
	`smartscreen|taskmgr|procexp(64)?|procmon(64)?|autoruns(64)?|tcpview(64)?|regedit|mbam(service|tray)?|avp|avgui|avastui|` +
	`ekrn|egui|sophos.*|csfalconservice|sentinelagent|cylancesvc|llmantivirus|blockblock|lulu|knockknock|ransomwhere)(\.exe)?$`)

// IsSecurityTool reports whether an executable name belongs to a security or
// inspection tool that malware likes to disable or hijack.
func IsSecurityTool(name string) bool { return securityToolRE.MatchString(strings.TrimSpace(name)) }
