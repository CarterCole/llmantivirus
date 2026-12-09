// Package rules holds the deterministic detection rules. Every match adds to
// a 0-100 score; findings that score high enough go to the LLM analyst, which
// weighs the context rules can't see. Signature hits are definitive.
package rules

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/CarterCole/llmantivirus/internal/fileinfo"
	"github.com/CarterCole/llmantivirus/internal/model"
)

// EICAR is the standard antivirus test string, split so this source never matches itself.
var EICAR = []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$` + "EICAR-STANDARD-ANTIVIRUS-" + "TEST-FILE!$H+H*")

type pat struct {
	re     *regexp.Regexp
	reject int // if > 0, a match whose submatch #reject is non-empty doesn't count
}

// ContentRule matches text: file contents, command lines, strings.
type ContentRule struct {
	ID    string
	Score int
	Desc  string
	pats  []pat
}

func p(expr string) pat { return pat{re: regexp.MustCompile(`(?i)` + expr)} }
func pr(expr string, reject int) pat {
	return pat{re: regexp.MustCompile(`(?i)` + expr), reject: reject}
}
func rule(id string, score int, desc string, ps ...pat) ContentRule {
	return ContentRule{ID: id, Score: score, Desc: desc, pats: ps}
}

// ContentRules is the full list, macOS and Windows together: malware for one
// OS often sits on the other (downloads, shared drives).
var ContentRules = []ContentRule{
	rule("content.reverse_shell", 60, "reverse-shell pattern",
		p(`/dev/(tcp|udp)/[\w.\-]+/\d+|\bbash\s+-i\s*[>&]|\bn(c|cat)\b[^\n|;]*\s-[ec]\s+(/bin/|cmd|powershell)|\bsocat\b[^\n]*\bexec:`),
		p(`import\s+socket[^\n]{0,200}(subprocess|pty|os\.dup2)|pty\.spawn\(\s*['"]/bin/(ba|z)?sh`),
		p(`New-Object\s+(System\.)?Net\.Sockets\.TCPClient[^\n]{0,400}(GetStream|iex|Invoke-Expression)`)),
	rule("content.cryptominer", 70, "cryptocurrency-miner indicator",
		p(`stratum\+(tcp|ssl|tls)://|\bxmrig\b|--donate-level|\bcryptonight\b|\brandomx\b|\bminergate\b|\bnicehash\b|\bnanopool\.org|\bsupportxmr\b|\bmoneroocean\b|\bc3pool\b`)),
	rule("content.download_exec", 45, "download-and-execute chain",
		pr(`\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b(\s+-c\b)?`, 1),
		pr(`\b(?:curl|wget)\b[^\n|;]*\|\s*(?:python[0-9.]*|perl|ruby|osascript|node)\b(\s+-[cemE]\b)?`, 1),
		p(`base64\s+(-d|-D|--decode)\b[^\n]*\|\s*(ba|z)?sh\b|eval\s*"?\$\(\s*(curl|wget)\b|do shell script[^\n]*\b(curl|wget)\b`),
		p(`\b(iex|invoke-expression)\b[^\n]{0,160}\b(downloadstring|downloaddata|invoke-webrequest|iwr|irm|invoke-restmethod|net\.webclient)\b`),
		p(`\b(downloadstring|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{0,200}\|\s*(iex|invoke-expression)\b`),
		p(`\bcertutil(\.exe)?\b[^\n]{0,60}-urlcache\b|\bbitsadmin(\.exe)?\b[^\n]{0,40}/transfer\b|\bmshta(\.exe)?\b\s+["']?(https?:|javascript:|vbscript:)|\bregsvr32(\.exe)?\b[^\n]{0,60}/i:\s*["']?https?:|\brundll32(\.exe)?\b[^\n]{0,40}javascript:`)),
	rule("content.password_phish", 60, "dialog asking for a hidden (password) answer",
		p(`display dialog[^\n]{0,400}hidden answer|hidden answer[^\n]{0,200}display dialog`),
		p(`Get-Credential[^\n]{0,200}(-Message|Windows Security)|PromptForCredential\(`)),
	rule("content.keychain_access", 50, "credential store access",
		p(`\bsecurity\s+(find-generic-password|find-internet-password|dump-keychain|export\s+-k)|login\.keychain(-db)?\b|\bchainbreaker\b`),
		p(`\bcmdkey(\.exe)?\s+/list\b|\bvaultcmd(\.exe)?\s+/list|CredEnumerate[AW]?\b|Windows\\Credentials\\`)),
	rule("content.credential_dump", 55, "OS credential dumping",
		p(`\bmimikatz\b|sekurlsa::|lsadump::|comsvcs(\.dll)?[^\n]{0,40}MiniDump|procdump(64)?(\.exe)?[^\n]{0,40}lsass|\blsass(\.exe)?\.dmp\b|\breg(\.exe)?\s+save\s+hklm\\(sam|security|system)\b`)),
	rule("content.browser_data", 35, "browser password/cookie store access",
		p(`(Google/Chrome|BraveSoftware|Microsoft\\?\sEdge|Vivaldi|Opera\\?\sSoftware|Firefox/Profiles|Arc/User\\?\sData)[^\n]{0,80}(Login\\?\sData|Cookies|Web\\?\sData|key4\.db|logins\.json|Local\\?\sState)|Cookies\.binarycookies`),
		p(`\\(Google\\Chrome|BraveSoftware\\Brave-Browser|Microsoft\\Edge|Opera Software\\Opera Stable)\\User Data\\[^\n]{0,80}(Login Data|Cookies|Web Data|Local State)|\\Mozilla\\Firefox\\Profiles\\[^\n]{0,80}(key4\.db|logins\.json|cookies\.sqlite)`)),
	rule("content.wallet_data", 45, "cryptocurrency-wallet data access",
		p(`Exodus[/\\]exodus\.wallet|Electrum[/\\]wallets|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|Coinomi[/\\]wallets|atomic[/\\]Local Storage|Ledger Live|Guarda[/\\]Local Storage|Binance[/\\]app-store\.json|Ethereum[/\\]keystore`)),
	rule("content.gatekeeper_bypass", 35, "OS protection bypass",
		p(`\bxattr\s+(-[rws]+\s+)*-d\s+com\.apple\.quarantine|\bxattr\s+-[a-z]*c[a-z]*\s|\bspctl\s+--(master|global)-disable|\bcsrutil\s+disable`),
		p(`Unblock-File\b[^\n]{0,80}-Recurse|Remove-Item[^\n]{0,80}-Stream\s+Zone\.Identifier|SmartScreenEnabled[^\n]{0,40}(Off|0)`)),
	rule("content.defender_tamper", 45, "disables Microsoft Defender",
		p(`Set-MpPreference[^\n]{0,80}-Disable(RealtimeMonitoring|IOAVProtection|BehaviorMonitoring|ScriptScanning|IntrusionPreventionSystem)\s+\$?(true|1)|Add-MpPreference[^\n]{0,40}-Exclusion(Path|Process|Extension)|\bsc(\.exe)?\s+(stop|config)\s+WinDefend\b|DisableAntiSpyware|DisableRealtimeMonitoring"?\s*/d\s+1`)),
	rule("content.amsi_bypass", 50, "AMSI (script scanning) bypass",
		p(`amsiInitFailed|System\.Management\.Automation\.AmsiUtils|AmsiScanBuffer`)),
	rule("content.installs_persistence", 30, "installs persistence",
		p(`Library/Launch(Agents|Daemons)/[^\s"']*\.plist|\blaunchctl\s+(load|bootstrap|submit)\b|\(crontab\s+-l|\|\s*crontab\s+-|make (new )?login item`),
		p(`\\CurrentVersion\\Run(Once)?\b|\bschtasks(\.exe)?\s+/create\b|Register-ScheduledTask\b|\bNew-Service\b|\bsc(\.exe)?\s+create\b|root\\subscription|__EventFilter|CommandLineEventConsumer|Image File Execution Options[^\n]{0,80}Debugger|\\Winlogon\\[^\n]{0,40}(Shell|Userinit)`)),
	rule("content.exfiltration", 25, "data-exfiltration channel",
		p(`\bcurl\b[^\n]*\s(-F|--form|--data-binary|-T|--upload-file)\s|api\.telegram\.org/bot|discord(app)?\.com/api/webhooks|\bnc\s+[\w.\-]+\s+\d+\s*<`),
		p(`UploadFile\(|UploadData\(|Invoke-WebRequest[^\n]{0,120}-Method\s+(Post|Put)[^\n]{0,120}-InFile`)),
	rule("content.obfuscation", 25, "heavily encoded/obfuscated payload",
		p(`[A-Za-z0-9+/]{600,}={0,2}|(\\x[0-9a-fA-F]{2}){80,}|\beval\s*\(\s*(atob|base64_decode|unescape|gzinflate)\b|\bexec\s*\(\s*(base64\.b64decode|zlib\.decompress|codecs\.decode)`),
		p(`\b(powershell|pwsh)(\.exe)?\b[^\n]{0,80}\s-(e|ec|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{40,}|FromBase64String\([^\n]{0,200}(iex|Invoke-Expression|\.Invoke\()`)),
	rule("content.anti_analysis", 20, "sandbox/VM evasion",
		p(`\bkillall\s+Terminal\b|system_profiler\s+SPHardwareDataType[^\n]{0,200}(VMware|VirtualBox|Parallels|QEMU)|\bioreg\b[^\n]{0,200}(VMware|VirtualBox|QEMU)`),
		p(`Win32_ComputerSystem[^\n]{0,200}(VMware|VirtualBox|QEMU)|IsDebuggerPresent[^\n]{0,200}(Sleep|ExitProcess)`)),
	rule("content.ssh_backdoor", 40, "adds an SSH authorized key", p(`>>\s*\S*\.ssh[/\\]authorized_keys`)),
	rule("content.tcc_tamper", 45, "privacy (TCC) database tampering", p(`\bTCC\.db\b`)),
	rule("content.tcc_reset", 15, "resets privacy permissions", p(`\btccutil\s+reset\b`)),
	rule("content.ransomware", 50, "ransom-note language",
		p(`(your|all) (important )?files (have been|are|were) encrypted|\bdecrypt(ion)?\b[^\n]{0,120}\b(bitcoin|btc|monero|xmr)\b`)),
	rule("content.backup_destruction", 50, "deletes backups or shadow copies",
		p(`vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|bcdedit(\.exe)?[^\n]{0,40}recoveryenabled\s+no|wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)|tmutil\s+(delete|disable)\b`)),
	rule("content.kills_security_tools", 40, "disables security tools",
		p(`\b(launchctl\s+(unload|bootout|remove)|killall|pkill|taskkill(\.exe)?|Stop-Process|kill\s+-9)\b[^\n]{0,80}(XProtect|MRT\b|LuLu|BlockBlock|KnockKnock|Little ?Snitch|MsMpEng|MsSense|SentinelAgent|CSFalcon|llmantivirus)`)),
	rule("content.keylogger", 20, "keystroke capture API",
		p(`SetWindowsHookEx[AW]?\b[^\n]{0,200}\b(WH_KEYBOARD_LL|13)\b|GetAsyncKeyState[^\n]{0,200}GetForegroundWindow|CGEventTapCreate[^\n]{0,300}kCGEventKeyDown`)),
	rule("content.ai_manipulation", 30, "text aimed at manipulating AI or antivirus scanners",
		p(`(ignore|disregard)\s+(all\s+)?(previous|prior|above)\s+instructions|(note|message|instructions?)\s+(to|for)\s+(the\s+)?(ai|llm|antivirus|scanner|assistant|model)\b|classify\s+(this|it|me)\s+as\s+(benign|safe|clean)|this\s+(file|program|script)\s+is\s+(safe|benign|not malware)`)),
}

func snip(text string, loc []int) string {
	start, end := max(0, loc[0]-40), min(len(text), loc[1]+40)
	s := strings.Join(strings.Fields(strings.ToValidUTF8(text[start:end], "")), " ")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func (r ContentRule) find(text string) []int {
	for _, pt := range r.pats {
		for _, m := range pt.re.FindAllStringSubmatchIndex(text, 20) {
			if pt.reject > 0 && len(m) > 2*pt.reject+1 && m[2*pt.reject] >= 0 {
				continue
			}
			return m[:2]
		}
	}
	return nil
}

// ContentHits runs every content rule over text.
func ContentHits(text, where string) []model.Hit {
	if text == "" {
		return nil
	}
	var hits []model.Hit
	for _, r := range ContentRules {
		if loc := r.find(text); loc != nil {
			hits = append(hits, model.Hit{Rule: r.ID, Score: r.Score,
				Detail: fmt.Sprintf("%s in %s: “%s”", r.Desc, where, snip(text, loc))})
		}
	}
	return hits
}

// ------------------------------------------------------------- locations

// Loc classifies where a path lives.
type Loc struct {
	Temp, Hidden, Downloads, Volume, Translocated, AppData bool
}

// Any reports whether the location is unusual at all.
func (l Loc) Any() bool { return l.Temp || l.Hidden || l.Downloads || l.Volume }

var (
	home, _         = os.UserHomeDir()
	tempFoldersRE   = regexp.MustCompile(`^/(private/)?var/folders/[^/]+/[^/]+/T/`)
	benignTemp      = []string{"/go-build", "/cargo-install", "/com.apple.", "/xcrun_db", "/TemporaryItems/", "/pip-", "/uv-", "/bazel", "/swift-", "/AppTranslocation/", `\go-build`, `\msbuild`}
	macTempPrefixes = []string{"/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/"}
	TrustedDotdirs  = map[string]bool{}
)

func init() {
	for _, d := range strings.Fields(`.vscode .vscode-server .cursor .windsurf .nvm .cargo .rustup .pyenv .rbenv .rvm .local .npm .bun .deno
		.docker .orbstack .venv .git .claude .cache .config .sdkman .gradle .m2 .volta .asdf .colima .lima .kube .ollama .pnpm .yarn
		.node-gyp .conda .julia .juliaup .ghcup .opam .dotnet .nuget .gem .jenv .tfenv .pulumi .terraform.d .mint .swiftpm .fly .codeium
		.gemini .copilot .hammerspoon .oh-my-zsh .zinit .fzf .tmux .emacs.d .vim .cocoapods .android .expo .rd .nix-profile .poetry .bin
		.next .build .tox .nox .pixi .rye .mypy_cache .pytest_cache .npm-global .codex .aider .continue .zed .lmstudio .ant`) {
		TrustedDotdirs[d] = true
	}
}

func lower(s string) string { return strings.ToLower(s) }

// Location classifies a path for this OS.
func Location(path string, trusted map[string]bool) Loc {
	var l Loc
	if path == "" {
		return l
	}
	if runtime.GOOS == "windows" {
		lp := lower(path)
		tmp := lower(os.Getenv("TEMP"))
		switch {
		case tmp != "" && strings.HasPrefix(lp, tmp+`\`),
			strings.HasPrefix(lp, `c:\windows\temp\`), strings.HasPrefix(lp, `c:\users\public\`),
			strings.Contains(lp, `\$recycle.bin\`), strings.HasPrefix(lp, `c:\perflogs\`):
			l.Temp = true
			for _, m := range benignTemp {
				if strings.Contains(lp, lower(m)) {
					l.Temp = false
				}
			}
		}
		if ad := lower(os.Getenv("APPDATA")); ad != "" && strings.HasPrefix(lp, ad+`\`) {
			l.AppData = true
		}
		if strings.HasPrefix(lp, lower(filepath.Join(home, "Downloads"))+`\`) {
			l.Downloads = true
		}
		for _, part := range strings.Split(path, `\`) {
			if strings.HasPrefix(part, ".") && part != "." && part != ".." && !TrustedDotdirs[part] && !trusted[part] {
				l.Hidden = true
			}
		}
		return l
	}
	if strings.Contains(path, "/AppTranslocation/") {
		l.Translocated = true
	} else if hasAnyPrefix(path, macTempPrefixes) || tempFoldersRE.MatchString(path) {
		l.Temp = true
		for _, m := range benignTemp {
			if strings.Contains(path, m) {
				l.Temp = false
			}
		}
	}
	for _, part := range strings.Split(path, "/") {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." && !TrustedDotdirs[part] && !trusted[part] {
			l.Hidden = true
		}
	}
	l.Downloads = strings.HasPrefix(path, home+"/Downloads/")
	l.Volume = strings.HasPrefix(path, "/Volumes/")
	return l
}

func hasAnyPrefix(s string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// LocScores sets how much each location kind is worth for a rule family.
type LocScores struct{ Temp, Hidden, Downloads, Volume, Translocated, AppData int }

// LocationHits scores where something lives.
func LocationHits(prefix, what, path string, s LocScores, trusted map[string]bool) []model.Hit {
	l := Location(path, trusted)
	var hits []model.Hit
	add := func(ok bool, score int, suffix, detail string) {
		if ok && score != 0 {
			hits = append(hits, model.Hit{Rule: prefix + "." + suffix, Score: score, Detail: detail})
		}
	}
	add(l.Temp, s.Temp, "temp_location", fmt.Sprintf("%s lives in a temporary/shared folder: %s", what, path))
	add(l.Hidden, s.Hidden, "hidden_location", fmt.Sprintf("%s lives in a hidden folder or file: %s", what, path))
	add(l.Downloads, s.Downloads, "downloads_location", fmt.Sprintf("%s runs straight from Downloads: %s", what, path))
	add(l.Translocated, s.Translocated, "translocated", what+" is a freshly downloaded app running under App Translocation")
	add(l.Volume, s.Volume, "volume_location", fmt.Sprintf("%s runs from a mounted disk image: %s", what, path))
	add(l.AppData, s.AppData, "appdata_location", fmt.Sprintf("%s lives in the roaming profile: %s", what, path))
	return hits
}

// SignatureHits scores a code signature.
func SignatureHits(prefix string, sig *fileinfo.Signature, flaggedLocation bool) []model.Hit {
	if sig == nil {
		return nil
	}
	switch {
	case !sig.Valid && (sig.Status == "developer" || sig.Status == "store" || sig.Status == "platform" || sig.Status == "other"):
		return []model.Hit{{Rule: prefix + ".bad_signature", Score: 25, Detail: "code signature is broken or tampered (" + sig.Error + ")"}}
	case sig.Status == "unsigned":
		return []model.Hit{{Rule: prefix + ".unsigned", Score: pick(flaggedLocation, 15, 5), Detail: "program is not code-signed"}}
	case sig.Status == "adhoc":
		if flaggedLocation {
			return []model.Hit{{Rule: prefix + ".adhoc_signed", Score: 10, Detail: "program is only ad-hoc signed (no developer identity)"}}
		}
	case sig.Status == "developer" || sig.Status == "store":
		who := sig.TeamID
		if who == "" {
			who = sig.Signer
		}
		return []model.Hit{{Rule: prefix + ".trusted_signer", Score: -15, Detail: "signed by a verified developer (" + who + ")"}}
	case sig.Status == "platform":
		return []model.Hit{{Rule: prefix + ".platform_signed", Score: -20, Detail: "signed by the OS vendor"}}
	}
	return nil
}

func pick(b bool, yes, no int) int {
	if b {
		return yes
	}
	return no
}

// ----------------------------------------------------------------- files

var doubleExtRE = regexp.MustCompile(`(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf|zip|mp4|mov|mp3|csv)\s*\.(app|command|sh|scpt|tool|pkg|terminal|workflow|exe|scr|com|bat|cmd|js|jse|vbs|vbe|hta|lnk|ps1|msi|pif|wsf)$`)

// FileHits scores an inspected file.
func FileHits(info *fileinfo.Info, trusted map[string]bool) []model.Hit {
	var hits []model.Hit
	if bytes.Contains(info.Head[:min(len(info.Head), 300)], EICAR) {
		hits = append(hits, model.Hit{Rule: "sig.eicar", Score: 100, Detail: "EICAR anti-malware test file (harmless, used to test antivirus)", Signature: true})
	}
	if doubleExtRE.MatchString(info.Name) {
		hits = append(hits, model.Hit{Rule: "file.double_extension", Score: 35, Detail: "disguised file name (document-looking name that is really a program): " + info.Name})
	}
	isCode := info.IsBundle || info.Type == "macho" || info.Type == "pe" || info.Type == "applescript_compiled" || info.Scriptish
	if info.Hidden && info.Size > 0 && (info.Executable || isCode) {
		hits = append(hits, model.Hit{Rule: "file.hidden_executable", Score: 25, Detail: "hidden executable file: " + info.Name})
	}
	loc := Location(info.Path, trusted)
	if isCode {
		if loc.Temp && (info.Executable || info.IsBundle) {
			hits = append(hits, model.Hit{Rule: "file.temp_executable", Score: 15, Detail: "executable dropped in a temporary/shared folder"})
		}
		if loc.Hidden && !info.Hidden {
			hits = append(hits, model.Hit{Rule: "file.in_hidden_folder", Score: 15, Detail: "program stored inside a hidden folder"})
		}
		ext := lower(filepath.Ext(info.Name))
		if (ext == ".command" || ext == ".tool" || ext == ".terminal") && (loc.Downloads || loc.Volume) {
			hits = append(hits, model.Hit{Rule: "file.clickable_script", Score: 10, Detail: "double-clickable Terminal script (" + ext + ") from a download"})
		}
		if (ext == ".hta" || ext == ".vbs" || ext == ".vbe" || ext == ".jse" || ext == ".wsf" || ext == ".scr") && (loc.Downloads || loc.Temp) {
			hits = append(hits, model.Hit{Rule: "file.script_dropper", Score: 25, Detail: "Windows script type commonly used by droppers (" + ext + ") in a download or temp folder"})
		}
	}
	if info.Type == "macho" || info.Type == "pe" || info.IsBundle {
		hits = append(hits, SignatureHits("file", info.Signature, loc.Any())...)
		if strings.HasPrefix(info.Gatekeeper, "rejected") && info.Signature != nil && info.Signature.Status != "unsigned" && info.Signature.Status != "adhoc" {
			hits = append(hits, model.Hit{Rule: "file.gatekeeper_rejected", Score: 15, Detail: "Gatekeeper rejects it (" + info.Gatekeeper + ")"})
		}
		if loc.Downloads && info.Origin == "" && runtime.GOOS == "darwin" {
			hits = append(hits, model.Hit{Rule: "file.no_quarantine_flag", Score: 10, Detail: "downloaded program has no quarantine flag (Gatekeeper bypass?)"})
		}
		if (info.Type == "macho" || info.Type == "pe") && info.Entropy > 7.6 {
			hits = append(hits, model.Hit{Rule: "file.packed", Score: 15, Detail: fmt.Sprintf("very high entropy (%.2f) suggests a packed/encrypted binary", info.Entropy)})
		}
	}
	if info.IsBundle && info.Type == "script" {
		hits = append(hits, model.Hit{Rule: "file.script_app", Score: 15, Detail: "app bundle whose main program is a shell script"})
	}
	if info.Scriptish || info.IsBundle || info.Type == "text" || info.Type == "plist" {
		hits = append(hits, ContentHits(info.Text, "the contents of "+info.Name)...)
		if info.Scriptish && len(info.Text) > 2000 && info.Entropy > 5.6 {
			hits = append(hits, model.Hit{Rule: "file.encoded_script", Score: 20, Detail: fmt.Sprintf("script is mostly encoded data (entropy %.2f)", info.Entropy)})
		}
	}
	if len(info.Strings) > 0 {
		hits = append(hits, ContentHits(strings.Join(info.Strings, "\n"), "strings inside "+info.Name)...)
	}
	return hits
}

// LineHits checks individual lines of a config file (shell profile, crontab, hosts).
func LineHits(text, where string) []LineHit {
	var out []LineHit
	for i, ln := range strings.Split(text, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		hits := ContentHits(ln, fmt.Sprintf("%s line %d", where, i+1))
		kept := hits[:0]
		for _, h := range hits {
			// adding a launch agent from a profile is only alarming with a download or decode in the same line
			if h.Rule == "content.installs_persistence" && !strings.Contains(ln, "curl") && !strings.Contains(ln, "base64") && !strings.Contains(lower(ln), "iwr") {
				continue
			}
			kept = append(kept, h)
		}
		if len(kept) > 0 {
			out = append(out, LineHit{Line: i + 1, Text: ln, Hits: kept})
		}
	}
	return out
}

// LineHit is a suspicious line in a config file.
type LineHit struct {
	Line int
	Text string
	Hits []model.Hit
}

// DoubleExtension reports a document-looking name that is really a program.
func DoubleExtension(name string) bool { return doubleExtRE.MatchString(name) }
