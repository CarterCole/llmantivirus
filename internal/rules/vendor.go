package rules

import (
	"path/filepath"
	"runtime"
	"strings"

	"github.com/CarterCole/llmantivirus/internal/fileinfo"
	"github.com/CarterCole/llmantivirus/internal/model"
)

// Vendor is a publisher whose name malware likes to borrow.
type Vendor struct {
	Name      string
	TeamID    string   // Apple Developer ID team
	WinSigner []string // Authenticode subject organisation(s)
	Apps      []string // macOS app / process name prefixes
	Exes      []string // Windows executable names
	Labels    []string // launchd label / scheduled task prefixes
}

// Vendors are matched by name; their Team IDs were read from the
// publishers' own signed apps.
var Vendors = []Vendor{
	{"Google", "EQHXZ8M8AV", []string{"O=Google LLC"}, []string{"Google Chrome", "Google Drive", "GoogleUpdater", "GoogleSoftwareUpdate", "Keystone"},
		[]string{"chrome.exe", "googleupdate.exe", "googledrivefs.exe"}, []string{"com.google.", "GoogleUpdate"}},
	{"Microsoft", "UBF8T346G9", []string{"O=Microsoft Corporation"}, []string{"Microsoft ", "Visual Studio Code", "OneDrive"},
		[]string{"msedge.exe", "teams.exe", "ms-teams.exe", "outlook.exe", "winword.exe", "excel.exe", "powerpnt.exe", "onedrive.exe", "msedgeupdate.exe"},
		[]string{"com.microsoft.", "MicrosoftEdgeUpdate", "OneDrive "}},
	{"Zoom", "BJ4HAAB9B3", []string{"O=Zoom Video Communications", "O=Zoom Communications"}, []string{"zoom.us", "ZoomUpdater"}, []string{"zoom.exe"}, []string{"us.zoom."}},
	{"Slack", "BQR82RBBHL", []string{"O=Slack Technologies"}, []string{"Slack"}, []string{"slack.exe"}, []string{"com.tinyspeck."}},
	{"Mozilla", "43AQ936H96", []string{"O=Mozilla Corporation"}, []string{"Firefox"}, []string{"firefox.exe"}, []string{"org.mozilla."}},
	{"Spotify", "2FNC3A47ZF", []string{"O=Spotify AB"}, []string{"Spotify"}, []string{"spotify.exe"}, []string{"com.spotify."}},
	{"Discord", "53Q6R32WPB", []string{"O=Discord Inc"}, []string{"Discord"}, []string{"discord.exe"}, []string{"com.hnc.Discord"}},
	{"Anthropic", "Q6L2SF6YDW", []string{"O=Anthropic"}, []string{"Claude"}, []string{"claude.exe"}, []string{"com.anthropic."}},
	{"Signal", "U68MSDN6DR", []string{"O=Signal Messenger"}, []string{"Signal"}, []string{"signal.exe"}, []string{"org.whispersystems."}},
	{"1Password", "2BUA8C4S2C", []string{"O=AgileBits"}, []string{"1Password"}, []string{"1password.exe"}, []string{"com.1password.", "com.agilebits."}},
	{"Dropbox", "G7HH3F8CAK", []string{"O=Dropbox, Inc"}, []string{"Dropbox"}, []string{"dropbox.exe"}, []string{"com.dropbox."}},
	{"Valve", "MXGJJ98X76", []string{"O=Valve"}, []string{"Steam"}, []string{"steam.exe"}, []string{"com.valvesoftware."}},
}

// outerApp is the outermost .app bundle in a path ("Slack" for
// /Applications/Slack.app/Contents/Frameworks/Slack Helper.app/...).
func outerApp(exe string) string {
	for _, part := range strings.Split(filepath.ToSlash(exe), "/") {
		if strings.HasSuffix(part, ".app") {
			return strings.TrimSuffix(part, ".app")
		}
	}
	return ""
}

// nameClaims: "Slack" claims Slack, and so do "Slack Helper" and
// "Slack Helper (GPU)"; "Slacker" doesn't. A prefix ending in a space
// ("Microsoft ") matches anything after it.
func nameClaims(name string, prefixes []string) bool {
	for _, p := range prefixes {
		switch {
		case name == strings.TrimSpace(p):
			return true
		case strings.HasSuffix(p, " ") && strings.HasPrefix(name, p):
			return true
		case strings.HasPrefix(name, p+" "):
			return true
		}
	}
	return false
}

// ClaimedVendor returns the vendor a program's name or label claims, and
// the claimed name. label is a launchd label or task name ("" for none).
func ClaimedVendor(name, exe, label string) (*Vendor, string) {
	for i := range Vendors {
		v := &Vendors[i]
		if label != "" {
			for _, l := range v.Labels {
				if strings.HasPrefix(label, l) {
					return v, label
				}
			}
		}
		if runtime.GOOS == "windows" {
			base := strings.ToLower(filepath.Base(exe))
			for _, e := range v.Exes {
				if e == base {
					return v, filepath.Base(exe)
				}
			}
			continue
		}
		if app := outerApp(exe); app != "" && nameClaims(app, v.Apps) {
			return v, app + ".app"
		}
		if nameClaims(name, v.Apps) {
			return v, name
		}
	}
	return nil, ""
}

// signedBy reports whether sig is a valid signature from v.
func signedBy(sig *fileinfo.Signature, v *Vendor) bool {
	if !sig.Valid {
		return false
	}
	if runtime.GOOS == "windows" {
		for _, s := range v.WinSigner {
			if strings.Contains(sig.Signer, s) {
				return true
			}
		}
		return false
	}
	return sig.TeamID == v.TeamID
}

// VendorHits checks that a program claiming to be from v is signed by v.
func VendorHits(prefix string, v *Vendor, claim string, sig *fileinfo.Signature) []model.Hit {
	if v == nil || sig == nil || sig.Status == "unknown" || signedBy(sig, v) {
		return nil
	}
	switch {
	case sig.Status == "unsigned":
		return []model.Hit{{Rule: prefix + ".fake_vendor", Score: 60,
			Detail: "claims to be " + claim + " (" + v.Name + ") but isn't signed at all"}}
	case sig.Status == "adhoc":
		return []model.Hit{{Rule: prefix + ".fake_vendor", Score: 60,
			Detail: "claims to be " + claim + " (" + v.Name + ") but is only ad-hoc signed, with no publisher identity"}}
	case !sig.Valid:
		return []model.Hit{{Rule: prefix + ".fake_vendor", Score: 50,
			Detail: "claims to be " + claim + " (" + v.Name + ") but its signature is broken, so the program was modified"}}
	}
	who := sig.Signer
	if sig.TeamID != "" {
		who += " (team " + sig.TeamID + ")"
	}
	return []model.Hit{{Rule: prefix + ".fake_vendor", Score: 55,
		Detail: "claims to be " + claim + " (" + v.Name + ") but is signed by " + who + ", not " + v.Name}}
}

// AppleClaimHits: on macOS, a program named like a core system process
// that lives outside the SIP-protected system folders must be signed by
// Apple itself.
func AppleClaimHits(name, exe string, sig *fileinfo.Signature) []model.Hit {
	if runtime.GOOS != "darwin" || sig == nil || sig.Status == "unknown" || !(CoreProcessName(name) || CoreProcessName(filepath.Base(exe))) {
		return nil
	}
	// Apple's own App Store apps (Xcode) are signed by Apple's team.
	if sig.Valid && (sig.Status == "platform" || sig.Status == "store" && sig.TeamID == AppleTeamID) {
		return nil
	}
	return []model.Hit{{Rule: "proc.fake_apple", Score: 55,
		Detail: "named like the macOS system process " + name + " but not signed by Apple (" + sig.Status + ")"}}
}

// AppleTeamID signs Apple's own App Store apps, such as Xcode.
const AppleTeamID = "59GAB85EFG"

// WebAppShim reports the small launchers browsers create for installed web
// apps (ad-hoc signed by design, and named after the site).
func WebAppShim(exe string) bool { return strings.Contains(exe, "Apps.localized/") }

// SIPProtected reports macOS folders only Apple can change.
func SIPProtected(exe string) bool {
	return hasAnyPrefix(exe, []string{"/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/bin/", "/sbin/"})
}
