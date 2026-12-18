//go:build darwin

package rootkit

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/fileinfo"
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// ---------------------------------------------------- authorization plugins

const (
	agentPlugins = "/Library/Security/SecurityAgentPlugins"
	applePlugins = "/System/Library/CoreServices/SecurityAgentPlugins"
)

// The rights whose mechanisms run while someone types their password: the
// login window, unlocking, and every "enter your password" prompt.
var passwordRights = []string{"system.login.console", "system.login.done", "system.login.screensaver", "authenticate"}

// pluginOf is the plugin a mechanism ("plugin:mechanism[,privileged]") lives in.
func pluginOf(mech string) string {
	p, _, ok := strings.Cut(mech, ":")
	if !ok {
		return ""
	}
	return p
}

func rightMechanisms(right string) []string {
	r := sysutil.Run(10*time.Second, "/usr/bin/security", "authorizationdb", "read", right)
	if r.Stdout == "" {
		return nil
	}
	x := sysutil.RunEnv(5*time.Second, nil, []byte(r.Stdout), "/usr/bin/plutil", "-extract", "mechanisms", "json", "-o", "-", "-")
	var mechs []string
	if !x.OK() || json.Unmarshal([]byte(x.Stdout), &mechs) != nil {
		return nil
	}
	return mechs
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// thirdPartyMechanisms maps each non-Apple plugin that a password right
// calls to the rights that call it.
func thirdPartyMechanisms(mechs map[string][]string) map[string][]string {
	wired := map[string][]string{}
	for _, right := range slices.Sorted(maps.Keys(mechs)) {
		for _, m := range mechs[right] {
			p := pluginOf(m)
			if p == "" || p == "builtin" || exists(filepath.Join(applePlugins, p+".bundle")) {
				continue
			}
			if !slices.Contains(wired[p], right) {
				wired[p] = append(wired[p], right)
			}
		}
	}
	return wired
}

func trustedSig(s *fileinfo.Signature) bool {
	return s != nil && s.Valid && (s.Status == "developer" || s.Status == "platform" || s.Status == "store")
}

// authPluginFindings checks the SecurityAgent plugins: code that runs
// inside the login window and password prompts, where it sees the password.
// A plugin that's signed and notarized but not wired into a password right
// is left alone.
func authPluginFindings() []model.Finding {
	mechs := map[string][]string{}
	for _, r := range passwordRights {
		mechs[r] = rightMechanisms(r)
	}
	wired := thirdPartyMechanisms(mechs)
	names := map[string]bool{}
	for p := range wired {
		names[p] = true
	}
	ents, _ := os.ReadDir(agentPlugins)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".bundle") {
			names[strings.TrimSuffix(e.Name(), ".bundle")] = true
		}
	}
	var out []model.Finding
	for _, p := range slices.Sorted(maps.Keys(names)) {
		bundle := filepath.Join(agentPlugins, p+".bundle")
		rights := wired[p]
		ev := map[string]any{"plugin": p, "bundle": bundle}
		var hits []model.Hit
		var arts []model.Artifact
		if !exists(bundle) {
			if len(rights) == 0 {
				continue
			}
			hits = append(hits, model.Hit{Rule: "rootkit.auth_plugin_missing", Score: 40,
				Detail: strings.Join(rights, ", ") + " call the " + p + " plugin, but it isn't installed in " + agentPlugins + " (left over from removed software, or kept somewhere hidden)"})
		} else {
			arts = append(arts, model.Artifact{Kind: model.KindFile, Path: bundle, Label: p + ".bundle"})
			sig := fileinfo.CodeSignature(bundle)
			ev["signature"] = sig
			if !trustedSig(sig) {
				why := "isn't signed by an identified developer"
				if sig != nil && sig.Status == "developer" && !sig.Valid {
					why = "has a broken signature (it was changed after signing)"
				}
				hits = append(hits, model.Hit{Rule: "rootkit.auth_plugin_unsigned", Score: 55,
					Detail: "login plugin " + bundle + " " + why})
			}
			if len(rights) > 0 {
				signer := "an unidentified developer"
				if sig != nil && sig.Signer != "" {
					signer = sig.Signer
				}
				hits = append(hits, model.Hit{Rule: "rootkit.auth_plugin_login", Score: 45,
					Detail: p + " (signed by " + signer + ") runs inside " + strings.Join(rights, ", ") + ", where it sees the password you type"})
			}
		}
		if len(hits) == 0 {
			continue
		}
		ev["rights"] = rights
		ev["user_steps"] = []string{"If your organisation didn't install a sign-in tool (such as Jamf Connect, Okta or XCreds), remove " +
			bundle + " with sudo, restore the login rule with: sudo security authorizationdb reset (macOS 14+), then change your login password."}
		f := finding("auth_plugin:"+p, "Login plugin "+p, hits[0], ev, arts...)
		f.Hits = hits
		out = append(out, f)
	}
	return out
}

// ------------------------------------------------------- system extensions

type sysExt struct {
	Category, Team, BundleID, Version, Name, State string
	Enabled, Active                                bool
}

// parseSystemExtensions reads `systemextensionsctl list`.
func parseSystemExtensions(out string) []sysExt {
	var list []sysExt
	cat := ""
	for _, ln := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(ln, "--- "); ok {
			cat, _, _ = strings.Cut(rest, " ")
			continue
		}
		f := strings.Split(ln, "\t")
		if len(f) < 6 || f[0] == "enabled" {
			continue
		}
		id, ver, _ := strings.Cut(f[3], " (")
		list = append(list, sysExt{Category: strings.TrimPrefix(cat, "com.apple.system_extension."), Enabled: f[0] == "*", Active: f[1] == "*",
			Team: f[2], BundleID: id, Version: strings.TrimSuffix(ver, ")"), Name: f[4], State: strings.Trim(f[5], "[]")})
	}
	return list
}

// systemExtensionFindings reports the running system extensions that hook
// the system the modern, approved way: Endpoint Security clients see (and
// can block) every program start and file access, network extensions can
// see or redirect all traffic. Each is reported once; the analyst or the
// user judges whether it's expected.
func systemExtensionFindings() []model.Finding {
	r := sysutil.Run(10*time.Second, "/usr/bin/systemextensionsctl", "list")
	var out []model.Finding
	for _, e := range parseSystemExtensions(r.Stdout) {
		if !e.Enabled || !e.Active {
			continue
		}
		var hit model.Hit
		switch e.Category {
		case "endpoint_security":
			hit = model.Hit{Rule: "rootkit.system_extension", Score: 45, Detail: e.Name + " (" + e.BundleID + ", team " + e.Team +
				") is an Endpoint Security extension: it sees every program that starts and every file that opens, and can block them"}
		case "network_extension":
			hit = model.Hit{Rule: "rootkit.system_extension", Score: 35, Detail: e.Name + " (" + e.BundleID + ", team " + e.Team +
				") is a network extension: it can see, filter or redirect this Mac's traffic"}
		default:
			continue
		}
		out = append(out, finding("sysext:"+e.Team+":"+e.BundleID, "System extension "+e.Name, hit,
			map[string]any{"category": e.Category, "team_id": e.Team, "bundle_id": e.BundleID, "version": e.Version, "state": e.State,
				"user_steps": []string{"If you don't recognise " + e.Name + ", remove it in System Settings → General → Login Items & Extensions, then delete the app it came with."}}))
	}
	return out
}

// --------------------------------------------------------- trusted roots

type trustedCert struct {
	Name     string
	Policies []string // policies it's trusted as a root for; "any" when unrestricted
}

// TLS reports whether the certificate is trusted to vouch for websites.
func (c trustedCert) TLS() bool {
	return slices.Contains(c.Policies, "SSL") || slices.Contains(c.Policies, "any")
}

// parseTrustSettings reads `security dump-trust-settings [-d]`. A
// certificate with no settings at all is trusted as a root for everything;
// a setting with no policy applies to every policy, and one with no result
// type means "trust as root".
func parseTrustSettings(out string) []trustedCert {
	var certs []trustedCert
	var cur *trustedCert
	policy, result, inSetting := "", "", false
	flush := func() {
		if cur != nil && inSetting && (result == "" || result == "kSecTrustSettingsResultTrustRoot" || result == "kSecTrustSettingsResultTrustAsRoot") {
			p := policy
			if p == "" {
				p = "any"
			}
			if !slices.Contains(cur.Policies, p) {
				cur.Policies = append(cur.Policies, p)
			}
		}
		policy, result, inSetting = "", "", false
	}
	for _, ln := range strings.Split(out, "\n") {
		t := strings.TrimSpace(ln)
		key, val, _ := strings.Cut(t, ":")
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch {
		case strings.HasPrefix(t, "Cert ") && strings.Contains(t, ":"):
			flush()
			certs = append(certs, trustedCert{Name: val})
			cur = &certs[len(certs)-1]
		case key == "Number of trust settings" && val == "0" && cur != nil:
			cur.Policies = append(cur.Policies, "any")
		case strings.HasPrefix(t, "Trust Setting "):
			flush()
			inSetting = true
		case key == "Policy OID":
			policy = val
		case key == "Result Type":
			result = val
		}
	}
	flush()
	return certs
}

// certHashes finds the SHA-256 fingerprints of the certificates with this
// exact name in the keychains this user searches.
func certHashes(name string) []string {
	r := sysutil.Run(10*time.Second, "/usr/bin/security", "find-certificate", "-a", "-Z", "-c", name)
	var out []string
	hash := ""
	for _, ln := range strings.Split(r.Stdout, "\n") {
		t := strings.TrimSpace(ln)
		if h, ok := strings.CutPrefix(t, "SHA-256 hash: "); ok {
			hash = h
		}
		if strings.HasPrefix(t, `"labl"<blob>="`) && strings.TrimSuffix(strings.TrimPrefix(t, `"labl"<blob>="`), `"`) == name && hash != "" {
			out = append(out, hash)
		}
	}
	return out
}

// trustedRootFindings reports root certificates someone added and trusted
// for websites: whoever holds the key can impersonate any HTTPS site to
// this Mac. Developer tools (OrbStack, mkcert, Charles, Proxyman) do this
// on purpose; so does adware that reads your traffic.
func trustedRootFindings() []model.Finding {
	var out []model.Finding
	for _, d := range []struct {
		args  []string
		where string
		score int
	}{
		{[]string{"dump-trust-settings"}, "your account", 45},
		{[]string{"dump-trust-settings", "-d"}, "every account on this Mac", 50},
	} {
		r := sysutil.Run(15*time.Second, "/usr/bin/security", d.args...)
		for _, c := range parseTrustSettings(r.Stdout) {
			if !c.TLS() {
				continue
			}
			hashes := certHashes(c.Name)
			id := c.Name
			if len(hashes) > 0 {
				id = hashes[0]
			}
			out = append(out, finding("trusted_root:"+id, "Trusted root certificate: "+c.Name,
				model.Hit{Rule: "rootkit.trusted_root", Score: d.score, Detail: "\"" + c.Name + "\" was added as a trusted root for " + d.where +
					", so whoever holds its key can impersonate any website to this Mac"},
				map[string]any{"certificate": c.Name, "sha256": hashes, "trusted_for": c.Policies, "scope": d.where, "user_steps": []string{
					"If you don't use a developer tool that made \"" + c.Name + "\" (such as OrbStack, mkcert, Charles or Proxyman), open Keychain Access, find it under Certificates and delete it."}}))
		}
	}
	return out
}
