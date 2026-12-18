//go:build darwin

package rootkit

import (
	"reflect"
	"testing"
)

func TestParseSystemExtensions(t *testing.T) {
	out := "5 extension(s)\n" +
		"--- com.apple.system_extension.cmio (Go to 'System Settings > General > Login Items & Extensions > Camera Extensions' to modify these system extension(s))\n" +
		"enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" +
		"\t*\t2MMRE5MTB8\tcom.obsproject.obs-studio.mac-camera-extension (31.0.4/15937230878)\tOBS Virtual Camera\t[activated waiting for user]\n" +
		"--- com.apple.system_extension.network_extension (Go to 'System Settings > General > Login Items & Extensions > Network Extensions' to modify these system extension(s))\n" +
		"enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" +
		"\t\tW5364U7YZB\tio.tailscale.ipn.macsys.network-extension (1.106.4/101.106.4)\tTailscale Network Extension\t[terminated waiting to uninstall on reboot]\n" +
		"*\t*\tW5364U7YZB\tio.tailscale.ipn.macsys.network-extension (1.106.7/101.106.7)\tTailscale Network Extension\t[activated enabled]\n" +
		"--- com.apple.system_extension.endpoint_security\n" +
		"enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" +
		"*\t*\tVBG97UB4TA\tcom.example.watcher.esf (2.0/20)\tWatcher\t[activated enabled]\n"
	got := parseSystemExtensions(out)
	if len(got) != 4 {
		t.Fatalf("got %d extensions: %+v", len(got), got)
	}
	want := sysExt{Category: "network_extension", Team: "W5364U7YZB", BundleID: "io.tailscale.ipn.macsys.network-extension",
		Version: "1.106.7/101.106.7", Name: "Tailscale Network Extension", State: "activated enabled", Enabled: true, Active: true}
	if got[2] != want {
		t.Errorf("tailscale = %+v\nwant       %+v", got[2], want)
	}
	if got[0].Enabled || !got[0].Active || got[0].Category != "cmio" || got[1].Active {
		t.Errorf("flags wrong: %+v %+v", got[0], got[1])
	}
	if got[3].Category != "endpoint_security" || got[3].BundleID != "com.example.watcher.esf" {
		t.Errorf("endpoint security = %+v", got[3])
	}
}

func TestParseTrustSettings(t *testing.T) {
	out := `Number of trusted certs = 5
Cert 0: OrbStack Development Root CA
   Number of trust settings : 2
   Trust Setting 0:
      Policy OID            : SSL
      Result Type           : kSecTrustSettingsResultTrustRoot
   Trust Setting 1:
      Policy OID            : Apple X509 Basic
      Result Type           : kSecTrustSettingsResultTrustRoot
Cert 1: Everything CA
   Number of trust settings : 0
Cert 2: Distrusted Thing
   Number of trust settings : 1
   Trust Setting 0:
      Policy OID            : SSL
      Result Type           : kSecTrustSettingsResultDeny
Cert 3: Mail Only
   Number of trust settings : 1
   Trust Setting 0:
      Policy OID            : S/MIME
      Result Type           : kSecTrustSettingsResultTrustRoot
Cert 4: Default Result
   Number of trust settings : 1
   Trust Setting 0:
      Allowed Error         : CSSMERR_TP_CERT_EXPIRED
`
	got := parseTrustSettings(out)
	want := []trustedCert{
		{"OrbStack Development Root CA", []string{"SSL", "Apple X509 Basic"}},
		{"Everything CA", []string{"any"}},
		{"Distrusted Thing", nil},
		{"Mail Only", []string{"S/MIME"}},
		{"Default Result", []string{"any"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseTrustSettings =\n%+v\nwant\n%+v", got, want)
	}
	tls := map[string]bool{}
	for _, c := range got {
		tls[c.Name] = c.TLS()
	}
	if !tls["OrbStack Development Root CA"] || !tls["Everything CA"] || tls["Distrusted Thing"] || tls["Mail Only"] || !tls["Default Result"] {
		t.Errorf("TLS() = %v", tls)
	}
	if parseTrustSettings("SecTrustSettingsCopyCertificates: No Trust Settings were found.\n") != nil {
		t.Error("no settings should parse to nothing")
	}
}

func TestThirdPartyMechanisms(t *testing.T) {
	if pluginOf("HomeDirMechanism:login,privileged") != "HomeDirMechanism" || pluginOf("nonsense") != "" {
		t.Fatal("pluginOf")
	}
	mechs := map[string][]string{
		"system.login.console": {"builtin:prelogin", "loginwindow:login", "EvilAuth:capture,privileged", "HomeDirMechanism:status"},
		"authenticate":         {"builtin:authenticate", "EvilAuth:capture"},
		"system.login.done":    nil,
	}
	got := thirdPartyMechanisms(mechs)
	want := map[string][]string{"EvilAuth": {"authenticate", "system.login.console"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("thirdPartyMechanisms = %v, want %v (Apple's loginwindow and HomeDirMechanism ship in %s)", got, want, applePlugins)
	}
}
