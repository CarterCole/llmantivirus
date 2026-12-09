package rules

import (
	"runtime"
	"testing"

	"github.com/CarterCole/llmantivirus/internal/fileinfo"
)

func TestVendorClaims(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("macOS naming")
	}
	cases := []struct {
		name, exe, label, want string
	}{
		{"Google Chrome Helper (Renderer)", "/Applications/Google Chrome.app/Contents/Frameworks/x/Google Chrome Helper", "", "Google"},
		{"Slack Helper", "/Applications/Slack.app/Contents/Frameworks/Slack Helper.app/Contents/MacOS/Slack Helper", "", "Slack"},
		{"updater", "/Users/x/Library/Application Support/Google Chrome.app/Contents/MacOS/updater", "", "Google"},
		{"helper", "/Users/x/.cache/helper", "com.google.keystone.agent", "Google"},
		{"Slacker", "/usr/local/bin/Slacker", "", ""},
		{"claude", "/Users/x/.local/bin/claude", "", ""},
		{"YouTube", "/Users/x/Applications/Chrome Apps.localized/YouTube.app/Contents/MacOS/app_mode_loader", "", ""},
	}
	for _, c := range cases {
		v, _ := ClaimedVendor(c.name, c.exe, c.label)
		got := ""
		if v != nil {
			got = v.Name
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.exe, got, c.want)
		}
	}
	g, _ := ClaimedVendor("Google Chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "")
	ok := &fileinfo.Signature{Status: "developer", Valid: true, TeamID: "EQHXZ8M8AV"}
	if h := VendorHits("proc", g, "Google Chrome", ok); h != nil {
		t.Errorf("real Chrome flagged: %+v", h)
	}
	for _, bad := range []*fileinfo.Signature{
		{Status: "unsigned"}, {Status: "adhoc", Valid: true},
		{Status: "developer", Valid: true, TeamID: "ABCDE12345", Signer: "Developer ID Application: Totally Google (ABCDE12345)"},
		{Status: "developer", Valid: false, TeamID: "EQHXZ8M8AV"},
	} {
		if h := VendorHits("proc", g, "Google Chrome", bad); len(h) != 1 || h[0].Score < 50 {
			t.Errorf("fake Chrome %+v not flagged: %+v", bad, h)
		}
	}
	if runtime.GOOS == "darwin" {
		if h := AppleClaimHits("Finder", "/Applications/Finder", &fileinfo.Signature{Status: "adhoc", Valid: true}); len(h) != 1 {
			t.Error("fake Finder not flagged")
		}
		if h := AppleClaimHits("com.apple.dt.Thing", "/Applications/Xcode.app/x", &fileinfo.Signature{Status: "store", Valid: true, TeamID: AppleTeamID}); h != nil {
			t.Error("Xcode's own helper flagged")
		}
	}
}
