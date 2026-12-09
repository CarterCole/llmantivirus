//go:build windows

package fileinfo

import (
	"encoding/json"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

func hiddenAttr(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	a, err := windows.GetFileAttributes(p)
	return err == nil && a&windows.FILE_ATTRIBUTE_HIDDEN != 0
}

func bundleMainExecutable(string) string { return "" }
func plistText(string) string            { return "" }
func gatekeeper(string) string           { return "" }

// codeSignature asks PowerShell for the Authenticode status; the path goes
// through an environment variable, never into the script text.
func codeSignature(path string) *Signature {
	script := `$s = Get-AuthenticodeSignature -LiteralPath $env:LLMAV_PATH; ` +
		`[pscustomobject]@{Status=[string]$s.Status; Subject=[string]$s.SignerCertificate.Subject; ` +
		`Issuer=[string]$s.SignerCertificate.Issuer; IsOS=[bool]$s.IsOSBinary} | ConvertTo-Json -Compress`
	r := sysutil.RunEnv(20*time.Second, []string{"LLMAV_PATH=" + path}, nil,
		"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	var out struct {
		Status, Subject, Issuer string
		IsOS                    bool
	}
	if !r.OK() || json.Unmarshal([]byte(strings.TrimSpace(r.Stdout)), &out) != nil {
		return &Signature{Status: "unknown", Error: sysutil.Trim(r.Stderr, 160)}
	}
	s := &Signature{Signer: out.Subject}
	switch out.Status {
	case "NotSigned":
		s.Status = "unsigned"
		return s
	case "Valid":
		s.Valid = true
	default:
		s.Error = out.Status
	}
	switch {
	case out.IsOS || strings.Contains(out.Subject, "O=Microsoft Corporation"):
		s.Status = "platform" // Microsoft-signed
	case strings.Contains(out.Issuer, "Microsoft Marketplace") || strings.Contains(out.Subject, "Microsoft Store"):
		s.Status = "store"
	default:
		s.Status = "developer"
	}
	return s
}

// downloadOrigin reads the Mark-of-the-Web stream.
func downloadOrigin(path string) string {
	b, err := os.ReadFile(path + ":Zone.Identifier")
	if err != nil {
		return ""
	}
	zone, host := "", ""
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "ZoneId=") {
			zone = strings.TrimPrefix(ln, "ZoneId=")
		}
		if strings.HasPrefix(ln, "HostUrl=") {
			host = strings.TrimPrefix(ln, "HostUrl=")
		}
	}
	if zone == "3" || zone == "4" {
		if host != "" {
			return "downloaded from " + host
		}
		return "downloaded from the internet"
	}
	return ""
}

func verifyRunning(int32) bool { return false }
