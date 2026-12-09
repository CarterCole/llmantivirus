//go:build darwin

package fileinfo

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

func hiddenAttr(path string) bool { return false }

func bundleMainExecutable(bundle string) string {
	plist := filepath.Join(bundle, "Contents", "Info.plist")
	r := sysutil.Run(5*time.Second, "/usr/bin/plutil", "-extract", "CFBundleExecutable", "raw", "-o", "-", plist)
	name := strings.TrimSpace(r.Stdout)
	if !r.OK() || name == "" || strings.Contains(name, "/") {
		return ""
	}
	exe := filepath.Join(bundle, "Contents", "MacOS", name)
	if _, err := os.Stat(exe); err != nil {
		return ""
	}
	return exe
}

func plistText(path string) string {
	r := sysutil.Run(5*time.Second, "/usr/bin/plutil", "-convert", "xml1", "-o", "-", path)
	if r.OK() {
		return r.Stdout
	}
	return ""
}

func codeSignature(path string) *Signature {
	r := sysutil.Run(15*time.Second, "/usr/bin/codesign", "-dvvv", path)
	out := r.Stderr + r.Stdout
	s := &Signature{Status: "other"}
	if strings.Contains(out, "code object is not signed") {
		return &Signature{Status: "unsigned"}
	}
	for _, ln := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(ln, "Authority="):
			s.Authorities = append(s.Authorities, strings.TrimPrefix(ln, "Authority="))
		case strings.HasPrefix(ln, "TeamIdentifier="):
			if t := strings.TrimPrefix(ln, "TeamIdentifier="); t != "not set" {
				s.TeamID = t
			}
		case strings.HasPrefix(ln, "Signature=adhoc"):
			s.Status = "adhoc"
		}
	}
	if s.Status != "adhoc" && len(s.Authorities) > 0 {
		first := s.Authorities[0]
		s.Signer = first
		hasAppleRoot := false
		for _, a := range s.Authorities {
			if a == "Apple Root CA" {
				hasAppleRoot = true
			}
		}
		switch {
		case strings.HasSuffix(first, "Software Signing") && hasAppleRoot:
			s.Status = "platform"
		case strings.HasPrefix(first, "Apple Mac OS Application Signing") || strings.HasPrefix(first, "Apple iPhone OS Application Signing"):
			s.Status = "store"
		case strings.HasPrefix(first, "Developer ID Application:") || strings.HasPrefix(first, "Developer ID Installer:"):
			s.Status = "developer"
		}
	} else if s.Status != "adhoc" && !r.OK() {
		s.Status = "unknown"
		s.Error = sysutil.Trim(out, 160)
		return s
	}
	if s.Status == "adhoc" {
		s.Valid = true
		return s
	}
	// Plain --verify checks the code and sealed resources. --strict also
	// rejects packaging details (extended attributes such as the
	// com.apple.provenance tag macOS adds itself, or symlinks leaving the
	// bundle) that don't mean the code was changed.
	v := sysutil.Run(30*time.Second, "/usr/bin/codesign", "--verify", path)
	s.Valid = v.OK()
	if !s.Valid {
		s.Error = sysutil.Trim(v.Stderr, 160)
	}
	return s
}

func downloadOrigin(path string) string {
	r := sysutil.Run(3*time.Second, "/usr/bin/xattr", "-p", "com.apple.quarantine", path)
	if !r.OK() {
		return ""
	}
	parts := strings.Split(strings.TrimSpace(r.Stdout), ";")
	if len(parts) >= 3 && parts[2] != "" {
		return "downloaded by " + parts[2]
	}
	return "downloaded (quarantine flag set)"
}

func gatekeeper(path string) string {
	r := sysutil.Run(20*time.Second, "/usr/sbin/spctl", "--assess", "--type", "execute", "-vv", path)
	out := strings.TrimSpace(r.Stderr + r.Stdout)
	if r.OK() {
		return "accepted"
	}
	if strings.Contains(out, "rejected") {
		return "rejected: " + sysutil.Trim(out, 100)
	}
	return ""
}

// verifyRunning asks the kernel whether a running process's code still
// matches its signature.
func verifyRunning(pid int32) bool {
	return sysutil.Run(15*time.Second, "/usr/bin/codesign", "--verify", strconv.Itoa(int(pid))).OK()
}
