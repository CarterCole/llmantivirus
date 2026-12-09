//go:build darwin

package selfid

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// parse reads `codesign -dvvv` output.
func parse(out string, id *Identity) {
	id.Signed = "unknown"
	if strings.Contains(out, "code object is not signed") {
		id.Signed = "unsigned"
		return
	}
	for _, ln := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(ln), "=")
		if !ok {
			continue
		}
		switch k {
		case "CDHash":
			id.CDHash = v
		case "Identifier":
			id.Ident = v
		case "TeamIdentifier":
			if v != "not set" {
				id.TeamID = v
			}
		case "Signature":
			if v == "adhoc" {
				id.Signed = "adhoc"
			}
		case "Authority":
			if strings.HasPrefix(v, "Developer ID Application:") {
				id.Signed = "developer"
			} else if id.Signed == "unknown" {
				id.Signed = "other"
			}
		}
	}
}

// Of reads a running process's identity. The CDHash comes from the
// kernel's view of the running code, so replacing the file on disk after
// launch doesn't change it.
func Of(pid int32) (Identity, error) {
	id := Identity{PID: pid}
	if p, err := process.NewProcess(pid); err == nil {
		id.Exe, _ = p.Exe()
	}
	r := sysutil.Run(10*time.Second, "/usr/bin/codesign", "-dvvv", strconv.Itoa(int(pid)))
	parse(r.Stderr+r.Stdout, &id)
	if id.Signed == "developer" && !sysutil.Run(15*time.Second, "/usr/bin/codesign", "--verify", strconv.Itoa(int(pid))).OK() {
		id.Signed = "invalid"
	}
	if id.Exe != "" {
		id.SHA256, _ = FileHash(id.Exe)
	}
	if id.CDHash == "" && id.SHA256 == "" {
		return id, fmt.Errorf("codesign: %s", sysutil.Trim(strings.TrimSpace(r.Stderr), 120))
	}
	return id, nil
}

func ofFile(path string) (Identity, error) {
	id := Identity{Exe: path}
	r := sysutil.Run(10*time.Second, "/usr/bin/codesign", "-dvvv", path)
	parse(r.Stderr+r.Stdout, &id)
	if id.Signed == "developer" && !sysutil.Run(15*time.Second, "/usr/bin/codesign", "--verify", path).OK() {
		id.Signed = "invalid"
	}
	id.SHA256, _ = FileHash(path)
	return id, nil
}

func signer(string) string { return "" }
