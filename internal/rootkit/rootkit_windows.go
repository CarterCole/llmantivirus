//go:build windows

package rootkit

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

const (
	toolName = "tasklist"
	altName  = ""
)

// altPIDs: Windows has no second process-list interface checked here.
func altPIDs() map[int]bool { return nil }

func toolPIDs() map[int]bool {
	r := sysutil.Run(20*time.Second, "tasklist.exe", "/fo", "csv", "/nh")
	if !r.OK() {
		return nil
	}
	recs, err := csv.NewReader(strings.NewReader(r.Stdout)).ReadAll()
	if err != nil {
		return nil
	}
	m := map[int]bool{}
	for _, rec := range recs {
		if len(rec) > 1 {
			if n, err := strconv.Atoi(rec[1]); err == nil {
				m[n] = true
			}
		}
	}
	return m
}

// Windows PIDs are multiples of 4.
func pidRange(seen map[int]bool) (int, int) {
	hi := 131072
	for p := range seen {
		if 2*p > hi {
			hi = 2 * p
		}
	}
	return min(hi, 4<<20), 4
}

func ignorePID(pid int) bool { return pid <= 4 || pid == os.Getpid() }

func platformChecks() []model.Finding {
	var out []model.Finding
	out = append(out, bootConfigFindings()...)
	out = append(out, defenderFindings()...)
	out = append(out, hiddenServiceFindings()...)
	return out
}

func bootConfigFindings() []model.Finding {
	if !config.IsAdmin() {
		return nil
	}
	r := sysutil.Run(15*time.Second, "bcdedit.exe", "/enum", "{current}")
	if !r.OK() {
		return nil
	}
	var out []model.Finding
	for _, ln := range strings.Split(r.Stdout, "\n") {
		f := strings.Fields(strings.ToLower(ln))
		if len(f) != 2 || f[1] != "yes" {
			continue
		}
		switch f[0] {
		case "testsigning", "nointegritychecks":
			out = append(out, finding("bcd:"+f[0], "Driver signature checks are off",
				model.Hit{Rule: "rootkit.driver_signing_off", Score: 50, Detail: "boot option " + f[0] + " is on, so unsigned kernel drivers (rootkits) can load"},
				map[string]any{"user_steps": []string{"From an elevated prompt run: bcdedit /set " + f[0] + " off, then restart"}}))
		case "debug":
			out = append(out, finding("bcd:debug", "Kernel debugging is on",
				model.Hit{Rule: "rootkit.kernel_debug", Score: 25, Detail: "kernel debugging is enabled in the boot configuration"},
				map[string]any{"user_steps": []string{"If you aren't debugging drivers, run: bcdedit /debug off, then restart"}}))
		}
	}
	return out
}

type mpStatus struct {
	AntivirusEnabled          bool `json:"AntivirusEnabled"`
	RealTimeProtectionEnabled bool `json:"RealTimeProtectionEnabled"`
	IsTamperProtected         bool `json:"IsTamperProtected"`
	Other                     []string
}

func defenderFindings() []model.Finding {
	var out []model.Finding
	others := sysutil.PowerShell(20*time.Second, `@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue |
  Where-Object { $_.displayName -notmatch 'Defender' } | ForEach-Object displayName) -join "|"`)
	otherAV := strings.TrimSpace(others.Stdout)
	r := sysutil.PowerShell(20*time.Second, `Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected | ConvertTo-Json -Compress`)
	var st mpStatus
	if r.OK() && json.Unmarshal([]byte(strings.TrimSpace(r.Stdout)), &st) == nil && otherAV == "" {
		if !st.AntivirusEnabled || !st.RealTimeProtectionEnabled {
			out = append(out, finding("defender_off", "Microsoft Defender is switched off",
				model.Hit{Rule: "rootkit.defender_disabled", Score: 45, Detail: "Defender real-time protection is off and no other antivirus is registered"},
				map[string]any{"user_steps": []string{"Open Windows Security → Virus & threat protection → turn Real-time protection back on"}}))
		}
	}
	base := `SOFTWARE\Policies\Microsoft\Windows Defender`
	for _, kv := range []struct{ sub, name string }{{"", "DisableAntiSpyware"}, {"", "DisableAntiVirus"},
		{`\Real-Time Protection`, "DisableRealtimeMonitoring"}, {`\Real-Time Protection`, "DisableBehaviorMonitoring"},
		{`\Real-Time Protection`, "DisableOnAccessProtection"}, {`\Spynet`, "SpynetReporting"}} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, base+kv.sub, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		v, _, err := k.GetIntegerValue(kv.name)
		k.Close()
		bad := (kv.name == "SpynetReporting" && err == nil && v == 0) || (kv.name != "SpynetReporting" && err == nil && v == 1)
		if !bad {
			continue
		}
		sc := 50
		if otherAV != "" {
			sc = 10
		}
		loc := `HKLM\` + base + kv.sub
		out = append(out, finding("defender_policy:"+kv.name, "Defender turned off by policy",
			model.Hit{Rule: "rootkit.defender_policy", Score: sc, Detail: "a group-policy value " + kv.name + " switches part of Microsoft Defender off"},
			map[string]any{"key": loc, "other_antivirus": otherAV},
			model.Artifact{Kind: model.KindPersistence, Mechanism: "defender_policy", Location: loc, Label: kv.name,
				Extra: map[string]any{"name": kv.name, "scope": "system"}}))
	}
	return out
}

func hiddenServiceFindings() []model.Finding {
	r := sysutil.PowerShell(30*time.Second, `(Get-Service -ErrorAction SilentlyContinue | ForEach-Object Name) -join "|"`)
	if !r.OK() {
		return nil
	}
	visible := map[string]bool{}
	for _, n := range strings.Split(strings.TrimSpace(r.Stdout), "|") {
		visible[strings.ToLower(n)] = true
	}
	if len(visible) < 20 {
		return nil
	}
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer root.Close()
	names, _ := root.ReadSubKeyNames(0)
	var out []model.Finding
	for _, n := range names {
		if visible[strings.ToLower(n)] {
			continue
		}
		k, err := registry.OpenKey(root, n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		typ, _, terr := k.GetIntegerValue("Type")
		img, _, ierr := k.GetStringValue("ImagePath")
		start, _, _ := k.GetIntegerValue("Start")
		k.Close()
		if terr != nil || ierr != nil || img == "" || typ&0x30 == 0 || typ&0xC0 != 0 || start > 3 {
			continue // not a Win32 service, a per-user service template, or disabled
		}
		if _, err := strconv.Atoi(n); err == nil {
			continue
		}
		loc := `HKLM\SYSTEM\CurrentControlSet\Services\` + n
		out = append(out, finding("hidden_service:"+n, "Hidden service "+n,
			model.Hit{Rule: "rootkit.hidden_service", Score: 55, Detail: "service " + n + " (" + img + ") is registered but hidden from the service list, a known way to conceal malware"},
			map[string]any{"image": img},
			model.Artifact{Kind: model.KindPersistence, Mechanism: "service", Location: loc, Label: n,
				Extra: map[string]any{"name": n, "scope": "system"}}))
	}
	return out
}
