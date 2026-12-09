//go:build windows

package authlog

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// Collect reads the OpenSSH server's event log and, with administrator
// rights, Remote Desktop / network logons from the Security log
// (4625 failed, 4624 successful Remote Desktop).
func Collect(since time.Time) ([]Event, error) {
	r := sysutil.PowerShell(90*time.Second, `$s = [DateTime]::Parse($env:LLMAV_SINCE).ToLocalTime()
$out = @()
Get-WinEvent -FilterHashtable @{LogName='OpenSSH/Operational'; StartTime=$s} -ErrorAction SilentlyContinue | ForEach-Object {
  $out += [pscustomobject]@{t=$_.TimeCreated.ToUniversalTime().ToString('o'); m=$_.Message; k='ssh'} }
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4624; StartTime=$s} -ErrorAction SilentlyContinue | ForEach-Object {
  $p = $_.Properties
  if ($_.Id -eq 4625) { $out += [pscustomobject]@{t=$_.TimeCreated.ToUniversalTime().ToString('o'); k='fail'; u=[string]$p[5].Value; ip=[string]$p[19].Value; lt=[int]$p[10].Value} }
  elseif ([int]$p[8].Value -eq 10) { $out += [pscustomobject]@{t=$_.TimeCreated.ToUniversalTime().ToString('o'); k='accept'; u=[string]$p[5].Value; ip=[string]$p[18].Value; lt=10} }
}
ConvertTo-Json -InputObject @($out) -Compress`, "LLMAV_SINCE="+since.UTC().Format(time.RFC3339))
	var rows []struct {
		T  string `json:"t"`
		M  string `json:"m"`
		K  string `json:"k"`
		U  string `json:"u"`
		IP string `json:"ip"`
		LT int    `json:"lt"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(r.Stdout)), &rows); err != nil {
		return nil, nil
	}
	var out []Event
	for _, row := range rows {
		t, err := time.Parse(time.RFC3339Nano, row.T)
		if err != nil {
			t = time.Now()
		}
		switch row.K {
		case "ssh":
			if ev, ok := Parse(row.M, t); ok {
				out = append(out, ev)
			}
		case "fail", "accept":
			if row.IP == "" || row.IP == "-" || row.IP == "::1" || row.IP == "127.0.0.1" {
				continue
			}
			svc := "rdp"
			if row.LT == 3 {
				svc = "network"
			}
			out = append(out, Event{Time: t, Kind: row.K, User: row.U, IP: row.IP, Method: svc, Service: svc,
				Raw: "Windows logon " + row.K + " for " + row.U + " from " + row.IP})
		}
	}
	return out, nil
}

// Enabled is always true here: reading the login logs is cheap.
func Enabled() bool { return true }
