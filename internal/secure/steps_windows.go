//go:build windows

package secure

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/CarterCole/llmantivirus/internal/authlog"
	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

// ---- registry values, saved and restored exactly ----

type regVal struct {
	root       registry.Key
	rootName   string
	path, name string
}

func hklm(path, name string) regVal { return regVal{registry.LOCAL_MACHINE, `HKLM`, path, name} }
func hkcu(path, name string) regVal { return regVal{registry.CURRENT_USER, `HKCU`, path, name} }

func (r regVal) id() string { return r.rootName + `\` + r.path + `\` + r.name }

var typeNames = map[uint32]string{registry.SZ: "REG_SZ", registry.EXPAND_SZ: "REG_EXPAND_SZ", registry.DWORD: "REG_DWORD",
	registry.QWORD: "REG_QWORD", registry.MULTI_SZ: "REG_MULTI_SZ", registry.BINARY: "REG_BINARY"}

func (r regVal) read() (Value, Value, error) {
	k, err := registry.OpenKey(r.root, r.path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return Value{}, Value{}, nil
	}
	if err != nil {
		return Value{}, Value{}, err
	}
	defer k.Close()
	key := Value{Exists: true, Type: "key"}
	buf := make([]byte, 64*1024)
	n, typ, err := k.GetValue(r.name, buf)
	if errors.Is(err, registry.ErrNotExist) {
		return key, Value{}, nil
	}
	if err != nil {
		return key, Value{}, err
	}
	name, ok := typeNames[typ]
	if !ok {
		return key, Value{}, fmt.Errorf("%s has registry type %d, which can't be restored exactly", r.id(), typ)
	}
	return key, Value{Exists: true, Type: name, Data: fmt.Sprintf("%x", buf[:n])}, nil
}

func (r regVal) dword() (uint32, bool) {
	k, err := registry.OpenKey(r.root, r.path, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(r.name)
	return uint32(v), err == nil
}

func (r regVal) setDword(v uint32) error {
	k, _, err := registry.CreateKey(r.root, r.path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(r.name, v)
}

// restore writes back the exact bytes and type, or deletes the value (and
// the key, if llmantivirus created it and it is now empty).
func (r regVal) restore(key, val Value) error {
	if !val.Exists {
		if k, err := registry.OpenKey(r.root, r.path, registry.SET_VALUE|registry.QUERY_VALUE); err == nil {
			err = k.DeleteValue(r.name)
			st, _ := k.Stat()
			k.Close()
			if err != nil && !errors.Is(err, registry.ErrNotExist) {
				return err
			}
			if !key.Exists && st != nil && st.ValueCount == 0 && st.SubKeyCount == 0 {
				_ = registry.DeleteKey(r.root, r.path)
			}
		}
		return nil
	}
	data, err := hex.DecodeString(val.Data)
	if err != nil {
		return err
	}
	typ := map[string]uint32{}
	for t, n := range typeNames {
		typ[n] = t
	}
	k, _, err := registry.CreateKey(r.root, r.path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return setRaw(k, r.name, typ[val.Type], data)
}

func regSave(vals ...regVal) func() (map[string]Value, error) {
	return func() (map[string]Value, error) {
		m := map[string]Value{}
		for _, r := range vals {
			key, v, err := r.read()
			if err != nil {
				return nil, err
			}
			m[r.id()] = v
			m[r.rootName+`\`+r.path+`\`] = key
		}
		return m, nil
	}
}

func regRestore(vals ...regVal) func(map[string]Value) error {
	return func(o map[string]Value) error {
		for _, r := range vals {
			v, ok := o[r.id()]
			if !ok {
				continue
			}
			if err := r.restore(o[r.rootName+`\`+r.path+`\`], v); err != nil {
				return fmt.Errorf("%s: %w", r.id(), err)
			}
		}
		return nil
	}
}

// regStep is a step that sets DWORDs.
func regStep(id, title, why string, admin, careful bool, want map[regVal]uint32, now func() string, wantDesc string) Step {
	var vals []regVal
	for r := range want {
		vals = append(vals, r)
	}
	return Step{ID: id, Title: title, Why: why, Admin: admin, CarefulDefault: careful,
		State: func() (bool, string, string) {
			for r, w := range want {
				if v, ok := r.dword(); !ok || v != w {
					return false, now(), wantDesc
				}
			}
			return true, wantDesc, wantDesc
		},
		Save: regSave(vals...),
		Apply: func() error {
			for r, w := range want {
				if err := r.setDword(w); err != nil {
					return fmt.Errorf("%s: %w", r.id(), err)
				}
			}
			return nil
		},
		Restore: regRestore(vals...)}
}

// ---- PowerShell-managed settings ----

func ps(script string, env ...string) (string, error) {
	r := sysutil.PowerShell(60*time.Second, script, env...)
	if !r.OK() {
		return "", fmt.Errorf("%s", sysutil.Trim(strings.TrimSpace(r.Stderr+" "+r.Stdout), 240))
	}
	return strings.TrimSpace(r.Stdout), nil
}

// psStep reads a setting as a string with get, and sets it with set
// ($env:V holds the value).
func psStep(id, title, why string, careful bool, get, set, want string, describe func(string) string, ok func(string) bool) Step {
	return Step{ID: id, Title: title, Why: why, Admin: true, CarefulDefault: careful,
		State: func() (bool, string, string) {
			v, err := ps(get)
			if err != nil {
				return true, "unknown (" + sysutil.Trim(err.Error(), 60) + ")", describe(want)
			}
			return ok(v), describe(v), describe(want)
		},
		Save: func() (map[string]Value, error) {
			v, err := ps(get)
			if err != nil {
				return nil, err
			}
			return map[string]Value{id: {Exists: true, Data: v}}, nil
		},
		Apply: func() error { _, err := ps(set, "V="+want); return err },
		Restore: func(o map[string]Value) error {
			_, err := ps(set, "V="+o[id].Data)
			return err
		}}
}

func onOff(v string) string {
	switch strings.ToLower(v) {
	case "true", "1":
		return "on"
	case "false", "0":
		return "off"
	}
	return v
}

func rdpLogins7d() (fails, accepts int) {
	evs, _ := authlog.Collect(time.Now().Add(-7 * 24 * time.Hour))
	for _, e := range evs {
		if e.Service != "rdp" {
			continue
		}
		if e.Kind == "fail" {
			fails++
		} else {
			accepts++
		}
	}
	return
}

// Steps is the Windows lockdown.
func Steps() []Step {
	const ts = `SYSTEM\CurrentControlSet\Control\Terminal Server`
	adv := hkcu(`Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced`, "HideFileExt")
	return []Step{
		psStep("defender_realtime", "Microsoft Defender real-time protection: on",
			"Real-time protection scans files as they are downloaded and opened. Malware often switches it off first; with it off, nothing stops known malware from running.", false,
			`(Get-MpPreference).DisableRealtimeMonitoring`, `Set-MpPreference -DisableRealtimeMonitoring ([bool]::Parse($env:V))`, "False",
			func(v string) string { return map[string]string{"True": "off", "False": "on"}[v] }, func(v string) bool { return v == "False" }),
		psStep("defender_pua", "Block potentially unwanted apps",
			"Defender can block bundled adware, browser hijackers and fake \"optimizer\" tools that ride along with free downloads.", false,
			`[string](Get-MpPreference).PUAProtection`, `Set-MpPreference -PUAProtection ([int]$env:V)`, "1",
			func(v string) string { return map[string]string{"0": "off", "1": "on", "2": "audit only"}[v] }, func(v string) bool { return v == "1" }),
		psStep("defender_cloud", "Defender cloud protection",
			"Cloud protection lets Defender check brand-new files against Microsoft's latest threat data within seconds, instead of waiting for the next signature update.", false,
			`[string](Get-MpPreference).MAPSReporting`, `Set-MpPreference -MAPSReporting ([int]$env:V)`, "2",
			func(v string) string { return map[string]string{"0": "off", "1": "basic", "2": "advanced"}[v] }, func(v string) bool { return v != "0" }),
		psStep("firewall", "Windows Firewall on for every network type",
			"The firewall stops programs from accepting connections from the network unless you allowed them: the door remote-access trojans and worms use. Apps you've already allowed keep working.", false,
			`(Get-NetFirewallProfile | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ','`,
			`foreach ($p in $env:V -split ',') { $n, $e = $p -split '='; Set-NetFirewallProfile -Profile $n -Enabled $e }`,
			"Domain=True,Private=True,Public=True",
			func(v string) string {
				return strings.NewReplacer("=True", " on", "=False", " off", ",", ", ").Replace(v)
			},
			func(v string) bool { return !strings.Contains(v, "False") }),
		psStep("smb1", "SMBv1 file sharing protocol: off",
			"SMBv1 is the 1980s file-sharing protocol that WannaCry and NotPetya spread through. Nothing modern needs it; very old NAS boxes and printers are the only exception.", true,
			`[string](Get-SmbServerConfiguration).EnableSMB1Protocol`, `Set-SmbServerConfiguration -EnableSMB1Protocol ([bool]::Parse($env:V)) -Force`, "False",
			onOff, func(v string) bool { return v == "False" }),
		func() Step {
			s := regStep("rdp", "Remote Desktop: off unless you use it",
				"Remote Desktop lets anyone on the network (or internet, if a port is forwarded) try to log in. Password-guessing bots hammer it constantly, and it's the most common way ransomware gangs get in.",
				true, true, map[regVal]uint32{hklm(ts, "fDenyTSConnections"): 1},
				func() string { return "on" }, "off")
			s.Warn = func() string {
				f, a := rdpLogins7d()
				w := fmt.Sprintf("In the last 7 days there were %d successful and %d failed Remote Desktop logins.", a, f)
				if a > 0 {
					w += " Someone does use it: say no if that's you."
				}
				if os.Getenv("SESSIONNAME") != "" && strings.HasPrefix(strings.ToUpper(os.Getenv("SESSIONNAME")), "RDP") {
					w += " You are connected over Remote Desktop right now: this session stays, but you can't reconnect."
				}
				return w
			}
			return s
		}(),
		regStep("rdp_nla", "Remote Desktop: require sign-in before connecting (NLA)",
			"Network Level Authentication makes people sign in before Windows shows them a remote session, which blocks a whole class of Remote Desktop exploits (like BlueKeep).",
			true, false, map[regVal]uint32{hklm(ts+`\WinStations\RDP-Tcp`, "UserAuthentication"): 1},
			func() string { return "off" }, "on"),
		regStep("file_extensions", "Always show file extensions in Explorer",
			"Malware hides behind names like invoice.pdf.exe: with extensions hidden you only see \"invoice.pdf\". Showing them makes disguised programs obvious.",
			false, false, map[regVal]uint32{adv: 0},
			func() string { return "hidden" }, "shown"),
		regStep("uac", "User Account Control: ask before admin changes",
			"UAC makes programs ask before they get administrator rights. With it off, any program you run (including malware) silently gets full control.",
			true, false, map[regVal]uint32{hklm(`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "EnableLUA"): 1},
			func() string { return "off" }, "on"),
		regStep("autorun", "AutoRun off for all drives",
			"AutoRun can start a program as soon as a USB stick or disc is inserted: the classic way USB worms spread.",
			true, false, map[regVal]uint32{hklm(`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoDriveTypeAutoRun"): 255},
			func() string { return "allowed on some drives" }, "off everywhere"),
		regStep("wdigest", "Don't keep sign-in passwords in memory (WDigest)",
			"With WDigest on, Windows keeps your password in memory in readable form, where tools like Mimikatz pull it out. Modern Windows has it off; malware turns it back on.",
			true, false, map[regVal]uint32{hklm(`SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential"): 0},
			func() string { return "on" }, "off"),
		func() Step {
			s := regStep("lsa_protection", "Protect the sign-in process (LSA protection)",
				"LSA protection stops other programs from reading the memory of the Windows sign-in process, where password hashes live. Takes effect after a restart.",
				true, true, map[regVal]uint32{hklm(`SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL"): 1},
				func() string { return "off" }, "on (after restart)")
			s.Warn = func() string {
				return "Some old smart-card, VPN or password-sync software loads into the sign-in process and stops working with this on."
			}
			return s
		}(),
		psStep("remote_registry", "Remote Registry service: disabled",
			"Remote Registry lets other computers on the network read and change this PC's settings. Home PCs don't need it, and attackers use it to move between machines.", false,
			`[string](Get-Service RemoteRegistry).StartType`, `Set-Service RemoteRegistry -StartupType $env:V; if ($env:V -eq 'Disabled') { Stop-Service RemoteRegistry -Force -ErrorAction SilentlyContinue }`, "Disabled",
			func(v string) string { return strings.ToLower(v) }, func(v string) bool { return v == "Disabled" }),
		psStep("guest", "Guest account: off",
			"The Guest account lets people use this PC (and its shared folders) without a password.", false,
			`[string](Get-LocalUser -SID ((Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True AND SID LIKE '%-501'").SID)).Enabled`,
			`$u = Get-LocalUser -SID ((Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True AND SID LIKE '%-501'").SID); if ([bool]::Parse($env:V)) { Enable-LocalUser $u } else { Disable-LocalUser $u }`, "False",
			onOff, func(v string) bool { return v == "False" }),
		{ID: "bitlocker", Title: "BitLocker drive encryption",
			Why:    "Without drive encryption, anyone who takes this PC (or its drive) can read every file without your password.",
			Advice: "Turn it on in Settings → Privacy & security → Device encryption (or Control Panel → BitLocker), and save the recovery key somewhere safe.",
			State: func() (bool, string, string) {
				v, err := ps(`[string](Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus`)
				if err != nil {
					return true, "unknown", "on"
				}
				return v == "On", strings.ToLower(v), "on"
			}},
		{ID: "tamper", Title: "Defender Tamper Protection",
			Why:    "Tamper Protection stops malware (even with administrator rights) from switching Defender off. Windows only lets you change it yourself.",
			Advice: "Open Windows Security → Virus & threat protection → Manage settings → Tamper Protection: On.",
			State: func() (bool, string, string) {
				v, err := ps(`[string](Get-MpComputerStatus).IsTamperProtected`)
				if err != nil {
					return true, "unknown", "on"
				}
				return v == "True", onOff(v), "on"
			}},
	}
}
