//go:build windows

package presence

import (
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

const hello = `Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation` + "`" + `1' })[0]
$null = [Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType = WindowsRuntime]
function Await($op, $type) { $t = $asTask.MakeGenericMethod($type).Invoke($null, @($op)); $null = $t.Wait(-1); $t.Result }
if ($env:LLMAV_CHECK_ONLY) { [string](Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])); exit }
[string](Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync('llmantivirus: ' + $env:LLMAV_REASON)) ([Windows.Security.Credentials.UI.UserConsentVerificationResult]))`

func helloAvailable() bool {
	r := sysutil.PowerShell(30*time.Second, hello, "LLMAV_CHECK_ONLY=1")
	return strings.TrimSpace(r.Stdout) == "Available"
}

func confirm(reason string) error {
	if helloAvailable() {
		r := sysutil.PowerShell(Timeout+10*time.Second, hello, "LLMAV_REASON="+reason)
		if strings.TrimSpace(r.Stdout) == "Verified" {
			return nil
		}
		return ErrDenied
	}
	// No Windows Hello: a UAC prompt (shown on the secure desktop, where
	// other programs can't click) is the next best proof someone is there.
	if windows.GetCurrentProcessToken().IsElevated() {
		return ErrUnavailable // already elevated: UAC wouldn't ask
	}
	r := sysutil.PowerShell(Timeout+10*time.Second, `try { Start-Process -FilePath "$env:WINDIR\System32\cmd.exe" -ArgumentList '/c','exit','0' -Verb RunAs -WindowStyle Hidden -Wait; 'ok' } catch { 'denied' }`)
	if strings.TrimSpace(r.Stdout) == "ok" {
		return nil
	}
	return ErrDenied
}

func method() string {
	if helloAvailable() {
		return "Windows Hello"
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return "a Windows security (UAC) prompt"
	}
	return ""
}
