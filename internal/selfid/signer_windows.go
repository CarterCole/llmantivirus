//go:build windows

package selfid

import (
	"strings"
	"sync"
	"time"

	"github.com/CarterCole/llmantivirus/internal/sysutil"
)

var (
	signerMu    sync.Mutex
	signerCache = map[string]string{}
)

// signer is the publisher of a valid Authenticode signature (subject and
// issuing CA), so that a signed upgrade still matches even though services
// like Azure Trusted Signing use a fresh certificate every few days.
func signer(path string) string {
	if path == "" {
		return ""
	}
	signerMu.Lock()
	defer signerMu.Unlock()
	if v, ok := signerCache[path]; ok {
		return v
	}
	r := sysutil.PowerShell(20*time.Second, `$s = Get-AuthenticodeSignature -LiteralPath $env:P; if ($s.Status -eq 'Valid') { $s.SignerCertificate.Subject + ' | ' + $s.SignerCertificate.Issuer }`, "P="+path)
	v := strings.TrimSpace(r.Stdout)
	signerCache[path] = v
	return v
}
