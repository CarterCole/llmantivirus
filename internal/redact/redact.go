// Package redact strips secrets and personal identifiers from evidence before
// it leaves the machine.
package redact

import (
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
)

type pattern struct {
	re   *regexp.Regexp
	repl string
}

var base = []pattern{
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)`), "[REDACTED PRIVATE KEY]"},
	{regexp.MustCompile(`sk-ant-[A-Za-z0-9_\-]{10,}`), "[REDACTED ANTHROPIC KEY]"},
	{regexp.MustCompile(`\bsk-(proj-)?[A-Za-z0-9_\-]{20,}`), "[REDACTED API KEY]"},
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), "[REDACTED AWS KEY]"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}`), "[REDACTED GITHUB TOKEN]"},
	{regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}`), "[REDACTED SLACK TOKEN]"},
	{regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), "[REDACTED GOOGLE KEY]"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`), "[REDACTED JWT]"},
	{regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._\-]{16,}`), "$1 [REDACTED TOKEN]"},
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://)[^\s:/@]+:[^\s@/]+@`), "$1[REDACTED]@"},
	{regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)(["']?\s*[:=]\s*["']?)[^\s"',;]{4,}`), "$1$2[REDACTED]"},
}

// Redactor applies the patterns plus this user's home folder and name.
type Redactor struct {
	pats []pattern
}

// New builds a redactor for the current user.
func New() *Redactor {
	r := &Redactor{pats: append([]pattern(nil), base...)}
	if home, err := os.UserHomeDir(); err == nil && len(home) > 3 {
		r.pats = append(r.pats, pattern{regexp.MustCompile(`(?i)` + regexp.QuoteMeta(home) + `\b`), "~"})
		if fs := filepath.ToSlash(home); fs != home {
			r.pats = append(r.pats, pattern{regexp.MustCompile(`(?i)` + regexp.QuoteMeta(fs) + `\b`), "~"})
		}
	}
	if u, err := user.Current(); err == nil {
		name := u.Username
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		if len(name) >= 3 {
			r.pats = append(r.pats, pattern{regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(name) + `\b`), "<user>"})
		}
	}
	return r
}

// Text redacts a string.
func (r *Redactor) Text(s string) string {
	for _, p := range r.pats {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

// Value redacts every string inside nested maps and slices.
func (r *Redactor) Value(v any) any {
	switch t := v.(type) {
	case string:
		return r.Text(t)
	case []string:
		out := make([]string, len(t))
		for i, s := range t {
			out[i] = r.Text(s)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = r.Value(x)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[r.Text(k)] = r.Value(x)
		}
		return out
	default:
		return v
	}
}
