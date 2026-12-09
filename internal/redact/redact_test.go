package redact

import (
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	r := New()
	in := "key sk-ant-api03-abcdefghijklmnop aws AKIAABCDEFGHIJKLMNOP token=hunter2hunter2 " +
		"url https://bob:s3cret@example.com/x gh ghp_abcdefghijklmnopqrstuvwxyz0123456789 Bearer abcdefghijklmnopqrstuvwxyz"
	out := r.Text(in)
	for _, secret := range []string{"abcdefghijklmnop", "AKIAABCDEFGHIJKLMNOP", "hunter2", "s3cret", "ghp_", "Bearer abcdefghij"} {
		if strings.Contains(out, secret) {
			t.Errorf("%q survived redaction: %s", secret, out)
		}
	}
	if !strings.Contains(out, "example.com") {
		t.Errorf("non-secret text should survive: %s", out)
	}
	v := r.Value(map[string]any{"cmd": []any{"curl", "-H", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz"}})
	if strings.Contains(strings.Join(func() []string {
		var s []string
		for _, x := range v.(map[string]any)["cmd"].([]any) {
			s = append(s, x.(string))
		}
		return s
	}(), " "), "abcdefghijklmnopqrst") {
		t.Error("nested values should be redacted")
	}
}
