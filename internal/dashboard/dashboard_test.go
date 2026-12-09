package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/CarterCole/llmantivirus/internal/presence"
	"github.com/CarterCole/llmantivirus/internal/testutil"
)

func TestDashboardAuth(t *testing.T) {
	a := testutil.App(t, nil, nil)
	d := New(a, 8765)
	host := "127.0.0.1:8765"
	do := func(method, path, h, token, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.Host = h
		if token != "" {
			r.Header.Set("X-LLMAV-Token", token)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		d.handle(w, r)
		return w
	}
	if do("GET", "/", host, "", "").Code != 403 || do("GET", "/?k=guess", host, "", "").Code != 403 {
		t.Error("page served without llmantivirus's page key: any local program could read its token")
	}
	u := d.URL()
	if !strings.Contains(u, "?k=") {
		t.Fatalf("URL without a page key: %s", u)
	}
	page := do("GET", strings.TrimPrefix(u, "http://"+host), host, "", "")
	if page.Code != 200 || !strings.Contains(page.Body.String(), d.Token) {
		t.Fatalf("page: %d", page.Code)
	}
	if page.Header().Get("Content-Security-Policy") == "" || page.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("security headers missing")
	}
	if do("GET", "/", "evil.example.com", "", "").Code != 403 {
		t.Error("DNS-rebinding host accepted")
	}
	if do("GET", "/api/state", host, "", "").Code != 403 || do("GET", "/api/state", host, "wrong", "").Code != 403 {
		t.Error("state served without the token")
	}
	st := do("GET", "/api/state", host, d.Token, "")
	var body map[string]any
	if st.Code != 200 || json.Unmarshal(st.Body.Bytes(), &body) != nil || body["status"] == nil {
		t.Fatalf("state: %d %s", st.Code, st.Body.String())
	}
	for _, k := range []string{"incidents", "quarantine", "activity"} {
		if _, ok := body[k].([]any); !ok {
			t.Errorf("%s must be a list, even when empty (got %v)", k, body[k])
		}
	}
	if do("POST", "/api/scan", host, d.Token, "http://evil.example.com").Code != 403 {
		t.Error("cross-origin POST accepted")
	}
	if do("POST", "/api/incidents/INC-1/approve", host, "", "").Code != 403 {
		t.Error("POST without token accepted")
	}
	if c := do("POST", "/api/incidents/../../etc/approve", host, d.Token, "").Code; c != 404 {
		t.Errorf("malformed id: %d", c)
	}
	if c := do("DELETE", "/api/state", host, d.Token, "").Code; c != http.StatusMethodNotAllowed {
		t.Errorf("DELETE: %d", c)
	}
	// Actions that lower protection need the person at the computer.
	asked := ""
	d.Confirm = func(reason string) error { asked = reason; return presence.ErrDenied }
	for _, path := range []string{"/api/incidents/INC-1/dismiss", "/api/incidents/INC-1/revert", "/api/quarantine/Q-0123456789/restore"} {
		if c := do("POST", path, host, d.Token, "").Code; c != 403 || asked == "" {
			t.Errorf("%s without confirmation: %d", path, c)
		}
		asked = ""
	}
	do("POST", "/api/incidents/INC-1/approve", host, d.Token, "")
	if asked != "" {
		t.Error("approving (which adds protection) shouldn't need confirmation")
	}
}
