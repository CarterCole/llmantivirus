package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStablePath(t *testing.T) {
	root := t.TempDir()
	mk := func(p string) string {
		p = filepath.Join(root, filepath.FromSlash(p))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, nil, 0o755)
		return p
	}
	cellar := mk("brew/Cellar/llmantivirus/0.1.0/bin/llmantivirus")
	opt := mk("brew/opt/llmantivirus/bin/llmantivirus")
	if got := StablePath(cellar); got != opt {
		t.Errorf("Homebrew: %s", got)
	}
	scoop := mk("scoop/apps/llmantivirus/0.1.0/llmantivirus.exe")
	current := mk("scoop/apps/llmantivirus/current/llmantivirus.exe")
	if got := StablePath(scoop); got != current {
		t.Errorf("Scoop: %s", got)
	}
	plain := mk("bin/llmantivirus")
	if StablePath(plain) != plain {
		t.Error("plain path changed")
	}
	lone := mk("other/Cellar/x/1/bin/x") // no opt link: keep it
	if StablePath(lone) != lone {
		t.Error("path without a stable alternative changed")
	}
}
