//go:build !darwin && !windows

package rootkit

import (
	"os"

	"github.com/CarterCole/llmantivirus/internal/model"
)

const toolName = "ps"

func toolPIDs() map[int]bool           { return nil }
func pidRange(map[int]bool) (int, int) { return 0, 1 }
func ignorePID(pid int) bool           { return pid <= 0 || pid == os.Getpid() }
func platformChecks() []model.Finding  { return nil }
