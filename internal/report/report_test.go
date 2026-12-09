package report

import (
	"os"
	"strings"
	"testing"

	"github.com/CarterCole/llmantivirus/internal/model"
)

func TestReportEscapesAndFocuses(t *testing.T) {
	incs := []*model.Incident{
		{ID: "INC-1", Title: "older", Status: model.StatusMitigated, Severity: "high"},
		{ID: "INC-2", Title: `<script>alert(1)</script>`, Status: model.StatusNeedsApproval, Severity: "medium",
			Verdict: model.Verdict{Verdict: "suspicious", Summary: `"><img src=x onerror=alert(1)>`, UserSteps: []string{"Do <b>this</b>"}},
			Planned: []model.ProposedAction{{Action: model.ActKillProcess, Target: "A1"}}},
	}
	p, err := Write(t.TempDir(), incs, "INC-2")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	html := string(b)
	if strings.Contains(html, "<script>alert") || strings.Contains(html, "<img src=x") || strings.Contains(html, "<b>this</b>") {
		t.Fatal("report didn't escape incident text")
	}
	if strings.Index(html, `id="INC-2"`) > strings.Index(html, `id="INC-1"`) || !strings.Contains(html, "card medium focus") {
		t.Error("the clicked incident should come first and be highlighted")
	}
	if !strings.Contains(html, "llmantivirus incidents approve INC-2") || strings.Contains(html, "revert INC-2") {
		t.Error("commands should match the incident's status")
	}
}
