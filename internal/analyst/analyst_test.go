package analyst

import (
	"testing"

	"github.com/CarterCole/llmantivirus/internal/model"
)

func TestExtractJSON(t *testing.T) {
	cases := map[string]string{
		"plain":     `{"verdict":"malicious","confidence":0.9}`,
		"think tag": "<think>hmm {not json}</think>\n{\"verdict\":\"benign\"}",
		"fenced":    "Here you go:\n```json\n{\"verdict\":\"suspicious\",\"note\":\"a } brace in a string\"}\n```",
		// Small models sometimes echo the schema before answering; the last
		// object with a verdict wins.
		"schema echo": `{"type":"object","properties":{"verdict":{"enum":["a"]}}} then {"verdict":"malicious"}`,
		"inline reasoning": "The user wants a verdict. Something like {\"verdict\": \"benign\"} would be wrong here.\n\n" +
			`{"verdict":"malicious","summary":"reverse shell"}`,
	}
	want := map[string]string{"plain": "malicious", "think tag": "benign", "fenced": "suspicious", "schema echo": "malicious",
		"inline reasoning": "malicious"}
	for name, text := range cases {
		d, err := ExtractJSON(text)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if v, _ := d["verdict"].(string); v != want[name] {
			t.Errorf("%s: verdict %v, want %s", name, d["verdict"], want[name])
		}
	}
	if _, err := ExtractJSON("I'm not sure, maybe it's fine."); err == nil {
		t.Error("prose without JSON should fail")
	}
}

func TestParseVerdict(t *testing.T) {
	f := &model.Finding{Kind: model.KindProcess, Artifacts: []model.Artifact{
		{ID: "A1", Kind: model.KindProcess, PID: 4242, Label: "bash"},
		{ID: "A2", Kind: model.KindEndpoint, Address: "203.0.113.50", Port: 4444},
	}}
	d := map[string]any{
		"verdict": "Malicious", "confidence": 95.0, "category": "backdoor", "threat_name": "Reverse shell",
		"recommended_actions": []any{
			map[string]any{"action": "kill_process", "target": "A1", "reason": "stop it"},
			map[string]any{"action": "quarantine_file", "target": "A1", "reason": "wrong kind"},
			map[string]any{"action": "block_remote", "target": "A2", "reason": "cut it off"},
			map[string]any{"action": "format_disk", "target": "A1"},
			map[string]any{"action": "kill_process", "target": "A9"},
		},
		"user_steps": []any{"Change your passwords."},
	}
	v := ParseVerdict(d, f, "m")
	if v == nil || v.Verdict != "malicious" || v.Confidence != 0.95 {
		t.Fatalf("got %+v", v)
	}
	if len(v.Actions) != 2 || v.Actions[0].Action != "kill_process" || v.Actions[1].Action != "block_remote" {
		t.Errorf("actions not validated against artifact kinds: %+v", v.Actions)
	}
	if ParseVerdict(map[string]any{"verdict": "probably fine"}, f, "m") != nil {
		t.Error("unknown verdict should be rejected")
	}
	eicar := ParseVerdict(map[string]any{"verdict": "benign", "category": "test_file", "confidence": 1.0}, f, "m")
	if eicar.Verdict != "malicious" {
		t.Errorf("a test file is reported as malicious by convention, got %s", eicar.Verdict)
	}
	odd := ParseVerdict(map[string]any{"verdict": "suspicious", "category": "spyware-ish", "confidence": "0.7"}, f, "m")
	if odd.Category != "unknown" || odd.Confidence != 0.7 {
		t.Errorf("category/confidence not normalised: %+v", odd)
	}
}

func TestPickModel(t *testing.T) {
	// A router's model list, in its order.
	got := PickModel([]string{"qwen4", "deepseek-r1-distill-qwen-7b-q4_k_m", "llama-3.2-3b-instruct-q4_k_m",
		"meta-llama-3.1-8b-instruct-q4_k_m", "nemotron-mini-4b-instruct-q4_k_m", "phi-3-mini-128k-instruct-q4_0", "qwen3-4b-q4_k_m",
		"qwen4-35b-a3b-q4_k_m", "qwen_qwen3-4b-instruct-2507-q4_k_m", "gemma-3-it-4b-q4_k_m", "granite-3.1-3b-a800m-instruct-q4_k_m",
		"qwen2.5-3b-instruct-q4_k_m", "qwen2.5-coder-3b-instruct-q4_k_m", "nomic-embed-text"})
	if got != "qwen_qwen3-4b-instruct-2507-q4_k_m" {
		t.Errorf("PickModel = %s", got)
	}
	if got := PickModel([]string{"llama-3.2-3b-instruct", "gemma-3-12b-it"}); got != "gemma-3-12b-it" {
		t.Errorf("PickModel = %s", got)
	}
	if PickModel([]string{"only-model"}) != "only-model" {
		t.Error("a single model should be picked")
	}
}
