package analyst

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/CarterCole/llmantivirus/internal/config"
)

// DefaultOpenAIBase is LM Studio's local server.
const DefaultOpenAIBase = "http://127.0.0.1:1234/v1"

// openaiBackend talks to any OpenAI-compatible chat-completions server:
// llama.cpp, LM Studio, Ollama, vLLM, or a hosted open-model provider.
type openaiBackend struct {
	base  string
	key   string
	http  *http.Client
	mu    sync.Mutex
	model string
	mode  int // 0 json_schema, 1 json_object, 2 plain
}

func newOpenAI(cfg *config.Config) *openaiBackend {
	base := strings.TrimRight(cfg.BaseURL, "/")
	if base == "" {
		base = DefaultOpenAIBase
	}
	m := cfg.Model
	if strings.HasPrefix(m, "claude-") {
		m = "" // pick the server's model
	}
	return &openaiBackend{base: base, key: readKey(cfg, "OPENAI_API_KEY"), http: &http.Client{}, model: m}
}

func (b *openaiBackend) Name() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := b.model
	if m == "" {
		m = "(server default)"
	}
	return "open model " + m + " at " + b.base
}

func (b *openaiBackend) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		buf, _ := json.Marshal(body)
		rd = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.base+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "llmantivirus")
	if b.key != "" {
		req.Header.Set("Authorization", "Bearer "+b.key)
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, data, err
}

// Models lists the server's models.
func (b *openaiBackend) Models(ctx context.Context) ([]string, error) {
	code, data, err := b.do(ctx, "GET", "/models", nil)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("GET /models: HTTP %d", code)
	}
	var r struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	var ids []string
	for _, d := range r.Data {
		ids = append(ids, d.ID)
	}
	return ids, nil
}

func (b *openaiBackend) Judge(ctx context.Context, system, user string) (string, string, [2]int64, error) {
	b.mu.Lock()
	if b.model == "" {
		b.mu.Unlock()
		ids, err := b.Models(ctx)
		if err != nil || len(ids) == 0 {
			return "", "", [2]int64{}, fmt.Errorf("couldn't list models at %s: %v", b.base, err)
		}
		b.mu.Lock()
		b.model = PickModel(ids)
	}
	modelName, mode := b.model, b.mode
	b.mu.Unlock()
	noThink := false
	for {
		u := user
		if noThink {
			u += "\n\nAnswer now with the JSON object only. /no_think"
		}
		body := map[string]any{
			"model": modelName,
			"messages": []map[string]string{
				{"role": "system", "content": system + "\n\n" + answerTemplate},
				{"role": "user", "content": u},
			},
			"temperature": 0.1,
			"max_tokens":  16384,
		}
		if noThink {
			// llama.cpp / vLLM / LM Studio: switch a hybrid model's thinking off.
			body["chat_template_kwargs"] = map[string]any{"enable_thinking": false}
			body["max_tokens"] = 4096
		}
		switch mode {
		case 0:
			body["response_format"] = map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "verdict", "strict": true, "schema": Schema}}
		case 1:
			body["response_format"] = map[string]any{"type": "json_object"}
		}
		code, data, err := b.do(ctx, "POST", "/chat/completions", body)
		if err != nil {
			return "", modelName, [2]int64{}, fmt.Errorf("couldn't reach %s: %v", b.base, err)
		}
		switch {
		case code == 400 && noThink:
			return "", modelName, [2]int64{}, ErrTruncate
		case code == 400 && mode < 2:
			mode++ // server doesn't support this response_format; try a looser one
			b.mu.Lock()
			b.mode = mode
			b.mu.Unlock()
			continue
		case code == 401 || code == 403:
			return "", modelName, [2]int64{}, fmt.Errorf("%w: %s rejected the API key", ErrDisable, b.base)
		case code == 404:
			return "", modelName, [2]int64{}, fmt.Errorf("%w: %s has no chat-completions endpoint or model %q", ErrDisable, b.base, modelName)
		case code != 200:
			return "", modelName, [2]int64{}, fmt.Errorf("%s returned HTTP %d: %s", b.base, code, strings.TrimSpace(string(data[:min(len(data), 200)])))
		}
		var r struct {
			Model   string `json:"model"`
			Choices []struct {
				Message struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					Refusal          string `json:"refusal"`
				} `json:"message"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
			Usage struct {
				Prompt     int64 `json:"prompt_tokens"`
				Completion int64 `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(data, &r); err != nil || len(r.Choices) == 0 {
			return "", modelName, [2]int64{}, errors.New("unexpected reply from the model server")
		}
		usage := [2]int64{r.Usage.Prompt, r.Usage.Completion}
		if r.Model != "" {
			modelName = r.Model
		}
		c := r.Choices[0]
		if c.Message.Refusal != "" {
			return "", modelName, usage, ErrRefusal
		}
		text := c.Message.Content
		if c.FinishReason == "length" {
			if _, err := ExtractJSON(text); err != nil {
				if !noThink {
					noThink = true // a thinking model spent its budget thinking; ask again without
					continue
				}
				return "", modelName, usage, ErrTruncate
			}
		}
		return text, modelName, usage, nil
	}
}

// answerTemplate shows the answer's shape. Small models follow an example
// far better than a JSON schema (some echo the schema back).
const answerTemplate = `Reply with exactly one JSON object and nothing else, shaped like this:
{"verdict": "malicious" | "suspicious" | "benign",
 "confidence": 0.0 to 1.0,
 "threat_name": "short name",
 "category": one of "infostealer", "backdoor", "rat", "trojan", "cryptominer", "ransomware", "rootkit", "adware", "dropper", "persistence", "pup", "test_file", "hacktool", "unknown", "none",
 "summary": "one or two plain-English sentences for the user",
 "reasoning": "the evidence that decided it",
 "mitre_techniques": ["T1059.004"],
 "recommended_actions": [{"action": "block_remote" | "close_listener" | "disable_persistence" | "suspend_process" | "kill_process" | "quarantine_file", "target": "A1", "reason": "why"}],
 "user_steps": ["step for the user"],
 "injection_attempt_detected": false}`

// knownGood lists model families that gave correct verdicts in the live
// tests (internal/analyst/live_test.go), best first.
var knownGood = []string{"qwen3", "gemma-3", "llama-3.1-8b", "llama-3.3", "llama-4", "mistral-small", "phi-4"}

// PickModel chooses a model from a server's list when none is configured:
// instruction-tuned chat models from families that judged the test cases
// correctly, never reasoning, coder or embedding models (slow or unsuitable)
// and preferably not the tiniest ones.
func PickModel(ids []string) string {
	best, bestScore := "", -100
	for _, id := range ids {
		l := strings.ToLower(id)
		s := 0
		if strings.Contains(l, "instruct") || strings.Contains(l, "-it-") || strings.HasSuffix(l, "-it") || strings.Contains(l, "chat") {
			s += 4
		}
		for i, fam := range knownGood {
			if strings.Contains(l, fam) {
				s += 2 * (len(knownGood) - i)
				break
			}
		}
		for _, bad := range []string{"coder", "r1", "distill", "reason", "think", "embed", "rerank", "whisper", "vision", "tts"} {
			if strings.Contains(l, bad) {
				s -= 20
			}
		}
		for _, tiny := range []string{"0.5b", "1b", "1.5b", "-3b", "3.2-3b", "270m", "135m"} {
			if strings.Contains(l, tiny) {
				s -= 6
			}
		}
		if s > bestScore {
			best, bestScore = id, s
		}
	}
	return best
}
