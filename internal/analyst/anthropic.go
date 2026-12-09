package analyst

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/CarterCole/llmantivirus/internal/config"
)

type anthropicBackend struct {
	client    anthropic.Client
	model     string
	effort    string
	mu        sync.Mutex
	fallbacks bool
}

func anthropicCredentials(cfg *config.Config) bool {
	if readKey(cfg, "ANTHROPIC_API_KEY") != "" {
		return true
	}
	for _, e := range []string{"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE", "ANTHROPIC_FEDERATION_RULE_ID"} {
		if os.Getenv(e) != "" {
			return true
		}
	}
	dir := os.Getenv("ANTHROPIC_CONFIG_DIR")
	if dir == "" {
		dir = config.Expand("~/.config/anthropic")
	}
	ents, err := os.ReadDir(filepath.Clean(dir))
	return err == nil && len(ents) > 0
}

func newAnthropic(cfg *config.Config) *anthropicBackend {
	opts := []option.RequestOption{option.WithMaxRetries(2)}
	if cfg.BaseURL != "" {
		opts = append(opts, option.WithBaseURL(cfg.BaseURL))
	}
	if cfg.APIKeyEnv != "" || cfg.APIKeyFile != "" {
		if k := readKey(cfg, "ANTHROPIC_API_KEY"); k != "" {
			opts = append(opts, option.WithAPIKey(k))
		}
	}
	return &anthropicBackend{client: anthropic.NewClient(opts...), model: cfg.Model, effort: cfg.Effort, fallbacks: true}
}

func (b *anthropicBackend) Name() string { return "Claude " + b.model }

func (b *anthropicBackend) Judge(ctx context.Context, system, user string) (string, string, [2]int64, error) {
	params := anthropic.BetaMessageNewParams{
		Model:     anthropic.Model(b.model),
		MaxTokens: 16000,
		System: []anthropic.BetaTextBlockParam{{
			Text:         system,
			CacheControl: anthropic.NewBetaCacheControlEphemeralParam(),
		}},
		Messages: []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(user))},
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffort(b.effort),
			Format: anthropic.BetaJSONOutputFormatParam{Schema: Schema},
		},
	}
	b.mu.Lock()
	fb := b.fallbacks
	b.mu.Unlock()
	if fb {
		// Security content can trip the safety classifiers; let the API re-run
		// a declined request on its recommended fallback model.
		params.Betas = []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01}
		params.Fallbacks = anthropic.BetaFallbacksParamOfDefault()
	}
	msg, err := b.client.Beta.Messages.New(ctx, params)
	var ae *anthropic.Error
	if err != nil && fb && errors.As(err, &ae) && ae.StatusCode == 400 {
		// A proxy or older API that doesn't know server-side fallbacks.
		b.mu.Lock()
		b.fallbacks = false
		b.mu.Unlock()
		params.Betas, params.Fallbacks = nil, anthropic.BetaFallbacksParamUnion{}
		msg, err = b.client.Beta.Messages.New(ctx, params)
	}
	if err != nil {
		if errors.As(err, &ae) {
			switch ae.StatusCode {
			case 401:
				return "", "", [2]int64{}, fmt.Errorf("%w: Anthropic credentials were rejected", ErrDisable)
			case 403:
				return "", "", [2]int64{}, fmt.Errorf("Anthropic API permission denied: %s", ae.Message)
			case 404:
				return "", "", [2]int64{}, fmt.Errorf("%w: model %q was not found", ErrDisable, b.model)
			case 429:
				return "", "", [2]int64{}, errors.New("Anthropic rate limit hit; using rules only for now")
			}
			return "", "", [2]int64{}, fmt.Errorf("Anthropic API error %d: %s", ae.StatusCode, ae.Message)
		}
		return "", "", [2]int64{}, fmt.Errorf("couldn't reach the Anthropic API: %v", err)
	}
	usage := [2]int64{msg.Usage.InputTokens, msg.Usage.OutputTokens}
	switch msg.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return "", string(msg.Model), usage, fmt.Errorf("%w (%s)", ErrRefusal, msg.StopDetails.Category)
	case "max_tokens":
		return "", string(msg.Model), usage, ErrTruncate
	}
	var sb strings.Builder
	for _, block := range msg.Content {
		if block.Type == "text" {
			sb.WriteString(block.Text)
		}
	}
	return sb.String(), string(msg.Model), usage, nil
}
