// Package app wires llmantivirus's parts together.
package app

import (
	"github.com/CarterCole/llmantivirus/internal/model"
	"github.com/CarterCole/llmantivirus/internal/trayctl"
	"os"
	"strings"

	"github.com/CarterCole/llmantivirus/internal/alerts"
	"github.com/CarterCole/llmantivirus/internal/analyst"
	"github.com/CarterCole/llmantivirus/internal/config"
	"github.com/CarterCole/llmantivirus/internal/detect"
	"github.com/CarterCole/llmantivirus/internal/engine"
	"github.com/CarterCole/llmantivirus/internal/firewall"
	"github.com/CarterCole/llmantivirus/internal/responder"
	"github.com/CarterCole/llmantivirus/internal/safety"
	"github.com/CarterCole/llmantivirus/internal/store"
	"github.com/CarterCole/llmantivirus/internal/vault"
)

// App holds everything a command needs.
type App struct {
	Cfg       *config.Config
	Store     *store.Store
	Vault     *vault.Vault
	Safety    *safety.Safety
	Detector  *detect.Detector
	Analyst   *analyst.Analyst
	Responder *responder.Responder
	Bus       *alerts.Bus
	Alerter   *alerts.Alerter
	Engine    *engine.Engine
	Firewall  *firewall.Firewall
}

// Build creates the app for cfg.
func Build(cfg *config.Config, console bool) (*App, error) {
	if err := cfg.EnsureDirs(); err != nil {
		return nil, err
	}
	st, err := store.Open(cfg.DBDir())
	if err != nil {
		return nil, err
	}
	a := &App{Cfg: cfg, Store: st, Vault: vault.New(cfg.VaultDir()), Safety: safety.New(cfg), Bus: alerts.NewBus(),
		Firewall: firewall.New(cfg.NetDir())}
	a.Detector = detect.New(cfg, a.Safety, st)
	a.Analyst = analyst.New(cfg)
	a.Responder = responder.New(cfg, a.Safety, a.Vault, st, a.Firewall)
	a.Alerter = alerts.New(cfg, a.Bus, console)
	a.Engine = engine.New(cfg, st, a.Analyst, a.Responder, a.Alerter, a.Firewall)
	a.Alerter.Incidents = func() []*model.Incident { return st.ListIncidents(50) }
	a.Alerter.Tray = func() bool { return trayctl.Ensure(cfg) }
	a.Engine.LLMLocal, a.Engine.LLMAllow = a.llmNetwork()
	for _, ip := range a.Engine.LLMAllow {
		a.Firewall.Protected[ip] = true
	}
	if c := strings.Fields(os.Getenv("SSH_CLIENT")); len(c) > 0 {
		a.Firewall.Protected[c[0]] = true
	}
	return a, nil
}

// llmNetwork works out whether the analyst needs the internet, and which
// addresses must stay reachable for it.
func (a *App) llmNetwork() (bool, []string) {
	if !a.Analyst.Available() {
		return true, nil
	}
	base := a.Cfg.BaseURL
	switch {
	case a.Cfg.Provider == "openai" && base == "":
		base = analyst.DefaultOpenAIBase
	case a.Cfg.Provider != "openai" && base == "":
		base = os.Getenv("ANTHROPIC_BASE_URL")
	}
	if base == "" {
		return false, firewall.HostIPs("https://api.anthropic.com")
	}
	ips := firewall.HostIPs(base)
	return firewall.IsLocal(ips), ips
}
