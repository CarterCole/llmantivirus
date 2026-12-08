"""Settings, loaded from ~/.config/llmantivirus/config.toml with environment overrides."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

HOME = Path.home()

DEFAULT_WATCH = ["~/Downloads", "~/Desktop", "/tmp", "/Users/Shared", "~/Library/LaunchAgents"]
DEFAULT_PERSISTENCE = ["~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons"]
DEFAULT_PROFILES = [
    "~/.zshrc", "~/.zprofile", "~/.zshenv", "~/.zlogin",
    "~/.bashrc", "~/.bash_profile", "~/.profile",
]


def default_home() -> Path:
    return Path(os.environ.get("LLMANTIVIRUS_HOME") or HOME / "Library" / "Application Support" / "llmantivirus").expanduser()


def default_config_path() -> Path:
    return Path(os.environ.get("LLMANTIVIRUS_CONFIG") or HOME / ".config" / "llmantivirus" / "config.toml").expanduser()


@dataclass
class Config:
    # --- response policy ---------------------------------------------------
    mode: str = "auto"  # "auto": act on confirmed threats.  "monitor": alert only.
    dry_run: bool = False  # plan and report actions without performing them
    auto_act_confidence: float = 0.85  # LLM confidence needed to act without asking
    heuristic_auto_act_score: int = 90  # act on rules alone at this score (no LLM)
    suspend_suspicious: bool = False  # pause (SIGSTOP) suspicious processes pending review

    # --- LLM analyst --------------------------------------------------------
    use_llm: bool = True
    model: str = "claude-opus-5-5"
    effort: str = "medium"
    llm_min_score: int = 40  # heuristic score that earns an LLM review
    alert_min_score: int = 50  # heuristic score that alerts when no LLM verdict exists
    max_llm_calls_per_hour: int = 40
    max_sample_bytes: int = 24_000  # file/script content sent for analysis
    redact: bool = True  # strip secrets and your username before sending evidence
    verdict_cache_days: int = 14

    # --- what to watch ------------------------------------------------------
    watch_paths: list[str] = field(default_factory=lambda: list(DEFAULT_WATCH))
    persistence_dirs: list[str] = field(default_factory=lambda: list(DEFAULT_PERSISTENCE))
    shell_profiles: list[str] = field(default_factory=lambda: list(DEFAULT_PROFILES))
    check_crontab: bool = True
    watch_volumes: bool = True  # scan newly mounted disk images (DMGs)
    scan_processes: bool = True
    process_interval: float = 5.0
    persistence_interval: float = 30.0
    recent_days: int = 7  # monitor start-up: re-check files changed this recently
    max_scan_files: int = 50_000
    trusted_dotdirs: list[str] = field(default_factory=list)  # extra hidden dirs to trust

    # --- alerts & UI --------------------------------------------------------
    notify: bool = True  # macOS notification banners
    modal_alerts: bool = True  # pop a dialog for threats LLM Antivirus acted on
    dashboard: bool = True
    dashboard_port: int = 8765

    # --- allowlists ---------------------------------------------------------
    allow_paths: list[str] = field(default_factory=list)
    allow_hashes: list[str] = field(default_factory=list)
    allow_team_ids: list[str] = field(default_factory=list)

    home: Path = field(default_factory=default_home)

    # ------------------------------------------------------------------------
    @property
    def db_path(self) -> Path:
        return self.home / "llmantivirus.db"

    @property
    def vault_dir(self) -> Path:
        return self.home / "quarantine"

    @property
    def events_path(self) -> Path:
        return self.home / "events.jsonl"

    @property
    def blocklist_path(self) -> Path:
        return default_config_path().parent / "blocklist.txt"

    @staticmethod
    def expand(paths: list[str]) -> list[Path]:
        return [Path(os.path.expandvars(p)).expanduser() for p in paths]

    def ensure_dirs(self) -> None:
        self.home.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.vault_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.vault_dir, 0o700)


def load_config(path: str | Path | None = None, **overrides) -> Config:
    cfg = Config()
    names = {f.name for f in fields(Config)}
    cfg_path = Path(path).expanduser() if path else default_config_path()
    if cfg_path.exists():
        data = tomllib.loads(cfg_path.read_text())
        unknown = set(data) - names
        if unknown:
            raise ValueError(f"Unknown setting(s) in {cfg_path}: {', '.join(sorted(unknown))}")
        for key, value in data.items():
            if key == "home":
                value = Path(value).expanduser()
            setattr(cfg, key, value)

    env = os.environ
    if env.get("LLMANTIVIRUS_MODE"):
        cfg.mode = env["LLMANTIVIRUS_MODE"]
    if env.get("LLMANTIVIRUS_MODEL"):
        cfg.model = env["LLMANTIVIRUS_MODEL"]
    if env.get("LLMANTIVIRUS_NO_LLM"):
        cfg.use_llm = False

    for key, value in overrides.items():
        if value is not None:
            if key not in names:
                raise ValueError(f"Unknown setting: {key}")
            setattr(cfg, key, value)

    if cfg.mode not in ("auto", "monitor"):
        raise ValueError(f"mode must be 'auto' or 'monitor', not {cfg.mode!r}")
    return cfg
