import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from llmantivirus.config import Config
from llmantivirus.engine import build_app


class FakeLLM:
    """Stands in for anthropic.Anthropic(): records requests, returns canned verdicts."""

    def __init__(self, answer=None, stop_reason="end_turn"):
        self.answer = answer or {}
        self.stop_reason = stop_reason
        self.calls = []
        self.beta = SimpleNamespace(messages=self)
        self.messages = self

    def create(self, **kwargs):
        self.calls.append(kwargs)
        answer = self.answer(kwargs) if callable(self.answer) else self.answer
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text=json.dumps(answer))] if self.stop_reason != "refusal" else [],
            stop_reason=self.stop_reason,
            stop_details=SimpleNamespace(category="cyber") if self.stop_reason == "refusal" else None,
            model="claude-opus-5-5",
            usage=SimpleNamespace(input_tokens=1200, output_tokens=300),
        )


def verdict(verdict="malicious", confidence=0.95, actions=None, **extra):
    base = {
        "verdict": verdict, "confidence": confidence, "threat_name": "Test threat", "category": "infostealer",
        "summary": "A test verdict.", "reasoning": "Because the test said so.", "mitre_techniques": ["T1555"],
        "recommended_actions": actions or [], "user_steps": ["Change your passwords."],
        "injection_attempt_detected": False,
    }
    base.update(extra)
    return base


@pytest.fixture
def sandbox(tmp_path):
    d = tmp_path / "sandbox"
    (d / "Downloads").mkdir(parents=True)
    (d / "LaunchAgents").mkdir()
    return d


@pytest.fixture
def cfg(tmp_path, sandbox):
    return Config(
        home=tmp_path / "llmantivirus-home",
        watch_paths=[str(sandbox / "Downloads")],
        persistence_dirs=[str(sandbox / "LaunchAgents")],
        shell_profiles=[],
        check_crontab=False,
        watch_volumes=False,
        notify=False,
        modal_alerts=False,
        use_llm=False,
        dashboard=False,
    )


@pytest.fixture
def launchctl(monkeypatch):
    """Never let tests talk to the real launchd."""
    calls = []

    def fake_run(cmd, timeout=10.0):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 113, "", "Could not find specified service")

    monkeypatch.setattr("llmantivirus.responder.run", fake_run)
    return calls


@pytest.fixture
def make_app(cfg, launchctl):
    def _make(client=None, **overrides):
        for k, v in overrides.items():
            setattr(cfg, k, v)
        if client is not None:
            cfg.use_llm = True
        return build_app(cfg, console=False, llm_client=client)
    return _make


@pytest.fixture
def spawn():
    """Start a throwaway process from a script; always cleaned up."""
    procs = []

    def _spawn(script: Path, *args):
        script.chmod(0o755)
        p = subprocess.Popen(["/bin/sh", str(script), *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(p)
        # Wait until the child has exec'd: before that it still looks like pytest's own Python.
        import psutil
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                if str(script) in psutil.Process(p.pid).cmdline():
                    break
            except psutil.Error:
                pass
            time.sleep(0.05)
        return p

    yield _spawn
    for p in procs:
        try:
            p.kill()
        except OSError:
            pass
        p.wait(timeout=5)
