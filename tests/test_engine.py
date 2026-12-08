import os
import shutil
import time

import psutil

from conftest import FakeLLM, verdict
from samples import DEV_SCRIPT, INJECTION_SCRIPT, MINER_SCRIPT, STEALER_SCRIPT, launch_agent_plist
from llmantivirus.collect.persistence import list_launch_items
from llmantivirus.collect.processes import list_processes
from llmantivirus.heuristics import EICAR

SECRET = "ghp_" + "A1b2C3d4E5" * 4


def dead(popen) -> bool:
    """Killed by LLM Antivirus: gone, or a zombie waiting for the test (its parent) to reap it."""
    try:
        return psutil.Process(popen.pid).status() == psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return True


def write(path, text, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text if isinstance(text, bytes) else text.encode())
    path.chmod(mode)
    return path


# --------------------------------------------------------------- signatures
def test_eicar_quarantined_and_blocked_then_reappears(make_app, sandbox):
    app = make_app()
    f = write(sandbox / "Downloads" / "eicar.com", EICAR)
    finding = app.detector.check_file(f)
    inc = app.engine.process(finding)
    assert inc.status == "mitigated" and inc.verdict.source == "signature" and inc.severity == "low"
    assert not f.exists()
    vid = inc.actions[0].vault_id
    assert app.vault.get(vid)["state"] == "quarantined"
    assert app.store.hash_list(finding.artifacts[0].sha256) == "block"
    assert any("standard antivirus test file" in s for s in inc.verdict.user_steps)

    write(f, EICAR)  # it comes back
    again = app.engine.process(app.detector.check_file(f))
    assert again is not None and "came back" in again.notes[0] and not f.exists()


def test_monitor_mode_waits_for_approval(make_app, sandbox):
    app = make_app(mode="monitor")
    f = write(sandbox / "Downloads" / "eicar.txt", EICAR)
    inc = app.engine.process(app.detector.check_file(f))
    assert inc.status == "needs_approval" and f.exists() and not inc.actions
    approved = app.engine.approve(inc.id)
    assert approved.status == "mitigated" and not f.exists()


def test_dry_run_changes_nothing_then_real_run_acts(make_app, sandbox):
    app = make_app(dry_run=True)
    f = write(sandbox / "Downloads" / "eicar.com", EICAR)
    inc = app.engine.process(app.detector.check_file(f))
    assert inc.status == "dry_run" and f.exists()
    app.cfg.dry_run = False
    inc2 = app.engine.process(app.detector.check_file(f))
    assert inc2.status == "mitigated" and not f.exists()


# ---------------------------------------------------------------- LLM path
def test_llm_verdict_drives_actions_and_request_is_safe(make_app, sandbox):
    client = FakeLLM(verdict("malicious", 0.96, actions=[
        {"action": "quarantine_file", "target": "A1", "reason": "infostealer"},
        {"action": "kill_process", "target": "A9", "reason": "not a real artifact"},
        {"action": "kill_process", "target": "A1", "reason": "wrong kind for a file"},
    ]))
    app = make_app(client)
    f = write(sandbox / "Downloads" / "Installer.command", STEALER_SCRIPT + f"\nexport GITHUB_TOKEN={SECRET}\n")
    inc = app.engine.process(app.detector.check_file(f))

    assert inc.verdict.source == "llm" and inc.status == "mitigated" and not f.exists()
    assert [(p.action, p.target) for p in inc.planned] == [("quarantine_file", "A1")]

    req = client.calls[0]
    assert req["model"] == "claude-opus-5-5"
    assert req["output_config"]["format"]["type"] == "json_schema"
    assert req["fallbacks"] == "default" and "server-side-fallback-2026-07-01" in req["betas"]
    assert req["system"][0]["cache_control"] == {"type": "ephemeral"}
    user = req["messages"][0]["content"]
    assert '<evidence id="ev-' in user and "A1: file" in user
    assert SECRET not in user and "[REDACTED GITHUB TOKEN]" in user
    assert "<evidence" not in user.split("<evidence id=")[1].split("</evidence>")[0]  # can't be closed early


def test_llm_benign_means_no_incident(make_app, sandbox):
    client = FakeLLM(verdict("benign", 0.9, category="none"))
    app = make_app(client)
    f = write(sandbox / "Downloads" / "install.sh", "#!/bin/sh\ncurl -fsSL https://example.com/i.sh | sh\n")
    finding = app.detector.check_file(f)
    assert 40 <= finding.score < 90
    assert app.engine.process(finding) is None and f.exists()
    assert len(client.calls) == 1


def test_llm_cannot_whitewash_strong_rule_hits(make_app, sandbox):
    app = make_app(FakeLLM(verdict("benign", 0.99, category="none")))
    f = write(sandbox / "Downloads" / "Installer.command", STEALER_SCRIPT)
    inc = app.engine.process(app.detector.check_file(f))
    assert inc.verdict.verdict == "suspicious" and inc.status == "needs_approval" and f.exists()
    assert "rules strongly disagree" in inc.verdict.summary


def test_injection_attempt_is_not_trusted(make_app, sandbox):
    app = make_app(FakeLLM(verdict("benign", 0.9, category="none", injection_attempt_detected=True)))
    f = write(sandbox / "Downloads" / "helper.sh", INJECTION_SCRIPT)
    inc = app.engine.process(app.detector.check_file(f))
    assert inc.verdict.verdict == "suspicious" and inc.verdict.injection_detected


def test_refusal_falls_back_to_rules(make_app, sandbox):
    client = FakeLLM(stop_reason="refusal")
    app = make_app(client)
    f = write(sandbox / "Downloads" / "Installer.command", STEALER_SCRIPT)
    inc = app.engine.process(app.detector.check_file(f))
    assert app.analyst.stats["refusals"] == 1
    assert inc.verdict.source == "heuristic" and inc.status == "mitigated" and not f.exists()


def test_verdicts_are_cached_by_content(make_app, sandbox):
    client = FakeLLM(verdict("suspicious", 0.6, category="dropper"))
    app = make_app(client)
    a = write(sandbox / "Downloads" / "a" / "setup.sh", INJECTION_SCRIPT)
    b = write(sandbox / "Downloads" / "b" / "setup.sh", INJECTION_SCRIPT)
    assert app.engine.process(app.detector.check_file(a)).status == "needs_approval"
    inc_b = app.engine.process(app.detector.check_file(b))
    assert inc_b.verdict.source == "cache" and len(client.calls) == 1


def test_low_score_never_reaches_llm(make_app, sandbox):
    client = FakeLLM(verdict())
    app = make_app(client)
    f = write(sandbox / "Downloads" / "build.sh", DEV_SCRIPT)
    finding = app.detector.check_file(f)
    assert finding is None or app.engine.process(finding) is None
    assert client.calls == []


# ------------------------------------------------------------ live threats
def test_running_miner_is_killed_and_quarantined(make_app, sandbox, spawn):
    app = make_app()
    script = write(sandbox / ".cache-x" / "xmrig", MINER_SCRIPT, 0o755)
    proc = spawn(script)
    info = next(p for p in list_processes() if p["pid"] == proc.pid)
    finding = app.detector.check_process(info)
    assert finding is not None and finding.score >= 90
    inc = app.engine.process(finding)
    assert inc.status == "mitigated", [a.detail for a in inc.actions]
    assert dead(proc)
    assert not script.exists()


def test_fake_apple_launch_agent_is_fully_contained_and_revertible(make_app, sandbox, spawn, launchctl):
    app = make_app()
    payload = write(sandbox / ".agent" / "updater.sh", MINER_SCRIPT, 0o755)
    plist = write(sandbox / "LaunchAgents" / "com.apple.llmantivirustest.updater.plist",
                  launch_agent_plist("com.apple.llmantivirustest.updater", ["/bin/sh", str(payload)]))
    proc = spawn(payload)
    items = list_launch_items([sandbox / "LaunchAgents"])
    finding = app.detector.check_launch_item(items[0])
    kinds = sorted(a.kind for a in finding.artifacts)
    assert kinds == ["file", "launchd", "process"]

    inc = app.engine.process(finding)
    assert inc.status == "mitigated", [a.detail for a in inc.actions]
    assert [a.action for a in inc.actions] == ["disable_persistence", "kill_process", "quarantine_file"]
    assert ["launchctl", "bootout", f"gui/{os.getuid()}", str(plist)] in launchctl
    assert not plist.exists() and not payload.exists()
    assert dead(proc)

    reverted = app.engine.revert(inc.id)
    assert reverted.status == "reverted" and plist.exists() and payload.exists()
    assert any("cannot be undone" in n for n in reverted.notes)
    assert app.store.hash_list(finding.artifact("A2").sha256) == "allow"
    # Allowlisted now, so the same payload is no longer reported.
    assert app.detector.check_launch_item(list_launch_items([sandbox / "LaunchAgents"])[0]) is None


def test_llmantivirus_never_kills_itself_or_its_parents(make_app):
    app = make_app()
    me = psutil.Process()
    for p in [me] + me.parents():
        assert app.safety.protect_process(p) is not None
