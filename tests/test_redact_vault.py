import json
import os
from pathlib import Path

import pytest

from llmantivirus.redact import redact_obj, redact_text
from llmantivirus.safety import Safety
from llmantivirus.vault import Vault, VaultError


def test_redacts_secrets_and_home():
    home = str(Path.home())
    text = (f"export ANTHROPIC_API_KEY=sk-ant-api03-{'a' * 40}\n"
            f"aws AKIAABCDEFGHIJKLMNOP token=supersecretvalue123 {home}/Documents/x "
            "https://bob:hunter2pass@example.com/")
    out = redact_text(text)
    assert "sk-ant-api03" not in out and "AKIAABCDEFGHIJKLMNOP" not in out
    assert "supersecretvalue123" not in out and "hunter2pass" not in out
    assert home not in out and "~/Documents/x" in out


def test_redact_obj_keeps_structure_and_valid_json():
    obj = {"cmd": 'run --token="abcdef123456\\"', "n": 3, "list": ["password=hunter22"], "ok": None}
    out = redact_obj(obj)
    json.dumps(out)
    assert out["n"] == 3 and out["ok"] is None
    assert "hunter22" not in out["list"][0]


def test_vault_roundtrip_file(tmp_path):
    vault = Vault(tmp_path / "vault")
    f = tmp_path / "payload.sh"
    f.write_text("echo evil")
    f.chmod(0o755)
    meta = vault.quarantine(f, incident_id="INC-1", reason="test", sha256="abc")
    assert not f.exists()
    payload = tmp_path / "vault" / meta["id"] / "payload"
    assert (payload.stat().st_mode & 0o777) == 0
    restored = vault.restore(meta["id"])
    assert f.read_text() == "echo evil" and (f.stat().st_mode & 0o777) == 0o755
    assert restored["state"] == "restored"
    with pytest.raises(VaultError):
        vault.restore(meta["id"])


def test_vault_bundle_keeps_inner_permissions(tmp_path):
    vault = Vault(tmp_path / "vault")
    app = tmp_path / "Evil.app"
    exe = app / "Contents" / "MacOS" / "Evil"
    exe.parent.mkdir(parents=True)
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    meta = vault.quarantine(app, incident_id=None, reason="test")
    vault.restore(meta["id"])
    assert os.access(exe, os.X_OK)


def test_vault_restore_refuses_to_overwrite(tmp_path):
    vault = Vault(tmp_path / "vault")
    f = tmp_path / "x.bin"
    f.write_text("1")
    meta = vault.quarantine(f, incident_id=None, reason="t")
    f.write_text("new")
    with pytest.raises(VaultError):
        vault.restore(meta["id"])
    m = vault.restore(meta["id"], force=True)
    assert m["restored_to"].endswith(f".restored-{meta['id']}") and f.read_text() == "new"


def test_vault_purge(tmp_path):
    vault = Vault(tmp_path / "vault")
    f = tmp_path / "x.bin"
    f.write_text("1")
    meta = vault.quarantine(f, incident_id=None, reason="t")
    vault.purge(meta["id"])
    assert not (tmp_path / "vault" / meta["id"] / "payload").exists()
    assert vault.get(meta["id"])["state"] == "purged"


def test_vault_rejects_path_tricks(tmp_path):
    with pytest.raises(VaultError):
        Vault(tmp_path).get("../../etc")


def test_safety_refuses_system_home_and_folders(cfg, tmp_path):
    s = Safety(cfg)
    assert s.protect_path("/bin/ls")
    assert s.protect_path("/System/Library/CoreServices/Finder.app")
    assert s.protect_path(Path.home())
    assert s.protect_path(Path.home() / "Downloads")
    folder = tmp_path / "folder"
    folder.mkdir()
    assert "folder" in s.protect_path(folder)
    f = folder / "evil.sh"
    f.write_text("x")
    assert s.protect_path(f) is None
    assert s.protect_path(Path(__file__).resolve()) == "it belongs to LLM Antivirus itself"
