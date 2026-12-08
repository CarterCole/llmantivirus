"""The quarantine vault: a locked folder holding neutralised files.

Quarantine is a move, never a delete.  Each item gets its own folder with the
payload (permissions stripped so it can't run or be read) and a meta.json
recording where it came from, so it can be restored exactly.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import time
import uuid
from pathlib import Path


class VaultError(Exception):
    pass


def _lock(path: Path) -> None:
    """Strip all permissions. For a bundle only the top folder is locked, which
    blocks access to everything inside while leaving inner modes untouched."""
    if not path.is_symlink():
        os.chmod(path, 0o000)


def _unlock(path: Path, mode: int) -> None:
    if not path.is_symlink():
        os.chmod(path, mode)


class Vault:
    def __init__(self, root: Path):
        self.root = Path(root)

    def _ensure(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)

    def _meta_path(self, vid: str) -> Path:
        if not vid.startswith("Q-") or "/" in vid or ".." in vid:
            raise VaultError(f"Bad quarantine id: {vid}")
        return self.root / vid / "meta.json"

    def _write_meta(self, meta: dict) -> None:
        path = self._meta_path(meta["id"])
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(meta, indent=2))
        os.replace(tmp, path)

    # ------------------------------------------------------------------ api
    def quarantine(self, path: str | Path, *, incident_id: str | None, reason: str,
                   kind: str = "file", sha256: str | None = None, extra: dict | None = None) -> dict:
        src = Path(path)
        try:
            st = src.lstat()
        except OSError as e:
            raise VaultError(f"Cannot quarantine {src}: {e.strerror or e}") from e
        self._ensure()
        vid = f"Q-{uuid.uuid4().hex[:10]}"
        item_dir = self.root / vid
        item_dir.mkdir(mode=0o700)
        payload = item_dir / "payload"
        meta = {
            "id": vid,
            "state": "moving",
            "original_path": str(src),
            "kind": kind,
            "is_dir": stat.S_ISDIR(st.st_mode),
            "mode": stat.S_IMODE(st.st_mode),
            "uid": st.st_uid,
            "size": st.st_size,
            "sha256": sha256,
            "incident_id": incident_id,
            "reason": reason,
            "quarantined_at": time.time(),
            "extra": extra or {},
        }
        self._write_meta(meta)
        try:
            shutil.move(str(src), str(payload))
        except (OSError, shutil.Error) as e:
            shutil.rmtree(item_dir, ignore_errors=True)
            raise VaultError(f"Cannot move {src} into quarantine: {e}") from e
        try:
            _lock(payload)  # nothing in the vault can run or be read by accident
        except OSError:
            pass
        meta["state"] = "quarantined"
        self._write_meta(meta)
        return meta

    def get(self, vid: str) -> dict | None:
        try:
            return json.loads(self._meta_path(vid).read_text())
        except (OSError, json.JSONDecodeError):
            return None

    def list(self) -> list[dict]:
        if not self.root.exists():
            return []
        items = []
        for d in self.root.iterdir():
            if d.name.startswith("Q-") and (m := self.get(d.name)):
                items.append(m)
        return sorted(items, key=lambda m: m.get("quarantined_at", 0), reverse=True)

    def restore(self, vid: str, *, force: bool = False) -> dict:
        meta = self.get(vid)
        if meta is None:
            raise VaultError(f"No quarantined item {vid}")
        if meta.get("state") != "quarantined":
            raise VaultError(f"{vid} is {meta.get('state')}, not quarantined")
        payload = self.root / vid / "payload"
        target = Path(meta["original_path"])
        if target.exists() or target.is_symlink():
            if not force:
                raise VaultError(f"Something already exists at {target}; use --force to restore beside it")
            target = target.with_name(target.name + f".restored-{vid}")
        target.parent.mkdir(parents=True, exist_ok=True)
        _unlock(payload, int(meta.get("mode", 0o644)))
        shutil.move(str(payload), str(target))
        meta.update(state="restored", restored_at=time.time(), restored_to=str(target))
        self._write_meta(meta)
        return meta

    def purge(self, vid: str) -> dict:
        """Permanently delete a quarantined payload (the record is kept)."""
        meta = self.get(vid)
        if meta is None:
            raise VaultError(f"No quarantined item {vid}")
        if meta.get("state") != "quarantined":
            raise VaultError(f"{vid} is {meta.get('state')}, nothing to purge")
        payload = self.root / vid / "payload"
        _unlock(payload, 0o700 if meta.get("is_dir") else 0o600)
        if payload.is_dir() and not payload.is_symlink():
            shutil.rmtree(payload)
        else:
            payload.unlink()
        meta.update(state="purged", purged_at=time.time())
        self._write_meta(meta)
        return meta
