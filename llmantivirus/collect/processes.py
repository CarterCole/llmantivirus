"""Running-process snapshots via psutil."""

from __future__ import annotations

import time

import psutil

ATTRS = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]

CREDENTIAL_FILE_MARKERS = (
    "Login Data", "Cookies", "Web Data", "key4.db", "logins.json", "Local State",
    "login.keychain", ".keychain-db", "exodus.wallet", "Electrum/wallets",
    "Local Extension Settings",
)


def list_processes(sample_cpu: bool = False, interval: float = 0.5) -> list[dict]:
    pairs: list[tuple[psutil.Process, dict]] = []
    for p in psutil.process_iter(ATTRS, ad_value=None):
        info = dict(p.info)
        info["cmdline"] = info.get("cmdline") or []
        pairs.append((p, info))
    if sample_cpu:
        for p, _ in pairs:
            try:
                p.cpu_percent(None)
            except psutil.Error:
                pass
        time.sleep(interval)
        for p, info in pairs:
            try:
                info["cpu"] = p.cpu_percent(None)
            except psutil.Error:
                pass
    return [info for _, info in pairs]


def process_details(pid: int) -> dict:
    """Deeper facts for one process: lineage, children, network, open files."""
    d: dict = {}
    try:
        p = psutil.Process(pid)
    except psutil.Error:
        return d

    chain = []
    try:
        for parent in p.parents()[:6]:
            entry = {"pid": parent.pid}
            for attr in ("name", "exe"):
                try:
                    entry[attr] = getattr(parent, attr)()
                except psutil.Error:
                    pass
            chain.append(entry)
    except psutil.Error:
        pass
    d["parents"] = chain

    try:
        kids = []
        for c in p.children(recursive=True)[:20]:
            entry = {"pid": c.pid}
            try:
                entry["name"] = c.name()
                entry["cmdline"] = " ".join(c.cmdline())[:300]
            except psutil.Error:
                pass
            kids.append(entry)
        d["children"] = kids
    except psutil.Error:
        pass

    try:
        conns = []
        for c in p.net_connections(kind="inet")[:30]:
            conns.append({
                "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else None,
                "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else None,
                "status": c.status,
            })
        d["connections"] = conns
    except psutil.Error:
        pass

    try:
        files = [f.path for f in p.open_files()]
        creds = [f for f in files if any(m in f for m in CREDENTIAL_FILE_MARKERS)]
        d["open_files"] = files[:25]
        d["credential_files_open"] = creds[:20]
    except psutil.Error:
        pass

    for attr in ("cwd", "num_threads"):
        try:
            d[attr] = getattr(p, attr)()
        except psutil.Error:
            pass
    try:
        d["rss_mb"] = round(p.memory_info().rss / 1e6, 1)
    except psutil.Error:
        pass
    return d


def processes_running(paths: set[str]) -> list[dict]:
    """Processes whose executable (or script argument) is one of `paths`."""
    if not paths:
        return []
    found = []
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "create_time"], ad_value=None):
        exe = p.info.get("exe") or ""
        cmd = p.info.get("cmdline") or []
        hit = exe in paths or any(arg in paths for arg in cmd[1:4])
        hit = hit or any(exe.startswith(x.rstrip("/") + "/Contents/") for x in paths if x.endswith(".app"))
        if hit:
            found.append(dict(p.info))
    return found
