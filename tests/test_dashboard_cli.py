import http.client
import json
import socket

from llmantivirus.cli import main
from llmantivirus.dashboard import Dashboard
from llmantivirus.heuristics import EICAR


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(port, method, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, headers=headers or {})
    r = conn.getresponse()
    body = r.read().decode()
    conn.close()
    return r.status, body


def test_dashboard_auth_and_approve(make_app, sandbox):
    app = make_app(mode="monitor")
    f = sandbox / "Downloads" / "eicar.com"
    f.write_bytes(EICAR)
    inc = app.engine.process(app.detector.check_file(f))
    port = free_port()
    dash = Dashboard(app, port)
    dash.start()
    try:
        status, page = call(port, "GET", "/")
        assert status == 200 and dash.token in page
        assert call(port, "GET", "/api/state")[0] == 403
        assert call(port, "GET", "/", {"Host": f"rebind.example:{port}"})[0] == 403
        good = {"X-LLMAV-Token": dash.token}
        status, body = call(port, "GET", "/api/state", good)
        state = json.loads(body)
        assert status == 200 and state["incidents"][0]["id"] == inc.id
        # a freshly opened page gets the activity so far, not an empty log
        assert any(inc.id in line["message"] for line in state["activity"])
        assert call(port, "POST", f"/api/incidents/{inc.id}/approve",
                    {**good, "Origin": "https://evil.example"})[0] == 403
        assert call(port, "POST", f"/api/incidents/{inc.id}/approve", {"X-LLMAV-Token": "nope"})[0] == 403
        status, body = call(port, "POST", f"/api/incidents/{inc.id}/approve",
                            {**good, "Origin": f"http://127.0.0.1:{port}"})
        assert status == 200 and json.loads(body)["incident"]["status"] == "mitigated"
        assert not f.exists()
        status, body = call(port, "POST", "/api/incidents/INC-nope/approve", good)
        assert status == 400
    finally:
        dash.stop()


def test_cli_scan_json_exit_code(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LLMANTIVIRUS_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("LLMANTIVIRUS_CONFIG", str(tmp_path / "missing.toml"))
    d = tmp_path / "dl"
    d.mkdir()
    (d / "eicar.com").write_bytes(EICAR)
    (d / "notes.txt").write_text("hello")
    rc = main(["scan", str(d), "--no-processes", "--no-persistence", "--no-llm", "--no-notify", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 2
    assert out["incidents"][0]["status"] == "mitigated"
    assert not (d / "eicar.com").exists() and (d / "notes.txt").exists()
