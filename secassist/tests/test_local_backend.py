"""Lokales Modell (OpenAI-kompatibel) und Kundendaten-Regel – mit gefälschtem Server, ohne echtes Modell."""
import dataclasses
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from secassist import agent
from secassist.llm import OpenAICompatSession, openai_tools
from secassist.scope import ScopeError
from secassist.tools import TOOL_DEFINITIONS
from tests.test_scope import scope  # noqa: F401  (Fixture)


class FakeLLM(BaseHTTPRequestHandler):
    script: list[dict] = []
    requests: list[dict] = []

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeLLM.requests.append(body)
        msg = FakeLLM.script.pop(0)
        data = {"model": body["model"], "choices": [{"message": msg, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5}}
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


@pytest.fixture
def llm_server():
    FakeLLM.requests = []
    srv = HTTPServer(("127.0.0.1", 0), FakeLLM)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/v1"
    srv.shutdown()


def call(cid, name, args):
    return {"id": cid, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


def test_local_loop_runs_tools_and_records_finding(scope, tmp_path, llm_server):  # noqa: F811
    code = str(tmp_path / "code")
    FakeLLM.script = [
        {"role": "assistant", "content": None, "reasoning_content": "Ich suche nach Passwörtern.",
         "tool_calls": [call("c1", "search_code", {"path": code, "pattern": "password"})]},
        {"role": "assistant", "content": "", "tool_calls": [call("c2", "record_finding", dict(
            title="Hartkodiertes Passwort", severity="high", confidence="confirmed", location="app.py:1",
            category="CWE-798", description="d", evidence="password = 'x'", remediation="Secret-Store"))]},
        {"role": "assistant", "content": "<think>fertig?</think>Fertig: 1 Befund."},
    ]
    events = []
    res = agent.run_assessment(scope, "code", code, "", approve=lambda s, d: False,
                               on_event=lambda k, d: events.append((k, d)), log_dir=str(tmp_path / "logs"),
                               backend="local", model="qwen3-coder:30b", base_url=llm_server)
    assert res.stopped_reason == "done" and len(res.findings) == 1
    assert res.summary == "Fertig: 1 Befund."
    first, second = FakeLLM.requests[0], FakeLLM.requests[1]
    assert first["model"] == "qwen3-coder:30b" and first["tool_choice"] == "auto"
    assert {t["function"]["name"] for t in first["tools"]} == {t["name"] for t in TOOL_DEFINITIONS}
    assert first["messages"][0]["role"] == "system" and "Scope" in first["messages"][0]["content"]
    tool_msg = second["messages"][-1]
    assert tool_msg["role"] == "tool" and tool_msg["tool_call_id"] == "c1" and "app.py:1" in tool_msg["content"]
    assert second["messages"][-2]["tool_calls"][0]["id"] == "c1"
    kinds = [k for k, _ in events]
    assert "thinking" in kinds and ("start", {"session_id": res.session_id, "mode": "code", "target": code,
                                             "backend": "local", "model": "qwen3-coder:30b"}) in events


def test_qwen_text_tool_calls_and_bad_arguments(scope, tmp_path, llm_server):  # noqa: F811
    code = str(tmp_path / "code")
    FakeLLM.script = [
        {"role": "assistant", "content": 'Ich schaue nach.\n<tool_call>{"name": "list_files", "arguments": '
                                         f'{{"path": "{code}"}}}}</tool_call>'},
        {"role": "assistant", "content": "", "tool_calls": [
            {"id": "c9", "type": "function", "function": {"name": "read_file", "arguments": "{kaputt"}}]},
        {"role": "assistant", "content": "Ende."},
    ]
    events = []
    res = agent.run_assessment(scope, "code", code, "", approve=lambda s, d: False,
                               on_event=lambda k, d: events.append((k, d)), log_dir=str(tmp_path / "logs"),
                               backend="local", model="m", base_url=llm_server)
    results = [d for k, d in events if k == "tool_result"]
    assert results[0]["name"] == "list_files" and "app.py" in results[0]["result"]
    assert results[1]["is_error"] and "ungültige JSON" in results[1]["result"]
    assert res.summary == "Ende."


def test_connection_error_stops_cleanly(scope, tmp_path):  # noqa: F811
    res = agent.run_assessment(scope, "code", str(tmp_path / "code"), "", approve=lambda s, d: False,
                               log_dir=str(tmp_path / "logs"), backend="local", model="m",
                               base_url="http://127.0.0.1:9/v1")
    assert res.stopped_reason.startswith("connection_error")


def test_customer_data_scope_blocks_claude(scope, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(agent.anthropic, "Anthropic", lambda: pytest.fail("Claude darf nicht aufgerufen werden"))
    local_scope = dataclasses.replace(scope, local_only=True)
    with pytest.raises(ScopeError, match="kundendaten"):
        agent.run_assessment(local_scope, "code", str(tmp_path / "code"), "", approve=lambda s, d: False,
                             log_dir=str(tmp_path / "logs"))
    assert "nur lokal" in local_scope.summary()


def test_backend_selection_from_environment(scope, monkeypatch):  # noqa: F811
    monkeypatch.setenv("SECASSIST_BACKEND", "local")
    monkeypatch.setenv("SECASSIST_MODEL", "flash-next")
    monkeypatch.setenv("SECASSIST_BASE_URL", "http://127.0.0.1:8080/v1")
    s = agent.make_session(scope, "sys", "high")
    assert isinstance(s, OpenAICompatSession) and s.model == "flash-next" and s.base_url.endswith(":8080/v1")
    monkeypatch.delenv("SECASSIST_MODEL")
    with pytest.raises(ValueError, match="Modell"):
        agent.make_session(scope, "sys", "high")


def test_openai_tools_translation():
    t = openai_tools(TOOL_DEFINITIONS)[0]
    assert t["type"] == "function" and t["function"]["parameters"]["type"] == "object"


def test_file_names_from_list_files_can_be_read_directly(scope, tmp_path, monkeypatch):  # noqa: F811
    """Kleine Modelle geben oft nur den Dateinamen weiter – das muss innerhalb des Scopes funktionieren."""
    from secassist.tools import ToolContext, execute
    from secassist.audit import AuditLog
    monkeypatch.chdir("/")  # Arbeitsverzeichnis ist NICHT der Code-Ordner
    ctx = ToolContext(scope=scope, approve=lambda s, d: False, audit=AuditLog(str(tmp_path / "logs"), "t"))
    listing, err = execute(ctx, "list_files", {"path": str(tmp_path / "code")})
    assert not err and str(tmp_path / "code" / "app.py") in listing
    content, err = execute(ctx, "read_file", {"path": "app.py", "start_line": 1, "end_line": 0})
    assert not err and "password" in content
    blocked, err = execute(ctx, "read_file", {"path": "../secret.txt", "start_line": 1, "end_line": 0})
    assert err and "geheim" not in blocked


def test_search_code_accepts_python_style_patterns(scope, tmp_path):  # noqa: F811
    from secassist.audit import AuditLog
    from secassist.tools import ToolContext, execute
    ctx = ToolContext(scope=scope, approve=lambda s, d: False, audit=AuditLog(str(tmp_path / "logs"), "t"))
    for pattern in ['r"password"', "'password'", "password"]:
        out, err = execute(ctx, "search_code", {"path": str(tmp_path / "code"), "pattern": pattern})
        assert not err and "app.py:1" in out, pattern


def test_category_is_corrected_when_it_contradicts_the_description():
    from secassist.cwe import check_category
    fixed = check_category("OWASP Top 10 - A01:2021 - Broken Access Control",
                           "SQL Injection in user lookup", "query built with f-string")
    assert fixed.startswith("CWE-89 SQL-Injection") and "Broken Access Control" in fixed
    assert check_category("CWE-89", "SQL Injection", "x") == "CWE-89"
    assert check_category("CWE-798", "Hartkodiertes Passwort", "d") == "CWE-798"
    assert check_category("Konfiguration", "Debug-Modus aktiv", "d") == "Konfiguration"
