"""Regression tests for real-world edge cases and hardening fixes."""

import ast
import http.server
import json
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from blackbox.cli import main as cli_main
from blackbox.compiler.flake_analyzer import FlakeAnalyzer
from blackbox.compiler.reproducer import CrashReproducer
from blackbox.recorder.egress_mocker import EgressMocker
from blackbox.recorder.exception_hook import ExceptionHook, SafeSerializer
from blackbox.recorder.sql_interceptor import SqlInterceptor, sanitize_sql_params
from blackbox.recorder.wal_ring import WalRingBuffer


def test_traced_connection_delegates_row_factory_and_cursor_attrs(tmp_path: Path):
    db_file = str(tmp_path / "app.sqlite")
    ring = WalRingBuffer(db_path=":memory:")
    try:
        conn = SqlInterceptor(ring).hook_sqlite3_connection(sqlite3.connect(db_file))
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
        conn.execute("INSERT INTO items (id, name) VALUES (?, ?)", (1, "widget"))
        cur = conn.cursor()
        cur.arraysize = 5
        assert cur.arraysize == 5
        row = cur.execute("SELECT id, name FROM items WHERE id = ?", (1,)).fetchone()
        assert row["id"] == 1
        assert row["name"] == "widget"
        conn.close()
    finally:
        ring.close()


def test_sanitize_sql_params_redacts_positional_secrets():
    insert_q = "INSERT OR REPLACE INTO users (id, email, password) VALUES (?, ?, ?)"
    assert sanitize_sql_params((1, "a@b.com", "pw_secret"), query=insert_q) == (1, "a@b.com", "[REDACTED]")

    update_q = "UPDATE users SET api_key = ?, email = ? WHERE password = ?"
    assert sanitize_sql_params(["sk_123", "a@b.com", "pw_456"], query=update_q) == ["[REDACTED]", "a@b.com", "[REDACTED]"]

    many_rows = [(1, "a@b.com", "s1"), (2, "c@d.com", "s2")]
    assert sanitize_sql_params(many_rows, query=insert_q) == [
        (1, "a@b.com", "[REDACTED]"),
        (2, "c@d.com", "[REDACTED]"),
    ]


def test_egress_mocker_does_not_eagerly_consume_requests_stream():
    requests = pytest.importorskip("requests")

    class _SlowHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return None

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"chunk1\n")
            self.wfile.flush()
            time.sleep(0.35)
            self.wfile.write(b"chunk2\n")
            self.wfile.flush()

    srv = http.server.HTTPServer(("127.0.0.1", 0), _SlowHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/stream"
    ring = WalRingBuffer(db_path=":memory:")
    try:
        with EgressMocker(wal_ring=ring):
            t0 = time.perf_counter()
            resp = requests.get(url, stream=True, timeout=5)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            resp.close()
        assert elapsed_ms < 200.0
        evs = ring.query_recent(limit=5, event_type="HTTP_CLIENT")
        assert len(evs) == 1
        assert evs[0]["payload"]["response_body"] == "<streaming-response>"
    finally:
        srv.shutdown()
        srv.server_close()
        ring.close()


def test_reproducer_mocks_requests_offline(tmp_path: Path):
    pytest.importorskip("requests")
    target_src = tmp_path / "req_client.py"
    target_src.write_text(
        "import requests\n\n"
        "def compute_tax(price, tax_url, divisor):\n"
        "    data = requests.get(tax_url, timeout=5).json()\n"
        "    return (price * (1.0 + data['tax_rate'])) / divisor\n",
        encoding="utf-8",
    )
    wal_db = str(tmp_path / "wal.sqlite")
    with WalRingBuffer(db_path=wal_db) as ring:
        ring.record(
            "HTTP_CLIENT",
            {
                "method": "GET",
                "url": "http://127.0.0.1:59999/tax?api_key=[REDACTED]",
                "status_code": 200,
                "response_headers": {"content-type": "application/json"},
                "response_body": json.dumps({"tax_rate": 0.19}),
            },
            source="egress_mocker",
            trace_id="req-off-1",
        )
        ring.record(
            "EXCEPTION",
            {
                "exception_type": "ZeroDivisionError",
                "exception_message": "float division by zero",
                "root_cause": {
                    "filename": str(target_src),
                    "function": "compute_tax",
                    "lineno": 5,
                    "locals": {"price": 100.0, "tax_url": "http://127.0.0.1:59999/tax", "divisor": 0},
                },
                "frames": [],
            },
            status="error",
            trace_id="req-off-1",
        )
        code = CrashReproducer(wal_ring=ring).generate()
    ast.parse(code)
    assert "requests.sessions" in code
    repro_file = tmp_path / "test_repro_req.py"
    repro_file.write_text(code, encoding="utf-8")
    proc = subprocess.run([sys.executable, "-m", "pytest", str(repro_file), "-q"], capture_output=True, text=True)
    assert proc.returncode != 0
    assert "ZeroDivisionError" in (proc.stdout + proc.stderr)
    assert "ConnectionError" not in (proc.stdout + proc.stderr)


def test_safe_serializer_redacts_urls_bearer_and_compacts_modules():
    ser = SafeSerializer()
    assert ser.serialize(json) == "<module 'json'>"
    assert ser.serialize(dict).startswith("<class '")
    assert "Bearer [REDACTED]" == ser.serialize("Bearer super_secret_token_999")
    assert "sk_live_XYZ" not in ser.serialize("https://api.example.com/tax?api_key=sk_live_XYZ&region=CL")
    assert "api_key=%5BREDACTED%5D" in ser.serialize("https://api.example.com/tax?api_key=sk_live_XYZ&region=CL") or "api_key=[REDACTED]" in ser.serialize("https://api.example.com/tax?api_key=sk_live_XYZ&region=CL")
    assert "pw123" not in ser.serialize("postgresql://admin:pw123@db.local:5432/app")

    ring = WalRingBuffer(db_path=":memory:")
    hook = ExceptionHook(wal_ring=ring)

    def _fn():
        local_mod = json
        raise ValueError("boom")

    try:
        _fn()
    except ValueError:
        exc = hook.serialize_exception(*sys.exc_info())
    assert exc["root_cause"]["locals"]["local_mod"] == "<module 'json'>"
    ring.close()


def test_python_reproducer_handles_genexpr_and_class_method(tmp_path: Path):
    target_src = tmp_path / "pricing_mod.py"
    target_src.write_text(
        "class Engine:\n"
        "    def __init__(self, currency='USD'):\n"
        "        self.currency = currency\n"
        "    def compute_total(self, items):\n"
        "        return sum(float(i['price']) for i in items)\n",
        encoding="utf-8",
    )
    wal_db = str(tmp_path / "wal.sqlite")
    with WalRingBuffer(db_path=wal_db) as ring:
        ring.record(
            "EXCEPTION",
            {
                "exception_type": "TypeError",
                "exception_message": "float() argument must be a string or a real number, not 'NoneType'",
                "root_cause": {
                    "filename": str(target_src),
                    "function": "<genexpr>",
                    "lineno": 5,
                    "locals": {"i": {"price": None}},
                },
                "frames": [
                    {
                        "filename": str(target_src),
                        "function": "compute_total",
                        "lineno": 5,
                        "locals": {
                            "self": {"__class__": "Engine", "attributes": {"currency": "EUR"}},
                            "items": [{"price": None}],
                        },
                    },
                    {
                        "filename": str(target_src),
                        "function": "<genexpr>",
                        "lineno": 5,
                        "locals": {"i": {"price": None}},
                    },
                ],
            },
            status="error",
        )
        code = CrashReproducer(wal_ring=ring).generate()
    ast.parse(code)
    assert "TARGET_FUNCTION_NAME = 'compute_total'" in code
    assert "TARGET_CLASS_NAME = 'Engine'" in code
    repro_file = tmp_path / "test_repro_method.py"
    repro_file.write_text(code, encoding="utf-8")
    proc = subprocess.run([sys.executable, "-m", "pytest", str(repro_file), "-q"], capture_output=True, text=True)
    assert proc.returncode != 0
    assert "TypeError" in (proc.stdout + proc.stderr)
    assert "not found" not in (proc.stdout + proc.stderr)


def test_node_reproducer_fails_on_nan_and_no_single_arg_spread(tmp_path: Path):
    target_mjs = tmp_path / "svc.mjs"
    target_mjs.write_text(
        "export function processOrder(order) {\n"
        "  const rate = order?.pricing?.taxRate ?? 0;\n"
        "  return { total: order.amount * (1 + rate) };\n"
        "}\n",
        encoding="utf-8",
    )
    wal_db = str(tmp_path / "node.sqlite")
    with WalRingBuffer(db_path=wal_db) as ring:
        ring.record(
            "EXCEPTION",
            {
                "runtime": "node",
                "exception_type": "TypeError",
                "exception_message": "Cannot read properties of undefined (reading 'taxRate')",
                "root_cause": {
                    "filename": str(target_mjs),
                    "function": "processOrder",
                    "lineno": 2,
                    "locals": {"taxRate": None},
                },
                "frames": [{"filename": str(target_mjs), "function": "processOrder", "lineno": 2}],
            },
            status="error",
        )
        code = CrashReproducer(wal_ring=ring).generate()
    assert "result !== undefined || result === undefined" not in code
    assert "Object.keys(reconstructedArgs).length > 1" in code
    repro_mjs = tmp_path / "test_blackbox_reproduce.mjs"
    repro_mjs.write_text(code, encoding="utf-8")
    proc = subprocess.run(["node", "--test", str(repro_mjs)], capture_output=True, text=True)
    assert proc.returncode != 0
    assert "NaN" in (proc.stdout + proc.stderr)


def test_cli_record_direct_py_adds_script_dir_and_strips_wrapper_tb(tmp_path: Path, capsys):
    (tmp_path / "helper.py").write_text("def val():\n    raise ValueError('user boom')\n", encoding="utf-8")
    app = tmp_path / "app.py"
    app.write_text("from helper import val\nprint(val())\n", encoding="utf-8")
    wal_db = str(tmp_path / "wal.sqlite")
    rc = cli_main(["record", "--db", wal_db, "--no-auto-baseline", "--", str(app)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "ValueError: user boom" in captured.err
    assert "ModuleNotFoundError" not in captured.err
    assert "blackbox/recorder/runner.py" not in captured.err


def test_flake_analyzer_ignores_payload_noise_on_deterministic_crash(tmp_path: Path):
    wal_db = str(tmp_path / "det.sqlite")
    with WalRingBuffer(db_path=wal_db) as ring:
        # Single deterministic failing run with port/date/timeout noise in non-error fields
        ring.record("PROCESS_START", {"script": "app.py"}, source="runner")
        ring.record(
            "HTTP_CLIENT",
            {
                "method": "GET",
                "url": "http://127.0.0.1:50234/tax",
                "status_code": 200,
                "response_headers": {"date": "2027-01-01T15:00:00Z"},
            },
            status="ok",
        )
        ring.record(
            "EXCEPTION",
            {
                "exception_type": "ZeroDivisionError",
                "exception_message": "division by zero",
                "root_cause": {
                    "filename": "pricing.py",
                    "function": "calc",
                    "lineno": 10,
                    "code_line": "req = urlopen(url, timeout=5)  # port 502",
                },
            },
            status="error",
        )
        ring.record("PROCESS_EXIT", {"script": "app.py", "exit_code": 1}, source="runner", status="error")

    res = FlakeAnalyzer().analyze_flakiness(wal_path=wal_db, baseline_path=str(tmp_path / "missing.sqlite"))
    assert res["is_flaky"] is False
    assert res["suspect_causes"] == []


def test_multifile_blast_radius_in_autopsy_and_cli(tmp_path: Path, capsys):
    pricing = tmp_path / "pricing.py"
    checkout = tmp_path / "checkout.py"
    pricing.write_text("def apply_tax(x):\n    return x / 0\n", encoding="utf-8")
    checkout.write_text("from pricing import apply_tax\ndef run_checkout(x):\n    return apply_tax(x)\n", encoding="utf-8")

    rc = cli_main(["blast-radius", str(pricing), "--symbol", "apply_tax"])
    assert rc == 0
    radius = json.loads(capsys.readouterr().out)
    assert "run_checkout" in radius["upstream_callers"]

    from blackbox.compiler.autopsy import CausalCrashCompiler
    wal_db = str(tmp_path / "wal.sqlite")
    with WalRingBuffer(db_path=wal_db) as ring:
        # Run 1 has 5 identical queries and Run 2 has 2; scoping to Run 2 must not trigger N+1.
        ring.record("SUBPROCESS_START", {"command": ["python", "app.py"]}, source="runner")
        for i in range(5):
            ring.record("sql_query", {"query": "SELECT * FROM items WHERE id = ?", "params": [i]}, duration_ms=0.2)
        ring.record("SUBPROCESS_EXIT", {"command": ["python", "app.py"], "returncode": 0}, source="runner")
        ring.record("SUBPROCESS_START", {"command": ["python", "app.py"]}, source="runner")
        for i in range(2):
            ring.record("sql_query", {"query": "SELECT * FROM items WHERE id = ?", "params": [i]}, duration_ms=0.2)
        ring.record(
            "EXCEPTION",
            {
                "exception_type": "ZeroDivisionError",
                "exception_message": "division by zero",
                "root_cause": {"filename": str(pricing), "function": "apply_tax", "lineno": 2, "locals": {"x": 1}},
                "frames": [
                    {"filename": str(checkout), "function": "run_checkout", "lineno": 3, "locals": {"x": 1}},
                    {"filename": str(pricing), "function": "apply_tax", "lineno": 2, "locals": {"x": 1}},
                ],
            },
            status="error",
        )
        capsule = CausalCrashCompiler(wal_ring=ring).compile()

    assert "run_checkout" in capsule
    assert "## Performance & N+1 Query Diagnostics" not in capsule
    assert "| `-` |" in capsule
    assert "| `ok` | - | `ok` |" not in capsule


def test_state_differ_normalizes_ephemeral_loopback_ports(tmp_path: Path):
    from blackbox.compiler.state_differ import StateDiffer

    wal_db = str(tmp_path / "wal.sqlite")
    with WalRingBuffer(db_path=wal_db) as ring:
        ring.record("PROCESS_START", {"run_id": "ok-1"})
        ring.record("HTTP_CLIENT", {"method": "GET", "url": "http://127.0.0.1:46855/tax?region=CL", "status_code": 200})
        ring.record("PROCESS_EXIT", {"exit_code": 0})

        ring.record("PROCESS_START", {"run_id": "fail-1"})
        ring.record("HTTP_CLIENT", {"method": "GET", "url": "http://127.0.0.1:45743/tax?region=CL", "status_code": 200})
        ring.record(
            "EXCEPTION",
            {"exception_type": "ZeroDivisionError", "exception_message": "division by zero", "root_cause": {}},
            status="error",
        )
        ring.record("PROCESS_EXIT", {"exit_code": 1}, status="error")

        diff_res = StateDiffer(wal_ring=ring).diff()

    div = diff_res["divergence_point"]
    assert div is not None
    assert div["type"] == "UNCAUGHT_EXCEPTION"


def test_impact_selector_excludes_generated_reproducers(tmp_path: Path):
    from blackbox.ast_engine.impact import ImpactTestSelector

    (tmp_path / "pricing.py").write_text("def calc():\n    return 1\n", encoding="utf-8")
    (tmp_path / "test_pricing.py").write_text("from pricing import calc\ndef test_calc():\n    assert calc() == 1\n", encoding="utf-8")
    (tmp_path / "test_blackbox_reproduce.py").write_text("def test_repro():\n    pass\n", encoding="utf-8")
    (tmp_path / "test_blackbox_reproduce.mjs").write_text("// generated\n", encoding="utf-8")

    found = [Path(p).name for p in ImpactTestSelector(root_dir=str(tmp_path)).discover_test_files()]
    assert "test_pricing.py" in found
    assert "test_blackbox_reproduce.py" not in found
    assert "test_blackbox_reproduce.mjs" not in found


def test_watch_once_persists_snapshot_across_invocations(tmp_path: Path):
    from blackbox.recorder.watcher import SurgicalWatcher

    src = tmp_path / "calc.py"
    tst = tmp_path / "test_calc.py"
    src.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    tst.write_text("from calc import add\ndef test_add():\n    assert add(1, 2) == 3\n", encoding="utf-8")
    db = str(tmp_path / ".blackbox" / "wal.sqlite")

    w1 = SurgicalWatcher(root_dir=str(tmp_path), db_path=db)
    r1 = w1.run_once()
    assert r1["changed_files"] == []
    assert (tmp_path / ".blackbox" / "watch_state.json").is_file()

    # New instance simulates a second CLI --once invocation.
    src.write_text("def add(a, b):\n    # edited\n    return a + b\n", encoding="utf-8")
    w2 = SurgicalWatcher(root_dir=str(tmp_path), db_path=db)
    r2 = w2.run_once()
    assert r2["executed"] is True
    assert r2["passed"] is True
    assert str(src.resolve()) in [str(Path(p).resolve()) for p in r2["changed_files"]]


def test_ui_blast_radius_blocks_outside_workspace(tmp_path: Path):
    import urllib.error
    import urllib.request
    from blackbox.ui.server import create_ui_server

    src = tmp_path / "app.py"
    src.write_text("def hello():\n    return 'hi'\n", encoding="utf-8")
    wal = str(tmp_path / ".blackbox" / "wal.sqlite")
    server = create_ui_server(host="127.0.0.1", port=0, db_path=wal)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/blast-radius?file={src}", timeout=3) as resp:
            assert resp.status == 200
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/blast-radius?file=/etc/passwd", timeout=3)
        assert exc_info.value.code == 403
    finally:
        server.shutdown()
        server.server_close()


def test_stack_manager_security_blocks_and_doctor_uvx(tmp_path: Path, monkeypatch):
    from blackbox.stack import GenesisStackManager

    wal = tmp_path / "ops.sqlite"
    with WalRingBuffer(db_path=str(wal)) as ring:
        ring.record(
            "MCP_TOOL",
            {"tool": "query_sql", "error": "SECURITY BLOCK: DROP forbidden"},
            source="pgsafe-mcp",
            status="error",
        )
    mgr = GenesisStackManager()
    eco = mgr.diagnose_ecosystem(db_path=str(wal))
    assert eco["total_security_blocks"] == 1
    assert eco["servers"]["pgsafe-mcp"]["security_blocks"] == 1

    monkeypatch.setattr("blackbox.stack._find_binary", lambda name: "/fake/venv/bin/blackbox-mcp" if name == "blackbox-mcp" else None)
    doc = mgr.run_doctor(db_path=str(wal), root_dir=str(tmp_path))
    assert doc["runtime"]["uvx_available"] is False
    assert doc["mcp_servers"]["blackbox-mcp"]["installed_on_path"] is True
    assert any("uvx" in w for w in doc["warnings"])
    entries = mgr.build_stack_entries(db_path=str(wal))
    assert entries["blackbox"]["command"] == "/fake/venv/bin/blackbox-mcp"


def test_http_middlewares_redact_query_and_capture_exception():
    import asyncio
    from blackbox.recorder.http_interceptor import BlackboxASGIMiddleware, BlackboxWSGIMiddleware

    ring_wsgi = WalRingBuffer(db_path=":memory:")
    def bad_wsgi(environ, start_response):
        raise KeyError("missing_user")
    mw_wsgi = BlackboxWSGIMiddleware(bad_wsgi, ring_wsgi)
    with pytest.raises(KeyError):
        list(mw_wsgi({"REQUEST_METHOD": "GET", "PATH_INFO": "/crash", "QUERY_STRING": "api_key=wsgi_sec&ok=1"}, lambda *a: None))
    w_http = ring_wsgi.query_recent(limit=5, event_type="http_transaction")[0]
    w_exc = ring_wsgi.query_recent(limit=5, event_type="EXCEPTION")
    assert "wsgi_sec" not in w_http["payload"]["query"]
    assert "[REDACTED]" in w_http["payload"]["query"]
    assert len(w_exc) == 1 and w_exc[0]["payload"]["exception_type"] == "KeyError"
    ring_wsgi.close()

    ring_asgi = WalRingBuffer(db_path=":memory:")
    async def bad_asgi(scope, receive, send):
        raise RuntimeError("asgi boom")
    mw_asgi = BlackboxASGIMiddleware(bad_asgi, ring_asgi)
    async def recv(): return {"type": "http.request", "body": b"", "more_body": False}
    async def send(m): return None
    with pytest.raises(RuntimeError):
        asyncio.run(mw_asgi({"type": "http", "method": "GET", "path": "/boom", "query_string": b"token=asgi_sec", "headers": []}, recv, send))
    a_http = ring_asgi.query_recent(limit=5, event_type="http_transaction")[0]
    a_exc = ring_asgi.query_recent(limit=5, event_type="EXCEPTION")
    assert "asgi_sec" not in a_http["payload"]["query"]
    assert "[REDACTED]" in a_http["payload"]["query"]
    assert len(a_exc) == 1 and a_exc[0]["payload"]["exception_type"] == "RuntimeError"
    ring_asgi.close()


def test_sql_positional_redaction_handles_commas_in_string_literals():
    q = "INSERT INTO secrets (user, api_key, note) VALUES ('comma,in,literal', ?, ?)"
    assert sanitize_sql_params(("sk_real_secret_42", "hello"), query=q) == ("[REDACTED]", "hello")


def test_python_reproducer_supports_relative_package_imports(tmp_path: Path):
    pkg = tmp_path / "mypkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "utils.py").write_text("def multiply(a, b):\n    return a * b\n", encoding="utf-8")
    calc = pkg / "calc.py"
    calc.write_text("from .utils import multiply\ndef compute_ratio(x, divisor):\n    return multiply(x, 2) / divisor\n", encoding="utf-8")
    wal_db = str(tmp_path / "wal.sqlite")
    with WalRingBuffer(db_path=wal_db) as ring:
        ring.record(
            "EXCEPTION",
            {
                "exception_type": "ZeroDivisionError",
                "exception_message": "division by zero",
                "root_cause": {"filename": str(calc), "function": "compute_ratio", "lineno": 3, "locals": {"x": 10, "divisor": 0}},
                "frames": [],
            },
            status="error",
        )
        code = CrashReproducer(wal_ring=ring).generate()
    repro = tmp_path / "test_pkg_repro.py"
    repro.write_text(code, encoding="utf-8")
    proc = subprocess.run([sys.executable, "-m", "pytest", str(repro), "-q"], capture_output=True, text=True)
    assert proc.returncode != 0
    assert "ZeroDivisionError" in (proc.stdout + proc.stderr)
    assert "attempted relative import" not in (proc.stdout + proc.stderr)


def test_autopsy_caps_deep_recursion_frames_and_cli_handles_corrupt_wal(tmp_path: Path, capsys):
    from blackbox.compiler.autopsy import CausalCrashCompiler

    frames = [{"filename": "rec.py", "function": f"f{i}", "lineno": i, "locals": {"n": i}} for i in range(60)]
    md = CausalCrashCompiler().compile(
        exception_data={
            "exception_type": "RecursionError",
            "exception_message": "maximum recursion depth exceeded",
            "root_cause": frames[-1],
            "frames": frames,
        }
    )
    assert "40 intermediate frames omitted" in md

    corrupt = tmp_path / "corrupt.sqlite"
    corrupt.write_bytes(b"NOT_A_VALID_SQLITE_DB_GARBAGE")
    assert cli_main(["autopsy", "--db", str(corrupt)]) == 1
    assert "WAL database error" in capsys.readouterr().err
    assert cli_main(["timeline", "--db", str(corrupt)]) == 1
    assert "WAL database error" in capsys.readouterr().err


def test_subprocess_interceptor_redacts_command_and_bearer_args():
    from blackbox.recorder.process_hook import sanitize_command_and_args

    cmd1, args1 = sanitize_command_and_args("API_KEY=sub_secret_123 echo ok")
    assert "sub_secret_123" not in cmd1
    assert "sub_secret_123" not in args1
    assert "[REDACTED]" in cmd1

    cmd2, args2 = sanitize_command_and_args(["echo", "Authorization: Bearer sub_tok_456", "--password=sub_pw_789"])
    assert cmd2 == "echo"
    joined = " ".join(args2)
    assert "sub_tok_456" not in joined
    assert "sub_pw_789" not in joined
    assert "Bearer [REDACTED]" in joined
    assert "--password=[REDACTED]" in joined


def test_http_middleware_exception_frame_locals_redact_query_string():
    import asyncio
    from blackbox.recorder.http_interceptor import BlackboxASGIMiddleware

    ring = WalRingBuffer(db_path=":memory:")
    async def boom_asgi(scope, receive, send):
        raise ValueError("route boom")
    mw = BlackboxASGIMiddleware(boom_asgi, ring)
    async def recv(): return {"type": "http.request", "body": b"", "more_body": False}
    async def send(m): return None
    with pytest.raises(ValueError):
        asyncio.run(mw({"type": "http", "method": "GET", "path": "/err", "query_string": b"token=fa_err_secret", "headers": []}, recv, send))
    exc_evs = ring.query_recent(limit=5, event_type="EXCEPTION")
    assert len(exc_evs) == 1
    assert "fa_err_secret" not in json.dumps(exc_evs[0]["payload"])
    ring.close()



