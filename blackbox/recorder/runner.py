"""
Genesis Blackbox: Subprocess & Script Execution Runner
Injects flight recorder WAL ring-buffer and exception hook into execution environments.
"""

import os
import sys
import runpy
import shutil
import tempfile
import subprocess
from contextlib import ExitStack
from typing import Optional
from .wal_ring import WalRingBuffer
from .exception_hook import ExceptionHook
from .process_hook import SubprocessInterceptor
from .baseline import BaselineManager
from .egress_mocker import EgressMocker
from .resource_profiler import ResourceProfiler
from .sql_interceptor import SqlInterceptor


_BOOTSTRAP_SITECUSTOMIZE = """import atexit
import importlib.machinery
import importlib.util
import os
import sys

_bb_dir = os.path.dirname(os.path.abspath(__file__))
_db_path = os.environ.get("BLACKBOX_DB_PATH")
if _db_path and not os.environ.get("_BLACKBOX_CHILD_ATTACHED"):
    os.environ["_BLACKBOX_CHILD_ATTACHED"] = "1"
    try:
        from blackbox.recorder.wal_ring import WalRingBuffer
        from blackbox.recorder.exception_hook import install_exception_hook, uninstall_exception_hook
        from blackbox.recorder.process_hook import SubprocessInterceptor
        from blackbox.recorder.egress_mocker import EgressMocker
        from blackbox.recorder.sql_interceptor import SqlInterceptor
        from blackbox.recorder.resource_profiler import ResourceProfiler

        _ring = WalRingBuffer(db_path=_db_path)
        install_exception_hook(wal_ring=_ring)
        SubprocessInterceptor.install_global(wal_ring=_ring)

        _egress = None
        if os.environ.get("BLACKBOX_EGRESS", "1") != "0":
            _egress = EgressMocker(wal_ring=_ring).install()

        _sql_hooked = False
        if os.environ.get("BLACKBOX_SQL", "0") == "1":
            SqlInterceptor.install_sqlite3_global(_ring)
            _sql_hooked = True

        _prof_ctx = None
        if os.environ.get("BLACKBOX_PROFILE", "0") == "1":
            _prof_ctx = ResourceProfiler().profile_scope(wal_ring=_ring, label="subprocess")
            _prof_ctx.__enter__()

        def _cleanup():
            try:
                if _prof_ctx is not None:
                    _prof_ctx.__exit__(None, None, None)
                if _sql_hooked:
                    SqlInterceptor.uninstall_sqlite3_global()
                if _egress is not None:
                    _egress.uninstall()
                uninstall_exception_hook()
                SubprocessInterceptor.uninstall()
                _ring.close()
            except Exception:
                pass

        atexit.register(_cleanup)
    except Exception:
        pass

# Chain any downstream sitecustomize.py present on sys.path
_remaining = [p for p in sys.path if os.path.abspath(p or ".") != _bb_dir]
_spec = importlib.machinery.PathFinder.find_spec("sitecustomize", _remaining)
if _spec and _spec.loader and _spec.origin != __file__:
    _mod = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)
"""


def _finalize_run_baseline(
    exit_code: int,
    db_path: str,
    auto_baseline: bool,
    baseline_path: Optional[str],
    autopsy_path: Optional[str],
    start_event_id: int,
) -> None:
    """Promotes clean runs to baseline or writes divergence artifacts when a baseline exists."""
    if not db_path or db_path == ":memory:":
        return
    target_baseline = baseline_path or BaselineManager.default_baseline_path(db_path)
    if exit_code == 0:
        if auto_baseline:
            BaselineManager.promote_to_baseline(
                wal_path=db_path,
                baseline_path=target_baseline,
                since_event_id=start_event_id,
            )
        return

    if os.path.isfile(target_baseline):
        proj_dir = BaselineManager.default_project_dir(db_path)
        target_autopsy = autopsy_path or os.path.join(proj_dir, ".blackbox.md")
        try:
            from ..compiler.autopsy import CausalCrashCompiler
            with WalRingBuffer(db_path=db_path) as ring:
                compiler = CausalCrashCompiler(wal_ring=ring)
                capsule = compiler.compile()
            os.makedirs(os.path.dirname(os.path.abspath(target_autopsy)) or ".", exist_ok=True)
            with open(target_autopsy, "w", encoding="utf-8") as f_aut:
                f_aut.write(capsule)
        except Exception:
            pass
        BaselineManager.write_baseline_divergence(
            wal_path=db_path,
            baseline_path=target_baseline,
            autopsy_path=target_autopsy,
        )


def run_target(
    cmd_args,
    db_path: str = ".blackbox/wal.sqlite",
    auto_baseline: bool = True,
    baseline_path: Optional[str] = None,
    autopsy_path: Optional[str] = None,
    capture_egress: bool = True,
    profile_resources: bool = False,
    capture_sql: bool = False,
) -> int:
    """Executes target script or command with automatic Blackbox flight recorder attached."""
    if not cmd_args:
        print("[Genesis-Blackbox] Error: No target command provided.", file=sys.stderr)
        return 1

    ring = WalRingBuffer(db_path=db_path)
    prev = ring.query_recent(limit=1)
    start_event_id = prev[0]["id"] if prev else 0
    target = cmd_args[0]

    if target.endswith(".py") and os.path.isfile(target):
        hook = ExceptionHook(wal_ring=ring)
        hook.install()
        SubprocessInterceptor.install_global(wal_ring=ring)
        egress_mocker = EgressMocker(wal_ring=ring).install() if capture_egress else None
        if capture_sql:
            SqlInterceptor.install_sqlite3_global(ring)
        orig_argv = sys.argv[:]
        orig_sys_path = sys.path[:]
        script_dir = os.path.dirname(os.path.abspath(target))
        if script_dir and script_dir not in sys.path:
            sys.path.insert(0, script_dir)
        sys.argv = list(cmd_args)
        ring.record(event_type="PROCESS_START", payload={"script": target, "argv": cmd_args}, source="blackbox_runner")
        exit_code = 1
        try:
            with ExitStack() as stack:
                if profile_resources:
                    stack.enter_context(
                        ResourceProfiler().profile_scope(wal_ring=ring, label=os.path.basename(target))
                    )
                runpy.run_path(target, run_name="__main__")
            ring.record(event_type="PROCESS_EXIT", payload={"script": target, "exit_code": 0}, source="blackbox_runner")
            exit_code = 0
            return 0
        except SystemExit as se:
            code = se.code if isinstance(se.code, int) else (0 if se.code is None else 1)
            ring.record(event_type="PROCESS_EXIT", payload={"script": target, "exit_code": code}, source="blackbox_runner")
            exit_code = code
            return code
        except BaseException as exc:
            hook.handle_exception(type(exc), exc, exc.__traceback__)
            ring.record(event_type="PROCESS_EXIT", payload={"script": target, "exit_code": 1}, source="blackbox_runner", status="error")
            exit_code = 1
            raise
        finally:
            sys.argv = orig_argv
            sys.path[:] = orig_sys_path
            if capture_sql:
                SqlInterceptor.uninstall_sqlite3_global()
            if egress_mocker is not None:
                egress_mocker.uninstall()
            hook.uninstall()
            SubprocessInterceptor.uninstall()
            ring.close()
            _finalize_run_baseline(
                exit_code=exit_code,
                db_path=db_path,
                auto_baseline=auto_baseline,
                baseline_path=baseline_path,
                autopsy_path=autopsy_path,
                start_event_id=start_event_id,
            )

    bootstrap_dir = tempfile.mkdtemp(prefix="blackbox_boot_")
    spool_path = None
    exit_code = 1
    try:
        site_path = os.path.join(bootstrap_dir, "sitecustomize.py")
        with open(site_path, "w", encoding="utf-8") as f_boot:
            f_boot.write(_BOOTSTRAP_SITECUSTOMIZE)

        env = os.environ.copy()
        env.pop("_BLACKBOX_CHILD_ATTACHED", None)
        env["BLACKBOX_DB_PATH"] = os.path.abspath(db_path)
        env["BLACKBOX_EGRESS"] = "1" if capture_egress else "0"
        env["BLACKBOX_PROFILE"] = "1" if profile_resources else "0"
        env["BLACKBOX_SQL"] = "1" if capture_sql else "0"
        pkg_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        existing_pp = env.get("PYTHONPATH", "")
        path_parts = [bootstrap_dir, pkg_dir] + ([existing_pp] if existing_pp else [])
        env["PYTHONPATH"] = os.pathsep.join(path_parts)

        # Prepare Node.js preload hook alongside Python sitecustomize
        from .node_preload import write_node_preload_script, ingest_node_spool
        preload_path = write_node_preload_script(bootstrap_dir)
        spool_path = os.path.join(bootstrap_dir, "blackbox_node_spool.jsonl")
        env["BLACKBOX_NODE_SPOOL"] = spool_path

        existing_node_opts = env.get("NODE_OPTIONS", "")
        escaped_preload = preload_path.replace("\\", "\\\\").replace('"', '\\"')
        req_opt = f'--require "{escaped_preload}"'
        env["NODE_OPTIONS"] = f"{req_opt} {existing_node_opts}".strip()

        start_eid = ring.record(event_type="SUBPROCESS_START", payload={"command": cmd_args}, source="blackbox_runner")
        is_node = any(
            cmd_args[0].endswith(x)
            for x in ("node", "npm", "npx", "yarn", "pnpm", "bun", "deno", "tsx", "ts-node")
        ) or any(
            cmd_args[0].endswith(ext)
            for ext in (".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs")
        )

        try:
            if is_node:
                proc = subprocess.run(cmd_args, env=env, capture_output=True, text=True)
                if proc.stdout:
                    sys.stdout.write(proc.stdout)
                    sys.stdout.flush()
                if proc.stderr:
                    sys.stderr.write(proc.stderr)
                    sys.stderr.flush()
                status = "ok" if proc.returncode == 0 else "error"
                # Ingest spooled Node events before SUBPROCESS_EXIT so StateDiffer keeps them inside this run.
                ingest_node_spool(spool_path, ring)

                if proc.returncode != 0 and proc.stderr:
                    recent_excs = [e for e in ring.query_recent(limit=10, event_type="EXCEPTION") if e.get("id", 0) > start_eid]
                    if not recent_excs:
                        from ..ast_engine.polyglot import parse_v8_stack_trace
                        v8_exc = parse_v8_stack_trace(proc.stderr)
                        if v8_exc:
                            ring.record(
                                event_type="EXCEPTION",
                                payload=v8_exc,
                                source="node_runner",
                                status="error"
                            )
                ring.record(
                    event_type="SUBPROCESS_EXIT",
                    payload={"command": cmd_args, "returncode": proc.returncode},
                    source="blackbox_runner",
                    status=status
                )
                exit_code = proc.returncode
                return proc.returncode
            else:
                proc = subprocess.run(cmd_args, env=env)
                ingest_node_spool(spool_path, ring)
                ring.record(
                    event_type="SUBPROCESS_EXIT",
                    payload={"command": cmd_args, "returncode": proc.returncode},
                    source="blackbox_runner",
                    status="ok" if proc.returncode == 0 else "error"
                )
                exit_code = proc.returncode
                return proc.returncode
        except Exception as e:
            ring.record(
                event_type="SUBPROCESS_ERROR",
                payload={"command": cmd_args, "error": str(e)},
                source="blackbox_runner",
                status="error"
            )
            print(f"[Genesis-Blackbox] Execution failed: {e}", file=sys.stderr)
            exit_code = 1
            return 1
    finally:
        try:
            from .node_preload import ingest_node_spool
            ingest_node_spool(spool_path, ring)
        except Exception:
            pass
        ring.close()
        shutil.rmtree(bootstrap_dir, ignore_errors=True)
        _finalize_run_baseline(
            exit_code=exit_code,
            db_path=db_path,
            auto_baseline=auto_baseline,
            baseline_path=baseline_path,
            autopsy_path=autopsy_path,
            start_event_id=start_event_id,
        )
