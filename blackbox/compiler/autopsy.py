"""
Genesis Blackbox: Causal Crash Compiler
Synthesizes runtime WAL ring-buffer events, deep exception state,
AST blast-radius graph, and git history to emit a deterministic `.blackbox.md` Autopsy Capsule.
"""

import os
import time
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from ..recorder.wal_ring import WalRingBuffer
from ..ast_engine.graph import CodebaseGraph
from .perf_detector import PerformanceDetector


def _scope_events_to_latest_run(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Scopes newest-first WAL events to the most recent run when lifecycle markers exist."""
    scoped: List[Dict[str, Any]] = []
    saw_start = False
    for ev in events:
        scoped.append(ev)
        if ev.get("event_type") in ("PROCESS_START", "SUBPROCESS_START"):
            saw_start = True
            break
    return scoped if saw_start else events


class CausalCrashCompiler:
    """
    Compiles deterministic, token-compact autopsy reports engineered
    for autonomous AI coding agents to fix complex failures on the first attempt.
    """

    def __init__(
        self,
        wal_ring: Optional[WalRingBuffer] = None,
        ast_graph: Optional[CodebaseGraph] = None,
        resource_peak_threshold_kb: float = 65536.0,
        resource_delta_threshold_kb: float = 16384.0,
    ):
        self.wal_ring = wal_ring
        self.ast_graph = ast_graph or CodebaseGraph()
        self.resource_peak_threshold_kb = float(resource_peak_threshold_kb)
        self.resource_delta_threshold_kb = float(resource_delta_threshold_kb)

    def compile(
        self,
        exception_data: Optional[Dict[str, Any]] = None,
        recent_events_count: int = 25
    ) -> str:
        """
        Compiles .blackbox.md markdown capsule.
        If exception_data is None, attempts to extract the latest exception from WAL.
        """
        crash_timestamp: Optional[float] = None
        crash_trace_id: Optional[str] = None

        # 1. Resolve exception data from WAL if not provided
        if exception_data is None and self.wal_ring:
            recent_exceptions = self.wal_ring.query_recent(limit=5, event_type="EXCEPTION")
            if recent_exceptions:
                latest_exc_event = recent_exceptions[0]
                exception_data = latest_exc_event.get("payload")
                crash_timestamp = latest_exc_event.get("timestamp")
                crash_trace_id = latest_exc_event.get("trace_id")

        if not exception_data:
            # Handle case where no exception was captured
            return self._compile_empty_or_healthy_capsule(recent_events_count)

        if not crash_trace_id and isinstance(exception_data, dict):
            crash_trace_id = exception_data.get("trace_id") or (exception_data.get("root_cause") or {}).get("trace_id")

        exc_type = exception_data.get("exception_type", "UnknownException")
        exc_msg = exception_data.get("exception_message", "")
        root_cause = exception_data.get("root_cause") or {}
        frames = exception_data.get("frames", [])

        if crash_timestamp is None:
            crash_timestamp = exception_data.get("timestamp", time.time())
        ts_str = datetime.fromtimestamp(crash_timestamp, tz=timezone.utc).isoformat()

        # 2. Extract recent execution events from flight recorder
        recent_events: List[Dict[str, Any]] = []
        perf_events: List[Dict[str, Any]] = []
        if self.wal_ring:
            perf_events = self.wal_ring.query_recent(limit=max(recent_events_count, 100))
            recent_events = perf_events[:recent_events_count]

        def _matches_crash_trace(ev: Dict[str, Any]) -> bool:
            if not crash_trace_id:
                return False
            if ev.get("trace_id") == crash_trace_id:
                return True
            p = ev.get("payload")
            return isinstance(p, dict) and p.get("trace_id") == crash_trace_id

        if crash_trace_id and recent_events:
            # Prioritize events sharing the crash trace_id while preserving relative order
            same_trace = [e for e in recent_events if _matches_crash_trace(e)]
            other_trace = [e for e in recent_events if not _matches_crash_trace(e)]
            recent_events = same_trace + other_trace

        # Classify recent events
        http_events: List[Dict[str, Any]] = []
        sql_events: List[Dict[str, Any]] = []
        subprocess_events: List[Dict[str, Any]] = []
        mcp_events: List[Dict[str, Any]] = []
        resource_events: List[Dict[str, Any]] = []
        other_events: List[Dict[str, Any]] = []

        for e in recent_events:
            etype = e.get("event_type", "")
            if etype in ("HTTP_REQ", "HTTP_CLIENT", "HTTP_RESP", "http_transaction"):
                http_events.append(e)
            elif etype in ("SQL_QUERY", "SQL_EXEC", "sql_query"):
                sql_events.append(e)
            elif etype in ("SUBPROCESS", "subprocess", "SUBPROCESS_START", "SUBPROCESS_EXIT"):
                subprocess_events.append(e)
            elif etype == "MCP_TOOL":
                mcp_events.append(e)
            elif etype == "RESOURCE_PROFILE":
                resource_events.append(e)
            elif etype != "EXCEPTION":
                other_events.append(e)

        perf_source = (
            [e for e in perf_events if _matches_crash_trace(e)]
            if crash_trace_id
            else _scope_events_to_latest_run(perf_events)
        )
        n_plus_one_findings = PerformanceDetector().detect_n_plus_one(perf_source)
        if perf_events:
            all_resources = [e for e in perf_events if e.get("event_type") == "RESOURCE_PROFILE"]
            if all_resources:
                trace_resources = (
                    [e for e in all_resources if _matches_crash_trace(e)]
                    if crash_trace_id
                    else []
                )
                resource_events = trace_resources or all_resources

        # Skip system roots so parse_directory never walks / or /tmp.
        blast_radius: Dict[str, Any] = {}
        target_fn = root_cause.get("function")
        culprit_file = root_cause.get("filename")

        if target_fn and self.ast_graph:
            _skip_roots = {"/", "/tmp", "/var/tmp", os.path.expanduser("~")}
            for fr in frames:
                fr_file = fr.get("filename")
                if fr_file and os.path.isfile(fr_file) and not any(
                    lib in fr_file for lib in ("lib/python", "site-packages", "/usr/")
                ):
                    self.ast_graph.parse_file(fr_file)
            if culprit_file and os.path.isfile(culprit_file):
                culprit_dir = os.path.dirname(os.path.abspath(culprit_file))
                if culprit_dir not in _skip_roots and os.path.isdir(culprit_dir):
                    self.ast_graph.parse_directory(culprit_dir, max_files=80)
            blast_radius = self.ast_graph.get_blast_radius(
                target_function=target_fn,
                file_path=culprit_file if culprit_file and os.path.exists(culprit_file) else None
            )

        # 4. Extract recent git diff for involved files
        involved_files = []
        for f in frames:
            fname = f.get("filename")
            if fname and os.path.isfile(fname) and fname not in involved_files:
                involved_files.append(fname)

        git_diff_text = ""
        if involved_files:
            git_diff_text = self.ast_graph.get_git_diff(involved_files)

        # 5. Assemble .blackbox.md Markdown Capsule
        md = []
        md.append("# 🚨 BLACKBOX CRASH AUTOPSY CAPSULE")
        md.append(f"**Exception:** `{exc_type}`: {exc_msg}")
        md.append(f"**Timestamp (UTC):** `{ts_str}`")
        if crash_trace_id:
            md.append(f"**Trace ID:** `{crash_trace_id}`")
        if culprit_file:
            md.append(f"**Culprit File:** `{culprit_file}` (Line {root_cause.get('lineno')})")
        if target_fn:
            md.append(f"**Culprit Function:** `{target_fn}()`")
        if root_cause.get("code_line"):
            md.append(f"**Culprit Statement:** `{root_cause.get('code_line').strip()}`")
        md.append("")

        md.append("## 1. Local Variable State at Crash Time")
        locals_dict = root_cause.get("locals", {})
        if locals_dict:
            md.append("| Variable | Value |")
            md.append("|---|---|")
            for k, v in locals_dict.items():
                key_cell = str(k).replace("\n", " ").replace("|", "\\|")
                val_str = str(v).replace("\n", " ")
                if len(val_str) > 80:
                    val_str = val_str[:77] + "..."
                val_cell = val_str.replace("|", "\\|")
                md.append(f"| `{key_cell}` | `{val_cell}` |")
        else:
            md.append("*No local variable bindings captured for root cause frame.*")
        md.append("")

        # Section 2: AST Blast-Radius Impact
        if blast_radius and blast_radius.get("total_blast_radius", 0) > 0:
            md.append("## 2. AST Blast-Radius Impact")
            md.append(f"- **Target Function:** `{blast_radius.get('target')}`")
            upstream = blast_radius.get("upstream_callers", [])
            downstream = blast_radius.get("downstream_callees", [])
            md.append(f"- **Upstream Callers ({len(upstream)}):** {', '.join(f'`{c}`' for c in upstream) or 'None'}")
            md.append(f"- **Downstream Callees ({len(downstream)}):** {', '.join(f'`{c}`' for c in downstream) or 'None'}")
            md.append(f"- **Total Impacted Symbols:** `{blast_radius.get('total_blast_radius')}`")
            md.append("")

        # Section 3: Flight Recorder Timeline (Preceding Events)
        md.append("## 3. Flight Recorder Timeline (Preceding Events)")
        if http_events:
            md.append("### Recent HTTP Transactions")
            md.append("| Method | Path | Status | Latency | Source | Details |")
            md.append("|---|---|---|---|---|---|")
            for h in reversed(http_events[:8]):
                p = h.get("payload") or {}
                if isinstance(p, dict):
                    method = p.get("method", "GET")
                    path = p.get("path", p.get("url", "/"))
                    status = p.get("status_code", h.get("status", "ok"))
                    lat = f"{h.get('duration_ms', 0):.2f}ms" if h.get("duration_ms") is not None else "-"
                    summary = p.get("query", p.get("body_preview", "-"))
                else:
                    method = "REQ"
                    path = str(p)[:30]
                    status = h.get("status", "ok")
                    lat = "-"
                    summary = "-"
                md.append(f"| `{method}` | `{path}` | `{status}` | {lat} | `{h.get('source', '')}` | {summary} |")
            md.append("")

        if sql_events:
            md.append("### Preceding SQL Queries")
            md.append("| Status | Latency | Query | Bind Params (Sanitized) | Rows |")
            md.append("|---|---|---|---|---|")
            for s in reversed(sql_events[:8]):
                p = s.get("payload") or {}
                if isinstance(p, dict):
                    query = str(p.get("query", p.get("sql", ""))).replace("\n", " ").strip()
                    if len(query) > 60:
                        query = query[:57] + "..."
                    params = str(p.get("params", "-")).replace("\n", " ")
                    if len(params) > 40:
                        params = params[:37] + "..."
                    rows = p.get("rows_affected", "-")
                    lat = f"{s.get('duration_ms', 0):.2f}ms" if s.get("duration_ms") is not None else "-"
                else:
                    query = str(p)[:50]
                    params = "-"
                    rows = "-"
                    lat = "-"
                md.append(f"| `{s.get('status', 'ok')}` | {lat} | `{query}` | `{params}` | {rows} |")
            md.append("")

        if subprocess_events:
            md.append("### Recent Subprocess Executions")
            md.append("| Command | Args | Exit Code | Latency | Status | Stderr / Details |")
            md.append("|---|---|---|---|---|---|")
            for sub in reversed(subprocess_events[:8]):
                p = sub.get("payload") or {}
                if isinstance(p, dict):
                    cmd = p.get("command", "-")
                    args_val = str(p.get("args", "-"))
                    if len(args_val) > 40:
                        args_val = args_val[:37] + "..."
                    raw_rc = p.get("returncode", p.get("exit_code"))
                    retcode = "-" if raw_rc is None else raw_rc
                    lat = f"{sub.get('duration_ms', 0):.2f}ms" if sub.get("duration_ms") is not None else "-"
                    status = sub.get("status", "ok")
                    stderr_val = str(p.get("stderr") or "-").replace("\n", " ")
                    if len(stderr_val) > 40:
                        stderr_val = stderr_val[:37] + "..."
                else:
                    cmd = str(p)[:20]
                    args_val = "-"
                    retcode = "-"
                    lat = "-"
                    status = sub.get("status", "ok")
                    stderr_val = "-"
                md.append(f"| `{cmd}` | `{args_val}` | `{retcode}` | {lat} | `{status}` | {stderr_val} |")
            md.append("")

        if mcp_events:
            md.append("### Recent MCP Tool Invocations")
            md.append("| Tool | Source | Status | Latency | Error / Details |")
            md.append("|---|---|---|---|---|")
            for m in reversed(mcp_events[:8]):
                p = m.get("payload") if isinstance(m.get("payload"), dict) else {}
                tool_name = p.get("tool", "-")
                src = m.get("source", "-")
                status = m.get("status", "ok")
                lat = f"{m.get('duration_ms', 0):.2f}ms" if m.get("duration_ms") is not None else "-"
                detail = str(p.get("error") or p.get("session_id") or "-").replace("\n", " ")
                if len(detail) > 50:
                    detail = detail[:47] + "..."
                md.append(f"| `{tool_name}` | `{src}` | `{status}` | {lat} | `{detail}` |")
            md.append("")

        if recent_events:
            md.append("### Chronological Event Stream")
            md.append("| Seq | Event Type | Source | Status | Payload |")
            md.append("|---|---|---|---|---|")
            for e in reversed(recent_events[:10]):
                eid = e.get("id")
                etype = e.get("event_type")
                esrc = e.get("source")
                estatus = e.get("status")
                trace_badge = " [trace]" if _matches_crash_trace(e) else ""
                payload = str(e.get("payload"))
                if len(payload) > 60:
                    payload = payload[:57] + "..."
                md.append(f"| #{eid} | `{etype}`{trace_badge} | `{esrc}` | `{estatus}` | {payload} |")
            md.append("")
        else:
            md.append("*No preceding events found in WAL.*")
            md.append("")

        if len(frames) > 1:
            md.append("## 4. Execution Stack Trace Frames")
            if len(frames) > 25:
                indexed_frames = (
                    [(i, frames[i]) for i in range(5)]
                    + [(-1, None)]
                    + [(i, frames[i]) for i in range(len(frames) - 15, len(frames))]
                )
                omitted_count = len(frames) - 20
            else:
                indexed_frames = list(enumerate(frames))
                omitted_count = 0
            for i, f in indexed_frames:
                if i == -1 or f is None:
                    md.append(f"> *... {omitted_count} intermediate frames omitted for compactness ...*")
                    md.append("")
                    continue
                is_culprit = " (CRASH POINT)" if f == root_cause else ""
                md.append(f"### Frame {i + 1}: `{f.get('function')}()` in `{f.get('filename')}:{f.get('lineno')}`{is_culprit}")
                if f.get("code_line"):
                    fn_name = str(f.get("filename", ""))
                    if fn_name.endswith((".ts", ".tsx")):
                        lang = "typescript"
                    elif fn_name.endswith((".js", ".jsx", ".mjs", ".cjs")):
                        lang = "javascript"
                    else:
                        lang = "python"
                    md.append(f"```{lang}\n{f.get('code_line').strip()}\n```")
                f_locals = f.get("locals", {})
                if f_locals and f != root_cause:
                    sample_locals = list(f_locals.items())[:5]
                    local_strs = [f"`{k}` = `{str(v)[:30]}`" for k, v in sample_locals]
                    md.append(f"- **Locals:** {', '.join(local_strs)}")
                md.append("")

        if git_diff_text:
            md.append("## 5. Recent Git Diff in Involved Files")
            md.append("```diff")
            md.append(git_diff_text)
            md.append("```")
            md.append("")

        if n_plus_one_findings:
            md.append("## Performance & N+1 Query Diagnostics")
            md.append("| SQL Fingerprint | Executions | Total Latency | Trace ID | Sample Query |")
            md.append("|---|---|---|---|---|")
            for item in n_plus_one_findings:
                fp_cell = item["fingerprint"].replace("|", "\\|")
                sample_cell = item["sample_query"][:60].replace("|", "\\|")
                tid_cell = item.get("trace_id") or "-"
                md.append(
                    f"| `{fp_cell}` | `{item['count']}x` | `{item['total_duration_ms']:.2f}ms` | `{tid_cell}` | `{sample_cell}` |"
                )
            md.append("")

        if resource_events:
            md.extend(self._render_resource_footprint_section(resource_events))

        # Section 6: Suggested Fix Mandate
        md.append("## 6. Suggested Fix Mandate")
        md.append("1. Validate incoming state and preconditions before executing the culprit statement.")
        if target_fn:
            md.append(f"2. Ensure any change to `{target_fn}` maintains compatibility with upstream callers: {', '.join(f'`{c}`' for c in blast_radius.get('upstream_callers', [])) or 'None'}.")
        md.append("3. Execute unit tests immediately to verify causal resolution without regressions.")
        md.append("")

        return "\n".join(md)

    def _compile_empty_or_healthy_capsule(self, recent_events_count: int) -> str:
        recent_events: List[Dict[str, Any]] = []
        if self.wal_ring:
            recent_events = self.wal_ring.query_recent(limit=recent_events_count)

        operational_types = ("SQL_QUERY", "SQL_EXEC", "HTTP_CLIENT", "HTTP_REQ", "SUBPROCESS", "MCP_TOOL")
        error_events = [
            e for e in recent_events
            if e.get("status") == "error" and e.get("event_type") in operational_types
        ]

        md = []
        if error_events:
            latest_err = error_events[0]
            err_payload = latest_err.get("payload") if isinstance(latest_err.get("payload"), dict) else {}
            err_summary = (
                err_payload.get("error")
                or err_payload.get("query")
                or err_payload.get("command")
                or str(latest_err.get("payload", ""))
            )
            md.append("# ⚠️ BLACKBOX OPERATIONAL INCIDENT CAPSULE")
            md.append(f"**Operational Failure:** `{latest_err.get('event_type')}` from `{latest_err.get('source')}`")
            if err_payload.get("tool"):
                md.append(f"**Failing Tool:** `{err_payload.get('tool')}`")
            md.append(f"**Error Detail:** `{err_summary}`")
            md.append(f"**Total Recent Events:** {len(recent_events)} ({len(error_events)} error event(s))")
        else:
            md.append("# BLACKBOX EXECUTION TIMELINE (NO CRASH RECORDED)")
            md.append(f"**Total Recent Events:** {len(recent_events)}")
        md.append("")
        if recent_events:
            md.append("| ID | Event Type | Source | Status | Duration | Summary |")
            md.append("|---|---|---|---|---|---|")
            for e in reversed(recent_events):
                dur = f"{e.get('duration_ms', 0):.2f}ms" if e.get("duration_ms") is not None else "-"
                payload_str = str(e.get("payload", ""))
                if len(payload_str) > 60:
                    payload_str = payload_str[:57] + "..."
                md.append(f"| #{e.get('id')} | `{e.get('event_type')}` | `{e.get('source')}` | `{e.get('status')}` | {dur} | {payload_str} |")
        else:
            md.append("*No events recorded in flight recorder.*")
        md.append("")
        return "\n".join(md)

    def _render_resource_footprint_section(self, resource_events: List[Dict[str, Any]]) -> List[str]:
        lines: List[str] = ["## Resource & Memory Footprint"]
        lines.append("| Scope | Current (KiB) | Peak (KiB) | Delta (KiB) | Open FDs | Status |")
        lines.append("|---|---|---|---|---|---|")
        latest_allocations: List[Dict[str, Any]] = []
        for idx, ev in enumerate(resource_events):
            p = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
            label = str(p.get("label") or ev.get("source") or "run")
            cur_kb = float(p.get("current_kb") or 0.0)
            peak_kb = float(p.get("peak_kb") or 0.0)
            delta_kb = float(p.get("delta_kb") or 0.0)
            open_fds = p.get("open_fds")
            fd_cell = str(open_fds) if open_fds is not None else "-"
            exceeded = (
                bool(p.get("threshold_exceeded"))
                or peak_kb >= self.resource_peak_threshold_kb
                or delta_kb >= self.resource_delta_threshold_kb
            )
            status_cell = "ALERT (threshold exceeded)" if exceeded else "ok"
            lines.append(
                f"| `{label}` | `{cur_kb:.2f}` | `{peak_kb:.2f}` | `{delta_kb:+.2f}` | `{fd_cell}` | `{status_cell}` |"
            )
            if idx == 0 and isinstance(p.get("top_allocations"), list):
                latest_allocations = p["top_allocations"]

        if latest_allocations:
            lines.append("")
            lines.append("### Top Memory Allocation Sites")
            lines.append("| File | Line | Size (KiB) | Allocations |")
            lines.append("|---|---|---|---|")
            for site in latest_allocations[:5]:
                fn = str(site.get("file", "<unknown>")).replace("|", "\\|")
                ln = int(site.get("line", site.get("lineno", 0)) or 0)
                sz = float(site.get("size_kb", 0.0) or 0.0)
                cnt = int(site.get("count", 0) or 0)
                lines.append(f"| `{fn}` | `{ln}` | `{sz:.2f}` | `{cnt}` |")
        lines.append("")
        return lines

