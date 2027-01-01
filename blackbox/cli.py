"""
Genesis Blackbox CLI Interface
Usage:
  blackbox record -- <command>
  blackbox autopsy [--db <wal_path>] [--output .blackbox.md]
  blackbox blast-radius <file_path> [--symbol <func_or_class>]
  blackbox timeline [--limit 20] [--db <wal_path>]
"""

import os
import sys
import json
import sqlite3
import argparse
import traceback
from typing import List, Optional
from . import __version__
from .recorder.wal_ring import WalRingBuffer
from .recorder.runner import run_target
from .ast_engine.graph import CodebaseGraph
from .compiler.autopsy import CausalCrashCompiler
from .compiler.reproducer import CrashReproducer
from .compiler.verifier import CausalVerifier




def main(argv: Optional[List[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]

    parser = argparse.ArgumentParser(
        prog="blackbox",
        description="Genesis Blackbox: Flight Recorder & AST Blast-Radius Engine",
    )
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"genesis-blackbox {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcommand: record
    rec_parser = subparsers.add_parser("record", help="Execute command or record event into flight recorder")
    rec_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL ring-buffer database")
    rec_parser.add_argument("--no-auto-baseline", action="store_true", default=False, help="Disable automatic promotion of clean runs to baseline WAL")
    rec_parser.add_argument("--profile", action="store_true", default=False, help="Enable stdlib ResourceProfiler (tracemalloc + FD) capture")
    rec_parser.add_argument("--no-egress-mock", action="store_true", default=False, help="Disable automatic outbound HTTP egress recording")
    rec_parser.add_argument("--capture-sql", action="store_true", default=False, help="Automatically trace global sqlite3 connections")
    rec_parser.add_argument("--type", help="Manual event type (HTTP_REQ, SQL_QUERY, LOG, etc.)")
    rec_parser.add_argument("--payload", help="JSON payload string for manual recording")
    rec_parser.add_argument("--source", default="cli", help="Source identifier")
    rec_parser.add_argument("target_command", nargs=argparse.REMAINDER, help="Target command to execute with flight recorder")

    # Subcommand: autopsy
    auto_parser = subparsers.add_parser("autopsy", help="Compile crash autopsy capsule (.blackbox.md)")
    auto_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database")
    auto_parser.add_argument("--output", default=".blackbox.md", help="Output file path (default: .blackbox.md)")

    # Subcommand: blast-radius
    blast_parser = subparsers.add_parser("blast-radius", help="Calculate blast radius of a symbol or file")
    blast_parser.add_argument("file_path", nargs="?", default="", help="Source python file to analyze")
    blast_parser.add_argument("--file", help="Source python file (alternative to positional)")
    blast_parser.add_argument("--symbol", help="Target function or class name")
    blast_parser.add_argument("--function", help="Target function name (alias for --symbol)")

    # Subcommand: timeline
    time_parser = subparsers.add_parser("timeline", help="Display recent flight recorder timeline")
    time_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database")
    time_parser.add_argument("--limit", type=int, default=20, help="Maximum events to display")

    # Subcommand: ui
    ui_parser = subparsers.add_parser("ui", help="Launch local timeline & crash autopsy web visualizer")
    ui_parser.add_argument("--host", default="127.0.0.1", help="Host address (default: 127.0.0.1)")
    ui_parser.add_argument("--port", type=int, default=8765, help="Port to listen on (default: 8765)")
    ui_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database (default: .blackbox/wal.sqlite)")
    ui_parser.add_argument("--no-browser", action="store_true", help="Do not automatically open browser")

    # Subcommand: reproduce
    rep_parser = subparsers.add_parser("reproduce", help="Synthesize standalone crash reproduction test script")
    rep_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database")
    rep_parser.add_argument("--output", default=None, help="Output test file path (default: test_blackbox_reproduce.py, or .mjs for Node crashes)")

    # Subcommand: init-rules
    rules_parser = subparsers.add_parser("init-rules", help="Initialize agent instructions template (Cursor, Claude, Windsurf)")
    rules_parser.add_argument("--type", choices=["cursor", "claude", "windsurf"], default="cursor", help="Target agent rule type")
    rules_parser.add_argument("--output", help="Custom destination path")

    # Subcommand: verify
    ver_parser = subparsers.add_parser("verify", help="Execute reproduction test and generate resolution verification receipt")
    ver_parser.add_argument("--test", default="test_blackbox_reproduce.py", help="Path to reproduction test file (default: test_blackbox_reproduce.py)")
    ver_parser.add_argument("--receipt", default=".blackbox-resolved.md", help="Path to resolution receipt markdown file (default: .blackbox-resolved.md)")
    ver_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database")

    # Subcommand: ci-summary
    ci_parser = subparsers.add_parser("ci-summary", help="Export failure autopsy as GitHub Actions Step Summary")
    ci_parser.add_argument("--autopsy", default=".blackbox.md", help="Path to autopsy capsule file (default: .blackbox.md)")
    ci_parser.add_argument("--output", help="Output summary file path (default: $GITHUB_STEP_SUMMARY or stdout)")

    # Subcommand: test-impact
    impact_parser = subparsers.add_parser("test-impact", help="Select and run only tests impacted by code modifications")
    impact_parser.add_argument("--diff", action="store_true", default=True, help="Derive modified files from git diff (default: True)")
    impact_parser.add_argument("--files", nargs="*", default=None, help="Explicit file paths to analyze")
    impact_parser.add_argument("--run", action="store_true", default=False, help="Automatically run impacted tests with pytest")
    impact_parser.add_argument("--root", default=".", help="Project root directory (default: .)")

    # Subcommand: diff-runs
    diff_parser = subparsers.add_parser("diff-runs", help="Compare baseline healthy execution run against latest failing run")
    diff_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database (default: .blackbox/wal.sqlite)")
    diff_parser.add_argument("--output", default=None, help="Output markdown diff file (e.g. .blackbox-diff.md)")
    diff_parser.add_argument("--json", action="store_true", help="Output structured JSON instead of markdown")
    diff_parser.add_argument("--baseline", default=None, help="Explicit baseline healthy run ID")
    diff_parser.add_argument("--failing", default=None, help="Explicit failing run ID")

    # Subcommand: pack
    pack_parser = subparsers.add_parser("pack", help="Synthesize autonomous AI agent repair prompt packet")
    pack_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database (default: .blackbox/wal.sqlite)")
    pack_parser.add_argument("--output", default=None, help="Output prompt markdown file (default: stdout)")
    pack_parser.add_argument("--root", default=".", help="Project root directory (default: .)")

    # Subcommand: bundle
    bundle_parser = subparsers.add_parser("bundle", help="Package or inspect self-contained portable crash incident archives")
    bundle_subparsers = bundle_parser.add_subparsers(dest="bundle_subcommand", required=True)

    # Subcommand: bundle create
    bundle_create_parser = bundle_subparsers.add_parser("create", help="Create shareable .zip crash incident bundle")
    bundle_create_parser.add_argument("--output", default="crash_bundle.zip", help="Destination zip path (default: crash_bundle.zip)")
    bundle_create_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database (default: .blackbox/wal.sqlite)")

    # Subcommand: bundle inspect
    bundle_inspect_parser = bundle_subparsers.add_parser("inspect", help="Inspect and verify integrity of crash bundle archive")
    bundle_inspect_parser.add_argument("zip_path", help="Path to crash bundle .zip file")
    bundle_inspect_parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")

    # Subcommand: watch
    watch_parser = subparsers.add_parser("watch", help="Watch source files and surgically run impacted tests with Blackbox capture")
    watch_parser.add_argument("--root", default=".", help="Project root directory to monitor (default: .)")
    watch_parser.add_argument("--interval", type=float, default=1.0, help="Polling interval in seconds (default: 1.0)")
    watch_parser.add_argument("--once", action="store_true", help="Execute a single surgical poll cycle and exit")
    watch_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database (default: .blackbox/wal.sqlite)")
    watch_parser.add_argument("--no-auto-baseline", action="store_true", default=False, help="Disable automatic baseline promotion on passing runs")

    # Subcommand: diagnose-perf
    perf_parser = subparsers.add_parser("diagnose-perf", help="Analyze N+1 SQL queries, latency regressions, and test flakiness")
    perf_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database (default: .blackbox/wal.sqlite)")
    perf_parser.add_argument("--baseline", default=".blackbox/wal.baseline.sqlite", help="Path to baseline WAL database (default: .blackbox/wal.baseline.sqlite)")
    perf_parser.add_argument("--threshold", type=int, default=5, help="Minimum repeated fingerprint count for N+1 SQL alerts (default: 5)")
    perf_parser.add_argument("--json", action="store_true", help="Output structured JSON instead of markdown")

    # Subcommand: heal-plan
    heal_parser = subparsers.add_parser("heal-plan", help="Generate deterministic step-by-step autonomous repair plan from WAL telemetry")
    heal_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database (default: .blackbox/wal.sqlite)")
    heal_parser.add_argument("--baseline", default=".blackbox/wal.baseline.sqlite", help="Path to baseline WAL database (default: .blackbox/wal.baseline.sqlite)")
    heal_parser.add_argument("--root", default=".", help="Project root directory (default: .)")
    heal_parser.add_argument("--json", action="store_true", help="Output structured JSON instead of markdown")

    # Subcommand: init-stack
    stack_parser = subparsers.add_parser("init-stack", help="Provision unified MCP configuration for Genesis Blackbox and the 6 Genesis MCP servers")
    stack_parser.add_argument("--client", choices=["cursor", "claude", "claude-code", "windsurf", "vscode", "antigravity"], default="cursor", help="Target MCP client (default: cursor)")
    stack_parser.add_argument("--output", default=None, help="Custom output file path for MCP JSON configuration")
    stack_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Shared SQLite WAL database path (default: .blackbox/wal.sqlite)")

    # Subcommand: ecosystem
    eco_parser = subparsers.add_parser("ecosystem", help="Diagnose cross-server WAL telemetry across Genesis MCP servers")
    eco_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database (default: .blackbox/wal.sqlite)")
    eco_parser.add_argument("--limit", type=int, default=500, help="Maximum recent WAL events to analyze (default: 500)")
    eco_parser.add_argument("--json", action="store_true", help="Output structured JSON instead of markdown")

    # Subcommand: doctor
    doc_parser = subparsers.add_parser("doctor", help="Check runtime environment, WAL health, and Genesis MCP stack readiness")
    doc_parser.add_argument("--db", default=".blackbox/wal.sqlite", help="Path to WAL database (default: .blackbox/wal.sqlite)")
    doc_parser.add_argument("--root", default=".", help="Project root directory (default: .)")
    doc_parser.add_argument("--json", action="store_true", help="Output structured JSON instead of markdown")

    args = parser.parse_args(argv)

    try:
        return _dispatch_command(args)
    except sqlite3.DatabaseError as db_err:
        print(
            f"[Genesis-Blackbox] Error: WAL database error ({db_err}). "
            "Run 'blackbox doctor' or remove the corrupted WAL file to reset.",
            file=sys.stderr,
        )
        return 1


def _dispatch_command(args) -> int:
    if args.command == "record":
        cmd = args.target_command
        # Filter out leading '--' if passed
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]

        # Case 1: Target command execution
        if cmd:
            try:
                return run_target(
                    cmd,
                    db_path=args.db,
                    auto_baseline=not args.no_auto_baseline,
                    capture_egress=not args.no_egress_mock,
                    profile_resources=args.profile,
                    capture_sql=args.capture_sql,
                )
            except KeyboardInterrupt:
                return 130
            except SystemExit as se:
                return se.code if isinstance(se.code, int) else (0 if se.code is None else 1)
            except BaseException as exc:
                # Strip Blackbox wrapper and runpy frames so users see their script traceback
                user_tb = exc.__traceback__
                while user_tb is not None:
                    fname = user_tb.tb_frame.f_code.co_filename.replace("\\", "/")
                    if (
                        fname.endswith("/blackbox/cli.py")
                        or fname.endswith("/blackbox/recorder/runner.py")
                        or fname == "<frozen runpy>"
                    ):
                        user_tb = user_tb.tb_next
                    else:
                        break
                traceback.print_exception(type(exc), exc, user_tb, file=sys.stderr)
                return 1

        # Case 2: Manual event payload recording
        if args.type and args.payload:
            try:
                payload = json.loads(args.payload)
            except Exception:
                payload = {"raw": args.payload}
            with WalRingBuffer(db_path=args.db) as ring:
                eid = ring.record(event_type=args.type, payload=payload, source=args.source)
            print(f"Recorded event #{eid} into circular WAL ring-buffer ({args.db}).")
            return 0

        print("[Genesis-Blackbox] Error: Specify either a target command or --type and --payload.", file=sys.stderr)
        return 1

    elif args.command == "autopsy":
        with WalRingBuffer(db_path=args.db) as ring:
            graph = CodebaseGraph()
            compiler = CausalCrashCompiler(wal_ring=ring, ast_graph=graph)
            capsule = compiler.compile()

        if args.output and args.output != "-":
            os.makedirs(os.path.dirname(os.path.abspath(args.output)) or ".", exist_ok=True)
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(capsule)
            print(f"[Genesis-Blackbox] Autopsy capsule successfully written to {args.output}")
        else:
            print(capsule)
        return 0

    elif args.command == "blast-radius":
        target_file = args.file_path or args.file
        if not target_file:
            print("[Genesis-Blackbox] Error: Must specify target file path.", file=sys.stderr)
            return 1

        target_symbol = args.symbol or args.function
        graph = CodebaseGraph()
        if not graph.parse_file(target_file):
            print(f"[Genesis-Blackbox] Error: Could not read or parse {target_file}", file=sys.stderr)
            return 1

        if target_symbol:
            parent_dir = os.path.dirname(os.path.abspath(target_file))
            if parent_dir and parent_dir not in ("/", "/tmp", "/var/tmp", os.path.expanduser("~")) and os.path.isdir(parent_dir):
                graph.parse_directory(parent_dir, max_files=100)
            radius = graph.get_blast_radius(target_symbol, file_path=target_file)
        else:
            # Report all functions in the file
            nodes = [n for n, d in graph.nodes.items() if d.get("filename") == target_file]
            radius = {
                "file": target_file,
                "symbols_count": len(nodes),
                "symbols": nodes,
                "call_dependencies": {n: list(graph.nodes[n].get("calls", [])) for n in nodes}
            }

        print(json.dumps(radius, indent=2))
        return 0

    elif args.command == "timeline":
        with WalRingBuffer(db_path=args.db) as ring:
            events = ring.query_recent(limit=args.limit)
        print(f"--- Flight Recorder Timeline ({len(events)} events) [{args.db}] ---")
        for e in reversed(events):
            dur = f" ({e['duration_ms']:.2f}ms)" if e.get("duration_ms") is not None else ""
            print(f"#{e['id']} [{e['event_type']}] from {e['source']}{dur}: {e['payload']}")
        return 0

    elif args.command == "ui":
        from .ui.server import start_ui_server
        start_ui_server(
            host=args.host,
            port=args.port,
            db_path=args.db,
            open_browser=not args.no_browser,
            run_forever=True
        )
        return 0

    elif args.command == "reproduce":
        with WalRingBuffer(db_path=args.db) as ring:
            reproducer = CrashReproducer(wal_ring=ring)
            code = reproducer.generate()
            # Same runtime-aware default that verify and PatchValidator look for.
            out_target = args.output if args.output is not None else reproducer.get_recommended_filename()

        if out_target and out_target != "-":
            out_path = os.path.abspath(out_target)
            os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(code)
            print(f"[Genesis-Blackbox] Reproduction test written to {out_target}")
        else:
            print(code)
        return 0

    elif args.command == "init-rules":
        template_dir = os.path.join(os.path.dirname(__file__), "templates", "rules")
        target_map = {
            "cursor": ("cursorrules.template", ".cursorrules"),
            "claude": ("claude_md.template", "CLAUDE.md"),
            "windsurf": ("windsurf.template", ".windsurfrules"),
        }
        template_name, default_dest = target_map.get(args.type, ("cursorrules.template", ".cursorrules"))
        src_path = os.path.join(template_dir, template_name)
        dest_path = args.output or default_dest

        if not os.path.isfile(src_path):
            print(f"[Genesis-Blackbox] Error: Template not found at {src_path}", file=sys.stderr)
            return 1

        with open(src_path, "r", encoding="utf-8") as f_in:
            content = f_in.read()

        out_path = os.path.abspath(dest_path)
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f_out:
            f_out.write(content)

        print(f"[Genesis-Blackbox] Agent rules ({args.type}) initialized at {dest_path}")
        return 0

    elif args.command == "verify":
        test_file = args.test
        if test_file == "test_blackbox_reproduce.py" and not os.path.isfile(test_file):
            if os.path.isfile("test_blackbox_reproduce.mjs"):
                test_file = "test_blackbox_reproduce.mjs"
            elif os.path.isfile("test_reproduce.py"):
                test_file = "test_reproduce.py"
        with WalRingBuffer(db_path=args.db) as ring:
            verifier = CausalVerifier(wal_ring=ring, db_path=args.db, receipt_path=args.receipt)
            result = verifier.verify(test_path=test_file)

        if result.get("resolved"):
            dur = result.get("duration_ms", 0)
            print(f"[Genesis-Blackbox] Verification PASSED ({dur:.2f}ms).")
            print(f"[Genesis-Blackbox] Resolution receipt written to {result.get('receipt_path')}")
            return 0
        else:
            print(f"[Genesis-Blackbox] Verification FAILED (exit code {result.get('exit_code')}).", file=sys.stderr)
            if result.get("output"):
                print(result.get("output"), file=sys.stderr)
            return 1

    elif args.command == "ci-summary":
        from .ci.github_summary import export_github_step_summary
        summary_md = export_github_step_summary(autopsy_path=args.autopsy, summary_file=args.output)
        if not args.output and not os.environ.get("GITHUB_STEP_SUMMARY"):
            print(summary_md)
        return 0

    elif args.command == "test-impact":
        from .ast_engine.impact import ImpactTestSelector
        selector = ImpactTestSelector(root_dir=args.root)
        impacted = selector.find_impacted_tests(files=args.files, diff=args.diff)
        if not impacted:
            print("[Genesis-Blackbox] No impacted tests found for specified changes.")
            return 0

        print(f"[Genesis-Blackbox] Impacted tests ({len(impacted)}):")
        for t in impacted:
            print(f" - {t}")

        if args.run:
            print(f"[Genesis-Blackbox] Running {len(impacted)} impacted test(s)...")
            res = selector.run_impacted_tests(impacted)
            if res.stdout:
                print(res.stdout)
            if res.stderr:
                print(res.stderr, file=sys.stderr)
            return res.returncode
        return 0

    elif args.command == "diff-runs":
        from .compiler.state_differ import StateDiffer
        differ = StateDiffer(db_path=args.db)
        try:
            diff_res = differ.diff(baseline_run_id=args.baseline, failing_run_id=args.failing)
            if args.json:
                out_content = json.dumps(diff_res, indent=2, default=str)
            else:
                out_content = differ.compile_markdown(diff_res)

            if args.output and args.output != "-":
                out_path = os.path.abspath(args.output)
                os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(out_content)
                print(f"[Genesis-Blackbox] Execution diff written to {args.output}")
            else:
                print(out_content)
            return 0
        except Exception as e:
            print(f"[Genesis-Blackbox] Diff error: {e}", file=sys.stderr)
            return 1
        finally:
            differ.close()

    elif args.command == "pack":
        from .compiler.prompt_synth import PromptSynthesizer
        ring = WalRingBuffer(db_path=args.db)
        try:
            synth = PromptSynthesizer(wal_ring=ring, repo_root=args.root, db_path=args.db)
            prompt_md = synth.synthesize()
            if args.output and args.output != "-":
                out_path = os.path.abspath(args.output)
                os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(prompt_md)
                print(f"[Genesis-Blackbox] Repair prompt packet written to {args.output}")
            else:
                print(prompt_md)
            return 0
        finally:
            ring.close()

    elif args.command == "bundle":
        from .recorder.bundle import CrashBundler
        bundler = CrashBundler(db_path=getattr(args, "db", ".blackbox/wal.sqlite"), repo_root=".")
        if args.bundle_subcommand == "create":
            res = bundler.create_bundle(output_zip=args.output, db_path=args.db)
            print(f"[Genesis-Blackbox] Portable crash bundle created: {res['bundle_path']}")
            print(f"Total files bundled: {len(res['files'])} (SHA-256 verified manifest included)")
            print(f"Size: {res['size_bytes']} bytes")
            return 0
        elif args.bundle_subcommand == "inspect":
            res = bundler.inspect_bundle(zip_path=args.zip_path)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                if res["valid"]:
                    print(f"[Genesis-Blackbox] Bundle Integrity: VALID (All SHA-256 checksums verified)")
                    manifest = res.get("manifest") or {}
                    print(f"- Created At: {manifest.get('created_at')}")
                    print(f"- OS: {manifest.get('os', {}).get('system')} {manifest.get('os', {}).get('release')}")
                    print(f"- Python: {manifest.get('python_version', '').split()[0]}")
                    if manifest.get('node_version'):
                        print(f"- Node: {manifest.get('node_version')}")
                    git_info = manifest.get('git', {})
                    if git_info.get('commit'):
                        print(f"- Git: {git_info.get('branch')} ({git_info.get('commit')[:8]})")
                    wal_stats = manifest.get('wal_stats', {})
                    print(f"- WAL Events: {wal_stats.get('total_events')} total")
                    print(f"- Bundled Files ({len(res.get('files', []))}): {', '.join(res.get('files', []))}")
                else:
                    print(f"[Genesis-Blackbox] Bundle Integrity: CORRUPTED / INVALID", file=sys.stderr)
                    if res.get("error"):
                        print(f"Error: {res['error']}", file=sys.stderr)
                    for c in res.get("corrupted_files", []):
                        print(f"- Corrupted: {c.get('file')} ({c.get('error')})", file=sys.stderr)
            return 0 if res["valid"] else 1

    elif args.command == "watch":
        from .recorder.watcher import SurgicalWatcher
        watcher = SurgicalWatcher(
            root_dir=args.root,
            db_path=args.db,
            interval=args.interval,
            auto_baseline=not args.no_auto_baseline,
        )
        if args.once:
            res = watcher.run_once()
            if not res["changed_files"]:
                print("[Genesis-Blackbox] Watch cycle: no source modifications detected.")
                return 0
            print(f"[Genesis-Blackbox] Watch cycle: {len(res['changed_files'])} changed file(s), {len(res['impacted_tests'])} impacted test(s).")
            if not res["executed"]:
                return 0
            if res["passed"]:
                print("[Genesis-Blackbox] Impacted tests PASSED." + (" Baseline promoted." if res["baseline_promoted"] else ""))
                return 0
            print(f"[Genesis-Blackbox] Impacted tests FAILED. Autopsy: {res.get('autopsy_path')}", file=sys.stderr)
            return 1

        print(f"[Genesis-Blackbox] Watching {watcher.root_dir} (interval={watcher.interval}s)...")
        watcher.watch()
        return 0

    elif args.command == "diagnose-perf":
        from .compiler.flake_analyzer import FlakeAnalyzer
        analyzer = FlakeAnalyzer()
        report = analyzer.analyze_flakiness(
            wal_path=args.db,
            baseline_path=args.baseline,
            n_plus_one_threshold=args.threshold,
        )
        if args.json:
            print(json.dumps(report, indent=2, default=str))
        else:
            print(report["markdown_report"])
        return 0

    elif args.command == "heal-plan":
        from .compiler.heal_planner import AutonomousHealPlanner
        planner = AutonomousHealPlanner()
        plan = planner.build_heal_plan(
            wal_path=args.db,
            baseline_path=args.baseline,
            root_dir=args.root,
        )
        if args.json:
            print(json.dumps(plan, indent=2, default=str))
        else:
            print(plan["markdown_plan"])
        return 0

    elif args.command == "init-stack":
        from .stack import GenesisStackManager
        res = GenesisStackManager().init_stack_config(
            client=args.client,
            output_path=args.output,
            db_path=args.db,
        )
        print(f"[Genesis-Blackbox] Unified Genesis MCP stack ({res['client']}) written to {res['config_path']}")
        return 0

    elif args.command == "ecosystem":
        from .stack import GenesisStackManager
        report = GenesisStackManager().diagnose_ecosystem(db_path=args.db, limit=args.limit)
        if args.json:
            print(json.dumps(report, indent=2, default=str))
        else:
            print(report["markdown_report"])
        return 0

    elif args.command == "doctor":
        from .stack import GenesisStackManager
        report = GenesisStackManager().run_doctor(db_path=args.db, root_dir=args.root)
        if args.json:
            print(json.dumps(report, indent=2, default=str))
        else:
            print(report["markdown_report"])
        return 0

    return 0





if __name__ == "__main__":
    sys.exit(main())
