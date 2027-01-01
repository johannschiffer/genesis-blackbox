"""
Genesis Blackbox: Deterministic Crash Reproduction Test Generator
Synthesizes standalone pytest/unittest reproduction test scripts from recorded WAL exceptions,
captured stack frames, local variables, and preceding flight recorder events.
"""

import os
import sys
import json
import math
import inspect
from typing import Dict, Any, List, Optional
from ..recorder.egress_mocker import EgressMocker
from ..recorder.wal_ring import WalRingBuffer


def _doc_safe(text: Any, closer: str) -> str:
    """Flattens text to one line and neutralizes the given comment/docstring terminator."""
    flat = str(text).replace("\r", " ").replace("\n", " ")
    if closer == '"""':
        return flat.replace("\\", "\\\\").replace('"""', "'''")
    return flat.replace(closer, "* /")


def _safe_repr(val: Any) -> str:
    """Produces a safe, syntactically valid Python literal representation of a variable."""
    if val is None:
        return "None"
    if isinstance(val, bool):
        return "True" if val else "False"
    if isinstance(val, float):
        # repr() of nan/inf yields bare names that are undefined in generated code.
        if math.isnan(val):
            return "float('nan')"
        if math.isinf(val):
            return "float('inf')" if val > 0 else "float('-inf')"
        return repr(val)
    if isinstance(val, int):
        return str(val)
    if isinstance(val, str):
        if val in ("<depth-limit-reached>", "<circular-reference>"):
            return "None"
        if val.startswith("<bytes:") and val.endswith(">"):
            return "b''"
        return repr(val)
    if isinstance(val, list):
        items = [_safe_repr(item) for item in val[:15]]
        return "[" + ", ".join(items) + "]"
    if isinstance(val, dict):
        entries = []
        for k, v in list(val.items())[:15]:
            entries.append(f"{_safe_repr(str(k))}: {_safe_repr(v)}")
        return "{" + ", ".join(entries) + "}"
    return repr(str(val))


class CrashReproducer:
    """
    Generates a deterministic reproduction test script from the latest recorded exception in WAL.
    Supports both Python (pytest) and Node.js/TypeScript (node:test).
    """

    def __init__(self, wal_ring: WalRingBuffer):
        self.wal_ring = wal_ring

    def is_node_target(self) -> bool:
        """Detects whether the latest crash occurred in a Node.js/TypeScript runtime."""
        exc_events = self.wal_ring.query_recent(limit=1, event_type="EXCEPTION")
        if not exc_events:
            return False
        payload = exc_events[0].get("payload") or {}
        if payload.get("runtime") == "node":
            return True
        root_cause = payload.get("root_cause") or {}
        culprit = str(root_cause.get("filename", "")).lower()
        if any(culprit.endswith(ext) for ext in (".js", ".mjs", ".cjs", ".ts", ".tsx")):
            return True
        for f in payload.get("frames", []):
            fn = str(f.get("filename", "")).lower()
            if any(fn.endswith(ext) for ext in (".js", ".mjs", ".cjs", ".ts", ".tsx")):
                return True
        return False

    def get_recommended_filename(self) -> str:
        """Returns recommended filename based on runtime (test_blackbox_reproduce.mjs or test_blackbox_reproduce.py)."""
        return "test_blackbox_reproduce.mjs" if self.is_node_target() else "test_blackbox_reproduce.py"

    def generate(self) -> str:
        """
        Synthesizes reproduction test code that reconstructs the crash scenario.
        Returns a syntactically valid Python (pytest) or Node.js (node:test) script.
        """
        exc_events = self.wal_ring.query_recent(limit=1, event_type="EXCEPTION")
        if not exc_events:
            return self._generate_fallback_template("No EXCEPTION event recorded in WAL.")

        exc_event = exc_events[0]
        payload = exc_event.get("payload") or {}

        if self.is_node_target():
            return self._generate_node_test(payload, exc_event)
        return self._generate_python_test(payload, exc_event)

    def _generate_node_test(self, payload: Dict[str, Any], exc_event: Dict[str, Any]) -> str:
        """Synthesizes deterministic Node.js reproduction test using node:test and node:assert/strict."""
        exc_type = payload.get("exception_type", "Error")
        exc_msg = payload.get("exception_message", "")
        root_cause = payload.get("root_cause") or {}
        culprit_file = root_cause.get("filename", "")
        culprit_func = root_cause.get("function", "default")
        culprit_line = root_cause.get("lineno", 0)
        locals_dict = root_cause.get("locals") or {}

        abs_target = os.path.abspath(culprit_file) if culprit_file else ""
        safe_doc_msg = _doc_safe(exc_msg, "*/")
        safe_target_path = abs_target.replace("\\", "/")

        if culprit_func in ("<anonymous>", "<module>", "anonymous", "", "None"):
            for frame in payload.get("frames", []):
                fn_name = frame.get("function")
                if fn_name and fn_name not in ("<anonymous>", "<module>", "anonymous", "None"):
                    culprit_func = fn_name
                    if frame.get("filename"):
                        safe_target_path = os.path.abspath(frame["filename"]).replace("\\", "/")
                    break

        clean_locals = {}
        for k, v in locals_dict.items():
            if not str(k).startswith("_"):
                clean_locals[k] = v

        # Check for preceding HTTP events in timeline
        recent_events = self.wal_ring.query_recent(limit=15)
        http_events = [e for e in recent_events if e.get("event_type") in ("HTTP_REQ", "HTTP_CLIENT", "http_transaction")]
        preceding_body = {}
        if http_events:
            hp = http_events[0].get("payload", {})
            if isinstance(hp, dict) and (hp.get("body") or hp.get("payload")):
                b = hp.get("body") or hp.get("payload")
                if isinstance(b, dict):
                    preceding_body = b

        merged_args = {**clean_locals, **preceding_body}
        args_json = json.dumps(merged_args, indent=2, default=str)

        lines = [
            "/**",
            " * Genesis Blackbox: Deterministic Crash Reproduction Test (Node.js)",
            f" * Target Exception: {_doc_safe(exc_type, '*/')}: {safe_doc_msg}",
            f" * Target Culprit: {_doc_safe(culprit_func, '*/')}() in {_doc_safe(safe_target_path, '*/')}:{culprit_line}",
            " * Generated automatically by Genesis Blackbox Causal Crash Reproducer.",
            " */",
            "",
            "import test from 'node:test';",
            "import assert from 'node:assert/strict';",
            "import { pathToFileURL } from 'node:url';",
            "",
            f"const TARGET_FILE = {json.dumps(safe_target_path)};",
            f"const TARGET_FUNCTION_NAME = {json.dumps(culprit_func)};",
            f"const EXPECTED_EXCEPTION = {json.dumps(exc_type)};",
            "",
            "async function loadTargetFunction() {",
            "  if (!TARGET_FILE) {",
            "    throw new Error('Target source file path is empty.');",
            "  }",
            "  const fileUrl = pathToFileURL(TARGET_FILE).href;",
            "  const mod = await import(fileUrl);",
            "  const validName = TARGET_FUNCTION_NAME && !TARGET_FUNCTION_NAME.startsWith('<');",
            "  // V8 reports methods as Class.method; module exports use the bare name.",
            "  const shortName = validName ? TARGET_FUNCTION_NAME.split('.').pop() : null;",
            "  let fn = validName ? (mod[TARGET_FUNCTION_NAME] || mod[shortName]) : null;",
            "  if (!fn && mod.default) {",
            "    fn = (typeof mod.default === 'object' && validName) ? (mod.default[TARGET_FUNCTION_NAME] || mod.default[shortName]) : mod.default;",
            "  }",
            "  if (!fn && typeof mod === 'function') {",
            "    fn = mod;",
            "  }",
            "  if (!fn && typeof mod === 'object' && mod !== null) {",
            "    for (const [k, v] of Object.entries(mod)) {",
            "      if (typeof v === 'function') {",
            "        fn = v;",
            "        break;",
            "      }",
            "    }",
            "  }",
            "  assert.ok(fn, `Target function ${TARGET_FUNCTION_NAME} not found in ${TARGET_FILE}`);",
            "  return fn;",
            "}",
            "",
            "test('reproduce and verify crash resolution', async () => {",
            "  const targetFunc = await loadTargetFunction();",
            f"  const reconstructedArgs = {args_json};",
            "",
            "  let result;",
            "  try {",
            "    result = await targetFunc(reconstructedArgs);",
            "  } catch (err) {",
            "    if (err instanceof TypeError && typeof targetFunc === 'function' && Object.keys(reconstructedArgs).length > 1) {",
            "      result = await targetFunc(...Object.values(reconstructedArgs));",
            "    } else {",
            "      throw err;",
            "    }",
            "  }",
            "",
            "  if (typeof result === 'number') {",
            "    assert.ok(!Number.isNaN(result), 'Target function returned NaN');",
            "  } else if (result && typeof result === 'object') {",
            "    for (const [k, v] of Object.entries(result)) {",
            "      assert.ok(!(typeof v === 'number' && Number.isNaN(v)), `Target function returned NaN for '${k}'`);",
            "    }",
            "  }",
            "});",
            ""
        ]
        return "\n".join(lines)

    def _generate_python_test(self, payload: Dict[str, Any], exc_event: Dict[str, Any]) -> str:
        """Synthesizes deterministic Python reproduction test using pytest."""
        exc_type = payload.get("exception_type", "Exception")
        exc_msg = payload.get("exception_message", "")
        root_cause = payload.get("root_cause") or {}
        culprit_file = root_cause.get("filename", "")
        culprit_func = root_cause.get("function", "target_function")
        culprit_line = root_cause.get("lineno", 0)
        locals_dict = root_cause.get("locals") or {}

        # Walk back past comprehensions/generators/lambdas/module frames to the enclosing callable
        if str(culprit_func).startswith("<"):
            for frame in reversed(payload.get("frames") or []):
                fn = str(frame.get("function", ""))
                fname = str(frame.get("filename", ""))
                if not fn or fn.startswith("<"):
                    continue
                if any(lib in fname for lib in ("lib/python", "site-packages", "/usr/")):
                    continue
                culprit_file = fname
                culprit_func = fn
                culprit_line = frame.get("lineno", culprit_line)
                locals_dict = frame.get("locals") or {}
                break

        # Detect instance method crashes so _load_target_function() can reconstruct `self`
        target_class_name = None
        target_self_attrs: Dict[str, Any] = {}
        self_val = locals_dict.get("self")
        if isinstance(self_val, dict) and isinstance(self_val.get("__class__"), str):
            target_class_name = self_val["__class__"]
            raw_attrs = self_val.get("attributes")
            if isinstance(raw_attrs, dict):
                target_self_attrs = raw_attrs

        # Fetch preceding SQL, HTTP, and SUBPROCESS events
        recent_events = self.wal_ring.query_recent(limit=50)
        sub_events = [e for e in recent_events if e.get("event_type") in ("SUBPROCESS", "subprocess")]
        crash_trace_id = (
            exc_event.get("trace_id")
            or payload.get("trace_id")
            or root_cause.get("trace_id")
        )
        egress_stubs = EgressMocker.extract_egress_stubs(recent_events, trace_id=crash_trace_id)
        egress_mock_block = EgressMocker.synthesize_python_mock_block(egress_stubs) if egress_stubs else ""

        _NON_DATA_PREFIXES = (
            "<module '", "<class '", "<function '", "<method '", "<builtin_function_or_method '",
        )
        clean_locals = {}
        for k, v in locals_dict.items():
            if k.startswith("__") or k.startswith("@") or (target_class_name and k == "self"):
                continue
            if isinstance(v, str) and v.startswith(_NON_DATA_PREFIXES):
                continue
            clean_locals[k] = v

        safe_doc_msg = _doc_safe(exc_msg, '"""')
        safe_doc_file = _doc_safe(str(culprit_file).replace("\\", "/"), '"""')
        safe_doc_type = _doc_safe(exc_type, '"""')
        safe_doc_func = _doc_safe(culprit_func, '"""')
        abs_target = os.path.abspath(culprit_file) if culprit_file else ""

        lines = [
            '"""',
            'Genesis Blackbox: Deterministic Crash Reproduction Test',
            f'Target Exception: {safe_doc_type}: {safe_doc_msg}',
            f'Target Culprit: {safe_doc_func}() in {safe_doc_file}:{culprit_line}',
            'Generated automatically by Genesis Blackbox Causal Crash Reproducer.',
            '"""',
            "",
            "import os",
            "import sys",
            "import importlib",
            "import importlib.util",
            "import inspect",
            "import asyncio",
            "from unittest.mock import patch, MagicMock",
            "import pytest",
            "",
            f'TARGET_FILE = {repr(abs_target)}',
            f'TARGET_FUNCTION_NAME = {repr(culprit_func)}',
            f'TARGET_CLASS_NAME = {repr(target_class_name)}',
            f'TARGET_SELF_ATTRS = {_safe_repr(target_self_attrs)}',
            f'EXPECTED_EXCEPTION = {repr(exc_type)}',
            "",
            "",
            "def _load_target_function():",
            '    """Dynamically loads the target function or bound method from the culprit source file."""',
            '    if not TARGET_FILE or not os.path.isfile(TARGET_FILE):',
            '        pytest.skip(f"Source file {TARGET_FILE} not found on disk.")',
            '    ',
            '    abs_target = os.path.abspath(TARGET_FILE)',
            '    target_dir = os.path.dirname(abs_target)',
            '    target_module = None',
            '    pkg_parts = []',
            '    cur_dir = target_dir',
            '    while cur_dir and os.path.isfile(os.path.join(cur_dir, "__init__.py")):',
            '        pkg_parts.append(os.path.basename(cur_dir))',
            '        parent = os.path.dirname(cur_dir)',
            '        if parent == cur_dir:',
            '            break',
            '        cur_dir = parent',
            '    if pkg_parts:',
            '        pkg_parts.reverse()',
            '        stem = os.path.splitext(os.path.basename(abs_target))[0]',
            '        dotted_name = ".".join(pkg_parts + [stem])',
            '        if cur_dir and cur_dir not in sys.path:',
            '            sys.path.insert(0, cur_dir)',
            '        sys.modules.pop(dotted_name, None)',
            '        try:',
            '            target_module = importlib.import_module(dotted_name)',
            '        except Exception:',
            '            target_module = None',
            '    if target_module is None:',
            '        if target_dir and target_dir not in sys.path:',
            '            sys.path.insert(0, target_dir)',
            '        module_name = "blackbox_reproduced_target"',
            '        spec = importlib.util.spec_from_file_location(module_name, abs_target)',
            '        if spec is None or spec.loader is None:',
            '            pytest.fail(f"Could not load module spec for {TARGET_FILE}")',
            '        target_module = importlib.util.module_from_spec(spec)',
            '        sys.modules[module_name] = target_module',
            '        spec.loader.exec_module(target_module)',
            '    ',
            '    if TARGET_CLASS_NAME:',
            '        cls = getattr(target_module, TARGET_CLASS_NAME, None)',
            '        if cls is not None and hasattr(cls, TARGET_FUNCTION_NAME):',
            '            inst = cls.__new__(cls)',
            '            if isinstance(TARGET_SELF_ATTRS, dict):',
            '                for attr_k, attr_v in TARGET_SELF_ATTRS.items():',
            '                    try:',
            '                        setattr(inst, attr_k, attr_v)',
            '                    except Exception:',
            '                        pass',
            '            return getattr(inst, TARGET_FUNCTION_NAME)',
            '    func = getattr(target_module, TARGET_FUNCTION_NAME, None)',
            '    if func is None:',
            '        for _, obj in inspect.getmembers(target_module, inspect.isclass):',
            '            if obj.__module__ == target_module.__name__ and hasattr(obj, TARGET_FUNCTION_NAME):',
            '                try:',
            '                    inst = obj.__new__(obj)',
            '                    func = getattr(inst, TARGET_FUNCTION_NAME)',
            '                    break',
            '                except Exception:',
            '                    pass',
            '    if func is None:',
            '        pytest.fail(f"Function {TARGET_FUNCTION_NAME} not found in {TARGET_FILE}")',
            '    return func',
            "",
            "",
            "def _invoke(func, kwargs):",
            '    \"\"\"Calls func binding captured locals by name; awaits coroutines.\"\"\"',
            "    try:",
            "        sig = inspect.signature(func)",
            "    except (TypeError, ValueError):",
            "        sig = None",
            "    if sig is not None:",
            "        params = sig.parameters",
            "        if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):",
            "            call_kwargs = dict(kwargs)",
            "        else:",
            "            call_kwargs = {k: v for k, v in kwargs.items() if k in params}",
            "        result = func(**call_kwargs)",
            "    else:",
            "        result = func(*list(kwargs.values()))",
            "    if inspect.isawaitable(result):",
            "        result = asyncio.run(result)",
            "    return result",
            "",
            "",
        ]

        if egress_mock_block:
            lines.extend(egress_mock_block.rstrip().splitlines())
            lines.extend(["", ""])

        lines.extend([
            "def test_reproduce_and_verify_fix():",
            '    """',
            f'    Reproduces crash scenario: {safe_doc_type}: {safe_doc_msg}.',
            '    - In UNFIXED code: Fails with the recorded exception.',
            '    - In FIXED code: Completes execution successfully.',
            '    """',
            "    target_func = _load_target_function()",
            "",
            "    # Reconstructed input arguments captured from frame locals",
            "    reconstructed_args = {",
        ])

        for k, v in clean_locals.items():
            lines.append(f'        {repr(str(k))}: {_safe_repr(v)},')

        lines.extend([
            "    }",
            "",
            "    # Setup mocks for external side effects if necessary",
        ])

        if egress_stubs and sub_events:
            lines.extend([
                "    # Offline HTTP egress stubs and subprocess mocks detected in execution timeline",
                "    with _blackbox_mock_egress(), patch('subprocess.run') as mock_sub_run:",
                "        mock_sub_run.return_value = MagicMock(returncode=0, stdout='ok', stderr='')",
                "        result = _invoke(target_func, reconstructed_args)",
            ])
        elif egress_stubs:
            lines.extend([
                "    # Offline HTTP egress stubs synthesized from WAL HTTP_CLIENT events",
                "    with _blackbox_mock_egress():",
                "        result = _invoke(target_func, reconstructed_args)",
            ])
        elif sub_events:
            lines.extend([
                "    # Subprocess interactions detected in execution timeline",
                "    with patch('subprocess.run') as mock_sub_run:",
                "        mock_sub_run.return_value = MagicMock(returncode=0, stdout='ok', stderr='')",
                "        result = _invoke(target_func, reconstructed_args)",
            ])
        else:
            lines.extend([
                "    result = _invoke(target_func, reconstructed_args)",
            ])

        lines.extend([
            "",
            "    # Verification: Function completed cleanly without the recorded exception",
            "    del result  # Reaching this line means no exception was raised",
            "",
            "",
            'if __name__ == "__main__":',
            "    pytest.main([__file__, '-v'])",
            ""
        ])

        return "\n".join(lines)

    def _generate_fallback_template(self, reason: str) -> str:
        """Fallback template if no exception is recorded."""
        return f'"""\nGenesis Blackbox: Reproduction Test Template\n{reason}\n"""\nimport pytest\n\ndef test_no_crash_recorded():\n    assert True\n'
