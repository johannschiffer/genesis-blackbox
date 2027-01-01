"""
Genesis Blackbox: SQL Execution Interceptor
Captures SQL queries, bound parameters (with automated credential redaction),
execution timings, affected rowcounts, and exact database exceptions.
Compatible with standard DB-API (sqlite3, psycopg2), asyncpg, and SQLAlchemy.
"""

import os
import re
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Union
from .wal_ring import WalRingBuffer

_sql_hook_state = threading.local()

SENSITIVE_SQL_KEYS = {
    "password", "passwd", "secret", "token", "auth", "key",
    "api_key", "credential", "private", "access_token", "hash"
}

_INSERT_RE = re.compile(
    r"\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+[`\"\[]?[\w.]+[`\"\]]?\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)",
    re.IGNORECASE | re.DOTALL,
)
_PLACEHOLDER_RE = re.compile(r"\?|%s|\$\d+")
_ASSIGN_PLACEHOLDER_RE = re.compile(
    r"[`\"\[]?(\w+)[`\"\]]?\s*(?:=|!=|<>|\bIS\b|\bLIKE\b)\s*(\?|%s)$",
    re.IGNORECASE,
)


def _is_sensitive_sql_col(name: str) -> bool:
    col_lower = name.strip().strip("`\"[]").lower()
    return any(s in col_lower for s in SENSITIVE_SQL_KEYS)


def _split_sql_csv(text: str) -> List[str]:
    """Splits a SQL column or VALUES list by commas while respecting quotes and parens."""
    parts: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is not None:
            buf.append(ch)
            if ch == quote:
                if i + 1 < n and text[i + 1] == quote:
                    buf.append(text[i + 1])
                    i += 1
                else:
                    quote = None
        else:
            if ch in ("'", '"', "`"):
                quote = ch
                buf.append(ch)
            elif ch == "(":
                depth += 1
                buf.append(ch)
            elif ch == ")" and depth > 0:
                depth -= 1
                buf.append(ch)
            elif ch == "," and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                i += 1
                continue
            else:
                buf.append(ch)
        i += 1
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _extract_sensitive_param_indices(query: Optional[str]) -> Set[int]:
    """Identifies 0-based positional placeholder indices bound to sensitive SQL columns."""
    if not query:
        return set()
    indices: Set[int] = set()

    insert_match = _INSERT_RE.search(query)
    if insert_match:
        cols = _split_sql_csv(insert_match.group(1))
        vals = _split_sql_csv(insert_match.group(2))
        param_idx = 0
        for col, val in zip(cols, vals):
            ph_match = _PLACEHOLDER_RE.search(val)
            if not ph_match:
                continue
            token = ph_match.group(0)
            target_idx = int(token[1:]) - 1 if token.startswith("$") else param_idx
            if _is_sensitive_sql_col(col):
                indices.add(target_idx)
            if not token.startswith("$"):
                param_idx += 1
        return indices

    # Scan sequential positional placeholders in UPDATE SET / WHERE clauses
    pos = 0
    for m in _PLACEHOLDER_RE.finditer(query):
        token = m.group(0)
        if token.startswith("$"):
            continue
        prefix = query[max(0, m.start() - 64):m.end()]
        assign = _ASSIGN_PLACEHOLDER_RE.search(prefix)
        if assign and assign.end() == len(prefix) and _is_sensitive_sql_col(assign.group(1)):
            indices.add(pos)
        pos += 1
    return indices


def _sanitize_value(val: Any) -> Any:
    if isinstance(val, (bytes, bytearray)):
        return f"<bytes: {len(val)} bytes>"
    if isinstance(val, str):
        if len(val) > 200:
            return val[:200] + "... (truncated)"
        return val
    if isinstance(val, (int, float, bool)) or val is None:
        return val
    return str(val)


def sanitize_sql_params(params: Any, query: Optional[str] = None) -> Any:
    """Sanitizes bound SQL parameters, redacting passwords, tokens, and secrets."""
    if params is None:
        return None

    if isinstance(params, dict):
        sanitized = {}
        for k, v in params.items():
            k_lower = str(k).lower()
            if any(s in k_lower for s in SENSITIVE_SQL_KEYS):
                sanitized[k] = "[REDACTED]"
            elif isinstance(v, dict):
                sanitized[k] = sanitize_sql_params(v)
            else:
                sanitized[k] = _sanitize_value(v)
        return sanitized

    if isinstance(params, (list, tuple)):
        sensitive_indices = _extract_sensitive_param_indices(query)
        # Recursively sanitize executemany rows instead of stringifying raw tuples
        if params and all(isinstance(item, (list, tuple)) for item in params):
            return [sanitize_sql_params(row, query=query) for row in params]
        sanitized_list = []
        for idx, item in enumerate(params):
            if idx in sensitive_indices:
                sanitized_list.append("[REDACTED]")
            elif isinstance(item, dict):
                sanitized_list.append(sanitize_sql_params(item))
            elif isinstance(item, str) and any(s in item.lower() for s in ["password=", "token="]):
                sanitized_list.append("[REDACTED]")
            else:
                sanitized_list.append(_sanitize_value(item))
        return type(params)(sanitized_list)

    return _sanitize_value(params)


class SqlTraceContext:
    """Context manager for measuring and recording a single SQL execution."""

    def __init__(
        self,
        wal_ring: WalRingBuffer,
        query: str,
        params: Any = None,
        database: str = "sqlite"
    ):
        self.wal_ring = wal_ring
        self.query = query.strip()
        self.params = params
        self.database = database
        self.start_time = 0.0
        self.rows_affected = 0
        self.status = "ok"
        self.error: Optional[str] = None
        self.error_type: Optional[str] = None

    def __enter__(self):
        self.start_time = time.perf_counter()
        return self

    def set_rows_affected(self, count: int) -> None:
        self.rows_affected = count

    def __exit__(self, exc_type, exc_val, exc_tb):
        duration_ms = (time.perf_counter() - self.start_time) * 1000.0

        if exc_val is not None:
            self.status = "error"
            self.error = str(exc_val)
            self.error_type = exc_type.__name__ if exc_type else "Exception"

        payload = {
            "query": self.query,
            "params": sanitize_sql_params(self.params, query=self.query),
            "database": self.database,
            "rows_affected": self.rows_affected
        }
        if self.error:
            payload["error"] = self.error
            payload["error_type"] = self.error_type

        prev_guard = getattr(_sql_hook_state, "in_record", False)
        _sql_hook_state.in_record = True
        try:
            self.wal_ring.record(
                event_type="sql_query",
                source=self.database,
                duration_ms=round(duration_ms, 3),
                status=self.status,
                payload=payload
            )
        finally:
            _sql_hook_state.in_record = prev_guard


class TracedCursor:
    """Wrapper around any DB-API cursor that intercepts execution calls."""

    _WRAPPER_ATTRS = frozenset({"_cursor", "_wal_ring", "_database"})

    def __init__(self, cursor: Any, wal_ring: WalRingBuffer, database: str = "sqlite"):
        self._cursor = cursor
        self._wal_ring = wal_ring
        self._database = database

    def __setattr__(self, name: str, value: Any) -> None:
        if name in self._WRAPPER_ATTRS:
            object.__setattr__(self, name, value)
        else:
            setattr(self._cursor, name, value)

    def execute(self, query: str, params: Any = None) -> Any:
        with SqlTraceContext(self._wal_ring, query, params, database=self._database) as tracer:
            result = self._cursor.execute(query, params) if params is not None else self._cursor.execute(query)
            tracer.set_rows_affected(getattr(self._cursor, "rowcount", 0))
            return result

    def executemany(self, query: str, seq_of_params: Sequence[Any]) -> Any:
        with SqlTraceContext(self._wal_ring, query, seq_of_params, database=self._database) as tracer:
            result = self._cursor.executemany(query, seq_of_params)
            tracer.set_rows_affected(getattr(self._cursor, "rowcount", 0))
            return result

    def fetchone(self) -> Any:
        return self._cursor.fetchone()

    def fetchall(self) -> List[Any]:
        return self._cursor.fetchall()

    def fetchmany(self, size: int = 0) -> List[Any]:
        return self._cursor.fetchmany(size) if size else self._cursor.fetchmany()

    def close(self) -> None:
        return self._cursor.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cursor, name)

    def __iter__(self):
        return iter(self._cursor)


class TracedConnection:
    """Wrapper around a DB-API connection providing auto-traced cursors."""

    _WRAPPER_ATTRS = frozenset({"_conn", "_wal_ring", "_database"})

    def __init__(self, conn: Any, wal_ring: WalRingBuffer, database: str = "sqlite3"):
        self._conn = conn
        self._wal_ring = wal_ring
        self._database = database

    def __setattr__(self, name: str, value: Any) -> None:
        if name in self._WRAPPER_ATTRS:
            object.__setattr__(self, name, value)
        else:
            setattr(self._conn, name, value)

    def cursor(self, *args, **kwargs) -> TracedCursor:
        c = self._conn.cursor(*args, **kwargs)
        return TracedCursor(c, self._wal_ring, database=self._database)

    def execute(self, query: str, params: Any = None) -> Any:
        c = self.cursor()
        return c.execute(query, params)

    def executemany(self, query: str, seq_of_params: Sequence[Any]) -> Any:
        c = self.cursor()
        return c.executemany(query, seq_of_params)

    def executescript(self, sql_script: str) -> Any:
        with SqlTraceContext(self._wal_ring, sql_script, None, database=self._database) as tracer:
            result = self._conn.executescript(sql_script)
            tracer.set_rows_affected(getattr(result, "rowcount", 0) if result is not None else 0)
            return result

    def commit(self) -> None:
        return self._conn.commit()

    def rollback(self) -> None:
        return self._conn.rollback()

    def close(self) -> None:
        return self._conn.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_val is None:
            self._conn.commit()
        else:
            self._conn.rollback()


class SqlInterceptor:
    """Manager for hooking databases and logging SQL queries into WalRingBuffer."""

    _orig_sqlite_connect = None
    _global_wal_ring: Optional[WalRingBuffer] = None

    def __init__(self, wal_ring: WalRingBuffer):
        self.wal_ring = wal_ring

    @classmethod
    def install_sqlite3_global(cls, wal_ring: WalRingBuffer) -> None:
        """Globally wraps `sqlite3.connect` to trace app SQL while skipping Blackbox WAL DBs."""
        if cls._orig_sqlite_connect is None:
            cls._orig_sqlite_connect = sqlite3.connect
        cls._global_wal_ring = wal_ring
        orig_connect = cls._orig_sqlite_connect

        wal_db_path = getattr(wal_ring, "db_path", ":memory:")
        wal_abs = os.path.abspath(wal_db_path) if wal_db_path and wal_db_path != ":memory:" else ":memory:"

        def _traced_sqlite_connect(database, *args, **kwargs):
            conn = orig_connect(database, *args, **kwargs)
            active_ring = cls._global_wal_ring
            if active_ring is None or getattr(active_ring, "_closed", False):
                return conn
            if getattr(_sql_hook_state, "in_record", False):
                return conn
            if kwargs.get("factory") is not None:
                return conn

            try:
                db_raw = os.fspath(database)
                if isinstance(db_raw, bytes):
                    db_str = db_raw.decode("utf-8", errors="replace")
                else:
                    db_str = str(db_raw)
            except TypeError:
                db_str = str(database)

            if db_str != ":memory:":
                norm_db = os.path.abspath(db_str)
                if norm_db == wal_abs or norm_db.endswith((
                    os.path.join(".blackbox", "wal.sqlite"),
                    "wal.sqlite",
                    "wal.baseline.sqlite",
                    ".baseline.sqlite",
                )):
                    return conn
            elif wal_abs == ":memory:":
                return conn

            return TracedConnection(conn, active_ring, database="sqlite3")

        sqlite3.connect = _traced_sqlite_connect

    @classmethod
    def uninstall_sqlite3_global(cls) -> None:
        """Restores the original `sqlite3.connect` function."""
        if cls._orig_sqlite_connect is not None:
            sqlite3.connect = cls._orig_sqlite_connect
            cls._orig_sqlite_connect = None
        cls._global_wal_ring = None

    def trace(self, query: str, params: Any = None, database: str = "sqlite") -> SqlTraceContext:
        """Returns a context manager for manual SQL query tracing."""
        return SqlTraceContext(self.wal_ring, query, params, database=database)

    def wrap_cursor(self, cursor: Any, database: str = "sqlite") -> TracedCursor:
        """Wraps a DB-API cursor with Blackbox tracing."""
        return TracedCursor(cursor, self.wal_ring, database=database)

    def hook_sqlite3_connection(self, conn: Any) -> TracedConnection:
        """
        Wraps a connection so all future cursors or executions from this connection
        are automatically traced into the WAL ring-buffer.
        """
        return TracedConnection(conn, self.wal_ring, database="sqlite3")

    def hook_sqlalchemy(self, engine: Any) -> None:
        """Hooks SQLAlchemy engine execution events if SQLAlchemy is present."""
        try:
            from sqlalchemy import event

            @event.listens_for(engine, "before_cursor_execute")
            def before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
                conn.info["bb_sql_start"] = time.perf_counter()

            @event.listens_for(engine, "after_cursor_execute")
            def after_cursor_execute(conn, cursor, statement, parameters, context, executemany):
                start = conn.info.pop("bb_sql_start", time.perf_counter())
                duration_ms = (time.perf_counter() - start) * 1000.0
                rowcount = getattr(cursor, "rowcount", 0)

                self.wal_ring.record(
                    event_type="sql_query",
                    source="sqlalchemy",
                    duration_ms=round(duration_ms, 3),
                    status="ok",
                    payload={
                        "query": statement.strip(),
                        "params": sanitize_sql_params(parameters, query=statement),
                        "database": getattr(engine.dialect, "name", "sql"),
                        "rows_affected": rowcount
                    }
                )

            @event.listens_for(engine, "handle_error")
            def handle_error(exception_context):
                conn_obj = getattr(exception_context, "connection", None)
                start = conn_obj.info.pop("bb_sql_start", time.perf_counter()) if conn_obj is not None else time.perf_counter()
                duration_ms = (time.perf_counter() - start) * 1000.0

                self.wal_ring.record(
                    event_type="sql_query",
                    source="sqlalchemy",
                    duration_ms=round(duration_ms, 3),
                    status="error",
                    payload={
                        "query": exception_context.statement.strip() if exception_context.statement else "",
                        "params": sanitize_sql_params(exception_context.parameters, query=exception_context.statement),
                        "database": getattr(engine.dialect, "name", "sql"),
                        "error": str(exception_context.original_exception),
                        "error_type": type(exception_context.original_exception).__name__
                    }
                )
        except ImportError:
            pass
