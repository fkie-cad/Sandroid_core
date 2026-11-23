"""AI-chat tools ``read_device_files`` (read Files lens rows' content off the
device) and ``query_database`` (query a database's local copy).

Toolset ``lenses``. The Files lens tools (``find_rows`` ``content_contains``,
``classify_rows``, ``get_rows``) only see local content: a kept watchlist
version or what this tool read. It selects rows like ``find_rows``
(``where``, ``scope``, ``keys``) with the structural fields only
(``content_contains`` is ignored: there is no content to match yet), reads
each file from the ONE device it pinned at the start
(:mod:`sandroid.ai.device_files`) and caches the result in
``<session>/ai/content_cache/``. A SQLite companion row (``-wal``, ``-shm``,
``-journal``) is read as its database. Files that cannot be read get a
negative cache entry, so the lens tools report them as
``content_unreadable`` instead of missing. Rows recorded on another device
than the one it would read are refused. It returns counts, never content:
the content reaches the model only through the Files digests (capped;
masked with ``ai.mask_sensitive`` on).

``REVERSIBLE`` with ``can_remember_choice``: it pulls app-private data to show
it to a remote model, so the analyst approves it (once, or "allow always"),
like ``pull_path``. It claims no device lease and writes nothing on the
device; while a WORLD lease is held (snapshot restore, emulator restart) it
answers ``busy``, and a WORLD lease taken mid-run stops it (``stop_reason``
``busy``, partial).

SQLite databases are not streamed into a throwaway copy: they are pulled
through the Files lens's pull core (:mod:`sandroid.core.watch_pull`, pinned
to the serial, its reads noted): a watched database gets a new kept version
(``trigger: "ai"``; nothing when the device hashes match the newest one),
any other its one quick-look copy (replacing the analyst's). The digest is
rendered from that copy, which the Inspector shows and ``query_database``
queries -- one copy for the analyst, the Inspector and the AI. The result
lists them in ``databases_pulled``.

``query_database`` (READ_ONLY, never pulls) reads such a local copy: the
schema, or one read-only SELECT with rows as ``{column: value}``; masked
columns read as NULL with ``ai.mask_sensitive`` on.
"""

from __future__ import annotations

import atexit
import contextlib
import fnmatch
import json
import logging
import math
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sandroid.ai.tools.registry import RiskTier, ToolError, sandroid_tool

if TYPE_CHECKING:
    from collections.abc import Iterator

logger = logging.getLogger(__name__)

MAX_KEYS = 500
DEFAULT_MAX_FILES = 100
MAX_FILES = 300
DEFAULT_TOTAL_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
#: Keys listed in a result.
MAX_KEYS_READ = 50
MAX_SKIPPED_KEYS = 10
SQLITE_MODES = ("sample", "tables", "skip")
SKIP_REASONS = (
    "binary",
    "too_big",
    "permission_denied",
    "gone",
    "not_regular",
    "review_row",
    "budget",
    "sqlite_skipped",
    "cancelled",
    "error",
)
#: ``where`` fields that read local content: ignored here (there is none yet).
CONTENT_WHERE = ("content_contains",)


def _device_path_ok(path: str) -> bool:
    """An absolute device path without ``..`` segments or control characters
    (a key read although the Files lens has no row for it).
    """
    if not path.startswith("/") or len(path) > 4096:
        return False
    if any(ord(ch) < 32 for ch in path):
        return False
    return ".." not in path.split("/")


def _audit(summary: str, data: dict) -> None:
    """One ``ai/files_read`` line on the session timeline."""
    try:
        from sandroid.core import timeline

        timeline.emit("ai", "files_read", summary=summary, actor="ai", data=data)
    except Exception:
        logger.debug("files_read timeline line failed", exc_info=True)


def _int_arg(value: Any, name: str, default: int, low: int, high: int) -> int:
    from sandroid.ai.tools.lens_rows import _invalid

    if value is None:
        return default
    try:
        value = int(value)
    except (TypeError, ValueError) as exc:
        raise _invalid(f"{name} must be an integer") from exc
    if not low <= value <= high:
        raise _invalid(f"{name} must be between {low} and {high}")
    return value


def _watchlist_fresh(path: str, row_last: Any) -> bool:
    """A kept watchlist version at least as new as the row's last write."""
    try:
        from sandroid.core import watchlist_store

        versions = watchlist_store.version_dirs(path)
        if not versions:
            return False
        when = watchlist_store.version_time(versions[-1])
    except Exception:
        return False
    from sandroid.ai.device_files import _as_float

    last = _as_float(row_last)
    if last is None:
        return True
    return when is not None and when.timestamp() >= last


_DESCRIPTION = (
    "Read the content of Files lens rows from the device into the session's "
    "local content cache, so find_rows content_contains, classify_rows and "
    "get_rows can use it (they never read the device themselves). Select rows "
    "like find_rows: where (same fields), scope, or keys. Reads text heads "
    "(64 KB per file by default), decodes gzip/ABX/prefs/JSON and samples "
    "SQLite databases (<=16 MB with WAL; kept as a version / quick look "
    "for query_database); binary files keep only size and type. Review "
    "rows are skipped. Returns counts, never content. Ctrl+X stops it "
    "(partial; what was read stays cached)."
)


@sandroid_tool(
    name="read_device_files",
    description=_DESCRIPTION,
    parameters={
        "type": "object",
        "properties": {
            "keys": {
                "type": "array",
                "items": {"type": "string"},
                "description": (
                    "Only these Files row keys (device paths), <=500; an "
                    "absolute device path without a row is read too."
                ),
            },
            "where": {
                "type": "object",
                "description": (
                    "Row filter, the same structural fields as find_rows on "
                    "the files lens: path_glob[], ops, process, app, "
                    "watched, min_count, text, regex. content_contains is "
                    "ignored (there is no local content to match yet)."
                ),
            },
            "scope": {
                "type": "string",
                "enum": ["shown", "all"],
                "description": (
                    "shown (default): the rows the Files lens shows; all: "
                    "also the rows its filters hide."
                ),
                "default": "shown",
            },
            "only_missing": {
                "type": "boolean",
                "description": (
                    "Skip files whose kept watchlist version is as new as the "
                    "row's last write (default true). Valid cache entries "
                    "(same device mtime and size) are never read again "
                    "unless refresh."
                ),
                "default": True,
            },
            "max_files": {
                "type": "integer",
                "description": "Device reads at most (default 100, <=300).",
                "default": DEFAULT_MAX_FILES,
            },
            "max_bytes_per_file": {
                "type": "integer",
                "description": "Bytes per text file (default 65536, <=1048576).",
                "default": 65536,
            },
            "max_total_bytes": {
                "type": "integer",
                "description": "Device bytes in all (default 8 MB, <=32 MB).",
                "default": DEFAULT_TOTAL_BYTES,
            },
            "sqlite": {
                "type": "string",
                "enum": list(SQLITE_MODES),
                "description": (
                    "sample (default): tables, row counts and 3 sample rows "
                    "of up to 10 tables; tables: names and counts; skip."
                ),
                "default": "sample",
            },
            "refresh": {
                "type": "boolean",
                "description": "Read again even when the cache is valid.",
                "default": False,
            },
        },
    },
    risk=RiskTier.REVERSIBLE,
    category="lens_rows",
    can_remember_choice=True,
)
def read_device_files(
    keys: list[str] | None = None,
    where: dict | None = None,
    scope: str = "shown",
    only_missing: bool = True,
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes_per_file: int = 65536,
    max_total_bytes: int = DEFAULT_TOTAL_BYTES,
    sqlite: str = "sample",
    refresh: bool = False,
) -> dict[str, Any]:
    """Read Files rows' content from the device; see the tool description."""
    from sandroid.ai import device_files as df
    from sandroid.ai.loop import (
        current_run_context,
        report_tool_progress,
        tool_time_remaining,
    )
    from sandroid.ai.tools.lens_rows import (
        _as_list,
        _check_scope,
        _collect,
        _Details,
        _filter,
        _invalid,
        _scoped,
        change_time,
        compile_where,
    )
    from sandroid.services.row_highlights import normalize_key

    scope = _check_scope(scope)
    max_files = _int_arg(max_files, "max_files", DEFAULT_MAX_FILES, 1, MAX_FILES)
    per_file = _int_arg(
        max_bytes_per_file,
        "max_bytes_per_file",
        df.DEFAULT_BYTES_PER_FILE,
        1,
        df.MAX_BYTES_PER_FILE,
    )
    total_cap = _int_arg(
        max_total_bytes, "max_total_bytes", DEFAULT_TOTAL_BYTES, 1, MAX_TOTAL_BYTES
    )
    if sqlite not in SQLITE_MODES:
        raise _invalid(f"sqlite must be one of {', '.join(SQLITE_MODES)}")
    if where is not None and not isinstance(where, dict):
        raise _invalid("where must be an object")
    key_list = [normalize_key("files", k) for k in _as_list(keys)]
    if len(key_list) > MAX_KEYS:
        raise _invalid(f"at most {MAX_KEYS} keys")

    if df.world_busy():
        raise ToolError(
            "busy",
            "a snapshot restore or emulator restart is running; the device "
            "cannot be read now",
            retryable=True,
            hint="Try again when it has finished.",
        )
    root = df.cache_root()
    if root is None:
        raise ToolError(
            "tool_failed",
            "no analysis session is open, so there is nowhere to keep the content",
            hint="Open or start a session first.",
        )

    # Structural fields only: content_contains needs the content this call
    # is about to read (it would select nothing).
    ignored = [f for f in CONTENT_WHERE if (where or {}).get(f) not in (None, "")]
    structural = {k: v for k, v in (where or {}).items() if k not in CONTENT_WHERE}
    preds, where_summary = compile_where("files", structural, _Details(masked=False))
    got = _collect("files")
    rows = _scoped(got.rows, scope)
    unknown: list[str] = []
    adhoc: list[str] = []
    if key_list:
        by_key = {r["key"]: r for r in rows}
        missing = [k for k in dict.fromkeys(key_list) if k not in by_key]
        # A plain device path the Files lens has no row for (nothing touched
        # it while the monitor ran) is read all the same: same approval,
        # same device, same caps. Anything that is no absolute path stays
        # unknown.
        adhoc = [k for k in missing if _device_path_ok(k)]
        unknown = [k for k in missing if k not in adhoc]
        rows = [by_key[k] for k in dict.fromkeys(key_list) if k in by_key]
    matched = _filter(rows, preds) + [{"key": k} for k in adhoc]

    skipped = dict.fromkeys(SKIP_REASONS, 0)
    skipped_keys: dict[str, list[str]] = {}

    def skip(reason: str, key: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1
        listed = skipped_keys.setdefault(reason, [])
        if len(listed) < MAX_SKIPPED_KEYS:
            listed.append(key)

    # A SQLite companion row (x.db-wal, -shm, -journal) stands for its
    # database: one read. Its content changes count for the database, taken
    # over ALL collected rows (as the lens tools do), not only the matched.
    changes: dict[str, float] = {}
    for row in got.rows:
        key = str(row.get("key") or "")
        t = df._as_float(change_time(row))
        if t is not None:
            path = df.db_base(key) or key
            changes[path] = max(t, changes.get(path, t))
    targets: dict[str, Any] = {}
    watched: set[str] = set()
    for row in matched:
        if row.get("scope") is not None:
            skip("review_row", row["key"])
            continue
        key = str(row["key"])
        path = df.db_base(key) or key
        targets[path] = changes.get(path)
        if row.get("watched") and path == key:
            watched.add(path)
    candidates = list(targets.items())

    result: dict[str, Any] = {
        "serial": None,
        "candidates": len(matched),
        "read": 0,
        "cached": 0,
        "bytes_read": 0,
        "partial": False,
        "stop_reason": None,
    }
    if where_summary:
        result["where"] = where_summary
    if ignored:
        result["ignored_where"] = ignored
    if unknown:
        result["unknown_keys"] = unknown[:MAX_SKIPPED_KEYS]
    keys_read: list[str] = []

    if candidates:
        serial, recorded = df.read_target()
        if not serial:
            raise ToolError(
                "device_unavailable",
                "no device is selected, so there is nothing to read from",
                hint="Select a device (or start the file monitor) first.",
            )
        if recorded and recorded != serial:
            raise ToolError(
                "device_unavailable",
                f"the Files rows were recorded on {recorded}, but the device "
                f"that would be read is {serial}",
                hint=f"Select {recorded} again (or start the monitor on "
                f"{serial}) and read then; reading {serial} would mix devices.",
                details={"reason": "wrong_device", "recorded": recorded},
            )
        result["serial"] = serial
        ctx = current_run_context()
        cancel = getattr(ctx, "cancel_event", None)
        left = tool_time_remaining()
        deadline = (
            None
            if left is None
            else time.monotonic() + max(0.0, left - df.DEADLINE_MARGIN_S)
        )

        def should_stop() -> str | None:
            if cancel is not None and cancel.is_set():
                return "cancelled"
            if deadline is not None and time.monotonic() > deadline:
                return "deadline"
            if df.world_busy():
                return "busy"
            return None

        written: list[Any] = []
        pulled: list[dict[str, Any]] = []
        _read_rows(
            df.DeviceFileReader(serial, should_stop=should_stop),
            root,
            candidates,
            result,
            skip,
            keys_read,
            written,
            should_stop=should_stop,
            progress=report_tool_progress,
            only_missing=bool(only_missing),
            refresh=bool(refresh),
            max_files=max_files,
            per_file=per_file,
            total_cap=total_cap,
            sqlite=sqlite,
            db_copy=_db_puller(serial, should_stop, watched, pulled),
        )
        if pulled:
            result["databases_pulled"] = pulled[:MAX_KEYS_READ]
        try:
            df.evict(root, keep=written)
        except Exception:
            logger.debug("content cache eviction failed", exc_info=True)

    if skipped["budget"] and result["stop_reason"] is None:
        result["stop_reason"] = "budget"
    result["partial"] = result["stop_reason"] is not None
    result["skipped"] = skipped
    result["keys_read"] = keys_read[:MAX_KEYS_READ]
    if len(keys_read) > MAX_KEYS_READ:
        result["keys_read_truncated"] = len(keys_read) - MAX_KEYS_READ
    result["skipped_keys"] = skipped_keys
    noted = ", ".join(f"{k} {v}" for k, v in skipped.items() if v)
    on = f" from {result['serial']}" if result["serial"] else ""
    summary = (
        f"Read {result['read']} of {len(matched)} files{on} "
        f"({result['cached']} already local"
        + (f"; skipped: {noted}" if noted else "")
        + (f"; stopped early: {result['stop_reason']}" if result["partial"] else "")
        + ")"
    )
    if ignored:
        summary += "; content_contains was ignored (nothing local to match yet)"
    if result["read"] or result["cached"]:
        summary += "; find_rows content_contains / classify_rows now see them"
    result = {"summary": summary, **result}
    _audit(
        summary + (f": {where_summary}" if where_summary else ""),
        {
            "serial": result["serial"],
            "where": where_summary,
            "keys": len(key_list),
            "candidates": len(matched),
            "read": result["read"],
            "cached": result["cached"],
            "bytes_read": result["bytes_read"],
            "skipped": {k: v for k, v in skipped.items() if v},
            "partial": result["partial"],
            "stop_reason": result["stop_reason"],
        },
    )
    return result


def _copy_kept(entry: Any) -> bool:
    """A database entry still has its local copy (one read before copies
    were kept, or whose quick look was replaced since, is read again so
    ``query_database`` and the Inspector find it).
    """
    meta = entry.meta
    if meta.get("label") != "sqlite" or entry.negative:
        return True
    copy = meta.get("copy")
    return bool(copy) and Path(copy).is_file()


def _is_watched(path: str, watched: set[str]) -> bool:
    """A ★ path: the lens row says so, or the persisted watchlist (paths and
    wildcard patterns) holds it.
    """
    if path in watched:
        return True
    try:
        from sandroid.core import watchlist_store

        if path in watchlist_store.load_membership():
            return True
        return any(
            fnmatch.fnmatchcase(path, p) for p in watchlist_store.load_patterns()
        )
    except Exception:
        return False


def _keeps_versions(path: str, watched: set[str]) -> bool:
    """A path whose database pulls become kept versions: a ★ path, or one
    that already has kept versions (it was watched before) -- the
    Inspector shows the newest version then, so the AI reads that copy too.
    """
    if _is_watched(path, watched):
        return True
    try:
        from sandroid.core import watchlist_store

        return bool(watchlist_store.version_dirs(path))
    except Exception:
        return False


def _db_puller(
    serial: str,
    should_stop: Any,
    watched: set[str],
    pulled: list[dict[str, Any]],
) -> Any:
    """``path ->`` :class:`~sandroid.ai.device_files.DbCopy`: pull a
    database (+ ``-wal`` / ``-journal``) through the Files lens's pull core,
    pinned to *serial*: a new version of a watched file or of one with
    kept versions (``trigger: "ai"``; no copy when the device hashes match
    the newest version), else the
    file's one quick-look copy (it replaces the analyst's). The reads are
    noted, so the monitor does not count them as the app's activity.
    """
    from sandroid.ai import device_files as df

    def pull(path: str) -> Any:
        from sandroid.core import watch_pull, watchlist_store
        from sandroid.core.adb import Adb

        stop = should_stop()
        if stop:
            return df.DbCopy(stop)
        keep = _keeps_versions(path, watched)
        members = [path, *(path + s for s in watch_pull.SQLITE_COMPANIONS)]
        t0 = time.time()
        try:
            with Adb.targeting(serial):
                access = watch_pull.default_access(should_stop)
                if keep:
                    outcome = watch_pull.pull_version(
                        path, access=access, trigger="ai", actor="ai"
                    )
                else:
                    outcome = watch_pull.pull_quicklook(path, access=access, actor="ai")
        finally:
            t1 = time.time()
            for member in members:
                df.note_tool_read(member, serial, t0, t1)
        if outcome.kind == watch_pull.KIND_ERROR:
            stop = should_stop()
            detail = outcome.error or "pull failed"
            if stop:
                return df.DbCopy(stop, detail=detail)
            missing = watch_pull._says_missing(detail)
            return df.DbCopy("gone" if missing else "error", detail=detail)
        directory = outcome.version_dir
        if directory is None:
            return df.DbCopy("error", detail="the pull kept no copy")
        file = watchlist_store.version_file(directory, path)
        size = (outcome.facts or (None, None))[0]
        moved = 0 if outcome.kind == watch_pull.KIND_CHECK else int(size or 0)
        source = "quicklook" if outcome.kind == watch_pull.KIND_QUICKLOOK else "version"
        version = directory.name if source == "version" else None
        pulled.append(
            {"path": path, "kept_as": source}
            | ({"version": version} if version else {})
            | ({"unchanged": True} if outcome.kind == watch_pull.KIND_CHECK else {})
        )
        return df.DbCopy("read", file, moved, source, version)

    return pull


def _read_rows(
    reader: Any,
    root: Any,
    candidates: list[tuple[str, Any]],
    result: dict[str, Any],
    skip: Any,
    keys_read: list[str],
    written: list[Any],
    *,
    should_stop: Any,
    progress: Any,
    only_missing: bool,
    refresh: bool,
    max_files: int,
    per_file: int,
    total_cap: int,
    sqlite: str,
    db_copy: Any = None,
) -> None:
    """Stat every candidate once, then read them one by one (in place).

    *candidates*: ``(path, last content change)``. Unreadable files get a
    negative cache entry; valid entries (positive or negative) are not read
    again.
    """
    from sandroid.ai import device_files as df

    total = len(candidates)
    progress(0, total, note="reading", force=True)
    # The device-state token BEFORE anything is stat'ed or read: a restore
    # during the call leaves its entries stale.
    world = df.world_token(reader.serial)
    entries = {path: df.load_entry(path, root) for path, _t in candidates}
    wals = [
        p + "-wal"
        for p, e in entries.items()
        if df.is_db_name(p) or (e is not None and e.meta.get("label") == "sqlite")
    ]
    stats = reader.stat([p for p, _t in candidates] + wals)
    reads = 0

    def remember(path: str, status: str, st: Any, wal: Any, last: Any) -> None:
        try:
            entry = df.remember_unreadable(
                root,
                reader,
                path,
                status,
                st,
                wal=wal,
                row_last=last,
                cap=per_file,
                sqlite=sqlite,
                world=world,
            )
            written.append(entry.dir)
        except Exception:
            logger.debug("negative cache entry failed", exc_info=True)

    def stop_here(i: int, reason: str) -> None:
        result["stop_reason"] = reason
        for rest, _t in candidates[i:]:
            skip("cancelled", rest)

    for i, (path, last) in enumerate(candidates):
        stop = should_stop()
        if stop:
            stop_here(i, stop)
            break
        st = stats.get(path) or df.Stat(path, error="error")
        wal = stats.get(path + "-wal")
        entry = entries.get(path)
        if st.error:
            skip(st.error, path)
            if st.error in df.NEGATIVE_STATUSES:
                remember(path, st.error, st, wal, last)
        elif not st.regular:
            skip("not_regular", path)
            remember(path, "not_regular", st, wal, last)
        elif (
            not refresh
            and entry is not None
            and _copy_kept(entry)
            and entry.valid(
                row_last=last,
                serial=reader.serial,
                mtime=st.mtime,
                size=st.size,
                wal=wal,
                cap=per_file,
                sqlite=sqlite,
                root_mode=reader.mode,
            )
        ):
            written.append(entry.dir)  # used by this call: never evicted now
            if entry.negative:
                skip(entry.status, path)
            else:
                result["cached"] += 1
        elif only_missing and not refresh and _watchlist_fresh(path, last):
            result["cached"] += 1
        elif df.db_too_big(path, st, wal) and sqlite != "skip":
            skip("too_big", path)
            remember(path, "too_big", st, wal, last)
        elif reads >= max_files:
            skip("budget", path)
            result["stop_reason"] = "max_files"
        else:
            need = df.expected_bytes(path, st, wal, per_file, sqlite)
            left = total_cap - result["bytes_read"]
            if need > left:
                skip("budget", path)
            else:
                try:
                    outcome = df.read_into_cache(
                        reader,
                        root,
                        path,
                        st,
                        wal=wal,
                        row_last=last,
                        cap=per_file,
                        sqlite=sqlite,
                        budget_left=left,
                        world=world,
                        db_copy=db_copy,
                    )
                except Exception:
                    logger.warning("reading %s failed", path, exc_info=True)
                    outcome = df.FileOutcome("error")
                reads += 1
                result["bytes_read"] += outcome.bytes_read
                if outcome.entry is not None:
                    written.append(outcome.entry.dir)
                if outcome.status == "read":
                    result["read"] += 1
                    keys_read.append(path)
                elif outcome.status in ("cancelled", "deadline", "busy"):
                    stop_here(i, outcome.status)
                    break
                else:
                    skip(outcome.status, path)
        progress(i + 1, total, note="reading")
    progress(total, total, note="read", force=True)


# =============================================================================
# query_database: read a local copy of a SQLite database
# =============================================================================

#: Tables listed by the schema answer.
MAX_SCHEMA_TABLES = 60
#: Columns listed per table by the schema answer.
MAX_SCHEMA_COLUMNS = 60
#: Rows a query answer holds (default / at most).
DEFAULT_QUERY_ROWS = 50
MAX_QUERY_ROWS = 200
#: Characters per cell (default / at most).
DEFAULT_CELL_CHARS = 200
MAX_CELL_CHARS = 1000
#: Rough JSON size of the rows of one answer.
QUERY_RESULT_BYTES = 32 * 1024
#: Bytes of a BLOB shown as hex.
BLOB_HEX_BYTES = 32
#: Open database browsers kept for the next query (each holds a private copy).
BROWSER_CACHE = 2

_BROWSERS_LOCK = threading.Lock()
_BROWSERS: OrderedDict[tuple, _Browser] = OrderedDict()
_HOOKED = False


class _Browser:
    """One cached :class:`~sandroid.core.file_inspect.SqliteBrowser`."""

    __slots__ = ("browser", "dropped", "users")

    def __init__(self, browser: Any) -> None:
        self.browser = browser
        self.users = 0
        self.dropped = False


def _stamp(file: Path) -> tuple:
    """Mtime and size of *file* and its ``-wal`` / ``-journal``: a quick-look
    copy is replaced in place, so a new copy must be a new key.
    """
    out = []
    for suffix in ("", "-wal", "-journal"):
        try:
            st = Path(str(file) + suffix).stat()
        except OSError:
            continue
        out.append((suffix, st.st_mtime_ns, st.st_size))
    return tuple(out)


def _close_quietly(browser: Any) -> None:
    try:
        browser.close()
    except Exception:
        logger.debug("closing a database browser failed", exc_info=True)


def _drop_locked(key: tuple) -> Any:
    """Take *key* out of the cache; returns its browser when it can be
    closed now (nobody uses it), else ``None`` (closed on release).
    """
    entry = _BROWSERS.pop(key)
    entry.dropped = True
    return entry.browser if entry.users == 0 else None


def close_browsers() -> None:
    """Close every cached browser (one in use closes when released).

    Called on an analysis-session change and at exit.
    """
    with _BROWSERS_LOCK:
        closing = [_drop_locked(key) for key in list(_BROWSERS)]
    for browser in closing:
        if browser is not None:
            _close_quietly(browser)


def _hook_once() -> None:
    """Close the cache on a session change and at exit (subscribed once)."""
    global _HOOKED
    with _BROWSERS_LOCK:
        if _HOOKED:
            return
        _HOOKED = True
    atexit.register(close_browsers)
    try:
        from sandroid.services import get_initialization_service

        get_initialization_service().on_session_change(lambda _c: close_browsers())
    except Exception:
        logger.debug("database browsers do not follow sessions", exc_info=True)


@contextlib.contextmanager
def database_browser(file: Path) -> Iterator[Any]:
    """A :class:`~sandroid.core.file_inspect.SqliteBrowser` of *file* from a
    small LRU (:data:`BROWSER_CACHE`, keyed by path and file stamp).

    A browser in use is never closed under its user: evicted or dropped by
    :func:`close_browsers`, it closes when the last user is done.

    Raises:
        sqlite3.Error / OSError: The copy could not be opened.
    """
    from sandroid.core import file_inspect as fi

    _hook_once()
    key = (str(file), _stamp(file))
    with _BROWSERS_LOCK:
        entry = _BROWSERS.get(key)
        if entry is not None:
            _BROWSERS.move_to_end(key)
            entry.users += 1
    if entry is None:
        fresh = fi.SqliteBrowser(file)
        closing: list[Any] = []
        with _BROWSERS_LOCK:
            entry = _BROWSERS.get(key)
            if entry is None:
                entry = _BROWSERS[key] = _Browser(fresh)
                fresh = None
            else:
                _BROWSERS.move_to_end(key)
            entry.users += 1
            while len(_BROWSERS) > BROWSER_CACHE:
                closing.append(_drop_locked(next(iter(_BROWSERS))))
        if fresh is not None:
            closing.append(fresh)
        for browser in closing:
            if browser is not None:
                _close_quietly(browser)
    try:
        yield entry.browser
    finally:
        with _BROWSERS_LOCK:
            entry.users -= 1
            done = entry.dropped and entry.users == 0
        if done:
            _close_quietly(entry.browser)


def _files_row(path: str) -> dict | None:
    """The Files lens row of *path* (``None``: not a row now)."""
    try:
        from sandroid.ai.tools.lens_rows import _collect

        return next((r for r in _collect("files").rows if r.get("key") == path), None)
    except Exception:
        logger.debug("Files rows unavailable for query_database", exc_info=True)
        return None


def _no_copy(path: str) -> ToolError:
    from sandroid.ai import device_files as df

    stale = None
    with contextlib.suppress(Exception):
        stale = df.load_entry(path)
    refresh = stale is not None and not stale.negative
    call = f"read_device_files(keys=[{path!r}]" + (
        ", refresh=true)" if refresh else ")"
    )
    return ToolError(
        "tool_failed",
        f"no local copy of {path} (never pulled, or read before copies were kept)",
        hint=f"Pull it first with {call}, then query again.",
        details={"reason": "no_local_copy", "path": path},
    )


def _cell(value: Any, limit: int, clipped: list[int]) -> Any:
    """One cell for the model: text clipped, a BLOB as text or hex."""
    if value is None or isinstance(value, bool | int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, bytes):
        head = f"[blob, {len(value)} bytes]"
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is not None and all(c.isprintable() or c in "\n\r\t" for c in text):
            value = f"{head} {text}"
        else:
            shown = value[:BLOB_HEX_BYTES].hex()
            more = "…" if len(value) > BLOB_HEX_BYTES else ""
            return f"{head} {shown}{more}"
    text = str(value)
    if len(text) > limit:
        clipped[0] += 1
        return text[: limit - 1] + "…"
    return text


def _column_names(columns: list[str]) -> list[str]:
    """Result columns made unique (``id``, ``id (2)``) for row dicts."""
    seen: dict[str, int] = {}
    out = []
    for name in columns:
        name = str(name)
        n = seen.get(name, 0) + 1
        seen[name] = n
        out.append(name if n == 1 else f"{name} ({n})")
    return out


def _schema(browser: Any, masked: bool) -> dict[str, Any]:
    from sandroid.ai import row_classifier as rc
    from sandroid.core import file_inspect as fi

    tables = []
    for info in browser.tables[:MAX_SCHEMA_TABLES]:
        identity = browser.identity(info.name)
        generated: set[str] = set()
        try:
            schema = browser.schema(info.name)
            columns = [
                {"name": name, "type": typ or ""} | ({"pk": pk} if pk else {})
                for name, typ, _nn, _default, pk in schema.columns
            ]
            generated = set(schema.generated)
        except Exception:
            columns = [{"name": name, "type": ""} for name in info.columns]
        if masked:
            # The query's masking rule: masked names, and every generated
            # column of a table that has one (it may compute from it).
            hides = any(rc.is_masked_name(c["name"]) for c in columns)
            for column in columns:
                if rc.is_masked_name(column["name"]) or (
                    hides and column["name"] in generated
                ):
                    column["masked"] = True
        entry: dict[str, Any] = {
            "name": info.name,
            "kind": info.kind,
            "rows": info.rows,
            "columns": columns[:MAX_SCHEMA_COLUMNS],
            "identity": identity.describe() if identity is not None else None,
            "select": fi.scan_sql(info.name, identity, with_rowid=True) + " LIMIT 20",
        }
        if len(columns) > MAX_SCHEMA_COLUMNS:
            entry["columns_more"] = len(columns) - MAX_SCHEMA_COLUMNS
        tables.append(entry)
    out: dict[str, Any] = {"tables": tables, "tables_total": len(browser.tables)}
    if len(browser.tables) > MAX_SCHEMA_TABLES:
        out["tables_more"] = len(browser.tables) - MAX_SCHEMA_TABLES
    return out


def _rows(
    browser: Any, sql: str, max_rows: int, cell_chars: int, masked: bool
) -> dict[str, Any]:
    from sandroid.ai import row_classifier as rc

    result = browser.query(
        sql,
        max_rows=max_rows,
        read_filter=rc.is_masked_name if masked else None,
    )
    if result.error:
        raise ToolError(
            "invalid_arguments",
            result.error,
            hint="Call query_database without sql for the tables and columns.",
            details={"reason": "query_error", "sql": result.sql[:500]},
        )
    names = _column_names(result.columns)
    clipped = [0]
    rows: list[dict[str, Any]] = []
    size = 0
    cut = "max_rows" if result.truncated else None
    for raw in result.rows:
        row = {
            name: _cell(value, cell_chars, clipped)
            for name, value in zip(names, raw, strict=False)
        }
        size += len(json.dumps(row, ensure_ascii=False, default=str))
        if rows and size > QUERY_RESULT_BYTES:
            cut = "size"
            break
        rows.append(row)
    out: dict[str, Any] = {
        "sql": result.sql,
        "columns": names,
        "rows": rows,
        "row_count": len(rows),
        "truncated": cut is not None,
    }
    if cut:
        out["truncated_reason"] = cut
    if clipped[0]:
        out["cells_clipped"] = clipped[0]
    if masked:
        out["masked_columns"] = result.masked_columns
    return out


@sandroid_tool(
    name="query_database",
    description=(
        "Read a SQLite database of the Files lens from its LOCAL copy (never "
        "the device): without sql the tables (kind, rows, columns with type "
        "and pk, identity = rowid or key columns, a suggested select); with "
        "sql one read-only SELECT, rows as {column: value}. Review rows use "
        "the run's copy. No local copy: read_device_files(keys=[path]) first. "
        "Use the identity column (rowid or the key) to mark rows."
    ),
    parameters={
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "The database's device path (Files row key).",
            },
            "sql": {
                "type": "string",
                "description": (
                    "One SELECT (or read pragma); omit for the schema. Select "
                    "the identity too (SELECT rowid, * ...) to mark rows."
                ),
            },
            "max_rows": {
                "type": "integer",
                "description": f"Rows returned (default {DEFAULT_QUERY_ROWS}, "
                f"<={MAX_QUERY_ROWS}).",
                "default": DEFAULT_QUERY_ROWS,
            },
            "max_cell_chars": {
                "type": "integer",
                "description": f"Characters per cell (default {DEFAULT_CELL_CHARS}, "
                f"<={MAX_CELL_CHARS}).",
                "default": DEFAULT_CELL_CHARS,
            },
        },
        "required": ["path"],
    },
    risk=RiskTier.READ_ONLY,
    category="lens_rows",
)
def query_database(
    path: str,
    sql: str | None = None,
    max_rows: int = DEFAULT_QUERY_ROWS,
    max_cell_chars: int = DEFAULT_CELL_CHARS,
) -> dict[str, Any]:
    """Schema or one read-only query of a database's local copy.

    The copy is the one Files marks resolve against
    (:func:`sandroid.services.content_marks.local_copy`): a review row's run
    copy, else the newest kept version or quick look. Nothing is pulled
    and nothing on the device is touched. With ``ai.mask_sensitive`` on,
    secret-named columns read as NULL however the query reaches them
    (``masked_columns``); the full-text index of such a table and
    ``sqlite_stat*`` are refused.
    """
    from sandroid.ai import row_classifier as rc
    from sandroid.ai.tools.lens_rows import _invalid
    from sandroid.core import file_inspect as fi
    from sandroid.services import content_marks as cm
    from sandroid.services.row_highlights import normalize_key

    if not isinstance(path, str) or not path.strip():
        raise _invalid("path must be a device path")
    max_rows = _int_arg(max_rows, "max_rows", DEFAULT_QUERY_ROWS, 1, MAX_QUERY_ROWS)
    cell_chars = _int_arg(
        max_cell_chars, "max_cell_chars", DEFAULT_CELL_CHARS, 20, MAX_CELL_CHARS
    )
    if sql is not None and not isinstance(sql, str):
        raise _invalid("sql must be a string")
    key = normalize_key("files", path)
    row = _files_row(key)
    copy = cm.local_copy(key, scope=(row or {}).get("scope"))
    if copy is None:
        raise _no_copy(key)
    kind = fi.detect_kind(copy.file)
    if kind != "sqlite":
        raise ToolError(
            "invalid_arguments",
            f"the local copy of {key} is not a SQLite database ({kind})",
            hint="Read it with get_rows instead.",
            details={"reason": "not_sqlite", "kind": kind},
        )
    masked = rc.mask_enabled()
    try:
        with database_browser(copy.file) as browser:
            if sql is None or not sql.strip():
                body = _schema(browser, masked)
            else:
                body = _rows(browser, sql, max_rows, cell_chars, masked)
    except ToolError:
        raise
    except Exception as exc:
        raise ToolError(
            "tool_failed",
            f"the local copy of {key} could not be opened: {exc}",
            details={"reason": "unreadable"},
        ) from exc
    return {"path": key, "copy": copy.info(), "masked": masked, **body}


__all__ = ["close_browsers", "database_browser", "query_database", "read_device_files"]
