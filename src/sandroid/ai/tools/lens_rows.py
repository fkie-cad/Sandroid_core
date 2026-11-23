"""AI-chat tools that find, classify, highlight and filter lens rows.

Toolset ``lenses``. Five tools, all ``READ_ONLY`` (they only change what the
Network and Files lenses show) and without a device resource:

* ``find_rows`` -- deterministic ``where`` predicates over the lens rows; with
  ``apply`` it creates (or extends) a highlight set or an AI filter itself, so
  key lists never travel through the model, and marks where the text fields
  matched (header, query parameter, JSON / form field, prefs key, text; at
  most 5 a row).
* ``classify_rows`` -- judgement queries ("personal data"): the batched model
  classifier of :mod:`sandroid.ai.row_classifier`, run through the chat
  session's client (non-reserved gateway slots), rows lighting up per batch;
  the places a verdict names (``where``) are marked too.
* ``highlight_rows`` / ``clear_highlights`` -- manual set edits;
  ``highlight_rows`` also marks places *inside* rows (``marks``; see
  :mod:`sandroid.services.content_marks`): Network headers, query
  parameters, JSON / form fields, text; Files database tables, columns,
  rows and cells, JSON fields, prefs keys, line ranges and text, resolved
  on the row's local copy.
* ``get_rows`` (deferred) -- compact digests for spot checks.

``classify_rows``, ``highlight_rows`` and ``clear_highlights`` (and
``find_rows`` with ``apply``) change the analyst's view: orchestrator only.

Rows come from the lens itself (its registered row source, so keys and the
``shown`` flag are exactly what the lens has) and, without a lens (or a
live Network lens that never polled), from the session flow log (Network)
or the monitor's event history (Files); there ``shown`` follows the lens's
saved rules only (``shown_basis`` says so; Network: the saved flow rules
and the saved ``N`` choice, which shows every flow by default).

Scope: by default (``scope="shown"``) the tools see exactly the rows the
lens's own filters let through: TLS-failure rows included (key
``tls_row_key``: the flow-log record id ``tls-<seq>`` namespaced by its flow
dir), rows hidden by the lens filters (the flow rules while ``N`` hides
their matches, app only, ``/``, review phases) left out. Network rows say
``noise`` when the flow rules flag them (dimmed in the lens, or hidden).
The AI filter is not a lens filter here: a new query or an extend of the
filter set sees every row the other filters let through.
Every result counts the matching rows the lens hides
(``hidden_by_lens_filters``; with a body/content predicate only the cheap
part is checked on them: ``hidden_not_searched``) and says how to include
them: ``scope="all"`` is the explicit opt-in. Sets record the hidden rows
they did not judge (``basis["not_judged"]``) for the bar's "N not judged".

A stdout-only TLS failure (the lens's ``t<n>`` row, no key yet) is paired
here with its flow-log record (same host, within 10 s, nearest first), so
it is a row even while the Network lens is hidden and does not poll. The
records the hidden lens has not loaded (``seq`` above its snapshot's
``polled_through``) are added from the flow log, as fallback rows.
"""

from __future__ import annotations

import contextlib
import fnmatch
import json
import logging
import re
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from sandroid.ai.tools.registry import RiskTier, ToolError, sandroid_tool
from sandroid.services.row_highlights import (
    LENSES,
    MAX_KEYS_PER_SET,
    MAX_NOT_JUDGED,
    HighlightError,
    StaleGenerationError,
    get_row_highlights,
    normalize_key,
    tls_row_key,
)

logger = logging.getLogger(__name__)

#: Keys returned by ``find_rows``.
MAX_RETURNED_KEYS = 50
#: Hard limit of rows one ``classify_rows`` call may send.
HARD_MAX_ROWS = 2000
#: ``keys`` accepted by the tools.
MAX_KEYS_ARG = 2000
MAX_HIGHLIGHT_KEYS = 500
MAX_GET_KEYS = 20
MAX_GET_LIMIT = 50
#: Content marks per ``highlight_rows`` call.
MAX_MARKS_ARG = 500
#: Unresolved marks listed in a result (the rest are counted).
MAX_UNRESOLVED = 50
#: Marks listed per row by ``get_rows``.
MAX_ROW_MARKS = 30
#: Why a Files place is refused on a Network row (and the reverse).
FILES_PLACE_ON_NETWORK = (
    "table / column / row / key / lines are places in a Files row; a Network "
    "mark names a part (url, query, header, body)"
)
#: Sampled reasons in a ``classify_rows`` result.
MAX_SAMPLES = 12
#: Verdicts in a ``classify_rows`` result (the set keeps all matches).
MAX_VERDICTS = 200
#: Characters of a body / file content a ``where`` predicate looks at.
HAYSTACK_CAP = 64 * 1024
#: Seconds one regex may spend on one row (windowed search).
REGEX_ROW_BUDGET_S = 0.25
#: Characters of a file's full local text ``content_contains`` searches (the
#: decoded text of a read is at most 1 MB; its last diff is searched apart).
CONTENT_SEARCH_CAP = 2 * 1024 * 1024
#: Ops letters of content changes (open/access/close-nowrite are noise).
_CHANGE_OPS = frozenset("CMDRA")
#: ``kind`` values of Network rows (TLS failures: key ``tls_row_key``).
NETWORK_KINDS = ("flow", "error", "tls")
#: Seconds between a stdout TLS line and its flow-log record (pairing).
TLS_PAIR_WINDOW_S = 10.0
#: A stdout-only TLS row younger than this may still reach the flow log.
TLS_YOUNG_S = 15.0
#: ``shown_basis`` of rows that do not come from the lens itself.
SHOWN_BASIS_FALLBACK = (
    "lens not open: the saved flow rules and the saved N choice decide (by "
    "default every flow is shown); rules added this session are not known here"
)
#: ``shown_basis`` of Files rows that do not come from the lens itself.
SHOWN_BASIS_FALLBACK_FILES = "hide rules only (lens not open)"
#: Flow-log rows newer than a hidden lens's last poll, at most (the lens's
#: own ``MAX_ROWS``).
MAX_ROWS_AFTER = 2000
#: ``scope`` values; the first is the default.
SCOPES = ("shown", "all")
#: Notes when the highlight set went away during a call.
NOTE_CLEARED = "set was cleared by the analyst during the scan"
NOTE_SWITCHED = (
    "the analysis session changed during the scan; nothing was highlighted in "
    "the new session"
)

_OP_LETTERS = (
    ("CREATE", "C"),
    ("DELETE", "D"),
    ("MOVE", "R"),
    ("RENAME", "R"),
    ("MODIFY", "M"),
    ("WRITE", "M"),
    ("ATTRIB", "A"),
)

_LENS_PROP = {
    "type": "string",
    "enum": list(LENSES),
    "description": "network (HTTP flows) or files (file-system rows).",
}

_WHERE_PROP = {
    "type": "object",
    "description": (
        "Row filter, all fields ANDed. Network: method[], host_glob[], "
        "path_glob[], url_regex, status (e.g. [200, '4xx']), "
        "content_type_glob, app, min_bytes, max_bytes, kind "
        "(flow/error/tls: tls = TLS handshake failed), text, body_contains, "
        "header_contains. Files: "
        "path_glob[], ops (letters CMDRA), process, app, watched, min_count, "
        "review_kind (changed/new/deleted), text, content_contains (local "
        "copies only: kept watchlist versions and files read with "
        "read_device_files; searches the full text, with "
        "ai.mask_sensitive on the masked text and no regex). "
        "regex=true makes text/*_contains regular expressions."
    ),
}

_SCOPE_PROP = {
    "type": "string",
    "enum": list(SCOPES),
    "description": (
        "shown (default): the rows the lens filters let through, TLS "
        "failures included (an AI filter does not narrow it). all: also the "
        "rows the lens filters hide (flow rules while N hides their matches, "
        "app only, /, phases); only "
        "when the analyst asks for them."
    ),
    "default": "shown",
}

_LABEL_PROP = {
    "type": "string",
    "description": "The ask in a few words (<=60 chars), shown in the lens.",
}

_SHORT_PROP = {
    "type": "string",
    "description": (
        "A 1-3 word label (<=14 chars) for the lens column and bar, e.g. "
        "'personal data', 'POST api.x', 'email'. Pass it; the automatic one "
        "is a guess."
    ),
}

_REGEX_PROP = {
    "type": "boolean",
    "description": "Alias of where.regex (text/*_contains as regular expressions).",
}

_MARK_ITEM = {
    "type": "object",
    "description": (
        "One place in the row plus why. Network: part (+ side, name / json / "
        "form / text). Files: table (+ column, row) for a database, json for "
        "a JSON file, key for prefs/XML, lines, or text."
    ),
    "properties": {
        "part": {
            "type": "string",
            "enum": ["url", "query", "header", "body"],
            "description": "Network: where in the flow.",
        },
        "side": {
            "type": "string",
            "enum": ["request", "response"],
            "description": "header / body: which side.",
        },
        "name": {
            "type": "string",
            "description": "query parameter or header name.",
        },
        "index": {
            "type": "integer",
            "description": "Which one of repeated names (0 = first; omit: all).",
        },
        "json": {
            "type": "string",
            "description": (
                "body / JSON file: JSON path ($.user.email, $.items[0].id, "
                '$["a-b"], [*]).'
            ),
        },
        "form": {"type": "string", "description": "body: form field name."},
        "text": {
            "type": "string",
            "description": "body / text file: literal text, 3-200 characters.",
        },
        "table": {
            "type": "string",
            "description": "Files database: table (alone: the whole table).",
        },
        "column": {"type": "string", "description": "Files database: column."},
        "row": {
            "type": "object",
            "description": (
                'Files database: {"rowid": n} or {"pk": {column: value}} (the '
                "table's identity from query_database); with column: one cell."
            ),
        },
        "key": {"type": "string", "description": "Files prefs/XML: key name."},
        "lines": {
            "type": "array",
            "items": {"type": "integer"},
            "description": "Files text: [first, last] line, 1-based.",
        },
        "reason": {"type": "string", "description": "Why, a few words."},
    },
}

_MARKS_PROP = {
    "type": "object",
    "description": (
        "{row key: [place, ...]} (<=500 places a call). Read the row first "
        "(get_flow_detail / get_rows; databases: query_database) and name the "
        "structure (header, JSON path, table/column/row, key) rather than text."
    ),
    "additionalProperties": {"type": "array", "items": _MARK_ITEM},
}

_HID_PROP = {
    "type": "string",
    "description": "Existing highlight set id (h<n>) to extend instead of a new one.",
}

# =============================================================================
# Helpers
# =============================================================================


def _invalid(message: str, hint: str | None = None, **details: Any) -> ToolError:
    return ToolError("invalid_arguments", message, hint=hint, details=details or None)


def _in_subagent() -> bool:
    """True when the call runs in a subagent's turn (fails closed)."""
    try:
        from sandroid.ai.loop import (
            ORCHESTRATOR_ID,
            _current_owner_id,
            current_run_context,
        )

        ctx = current_run_context()
        owner = _current_owner_id.get()
    except Exception:
        return True
    if ctx is not None:
        return getattr(ctx, "agent_id", None) != ORCHESTRATOR_ID
    if owner is None:
        return False  # not an AI turn (direct call, test)
    return owner != ORCHESTRATOR_ID


def _require_orchestrator(name: str) -> None:
    if _in_subagent():
        raise ToolError(
            "denied",
            f"{name} changes the analyst's lens view and runs only in the main chat",
            hint="Report the rows (keys and reasons) back instead.",
        )


def _store():
    store = get_row_highlights()
    try:
        from sandroid.ai.results import session_root

        root = session_root()
        if root is not None:
            store.bind_folder(root)
    except Exception:
        logger.debug("binding highlights failed", exc_info=True)
    return store


def _check_lens(lens: Any) -> str:
    if lens not in LENSES:
        raise _invalid(f"lens must be one of {', '.join(LENSES)}, got {lens!r}")
    return str(lens)


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list | tuple | set):
        return list(value)
    return [value]


def _audit(summary: str, data: dict) -> None:
    """One ``ai/highlight`` line on the session timeline."""
    try:
        from sandroid.core import timeline

        timeline.emit("ai", "highlight", summary=summary, actor="ai", data=data)
    except Exception:
        logger.debug("highlight timeline line failed", exc_info=True)


# =============================================================================
# Row sources
# =============================================================================


def _normalize_row(lens: str, row: Mapping[str, Any]) -> dict | None:
    """A copy with ``key`` set to the annotation key (``None``: not taggable)."""
    out = dict(row)
    if lens == "network":
        fid = row.get("flow_id")
        if not fid:
            # A stdout-only TLS failure the flow log has not caught up with
            # (the lens's ``t<n>`` row): no stable key yet.
            return None
        out["key"] = str(fid)
    else:
        path = str(row.get("path") or row.get("key") or "")
        if not path or path.endswith("/") or "*" in path or path[0] == "\u2605":
            return None  # group ("dir/"), idle fold ("★ idle") and pattern rows
        out["key"] = normalize_key(lens, path)
        out.setdefault("path", path)
    out["shown"] = bool(row.get("shown", True))
    return out


def _spotlight_package() -> str | None:
    try:
        from sandroid.services import get_spotlight_service

        app = get_spotlight_service().get_app_tuple()
    except Exception:
        return None
    return app[0] if app else None


def _filter_bypass(lens: str) -> Callable[[str], bool]:
    """Rows of the lens's active AI filter set beat the noise rules (as in
    the lens, ``HighlightView.bypass_noise``).
    """
    store = get_row_highlights()
    fid = store.filter_set(lens)
    if not fid:
        return lambda _key: False
    return lambda key: any(e[0] == fid for e in store.lookup(lens, key))


def _network_noise() -> tuple[Callable[[dict], bool], bool]:
    """``(flagged, hide)``: the Network lens's flow rules on a row, and
    whether the lens hides what they flag.

    The lens is not open, so this reads the config: the saved rules
    (``tui.network_noise_rules``; this session's rules from ``Z`` live only
    in the lens) and ``tui.network_hide_noise`` (False, the default: every
    flow is shown). The spotlight app's flows skip the default rules, and
    rows of the active AI filter set are never flagged (as in the lens).
    """
    try:
        from sandroid.tui.widgets.network_rules import NetworkRules
    except Exception:  # pragma: no cover - import guard
        return (lambda _row: False), False
    try:
        from sandroid.config import get_config

        hide = bool(get_config().tui.network_hide_noise)
    except Exception:
        hide = False
    rules = NetworkRules.from_config()
    focus = _spotlight_package()
    bypass = _filter_bypass("network")

    def flagged(row: dict) -> bool:
        app = str(row.get("app") or "")
        return rules.hides(
            str(row.get("host") or "?"),
            str(row.get("path") or ""),
            app,
            skip_defaults=bool(focus) and app == focus,
        ) and not bypass(str(row.get("key") or ""))

    return flagged, hide


def _files_noise() -> Callable[[str], bool]:
    """The Files lens's hide rules (``NoiseRules.hidden_by``) on a key."""
    try:
        from sandroid.tui.widgets.monitor_view import NoiseRules

        rules = NoiseRules.from_config()
    except Exception:
        logger.debug("files noise rules unavailable", exc_info=True)
        return lambda _key: False
    bypass = _filter_bypass("files")
    return lambda key: rules.hidden_by(key) is not None and not bypass(key)


def _flow_log_rows() -> list[dict]:
    """The newest flow-log records as rows (the lens never polled)."""
    from sandroid.services import mitmproxy_flow_log as flow_log

    try:
        flow_dir = flow_log.resolve_flow_dir()
        records = flow_log.query_flows(flow_dir, limit=flow_log.HARD_LIMIT_CAP)["flows"]
    except Exception:
        logger.debug("flow log rows unavailable", exc_info=True)
        return []
    return _records_as_rows(records, flow_dir)


def _flow_log_rows_after(flow_dir: Path, seq: int) -> list[dict]:
    """Flow-log records with a ``seq`` above *seq* as rows: what a hidden
    Network lens (it does not poll) has not loaded yet. Read like the
    lens's poll: at most :data:`MAX_ROWS_AFTER` records, the newest kept.
    """
    from sandroid.services import mitmproxy_flow_log as flow_log

    records: list[dict] = []
    cursor = seq
    try:
        for _ in range(5):
            res = flow_log.query_flows(
                flow_dir, since_cursor=cursor, limit=flow_log.HARD_LIMIT_CAP
            )
            records.extend(res["flows"])
            cursor = res["next_cursor"]
            # Page to the end (the log keeps at most a few pages): the
            # newest rows are the ones the analyst asks about.
            if not res["truncated"]:
                break
    except Exception:
        logger.debug("newer flow log rows unavailable", exc_info=True)
        return []
    return _records_as_rows(records[-MAX_ROWS_AFTER:], flow_dir)


def _records_as_rows(records: list[dict], flow_dir: Path) -> list[dict]:
    """Flow-log records as rows; ``shown`` / ``noise`` follow the saved
    flow rules (:func:`_network_noise`).
    """
    rows = []
    for rec in records:
        if rec.get("kind") == "tls":
            row = _flow_log_tls_row(rec, flow_dir)
            if row is not None:
                rows.append(row)
            continue
        fid = rec.get("id")
        if not fid:
            continue
        kind = rec.get("kind") or ("error" if rec.get("error") else "flow")
        host = rec.get("host") or "?"
        path = rec.get("path") or ""
        rows.append(
            {
                "key": str(fid),
                "shown": True,
                "flow_id": str(fid),
                "seq": rec.get("seq"),
                "method": rec.get("method"),
                "url": f"{host}{path}",
                "host": host,
                "path": path,
                "status": rec.get("status_code"),
                "app": rec.get("app"),
                "req_type": rec.get("request_content_type"),
                "resp_type": rec.get("response_content_type"),
                "req_bytes": rec.get("request_bytes"),
                "resp_bytes": rec.get("response_bytes"),
                "kind": kind,
                "phase": rec.get("phase"),
                "time": rec.get("ts_end"),
                "error": rec.get("error"),
                "flow_dir": str(flow_dir),
            }
        )
    if rows:
        flagged, hide = _network_noise()
        for row in rows:
            row["noise"] = flagged(row)
            row["shown"] = not (hide and row["noise"])
    return rows


def _flow_log_tls_row(rec: Mapping[str, Any], flow_dir: Path) -> dict | None:
    """A TLS-failure record as a row, keyed like the lens (``tls_row_key``)."""
    seq = rec.get("seq")
    fid = tls_row_key(
        flow_dir, rec.get("id") or (f"tls-{seq}" if seq is not None else None)
    )
    if not fid:
        return None
    host = rec.get("host") or "?"
    reason = rec.get("tls_reason") or "tls"
    return {
        "key": str(fid),
        "shown": True,
        "flow_id": str(fid),
        "seq": seq,
        "method": "TLS",
        "url": f"https://{host}",
        "host": host,
        "path": "",
        "status": None,
        "app": rec.get("app"),
        "req_type": None,
        "resp_type": None,
        "req_bytes": 0,
        "resp_bytes": None,
        "kind": "tls",
        "phase": rec.get("phase"),
        "time": rec.get("ts_end"),
        "error": rec.get("error") or f"TLS handshake failed ({reason})",
        "flow_dir": str(flow_dir),
    }


def _is_noise(event_type: Any) -> bool:
    """OPEN / OPEN W / ACCESS / CLOSE: no content change, as in the monitor
    view (a write is its own MODIFY event; the AI's own reads look like
    this, too).
    """
    name = str(event_type or "").upper()
    if "MODIF" in name or "CREATE" in name or "DELETE" in name or "RENAME" in name:
        return False
    return any(t in name for t in ("OPEN", "ACCESS", "CLOSE"))


def change_time(row: Mapping[str, Any]) -> Any:
    """The row's last CONTENT change (``last_change``, else ``last`` when it
    has change ops), None for open/read-only rows: reads (the AI's own too)
    must not make cached content stale.
    """
    if "last_change" in row:
        return row.get("last_change")
    if _CHANGE_OPS & set(str(row.get("ops") or "").upper()):
        return row.get("last")
    return None


def _op_letter(event_type: Any) -> str:
    name = str(event_type or "").upper()
    for token, letter in _OP_LETTERS:
        if token in name:
            return letter
    return "A"


def _monitor_rows() -> list[dict]:
    """Files rows from the monitor's event history (one per canonical path)."""
    try:
        from sandroid.tui.controller_registry import get_monitor_controller

        controller = get_monitor_controller()
        if controller is None:
            return []
        events = controller.get_recent_events(limit=2000).get("events") or []
    except Exception:
        logger.debug("monitor rows unavailable", exc_info=True)
        return []
    try:
        from sandroid.core.watchlist_store import package_of
    except Exception:  # pragma: no cover - import guard

        def package_of(_p: str) -> str | None:
            return None

    from sandroid.ai.device_files import (
        is_own_read_process,
        monitor_serial,
        tool_read_at,
    )

    serial = monitor_serial()
    rows: dict[str, dict] = {}
    for ev in events:
        raw = ev.get("path")
        if not raw:
            continue
        if (
            _is_noise(ev.get("event_type"))
            and is_own_read_process(ev.get("process"))
            and tool_read_at(
                normalize_key("files", raw), ev.get("timestamp"), serial=serial
            )
        ):
            # read_device_files's own open/read: inside its read window on
            # the same device; never a write, never a later cat / su.
            continue
        key = normalize_key("files", raw)
        row = rows.get(key)
        ts = ev.get("timestamp")
        if row is None:
            try:
                app = package_of(key)
            except Exception:
                app = None
            row = rows[key] = {
                "key": key,
                "shown": True,
                "path": key,
                "ops": "",
                "count": 0,
                "processes": [],
                "first": ts,
                "last": ts,
                "last_change": None,
                "watched": False,
                "app": app,
                "review_kind": None,
                "scope": None,
            }
        noise = _is_noise(ev.get("event_type"))
        if not noise:
            letter = _op_letter(ev.get("event_type"))
            if letter not in row["ops"]:
                row["ops"] += letter
            row["last_change"] = ts
        row["count"] += 1
        proc = ev.get("process")
        if proc and proc not in row["processes"] and len(row["processes"]) < 3:
            row["processes"].append(proc)
        if not noise or row["last_change"] is None:
            row["last"] = ts
    noisy = _files_noise()
    for row in rows.values():
        row["shown"] = not noisy(row["key"])
    return list(rows.values())


def _max_seq(raw: list[dict]) -> int | None:
    seqs = []
    for r in raw:
        with contextlib.suppress(TypeError, ValueError):
            if r.get("seq") is not None:
                seqs.append(int(r["seq"]))
    return max(seqs) if seqs else None


class _Collected:
    """The rows of one call (see :func:`_collect`)."""

    __slots__ = ("max_seq", "newer", "rows", "source", "unkeyed", "unkeyed_old")

    def __init__(
        self,
        rows: list[dict],
        source: str,
        max_seq: int | None,
        unkeyed: int,
        unkeyed_old: int = 0,
        newer: int = 0,
    ) -> None:
        self.rows = rows
        self.source = source
        self.max_seq = max_seq
        #: Shown stdout-only TLS failures young enough to reach the flow log.
        self.unkeyed = unkeyed
        #: ... older ones (or in review): they cannot be highlighted.
        self.unkeyed_old = unkeyed_old
        #: Rows added from the flow log after the lens's last poll.
        self.newer = newer


def _tls_records(flow_dir: Path, rows: list[dict]) -> list[dict]:
    """The flow log's TLS-failure records around *rows*' times."""
    from datetime import datetime

    from sandroid.services import mitmproxy_flow_log as flow_log

    times = [float(r.get("time") or 0.0) for r in rows]
    start = datetime.fromtimestamp(min(times) - TLS_PAIR_WINDOW_S - 1.0)
    end = datetime.fromtimestamp(max(times) + TLS_PAIR_WINDOW_S + 1.0)
    try:
        res = flow_log.query_flows(
            flow_dir,
            start_time=start.isoformat(),
            end_time=end.isoformat(),
            limit=flow_log.HARD_LIMIT_CAP,
        )
    except Exception:
        logger.debug("TLS records unavailable", exc_info=True)
        return []
    return [r for r in res["flows"] if r.get("kind") == "tls"]


def _pair_unkeyed_tls(raw: list[dict]) -> None:
    """Give stdout-only TLS rows (key None) their flow-log key, in place.

    The lens pairs them only when it polls, and it polls only while shown;
    the tools pair them here (tool thread) the same way: a record of the
    same host within :data:`TLS_PAIR_WINDOW_S` seconds that no row of the
    view has yet, one record per row, nearest first. The key is the one the
    lens adopts on its next poll (``tls_row_key``), so the tint matches then.
    """
    pending = [
        r
        for r in raw
        if not r.get("flow_id") and r.get("kind") == "tls" and r.get("time")
    ]
    if not pending:
        return
    from sandroid.services import mitmproxy_flow_log as flow_log

    taken = {str(r["flow_id"]) for r in raw if r.get("flow_id")}
    by_dir: dict[str, list[dict]] = {}
    for row in pending:
        flow_dir = row.get("flow_dir")
        if not flow_dir:
            try:
                flow_dir = str(flow_log.resolve_flow_dir())
            except Exception:
                continue
        by_dir.setdefault(str(flow_dir), []).append(row)
    for flow_dir, rows in by_dir.items():
        candidates = []
        for rec in _tls_records(Path(flow_dir), rows):
            seq = rec.get("seq")
            key = tls_row_key(
                flow_dir, rec.get("id") or (f"tls-{seq}" if seq is not None else None)
            )
            if key and key not in taken:
                candidates.append((key, rec))
        pairs = []
        for i, row in enumerate(rows):
            for j, (_key, rec) in enumerate(candidates):
                if str(rec.get("host") or "?") != str(row.get("host") or "?"):
                    continue
                with contextlib.suppress(TypeError, ValueError):
                    ts = float(rec.get("ts_end") or rec.get("ts_start") or 0.0)
                    gap = abs(ts - float(row["time"]))
                    if gap <= TLS_PAIR_WINDOW_S:
                        pairs.append((gap, i, j))
        used_rows: set[int] = set()
        used_recs: set[int] = set()
        for _gap, i, j in sorted(pairs):
            if i in used_rows or j in used_recs:
                continue
            used_rows.add(i)
            used_recs.add(j)
            key, rec = candidates[j]
            rows[i].update(key=key, flow_id=key, seq=rec.get("seq"))
            taken.add(key)


def _collect(lens: str) -> _Collected:
    """The rows of the view; ``max_seq`` counts every row of it, also the
    ones the tools cannot take (a TLS failure not in the flow log yet).
    """
    snap = _store().snapshot_rows(lens)
    newer = 0
    if lens == "network" and snap is not None and _snapshot_dir_is_stale(snap):
        # A hidden live lens kept the old device's / session's flow dir:
        # its rows are not this view any more.
        snap = None
    if snap is not None:
        raw, source = list(snap), "lens"
    elif lens == "network":
        raw, source = _flow_log_rows(), "flow_log"
    else:
        # The Files lens ingests every monitor batch, shown or not: its
        # snapshot is never behind.
        raw, source = _monitor_rows(), "monitor"
    if lens == "network":
        _pair_unkeyed_tls(raw)
        if snap is not None:
            newer = _add_unpolled(raw, snap)
    rows = []
    young = old = 0
    now = time.time()
    for x in raw:
        row = _normalize_row(lens, x)
        if row is not None:
            rows.append(row)
        elif lens == "network" and x.get("shown", True):
            try:
                age = now - float(x.get("time") or 0.0)
            except (TypeError, ValueError):
                age = TLS_YOUNG_S + 1
            if x.get("scope") is None and age <= TLS_YOUNG_S:
                young += 1
            else:
                old += 1
    return _Collected(
        rows, source, _max_seq(raw) if lens == "network" else None, young, old, newer
    )


def _snapshot_dir_is_stale(snap: Any) -> bool:
    """A live lens snapshot whose flow dir is not the current one (it was
    hidden across a device or session switch and never polled since).
    """
    if getattr(snap, "polled_through", None) is None:
        return False  # REVIEW (its own bundle) or a source that does not say
    flow_dir = getattr(snap, "flow_dir", None)
    if not flow_dir:
        return False
    try:
        from sandroid.services import mitmproxy_flow_log as flow_log

        current = flow_log.resolve_flow_dir()
        return Path(str(flow_dir)).resolve() != Path(str(current)).resolve()
    except Exception:
        return False


def _add_unpolled(raw: list[dict], snap: Any) -> int:
    """Add the flow-log rows a hidden live Network lens has not loaded yet.

    The lens polls only while it is shown, so its snapshot ends at its
    last poll (``polled_through``). The newer records come in here (tool
    thread, never a UI poll) as the fallback's rows: same keys, ``shown``
    by the saved flow rules only. Run after :func:`_pair_unkeyed_tls`, so a TLS
    record a stdout row of the lens has paired with is not added twice.
    Returns how many rows were added.
    """
    through = getattr(snap, "polled_through", None)
    flow_dir = getattr(snap, "flow_dir", None)
    if through is None or not flow_dir:
        return 0  # REVIEW, or a source that does not say
    try:
        through = int(through)
    except (TypeError, ValueError):
        return 0
    taken = {str(r["flow_id"]) for r in raw if r.get("flow_id")}
    added = [
        r
        for r in _flow_log_rows_after(Path(str(flow_dir)), through)
        if r["key"] not in taken
    ]
    raw.extend(added)
    return len(added)


def collect_rows(lens: str) -> tuple[list[dict], str]:
    """``(rows, source)``: every row of the lens view (shown or not)."""
    got = _collect(lens)
    return got.rows, got.source


# =============================================================================
# Content (tool thread)
# =============================================================================


class _Details:
    """Per-call cache of flow details (Network) and local file content.

    Files: :func:`~sandroid.ai.row_classifier.file_content` (the newest of a
    kept watchlist version and a ``read_device_files`` cache entry).
    :meth:`file` is the digest part the model sees; :meth:`haystack` the
    full local text ``content_contains`` searches here (with
    ``ai.mask_sensitive`` on, the masked digest text instead).
    :meth:`missing` / :meth:`unreadable` are cheap (no rendering).
    """

    def __init__(self, *, masked: bool | None = None) -> None:
        self._flows: dict[str, Any] = {}
        self._files: dict[str, Any] = {}
        self._states: dict[str, str | None] = {}
        self._companion: dict[str, float] = {}
        self._default_dir: Path | None = None
        self._serial: list[str | None] = []
        if masked is None:
            from sandroid.ai import row_classifier as rc

            masked = rc.mask_enabled()
        #: ``ai.mask_sensitive``: content_contains searches masked text only.
        self.masked = bool(masked)
        #: Rows whose content search (regex) ran out of its time budget.
        self._timed_out: set[str] = set()
        self.current_row = ""

    def flow(self, row: Mapping[str, Any]) -> dict | None:
        if row.get("kind") == "tls":
            return None  # a failed handshake has no headers or bodies
        fid = str(row.get("flow_id") or row.get("key") or "")
        if fid in self._flows:
            return self._flows[fid]
        from sandroid.services import mitmproxy_flow_log as flow_log

        detail = None
        dirs: list[Path] = []
        if row.get("flow_dir"):
            dirs.append(Path(str(row["flow_dir"])))
        if self._default_dir is None:
            try:
                self._default_dir = flow_log.resolve_flow_dir()
            except Exception:
                self._default_dir = Path("/nonexistent")
        dirs.append(self._default_dir)
        for flow_dir in dirs:
            try:
                detail = flow_log.read_flow_detail(flow_dir, fid)
            except Exception:
                detail = None
            if detail is not None:
                break
        self._flows[fid] = detail
        return detail

    @property
    def not_searched(self) -> int:
        """Rows (not searches) whose content search ran out of time."""
        return len(self._timed_out)

    def timed_out_row(self) -> None:
        self._timed_out.add(self.current_row)

    def matched_row(self, key: str) -> None:
        self._timed_out.discard(key)

    def set_rows(self, rows: list[dict]) -> None:
        """Note the rows' SQLite companions (``x.db-wal`` ...): their content
        changes count for their database's content.
        """
        from sandroid.ai.device_files import _as_float, db_base

        for row in rows:
            base = db_base(str(row.get("key") or ""))
            t = _as_float(change_time(row))
            if base and t is not None:
                self._companion[base] = max(self._companion.get(base, t), t)

    def _serial_now(self) -> str | None:
        if not self._serial:
            try:
                from sandroid.ai.device_files import current_serial

                self._serial.append(current_serial())
            except Exception:
                self._serial.append(None)
        return self._serial[0]

    def _key_last(self, row: Mapping[str, Any]) -> tuple[str, Any]:
        """``(content key, last content change)``: a companion row stands
        for its database; the database's changes include its companions'.
        """
        from sandroid.ai.device_files import _as_float, db_base

        key = str(row.get("key") or "")
        key = db_base(key) or key
        times = [
            t
            for t in (_as_float(change_time(row)), self._companion.get(key))
            if t is not None
        ]
        return key, (max(times) if times else None)

    def _content(self, row: Mapping[str, Any]) -> Any:
        key, last = self._key_last(row)
        if key not in self._files:
            from sandroid.ai import row_classifier as rc

            self._files[key] = rc.file_content(
                key, row_last=last, serial=self._serial_now()
            )
        return self._files[key]

    def file(self, row: Mapping[str, Any]) -> tuple[str | None, str]:
        """``(digest text, kind)`` of a Files row's local content."""
        got = self._content(row)
        return got.digest, got.kind

    def haystack(self, row: Mapping[str, Any]) -> str:
        """The local text ``content_contains`` searches: the full decoded
        text, or with ``ai.mask_sensitive`` on only the masked digest text
        (no yes/no oracle over masked values).
        """
        got = self._content(row)
        if self.masked:
            from sandroid.ai import row_classifier as rc

            # The same name rule + mask the digest gets (main's rule).
            return rc._mask(rc.mask_names(getattr(got, "shown", "") or ""))
        return got.match or ""

    def diff_text(self, row: Mapping[str, Any]) -> str:
        """A kept version's last diff, searched apart from the content."""
        if self.masked:
            return ""  # the diff is part of the masked haystack()
        return getattr(self._content(row), "diff", "") or ""

    def _state(self, row: Mapping[str, Any]) -> str | None:
        key, last = self._key_last(row)
        if key not in self._states:
            from sandroid.ai import row_classifier as rc

            self._states[key] = rc.content_state(
                key, row_last=last, serial=self._serial_now()
            )
        return self._states[key]

    def missing(self, row: Mapping[str, Any]) -> bool:
        """A live Files row without local content (a device read would help).

        Cheap: cache meta and watchlist presence only, nothing is rendered.
        """
        if row.get("scope") is not None:
            return False  # review rows: the device now is not the run
        return self._state(row) is None

    def unreadable(self, row: Mapping[str, Any]) -> str | None:
        """Why ``read_device_files`` could not read the row (else None)."""
        if row.get("scope") is not None:
            return None
        state = self._state(row) or ""
        return state.split(":", 1)[1] if state.startswith("unreadable:") else None


def _flow_text(detail: Mapping[str, Any] | None, *, bodies: bool) -> str:
    """Bodies or headers of a flow, each body capped at :data:`HAYSTACK_CAP`."""
    if not detail:
        return ""
    parts: list[str] = []
    if bodies:
        for side in ("request_body", "response_body"):
            body = detail.get(side)
            if isinstance(body, dict) and body.get("encoding") != "base64":
                parts.append(str(body.get("content") or "")[:HAYSTACK_CAP])
    else:
        for side in ("request_headers", "response_headers"):
            for item in detail.get(side) or []:
                with contextlib.suppress(TypeError, IndexError):
                    parts.append(f"{item[0]}: {item[1]}")
    return "\n".join(parts)[: 2 * HAYSTACK_CAP]


# =============================================================================
# where
# =============================================================================

_NETWORK_WHERE = frozenset(
    {
        "method",
        "host_glob",
        "path_glob",
        "url_regex",
        "status",
        "content_type_glob",
        "app",
        "min_bytes",
        "max_bytes",
        "kind",
        "text",
        "body_contains",
        "header_contains",
        "regex",
    }
)
_FILES_WHERE = frozenset(
    {
        "path_glob",
        "ops",
        "process",
        "app",
        "watched",
        "min_count",
        "review_kind",
        "text",
        "content_contains",
        "regex",
    }
)

Predicate = Callable[[dict], bool]


class _Costly:
    """A content predicate (bodies, headers, file content): read per row, so
    the hidden rows of ``scope="shown"`` are never searched with it.
    """

    __slots__ = ("fn",)

    def __init__(self, fn: Predicate) -> None:
        self.fn = fn

    def __call__(self, row: dict) -> bool:
        return self.fn(row)


def _compile_regex(text: str, field: str) -> re.Pattern[str]:
    """A guarded regex (``read_result``'s ReDoS rules), or invalid_arguments."""
    from sandroid.ai.results import _grep_pattern

    try:
        re.compile(text)
    except re.error as exc:
        raise _invalid(
            f"where.{field} is not a valid regular expression: {exc}",
            hint="Fix the pattern, or drop regex=true for a literal search.",
        ) from exc
    pattern = _grep_pattern(text)
    if isinstance(pattern, str):
        raise _invalid(
            f"where.{field} was refused: {pattern}",
            hint="Use a simpler pattern or a literal (regex=false).",
        )
    return pattern


def _matcher(value: Any, regex: bool, field: str) -> Callable[[str], bool]:
    """Case-insensitive literal or guarded regex test of one row's text.

    The text is capped at :data:`HAYSTACK_CAP`; a regex searches it in
    bounded windows with a per-row time budget.
    """
    text = str(value)
    if regex:
        from sandroid.ai.results import _grep_line

        pattern = _compile_regex(text, field)

        def search(s: str | None) -> bool:
            hay = (s or "")[:HAYSTACK_CAP]
            return _grep_line(pattern, hay, time.monotonic() + REGEX_ROW_BUDGET_S)

        return search
    low = text.lower()
    return lambda s: low in (s or "")[:HAYSTACK_CAP].lower()


#: Window and overlap of a regex content search on one long line: a match
#: up to the overlap long is always found.
CONTENT_REGEX_WINDOW = 64 * 1024
CONTENT_REGEX_OVERLAP = 8 * 1024


def _content_matcher(
    value: Any, regex: bool, details: _Details
) -> Callable[[str], bool]:
    """``content_contains``: the whole local text (up to
    :data:`CONTENT_SEARCH_CAP`). A regex runs line by line, long lines in
    overlapping windows (``pos``/``endpos``, so ``^`` never matches at a
    window start); a row that runs out of its time budget counts in
    ``details.not_searched`` (reported, never a silent no-match).

    Raises:
        ToolError: A regex while ``ai.mask_sensitive`` is on (it would be a
            character-by-character oracle over masked values).
    """
    text = str(value)
    if not regex:
        low = text.lower()
        return lambda s: low in (s or "")[:CONTENT_SEARCH_CAP].lower()
    if details.masked:
        raise _invalid(
            "content_contains cannot be a regular expression while "
            "ai.mask_sensitive is on",
            hint="Search a literal (regex=false); masked values are not searched.",
        )
    pattern = _compile_regex(text, "content_contains")
    step = CONTENT_REGEX_WINDOW - CONTENT_REGEX_OVERLAP

    def search(s: str | None) -> bool:
        deadline = time.monotonic() + REGEX_ROW_BUDGET_S
        for line in (s or "")[:CONTENT_SEARCH_CAP].splitlines():
            n = len(line)
            if n <= CONTENT_REGEX_WINDOW:
                # A whole line: $, \b and lookaheads see its real end.
                if pattern.search(line):
                    return True
            else:
                for start in range(0, n, step):
                    end = min(n, start + CONTENT_REGEX_WINDOW)
                    if pattern.search(line, start, end):
                        return True
                    if end >= n or time.monotonic() > deadline:
                        break
            if time.monotonic() > deadline:
                details.timed_out_row()
                return False
        return False

    return search


def _int(value: Any, field: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise _invalid(f"where.{field} must be an integer") from exc


def _status_ok(status: Any, specs: list) -> bool:
    s = "" if status is None else str(status)
    for spec in specs:
        spec = str(spec).strip().lower()
        if spec.endswith("xx") and len(spec) == 3:
            if s[:1] == spec[0]:
                return True
        elif s == spec:
            return True
    return False


def _glob_any(value: str, patterns: list[str]) -> bool:
    value = (value or "").lower()
    return any(fnmatch.fnmatchcase(value, str(p).lower()) for p in patterns)


_GLOB_CHARS = re.compile(r"[*?\[]")


def canonical_glob(pattern: str) -> str:
    """*pattern* with its literal directory prefix in canonical form.

    ``/data/user/0/com.x/*.db`` -> ``/data/data/com.x/*.db`` and
    ``/storage/emulated/0/Down*`` -> ``/sdcard/Down*``, so globs match the
    canonical Files keys.
    """
    pattern = str(pattern)
    if not pattern.startswith("/"):
        return pattern
    m = _GLOB_CHARS.search(pattern)
    literal = pattern if m is None else pattern[: m.start()]
    cut = literal.rfind("/")
    head, rest = pattern[: cut + 1], pattern[cut + 1 :]
    if not head.strip("/"):
        return pattern
    canon = normalize_key("files", head)
    if m is None and not rest:
        return canon  # a plain directory or file path
    return canon.rstrip("/") + "/" + rest


def _path_glob_any(path: str, patterns: list[str]) -> bool:
    for p in patterns:
        p = str(p)
        if fnmatch.fnmatchcase(path, p):
            return True
        if not p.startswith(("/", "*")) and fnmatch.fnmatchcase(path, "*/" + p):
            return True
    return False


def network_haystack(row: Mapping[str, Any]) -> str:
    """What the lens's ``/`` filter looks at, roughly."""
    return " ".join(
        str(row.get(k) or "")
        for k in (
            "method",
            "url",
            "host",
            "path",
            "status",
            "app",
            "req_type",
            "resp_type",
            "error",
        )
    )


_WHERE_NAMES = {
    "method": "method",
    "host_glob": "host",
    "path_glob": "path",
    "status": "status",
    "content_type_glob": "content type",
    "app": "app",
    "kind": "kind",
    "ops": "ops",
    "process": "process",
    "review_kind": "review",
}
_WHERE_TEXT = {
    "text": "text",
    "body_contains": "body",
    "header_contains": "headers",
    "content_contains": "content",
}


def _where_words(field: str, value: Any, regex: bool) -> str:
    """One ``where`` field in plain words: ``method POST or GET``."""
    items = " or ".join(str(v) for v in _as_list(value))
    if field in _WHERE_TEXT:
        verb = "matches" if regex else "contains"
        return f"{_WHERE_TEXT[field]} {verb} “{items}”"
    if field == "url_regex":
        return f"URL matches “{items}”"
    if field == "min_bytes":
        return f"at least {items} bytes"
    if field == "max_bytes":
        return f"at most {items} bytes"
    if field == "min_count":
        return f"at least {items} events"
    if field == "watched":
        return "watched" if value else "not watched"
    if field == "method":
        items = items.upper()
    return f"{_WHERE_NAMES.get(field, field)} {items}"


def _with_regex_alias(where: Any, regex: bool | None) -> dict | None:
    """``where`` plus a top-level ``regex`` (a common model slip) as where.regex."""
    if where is not None and not isinstance(where, dict):
        raise _invalid("where must be an object")
    if regex is None:
        return where
    out = dict(where or {})
    out.setdefault("regex", bool(regex))
    return out


def compile_where(
    lens: str, where: Mapping[str, Any] | None, details: _Details
) -> tuple[list[Predicate], str]:
    """``(predicates, summary)``; cheap predicates first, content last.

    Raises:
        ToolError: Unknown field or a bad value.
    """
    where = dict(where or {})
    allowed = _NETWORK_WHERE if lens == "network" else _FILES_WHERE
    unknown = sorted(set(where) - allowed)
    if unknown:
        raise _invalid(
            f"unknown where field(s) for the {lens} lens: {', '.join(unknown)}",
            hint=f"Allowed: {', '.join(sorted(allowed))}.",
        )
    regex = bool(where.pop("regex", False))
    cheap: list[Predicate] = []
    costly: list[Predicate] = []
    summary: list[str] = []
    for field, value in where.items():
        if value is None or value == [] or value == "":
            continue
        summary.append(_where_words(field, value, regex))
        if lens == "network":
            _network_pred(field, value, regex, details, cheap, costly)
        else:
            _files_pred(field, value, regex, details, cheap, costly)
    return cheap + [_Costly(p) for p in costly], ", ".join(summary)


def _network_pred(
    field: str,
    value: Any,
    regex: bool,
    details: _Details,
    cheap: list[Predicate],
    costly: list[Predicate],
) -> None:
    if field == "method":
        methods = {str(m).upper() for m in _as_list(value)}
        cheap.append(lambda r: str(r.get("method") or "").upper() in methods)
    elif field == "host_glob":
        pats = [str(p) for p in _as_list(value)]
        cheap.append(lambda r: _glob_any(str(r.get("host") or ""), pats))
    elif field == "path_glob":
        pats = [str(p) for p in _as_list(value)]
        cheap.append(lambda r: _path_glob_any(str(r.get("path") or ""), pats))
    elif field == "url_regex":
        m = _matcher(value, True, field)
        cheap.append(
            lambda r: m(str(r.get("url") or f"{r.get('host')}{r.get('path')}"))
        )
    elif field == "status":
        specs = _as_list(value)
        cheap.append(lambda r: _status_ok(r.get("status"), specs))
    elif field == "content_type_glob":
        pats = [str(p) for p in _as_list(value)]
        cheap.append(
            lambda r: _glob_any(str(r.get("req_type") or ""), pats)
            or _glob_any(str(r.get("resp_type") or ""), pats)
        )
    elif field == "app":
        pats = [str(p) for p in _as_list(value)]
        cheap.append(lambda r: _glob_any(str(r.get("app") or ""), pats))
    elif field in ("min_bytes", "max_bytes"):
        limit = _int(value, field)

        def size(r: dict) -> int:
            total = 0
            for k in ("req_bytes", "resp_bytes"):
                with contextlib.suppress(TypeError, ValueError):
                    total += int(r.get(k) or 0)
            return total

        if field == "min_bytes":
            cheap.append(lambda r: size(r) >= limit)
        else:
            cheap.append(lambda r: size(r) <= limit)
    elif field == "kind":
        kinds = {str(k).lower() for k in _as_list(value)}
        bad = sorted(kinds - set(NETWORK_KINDS))
        if bad:
            raise _invalid(
                f"where.kind must be one of {', '.join(NETWORK_KINDS)} "
                f"(got {', '.join(bad)})",
                hint="tls = the TLS handshake with mitmproxy failed (pinning).",
            )
        cheap.append(lambda r: str(r.get("kind") or "flow").lower() in kinds)
    elif field == "text":
        m = _matcher(value, regex, field)
        cheap.append(lambda r: m(network_haystack(r)))
    elif field == "body_contains":
        m = _matcher(value, regex, field)
        costly.append(lambda r: m(_flow_text(details.flow(r), bodies=True)))
    elif field == "header_contains":
        m = _matcher(value, regex, field)
        costly.append(lambda r: m(_flow_text(details.flow(r), bodies=False)))


def _files_pred(
    field: str,
    value: Any,
    regex: bool,
    details: _Details,
    cheap: list[Predicate],
    costly: list[Predicate],
) -> None:
    if field == "path_glob":
        pats = [canonical_glob(str(p)) for p in _as_list(value)]
        cheap.append(lambda r: _path_glob_any(str(r.get("key") or ""), pats))
    elif field == "ops":
        letters = {c for c in str(value).upper() if c.isalpha()}
        cheap.append(lambda r: bool(letters & set(str(r.get("ops") or "").upper())))
    elif field == "process":
        m = _matcher(value, regex, field)
        cheap.append(lambda r: any(m(str(p)) for p in r.get("processes") or []))
    elif field == "app":
        pats = [str(p) for p in _as_list(value)]
        cheap.append(lambda r: _glob_any(str(r.get("app") or ""), pats))
    elif field == "watched":
        want = bool(value)
        cheap.append(lambda r: bool(r.get("watched")) == want)
    elif field == "min_count":
        limit = _int(value, field)
        cheap.append(lambda r: int(r.get("count") or 0) >= limit)
    elif field == "review_kind":
        kinds = {str(k).lower() for k in _as_list(value)}
        cheap.append(lambda r: str(r.get("review_kind") or "").lower() in kinds)
    elif field == "text":
        m = _matcher(value, regex, field)
        cheap.append(
            lambda r: m(
                " ".join(
                    [str(r.get("key") or ""), str(r.get("app") or "")]
                    + [str(p) for p in r.get("processes") or []]
                )
            )
        )
    elif field == "content_contains":
        m = _content_matcher(value, regex, details)

        def content_hit(r: dict) -> bool:
            key = str(r.get("key") or "")
            details.current_row = key
            hit = m(details.haystack(r)) or m(details.diff_text(r))
            if hit:
                details.matched_row(key)  # a match wins over a time-out
            return hit

        costly.append(content_hit)


def _filter(rows: list[dict], preds: list[Predicate]) -> list[dict]:
    out = []
    for row in rows:
        try:
            if all(p(row) for p in preds):
                out.append(row)
        except Exception:
            logger.debug("where predicate failed on %s", row.get("key"), exc_info=True)
    return out


def _check_scope(scope: Any) -> str:
    if scope is None:
        return SCOPES[0]
    if scope not in SCOPES:
        raise _invalid(
            "scope must be 'shown' (the rows the lens shows, default) or 'all'"
        )
    return str(scope)


def _scoped(rows: list[dict], scope: str) -> list[dict]:
    return rows if scope == "all" else [r for r in rows if r.get("shown")]


class _Matched:
    """The rows of one ``where`` (see :func:`_match`)."""

    __slots__ = ("hidden", "matches", "not_searched")

    def __init__(
        self, matches: list[dict], hidden: list[dict], not_searched: bool
    ) -> None:
        #: Matches in scope (the rows the call lists, judges or applies).
        self.matches = matches
        #: Matches the lens hides: with scope="all" a subset of ``matches``;
        #: with "shown" left out (not judged) and only counted.
        self.hidden = hidden
        #: scope="shown" with a content predicate: ``hidden`` passed only the
        #: cheap predicates (their bodies / content were not read).
        self.not_searched = not_searched

    def hidden_fields(self) -> dict[str, Any]:
        """``hidden_by_lens_filters`` (or ``hidden_not_searched``) for a result."""
        if self.not_searched and self.hidden:
            return {
                "hidden_by_lens_filters": None,
                "hidden_not_searched": len(self.hidden),
            }
        return {"hidden_by_lens_filters": len(self.hidden)}


def _match(rows: list[dict], preds: list[Predicate], scope: str) -> _Matched:
    """Match *rows* against *preds*.

    ``scope="all"``: every row, fully. ``"shown"``: the shown rows fully;
    the hidden ones only to count them, with the cheap (structural)
    predicates alone: reading every hidden flow's body (or file) just to
    count it is too expensive.
    """
    if scope == "all":
        every = _filter(rows, preds)
        return _Matched(every, [r for r in every if not r.get("shown")], False)
    cheap = [p for p in preds if not isinstance(p, _Costly)]
    costly = len(cheap) != len(preds)
    matches = _filter([r for r in rows if r.get("shown")], preds)
    hidden = _filter([r for r in rows if not r.get("shown")], cheap)
    return _Matched(matches, hidden, costly)


def _hidden_hint(
    lens: str,
    hidden: int,
    scope: str,
    *,
    judged: bool = True,
    searched: bool = True,
) -> str:
    """How to include the *hidden* rows the lens filters hide (words)."""
    what = "flow rules (N hides their matches), app only, the / filter or review phases"
    if lens == "files":
        what = "hide rules, the / filter or the app filter"
    if scope == "all":
        return (
            f"{hidden} of them are hidden in the lens ({what}); the analyst "
            "sees them only with those filters off"
        )
    if not searched:
        verb = "fit the other conditions (their bodies or content were not searched)"
    else:
        verb = "match" if judged else "fit the filters and were not judged"
    return (
        f"{hidden} more {lens} rows {verb} but are hidden by the lens "
        f"filters ({what}); pass scope='all' to include them"
    )


def _add_unkeyed(result: dict, got: _Collected) -> None:
    """Say so when shown TLS failures could not be listed (no key), and
    where ``shown`` came from when the rows are not the lens's own.
    """
    if got.source == "monitor":
        result["shown_basis"] = SHOWN_BASIS_FALLBACK_FILES
    elif got.source != "lens":
        result["shown_basis"] = SHOWN_BASIS_FALLBACK
    elif got.newer:
        result["shown_basis"] = (
            f"the lens; {got.newer} newer row(s) it has not loaded yet (it "
            "is not shown): the saved flow rules only"
        )
    if got.unkeyed:
        n = got.unkeyed
        result["not_in_flow_log_yet"] = n
        result["not_in_flow_log_yet_hint"] = (
            f"{n} TLS-failure row(s) the lens shows arrived seconds ago and "
            "are not in the flow log yet; run the tool again in a moment"
        )
    if got.unkeyed_old:
        n = got.unkeyed_old
        result["not_in_flow_log"] = n
        result["not_in_flow_log_hint"] = (
            f"{n} TLS-failure row(s) the lens shows cannot be highlighted "
            "(not in the flow log); do not retry for them"
        )


def _not_searched(result: dict[str, Any], details: _Details) -> None:
    """Rows whose content search ran out of time: counted, said in words."""
    if details.not_searched:
        result["content_not_searched"] = details.not_searched
        result["summary"] = (
            f"{result.get('summary', '')}; {details.not_searched} rows not "
            "searched (time limit)"
        )


def _content_missing(
    result: dict[str, Any], rows: list[dict], details: _Details, tool: str
) -> None:
    """``content_missing`` + hint: live Files rows judged / searched without
    content because nothing of them was read from the device yet; and
    ``content_unreadable`` {reason: n}: rows ``read_device_files`` could not
    read (gone, permission denied, too big ...), never worth reading again.
    """
    missing = 0
    unreadable: dict[str, int] = {}
    for row in rows:
        try:
            reason = details.unreadable(row)
            if reason:
                unreadable[reason] = unreadable.get(reason, 0) + 1
            elif details.missing(row):
                missing += 1
        except Exception:
            logger.debug("content state failed", exc_info=True)
    if unreadable:
        result["content_unreadable"] = unreadable
    if not missing:
        return
    result["content_missing"] = missing
    result["content_hint"] = (
        f"{missing} of these files have no current local content (never "
        "read, or changed or restored since the last read); call "
        "read_device_files with the same where "
        "WITHOUT content_contains (it ignores it), then run "
        f"{tool} again"
    )


def _not_judged(matched: _Matched, scope: str) -> dict[str, Any]:
    """The basis fields for "N not judged": rows hidden, so left out."""
    keys = [] if scope == "all" else [r["key"] for r in matched.hidden]
    return {"scope": scope, "not_judged": keys[:MAX_NOT_JUDGED]}


def _row_line(lens: str, row: Mapping[str, Any], mask: bool = False) -> str:
    """One summary line; with mask on, secret-named query values reduced
    (main's rule, as main did: the line itself is not masked).
    """
    from sandroid.ai import row_classifier as rc

    if lens == "network":
        line = rc.network_summary(row, reduce=mask)
    else:
        line = rc.files_summary(row)
    return line


def _basis(
    lens: str,
    rows: list[dict],
    evaluated: int,
    at: float | None = None,
    through: int | None = None,
) -> dict:
    """``{"judged_at", "through_seq", "evaluated"}`` for "N new since".

    *rows* must be ALL scoped rows of the view (not only the candidates):
    a row that existed when the rows were collected (*at*) is never "new".
    """
    seqs = [] if through is None else [through]
    for r in rows:
        with contextlib.suppress(TypeError, ValueError):
            if r.get("seq") is not None:
                seqs.append(int(r["seq"]))
    return {
        "judged_at": time.time() if at is None else at,
        "through_seq": max(seqs) if lens == "network" and seqs else None,
        "evaluated": evaluated,
    }


def _hidden(rows_by_key: Mapping[str, dict], keys: list[str]) -> int:
    return sum(1 for k in keys if not rows_by_key.get(k, {}).get("shown", True))


def _create_set(
    store: Any,
    lens: str,
    label: str,
    *,
    short: str | None = None,
    reasons: Mapping[str, str],
    origin: str,
    query: str,
    scope: str | None,
    basis: dict,
    complete: bool,
    filter: bool,
    generation: int | None = None,
    scanning: bool = False,
) -> str:
    try:
        hs = store.create(
            lens,
            label,
            short=short or None,
            reasons=reasons,
            origin=origin,
            query=query,
            scope=scope,
            basis=basis,
            complete=complete,
            filter=filter,
            generation=generation,
            scanning=scanning,
        )
    except StaleGenerationError as exc:
        raise ToolError(
            "tool_failed", NOTE_SWITCHED, retryable=True, hint="Run it again."
        ) from exc
    except HighlightError as exc:
        raise _invalid(
            str(exc),
            hint="clear_highlights(highlight_id=...) or pass highlight_id to extend one.",
        ) from exc
    return hs.id


def _add_capped(
    store: Any, set_id: str, reasons: Mapping[str, str], generation: int | None
) -> int:
    """Add rows up to the set's cap; returns how many new rows did not fit.

    Raises:
        HighlightError: The set is gone (or the session switched).
    """
    hs = store.get(set_id)
    if hs is None:
        raise HighlightError(f"unknown highlight set {set_id!r}")
    room = MAX_KEYS_PER_SET - hs.count
    new = [k for k in reasons if k not in hs.reasons]
    dropped = max(0, len(new) - max(0, room))
    if dropped:
        skip = set(new[len(new) - dropped :])
        reasons = {k: v for k, v in reasons.items() if k not in skip}
    if reasons:
        store.add(set_id, reasons, generation=generation)
    return dropped


def _set_lost(store: Any, set_id: str | None, generation: int) -> str:
    """The note for a set that a mutation could not reach."""
    if store.generation != generation:
        return NOTE_SWITCHED
    if set_id is not None and store.get(set_id) is not None:
        return f"highlight set {set_id} could not be updated"
    return NOTE_CLEARED


def _end_scan(store: Any, set_id: str | None, created: bool, generation: int) -> None:
    """After a failed classifier run: drop an empty new set, else mark the
    set partial (never left ``scanning``). Best effort.
    """
    if set_id is None:
        return
    try:
        hs = store.get(set_id)
        if hs is None:
            return
        if created and not hs.reasons:
            store.remove(set_id, generation=generation)
        else:
            store.finish(set_id, complete=False, generation=generation)
    except HighlightError:
        logger.debug("ending the scan of %s failed", set_id, exc_info=True)


def _merged_not_judged(
    hs: Any, unjudged: Mapping[str, Any], judged: Mapping[str, Any]
) -> dict[str, Any]:
    """An existing set's ``not_judged`` after another run: rows looked at
    now (*judged*) leave it, the rows this run left out join it.
    """
    keep = [k for k in (hs.basis or {}).get("not_judged") or () if k not in judged]
    keys = list(dict.fromkeys([*keep, *unjudged["not_judged"]]))
    return {"scope": unjudged["scope"], "not_judged": keys[:MAX_NOT_JUDGED]}


def _existing_set(store: Any, lens: str, set_id: str) -> Any:
    hs = store.get(set_id)
    if hs is None:
        raise _invalid(f"unknown highlight set {set_id!r}")
    if hs.lens != lens:
        raise _invalid(f"highlight set {set_id} belongs to the {hs.lens} lens")
    return hs


# =============================================================================
# Automatic marks (find_rows / classify_rows with apply)
# =============================================================================

#: Marks stored per row by ``find_rows`` / ``classify_rows`` with apply.
MAX_AUTO_MARKS = 5
#: Places looked for (``find_rows``) or taken from a verdict
#: (``classify_rows``) per row; the first :data:`MAX_AUTO_MARKS` that
#: resolve are stored.
MAX_AUTO_PLACES = 10
#: ``where`` fields that name a place inside a row (the others, such as
#: method, status, host or ops, have none).
_PLACE_FIELDS = {
    "network": (
        "header_contains",
        "body_contains",
        "text",
        "url_regex",
        "content_type_glob",
    ),
    "files": ("content_contains",),
}


class _Needle:
    """One ``where`` field's text, located inside a row: a case-insensitive
    literal or the field's guarded regex (as its predicate matched it).
    """

    __slots__ = ("literal", "pattern", "value")

    def __init__(self, value: Any, regex: bool, field: str) -> None:
        self.value = str(value)
        self.literal = None if regex else self.value.lower()
        self.pattern = _compile_regex(self.value, field) if regex else None

    def find(self, text: Any, cap: int = HAYSTACK_CAP) -> str | None:
        """The first matched text in *text* (its first *cap* characters).

        A regex runs line by line (each line at most
        :data:`CONTENT_REGEX_WINDOW` characters) within
        :data:`REGEX_ROW_BUDGET_S`, as the content predicate does.
        """
        s = str(text or "")[:cap]
        if self.pattern is None:
            if self.literal and self.literal in s.lower():
                return self.value
            return None
        if len(s) <= CONTENT_REGEX_WINDOW and "\n" not in s:
            found = self.pattern.search(s)
            return found.group(0) if found else None
        deadline = time.monotonic() + REGEX_ROW_BUDGET_S
        for line in s.splitlines():
            found = self.pattern.search(line[:CONTENT_REGEX_WINDOW])
            if found:
                return found.group(0)
            if time.monotonic() > deadline:
                break
        return None

    def text_anchor(self, text: Any, cap: int = HAYSTACK_CAP) -> str | None:
        """The matched text as a ``text`` anchor (3-200 characters), or None."""
        from sandroid.services import content_marks as cm

        got = self.find(text, cap)
        if got is None or not cm.TEXT_MIN <= len(got) <= cm.TEXT_MAX:
            return None
        return got


def _sensitive(name: Any) -> bool:
    """A name whose value masking reduces (secret or personal data; the one
    predicate, :func:`~sandroid.ai.row_classifier.is_masked_name`).
    """
    from sandroid.ai import row_classifier as rc

    return rc.is_masked_name(name)


def _shown_as_is(value: str) -> bool:
    """Whether masking leaves *value* exactly as it is (nothing reduced)."""
    from sandroid.ai import row_classifier as rc

    try:
        return rc.mask_text(value) == value and rc._mask(value) == value
    except Exception:
        return False


def _pair_hit(needle: _Needle, name: Any, value: Any, masked: bool, sep: str) -> bool:
    """Whether a named place (header, parameter, field, key) holds the needle.

    With ``ai.mask_sensitive`` on, a match in the name always counts (names
    are shown); a match that needs the value only when the name is not
    secret or personal and masking leaves the value as it is, so a mark
    never tells where a masked value matched.
    """
    name, value = str(name), str(value)
    if needle.find(name) is not None:
        return True
    if needle.find(f"{name}{sep}{value}") is None:
        return False
    return not masked or (not _sensitive(name) and _shown_as_is(value))


def _leaf_text(text: str, node: Any) -> str:
    """The value of a scanned JSON leaf (a string decoded)."""
    raw = text[node.start : node.end]
    if node.kind != "string":
        return raw
    if node.closed:
        try:
            value = json.loads(raw)
            return value if isinstance(value, str) else raw
        except ValueError:
            return raw[1:-1]
    return raw[1:]


def _json_places(text: str, needle: _Needle, masked: bool) -> list[str]:
    """JSON paths of the members / leaves of *text* that hold the needle
    (a member whose key matches, a string or scalar leaf whose value does).
    """
    from sandroid.services import content_marks as cm

    out: list[str] = []
    for node in cm.scan_json(text):
        if not node.path:
            continue
        last = node.path[-1]
        name = last if isinstance(last, str) else ""
        if masked and any(
            isinstance(seg, str) and _sensitive(seg) for seg in node.path[:-1]
        ):
            continue  # inside a masked member: nothing of it is shown
        if name and needle.find(name) is not None:
            hit = True
        elif node.kind in ("string", "scalar"):
            value = _leaf_text(text, node)
            hit = needle.find(value) is not None and (
                not masked or (not _sensitive(name) and _shown_as_is(value))
            )
        else:
            hit = False
        if hit:
            path = cm.format_json_path(node.path)
            if path not in out:
                out.append(path)
            if len(out) >= MAX_AUTO_PLACES:
                break
    return out


def _header_places(detail: Any, needle: _Needle, masked: bool) -> list[dict]:
    from sandroid.services import content_marks as cm

    return [
        {"part": "header", "side": side, "name": name}
        for side in cm.SIDES
        for name, value in cm.headers_of(detail, side)
        if _pair_hit(needle, name, value, masked, ": ")
    ]


def _body_places(detail: Any, row: Any, needle: _Needle, masked: bool) -> list[dict]:
    """A JSON body: the paths holding the needle; a form body: the fields;
    else (or when no field holds it) the matched text.
    """
    from sandroid.services import content_marks as cm

    out: list[dict] = []
    for side in cm.SIDES:
        body = cm.body_of(detail, side)
        if cm.body_problem(body):
            continue
        text = str(body.get("content") or "")[: cm.BODY_SCAN_CAP]
        if needle.find(text) is None:
            continue
        places: list[dict] = []
        if text.lstrip()[:1] in ("{", "["):
            places = [
                {"part": "body", "side": side, "json": path}
                for path in _json_places(text, needle, masked)
            ]
        elif "x-www-form-urlencoded" in cm.content_type(detail, side, row).lower():
            places = [
                {"part": "body", "side": side, "form": name}
                for name, value in cm.form_pairs(text)
                if _pair_hit(needle, name, value, masked, "=")
            ]
        if not places:
            found = needle.text_anchor(text)
            if found:
                places = [{"part": "body", "side": side, "text": found}]
        out.extend(places)
    return out


def _content_type_places(row: Any, patterns: list[str]) -> list[dict]:
    """The Content-Type header of each side whose type matches *patterns*
    (the row's request / response type, as ``content_type_glob`` matched it).
    """
    from sandroid.services import content_marks as cm

    if not isinstance(row, Mapping):
        return []
    fields = {"request": "req_type", "response": "resp_type"}
    return [
        {"part": "header", "side": side, "name": "content-type"}
        for side in cm.SIDES
        if row.get(fields[side]) and _glob_any(str(row.get(fields[side])), patterns)
    ]


def _url_places(row: Any, needle: _Needle, masked: bool) -> list[dict]:
    """The query parameters holding the needle, else the URL itself."""
    from sandroid.services import content_marks as cm

    url = cm.flow_url(row)
    if not url:
        return []
    out: list[dict] = []
    for name, value, start, _value_start, end in cm.query_spans(url):
        if _pair_hit(needle, name, value, masked, "=") or (
            needle.find(url[start:end]) is not None
            and (not masked or (not _sensitive(name) and _shown_as_is(value)))
        ):
            out.append({"part": "query", "name": name})
    if not out and needle.find(url) is not None:
        head = url.split("?", 1)[0]
        shown = head if needle.find(head) is not None else url
        if not masked or _shown_as_is(shown):
            out.append({"part": "url"})
    return out


def _file_places(resolver: Any, needle: _Needle, masked: bool) -> list[dict]:
    """A JSON file: the paths holding the needle; prefs / XML: the keys;
    else (or when none holds it) the matched text of a text file.
    """
    kind = resolver.kind
    out: list[dict] = []
    if kind == "json":
        out = [{"json": path} for path in _json_places(resolver.text(), needle, masked)]
    elif kind in ("xml", "abx"):
        from sandroid.core import file_inspect as fi

        root = fi._xml_root_from_file(resolver.copy, kind)
        for key, (_tag, value) in fi.flatten_xml(root).items():
            shown = (
                value
                if isinstance(value, str)
                else json.dumps(value, ensure_ascii=False)
            )
            if _pair_hit(needle, key, shown, masked, " = "):
                out.append({"key": key})
                if len(out) >= MAX_AUTO_PLACES:
                    break
    if not out and kind in ("text", "json", "xml"):
        found = needle.text_anchor(resolver.text(), CONTENT_SEARCH_CAP)
        if found:
            out.append({"text": found})
    return out


class _AutoMarks:
    """Marks of the rows of one ``find_rows`` / ``classify_rows`` apply.

    Places are resolved exactly as ``highlight_rows`` resolves marks
    (:func:`~sandroid.services.content_marks.resolve_network`, the
    :class:`~sandroid.services.content_marks.FileResolver` of the row's
    local copy), so the masking rules hold; at most :data:`MAX_AUTO_MARKS`
    are kept per row. A place that does not resolve is counted
    (``unresolved``), never an error.
    """

    def __init__(self, lens: str, details: _Details) -> None:
        self.lens = lens
        self.details = details
        self.masked = details.masked
        #: key -> stored marks (resolved).
        self.stored: dict[str, list[dict]] = {}
        self.unresolved = 0
        #: Why marking stopped early (``cancelled`` / ``deadline``), else None.
        self.stopped: str | None = None

    def _canonical(self, places: list[tuple[Any, str]]) -> list[tuple[dict, str]]:
        from sandroid.services import content_marks as cm

        out: list[tuple[dict, str]] = []
        seen: set[str] = set()
        for place, reason in places[:MAX_AUTO_PLACES]:
            try:
                if self.lens == "files":
                    anchor = cm.canonical_files_anchor(place)
                else:
                    if cm.is_files_place(place):
                        raise cm.MarkError(FILES_PLACE_ON_NETWORK)
                    anchor = cm.canonical_network_anchor(place)
            except (cm.MarkError, TypeError, ValueError):
                self.unresolved += 1
                continue
            aid = cm.anchor_id(anchor)
            if aid not in seen:
                seen.add(aid)
                out.append((anchor, reason))
        return out

    def add(
        self,
        row: Mapping[str, Any],
        places: list[tuple[Any, str]] | None = None,
        locate: Callable[[Mapping[str, Any], Any], list] | None = None,
    ) -> None:
        """Resolve the *places* (``[(place, reason)]``) of one row, or the
        ones ``locate(row, source)`` finds (Network: *source* is a
        zero-argument getter of the flow detail, read only when called;
        Files: the file resolver). Never raises.
        """
        try:
            if self.lens == "files":
                self._add_file(row, places or [], locate)
            else:
                self._add_network(row, places or [], locate)
        except Exception:
            logger.debug("automatic marks of %s failed", row.get("key"), exc_info=True)

    def _add_network(self, row: Mapping[str, Any], places: list, locate: Any) -> None:
        from sandroid.services import content_marks as cm

        # The flow's details file is read only when a header / body place
        # needs it (a URL / query place never does).
        got: list[dict | None] = []

        def detail() -> dict | None:
            if not got:
                got.append(self.details.flow(row))
            return got[0]

        if locate is not None:
            places = locate(row, detail)
        now = time.time()
        kept: list[dict] = []
        for anchor, reason in self._canonical(places):
            if len(kept) >= MAX_AUTO_MARKS:
                break
            needs = anchor.get("part") in ("header", "body")
            ok, found, _why, _has = cm.resolve_network(
                anchor, detail() if needs else None, row, self.masked
            )
            if not ok:
                self.unresolved += 1
                continue
            kept.append(cm.make_mark(anchor, reason, found=found, at=now))
        if kept:
            self.stored[str(row["key"])] = kept

    def _add_file(self, row: Mapping[str, Any], places: list, locate: Any) -> None:
        from sandroid.services import content_marks as cm

        key = str(row["key"])
        items = self._canonical(places)
        copy = cm.local_copy(key, scope=row.get("scope"))
        if copy is None:
            self.unresolved += len(items)
            return
        info = copy.info()
        now = time.time()
        kept: list[dict] = []
        with _file_resolver(copy.file, items, self.masked) as resolver:
            if locate is not None:
                items = self._canonical(locate(row, resolver))
            for anchor, reason in items:
                if len(kept) >= MAX_AUTO_MARKS:
                    break
                got = resolver.resolve(anchor)
                if not got.ok:
                    self.unresolved += 1
                    continue
                kept.append(
                    cm.make_mark(
                        got.anchor or anchor, reason, found=got.found, at=now, copy=info
                    )
                )
        if kept:
            self.stored[key] = kept

    def apply(self, store: Any, set_id: str, generation: int) -> dict[str, int]:
        """Store the marks of the rows that are in the set (never adds rows).

        Raises:
            HighlightError: The set is gone (or the session switched).
        """
        hs = store.get(set_id)
        if hs is None:
            raise HighlightError(f"unknown highlight set {set_id!r}")
        marks = {k: v for k, v in self.stored.items() if k in hs.reasons}
        self.stored = {}
        if not marks:
            return {"applied": 0, "rows": 0, "capped": 0}
        return store.apply_marks(set_id, marks, action="add", generation=generation)


def _where_marks(
    lens: str, where: Mapping[str, Any] | None, details: _Details, rows: list[dict]
) -> _AutoMarks | None:
    """``find_rows`` apply: the places the ``where`` text fields matched in
    each of *rows* (None: no field of *where* names a place).
    """
    where = dict(where or {})
    regex = bool(where.get("regex"))
    needles: list[tuple[str, Any, str]] = []
    for field in _PLACE_FIELDS[lens]:
        value = where.get(field)
        if value is None or value == [] or value == "":
            continue
        if field == "content_type_glob":
            # A glob, not a needle: it marks the matching Content-Type header.
            needle: Any = [str(p) for p in _as_list(value)]
        else:
            needle = _Needle(value, regex or field == "url_regex", field)
        needles.append((field, needle, _where_words(field, value, regex)))
    if not needles:
        return None
    auto = _AutoMarks(lens, details)
    masked = auto.masked

    def locate(row: Mapping[str, Any], source: Any) -> list[tuple[dict, str]]:
        # Network: *source* reads the flow detail when called (header /
        # body needles only); Files: the row's file resolver.
        places: list[tuple[dict, str]] = []
        for field, needle, reason in needles:
            if field == "header_contains":
                got = _header_places(source(), needle, masked)
            elif field == "body_contains":
                got = _body_places(source(), row, needle, masked)
            elif field == "content_contains":
                got = _file_places(source, needle, masked)
            elif field == "content_type_glob":
                got = _content_type_places(row, needle)
            else:
                got = _url_places(row, needle, masked)
            places.extend((place, reason) for place in got)
        return places

    stop = _stop_check()
    for row in rows:
        # Ctrl+X / the tool's time limit: the rows marked so far are kept.
        auto.stopped = stop()
        if auto.stopped:
            break
        auto.add(row, locate=locate)
    return auto


def _stop_check() -> Callable[[], str | None]:
    """``() -> "cancelled" | "deadline" | None`` for the running tool call
    (the turn's cancel event, Ctrl+X, and the tool's time limit).
    """
    try:
        from sandroid.ai.loop import current_run_context, tool_time_remaining

        cancel = getattr(current_run_context(), "cancel_event", None)
        left = tool_time_remaining()
    except Exception:
        cancel, left = None, None
    deadline = None if left is None else time.monotonic() + left

    def stop() -> str | None:
        if cancel is not None and cancel.is_set():
            return "cancelled"
        if deadline is not None and time.monotonic() > deadline:
            return "deadline"
        return None

    return stop


def _store_auto_marks(
    result: dict[str, Any],
    store: Any,
    auto: _AutoMarks | None,
    rows: int,
    generation: int,
) -> None:
    """Store a ``find_rows`` apply's marks into its set; ``marks`` in the result."""
    set_id = result.get("highlight_id")
    if auto is None or not set_id:
        return
    try:
        out = auto.apply(store, set_id, generation)
    except HighlightError:
        result["note"] = _set_lost(store, set_id, generation)
        return
    result["marks"] = {
        "applied": int(out.get("applied", 0)),
        "rows": int(out.get("rows", 0)),
        "rows_without_marks": max(0, rows - int(out.get("rows", 0))),
        "capped": int(out.get("capped", 0)),
    }
    if auto.stopped:
        result["marks"]["stopped"] = auto.stopped
    if out.get("applied"):
        result["summary"] += f"; marked {out['applied']} places in {out['rows']} rows"


# =============================================================================
# find_rows
# =============================================================================


@sandroid_tool(
    name="find_rows",
    description=(
        "Find rows of the Network or Files lens with deterministic 'where' "
        "filters (fields, globs, literal text; no model). Sees exactly the "
        "rows the lens shows (TLS failures included); scope='all' adds the "
        "rows its filters hide. apply=highlight or filter highlights the "
        "matches in the lens (or shows only them) and marks the matched "
        "places inside rows (see apply); never copy keys around. Returns N of M, "
        "hidden_by_lens_filters and at most 50 keys. Use "
        "classify_rows when matching needs judgement. With apply, pass label "
        "(the ask) and short (1-3 words)."
    ),
    parameters={
        "type": "object",
        "properties": {
            "lens": _LENS_PROP,
            "where": _WHERE_PROP,
            "scope": _SCOPE_PROP,
            "apply": {
                "type": "string",
                "enum": ["none", "highlight", "filter"],
                "description": (
                    "none (default) only reports; highlight tints the matches; "
                    "filter shows only them (the lens's AI filter). Both also "
                    "mark where these where fields matched inside each row: "
                    "header_contains (header), body_contains (JSON field, form "
                    "field, text), text / url_regex (query parameter, URL), "
                    "content_type_glob (the Content-Type header), Files "
                    "content_contains (JSON field, prefs key, text)."
                ),
                "default": "none",
            },
            "label": _LABEL_PROP,
            "short": _SHORT_PROP,
            "highlight_id": _HID_PROP,
            "regex": _REGEX_PROP,
        },
        "required": ["lens"],
    },
    risk=RiskTier.READ_ONLY,
    category="lens_rows",
)
def find_rows(
    lens: str,
    where: dict | None = None,
    scope: str = "shown",
    apply: str = "none",
    label: str | None = None,
    highlight_id: str | None = None,
    short: str | None = None,
    regex: bool | None = None,
) -> dict[str, Any]:
    """Structural row search; see the tool description."""
    lens = _check_lens(lens)
    scope = _check_scope(scope)
    if apply not in ("none", "highlight", "filter"):
        raise _invalid("apply must be none, highlight or filter")
    if apply != "none":
        _require_orchestrator("find_rows with apply")
    where = _with_regex_alias(where, regex)
    details = _Details()
    preds, summary = compile_where(lens, where, details)
    got = _collect(lens)
    rows, source, max_seq = got.rows, got.source, got.max_seq
    details.set_rows(rows)
    collected_at = time.time()
    scoped = _scoped(rows, scope)
    # The hidden matches are counted, never listed (scope="shown"), so the
    # model learns they exist and how to get them.
    matched = _match(rows, preds, scope)
    matches = matched.matches
    hidden = len(matched.hidden)
    keys = [r["key"] for r in matches]
    result: dict[str, Any] = {
        "lens": lens,
        "source": source,
        "scope": scope,
        "scanned": len(scoped),
        "matched": len(matches),
        **matched.hidden_fields(),
        "summary": f"{len(matches)} of {len(scoped)} {lens} rows match"
        + (f" ({summary})" if summary else ""),
    }
    if hidden:
        result["hidden_hint"] = _hidden_hint(
            lens, hidden, scope, searched=not matched.not_searched
        )
    _add_unkeyed(result, got)
    if lens == "files" and "content_contains" in (where or {}):
        cheap = [p for p in preds if not isinstance(p, _Costly)]
        _content_missing(result, _filter(scoped, cheap), details, "find_rows")
        _not_searched(result, details)
    if apply != "none" and len(matches) > MAX_KEYS_PER_SET and not highlight_id:
        raise _invalid(
            f"{len(matches)} of {len(scoped)} {lens} rows match; a highlight set "
            f"holds at most {MAX_KEYS_PER_SET} rows",
            hint="Narrow `where` (e.g. host_glob, method, status, app, path_glob) "
            "so fewer rows match, then apply again.",
            matched=len(matches),
        )
    # Marks for the matched places, resolved before the set is touched.
    auto = None
    if apply != "none" and matches and len(matches) <= MAX_KEYS_PER_SET:
        auto = _where_marks(lens, where, details, matches)
    if apply != "none" and highlight_id:
        gen = _store().generation
        _extend_set(
            result,
            lens,
            highlight_id,
            apply,
            keys,
            matched,
            scope,
            summary,
            label,
            judged={r["key"] for r in scoped},
        )
        _store_auto_marks(result, _store(), auto, len(matches), gen)
    elif apply != "none" and matches:
        store = _store()
        gen = store.generation
        reason = f"matches {summary}" if summary else "matched by find_rows"
        basis = _basis(lens, scoped, len(scoped), collected_at, max_seq)
        basis.update(_not_judged(matched, scope))
        set_id = _create_set(
            store,
            lens,
            label or summary or "found rows",
            short=short,
            reasons=dict.fromkeys(keys, reason),
            origin="structural",
            query=summary,
            scope=matches[0].get("scope"),
            basis=basis,
            complete=True,
            filter=apply == "filter",
            generation=gen,
        )
        result["highlight_id"] = set_id
        result["mode"] = apply
        result["summary"] = (
            f"{'Filtered to' if apply == 'filter' else 'Highlighted'} "
            f"{len(matches)} of {len(scoped)} {lens} rows ({set_id})"
        )
        _store_auto_marks(result, store, auto, len(matches), gen)
        _audit(
            f"{result['summary']}: {label or summary}",
            {"lens": lens, "set": set_id, "matched": len(matches), "where": summary},
        )
    elif apply != "none":
        result["highlight_id"] = None
        result["note"] = "nothing matched; no highlight set was created"
    result["keys"] = keys[:MAX_RETURNED_KEYS]
    if len(keys) > MAX_RETURNED_KEYS:
        result["keys_truncated"] = True
    return result


def _extend_set(
    result: dict[str, Any],
    lens: str,
    highlight_id: str,
    apply: str,
    keys: list[str],
    matched: _Matched,
    scope: str,
    summary: str,
    label: str | None,
    *,
    judged: set[str],
) -> None:
    """``find_rows(highlight_id=...)``: add the new matches to the set (and
    make it the AI filter for apply=filter). Never "no set was created":
    the set stays, also when nothing new matched.
    """
    store = _store()
    gen = store.generation
    hs = _existing_set(store, lens, highlight_id)
    set_id: str | None = hs.id
    reason = f"matches {summary}" if summary else "matched by find_rows"
    new = [k for k in keys if k not in hs.reasons]
    dropped = 0
    # Rows looked at now (*judged*) leave the "not judged" list; hidden
    # matches join it.
    unjudged = list(
        dict.fromkeys(
            [k for k in hs.basis.get("not_judged") or () if k not in judged]
            + _not_judged(matched, scope)["not_judged"]
        )
    )[:MAX_NOT_JUDGED]
    try:
        if new:
            dropped = _add_capped(store, hs.id, dict.fromkeys(new, reason), gen)
        if unjudged != list(hs.basis.get("not_judged") or ()):
            store.update_meta(hs.id, basis={"not_judged": unjudged}, generation=gen)
        if apply == "filter":
            store.set_filter(lens, hs.id, generation=gen)
    except HighlightError:
        result["note"] = _set_lost(store, hs.id, gen)
        set_id = None
    result["highlight_id"] = set_id
    result["mode"] = apply
    if set_id is None:
        return
    added = len(new) - dropped
    current = store.get(set_id)
    total = current.count if current is not None else hs.count + added
    if added:
        verb = "Filtered to" if apply == "filter" else "Highlighted"
        result["summary"] = (
            f"{verb} {added} more {lens} rows in {set_id} ({total} in the set)"
        )
    else:
        result["note"] = (
            f"no new rows: every match is already in {set_id}"
            if keys
            else f"no new rows: nothing matched; {set_id} is unchanged"
        )
        result["summary"] = f"no new rows for {set_id} ({total} in the set" + (
            ", now the AI filter)" if apply == "filter" else ")"
        )
    if dropped:
        result["truncated_by_cap"] = dropped
        result["summary"] += (
            f"; {dropped} matching rows not added: a highlight set holds "
            f"at most {MAX_KEYS_PER_SET} rows"
        )
    _audit(
        f"{result['summary']}: {label or summary}",
        {"lens": lens, "set": set_id, "matched": len(keys), "where": summary},
    )


# =============================================================================
# classify_rows
# =============================================================================


def _row_classify_cfg() -> Any:
    try:
        from sandroid.ai.session import _live_ai_config

        return getattr(_live_ai_config(), "row_classify", None)
    except Exception:
        return None


def _cfg(name: str, default: int) -> int:
    cfg = _row_classify_cfg()
    try:
        return int(getattr(cfg, name, default))
    except (TypeError, ValueError):
        return default


def classifier_client() -> Any:
    """The chat session's client behind a non-reserved gateway slot, or None.

    Reuses the session's client (so ``ai.allow_remote`` was already checked
    when the chat opened); never builds a new one from config.
    """
    from sandroid.ai.agents import get_agent_manager
    from sandroid.ai.loop import current_run_context

    manager = get_agent_manager()
    parent = manager.parent_for(current_run_context())
    client = getattr(parent, "client", None)
    if client is None:
        return None
    return manager.gateway_client(client, reserved=False)


def _verdict_marks(
    lens: str,
    batch: Any,
    rows_by_key: Mapping[str, dict],
    details: _Details,
    store: Any,
    state: dict[str, Any],
    generation: int,
) -> None:
    """``classify_rows`` apply: store the places the matching verdicts name
    (``where``), resolved like ``highlight_rows`` marks (at most
    :data:`MAX_AUTO_MARKS` a row); places that do not resolve are counted
    in ``state["marks_unresolved"]``, never stored, never an error.
    """
    auto: _AutoMarks | None = None
    for verdict in batch.verdicts:
        where = getattr(verdict, "where", ())
        if verdict.match is not True or not where:
            continue
        state["marks_given"] = True
        row = rows_by_key.get(verdict.key)
        if row is None:
            state["marks_unresolved"] += len(where)
            continue
        if auto is None:
            auto = _AutoMarks(lens, details)
        auto.add(row, [(place, verdict.reason) for place in where])
    if auto is None:
        return
    state["marks_unresolved"] += auto.unresolved
    try:
        out = auto.apply(store, state["set_id"], generation)
    except HighlightError:
        logger.debug("classify_rows marks were not stored", exc_info=True)
        return
    state["marks_applied"] += int(out.get("applied", 0))


@sandroid_tool(
    name="classify_rows",
    description=(
        "Judge Network/Files lens rows against a criterion that needs "
        "judgement (personal data, tracking, credentials) with batched model "
        "calls, and highlight (or filter to) the matches live, marking the "
        "places that decided it (header, JSON field, column ...). Put the "
        "structural part into 'where' first. Judges exactly the rows the lens "
        "shows (TLS failures included); scope='all' adds the rows its filters "
        "hide. Rows are compact digests. "
        "Returns N of M, partial, hidden_by_lens_filters, "
        "sampled reasons and bytes_sent. Ctrl+X stops it (partial set). Pass "
        "label (the ask) and short (1-3 words)."
    ),
    parameters={
        "type": "object",
        "properties": {
            "lens": _LENS_PROP,
            "query": {
                "type": "string",
                "description": "The criterion, e.g. 'contains personal data'.",
            },
            "where": _WHERE_PROP,
            "keys": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Only these row keys (<=2000).",
            },
            "scope": _SCOPE_PROP,
            "apply": {
                "type": "string",
                "enum": ["highlight", "filter", "none"],
                "description": "highlight (default), filter (show only matches) or none.",
                "default": "highlight",
            },
            "label": _LABEL_PROP,
            "short": _SHORT_PROP,
            "highlight_id": _HID_PROP,
            "regex": _REGEX_PROP,
            "max_rows": {
                "type": "integer",
                "description": "Refuse when more rows remain (default 1000, at most 2000).",
            },
        },
        "required": ["lens", "query"],
    },
    risk=RiskTier.READ_ONLY,
    category="lens_rows",
)
def classify_rows(
    lens: str,
    query: str,
    where: dict | None = None,
    keys: list[str] | None = None,
    scope: str = "shown",
    apply: str = "highlight",
    label: str | None = None,
    highlight_id: str | None = None,
    max_rows: int | None = None,
    short: str | None = None,
    regex: bool | None = None,
) -> dict[str, Any]:
    """Semantic row classification; see the tool description."""
    from sandroid.ai import row_classifier as rc
    from sandroid.ai.loop import (
        current_run_context,
        report_tool_progress,
        tool_time_remaining,
    )

    _require_orchestrator("classify_rows")
    lens = _check_lens(lens)
    scope = _check_scope(scope)
    query = " ".join(str(query or "").split())
    if not query:
        raise _invalid("query must describe what a matching row is")
    if apply not in ("highlight", "filter", "none"):
        raise _invalid("apply must be highlight, filter or none")
    where = _with_regex_alias(where, regex)
    limit = _cfg("max_rows", 1000) if max_rows is None else max_rows
    try:
        limit = int(limit)
    except (TypeError, ValueError) as exc:
        raise _invalid("max_rows must be an integer") from exc
    if not 1 <= limit <= HARD_MAX_ROWS:
        raise _invalid(f"max_rows must be between 1 and {HARD_MAX_ROWS}")
    key_list = [normalize_key(lens, k) for k in _as_list(keys)]
    if len(key_list) > MAX_KEYS_ARG:
        raise _invalid(f"at most {MAX_KEYS_ARG} keys")

    details = _Details()
    preds, where_summary = compile_where(lens, where, details)
    got = _collect(lens)
    rows, source, max_seq = got.rows, got.source, got.max_seq
    details.set_rows(rows)
    collected_at = time.time()
    scoped = _scoped(rows, scope)
    all_by_key = {r["key"]: r for r in rows}
    by_key = {r["key"]: r for r in scoped}
    unknown: list[str] = []
    hidden_keys: list[str] = []
    selected = rows
    if key_list:
        unknown = [k for k in key_list if k not in all_by_key]
        hidden_keys = [k for k in key_list if k in all_by_key and k not in by_key]
        wanted = set(key_list)
        selected = [r for r in rows if r["key"] in wanted]
    # Rows the lens hides that fit where/keys: never judged with
    # scope="shown", but counted (hidden_by_lens_filters) with a hint, and
    # recorded in the set's basis ("N not judged" in the bar).
    fitting = _match(selected, preds, scope)
    candidates = fitting.matches
    hidden_unjudged = 0 if scope == "all" else len(fitting.hidden)
    unjudged_basis = _not_judged(fitting, scope)
    if len(candidates) > limit:
        raise _invalid(
            f"{len(candidates)} rows remain after the filters (of {len(scoped)}); "
            f"the limit is {limit}",
            hint=f"narrow with where, or raise max_rows to at most {HARD_MAX_ROWS}",
            candidates=len(candidates),
            rows=len(scoped),
        )
    store = _store()
    gen = store.generation
    existing = _existing_set(store, lens, highlight_id) if highlight_id else None

    base: dict[str, Any] = {
        "lens": lens,
        "query": query,
        "source": source,
        "rows_in_view": len(scoped),
        "candidates": len(candidates),
    }
    base["scope"] = scope
    if where_summary:
        base["where"] = where_summary
    if unknown:
        base["unknown_keys"] = unknown[:MAX_RETURNED_KEYS]
    if hidden_keys:
        base["hidden_keys"] = hidden_keys[:MAX_RETURNED_KEYS]
    _add_unkeyed(base, got)
    not_searched = fitting.not_searched and hidden_unjudged > 0
    if not candidates:
        base.update(
            scanned=0,
            matched=0,
            uncertain=0,
            partial=False,
            **(fitting.hidden_fields() if scope != "all" else {}),
            highlight_id=None,
            summary=f"0 of 0 {lens} rows to classify (nothing left after the filters)",
        )
        base.setdefault("hidden_by_lens_filters", 0)
        if hidden_unjudged:
            base["hidden_hint"] = _hidden_hint(
                lens, hidden_unjudged, scope, judged=False, searched=not not_searched
            )
        return base

    client = classifier_client()
    if client is None:
        raise ToolError(
            "tool_failed",
            "no chat model session is available for the classifier",
            hint="Use find_rows, or get_rows plus highlight_rows for a few rows.",
        )

    mask = rc.mask_enabled()
    digests: list[rc.Digest] = []
    for row in candidates:
        if lens == "network":
            digests.append(rc.network_digest(row, detail=details.flow(row), mask=mask))
        else:
            digests.append(
                rc.files_digest(
                    row,
                    mask=mask,
                    content=details.file(row),
                )
            )
    metadata_only = sum(1 for d in digests if d.kind == "metadata")
    binary_only = sum(1 for d in digests if d.kind == "binary")

    created = False
    total = len(digests)
    state: dict[str, Any] = {
        "set_id": None,
        "note": None,
        "cap_dropped": 0,
        "marks_given": False,
        "marks_applied": 0,
        "marks_unresolved": 0,
    }
    candidates_by_key = {r["key"]: r for r in candidates}
    if apply != "none":
        if existing is not None:
            try:
                store.start_scan(existing.id, generation=gen)
            except HighlightError as exc:
                raise _invalid(str(exc)) from exc
            state["set_id"] = existing.id
        else:
            basis = _basis(lens, scoped, 0, collected_at, max_seq)
            basis.update(unjudged_basis)
            state["set_id"] = _create_set(
                store,
                lens,
                label or query,
                short=short,
                reasons={},
                origin="ai",
                query=query + (f" where {where_summary}" if where_summary else ""),
                scope=candidates[0].get("scope"),
                basis=basis,
                complete=False,
                filter=False,
                generation=gen,
                scanning=True,
            )
            created = True
    # From here on the set is "scanning": every way out ends the scan.
    scan_id: str | None = state["set_id"]
    classifier: rc.RowClassifier | None = None

    def lose_set() -> None:
        if state["note"] is None:
            state["note"] = _set_lost(store, state["set_id"], gen)
        state["set_id"] = None

    def on_batch(batch: rc.BatchResult, outcome: rc.ClassifyOutcome) -> None:
        if store.generation != gen:
            # The analyst switched sessions: drop the remaining batches.
            lose_set()
            if classifier is not None:
                classifier.halt("session_switched")
        sid = state["set_id"]
        if sid is not None:
            found = {v.key: v.reason for v in batch.verdicts if v.match is True}
            if found:
                try:
                    state["cap_dropped"] += _add_capped(store, sid, found, gen)
                except HighlightError:
                    lose_set()
            if found and state["set_id"] is not None:
                _verdict_marks(
                    lens, batch, candidates_by_key, details, store, state, gen
                )
        report_tool_progress(
            outcome.scanned + outcome.errors,
            total,
            matched=len(outcome.matched),
            failed=outcome.errors,
            note="classifying",
        )

    try:
        ctx = current_run_context()
        cancel = getattr(ctx, "cancel_event", None)
        left = tool_time_remaining()
        deadline = None if left is None else time.monotonic() + left
        report_tool_progress(0, total, matched=0, note="classifying", force=True)
        classifier = rc.RowClassifier(
            client,
            lens=lens,
            criterion=query,
            concurrency=_cfg("concurrency", rc.DEFAULT_CONCURRENCY),
            batch_rows=_cfg("batch_rows", rc.DEFAULT_BATCH_ROWS),
            batch_tokens=_cfg("batch_tokens", rc.DEFAULT_BATCH_TOKENS),
            max_tokens=_cfg("max_tokens", rc.DEFAULT_MAX_TOKENS),
            cancel_event=cancel,
            deadline=deadline,
            on_batch=on_batch,
        )
        outcome = classifier.run(digests)
        report_tool_progress(
            outcome.scanned + outcome.errors,
            total,
            matched=len(outcome.matched),
            failed=outcome.errors,
            note="classified",
            force=True,
        )

        matched_keys = [v.key for v in outcome.matched]
        stats = {
            "scanned": outcome.scanned,
            "matched": len(matched_keys),
            "uncertain": len(outcome.uncertain),
            "errors": outcome.errors,
            "unknown_ids": outcome.unknown_ids,
            "metadata_only": metadata_only,
            "bytes_sent": outcome.bytes_sent,
            "candidates": total,
        }
        if state["cap_dropped"]:
            stats["truncated_by_cap"] = state["cap_dropped"]
        judged_nothing = outcome.scanned == 0 and outcome.errors > 0
        if state["set_id"] is not None:
            sid = state["set_id"]
            try:
                current = store.get(sid)
                if store.generation != gen or current is None:
                    lose_set()
                elif created and (not current.reasons or judged_nothing):
                    store.remove(sid, generation=gen)  # nothing to show
                    state["set_id"] = None
                else:
                    basis = _basis(lens, scoped, outcome.scanned, collected_at, max_seq)
                    if existing is not None:
                        basis.update(
                            _merged_not_judged(current, unjudged_basis, by_key)
                        )
                    else:
                        basis.update(unjudged_basis)
                    store.finish(
                        sid,
                        complete=not outcome.partial,
                        stats=stats,
                        basis=basis,
                        generation=gen,
                    )
                    if apply == "filter":
                        store.set_filter(lens, sid, generation=gen)
            except HighlightError:
                lose_set()
    finally:
        # Never leave a set "scanning" behind (an error in the run, in a
        # store call, or before it): partial now, or gone when new and empty.
        if scan_id is not None and store.generation == gen:
            left_over = store.get(scan_id)
            if left_over is not None and left_over.scanning:
                _end_scan(store, scan_id, created, gen)
    set_id = state["set_id"]

    if outcome.error:
        error_text = f"backend error: {outcome.error}"
    elif outcome.cut_off:
        error_text = (
            f"{outcome.cut_off} replies were cut off at the output limit, "
            f"max_tokens {outcome.max_tokens}"
        )
    else:
        error_text = "the model's replies were not the required JSON"
    if judged_nothing:
        _audit(
            f"classify_rows failed ({error_text}): {query}",
            {"lens": lens, "query": query, "errors": outcome.errors},
        )
        raise ToolError(
            "backend_error",
            f"none of the {total} {lens} rows could be judged "
            f"({outcome.errors} errored; {error_text})",
            retryable=True,
            hint="Try again later or with fewer rows (where / max_rows); "
            "find_rows needs no model.",
            details={
                "stop_reason": outcome.stop_reason,
                "errors": outcome.errors,
                "requests": outcome.requests,
                "bytes_sent": outcome.bytes_sent,
            },
        )

    # scope="all": matches the lens hides; "shown": rows it hides that fit
    # where/keys and were left out (the same field, see the hint).
    hidden = _hidden(all_by_key, matched_keys) if scope == "all" else hidden_unjudged
    stopped = f", stopped early ({outcome.stop_reason})" if outcome.stop_reason else ""
    verb = "Filtered to" if apply == "filter" else "Highlighted"
    if apply == "none" or set_id is None:
        verb = "Found"
    if scope == "all":
        hidden_words = f"{hidden} of them hidden by your lens filters"
    elif not_searched:
        hidden_words = (
            f"{hidden} more hidden by your lens filters, content not searched, "
            "not judged"
        )
    else:
        hidden_words = f"{hidden} more hidden by your lens filters, not judged"
    summary = (
        f"{verb} {len(matched_keys)} of {outcome.scanned} {lens} rows "
        f"(candidates {total}; {hidden_words}; "
        f"{metadata_only} judged from metadata only{stopped})"
    )
    if outcome.errors:
        summary += f"; {outcome.errors} rows could not be judged ({error_text})"
    if outcome.unknown_ids:
        summary += f"; the model named {outcome.unknown_ids} unknown row id(s)"
    if state["cap_dropped"]:
        summary += (
            f"; {state['cap_dropped']} matches not added: a highlight set holds "
            f"at most {MAX_KEYS_PER_SET} rows"
        )
    if state["note"]:
        summary += f"; {state['note']}"
    samples = [
        {
            "key": v.key,
            "row": _row_line(lens, by_key.get(v.key, {"key": v.key}), mask=mask),
            "reason": v.reason,
        }
        for v in outcome.matched[:MAX_SAMPLES]
    ]
    verdicts = [
        {"key": v.key, "match": v.match, "reason": v.reason} for v in outcome.verdicts
    ]
    base.update(
        summary=summary,
        highlight_id=set_id,
        mode=apply,
        scanned=outcome.scanned,
        matched=len(matched_keys),
        uncertain=len(outcome.uncertain),
        partial=outcome.partial,
        stop_reason=outcome.stop_reason,
        hidden_by_lens_filters=None if not_searched else hidden,
        judged_on_metadata_only=metadata_only,
        binary_only=binary_only,
        skipped={
            "errors": outcome.errors,
            "not_reached": total - outcome.scanned - outcome.errors,
            "unknown_ids": outcome.unknown_ids,
        },
        bytes_sent=outcome.bytes_sent,
        model_tokens=outcome.model_tokens,
        requests=outcome.requests,
        samples=samples,
        verdicts=verdicts[:MAX_VERDICTS],
    )
    if not_searched:
        base["hidden_not_searched"] = hidden
    if hidden:
        base["hidden_hint"] = _hidden_hint(
            lens, hidden, scope, judged=scope == "all", searched=not not_searched
        )
    if lens == "files":
        _content_missing(base, candidates, details, "classify_rows")
        _not_searched(base, details)
    if outcome.error:
        base["backend_error"] = outcome.error
    if len(verdicts) > MAX_VERDICTS:
        base["verdicts_truncated"] = len(verdicts) - MAX_VERDICTS
    if state["cap_dropped"]:
        base["truncated_by_cap"] = state["cap_dropped"]
    if state["marks_given"]:
        # The places the verdicts named (where): stored, or counted.
        base["marks_applied"] = state["marks_applied"]
        base["marks_unresolved"] = state["marks_unresolved"]
        if state["marks_applied"]:
            base["summary"] += f"; marked {state['marks_applied']} places"
    if state["note"]:
        base["note"] = state["note"]
    _audit(
        f"{summary}: {query}" + (f" ({set_id})" if set_id else ""),
        {
            "lens": lens,
            "set": set_id,
            "query": query,
            "matched": len(matched_keys),
            "scanned": outcome.scanned,
            "errors": outcome.errors,
            "partial": outcome.partial,
            "bytes_sent": outcome.bytes_sent,
        },
    )
    return base


# =============================================================================
# highlight_rows / clear_highlights
# =============================================================================


@sandroid_tool(
    name="highlight_rows",
    description=(
        "Add, remove or replace rows of a highlight set by key, or switch a "
        "set between highlight and filter (mode). Without highlight_id it "
        "creates a set (label, short and keys; short = 1-3 words for the lens "
        "column). Keys the lens does not have are returned, not stored. For "
        "many rows use find_rows/classify_rows with apply instead. marks "
        "colour places inside rows in the Inspector (Network: header, query "
        "parameter, JSON or form field, text; Files: database table, column, "
        "row or cell, JSON field, prefs key, lines, text); a marked row joins "
        "the set."
    ),
    parameters={
        "type": "object",
        "properties": {
            "lens": _LENS_PROP,
            "keys": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Row keys (flow ids / device paths), at most 500.",
            },
            "label": _LABEL_PROP,
            "short": _SHORT_PROP,
            "reasons": {
                "type": "object",
                "description": "Optional {key: short reason} per row.",
            },
            "mode": {
                "type": "string",
                "enum": ["highlight", "filter"],
                "description": "highlight tints rows; filter shows only this set's rows.",
            },
            "highlight_id": {
                "type": "string",
                "description": "Set to change (h<n>); omit to create one.",
            },
            "action": {
                "type": "string",
                "enum": ["add", "remove", "replace"],
                "description": "What to do with keys (default add).",
                "default": "add",
            },
            "marks": _MARKS_PROP,
            "mark_action": {
                "type": "string",
                "enum": ["add", "remove", "replace"],
                "description": (
                    "What to do with marks (default add; replace = the set's "
                    "marks become exactly these; remove needs highlight_id)."
                ),
                "default": "add",
            },
        },
        "required": ["lens"],
    },
    risk=RiskTier.READ_ONLY,
    category="lens_rows",
)
def highlight_rows(
    lens: str,
    keys: list[str] | None = None,
    label: str | None = None,
    reasons: dict | None = None,
    mode: str | None = None,
    highlight_id: str | None = None,
    action: str = "add",
    short: str | None = None,
    marks: dict | None = None,
    mark_action: str = "add",
) -> dict[str, Any]:
    """Manual highlight edits; see the tool description."""
    _require_orchestrator("highlight_rows")
    lens = _check_lens(lens)
    if action not in ("add", "remove", "replace"):
        raise _invalid("action must be add, remove or replace")
    if mark_action not in ("add", "remove", "replace"):
        raise _invalid("mark_action must be add, remove or replace")
    mark_req = _parse_marks(lens, marks, action, mark_action, highlight_id)
    if mode not in (None, "highlight", "filter"):
        raise _invalid("mode must be highlight or filter")
    key_list = [normalize_key(lens, k) for k in _as_list(keys) if str(k).strip()]
    if len(key_list) > MAX_HIGHLIGHT_KEYS:
        raise _invalid(
            f"at most {MAX_HIGHLIGHT_KEYS} keys per call",
            hint="Use find_rows or classify_rows with apply for many rows.",
        )
    if action in ("remove", "replace") and not highlight_id:
        raise _invalid(
            f"action={action} needs highlight_id (the set to change)",
            hint="Omit action (add) to create a set, or pass highlight_id.",
        )
    if action in ("remove", "replace") and not key_list:
        raise _invalid(f"action={action} needs keys")
    if reasons is not None and not isinstance(reasons, dict):
        raise _invalid("reasons must be an object {key: reason}")
    reason_map = {
        normalize_key(lens, k): str(v) for k, v in dict(reasons or {}).items()
    }
    store = _store()
    gen = store.generation
    existing = _existing_set(store, lens, highlight_id) if highlight_id else None
    if existing is None and not key_list and not mark_req.wanted:
        raise _invalid("give keys (and a label) to create a highlight set")

    unknown: list[str] = []
    known = key_list
    by_key: dict[str, dict] = {}
    if action == "remove" and existing is not None:
        known = [k for k in key_list if k in existing.reasons]
        unknown = [k for k in key_list if k not in existing.reasons]
    elif key_list or mark_req.needs_rows:
        rows, _source = collect_rows(lens)
        by_key = {r["key"]: r for r in rows}
        known = [k for k in key_list if k in by_key]
        unknown = [k for k in key_list if k not in by_key]
    # Resolve the marks outside the store lock (flow details are file reads).
    mark_req.resolve(by_key)
    applied = {k: reason_map.get(k) or "picked by the assistant" for k in known}
    if existing is None:
        for key, reason in mark_req.row_reasons().items():
            applied.setdefault(key, reason_map.get(key) or reason)
    if action in ("remove", "replace") and not known:
        where_ = f"set {highlight_id}" if action == "remove" else "the lens"
        raise _invalid(
            f"none of the keys is in {where_}; nothing was changed "
            f"(action={action} would apply 0 rows)",
            hint="Copy keys exactly from find_rows / get_rows.",
            unknown_keys=unknown[:MAX_RETURNED_KEYS],
            unknown_count=len(unknown),
        )

    note: str | None = None
    dropped = 0
    set_id: str | None
    mark_out: dict[str, int] = {}
    try:
        if existing is None:
            if not applied:
                result = {
                    "highlight_id": None,
                    "applied": 0,
                    "unknown_keys": unknown[:MAX_RETURNED_KEYS],
                    "unknown_count": len(unknown),
                    "total": 0,
                    "hidden_by_lens_filters": 0,
                    "note": "none of the keys is a row of the lens; nothing created",
                }
                if mark_req.wanted:
                    result["marks"] = mark_req.summary({})
                return result
            # Rows that come only from marks join through apply_marks below,
            # and only when at least one of their marks is stored.
            set_id = _create_set(
                store,
                lens,
                label or "picked rows",
                short=short,
                reasons={k: applied[k] for k in known},
                origin="manual",
                query="",
                scope=None,
                basis=_basis(lens, list(by_key.values()), len(applied)),
                complete=True,
                filter=mode == "filter",
                generation=gen,
            )
            total = len(applied)
        else:
            set_id = existing.id
            if action == "remove":
                total = store.remove_keys(set_id, known, generation=gen)
            elif action == "replace":
                total = store.replace_keys(set_id, applied, generation=gen)
            else:
                if applied:
                    dropped = _add_capped(store, set_id, applied, gen)
                current = store.get(set_id)
                total = current.count if current is not None else 0
            if label or short:
                store.update_meta(set_id, label=label, short=short, generation=gen)
            if mode == "filter":
                store.set_filter(lens, set_id, generation=gen)
            elif mode == "highlight" and store.filter_set(lens) == set_id:
                store.set_filter(lens, None, generation=gen)
        if mark_req.wanted and set_id is not None:
            mark_out = store.apply_marks(
                set_id,
                mark_req.stored,
                action=mark_action,
                reasons=applied if existing is None else reason_map,
                generation=gen,
            )
            current = store.get(set_id)
            total = current.count if current is not None else total
            if existing is None and not total:
                # Every mark was capped: drop the empty new set again.
                store.remove(set_id, generation=gen)
                set_id = None
                note = "no mark could be stored (mark caps); nothing created"
    except HighlightError as exc:
        if store.generation == gen and (
            existing is None or store.get(existing.id) is not None
        ):
            raise _invalid(str(exc)) from exc
        note = _set_lost(store, existing.id if existing else None, gen)
        set_id, total = None, 0

    hidden = _hidden(by_key, list(applied)) if by_key else 0
    result: dict[str, Any] = {
        "highlight_id": set_id,
        # A new set holds exactly the rows this call put in it.
        "applied": total if existing is None else len(known) - dropped,
        "action": action if existing is not None else "create",
        "mode": (
            "filter"
            if set_id is not None and store.filter_set(lens) == set_id
            else "highlight"
        ),
        "total": total,
        "unknown_keys": unknown[:MAX_RETURNED_KEYS],
        "unknown_count": len(unknown),
        "hidden_by_lens_filters": hidden,
    }
    if mark_req.wanted:
        result["marks"] = mark_req.summary(mark_out)
    if dropped:
        result["truncated_by_cap"] = dropped
        result["summary"] = (
            f"{dropped} rows not added: a highlight set holds at most "
            f"{MAX_KEYS_PER_SET} rows"
        )
    if note:
        result["note"] = note
        return result
    _audit(
        f"highlight_rows {result['action']} {set_id}: {result['applied']} row(s)",
        {
            "lens": lens,
            "set": set_id,
            "action": result["action"],
            "total": total,
            "marks": mark_out.get("applied", 0),
        },
    )
    return result


@contextlib.contextmanager
def _file_resolver(file: Any, items: list[tuple[dict, str]], masked: bool) -> Any:
    """A :class:`~sandroid.services.content_marks.FileResolver` of one local
    copy; a database is opened through ``query_database``'s browser cache.
    """
    from sandroid.services import content_marks as cm

    with contextlib.ExitStack() as stack:
        browser = None
        if any("table" in anchor for anchor, _r in items):
            try:
                from sandroid.ai.tools.device_content import database_browser
                from sandroid.core import file_inspect as fi

                if fi.detect_kind(file) == "sqlite":
                    browser = stack.enter_context(database_browser(file))
            except Exception:
                logger.debug("database browser for marks failed", exc_info=True)
        yield stack.enter_context(cm.FileResolver(file, masked=masked, browser=browser))


class _MarkRequest:
    """The ``marks`` of one ``highlight_rows`` call: parsed, then resolved."""

    def __init__(self, mark_action: str, lens: str = "network") -> None:
        self.action = mark_action
        self.lens = lens
        #: Marks were given (or a replace / remove of marks was asked for).
        self.wanted = False
        #: key -> [(anchor, reason)] (canonical, not yet resolved).
        self.places: dict[str, list[tuple[dict, str]]] = {}
        #: key -> stored marks (resolved; for remove: anchors).
        self.stored: dict[str, list[dict]] = {}
        self.unresolved: list[dict[str, Any]] = []
        self.unresolved_count = 0
        self.masked = False

    @property
    def needs_rows(self) -> bool:
        return bool(self.places) and self.action != "remove"

    def fail(self, key: str, where: str, why: str, has: Any = ()) -> None:
        self.unresolved_count += 1
        if len(self.unresolved) < MAX_UNRESOLVED:
            item: dict[str, Any] = {"key": key, "where": where, "why": why}
            if has:
                item["has"] = list(has)[:20]
            self.unresolved.append(item)

    def row_reasons(self) -> dict[str, str]:
        """Rows the resolved marks add, with the first mark's reason."""
        if self.action == "remove":
            return {}
        return {
            key: next((m["reason"] for m in marks if m.get("reason")), "")
            or "marked by the assistant"
            for key, marks in self.stored.items()
        }

    def resolve(self, by_key: Mapping[str, dict]) -> None:
        """Resolve every place against its flow or local file copy (outside
        the store lock).
        """
        from sandroid.services import content_marks as cm

        if self.action == "remove":
            for key, items in self.places.items():
                anchors = [anchor for anchor, _r in items]
                if self.lens == "files":
                    anchors += self._canonical_files(key, anchors)
                self.stored[key] = anchors
            return
        if not self.places:
            return
        if self.lens == "files":
            self._resolve_files(by_key)
            return
        details = _Details(masked=self.masked)
        now = time.time()
        for key, items in self.places.items():
            row = by_key.get(key)
            for anchor, reason in items:
                where = cm.mark_words(anchor)
                if row is None:
                    self.fail(key, where, "not a row of the lens")
                    continue
                ok, found, why, has = cm.resolve_network(
                    anchor, details.flow(row), row, self.masked
                )
                if not ok:
                    self.fail(key, where, why, has)
                    continue
                self.stored.setdefault(key, []).append(
                    cm.make_mark(
                        anchor,
                        reason or "marked by the assistant",
                        found=found,
                        at=now,
                    )
                )

    def _resolve_files(self, by_key: Mapping[str, dict]) -> None:
        """Files places against the row's local copy
        (:func:`~sandroid.services.content_marks.local_copy`); a mark keeps
        the copy it was made on.
        """
        from sandroid.services import content_marks as cm

        now = time.time()
        for key, items in self.places.items():
            row = by_key.get(key)
            if row is None:
                for anchor, _reason in items:
                    self.fail(key, cm.mark_words(anchor), "not a row of the lens")
                continue
            copy = cm.local_copy(key, scope=row.get("scope"))
            if copy is None:
                why = (
                    "the run kept no copy of this file"
                    if row.get("scope")
                    else f"no local copy: read_device_files(keys=[{key!r}]) first"
                )
                for anchor, _reason in items:
                    self.fail(key, cm.mark_words(anchor), why)
                continue
            info = copy.info()
            with _file_resolver(copy.file, items, self.masked) as resolver:
                for anchor, reason in items:
                    got = resolver.resolve(anchor)
                    if not got.ok:
                        self.fail(key, cm.mark_words(anchor), got.why, got.has)
                        continue
                    self.stored.setdefault(key, []).append(
                        cm.make_mark(
                            got.anchor or anchor,
                            reason or "marked by the assistant",
                            found=got.found,
                            at=now,
                            copy=info,
                        )
                    )

    def _canonical_files(self, key: str, anchors: list[dict]) -> list[dict]:
        """For a remove: the stored form of *anchors* too (a row named by
        its rowid is stored by its key), as far as they still resolve.
        """
        from sandroid.services import content_marks as cm

        if not any("row" in a for a in anchors):
            return []
        try:
            row = next((r for r in collect_rows("files")[0] if r["key"] == key), {})
            copy = cm.local_copy(key, scope=row.get("scope"))
            if copy is None:
                return []
            items = [(a, "") for a in anchors]
            with _file_resolver(copy.file, items, self.masked) as resolver:
                out = []
                for anchor in anchors:
                    got = resolver.resolve(anchor) if "row" in anchor else None
                    if got is not None and got.ok and got.anchor != anchor:
                        out.append(dict(got.anchor))
                return out
        except Exception:
            logger.debug("canonical Files anchors for a remove failed", exc_info=True)
            return []

    def summary(self, out: Mapping[str, int]) -> dict[str, Any]:
        return {
            "applied": int(out.get("applied", 0)),
            "removed": int(out.get("removed", 0)),
            "rows": int(out.get("rows", 0)),
            "capped": int(out.get("capped", 0)),
            "unresolved": self.unresolved,
            "unresolved_count": self.unresolved_count,
        }


def _parse_marks(
    lens: str,
    marks: Any,
    action: str,
    mark_action: str,
    highlight_id: str | None,
) -> _MarkRequest:
    """Validate ``marks`` (shape, grammar, limits) into a :class:`_MarkRequest`."""
    from sandroid.ai import row_classifier as rc
    from sandroid.services import content_marks as cm

    req = _MarkRequest(mark_action, lens)
    if marks is not None and not isinstance(marks, dict):
        raise _invalid("marks must be an object {row key: [place, ...]}")
    if marks is None and mark_action == "add":
        return req
    if action == "remove" and marks:
        raise _invalid(
            "action=remove removes rows and takes no marks",
            hint="To remove marks pass mark_action='remove' (action add).",
        )
    if mark_action in ("remove", "replace") and not highlight_id:
        raise _invalid(
            f"mark_action={mark_action} needs highlight_id (the set to change)"
        )
    if mark_action == "remove" and not marks:
        raise _invalid("mark_action=remove needs marks (the places to unmark)")
    req.wanted = True
    req.masked = rc.mask_enabled()
    count = 0
    for raw_key, items in dict(marks or {}).items():
        key = normalize_key(lens, raw_key)
        if not key:
            continue
        for item in items if isinstance(items, list | tuple) else [items]:
            count += 1
            if count > MAX_MARKS_ARG:
                raise _invalid(
                    f"at most {MAX_MARKS_ARG} marks per call",
                    hint="Split the marks over several calls.",
                )
            try:
                place, reason = cm.split_place(item)
                if lens == "files":
                    anchor = cm.canonical_files_anchor(place)
                else:
                    if cm.is_files_place(place):
                        raise cm.MarkError(FILES_PLACE_ON_NETWORK)
                    anchor = cm.canonical_network_anchor(place)
            except cm.MarkError as exc:
                part = None
                if isinstance(item, Mapping):
                    part = next(
                        (item[k] for k in ("part", "table", "key") if item.get(k)),
                        None,
                    )
                req.fail(key, str(part or "place"), str(exc))
                continue
            req.places.setdefault(key, []).append((anchor, reason))
    return req


@sandroid_tool(
    name="clear_highlights",
    description=(
        "Remove highlight sets and their AI filter from the Network/Files "
        "lens: one set by highlight_id, every set of one lens, or all."
    ),
    parameters={
        "type": "object",
        "properties": {
            "lens": {
                "type": "string",
                "enum": list(LENSES),
                "description": "Only this lens (omit: both lenses).",
            },
            "highlight_id": {
                "type": "string",
                "description": "Only this set (h<n>).",
            },
        },
        "required": [],
    },
    risk=RiskTier.READ_ONLY,
    category="lens_rows",
)
def clear_highlights(
    lens: str | None = None, highlight_id: str | None = None
) -> dict[str, Any]:
    """Remove highlight sets; see the tool description."""
    _require_orchestrator("clear_highlights")
    store = _store()
    if highlight_id:
        hs = store.get(highlight_id)
        if hs is None:
            raise _invalid(f"unknown highlight set {highlight_id!r}")
        if lens is not None and hs.lens != lens:
            raise _invalid(
                f"highlight set {highlight_id} belongs to the {hs.lens} lens"
            )
        store.remove(highlight_id)
        cleared = [highlight_id]
    else:
        if lens is not None:
            _check_lens(lens)
        cleared = store.clear(lens)
    if cleared:
        _audit(
            f"cleared highlights {', '.join(cleared)}",
            {"lens": lens, "cleared": cleared},
        )
    return {"cleared": cleared, "remaining": [s.id for s in store.sets()]}


# =============================================================================
# get_rows
# =============================================================================


def _row_marks(item: dict[str, Any], lens: str, key: str) -> None:
    """``marks`` (set, where, reason; at most 30) of one ``get_rows`` row.

    A Files mark also says which local copy it was made on (``made_on``:
    ``v3 10:42:07``, ``quick look 10:42:07``, ``after the run``).
    """
    from sandroid.services.content_marks import mark_words

    placed = _store().marks_for(lens, key)
    if not placed:
        return
    out = []
    for m in placed[:MAX_ROW_MARKS]:
        entry = {
            "highlight_id": m.group,
            "where": mark_words(m.anchor),
            "reason": m.reason,
        }
        made_on = (m.copy or {}).get("label") if lens == "files" else None
        if made_on:
            entry["made_on"] = made_on
        out.append(entry)
    item["marks"] = out
    if len(placed) > MAX_ROW_MARKS:
        item["marks_more"] = len(placed) - MAX_ROW_MARKS


@sandroid_tool(
    name="get_rows",
    description=(
        "Read compact digests of Network/Files lens rows (summary, capped "
        "headers/bodies or local file content) to check matches or handle a "
        "few rows yourself: by keys (<=20) or a page (cursor, limit<=50). "
        "Pages hold the rows the lens shows (scope='all' adds hidden ones). "
        "Network rows say noise=true when the lens's flow rules flag them "
        "(background traffic, dimmed or hidden in the lens)."
    ),
    parameters={
        "type": "object",
        "properties": {
            "lens": _LENS_PROP,
            "keys": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Row keys to read (<=20).",
            },
            "scope": _SCOPE_PROP,
            "cursor": {
                "type": "integer",
                "description": "Row offset of the page (from next_cursor).",
                "default": 0,
            },
            "limit": {
                "type": "integer",
                "description": "Rows per page (<=50, default 20).",
                "default": 20,
            },
            "include_content": {
                "type": "boolean",
                "description": "Include headers/bodies or file content (default true).",
                "default": True,
            },
            "max_bytes": {
                "type": "integer",
                "description": "Digest bytes per row (default 2000, at most 4000).",
                "default": 2000,
            },
        },
        "required": ["lens"],
    },
    risk=RiskTier.READ_ONLY,
    category="lens_rows",
)
def get_rows(
    lens: str,
    keys: list[str] | None = None,
    cursor: int = 0,
    limit: int = 20,
    include_content: bool = True,
    max_bytes: int = 2000,
    scope: str = "shown",
) -> dict[str, Any]:
    """Row digests; see the tool description."""
    from sandroid.ai import row_classifier as rc

    lens = _check_lens(lens)
    scope = _check_scope(scope)
    key_list = [normalize_key(lens, k) for k in _as_list(keys)]
    if len(key_list) > MAX_GET_KEYS:
        raise _invalid(f"at most {MAX_GET_KEYS} keys per call")
    try:
        cursor = max(0, int(cursor or 0))
        limit = max(1, min(int(limit or 20), MAX_GET_LIMIT))
        max_bytes = max(200, min(int(max_bytes or 2000), 4000))
    except (TypeError, ValueError) as exc:
        raise _invalid("cursor, limit and max_bytes must be integers") from exc
    got = _collect(lens)
    rows, source = _scoped(got.rows, scope), got.source
    all_by_key = {r["key"]: r for r in got.rows}
    by_key = {r["key"]: r for r in rows}
    unknown: list[str] = []
    hidden_keys: list[str] = []
    if key_list:
        page = [by_key[k] for k in key_list if k in by_key]
        unknown = [k for k in key_list if k not in all_by_key]
        hidden_keys = [k for k in key_list if k in all_by_key and k not in by_key]
        next_cursor = None
    else:
        page = rows[cursor : cursor + limit]
        next_cursor = cursor + limit if cursor + limit < len(rows) else None
    mask = rc.mask_enabled()
    details = _Details(masked=mask)
    details.set_rows(got.rows)
    out = []
    for row in page:
        item: dict[str, Any] = {
            "key": row["key"],
            "shown": row.get("shown", True),
            "row": _row_line(lens, row, mask=mask),
        }
        if lens == "network":
            # The lens's flow rules flag it (dimmed, or hidden by N).
            item["noise"] = bool(row.get("noise", False))
        if include_content:
            if lens == "network":
                digest = rc.network_digest(
                    row, detail=details.flow(row), mask=mask, row_cap=max_bytes
                )
            else:
                digest = rc.files_digest(
                    row,
                    mask=mask,
                    row_cap=max_bytes,
                    content=details.file(row),
                )
            item["digest"] = digest.text
            item["content"] = digest.kind
        hl = _store().lookup(lens, row["key"])
        if hl:
            item["highlights"] = [e[0] for e in hl]
        _row_marks(item, lens, row["key"])
        out.append(item)
    hidden = sum(1 for r in got.rows if not r.get("shown"))
    result: dict[str, Any] = {
        "lens": lens,
        "source": source,
        "scope": scope,
        "total": len(rows),
        "rows": out,
        "next_cursor": next_cursor,
        "hidden_by_lens_filters": hidden,
    }
    if hidden:
        result["hidden_hint"] = (
            f"{hidden} more {lens} rows are hidden by the lens filters; "
            "pass scope='all' to page through them too"
            if scope == "shown"
            else f"{hidden} of these rows are hidden in the lens (shown: false)"
        )
    if hidden_keys:
        result["hidden_keys"] = hidden_keys
    if unknown:
        result["unknown_keys"] = unknown
    _add_unkeyed(result, got)
    return result


__all__ = [
    "classifier_client",
    "classify_rows",
    "clear_highlights",
    "collect_rows",
    "compile_where",
    "find_rows",
    "get_rows",
    "highlight_rows",
]
