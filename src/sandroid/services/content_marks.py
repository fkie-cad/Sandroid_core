"""Content marks: *where inside* a lens row the AI marked something.

A highlight set (:mod:`sandroid.services.row_highlights`) picks whole rows; a
*mark* names one place inside a row: a header, a query parameter, a JSON
field, a form field or a piece of text of a flow. Marks live inside the
highlight sets (same colour slot, label, persistence, filter and clear).
The privacy scan places its findings (identity-profile values) with the same
grammar (:class:`PlacedMark` with ``source="privacy"``, the warn colour);
those belong to no highlight set.

UI-agnostic (no Textual / Rich import). This module owns:

* the anchor grammar (validation + canonical form, :func:`canonical_anchor`)
  and :func:`anchor_id` (sorted compact JSON of the canonical anchor),
* the JSON-path grammar (``$``, ``.ident``, ``[n]``, ``["k"]``, ``[*]``; at
  most :data:`PATH_MAX_SEGS` segments and :data:`PATH_MAX_CHARS` characters),
* resolution against a captured flow (:func:`resolve_network`),
* a tolerant JSON scanner (:func:`scan_json`) that also reads a truncated
  body (marks resolve on the captured prefix),
* the place vocabulary in plain words (:func:`mark_words`,
  :func:`where_words`), which the Network lens and the privacy views reuse.

Network anchors (``part`` names the place)::

    {"part": "url"}
    {"part": "query", "name": "q", "index": 0}            # index optional
    {"part": "header", "side": "request", "name": "authorization", "index": 0}
    {"part": "body", "side": "response", "json": "$.user.email"}
    {"part": "body", "side": "request", "form": "email"}
    {"part": "body", "side": "request", "text": "abc@example.com"}

Files anchors (no ``part``; resolved against a local copy of the file,
:func:`local_copy` / :func:`resolve_file`)::

    {"table": "users", "column": "email", "row": {"pk": {"id": 42}}}
    {"table": "users", "row": {"rowid": 7}}
    {"json": "$.a"} · {"key": "pref_name"} · {"lines": [3, 9]} · {"text": "..."}

A stored mark is ``{"anchor": {...}, "reason": str, "found": int, "at": ts}``
(``found``: how many places the anchor matched when it was made), plus
``copy`` (``{source, version | pulled_at, label}``) for a Files mark: the
local copy it was made on. Table, key and JSON anchors re-resolve on any
copy; ``lines`` / ``text`` anchors hold only on that copy (:func:`on_copy`).
Stored marks and their anchors are never mutated after creation.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self
from urllib.parse import unquote_plus

#: Places of a flow.
NETWORK_PARTS = ("url", "query", "header", "body")
#: Sides of a flow.
SIDES = ("request", "response")
#: Ways to name a place in a body (exactly one per body anchor).
BODY_KINDS = ("json", "form", "text")
#: Keys of a Files anchor.
FILES_KEYS = ("table", "column", "row", "json", "key", "lines", "text")
#: Length of a ``text`` anchor.
TEXT_MIN = 3
TEXT_MAX = 200
#: JSON-path limits.
PATH_MAX_SEGS = 32
PATH_MAX_CHARS = 256
#: Header / parameter / field / table / column / key names.
NAME_MAX = 200
#: Largest ``index`` / line number accepted.
INDEX_MAX = 100_000
#: Reasons are clipped to this (the store's row reason limit).
REASON_MAX = 120
#: Existing names listed in ``has`` when an anchor does not resolve.
HAS_MAX = 20
#: Characters of a body the resolver reads (the Inspector shows 16 kB; the
#: flow detail is capped by the addon anyway).
BODY_SCAN_CAP = 256 * 1024

_SIDE_ALIASES = {
    "request": "request",
    "req": "request",
    "response": "response",
    "resp": "response",
    "res": "response",
}


class MarkError(ValueError):
    """An anchor broke the grammar (the message says how, in words)."""


# =============================================================================
# JSON paths
# =============================================================================


class _Star:
    """The ``[*]`` segment: any array index (or object key); one instance."""

    def __repr__(self) -> str:
        return "[*]"


#: The wildcard segment of a parsed path.
STAR = _Star()

Segment = str | int | _Star

_IDENT = re.compile(r"[A-Za-z_$][\w$\-]*")
_INDEX = re.compile(r"\[(\d{1,6})\]")


def parse_json_path(text: Any) -> tuple[Segment, ...]:
    """Parse a JSON path into segments (``str`` key, ``int`` index, :data:`STAR`).

    A missing leading ``$`` is allowed (``user.email`` = ``$.user.email``).

    Raises:
        MarkError: Bad syntax or over the limits.
    """
    if not isinstance(text, str):
        raise MarkError("a JSON path must be a string such as $.user.email")
    src = text.strip()
    if len(src) > PATH_MAX_CHARS:
        raise MarkError(f"a JSON path has at most {PATH_MAX_CHARS} characters")
    if not src:
        raise MarkError("the JSON path is empty (use $ for the whole body)")
    i = 0
    if src[0] == "$":
        i = 1
    elif src[0] not in ".[":
        src = "." + src
    segs: list[Segment] = []
    n = len(src)
    while i < n:
        c = src[i]
        if c == ".":
            m = _IDENT.match(src, i + 1)
            if m is None:
                raise MarkError(
                    f"bad JSON path {text!r} at {i}: after '.' comes a name "
                    '(use ["key"] for other keys)'
                )
            segs.append(m.group(0))
            i = m.end()
        elif src.startswith("[*]", i):
            segs.append(STAR)
            i += 3
        elif (m := _INDEX.match(src, i)) is not None:
            segs.append(int(m.group(1)))
            i = m.end()
        elif src.startswith('["', i):
            try:
                key, end = json.JSONDecoder().raw_decode(src, i + 1)
            except ValueError as exc:
                raise MarkError(f"bad quoted key in JSON path {text!r}") from exc
            if not isinstance(key, str) or not src.startswith("]", end):
                raise MarkError(f"bad quoted key in JSON path {text!r}")
            segs.append(key)
            i = end + 1
        else:
            raise MarkError(
                f'bad JSON path {text!r} at {i}: use $, .name, [n], ["key"] or [*]'
            )
        if len(segs) > PATH_MAX_SEGS:
            raise MarkError(f"a JSON path has at most {PATH_MAX_SEGS} segments")
    return tuple(segs)


def format_json_path(segs: Iterable[Segment]) -> str:
    """The canonical text of a parsed path (``$.user["e-mail"][0]``)."""
    out = ["$"]
    for seg in segs:
        if seg is STAR:
            out.append("[*]")
        elif isinstance(seg, int):
            out.append(f"[{seg}]")
        elif re.fullmatch(r"[A-Za-z_][\w]*", seg):
            out.append(f".{seg}")
        else:
            out.append(f"[{json.dumps(seg, ensure_ascii=False)}]")
    return "".join(out)


def path_matches(pattern: tuple[Segment, ...], path: tuple) -> bool:
    """Whether a concrete *path* is a node the *pattern* names."""
    if len(pattern) != len(path):
        return False
    return all(p is STAR or p == q for p, q in zip(pattern, path, strict=True))


# =============================================================================
# The tolerant JSON scanner
# =============================================================================


@dataclass
class JsonNode:
    """One value of a scanned JSON text.

    Attributes:
        path: Keys (``str``) and indexes (``int``) from the root.
        start: Offset of the value's first character.
        end: Offset after its last character (``len(text)`` when the text
            ends inside it: a truncated body).
        key_start: Offset of its member key (objects), else ``None``.
        key_end: Offset after the key's closing quote.
        kind: ``object``, ``array``, ``string`` or ``scalar`` (number,
            true, false, null, NaN, Infinity).
        closed: The value is complete in the text.
    """

    path: tuple
    start: int
    end: int
    key_start: int | None = None
    key_end: int | None = None
    kind: str = "scalar"
    closed: bool = True


_WS = frozenset(" \t\r\n")
_SCALAR_END = frozenset(",]}: \t\r\n")


def _string_end(text: str, i: int) -> tuple[int, bool]:
    """Offset after the string starting at ``text[i] == '"'`` and whether it closed."""
    n = len(text)
    j = i + 1
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == '"':
            return j + 1, True
        j += 1
    return n, False


def _decode_key(raw: str, closed: bool) -> str:
    if closed:
        try:
            value = json.loads(raw)
            if isinstance(value, str):
                return value
        except ValueError:
            pass
    return raw[1:-1] if closed else raw[1:]


def scan_json(text: str, *, max_nodes: int = 200_000) -> list[JsonNode]:
    """Every value of a JSON text with its path and offsets.

    Tolerant: a text cut anywhere (a truncated body) yields the nodes of its
    prefix (open containers / strings end at ``len(text)``, ``closed``
    False); scanning stops quietly at the first syntax error. Valid JSON
    yields every node, in document order (a container before its members).
    """
    n = len(text)
    nodes: list[JsonNode] = []
    # frame: [bracket, path, node, count]
    stack: list[list] = []
    i = 0
    expect = "value"
    path: tuple = ()
    key_span: tuple[int, int] | None = None
    while len(nodes) < max_nodes:
        while i < n and text[i] in _WS:
            i += 1
        if i >= n:
            break
        c = text[i]
        if expect == "value":
            ks, ke = key_span if key_span else (None, None)
            key_span = None
            if c in "{[":
                node = JsonNode(
                    path, i, n, ks, ke, "object" if c == "{" else "array", False
                )
                nodes.append(node)
                stack.append([c, path, node, 0])
                i += 1
                if c == "{":
                    expect = "key"
                else:
                    expect = "first"
                continue
            if c == '"':
                end, closed = _string_end(text, i)
                nodes.append(JsonNode(path, i, end, ks, ke, "string", closed))
                i = end
            else:
                j = i
                while j < n and text[j] not in _SCALAR_END:
                    j += 1
                if j == i:
                    break
                nodes.append(JsonNode(path, i, j, ks, ke, "scalar", j < n))
                i = j
            expect = "after"
            continue
        if expect == "first":  # right after "["
            if c == "]":
                expect = "after"
                _close(stack, i)
                i += 1
                path = stack[-1][1] if stack else ()
                continue
            path = stack[-1][1] + (0,)
            expect = "value"
            continue
        if expect == "key":  # after "{" or ","
            if c == "}" and stack and stack[-1][3] == 0:
                _close(stack, i)
                i += 1
                expect = "after"
                continue
            if c != '"':
                break
            end, closed = _string_end(text, i)
            key = _decode_key(text[i:end], closed)
            key_span = (i, end)
            path = stack[-1][1] + (key,)
            i = end
            while i < n and text[i] in _WS:
                i += 1
            if i < n and text[i] == ":":
                i += 1
                expect = "value"
                stack[-1][3] += 1
                continue
            break
        # expect == "after"
        if not stack:
            break
        frame = stack[-1]
        if c == ",":
            i += 1
            if frame[0] == "{":
                expect = "key"
            else:
                frame[3] += 1
                path = frame[1] + (frame[3],)
                expect = "value"
            continue
        if (c == "}" and frame[0] == "{") or (c == "]" and frame[0] == "["):
            _close(stack, i)
            i += 1
            continue
        break
    return nodes


def _close(stack: list[list], i: int) -> None:
    frame = stack.pop()
    node: JsonNode = frame[2]
    node.end = i + 1
    node.closed = True


def json_matches(nodes: list[JsonNode], pattern: tuple[Segment, ...]) -> list[JsonNode]:
    """The nodes a parsed path names."""
    return [nd for nd in nodes if path_matches(pattern, nd.path)]


def json_node_at(nodes: list[JsonNode], pos: int) -> JsonNode | None:
    """The value at character *pos* of a scanned text: the string or scalar
    that holds it, or the member whose key holds it (``None``: *pos* is on
    punctuation or white space, or outside the text).
    """
    found = None
    for nd in nodes:
        in_key = nd.key_start is not None and nd.key_start <= pos < (nd.key_end or 0)
        in_leaf = nd.kind in ("string", "scalar") and nd.start <= pos < nd.end
        if in_key or in_leaf:
            found = nd
        elif nd.start > pos and (nd.key_start is None or nd.key_start > pos):
            break
    return found


def _under_secret(path: tuple) -> bool:
    """Whether a JSON value sits inside a secret-named member.

    With ``ai.mask_sensitive`` on, such a member's whole value shows only as
    its type and length (the digest's rule), so nothing inside it may be
    probed. The secret-named key itself stays visible.
    """
    from sandroid.ai import row_classifier as rc

    return any(isinstance(seg, str) and rc.is_masked_name(seg) for seg in path[:-1])


def _json_has(nodes: list[JsonNode], pattern: tuple[Segment, ...]) -> list[str]:
    """Names next to where *pattern* failed: the members of the deepest
    existing parent of the path (a root object's keys at worst).
    """
    for depth in range(len(pattern) - 1, -1, -1):
        parent = pattern[:depth]
        children: list[str] = []
        found = False
        for nd in nodes:
            if len(nd.path) == depth + 1 and path_matches(parent, nd.path[:depth]):
                found = True
                last = nd.path[-1]
                name = f"[{last}]" if isinstance(last, int) else str(last)
                if name not in children:
                    children.append(name)
                if len(children) >= HAS_MAX:
                    break
        if found:
            return children
    return []


# =============================================================================
# Anchors
# =============================================================================


def _text_arg(value: Any, what: str, limit: int = NAME_MAX) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MarkError(f"{what} must be a non-empty string")
    value = value.strip()
    if len(value) > limit:
        raise MarkError(f"{what} has at most {limit} characters")
    return value


def _index_arg(value: Any, what: str = "index") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        if isinstance(value, str) and value.isdigit():
            value = int(value)
        else:
            raise MarkError(f"{what} must be a whole number (0 = the first)")
    if not 0 <= value <= INDEX_MAX:
        raise MarkError(f"{what} must be between 0 and {INDEX_MAX}")
    return value


def _side_arg(value: Any, part: str) -> str:
    side = _SIDE_ALIASES.get(str(value or "").strip().lower())
    if side is None:
        raise MarkError(f"a {part} mark needs side: request or response")
    return side


def _text_anchor(value: Any) -> str:
    if not isinstance(value, str):
        raise MarkError("text must be a string")
    if not TEXT_MIN <= len(value) <= TEXT_MAX:
        raise MarkError(
            f"a text mark is {TEXT_MIN} to {TEXT_MAX} characters long "
            f"(got {len(value)})"
        )
    return value


def canonical_network_anchor(place: Mapping[str, Any]) -> dict[str, Any]:
    """The canonical form of a Network anchor (header names in lower case,
    JSON paths in canonical text, ``index`` only when given).

    Raises:
        MarkError: Unknown part, missing or extra fields, bad values.
    """
    if not isinstance(place, Mapping):
        raise MarkError("a mark must be an object such as {part: header, ...}")
    part = str(place.get("part") or "").strip().lower()
    if part not in NETWORK_PARTS:
        raise MarkError(f"part must be one of {', '.join(NETWORK_PARTS)}")
    allowed = {
        "url": {"part"},
        "query": {"part", "name", "index"},
        "header": {"part", "side", "name", "index"},
        "body": {"part", "side", *BODY_KINDS},
    }[part]
    extra = sorted(k for k, v in place.items() if k not in allowed and v is not None)
    if extra:
        raise MarkError(f"a {part} mark does not take {', '.join(extra)}")
    out: dict[str, Any] = {"part": part}
    if part == "query":
        out["name"] = _text_arg(place.get("name"), "name")
    elif part == "header":
        out["side"] = _side_arg(place.get("side"), part)
        out["name"] = _text_arg(place.get("name"), "name").lower()
    elif part == "body":
        out["side"] = _side_arg(place.get("side"), part)
        kinds = [k for k in BODY_KINDS if place.get(k) is not None]
        if len(kinds) != 1:
            raise MarkError("a body mark needs exactly one of json, form or text")
        kind = kinds[0]
        if kind == "json":
            out["json"] = format_json_path(parse_json_path(place["json"]))
        elif kind == "form":
            out["form"] = _text_arg(place["form"], "form")
        else:
            out["text"] = _text_anchor(place["text"])
    if part in ("query", "header") and place.get("index") is not None:
        out["index"] = _index_arg(place.get("index"))
    return out


def canonical_files_anchor(place: Mapping[str, Any]) -> dict[str, Any]:
    """The canonical form of a Files anchor (grammar only).

    Raises:
        MarkError: Bad fields or values.
    """
    if not isinstance(place, Mapping):
        raise MarkError("a mark must be an object such as {table: users, ...}")
    given = {k: v for k, v in place.items() if v is not None}
    extra = sorted(k for k in given if k not in FILES_KEYS)
    if extra:
        raise MarkError(f"a file mark does not take {', '.join(extra)}")
    out: dict[str, Any] = {}
    if "table" in given:
        stray = sorted(k for k in given if k not in ("table", "column", "row"))
        if stray:
            raise MarkError(f"a table mark does not take {', '.join(stray)}")
        out["table"] = _text_arg(given["table"], "table")
        if "column" in given:
            out["column"] = _text_arg(given["column"], "column")
        if "row" in given:
            row = given["row"]
            if not isinstance(row, Mapping) or len(row) != 1:
                raise MarkError('row is {"pk": {column: value}} or {"rowid": n}')
            if "rowid" in row:
                out["row"] = {"rowid": _index_arg(row["rowid"], "rowid")}
            elif "pk" in row and isinstance(row["pk"], Mapping) and row["pk"]:
                pk = {}
                for col, value in row["pk"].items():
                    name = _text_arg(col, "pk column")
                    if not isinstance(value, str | int | float) or isinstance(
                        value, bool
                    ):
                        raise MarkError("pk values are strings or numbers")
                    pk[name] = value
                out["row"] = {"pk": dict(sorted(pk.items()))}
            else:
                raise MarkError('row is {"pk": {column: value}} or {"rowid": n}')
        return out
    if "column" in given or "row" in given:
        raise MarkError("column and row need table")
    if len(given) != 1:
        raise MarkError("a file mark is one of table, json, key, lines or text")
    kind, value = next(iter(given.items()))
    if kind == "json":
        out["json"] = format_json_path(parse_json_path(value))
    elif kind == "key":
        out["key"] = _text_arg(value, "key")
    elif kind == "lines":
        if not isinstance(value, list | tuple) or len(value) != 2:
            raise MarkError("lines is [first, last] (1-based)")
        a, b = (_index_arg(v, "line") for v in value)
        if a < 1 or b < a:
            raise MarkError("lines is [first, last] with 1 <= first <= last")
        out["lines"] = [a, b]
    else:
        out["text"] = _text_anchor(value)
    return out


def is_files_place(place: Mapping[str, Any]) -> bool:
    """A flat place that names a Files place (no ``part``, a Files key)."""
    if not isinstance(place, Mapping) or place.get("part") is not None:
        return False
    return any(
        place.get(k) is not None for k in ("table", "column", "row", "key", "lines")
    )


def canonical_anchor(lens: str, place: Mapping[str, Any]) -> dict[str, Any]:
    """The canonical anchor of *place* for *lens* (``network`` / ``files``)."""
    if lens == "files":
        return canonical_files_anchor(place)
    return canonical_network_anchor(place)


def split_place(item: Any) -> tuple[dict[str, Any], str]:
    """``(place, reason)`` of a flat tool-input item ``{part, ..., reason}``."""
    if not isinstance(item, Mapping):
        raise MarkError("each mark is an object such as {part: header, ...}")
    place = {k: v for k, v in item.items() if k != "reason"}
    reason = " ".join(str(item.get("reason") or "").split())
    if len(reason) > REASON_MAX:
        reason = reason[: REASON_MAX - 1] + "…"
    return place, reason


def anchor_id(anchor: Mapping[str, Any]) -> str:
    """A stable id of a canonical anchor (sorted compact JSON)."""
    return json.dumps(anchor, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def valid_stored_mark(data: Any, lens: str) -> dict[str, Any] | None:
    """A persisted mark re-validated (``None``: drop it)."""
    if not isinstance(data, Mapping):
        return None
    try:
        anchor = canonical_anchor(lens, data.get("anchor") or {})
    except (MarkError, TypeError, ValueError):
        return None
    reason = data.get("reason")
    found = data.get("found", 1)
    at = data.get("at", 0.0)
    if not isinstance(reason, str):
        return None
    if isinstance(found, bool) or not isinstance(found, int):
        return None
    if isinstance(at, bool) or not isinstance(at, int | float):
        return None
    return make_mark(anchor, reason, found=found, at=float(at), copy=data.get("copy"))


def make_mark(
    anchor: Mapping[str, Any],
    reason: str,
    *,
    found: int = 1,
    at: float = 0.0,
    copy: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """A stored mark (treat as immutable).

    *copy*: the local copy a Files mark was made on
    (:meth:`LocalCopy.info`); ``lines`` / ``text`` marks hold only there.
    """
    reason = " ".join(str(reason or "").split())
    if len(reason) > REASON_MAX:
        reason = reason[: REASON_MAX - 1] + "…"
    out = {
        "anchor": dict(anchor),
        "reason": reason,
        "found": max(0, int(found)),
        "at": float(at),
    }
    info = _copy_info(copy)
    if info:
        out["copy"] = info
    return out


def _copy_info(copy: Any) -> dict[str, str] | None:
    """A mark's ``copy`` record, validated (short strings only)."""
    if not isinstance(copy, Mapping):
        return None
    out = {
        k: v[:NAME_MAX]
        for k, v in copy.items()
        if k in ("source", "version", "pulled_at", "run", "label")
        and isinstance(v, str)
    }
    return out if out.get("source") else None


# =============================================================================
# Place vocabulary (plain words)
# =============================================================================


def side_words(side: str, what: str) -> str:
    """``request body`` / ``response header`` style words."""
    return f"{'response' if side == 'response' else 'request'} {what}"


def mark_words(anchor: Mapping[str, Any]) -> str:
    """Where a mark is, in plain words (``header authorization``,
    ``response body $.user.email``, ``query parameter q``).
    """
    part = anchor.get("part")
    nth = anchor.get("index")
    suffix = f" (number {nth + 1})" if isinstance(nth, int) else ""
    if part == "url":
        return "URL"
    if part == "query":
        return f"query parameter {anchor.get('name')}{suffix}"
    if part == "header":
        name = anchor.get("name")
        if anchor.get("side") == "response":
            return f"response header {name}{suffix}"
        return f"header {name}{suffix}"
    if part == "body":
        side = str(anchor.get("side") or "request")
        if "json" in anchor:
            return f"{side_words(side, 'body')} {anchor['json']}"
        if "form" in anchor:
            return f"{side_words(side, 'body field')} {anchor['form']}"
        return f"{side_words(side, 'body text')} {_quoted(anchor.get('text'))}"
    # Files places.
    if "table" in anchor:
        words = f"table {anchor['table']}"
        if "column" in anchor:
            words += f" column {anchor['column']}"
        row = anchor.get("row") or {}
        if "rowid" in row:
            words += f" row {row['rowid']}"
        elif "pk" in row:
            words += " row " + ", ".join(f"{k}={v}" for k, v in row["pk"].items())
        return words
    if "json" in anchor:
        return f"field {anchor['json']}"
    if "key" in anchor:
        return f"key {anchor['key']}"
    if "lines" in anchor:
        a, b = anchor["lines"]
        return f"line {a}" if a == b else f"lines {a} to {b}"
    if "text" in anchor:
        return f"text {_quoted(anchor['text'])}"
    return "place"


def _quoted(text: Any, limit: int = 40) -> str:
    text = " ".join(str(text or "").split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return f'"{text}"'


def where_words(part: str, source: dict | None = None, offsets: Any = ()) -> str:
    """Where in a flow or file a value was found (a privacy hit's ``part``).

    ``url`` is ``query string`` when the match lies after the ``?`` (else
    ``URL path`` / ``host name``); headers name the header; ``file:<member>``
    names a companion file (``-wal``) when it is not the file itself.
    """
    part = part or ""
    if part == "url":
        src = source or {}
        host = str(src.get("host") or "")
        full = host + str(src.get("path") or "")
        first = next(iter(offsets or ()), None)
        query = full.find("?")
        if isinstance(first, int):
            if query >= 0 and first > query:
                return "query string"
            if first < len(host):
                return "host name"
            return "URL path"
        return "URL"
    head, _, name = part.partition(":")
    if head == "req.header":
        return f"header {name}"
    if head == "resp.header":
        return f"response header {name}"
    if head == "req.body":
        return "request body"
    if head == "resp.body":
        return "response body"
    if head == "file":
        device_path = str((source or {}).get("device_path") or "")
        if not name or device_path.rsplit("/", 1)[-1] == name:
            return "file"
        return f"file {name}"
    return part.replace(".", " ")


def marks_heading(sources: Iterable[str]) -> str:
    """The heading of a marks legend, by the sources of its marks
    (``AI marks``, ``Profile values`` for the privacy scan's, both named
    when mixed).
    """
    found = set(sources)
    if not found or found <= {"ai"}:
        return "AI marks"
    if found <= {"privacy"}:
        return "Profile values"
    return "AI marks and profile values"


def mark_tab(anchor: Mapping[str, Any]) -> str:
    """The Network Inspector tab a mark is drawn in."""
    part = anchor.get("part")
    if part == "url":
        return "Summary"
    if part == "query":
        return "Request"
    return "Response" if anchor.get("side") == "response" else "Request"


# =============================================================================
# Network resolution
# =============================================================================


def flow_url(row: Mapping[str, Any] | None) -> str:
    """``host/path?query`` of a Network row."""
    row = row or {}
    url = row.get("url")
    if url:
        return str(url)
    return f"{row.get('host') or ''}{row.get('path') or ''}"


def query_spans(url: str) -> list[tuple[str, str, int, int, int]]:
    """``[(name, value, start, value_start, end)]`` of a URL's query pairs.

    Offsets index *url* (``start`` = the name's first character, ``end``
    after the value); name and value are decoded (``+`` = space).
    """
    q = url.find("?")
    if q < 0:
        return []
    frag = url.find("#", q)
    stop = len(url) if frag < 0 else frag
    out: list[tuple[str, str, int, int, int]] = []
    pos = q + 1
    while pos <= stop:
        amp = url.find("&", pos, stop)
        end = stop if amp < 0 else amp
        piece = url[pos:end]
        if piece:
            name, eq, value = piece.partition("=")
            value_start = pos + len(name) + (1 if eq else 0)
            out.append(
                (
                    unquote_plus(name),
                    unquote_plus(value),
                    pos,
                    value_start,
                    end,
                )
            )
        pos = end + 1
    return out


def _pick(count: int, index: int | None) -> int:
    if index is None:
        return count
    return 1 if index < count else 0


def _unique(names: Iterable[str]) -> list[str]:
    out: list[str] = []
    for name in names:
        if name not in out:
            out.append(name)
        if len(out) >= HAS_MAX:
            break
    return out


def body_of(detail: Mapping[str, Any] | None, side: str) -> Any:
    """The captured body dict of one side (or None)."""
    if not detail:
        return None
    return detail.get(f"{side}_body")


def headers_of(detail: Mapping[str, Any] | None, side: str) -> list[tuple[str, str]]:
    """``[(name, value)]`` of one side's captured headers."""
    out: list[tuple[str, str]] = []
    if not detail:
        return out
    raw = detail.get(f"{side}_headers") or []
    if isinstance(raw, Mapping):
        raw = list(raw.items())
    for item in raw:
        try:
            out.append((str(item[0]), str(item[1])))
        except (TypeError, IndexError, KeyError):
            continue
    return out


def body_problem(body: Any) -> str | None:
    """Why a body takes no body marks (``None``: it does)."""
    if not isinstance(body, Mapping) or not (body.get("content") or ""):
        return "the body is empty"
    if body.get("encoding") == "base64" or body.get("decode_failed"):
        return "the body is binary; mark a header or the URL instead"
    return None


def content_type(detail: Mapping[str, Any] | None, side: str, row: Any = None) -> str:
    """The side's content type (header first, then the row's)."""
    for name, value in headers_of(detail, side):
        if name.lower() == "content-type":
            return value
    if isinstance(row, Mapping):
        return str(row.get("req_type" if side == "request" else "resp_type") or "")
    return ""


def form_pairs(text: str) -> list[tuple[str, str]]:
    """Form fields of an ``x-www-form-urlencoded`` body."""
    from urllib.parse import parse_qsl

    try:
        return parse_qsl(text, keep_blank_values=True)
    except ValueError:
        return []


def masked_body_text(body: Any, ctype: str) -> str:
    """The body as the model sees it with ``ai.mask_sensitive`` on (the
    digest's rule: secret-named fields reduced, then the secret pass).
    """
    from sandroid.ai import row_classifier as rc

    text, _kind = rc.body_text(body, ctype, BODY_SCAN_CAP, reduce=True)
    return rc._mask(rc.mask_names(text or ""))


def resolve_network(
    anchor: Mapping[str, Any],
    detail: Mapping[str, Any] | None,
    row: Mapping[str, Any] | None,
    masked: bool = False,
) -> tuple[bool, int, str, list[str]]:
    """Resolve a canonical Network anchor against one flow.

    Args:
        anchor: A canonical anchor (:func:`canonical_network_anchor`).
        detail: The flow's ``read_flow_detail`` (None: not stored).
        row: The lens row (``url`` / ``host`` + ``path``, ``kind``).
        masked: ``ai.mask_sensitive`` is on: a ``text`` anchor is searched
            in the masked body only (and must also be in the raw body to be
            drawn), and nothing inside a secret-named JSON member resolves
            or is listed in ``has`` (no probing of masked secrets).

    Returns:
        ``(ok, found, why, has)``: ``found`` = places matched; ``why`` says
        in words why not (``""`` when ok); ``has`` = existing names next to
        the place (headers, parameters, JSON keys; at most 20).
    """
    row = row or {}
    part = anchor.get("part")
    if part == "url":
        return (True, 1, "", []) if flow_url(row) else (False, 0, "no URL", [])
    if part == "query":
        spans = query_spans(flow_url(row))
        names = [s[0] for s in spans]
        n = _pick(names.count(anchor["name"]), anchor.get("index"))
        if n:
            return True, n, "", []
        why = "no such query parameter" if spans else "the URL has no query"
        return False, 0, why, _unique(names)
    if row.get("kind") == "tls":
        return False, 0, "a TLS failure has no headers or body", []
    if not detail:
        return False, 0, "the flow's details are not stored", []
    side = str(anchor.get("side") or "request")
    if part == "header":
        headers = headers_of(detail, side)
        names = [h[0].lower() for h in headers]
        n = _pick(names.count(anchor["name"]), anchor.get("index"))
        if n:
            return True, n, "", []
        return False, 0, f"no such {side} header", _unique(h[0] for h in headers)
    body = body_of(detail, side)
    problem = body_problem(body)
    if problem:
        return False, 0, f"{side}: {problem}", []
    text = str(body.get("content") or "")[:BODY_SCAN_CAP]
    if "json" in anchor:
        nodes = scan_json(text)
        if not nodes:
            return False, 0, f"the {side} body is not JSON", []
        if masked:
            # Inside a secret-named member: masked to type and length.
            nodes = [nd for nd in nodes if not _under_secret(nd.path)]
        pattern = parse_json_path(anchor["json"])
        found = json_matches(nodes, pattern)
        if found:
            return True, len(found), "", []
        cut = " (the body was cut; only its start was read)" if _cut(body) else ""
        return False, 0, f"no such JSON field{cut}", _json_has(nodes, pattern)
    if "form" in anchor:
        pairs = form_pairs(text)
        names = [k for k, _v in pairs]
        n = names.count(anchor["form"])
        if n:
            return True, n, "", []
        return False, 0, "no such form field", _unique(names)
    needle = str(anchor.get("text") or "").lower()
    if masked:
        # Only the masked body is searched and counted, and one message
        # covers every miss: whether the raw body holds the text is never
        # told (no probing of masked secrets).
        shown = masked_body_text(body, content_type(detail, side, row))
        n = shown.lower().count(needle)
        if not n or needle not in text.lower():
            return False, 0, f"the text is not in the masked {side} body", []
        return True, n, "", []
    n = text.lower().count(needle)
    if not n:
        return False, 0, f"the text is not in the {side} body", []
    return True, n, "", []


def _cut(body: Mapping[str, Any]) -> bool:
    return bool(body.get("truncated")) or len(str(body.get("content") or "")) > (
        BODY_SCAN_CAP
    )


# =============================================================================
# Files: the local copy and resolution
# =============================================================================

#: Characters of a local text / JSON / XML file the resolver reads.
FILE_SCAN_CAP = 4 * 1024 * 1024
#: Anchors bound to the copy they were made on (line numbers and text move
#: between versions; tables, keys and JSON paths re-resolve on any copy).
COPY_BOUND_KEYS = ("lines", "text")
#: Kinds of local file whose text the ``lines`` / ``text`` anchors read.
_TEXT_KINDS = ("text", "json", "xml")


@dataclass(frozen=True)
class LocalCopy:
    """One local copy of a device file (what Files marks resolve against).

    Attributes:
        file: The copy's main file.
        source: ``run`` (a run's kept copy, review rows), ``version`` (a
            kept watchlist version) or ``quicklook``.
        version: The version's folder name (``v003_10-42-07``); for a run
            copy ``before`` / ``after``.
        pulled_at: When it was pulled (ISO time; versions and quick looks).
        label: In plain words (``v3 10:42:07``, ``quick look 10:42:07``,
            ``after the run``).
        scope: The run's scope id (run copies).
    """

    file: Path
    source: str
    version: str | None = None
    pulled_at: str | None = None
    label: str = ""
    scope: str | None = None

    def info(self) -> dict[str, str]:
        """``{source, version | pulled_at, label}``: stored with a mark (its
        ``copy``) and compared by :func:`on_copy`.
        """
        out: dict[str, str] = {"source": self.source}
        if self.version:
            out["version"] = self.version
        if self.pulled_at:
            out["pulled_at"] = self.pulled_at
        if self.scope:
            out["run"] = Path(self.scope).name
        out["label"] = self.label
        return out


def _clock(when: Any) -> str:
    if when is None:
        return ""
    from datetime import datetime

    if when.date() == datetime.now().date():
        return when.strftime("%H:%M:%S")
    return when.strftime("%m-%d %H:%M")


def _version_copy(path: str, dirs: list[Path], index: int) -> LocalCopy | None:
    from sandroid.core import watchlist_store as store

    d = dirs[index]
    file = store.version_file(d, path)
    if not file.is_file():
        return None
    when = store.version_time(d)
    record = store.version_record(d) or {}
    stamp = record.get("pulled_at")
    if not isinstance(stamp, str):
        stamp = when.isoformat(timespec="seconds") if when is not None else None
    return LocalCopy(
        file,
        "version",
        version=d.name,
        pulled_at=stamp,
        label=f"v{index + 1} {_clock(when)}".rstrip(),
    )


def _quicklook_copy(path: str) -> LocalCopy | None:
    from sandroid.core import watchlist_store as store

    file = store.quicklook_file(path)
    if file is None:
        return None
    when = store.quicklook_time(path)
    stamp = (store.quicklook_record(path) or {}).get("pulled_at")
    return LocalCopy(
        file,
        "quicklook",
        pulled_at=stamp if isinstance(stamp, str) else None,
        label=f"quick look {_clock(when)}".rstrip(),
    )


def quicklook_copy(path: str) -> LocalCopy | None:
    """The quick-look copy of *path* (``None``: none was taken)."""
    return _quicklook_copy(path)


def local_copy(
    path: str, scope: str | None = None, version: str | int | None = None
) -> LocalCopy | None:
    """The local copy of a Files row that marks resolve against.

    Args:
        path: The device path (a ``-wal`` / ``-journal`` row stands for its
            database).
        scope: A review row's run scope: the run's *after* copy (its
            *before* copy for a deleted file); nothing else is used.
        version: A kept version (folder name, or its 1-based number) the
            caller shows (the Inspector's selected one).

    Returns:
        The given version, else the newest of the newest kept version and
        the quick-look copy, else ``None`` (nothing local: read the file
        with ``read_device_files`` first).
    """
    from sandroid.core import run_history
    from sandroid.core import watchlist_store as store

    for suffix in ("-wal", "-journal", "-shm"):
        if path.endswith(suffix) and len(path) > len(suffix):
            path = path[: -len(suffix)]
            break
    if scope:
        before, after = run_history.run_copies(scope, path)
        if after is not None:
            return LocalCopy(after, "run", "after", label="after the run", scope=scope)
        if before is not None:
            return LocalCopy(
                before, "run", "before", label="before the run", scope=scope
            )
        return None
    try:
        dirs = store.version_dirs(path)
    except Exception:
        dirs = []
    if version is not None and dirs:
        if isinstance(version, int) and not isinstance(version, bool):
            index = version - 1
        else:
            names = [d.name for d in dirs]
            index = names.index(str(version)) if str(version) in names else -1
        if 0 <= index < len(dirs):
            return _version_copy(path, dirs, index)
    kept = _version_copy(path, dirs, len(dirs) - 1) if dirs else None
    look = _quicklook_copy(path)
    if kept is None or look is None:
        return kept or look
    kept_at = store.version_time(dirs[-1])
    look_at = store.quicklook_time(path)
    if kept_at is not None and look_at is not None and look_at > kept_at:
        return look
    return kept


def same_copy(made: Mapping[str, Any] | None, info: Mapping[str, Any] | None) -> bool:
    """Whether the copy *made* (a mark's ``copy``) is the copy *info*
    (:meth:`LocalCopy.info`): source, version, pull time and run agree
    wherever *made* names them. Nothing recorded on either side: no.
    """
    if not isinstance(made, Mapping) or not made.get("source") or not info:
        return False
    return all(
        made.get(k) == info.get(k)
        for k in ("source", "version", "pulled_at", "run")
        if made.get(k)
    )


def copy_bound(anchor: Mapping[str, Any]) -> bool:
    """Whether a Files anchor holds only on the copy it was made on."""
    return any(k in anchor for k in COPY_BOUND_KEYS)


def on_copy(mark: Mapping[str, Any], info: Mapping[str, Any] | None) -> bool:
    """Whether *mark* applies to the copy *info* (:meth:`LocalCopy.info`).

    Structural marks apply to any copy; ``lines`` / ``text`` marks only to
    the copy they were made on (a mark without a recorded copy applies).
    """
    if not copy_bound(mark.get("anchor") or {}):
        return True
    made = mark.get("copy")
    if not isinstance(made, Mapping) or not info:
        return True
    return all(
        made.get(k) == info.get(k)
        for k in ("source", "version", "pulled_at", "run")
        if made.get(k) or info.get(k)
    )


def _ci(names: Iterable[str], want: str) -> str | None:
    """*want* among *names*: exact first, else ignoring case (SQL names)."""
    names = list(names)
    if want in names:
        return want
    folded = want.casefold()
    return next((n for n in names if str(n).casefold() == folded), None)


def _pk_value(value: Any) -> bool:
    return isinstance(value, str | int | float) and not isinstance(value, bool)


def _secret(name: Any) -> bool:
    """A masked name (:func:`~sandroid.ai.row_classifier.is_masked_name`)."""
    from sandroid.ai import row_classifier as rc

    return rc.is_masked_name(name)


@dataclass(frozen=True)
class FileResolution:
    """What resolving one Files anchor found (:meth:`FileResolver.resolve`).

    Attributes:
        ok: It resolved.
        found: Places it matched (rows, JSON nodes, text occurrences, lines).
        why: Why not, in words (``""`` when ok).
        has: Existing names next to the place (tables, columns, keys,
            JSON members; at most 20).
        anchor: The anchor to store: names in the database's own spelling, a
            row named by its key when the table has one (by rowid while
            masking hides the key's column).
        position: A row's scan position (row and cell anchors).
    """

    ok: bool
    found: int = 0
    why: str = ""
    has: tuple[str, ...] = ()
    anchor: Mapping[str, Any] | None = None
    position: int | None = None

    def as_tuple(self) -> tuple[bool, int, str, list[str]]:
        return self.ok, self.found, self.why, list(self.has)


def _fail(why: str, has: Iterable[str] = ()) -> FileResolution:
    return FileResolution(False, 0, why, tuple(_unique(str(h) for h in has)))


class FileResolver:
    """Resolve Files anchors against one local copy.

    Opens what the anchors need once (a database browser, the text, the
    JSON nodes, the preference keys); :meth:`close` (or ``with``) closes a
    browser it opened itself. A *browser* passed in is used and left open.
    """

    def __init__(self, copy: str | Path, *, masked: bool = False, browser=None):
        self.copy = Path(copy)
        self.masked = masked
        self._browser = browser
        self._own_browser = False
        self._kind: str | None = None
        self._text: str | None = None
        self._nodes: list[JsonNode] | None = None
        self._keys: list[str] | None = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self._own_browser and self._browser is not None:
            self._browser.close()
        self._browser = None
        self._own_browser = False

    @property
    def kind(self) -> str:
        if self._kind is None:
            from sandroid.core import file_inspect as fi

            self._kind = fi.detect_kind(self.copy)
        return self._kind

    def _db(self):
        if self._browser is None:
            from sandroid.core import file_inspect as fi

            self._browser = fi.SqliteBrowser(self.copy)
            self._own_browser = True
        return self._browser

    def text(self) -> str:
        if self._text is None:
            with open(self.copy, encoding="utf-8", errors="replace") as f:
                self._text = f.read(FILE_SCAN_CAP)
        return self._text

    def resolve(self, anchor: Mapping[str, Any]) -> FileResolution:
        """Resolve one canonical Files anchor (never raises)."""
        kind = self.kind
        if kind == "missing":
            return _fail("the local copy is missing")
        try:
            if "table" in anchor:
                return self._table(anchor)
            if "json" in anchor:
                return self._json(anchor)
            if "key" in anchor:
                return self._key(anchor)
            if "lines" in anchor:
                return self._lines(anchor)
            if "text" in anchor:
                return self._find_text(anchor)
        except Exception as exc:
            return _fail(f"the local copy could not be read as {kind}: {exc}")
        return _fail("not a file place")

    # -- SQLite ------------------------------------------------------------------

    def _table(self, anchor: Mapping[str, Any]) -> FileResolution:
        if self.kind != "sqlite":
            return _fail(f"the file is not a database ({self.kind})")
        try:
            db = self._db()
        except Exception as exc:
            return _fail(f"the database could not be opened: {exc}")
        names = [t.name for t in db.tables]
        table = _ci(names, str(anchor["table"]))
        if table is None:
            return _fail("no such table", names)
        out: dict[str, Any] = {"table": table}
        info = db.table(table)
        columns = list(info.columns if info is not None else [])
        if "column" in anchor:
            column = _ci(columns, str(anchor["column"]))
            if column is None:
                return _fail(f"no such column in {table}", columns)
            out["column"] = column
        if "row" not in anchor:
            rows = (info.rows if info is not None else None) or 0
            found = 1 if "column" not in anchor else max(1, rows)
            return FileResolution(True, found, anchor=out)
        identity = db.identity(table)
        if identity is None:
            what = info.kind if info is not None else "table"
            return _fail(
                f"{what} {table} has no row identity; mark the table or a column"
            )
        row = anchor["row"]
        hidden = self.masked and any(_secret(c) for c in identity.columns)
        if "pk" in row and self.masked and any(_secret(c) for c in row["pk"]):
            if identity.rowid:
                return _fail(
                    f"with masking on, name this row of {table} by its rowid "
                    "(its key column is secret-named)",
                    ["rowid"],
                )
            return _fail(
                f"with masking on, a row of {table} cannot be named (its key "
                "column is secret-named); mark the column instead"
            )
        found = db.find_row(table, row)
        if found is None:
            if "rowid" in row and not identity.rowid:
                return _fail(
                    f"{table} has no rowid (WITHOUT ROWID): name the row by key",
                    identity.columns,
                )
            if "pk" in row and sorted(c.casefold() for c in row["pk"]) != sorted(
                c.casefold() for c in identity.columns
            ):
                return _fail(
                    f"the key of {table} is "
                    + (", ".join(identity.columns) or "its rowid"),
                    identity.columns or ["rowid"],
                )
            return _fail(f"no such row in {table}")
        ident, position, _cols, _values = found
        if ident[0] == "rowid":
            out["row"] = {"rowid": ident[1]}
        elif hidden:
            # Masking hides the key's column: the row stays named by its
            # rowid (a key-named row was refused above), never by the key.
            out["row"] = dict(row)
        else:
            pk = dict(ident[1])
            out["row"] = {"pk": pk} if all(map(_pk_value, pk.values())) else dict(row)
        return FileResolution(True, 1, anchor=out, position=position)

    # -- JSON, keys, lines, text -------------------------------------------------

    def _json(self, anchor: Mapping[str, Any]) -> FileResolution:
        if self.kind != "json":
            return _fail(f"the file is not JSON ({self.kind})")
        if self._nodes is None:
            self._nodes = scan_json(self.text())
        if not self._nodes:
            return _fail("the file is not JSON")
        nodes = self._nodes
        if self.masked:
            # Inside a secret-named member: masked to type and length, so
            # nothing in it resolves or is listed (as resolve_network).
            nodes = [nd for nd in nodes if not _under_secret(nd.path)]
        pattern = parse_json_path(anchor["json"])
        matches = json_matches(nodes, pattern)
        if matches:
            return FileResolution(True, len(matches), anchor=dict(anchor))
        return _fail("no such JSON field", _json_has(nodes, pattern))

    def _key(self, anchor: Mapping[str, Any]) -> FileResolution:
        if self.kind not in ("xml", "abx"):
            return _fail(f"the file is not preferences / XML ({self.kind})")
        if self._keys is None:
            from sandroid.core import file_inspect as fi

            root = fi._xml_root_from_file(self.copy, self.kind)
            self._keys = list(fi.flatten_xml(root))
        if anchor["key"] in self._keys:
            return FileResolution(True, 1, anchor=dict(anchor))
        return _fail("no such key", self._keys)

    def _lines(self, anchor: Mapping[str, Any]) -> FileResolution:
        if self.kind not in _TEXT_KINDS:
            return _fail(f"line marks need a text file ({self.kind})")
        total = len(self.text().splitlines())
        first, last = anchor["lines"]
        if last > total:
            return _fail(f"the file has {total} lines")
        return FileResolution(True, last - first + 1, anchor=dict(anchor))

    def _find_text(self, anchor: Mapping[str, Any]) -> FileResolution:
        if self.kind not in _TEXT_KINDS:
            hint = {
                "sqlite": "mark a table, column, row or cell",
                "abx": "mark a key",
            }.get(self.kind, "mark something else")
            return _fail(f"text marks need a text file ({self.kind}): {hint}")
        needle = str(anchor["text"]).lower()
        text = self.text()
        n = text.lower().count(needle)
        if not n:
            return _fail("the text is not in the file")
        if self.masked:
            from sandroid.ai import row_classifier as rc

            # What the model is shown of the file with masking on: the
            # digest's name rule, then the tool-result pass (JSON fields,
            # prefs entries, secrets by value). Found counts the shown
            # text only (the raw count would tell about masked values).
            shown = rc.mask_text(rc.mask_names(text))
            n = shown.lower().count(needle)
            if not n:
                return _fail("with masking on, the text must appear in the masked file")
        return FileResolution(True, n, anchor=dict(anchor))


def resolve_file(
    anchor: Mapping[str, Any],
    copy_path: str | Path,
    masked: bool = False,
    *,
    browser=None,
) -> tuple[bool, int, str, list[str]]:
    """Resolve a canonical Files anchor against one local copy.

    Args:
        anchor: A canonical anchor (:func:`canonical_files_anchor`).
        copy_path: The local copy (:func:`local_copy`).
        masked: ``ai.mask_sensitive`` is on: a ``text`` anchor must occur in
            the masked text; a row is not named by a secret-named key.
        browser: An open :class:`~sandroid.core.file_inspect.SqliteBrowser`
            of *copy_path* to use (else one is opened and closed).

    Returns:
        ``(ok, found, why, has)`` as :func:`resolve_network`. Tables and
        columns match any case; rows by identity (declared key, else
        rowid; views and virtual tables have none); JSON paths on the
        file's JSON; keys on the preference / XML keys (a repeated
        preference's later entries end in ``'``); lines within the file.
    """
    with FileResolver(copy_path, masked=masked, browser=browser) as resolver:
        return resolver.resolve(anchor).as_tuple()


# =============================================================================
# Marks as the lenses draw them
# =============================================================================


@dataclass(frozen=True)
class PlacedMark:
    """One mark of one row, as a lens draws it.

    Attributes:
        anchor: The canonical anchor.
        reason: Why (plain words).
        slot: Colour slot of its highlight set (1..4; 0 = no slot).
        role: Palette role of its colour (``highlight_<slot>``, ``warn``).
        source: Annotation source (``"ai"``, ``"privacy"``).
        group: The source's set id (``h3``).
        label: The set's short label.
        found: Places it matched when it was made.
        copy: The local copy a Files mark was made on (:meth:`LocalCopy.info`;
            ``None``: not recorded, or a Network mark).
        copy_only: The mark is a finding in its ``copy`` (a privacy hit in
            one kept version): it holds there only, whatever its anchor,
            is not listed on another copy, and a ``text`` one counts as
            found there without a search.
    """

    anchor: Mapping[str, Any]
    reason: str = ""
    slot: int = 0
    role: str = "warn"
    source: str = "ai"
    group: str = ""
    label: str = ""
    found: int = 1
    copy: Mapping[str, Any] | None = None
    copy_only: bool = False


__all__ = [
    "BODY_KINDS",
    "COPY_BOUND_KEYS",
    "FILE_SCAN_CAP",
    "HAS_MAX",
    "NETWORK_PARTS",
    "PATH_MAX_CHARS",
    "PATH_MAX_SEGS",
    "SIDES",
    "STAR",
    "TEXT_MAX",
    "TEXT_MIN",
    "FileResolution",
    "FileResolver",
    "JsonNode",
    "LocalCopy",
    "MarkError",
    "PlacedMark",
    "anchor_id",
    "body_of",
    "body_problem",
    "canonical_anchor",
    "canonical_files_anchor",
    "canonical_network_anchor",
    "content_type",
    "copy_bound",
    "flow_url",
    "form_pairs",
    "format_json_path",
    "headers_of",
    "is_files_place",
    "json_matches",
    "json_node_at",
    "local_copy",
    "make_mark",
    "mark_tab",
    "mark_words",
    "marks_heading",
    "on_copy",
    "parse_json_path",
    "path_matches",
    "query_spans",
    "quicklook_copy",
    "resolve_file",
    "resolve_network",
    "same_copy",
    "scan_json",
    "side_words",
    "split_place",
    "valid_stored_mark",
    "where_words",
]
