"""Files lens Inspector: the Versions and Content tabs and the diff renderer.

* **Versions** -- every kept pull of a watched file, newest first
  (``v3 · 10:42:07 · 1.2 MB · auto · moz_places +3 ~1 · moz_meta ~3``).
  The selected version's diff against the version before it (or against a
  marked base) is drawn below the list.
* **Content** -- a first look inside the selected version's local copy:
  SQLite tables (row counts) and the rows of one table, preference keys,
  JSON, text, image facts or a hex dump.

Data comes from :mod:`sandroid.core.file_inspect` (structured diffs and
previews of the local copies; never the device) and
:mod:`sandroid.core.watchlist_store` (``version_dirs`` / ``version_time`` /
``version_diff_doc`` / ``version_record`` / ``version_file`` /
``version_checks``). A version's diff against the one before it is read
from its ``diff.json``; only folders kept before ``diff.json`` existed are
diffed from the copies or parsed from their text ``diff.txt``. Pulls that
found no change (``checks.jsonl``) are one dim line between versions.

Every renderable here adapts to the width it is drawn at: a SQLite row is a
horizontal table when its columns fit, otherwise a "card" (column names
down the left, one or more rows side by side). The Inspector is ~55 columns
wide; the zoom view (``z``) draws the same data with nothing truncated.

Keys (MainScreen bindings that act on ``InspectorContent.keys``): ``{``/``}``
older/newer version (Versions tab) or previous/next table (Content tab) --
they pair with ``[``/``]`` for the tabs; ``*`` makes the selected version the
diff base (press again to clear); a click on a version or table selects it.
None of them is a Files-lens key (``<``/``>``/``B`` are the lens's marks).

Heavy work (SQLite diffs of large files) runs on a thread with a
"computing..." placeholder; results are cached per version pair (kept
versions never change).

Live and recordings: in LIVE the Versions tab lists the live copies only
(auto-pull, manual pull, quick look) plus one line "In N recordings: 10:38"
(a click or ``J`` opens the newest one's run). A recording's own copies
(Before, After, After (replay)) are listed in its run's scope
(:func:`run_versions_sections`): Before, After (yours), After (replay 1...n),
each with what changed from Before and, per replay, the verdict.

Identity profile values: when the privacy scan found seeded values in the
selected version, the Versions tab lists them (where, how encoded, the found
text) and draws the found text on a warn-coloured background
(:class:`MatchHighlight`, over what is already drawn; no file is read for it).
The Content tab draws them as content marks of the privacy scan (a JSON
field, a preference key, the found text; the warn colour, a "Profile values"
legend, ``'`` steps to them); a found text without a mark keeps the
background.

Content marks (:class:`FileMarks`): the places the AI (and the privacy
scan) marked inside the file, drawn on the copy the Content tab shows. An
"AI marks" legend comes first (place, value, reason; marks not found in
this copy; ``lines`` / ``text`` marks made on another copy as "marked on v3
10:42"; a privacy mark only on the version it was found in); the table list
says "N marked", the grid colours marked column headers, rows and cells, and
marked rows past the shown ones are listed above the grid ("Marked rows");
JSON fields, preference keys, line ranges and text are coloured where they
are drawn. Every marked place carries ``meta["ai_mark"]`` (one
``ai_mark_id`` per mark) so the Inspector's ``'`` steps through them.
"""

from __future__ import annotations

import contextlib
import logging
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.console import Group
from rich.segment import Segment
from rich.style import Style
from rich.table import Table
from rich.text import Text
from rich.tree import Tree
from textual.binding import Binding
from textual.containers import ScrollableContainer, Vertical
from textual.widgets import Input, Label, Static

from sandroid.core import device_clock
from sandroid.core import file_inspect as fi
from sandroid.services import content_marks as cm
from sandroid.tui.modals.base import ForensicModal, KeyHintFooter
from sandroid.tui.row_annotations import row_tint
from sandroid.tui.themes import lens_palette
from sandroid.tui.widgets.highlight_bar import mark_name_style, mark_style

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from rich.console import Console, ConsoleOptions, RenderableType, RenderResult
    from textual.app import ComposeResult

logger = logging.getLogger(__name__)


def _c(token: str) -> str:
    """A lens theme token (``"dim"``, ``"ok"`` ...) as a colour, read at
    render time so a theme switch recolours the Inspector.
    """
    return str(getattr(lens_palette(), token))


def _tint(token: str, amount: float = 0.13) -> str:
    """The lens background blended ``amount`` towards a token's colour."""
    return row_tint(token, amount)


def _sel() -> str:
    """The selected list line: the focused cursor background."""
    return f"on {_c('cursor_focus')}"


def _head() -> str:
    """A section header chip (table / title name)."""
    return f"bold {_c('text')} on {_c('band_focus')}"


#: Rows of one table shown in the Inspector (the zoom view shows all kept).
INSPECTOR_ROWS = 6
#: Keys / text lines shown in the Inspector before "z for all".
INSPECTOR_KEYS = 40
INSPECTOR_LINES = 60
#: Files up to this size are diffed / previewed on the UI thread.
INLINE_BYTES = 4 * 1024 * 1024

HINT_VERSIONS = "{ } older/newer · * base · z zoom · click picks"
HINT_TABLES = "{ } previous/next table · z browse the database · click picks"

Section = tuple[str, Any]


# ---------------------------------------------------------------------------
# small text helpers
# ---------------------------------------------------------------------------


def _clip(text: str, limit: int | None) -> str:
    if limit is None or len(text) <= limit:
        return text
    return text[: max(1, limit - 1)] + "…"


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _when(when: datetime | None) -> str:
    if when is None:
        return "—"
    if when.date() == datetime.now().date():
        return when.strftime("%H:%M:%S")
    return when.strftime("%m-%d %H:%M")


def value_text(
    value: Any, column: str = "", style: str = "", full: bool = False
) -> Text:
    """One cell: the raw value plus a dim time hint for epoch-like ints."""
    if value is None:
        return Text("NULL", style=f"italic {_c('dim')}")
    raw = fi.format_value(value)
    text = Text(raw if full else _clip(raw, 400), style=style)
    hint = fi.timestamp_hint(value, column)
    if hint:
        text.append("\n" + hint, style=_c("dim"))
    return text


def _common_affixes(old: str, new: str) -> tuple[int, int]:
    prefix = 0
    limit = min(len(old), len(new))
    while prefix < limit and old[prefix] == new[prefix]:
        prefix += 1
    suffix = 0
    while suffix < limit - prefix and old[-1 - suffix] == new[-1 - suffix]:
        suffix += 1
    return prefix, suffix


def _marked(
    value: str, prefix: int, suffix: int, budget: int | None, style: str
) -> Text:
    """``value`` with its changed middle emphasised, clipped around it."""
    mid_end = len(value) - suffix
    start = 0
    if budget is not None and len(value) > budget:
        start = max(0, min(prefix - 8, len(value) - budget + 1))
    out = Text(style=style)
    if start:
        out.append("…", style=_c("dim"))
    out.append(value[start:prefix])
    out.append(value[prefix:mid_end], style=f"bold underline {style}")
    out.append(value[mid_end:])
    if budget is not None and out.cell_len > budget:
        out.truncate(budget, overflow="ellipsis")
    return out


def change_text(old: Any, new: Any, column: str = "", budget: int | None = 40) -> Text:
    """``old → new`` (one line when short, else ``- old`` / ``+ new``) with
    the changed part of long strings emphasised and time hints for epochs.
    """
    o, n = fi.format_value(old), fi.format_value(new)
    old_style = _c("bad") if old is not None else f"italic {_c('dim')}"
    new_style = _c("ok") if new is not None else f"italic {_c('dim')}"
    out = Text()
    if budget is None or len(o) + len(n) + 3 <= budget:
        out.append(o, style=old_style)
        out.append(" → ", style=_c("dim"))
        out.append(n, style=f"bold {new_style}")
    else:
        prefix, suffix = _common_affixes(o, n)
        width = None if budget is None else max(8, budget - 2)
        out.append("− ", style=_c("bad"))
        out.append_text(_marked(o, prefix, suffix, width, old_style))
        out.append("\n+ ", style=_c("ok"))
        out.append_text(_marked(n, prefix, suffix, width, new_style))
    h_old, h_new = fi.timestamp_hint(old, column), fi.timestamp_hint(new, column)
    if h_old or h_new:
        out.append(f"\n{h_old or '—'} → {h_new or '—'}", style=_c("dim"))
    return out


def _counts_text(table: fi.TableDiff, width: int) -> Text:
    words = width >= 52
    out = Text()
    for n, sym, word, style in (
        (table.inserted, "+", "inserted", _c("ok")),
        (table.updated, "~", "updated", _c("warn")),
        (table.deleted, "−", "deleted", _c("bad")),
    ):
        if n:
            out.append(f"{sym}{n}" + (f" {word}" if words else ""), style=style)
            out.append("  ")
    out.rstrip()
    return out


# ---------------------------------------------------------------------------
# structured diff renderer
# ---------------------------------------------------------------------------


class DiffRenderable:
    """A :class:`~sandroid.core.file_inspect.StructuredDiff`, laid out for the
    width it is drawn at. ``full`` (zoom): every kept row, nothing clipped.
    """

    def __init__(self, diff: fi.StructuredDiff, full: bool = False) -> None:
        self.diff = diff
        self.full = full

    def __rich_console__(
        self, console: Console, options: ConsoleOptions
    ) -> RenderResult:
        width = max(30, options.max_width)
        yield from render_diff_parts(self.diff, width, self.full)


def render_diff_parts(diff: fi.StructuredDiff, width: int, full: bool) -> list:
    parts: list = []
    if diff.error:
        parts.append(Text(diff.error, style=_c("bad")))
        return parts
    if diff.empty:
        parts.append(Text("No change.", style=_c("dim")))
        return parts
    if diff.kind == "sqlite":
        for i, table in enumerate(diff.tables):
            if i:
                parts.append(Text(""))
            parts.extend(_sqlite_table_parts(table, width, full))
        if diff.source == "text" and not full:
            parts.append(Text(""))
            parts.append(
                Text("Column names: the stored text diff has none.", style=_c("dim"))
            )
    elif diff.keys:
        parts.extend(_key_parts(diff, width, full))
    elif diff.hunks:
        parts.extend(_hunk_parts(diff, width, full))
    elif diff.binary is not None:
        parts.extend(_binary_parts(diff.binary, width))
    return parts


def _sqlite_table_parts(table: fi.TableDiff, width: int, full: bool) -> list:
    head = Text()
    head.append(f" {table.name} ", style=_head())
    head.append("  ")
    head.append_text(_counts_text(table, width - len(table.name) - 4))
    parts: list = [head]
    if table.note:
        parts.append(Text(table.note, style=f"italic {_c('muted')}"))
    rows = table.rows if full else table.rows[:INSPECTOR_ROWS]
    shown = 0
    for op in ("insert", "update", "delete"):
        batch = [r for r in rows if r.op == op]
        if not batch:
            continue
        if op == "update":
            parts.append(_updates_grid(batch, width, full))
        else:
            parts.extend(_record_parts(table, batch, op, width, full))
        shown += len(batch)
    hidden = table.total - shown
    if hidden > 0:
        more = f"… {hidden} more row{'s' if hidden != 1 else ''}"
        if not full:
            more += " — z shows " + (
                "all" if not table.truncated else f"{len(table.rows)}"
            )
        parts.append(Text(more, style=_c("dim")))
    return parts


def _row_label(row: fi.RowChange, index: int) -> str:
    if row.key:
        if len(row.key) == 1:
            col, value = row.key[0]
            v = fi.format_value(value)
            return f"{col} {v}" if col in ("rowid", "id", "_id") else f"{col}={v}"
        return row.key_text
    return f"row {index + 1}"


def _record_parts(
    table: fi.TableDiff, rows: list[fi.RowChange], op: str, width: int, full: bool
) -> list:
    mark, style, soft = (
        ("+", _c("ok"), _c("ok")) if op == "insert" else ("−", _c("bad"), _c("bad"))
    )
    cols = list(table.columns) or sorted({c for r in rows for c in r.values})
    if len(cols) * 11 + 2 <= width:
        return [_horizontal_rows(cols, rows, mark, style, soft, full)]
    word = "+ inserted" if op == "insert" else "− deleted"
    name_w = min(18, max([len(c) for c in cols] + [len(word)]))
    per = 1 if width < 52 else max(1, min(len(rows), (width - name_w - 2) // 20))
    # A single-column key is in the card's header; not repeated below it.
    key_cols = {r.key[0][0] for r in rows if len(r.key) == 1}
    parts: list = []
    for start in range(0, len(rows), per):
        chunk = rows[start : start + per]
        grid = Table.grid(padding=(0, 1), expand=True)
        grid.add_column(
            width=name_w, no_wrap=True, overflow="ellipsis", style=_c("muted")
        )
        for _ in chunk:
            grid.add_column(
                ratio=1, no_wrap=not full, overflow="fold" if full else "ellipsis"
            )
        grid.add_row(
            Text(word, style=f"bold {style}"),
            *[
                Text(_row_label(r, start + i), style=f"bold {style}")
                for i, r in enumerate(chunk)
            ],
        )
        nulls = []
        for col in cols:
            if col in key_cols:
                continue
            values = [r.values.get(col) for r in chunk]
            if all(v is None for v in values):
                nulls.append(col)
                continue
            grid.add_row(col, *[value_text(v, col, soft, full) for v in values])
        parts.append(grid)
        if nulls:
            parts.append(
                Text(
                    _clip("NULL: " + ", ".join(nulls), None if full else width),
                    style=_c("dim"),
                )
            )
    return parts


def _horizontal_rows(cols, rows, mark, style, soft, full) -> Table:
    table = Table(
        box=None,
        padding=(0, 1),
        show_edge=False,
        header_style=f"bold {_c('muted')}",
        expand=False,
        pad_edge=False,
    )
    table.add_column("", style=f"bold {style}", no_wrap=True, width=1)
    for col in cols:
        table.add_column(
            col,
            no_wrap=not full,
            overflow="fold" if full else "ellipsis",
            max_width=None if full else 40,
            min_width=min(8, len(col)),
        )
    for row in rows:
        table.add_row(
            mark, *[value_text(row.values.get(c), c, soft, full) for c in cols]
        )
    return table


def _updates_grid(rows: list[fi.RowChange], width: int, full: bool) -> Table:
    key_w = max((len(_row_label(r, i)) for i, r in enumerate(rows)), default=4) + 2
    col_w = max((len(c) for r in rows for c, _o, _n in r.changes), default=5)
    need = max(
        (
            len(fi.format_value(o)) + len(fi.format_value(n)) + 3
            for r in rows
            for _c, o, n in r.changes
        ),
        default=10,
    )
    if not full:
        # The change gets what it needs (up to 24 cells); key / column
        # names shrink first, but not below 12 / 10.
        room = width - 2 - min(need, 24)
        while key_w + col_w > room and (key_w > 12 or col_w > 10):
            if key_w > 12 and key_w >= col_w:
                key_w -= 1
            elif col_w > 10:
                col_w -= 1
            else:
                key_w -= 1
    budget = None if full else max(16, width - key_w - col_w - 2)
    grid = Table.grid(padding=(0, 1), expand=True)
    grid.add_column(width=key_w, no_wrap=True, overflow="ellipsis")
    grid.add_column(width=col_w, no_wrap=True, overflow="ellipsis", style=_c("text"))
    grid.add_column(ratio=1, no_wrap=not full, overflow="fold" if full else "ellipsis")
    for i, row in enumerate(rows):
        label = Text("~ ", style=f"bold {_c('warn')}")
        label.append(_row_label(row, i), style=_c("muted"))
        if not row.changes:
            grid.add_row(label, "", Text("changed (values unknown)", style=_c("dim")))
        for j, (col, old, new) in enumerate(row.changes):
            grid.add_row(
                label if j == 0 else "", col, change_text(old, new, col, budget)
            )
    return grid


def _key_parts(diff: fi.StructuredDiff, width: int, full: bool) -> list:
    keys = diff.keys if full else diff.keys[:INSPECTOR_KEYS]
    added, changed, removed = diff.counts()
    head = Text()
    title = {"json": "JSON keys", "abx": "ABX keys", "xml": "keys"}.get(
        diff.kind, "keys"
    )
    head.append(f" {title} ", style=_head())
    head.append("  ")
    for n, label, style in (
        (changed, "~", _c("warn")),
        (added, "+", _c("ok")),
        (removed, "−", _c("bad")),
    ):
        if n:
            word = {"~": "changed", "+": "added", "−": "removed"}[label]
            head.append(f"{label}{n} {word}", style=style)
            head.append("  ")
    head.rstrip()
    show_type = width >= 46 and any(k.type for k in keys)
    key_w = min(28 if not full else 60, max((len(k.key) for k in keys), default=4))
    type_w = min(8, max((len(k.type) for k in keys), default=0)) if show_type else 0
    budget = None if full else max(14, width - key_w - type_w - 6)
    grid = Table.grid(padding=(0, 1), expand=True)
    grid.add_column(width=1, no_wrap=True)
    grid.add_column(
        width=key_w, no_wrap=not full, overflow="fold" if full else "ellipsis"
    )
    if show_type:
        grid.add_column(
            width=type_w, no_wrap=True, overflow="ellipsis", style=_c("dim")
        )
    grid.add_column(ratio=1, no_wrap=not full, overflow="fold" if full else "ellipsis")
    for change in keys:
        mark, style = {
            "changed": ("~", _c("warn")),
            "added": ("+", _c("ok")),
            "removed": ("−", _c("bad")),
        }[change.op]
        key = Text(
            change.key, style=f"bold {style}" if change.op == "changed" else style
        )
        if change.op == "changed":
            value: Text = change_text(change.old, change.new, change.key, budget)
        elif change.op == "added":
            value = value_text(change.new, change.key, _c("ok"), full)
        else:
            value = value_text(change.old, change.key, _c("bad"), full)
        cells = [Text(mark, style=f"bold {style}"), key]
        if show_type:
            cells.append(Text(change.type))
        cells.append(value)
        grid.add_row(*cells)
    parts: list = [head, grid]
    if len(keys) < len(diff.keys):
        parts.append(
            Text(f"… {len(diff.keys) - len(keys)} more — z shows all", style=_c("dim"))
        )
    return parts


def _hunk_parts(diff: fi.StructuredDiff, width: int, full: bool) -> list:
    numbers = [
        n for h in diff.hunks for ln in h.lines for n in (ln.old_no, ln.new_no) if n
    ]
    num_w = max(2, len(str(max(numbers, default=1))))
    added, _changed, removed = diff.counts()
    head = Text()
    head.append(" lines ", style=_head())
    head.append("  ")
    if added:
        head.append(f"+{added} added  ", style=_c("ok"))
    if removed:
        head.append(f"−{removed} removed", style=_c("bad"))
    head.rstrip()
    parts: list = [head]
    budget = INSPECTOR_LINES
    for hunk in diff.hunks:
        if not full and budget <= 0:
            break
        old_n = sum(1 for ln in hunk.lines if ln.tag != "+")
        new_n = sum(1 for ln in hunk.lines if ln.tag != "-")
        parts.append(
            Text(
                f"@@ −{hunk.old_start},{old_n} +{hunk.new_start},{new_n} @@",
                style=f"{_c('title')}",
            )
        )
        grid = Table.grid(padding=(0, 1), expand=True)
        grid.add_column(width=num_w, justify="right", style=_c("dim"), no_wrap=True)
        grid.add_column(width=num_w, justify="right", style=_c("dim"), no_wrap=True)
        grid.add_column(
            ratio=1, no_wrap=not full, overflow="fold" if full else "ellipsis"
        )
        lines = hunk.lines if full else hunk.lines[: max(0, budget)]
        budget -= len(lines)
        for ln in lines:
            style = {
                "+": f"{_c('ok')} on {_tint('ok')}",
                "-": f"{_c('bad')} on {_tint('bad')}",
            }.get(ln.tag, _c("muted"))
            mark = {"+": "+", "-": "−"}.get(ln.tag, " ")
            grid.add_row(
                str(ln.old_no or ""),
                str(ln.new_no or ""),
                Text(f"{mark} {ln.text.expandtabs(4)}", style=style),
            )
        parts.append(grid)
    total = sum(len(h.lines) for h in diff.hunks)
    if not full and total > INSPECTOR_LINES:
        parts.append(Text(f"… {total} diff lines — z shows all", style=_c("dim")))
    return parts


def _hex_line(
    data: bytes, other: bytes, start: int, per: int, style: str, ascii_: bool
) -> Text:
    out = Text()
    for i in range(per):
        if i < len(data):
            differs = i >= len(other) or data[i] != other[i]
            out.append(
                f"{data[i]:02x}", style=f"bold {style}" if differs else _c("muted")
            )
        else:
            out.append("  ")
        out.append(" ")
    if ascii_:
        out.append(" ")
        for i, b in enumerate(data[:per]):
            ch = chr(b) if 32 <= b < 127 else "·"
            differs = i >= len(other) or b != other[i]
            out.append(ch, style=f"bold {style}" if differs else _c("dim"))
    return out


def _binary_parts(change: fi.BinaryChange, width: int) -> list:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style=_c("dim"), no_wrap=True)
    grid.add_column()
    grid.add_row(
        "size",
        change_text(fi.format_size(change.old_size), fi.format_size(change.new_size)),
    )
    grid.add_row(
        "sha256",
        Text.assemble(
            (change.old_sha256[:12] + "…", _c("bad")),
            (" → ", _c("dim")),
            (change.new_sha256[:12] + "…", _c("ok")),
        ),
    )
    if change.offset is not None:
        grid.add_row(
            "first diff",
            Text(f"at byte {change.offset} (0x{change.offset:x})", style=_c("warn")),
        )
    parts: list = [Text(" binary ", style=_head()), grid]
    if change.offset is None:
        return parts
    per = 16 if width >= 58 else 8
    ascii_ = width >= 76
    hexes = Table.grid(padding=(0, 1))
    hexes.add_column(style=_c("dim"), no_wrap=True)
    hexes.add_column(no_wrap=True)
    hexes.add_column(no_wrap=True)
    end = max(len(change.old_bytes), len(change.new_bytes))
    for off in range(0, end, per):
        old = change.old_bytes[off : off + per]
        new = change.new_bytes[off : off + per]
        addr = f"{change.window_start + off:06x}"
        if old:
            hexes.add_row(
                addr,
                Text("−", style=_c("bad")),
                _hex_line(old, new, off, per, _c("bad"), ascii_),
            )
        if new:
            hexes.add_row(
                "" if old else addr,
                Text("+", style=_c("ok")),
                _hex_line(new, old, off, per, _c("ok"), ascii_),
            )
    parts.append(hexes)
    return parts


# ---------------------------------------------------------------------------
# content (preview) renderer
# ---------------------------------------------------------------------------


class PreviewRenderable:
    """A :class:`~sandroid.core.file_inspect.Preview`; ``full`` = zoom.

    ``marks`` (:class:`FileMarks`) colours the marked places; its ``text``
    marks are drawn over the rendered lines (:class:`MatchHighlight`).
    """

    def __init__(
        self,
        preview: fi.Preview,
        full: bool = False,
        marks: FileMarks | None = None,
    ) -> None:
        self.preview = preview
        self.full = full
        self.marks = marks

    def __rich_console__(
        self, console: Console, options: ConsoleOptions
    ) -> RenderResult:
        parts = render_preview_body(
            self.preview, max(30, options.max_width), self.full, self.marks
        )
        texts = self.marks.text_marks() if self.marks else []
        if not texts:
            yield from parts
            return
        body: Any = Group(*parts)
        for needle, style in texts:
            body = MatchHighlight(body, [needle], style=style)
        yield body


class TableList(Table):
    """The SQLite table list of the Content tab (a click picks a table)."""


def table_list(
    preview: fi.Preview, width: int = 60, marks: FileMarks | None = None
) -> TableList:
    """One line per SQLite table / view; the shown one highlighted.

    A table with AI marks says "N marked" in its first mark's colour; a
    table-only mark colours the name, and on a table not shown "N marked"
    is where ``'`` stops for its marks.
    """
    grid = TableList.grid(padding=(0, 1), expand=True)
    grid.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
    grid.add_column(no_wrap=True, justify="right")
    by_table = marks.tables() if marks else {}
    for t in preview.tables:
        selected = t.name == preview.table
        rows = (
            "virtual"
            if t.kind == "virtual"
            else (
                "?" if t.rows is None else f"{t.rows:,} row{'s' if t.rows != 1 else ''}"
            )
        )
        if t.kind == "view":
            rows = "view · " + rows
        name_style = f"bold {_c('title')}" if selected else _c("text")
        name = Text(t.name, style=name_style)
        detail = Text(
            f"{rows} · {len(t.columns)} cols",
            style=_c("muted") if selected else _c("dim"),
        )
        mine = by_table.get(t.name.casefold(), [])
        if mine:
            first, first_style = mine[0]
            whole = next((st for m, st in mine if set(m.anchor) == {"table"}), None)
            if whole is not None:
                name.stylize(whole)
            words = Style.parse(mark_name_style(first.slot))
            if not selected:
                # The table is not drawn: '"N marked"' stands for its marks.
                words += first_style
            detail.append(" · ", style=_c("dim"))
            detail.append(f"{len(mine)} marked", style=words)
        grid.add_row(name, detail, style=_sel() if selected else "")
    return grid


def _cell_text(value: Any, column: str, full: bool) -> Text:
    if value is None:
        return Text("NULL", style=f"italic {_c('dim')}")
    text = Text(fi.format_value(value))
    hint = fi.timestamp_hint(value, column)
    if hint and full:
        text.append(f" ({hint})", style=_c("dim"))
    return text


#: Width a column of the Content tab's rows starts at, at most (it grows
#: into spare width up to :data:`_CELL_MAX_W`).
_CELL_BASE_W = 22
#: Widest a column of the Content tab's rows gets.
_CELL_MAX_W = 60
#: Narrowest a kept column is squeezed to when the kept ones do not fit.
_CELL_MIN_W = 4


def _marked_column_indexes(columns: list[str], marks: RowMarks) -> list[int]:
    """Indexes of the columns a column mark or a cell mark names."""
    names = set(marks.columns) | {col for _n, col in marks.cells}
    return [i for i, col in enumerate(columns) if str(col).casefold() in names]


def _fit_columns(
    columns: list[str],
    rows: list[tuple],
    width: int,
    marks: RowMarks,
    labels: list[str] | None,
) -> dict[int, int]:
    """Columns that fit ``width`` (index -> width), in column order.

    The first (identity) column and every marked column are always kept;
    unmarked columns follow in order while they fit, and the first one that
    does not fit ends them. Spare width then grows the kept columns towards
    their longest value (shared evenly, up to :data:`_CELL_MAX_W`); when the
    kept columns do not fit, the widest ones shrink instead.
    """
    base: list[int] = []
    natural: list[int] = []
    for i, col in enumerate(columns):
        sample = [len(fi.format_value(r[i])) for r in rows[:50] if i < len(r)]
        longest = max(sample, default=4)
        base.append(max(min(len(col), 14), min(longest, _CELL_BASE_W)))
        natural.append(max(base[-1], min(max(len(col), longest), _CELL_MAX_W)))
    budget = width - 2
    if labels:
        budget -= max(len(label) for label in labels) + 1
    keep = {0} if columns else set()
    keep.update(_marked_column_indexes(columns, marks))
    cost = sum(base[i] + 1 for i in keep)
    for i in range(len(columns)):
        if i in keep:
            continue
        if cost + base[i] + 1 > budget:
            break
        keep.add(i)
        cost += base[i] + 1
    alloc = {i: base[i] for i in sorted(keep)}
    if cost > budget:
        while cost > budget:
            widest = max(alloc, key=lambda i: alloc[i])
            if alloc[widest] <= _CELL_MIN_W:
                break
            alloc[widest] -= 1
            cost -= 1
        return alloc
    spare = budget - cost
    while spare > 0:
        wants = [i for i in alloc if alloc[i] < natural[i]]
        if not wants:
            break
        share = max(1, spare // len(wants))
        for i in wants:
            add = min(share, natural[i] - alloc[i], spare)
            alloc[i] += add
            spare -= add
            if spare <= 0:
                break
    return alloc


def _rows_table(
    columns: list[str],
    rows: list[tuple],
    width: int,
    full: bool,
    marks: RowMarks | None = None,
    labels: list[str] | None = None,
) -> tuple[Table, int]:
    """Rows of a table as a horizontal table; columns that do not fit the
    width are left out (returned count) unless ``full``.

    The first column and every marked column (column marks, and the
    columns of cell marks) are always shown; unmarked columns are left out
    first (:func:`_fit_columns`). Spare width widens the shown columns.

    ``marks`` colours marked column headers, rows (by index into ``rows``)
    and cells; ``labels`` adds a first column naming each row
    (``row 1,234 of 5,000``).
    """
    marks = marks or RowMarks()
    if full:
        fit = dict.fromkeys(range(len(columns)), _CELL_MAX_W)
    else:
        fit = _fit_columns(columns, rows, width, marks, labels)
    shown = list(fit)

    table = Table(
        box=None,
        padding=(0, 1),
        show_edge=False,
        header_style=f"bold {_c('muted')}",
        row_styles=["", f"on {_c('stripe')}"],
        pad_edge=False,
        expand=False,
    )
    if labels:
        table.add_column("", no_wrap=True)
    for i in shown:
        header = Text(columns[i])
        style = marks.columns.get(str(columns[i]).casefold())
        if style is not None:
            header.stylize(style)
        table.add_column(
            header,
            no_wrap=True,
            overflow="ellipsis",
            max_width=fit[i],
        )
    for n, row in enumerate(rows):
        cells = []
        if labels:
            label = labels[n] if n < len(labels) else ""
            row_style = marks.rows.get(n)
            cells.append(
                Text(label, style=Style.parse(_c("muted")) + row_style)
                if row_style is not None
                else Text(label, style=_c("muted"))
            )
        for i in shown:
            value = row[i] if i < len(row) else None
            text = _cell_text(value, columns[i], full)
            style = marks.cells.get((n, str(columns[i]).casefold()))
            if style is None:
                style = marks.rows.get(n)
            if style is not None:
                text.stylize(style)
            cells.append(text)
        table.add_row(*cells)
    return table, len(columns) - len(shown)


def _json_tree(
    data: Any,
    label: str = "$",
    budget: list[int] | None = None,
    marks: list[tuple[tuple, Style]] | None = None,
) -> Tree:
    """A JSON value as a tree; ``marks`` (parsed path, style) colour the
    nodes their path names (a member's name and value, a container's line).
    """
    budget = budget if budget is not None else [400]
    marks = marks or []

    def marked(path: tuple) -> Style | None:
        return next((st for pat, st in marks if cm.path_matches(pat, path)), None)

    root = Text(label, style=_c("title"))
    if (style := marked(())) is not None:
        root.stylize(style)
    tree = Tree(root, guide_style=_c("dim"))

    def add(node: Tree, value: Any, path: tuple) -> None:
        items = value.items() if isinstance(value, dict) else enumerate(value)
        for key, child in items:
            if budget[0] <= 0:
                node.add(Text("…", style=_c("dim")))
                return
            budget[0] -= 1
            name = f"{key}" if isinstance(value, dict) else f"[{key}]"
            here = (*path, key)
            style = marked(here) if marks else None
            if isinstance(child, (dict, list)) and child:
                kind = (
                    f"{{{len(child)}}}"
                    if isinstance(child, dict)
                    else f"[{len(child)}]"
                )
                line = Text.assemble((name, _c("text")), (f" {kind}", _c("dim")))
                if style is not None:
                    line.stylize(style)
                add(node.add(line), child, here)
            else:
                leaf = Text.assemble((name, _c("text")), (": ", _c("dim")))
                leaf.append_text(
                    value_text(
                        child, str(key), _c("ok") if isinstance(child, str) else ""
                    )
                )
                if style is not None:
                    leaf.stylize(style)
                node.add(leaf)

    if isinstance(data, (dict, list)):
        add(tree, data, ())
    else:
        tree.add(value_text(data))
    return tree


def _hex_dump(head: bytes, width: int) -> Table:
    per = 16 if width >= 58 else 8
    ascii_ = width >= 76 or per == 8
    grid = Table.grid(padding=(0, 1))
    grid.add_column(style=_c("dim"), no_wrap=True)
    grid.add_column(no_wrap=True, style=_c("muted"))
    if ascii_:
        grid.add_column(no_wrap=True, style=_c("dim"))
    for off in range(0, len(head), per):
        chunk = head[off : off + per]
        cells = [f"{off:06x}", " ".join(f"{b:02x}" for b in chunk)]
        if ascii_:
            cells.append("".join(chr(b) if 32 <= b < 127 else "·" for b in chunk))
        grid.add_row(*cells)
    return grid


#: Rows of the shown table drawn in the Inspector (the zoom view: all read).
SHOWN_ROWS = 60


def render_preview_body(
    preview: fi.Preview, width: int, full: bool, marks: FileMarks | None = None
) -> list:
    """The content below the facts line (the SQLite table list is separate)."""
    parts: list = []
    if preview.error:
        parts.append(Text(preview.error, style=_c("bad")))
    kind = preview.kind
    if kind == "sqlite":
        if preview.table is None:
            parts.append(Text("No tables.", style=_c("dim")))
            return parts
        rows = preview.rows if full else preview.rows[:SHOWN_ROWS]
        row_marks = marks.row_marks(preview, len(rows)) if marks else None
        table, hidden = _rows_table(preview.columns, rows, width, full, row_marks)
        parts.append(table)
        notes = []
        if hidden:
            notes.append(f"+{hidden} more columns")
        total = next((t.rows for t in preview.tables if t.name == preview.table), None)
        if len(rows) < (total or 0):
            notes.append(f"{len(rows)} of {total:,} rows")
        if notes and not full:
            parts.append(Text(" · ".join(notes) + " — z shows them", style=_c("dim")))
        elif notes:
            parts.append(Text(" · ".join(notes), style=_c("dim")))
        return parts
    if kind in ("xml", "abx"):
        keys = preview.keys if full else preview.keys[: INSPECTOR_KEYS * 2]
        key_w = min(
            30 if not full else 70, max((len(k) for k, _t, _v in keys), default=4)
        )
        grid = Table.grid(padding=(0, 1), expand=True)
        grid.add_column(
            width=key_w,
            no_wrap=not full,
            overflow="fold" if full else "ellipsis",
            style=_c("text"),
        )
        grid.add_column(
            width=min(8, max((len(t) for _k, t, _v in keys), default=0)),
            style=_c("dim"),
            no_wrap=True,
        )
        grid.add_column(
            ratio=1, no_wrap=not full, overflow="fold" if full else "ellipsis"
        )
        key_marks = marks.key_marks() if marks else {}
        for key, typ, value in keys:
            name = Text(key, style=_c("text"))
            shown = value_text(value, key, _c("ok") if typ == "string" else "", full)
            style = key_marks.get(key)
            if style is not None:
                name.stylize(style)
                shown.stylize(style)
            grid.add_row(name, typ, shown)
        parts.append(grid)
        if len(keys) < len(preview.keys):
            parts.append(
                Text(f"… {len(preview.keys)} keys — z shows all", style=_c("dim"))
            )
        return parts
    if kind == "json":
        parts.append(
            _json_tree(
                preview.data,
                "$",
                [10_000 if full else 150],
                marks.json_marks() if marks else None,
            )
        )
        return parts
    if kind == "text":
        lines = preview.lines if full else preview.lines[:120]
        grid = Table.grid(padding=(0, 1), expand=True)
        num_w = len(str(max(1, len(lines))))
        grid.add_column(width=num_w, justify="right", style=_c("dim"), no_wrap=True)
        grid.add_column(
            ratio=1, no_wrap=not full, overflow="fold" if full else "ellipsis"
        )
        spans = marks.line_marks() if marks else []
        for i, line in enumerate(lines, 1):
            num, shown = Text(str(i)), Text(line.expandtabs(4), style=_c("text"))
            style = next((st for a, b, st in spans if a <= i <= b), None)
            if style is not None:
                num.stylize(style)
                shown.stylize(style)
            grid.add_row(num, shown)
        parts.append(grid)
        if preview.total_lines > len(lines):
            more = f"{len(lines)} of {preview.total_lines} lines"
            parts.append(
                Text(
                    more + ("" if full else " — z shows the first 400"), style=_c("dim")
                )
            )
        return parts
    if kind == "image":
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style=_c("dim"))
        grid.add_column()
        info = preview.image
        grid.add_row("format", info.get("format", preview.type_guess))
        if "width" in info:
            grid.add_row("pixels", f"{info['width']} × {info.get('height', '?')}")
        if "bit_depth" in info:
            grid.add_row("bit depth", str(info["bit_depth"]))
        parts.append(grid)
        parts.append(Text("First bytes", style=f"bold {_c('muted')}"))
        parts.append(_hex_dump(preview.head[:64], width))
        return parts
    parts.append(Text(f"First {len(preview.head)} bytes", style=f"bold {_c('muted')}"))
    parts.append(_hex_dump(preview.head, width))
    return parts


# ---------------------------------------------------------------------------
# AI content marks
# ---------------------------------------------------------------------------

#: Lines of the marks legend before "and N more".
LEGEND_LINES = 12
#: Characters of a marked value in the legend.
LEGEND_VALUE = 120
#: Marked rows past the shown ones listed in "Marked rows".
MARKED_ROWS = 20


@dataclass
class RowMarks:
    """Marked places of a list of rows (:func:`_rows_table`): column
    headers (by folded name), whole rows and cells (by row index).
    """

    columns: dict[str, Style] = field(default_factory=dict)
    rows: dict[int, Style] = field(default_factory=dict)
    cells: dict[tuple[int, str], Style] = field(default_factory=dict)


@dataclass(frozen=True)
class MarkFound:
    """One mark resolved on the shown copy (:meth:`FileMarks.status`).

    Attributes:
        found: Places it matched (0: not found in this copy).
        value: The marked value in words (``None``: nothing to quote).
        position: A row's scan position (row and cell marks).
        total: Rows of the mark's table (table marks).
    """

    found: int = 0
    value: str | None = None
    position: int | None = None
    total: int | None = None


class FileMarks:
    """The content marks of one Files row, against the copy the Content tab
    shows (``copy``, :class:`~sandroid.services.content_marks.LocalCopy`).

    ``lines`` / ``text`` marks made on another copy are not drawn; the
    legend names the copy they were made on. A ``copy_only`` mark (a
    privacy hit, a finding in one kept version) is drawn on its version
    only and not listed elsewhere. Every drawn mark gets its own
    ``ai_mark_id`` (:func:`~sandroid.tui.widgets.highlight_bar.mark_style`).
    """

    def __init__(self, placed: Iterable[Any], copy: cm.LocalCopy | None = None):
        self.copy = copy
        info = copy.info() if copy is not None else None
        here: list[Any] = []
        self.elsewhere: list[Any] = []
        for m in placed or ():
            made = getattr(m, "copy", None)
            if getattr(m, "copy_only", False):
                if cm.same_copy(made, info):
                    here.append(m)
                continue
            mark = {"anchor": m.anchor or {}, "copy": made}
            (here if cm.on_copy(mark, info) else self.elsewhere).append(m)
        self.items: list[tuple[Any, Style]] = [
            (m, mark_style(m.slot, i)) for i, m in enumerate(here)
        ]

    def __bool__(self) -> bool:
        return bool(self.items or self.elsewhere)

    @property
    def slot(self) -> int:
        """The colour slot of the first mark (the tab strip's colour)."""
        first = self.items[0][0] if self.items else self.elsewhere[0]
        return int(first.slot)

    def heading(self) -> str:
        """The legend's heading (``AI marks``, ``Profile values``)."""
        marks = [m for m, _st in self.items] + self.elsewhere
        return cm.marks_heading(getattr(m, "source", "ai") for m in marks)

    def privacy_groups(self) -> set[str]:
        """The privacy scan's groups (marker ids) drawn on this copy: their
        found text needs no background of its own.
        """
        return {
            str(m.group)
            for m, _st in self.items
            if getattr(m, "source", "") == "privacy"
        }

    # -- SQLite ------------------------------------------------------------------

    def tables(self) -> dict[str, list[tuple[Any, Style]]]:
        """Folded table name -> its marks, in mark order."""
        out: dict[str, list[tuple[Any, Style]]] = {}
        for m, st in self.items:
            if "table" in m.anchor:
                out.setdefault(str(m.anchor["table"]).casefold(), []).append((m, st))
        return out

    def first_table(self) -> str | None:
        """The table of the first table mark (the Content tab's default)."""
        return next(
            (str(m.anchor["table"]) for m, _st in self.items if "table" in m.anchor),
            None,
        )

    def _of_table(self, table: str | None) -> list[tuple[Any, Style]]:
        if table is None:
            return []
        return self.tables().get(table.casefold(), [])

    def want_rows(self, table: str | None) -> list[Any]:
        """The marked rows of ``table`` (``preview_file(want_rows=)``)."""
        return [
            m.anchor["row"] for m, _st in self._of_table(table) if "row" in m.anchor
        ]

    def table_marks(self) -> list[Any]:
        """The marks inside the database (the database browser's)."""
        return [m for m, _st in self.items if "table" in m.anchor]

    def _row_places(self, table: str | None) -> dict[tuple, list]:
        """Row identity -> ``(folded column or None, style)`` of its marks."""
        out: dict[tuple, list] = {}
        for m, st in self._of_table(table):
            ident = fi.row_ident(m.anchor.get("row"))
            if ident is None:
                continue
            col = m.anchor.get("column")
            out.setdefault(ident, []).append(
                (str(col).casefold() if col is not None else None, st)
            )
        return out

    def row_marks(self, preview: fi.Preview, shown: int) -> RowMarks:
        """The marks of the grid's first ``shown`` rows and its headers."""
        out = RowMarks()
        for m, st in self._of_table(preview.table):
            if "row" not in m.anchor and "column" in m.anchor:
                out.columns.setdefault(str(m.anchor["column"]).casefold(), st)
        places = self._row_places(preview.table)
        for asked, pos, _values in preview.marked_rows:
            if pos >= shown:
                continue
            for col, st in places.get(asked, ()):
                if col is None:
                    out.rows.setdefault(pos, st)
                else:
                    out.cells.setdefault((pos, col), st)
        return out

    def marked_rows(
        self, preview: fi.Preview, shown: int
    ) -> tuple[list[tuple], list[str], RowMarks, int]:
        """Marked rows of the shown table past its first ``shown`` rows:
        ``(rows, labels, marks, left out)``; labels read
        ``row 1,234 of 5,000`` (at most :data:`MARKED_ROWS` rows).
        """
        places = self._row_places(preview.table)
        total = next((t.rows for t in preview.tables if t.name == preview.table), None)
        rows: list[tuple] = []
        labels: list[str] = []
        marks = RowMarks()
        seen: set[int] = set()
        more = 0
        for asked, pos, values in sorted(preview.marked_rows, key=lambda r: r[1]):
            if pos < shown or pos in seen or asked not in places:
                continue
            seen.add(pos)
            if len(rows) >= MARKED_ROWS:
                more += 1
                continue
            n = len(rows)
            rows.append(values)
            labels.append(f"row {pos + 1:,}" + (f" of {total:,}" if total else ""))
            for col, st in places[asked]:
                if col is None:
                    marks.rows.setdefault(n, st)
                else:
                    marks.cells.setdefault((n, col), st)
        return rows, labels, marks, more

    # -- other kinds -------------------------------------------------------------

    def json_marks(self) -> list[tuple[tuple, Style]]:
        out = []
        for m, st in self.items:
            if "json" in m.anchor:
                try:
                    out.append((cm.parse_json_path(m.anchor["json"]), st))
                except cm.MarkError:
                    continue
        return out

    def key_marks(self) -> dict[str, Style]:
        out: dict[str, Style] = {}
        for m, st in self.items:
            if "key" in m.anchor:
                out.setdefault(str(m.anchor["key"]), st)
        return out

    def line_marks(self) -> list[tuple[int, int, Style]]:
        return [
            (int(m.anchor["lines"][0]), int(m.anchor["lines"][1]), st)
            for m, st in self.items
            if "lines" in m.anchor
        ]

    def text_marks(self) -> list[tuple[str, Style]]:
        return [
            (str(m.anchor["text"]), st) for m, st in self.items if "text" in m.anchor
        ]

    # -- found in this copy, legend ----------------------------------------------

    def status(self, file: Path, notify=None) -> dict[str, MarkFound] | None:
        """Each drawn mark resolved on ``file`` (by anchor id); ``None``
        while a large file is still being read (``notify`` redraws).
        """
        # A copy_only text mark (a privacy hit) was found in this very copy:
        # no search (a database's pages hold it, not a text).
        found = {
            cm.anchor_id(m.anchor): MarkFound(max(1, int(m.found)), m.anchor["text"])
            for m, _st in self.items
            if getattr(m, "copy_only", False) and "text" in m.anchor
        }
        anchors = {
            aid: m.anchor
            for m, _st in self.items
            if (aid := cm.anchor_id(m.anchor)) not in found
        }
        if not anchors:
            return found
        key = ("marks", str(file), _file_stamp(file), tuple(sorted(anchors)))
        value, pending = _computed(
            _MARK_STATUS,
            key,
            lambda: _resolve_marks(file, anchors),
            _size_of(file),
            notify,
        )
        return None if pending else {**value, **found}

    def legend(self, status: dict[str, MarkFound] | None) -> Text | None:
        """The marks legend: place · value · reason per mark, one line
        each (never wrapped: a click below it counts its lines).
        """
        entries = [(m, True) for m, _st in self.items]
        entries += [(m, False) for m in self.elsewhere]
        if not entries:
            return None
        pal = lens_palette()
        text = Text(no_wrap=True, overflow="ellipsis")
        missing = 0
        for i, (m, here) in enumerate(entries):
            hit = (status or {}).get(cm.anchor_id(m.anchor)) if here else None
            lost = here and status is not None and (hit is None or not hit.found)
            missing += lost
            if i >= LEGEND_LINES:
                continue
            if i:
                text.append("\n")
            text.append(cm.mark_words(m.anchor), style=mark_name_style(m.slot))
            if not here:
                made = (getattr(m, "copy", None) or {}).get("label") or "another copy"
                text.append(" · ", style=pal.dim)
                text.append(f"marked on {made}", style=pal.muted)
            elif status is None:
                text.append(" · ", style=pal.dim)
                text.append("checking…", style=pal.dim)
            elif lost:
                text.append(" · ", style=pal.dim)
                text.append("not found in this copy", style=pal.dim)
            elif hit is not None and hit.value is not None:
                text.append(" · ", style=pal.dim)
                text.append(_clip(" ".join(hit.value.split()), LEGEND_VALUE), pal.text)
            if m.reason:
                text.append(" · ", style=pal.dim)
                text.append(m.reason, style=pal.muted)
        if len(entries) > LEGEND_LINES:
            text.append(f"\nand {len(entries) - LEGEND_LINES} more", style=pal.dim)
        if missing:
            text.append(
                f"\n{_plural(missing, 'mark')} not found in this copy", style=pal.warn
            )
        return text


def _mark_value(
    resolver: cm.FileResolver,
    browser: Any,
    anchor: dict,
    res: cm.FileResolution,
) -> MarkFound:
    """What a resolved mark points at, in words."""
    value: str | None = None
    total: int | None = None
    if "table" in anchor:
        place = dict(res.anchor or anchor)
        info = browser.table(place["table"]) if browser is not None else None
        total = info.rows if info is not None else None
        if "row" in place and browser is not None:
            row = browser.find_row(place["table"], place["row"])
            if row is not None:
                _ident, _pos, cols, values = row
                if "column" in place:
                    want = str(place["column"]).casefold()
                    i = next(
                        (k for k, c in enumerate(cols) if str(c).casefold() == want),
                        None,
                    )
                    if i is not None:
                        value = fi.format_value(values[i])
                else:
                    value = ", ".join(
                        f"{c}={fi.format_value(v)}"
                        for c, v in zip(cols, values, strict=False)
                    )
        elif "column" not in place and total is not None:
            value = _plural(total, "row")
    elif "json" in anchor:
        text = resolver.text()
        nodes = cm.json_matches(cm.scan_json(text), cm.parse_json_path(anchor["json"]))
        value = ", ".join(text[nd.start : nd.end] for nd in nodes[:3]) or None
    elif "key" in anchor:
        root = fi._xml_root_from_file(resolver.copy, resolver.kind)
        entry = fi.flatten_xml(root).get(anchor["key"])
        if entry is not None:
            value = fi.format_value(entry[1])
    elif "lines" in anchor:
        first, last = anchor["lines"]
        lines = resolver.text().splitlines()[first - 1 : last]
        value = " / ".join(line.strip() for line in lines if line.strip())
    elif "text" in anchor:
        value = str(anchor["text"])
    return MarkFound(res.found, value, res.position, total)


def _resolve_marks(file: Path, anchors: dict[str, Any]) -> dict[str, MarkFound]:
    """Resolve marks on one local copy (a database through the shared
    browser cache of ``query_database``).
    """
    out: dict[str, MarkFound] = {}
    with contextlib.ExitStack() as stack:
        browser = None
        if any("table" in a for a in anchors.values()) and (
            fi.detect_kind(file) == "sqlite"
        ):
            try:
                from sandroid.ai.tools.device_content import database_browser

                browser = stack.enter_context(database_browser(file))
            except Exception:
                logger.debug("marks: shared database browser failed", exc_info=True)
                try:
                    browser = fi.SqliteBrowser(file)
                    stack.callback(browser.close)
                except Exception:
                    logger.debug("marks: database browser failed", exc_info=True)
        resolver = stack.enter_context(cm.FileResolver(file, browser=browser))
        for aid, anchor in anchors.items():
            try:
                res = resolver.resolve(anchor)
                out[aid] = (
                    _mark_value(resolver, browser, anchor, res)
                    if res.ok
                    else MarkFound(0)
                )
            except Exception:
                logger.debug("marks: resolving %s failed", aid, exc_info=True)
                out[aid] = MarkFound(0)
    return out


def marked_rows_section(
    preview: fi.Preview, marks: FileMarks | None, width: int, shown: int
) -> Any:
    """The "Marked rows" body: marked rows of the shown table past its first
    ``shown`` rows (``None``: there are none).
    """
    if not marks or preview.kind != "sqlite" or preview.table is None:
        return None
    rows, labels, row_marks, more = marks.marked_rows(preview, shown)
    if not rows:
        return None
    table, _hidden = _rows_table(
        preview.columns, rows, width, False, row_marks, labels=labels
    )
    if not more:
        return table
    return Group(table, Text(f"and {more} more", style=_c("dim")))


class MarkedRows:
    """:func:`marked_rows_section` laid out at the width it is drawn at."""

    def __init__(self, preview: fi.Preview, marks: FileMarks, shown: int) -> None:
        self.preview = preview
        self.marks = marks
        self.shown = shown

    def __rich_console__(
        self, console: Console, options: ConsoleOptions
    ) -> RenderResult:
        body = marked_rows_section(
            self.preview, self.marks, max(30, options.max_width), self.shown
        )
        if body is not None:
            yield body


# ---------------------------------------------------------------------------
# state, cache, background jobs
# ---------------------------------------------------------------------------


@dataclass
class InspectState:
    """Per inspected file: selected version (dir name; None = newest), the
    marked base version, and the SQLite table shown in Content.
    """

    selected: str | None = None
    base: str | None = None
    table: str | None = None
    #: In a run's scope: the selected copy's index in
    #: :func:`recording_copies` (None = After (yours)). Labels can repeat.
    copy_index: int | None = None


_STATES: dict[str, InspectState] = {}


def state_for(key: str) -> InspectState:
    state = _STATES.get(key)
    if state is None:
        state = _STATES[key] = InspectState()
    return state


class _LRU:
    def __init__(self, size: int) -> None:
        self.size = size
        self.data: OrderedDict = OrderedDict()
        self.lock = threading.Lock()

    def get(self, key):
        with self.lock:
            if key in self.data:
                self.data.move_to_end(key)
                return self.data[key]
        return None

    def put(self, key, value) -> None:
        with self.lock:
            self.data[key] = value
            self.data.move_to_end(key)
            while len(self.data) > self.size:
                self.data.popitem(last=False)

    def clear(self) -> None:
        with self.lock:
            self.data.clear()


_DIFFS = _LRU(48)
_PREVIEWS = _LRU(32)
_SUMMARIES = _LRU(512)
#: AI marks resolved on one local copy (:meth:`FileMarks.status`).
_MARK_STATUS = _LRU(32)
_PENDING: set = set()
_PENDING_LOCK = threading.Lock()


def clear_caches() -> None:
    with _RECORDINGS_LOCK:
        _RECORDINGS.clear()
    _DIFFS.clear()
    _PREVIEWS.clear()
    _SUMMARIES.clear()
    _MARK_STATUS.clear()
    _STATES.clear()


def _size_of(*paths: Path | None) -> int:
    total = 0
    for p in paths:
        if p is None:
            continue
        for suffix in ("", "-wal", "-journal"):
            try:
                total += Path(str(p) + suffix).stat().st_size
            except OSError:
                pass
    return total


def _computed(
    cache: _LRU,
    key,
    fn: Callable[[], Any],
    size: int,
    notify,
    inline: int = INLINE_BYTES,
) -> tuple[Any, bool]:
    """``(value, pending)``: cached, computed inline (up to ``inline``
    bytes, or without ``notify``), or started on a thread.
    """
    value = cache.get(key)
    if value is not None:
        return value, False
    if size <= inline or notify is None:
        value = fn()
        cache.put(key, value)
        return value, False
    with _PENDING_LOCK:
        if key in _PENDING:
            return None, True
        _PENDING.add(key)

    def work() -> None:
        try:
            cache.put(key, fn())
        except Exception:
            logger.debug("file_inspect job failed", exc_info=True)
        finally:
            with _PENDING_LOCK:
                _PENDING.discard(key)
        try:
            notify()
        except Exception:
            logger.debug("file_inspect notify failed", exc_info=True)

    threading.Thread(target=work, name="file-inspect", daemon=True).start()
    return None, True


def structured_for(
    old: Path, new: Path, notify=None, inline: int = INLINE_BYTES
) -> tuple[fi.StructuredDiff | None, bool]:
    key = ("diff", str(old), str(new))
    return _computed(
        _DIFFS,
        key,
        lambda: fi.structured_diff(old, new),
        _size_of(old, new),
        notify,
        inline,
    )


def _file_stamp(path: Path) -> tuple:
    """Mtime and size of ``path`` and its ``-wal``/``-journal``: a quick-look
    copy is replaced in place, so the cache must see a new copy as new.
    """
    out = []
    for suffix in ("", "-wal", "-journal"):
        try:
            st = Path(str(path) + suffix).stat()
        except OSError:
            continue
        out.append((suffix, st.st_mtime_ns, st.st_size))
    return tuple(out)


def preview_for(
    path: Path, table: str | None, notify=None, want_rows: Iterable[Any] = ()
) -> tuple[fi.Preview | None, bool]:
    """The cached preview of ``path`` (``want_rows``: marked rows to look up
    anywhere in ``table``, part of the cache key).
    """
    want = tuple(dict.fromkeys(i for i in map(fi.row_ident, want_rows) if i))
    key = ("preview", str(path), table, _file_stamp(path), want)
    return _computed(
        _PREVIEWS,
        key,
        lambda: fi.preview_file(path, table, want_rows=want),
        _size_of(path),
        notify,
    )


# ---------------------------------------------------------------------------
# versions
# ---------------------------------------------------------------------------


@dataclass
class Version:
    number: int  # 1 = oldest kept
    dir: Path
    file: Path
    when: datetime | None
    size: int | None
    record: dict | None

    @property
    def name(self) -> str:
        return self.dir.name

    @property
    def role(self) -> str | None:
        """The Rewind role (``before`` / ``after`` / ``after_replay``)."""
        return ((self.record or {}).get("rewind") or {}).get("role")

    @property
    def rec_id(self) -> str | None:
        """The recording this copy was pulled for (None: a live copy)."""
        rec_id = ((self.record or {}).get("rewind") or {}).get("rec_id")
        return rec_id if isinstance(rec_id, str) and rec_id else None

    @property
    def trigger(self) -> str:
        record = self.record or {}
        role = self.role
        if role:
            from sandroid.core.rewind import ROLE_WORDS

            return ROLE_WORDS.get(role, role)
        return str(record.get("trigger") or "")


def load_versions(path: str) -> list[Version]:
    """Kept versions of ``path``, oldest first."""
    from sandroid.core import watchlist_store as store

    out: list[Version] = []
    try:
        dirs = store.version_dirs(path)
    except Exception:
        return out
    for n, d in enumerate(dirs, 1):
        file = store.version_file(d, path)
        size = _size_of(file) if file.exists() else None
        record = store.version_record(d)
        out.append(Version(n, d, file, store.version_time(d), size, record))
    return out


def _checks_of(path: str) -> list[dict]:
    from sandroid.core import watchlist_store as store

    try:
        return [c for c in store.version_checks(path) if isinstance(c, dict)]
    except Exception:
        return []


def _check_tag(check: dict) -> dict | None:
    tag = check.get("rewind")
    return tag if isinstance(tag, dict) else None


def _live_of(versions: list[Version], checks: list[dict]) -> list[Version]:
    """The live copies: versions no recording pulled, plus a recording's
    copy a live pull found unchanged (its ``same_as``): that is what the
    device held then. ``Version.number`` stays the global one.
    """
    seen = {
        str(c.get("same_as") or "")
        for c in checks
        if _check_tag(c) is None and c.get("same_as")
    }
    return [v for v in versions if v.rec_id is None or v.name.split("_", 1)[0] in seen]


def live_versions(path: str) -> list[Version]:
    """The Versions tab's list in LIVE (see :func:`_live_of`), oldest first."""
    versions = load_versions(path)
    if not any(v.rec_id for v in versions):
        return versions
    return _live_of(versions, _checks_of(path))


def _rec_ids(versions: list[Version], checks: list[dict]) -> list[str]:
    ids = {v.rec_id for v in versions if v.rec_id}
    for check in checks:
        rec_id = (_check_tag(check) or {}).get("rec_id")
        if isinstance(rec_id, str) and rec_id:
            ids.add(rec_id)
    return sorted(i for i in ids if i)


def recordings_of(path: str) -> list[str]:
    """The recordings (``rec_id``, oldest first) that pulled a copy of
    ``path`` or checked it (version and check tags; nothing else is read).
    """
    return _rec_ids(load_versions(path), _checks_of(path))


def rec_time(rec_id: str) -> str:
    """``10:38``: when a recording started (from its id,
    ``rec-YYYYmmdd-HHMMSS-xxxx``); "" when the id has no time.
    """
    parts = str(rec_id or "").split("-")
    if len(parts) >= 3 and len(parts[2]) == 6 and parts[2].isdigit():
        return f"{parts[2][:2]}:{parts[2][2:4]}"
    return ""


def recordings_text(rec_ids: list[str]) -> Text:
    """``In 2 recordings: 10:38, 11:02`` (the newest opens on a click / J)."""
    n = len(rec_ids)
    times = [rec_time(r) or r for r in rec_ids]
    # One line (never wrapped): a click on it is matched by its line number.
    out = Text(
        f"In {n} recording{'s' if n != 1 else ''}: ",
        style=_c("muted"),
        no_wrap=True,
        overflow="ellipsis",
    )
    out.append(", ".join(times), style=f"bold {_c('text')}")
    out.append("  J opens the newest", style=_c("dim"))
    return out


#: Lines the "In N recordings" line takes above the version list (the line
#: and the blank line after it).
RECORDINGS_LINES = 2


def _stored_diff(version: Version) -> str | None:
    from sandroid.core import watchlist_store as store

    try:
        return store.version_diff(version.dir)
    except Exception:
        return None


def stored_structured(version: Version) -> fi.StructuredDiff | None:
    """The version's ``diff.json`` (against the version before it) as a
    :class:`~sandroid.core.file_inspect.StructuredDiff`; ``None`` when the
    folder has none (first version, or kept before ``diff.json`` existed).
    """
    key = ("json", str(version.dir))
    cached = _DIFFS.get(key)
    if cached is not None:
        return cached
    from sandroid.core import watchlist_store as store

    try:
        doc = store.version_diff_doc(version.dir)
        diff = fi.diff_from_dict(doc) if doc is not None else None
    except Exception:
        logger.debug("diff.json unreadable", exc_info=True)
        diff = None
    if diff is not None:
        _DIFFS.put(key, diff)
    return diff


#: Versions up to this size (both sides) get their list summary from a
#: structured diff of the copies; larger ones from the stored text diff.
SUMMARY_DIFF_BYTES = 1024 * 1024
#: A version list line's diff above this size is computed off the UI thread
#: (with a ``notify``); smaller ones inline.
SUMMARY_INLINE_BYTES = 64 * 1024
#: The list line while that diff is computed (never cached).
SUMMARY_PENDING = "comparing…"


def version_summary(
    version: Version, previous: Version | None = None, notify=None
) -> str:
    """Short change summary of a version against ``previous``.

    The version's ``diff.json`` (and its text ``diff.txt``) are against the
    version kept right before it: they are used only when ``previous`` is
    that one (the live list leaves a recording's copies out, so neighbours
    there need not be). Otherwise a structured diff of the two copies when
    it is cached or both are small -- with ``notify``, computed on a thread
    (:data:`SUMMARY_PENDING` until then; ``notify`` runs when it is done).
    The first live copy after a recording's hidden copies has no summary:
    its stored diff is against a copy the list does not show.
    """
    if previous is not None and previous.name == version.name:
        return "no change"
    if previous is None and version.number > 1:
        return "first live copy"
    key = ("summary", str(version.dir), str(previous.dir) if previous else "")
    cached = _SUMMARIES.get(key)
    if cached is not None:
        return cached
    summary = None
    adjacent = previous is not None and previous.number == version.number - 1
    if adjacent:
        stored = stored_structured(version)
        if stored is not None:
            summary = stored.summary()
    if (
        summary is None
        and previous is not None
        and previous.file.exists()
        and version.file.exists()
    ):
        dkey = ("diff", str(previous.file), str(version.file))
        diff = _DIFFS.get(dkey)
        if diff is None and _size_of(previous.file, version.file) <= SUMMARY_DIFF_BYTES:
            diff, pending = structured_for(
                previous.file, version.file, notify, SUMMARY_INLINE_BYTES
            )
            if pending:
                return SUMMARY_PENDING
        if diff is not None and not diff.error:
            summary = diff.summary()
    if summary is None and previous is not None and not adjacent:
        summary = "no summary (large or missing copies)"
    if summary is None:
        text = _stored_diff(version)
        if text is None:
            summary = "first pull" if previous is None else "no diff stored"
        elif not text.strip():
            summary = "no change" if previous is not None else "first pull"
        else:
            parsed = fi.parse_text_diff(text)
            if parsed is None:
                summary = f"changed ({_plural(len(text.splitlines()), 'line')})"
            else:
                summary = parsed.summary()
    _SUMMARIES.put(key, summary)
    return summary


def _selected_index(versions: list[Version], state: InspectState) -> int:
    for i, v in enumerate(versions):
        if v.name == state.selected:
            return i
    return len(versions) - 1


@dataclass
class CheckGroup:
    """Pulls that found no change after one version (``checks.jsonl``),
    collapsed to one list line: ``·  12:41:02  auto  checked, no change (2x)``
    (with a multiplication sign).
    """

    version: int  # index into the versions list (the version they equal)
    count: int
    last: datetime | None
    triggers: list[str]


def load_checks(path: str, versions: list[Version]) -> dict[int, CheckGroup]:
    """The "checked, no change" records of ``path`` grouped by the version
    they found unchanged (``same_as``), keyed by that version's index.
    """
    from sandroid.core import watchlist_store as store

    try:
        checks = store.version_checks(path)
    except Exception:
        return {}
    index = {v.name.split("_", 1)[0]: i for i, v in enumerate(versions)}
    groups: dict[int, CheckGroup] = {}
    for check in checks:
        if isinstance(check, dict) and _check_tag(check) is not None:
            continue  # a recording's check: listed in its run's scope
        i = index.get(str(check.get("same_as") or ""))
        if i is None:
            continue
        group = groups.setdefault(i, CheckGroup(i, 0, None, []))
        group.count += 1
        when = None
        try:
            when = store.local_naive(datetime.fromisoformat(str(check.get("at"))))
        except (TypeError, ValueError):
            pass
        if when is not None and (group.last is None or when > group.last):
            group.last = when
        trigger = str(check.get("trigger") or "")
        if trigger and trigger not in group.triggers:
            group.triggers.append(trigger)
    return groups


def list_layout(
    versions: list[Version], checks: dict[int, CheckGroup]
) -> list[tuple[str, int]]:
    """The version list's lines, newest first: ``("version", i)`` and, above
    a version, ``("checks", i)`` for the no-change checks made after it.
    """
    out: list[tuple[str, int]] = []
    for i in range(len(versions) - 1, -1, -1):
        if i in checks:
            out.append(("checks", i))
        out.append(("version", i))
    return out


class VersionList:
    """The version list (one line per version, newest first), with the pulls
    that found no change collapsed into one dim line between versions.
    """

    def __init__(
        self,
        versions: list[Version],
        selected: int,
        base: str | None,
        checks: dict[int, CheckGroup] | None = None,
        notify: Callable[[], None] | None = None,
    ) -> None:
        self.versions = versions
        self.selected = selected
        self.base = base
        self.checks = checks or {}
        self.notify = notify

    def __rich_console__(
        self, console: Console, options: ConsoleOptions
    ) -> RenderResult:
        width = options.max_width
        grid = Table.grid(padding=(0, 1), expand=True)
        grid.add_column(no_wrap=True)  # v3
        grid.add_column(no_wrap=True)  # time
        if width >= 50:
            grid.add_column(no_wrap=True, justify="right")  # size
        if width >= 58:
            grid.add_column(no_wrap=True)  # trigger
        grid.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        for kind, i in list_layout(self.versions, self.checks):
            if kind == "checks":
                group = self.checks[i]
                cells = [
                    Text("·", style=_c("dim")),
                    Text(_when(group.last), style=_c("dim")),
                ]
                if width >= 50:
                    cells.append(Text(""))
                if width >= 58:
                    cells.append(Text("+".join(group.triggers), style=_c("dim")))
                text = "checked, no change" + (
                    f" ({group.count}×)" if group.count > 1 else ""
                )
                cells.append(Text(text, style=_c("dim")))
                grid.add_row(*cells)
                continue
            v = self.versions[i]
            sel = i == self.selected
            cells: list = [
                Text(
                    f"v{v.number}",
                    style=f"bold {_c('title')}" if sel else f"bold {_c('text')}",
                ),
                Text(_when(v.when), style=_c("text") if sel else _c("muted")),
            ]
            if width >= 50:
                cells.append(Text(fi.format_size(v.size), style=_c("dim")))
            if width >= 58:
                cells.append(Text(v.trigger or "", style=_c("dim")))
            summary = Text()
            if (v.record or {}).get("sha256_match") is False:
                summary.append("sha256 mismatch ", style=f"bold {_c('bad')}")
            if v.name == self.base:
                summary.append("base ", style=f"bold {_c('warn')}")
            if v.rec_id is not None:
                # A recording's copy a live pull found unchanged.
                from sandroid.core.rewind import ROLE_WORDS

                when = rec_time(v.rec_id)
                text = f"same as {ROLE_WORDS.get(v.role or '', 'a copy')}" + (
                    f" (recording {when})" if when else " (a recording)"
                )
            else:
                text = version_summary(
                    v, self.versions[i - 1] if i else None, self.notify
                )
            quiet = ("no change", "first pull", "first live copy", SUMMARY_PENDING)
            tone = _c("dim") if text in quiet else _c("muted")
            summary.append(text, style=_c("text") if sel else tone)
            cells.append(summary)
            grid.add_row(*cells, style=_sel() if sel else "")
        yield grid


def _stamp(value: Any) -> str:
    """An ISO string or epoch number from a record as a short time."""
    when = None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = value / 1000 if value > 10**11 else value
        try:
            when = datetime.fromtimestamp(seconds)
        except (OverflowError, OSError, ValueError):
            when = None
    elif isinstance(value, str):
        try:
            when = datetime.fromisoformat(value)
        except ValueError:
            return value[:19]
    return _when(when) if when is not None else ""


def _set_sha(members: dict[str, str]) -> str:
    from sandroid.core import watchlist_store as store

    return store.set_sha256(members)


def _role(name: str, main: str) -> str:
    """``wal`` / ``journal`` for a companion file name, ``db`` for the main."""
    return name[len(main) + 1 :] if name.startswith(main + "-") else "db"


def _members(record: dict, version: Version) -> list[dict]:
    """``[{"file", "role", "size", "device_sha", "local_sha", "mtime"}]`` of
    the version's file set (the file + its pulled ``-wal``/``-journal``).
    """
    main_local = record.get("local") if isinstance(record.get("local"), dict) else {}
    main = str(main_local.get("file") or version.file.name)
    entries = [(main_local, record.get("device") or {})]
    for companion in record.get("companions") or []:
        if isinstance(companion, dict):
            entries.append(
                (companion.get("local") or {}, companion.get("device") or {})
            )
    out = []
    for local, device in entries:
        name = str(local.get("file") or "")
        if not name:
            continue
        out.append(
            {
                "file": name,
                "role": _role(name, main),
                "size": local.get("size"),
                "device_sha": device.get("sha256"),
                "local_sha": local.get("sha256"),
                "mtime": device.get("mtime"),
            }
        )
    return out


class RecordLines:
    """The acquisition record (``acquisition.json``, see ``watchlist_store``)
    in (at most) two dim lines: how and when the copy was pulled, then what
    the device said about the file set -- the file *and* its ``-wal`` /
    ``-journal`` (a WAL-mode write often changes only the WAL): one hash
    over the set, device = local per member (a mismatch names the member),
    the newest device mtime and which member it is, the sizes per member.
    Facts that do not fit the width are left out rather than wrapped.
    """

    def __init__(self, version: Version) -> None:
        record = version.record or {}
        members = _members(record, version)
        file_set = record.get("set") if isinstance(record.get("set"), dict) else {}
        local_set = {m["file"]: m["local_sha"] for m in members if m["local_sha"]}
        set_sha = file_set.get("local_sha256") or (
            _set_sha(local_set) if local_set else None
        )
        self.first = [
            f"pulled {_stamp(record.get('pulled_at')) or _when(version.when)}"
        ]
        if record.get("trigger"):
            self.first.append(str(record["trigger"]))
        sizes = [
            f"{fi.format_size(m['size'])}"
            + ("" if m["role"] == "db" else f" {m['role']}")
            for m in members
        ]
        self.first.append(" + ".join(sizes) if sizes else fi.format_size(version.size))
        if set_sha:
            label = "+".join(m["role"] for m in members) if len(members) > 1 else ""
            self.first.append(
                f"sha256{f' ({label})' if label else ''} {str(set_sha)[:10]}…"
            )
        self.second: list[str] = []
        mismatched = [
            m
            for m in members
            if m["device_sha"] and m["local_sha"] and m["device_sha"] != m["local_sha"]
        ]
        self.mismatch = bool(mismatched) or record.get("sha256_match") is False
        if not record:
            return
        # The verdict first: it is the fact that must survive a narrow width.
        known = [m for m in members if m["device_sha"]]
        n = len(members)
        if not known:
            self.second.append("device sha256 unknown")
        elif mismatched:
            names = ", ".join(m["role"] for m in mismatched)
            self.second.append(f"device sha256 differs from local ({names})")
        elif len(known) < n:
            self.second.append(f"device sha256 matches local ({len(known)} of {n})")
        else:
            both = "both" if n == 2 else f"all {n}"
            self.second.append(
                "device sha256 matches local" + (f" ({both})" if n > 1 else "")
            )
        stamped = [m for m in members if isinstance(m["mtime"], (int, float))]
        if stamped:
            newest = max(stamped, key=lambda m: m["mtime"])
            where = f" ({newest['role']})" if n > 1 else ""
            self.second.append(f"changed {_stamp(newest['mtime'])}{where}")
            # The mtimes are on the device clock: say so when it was off.
            clock = record.get("device_clock")
            if isinstance(clock, dict) and device_clock.notable(clock):
                offset = device_clock.device_minus_host(clock)
                self.second.append(f"device clock {device_clock.format_offset(offset)}")
        missing = file_set.get("missing_locally") or []
        if missing:
            self.second.append(f"not pulled: {', '.join(map(str, missing))}")

    @staticmethod
    def _fit(bits: list[str], width: int) -> str:
        out = ""
        for bit in bits:
            candidate = f"{out} · {bit}" if out else bit
            if len(candidate) > width and out:
                break
            out = candidate
        return out

    def __rich_console__(
        self, console: Console, options: ConsoleOptions
    ) -> RenderResult:
        width = options.max_width
        yield Text(self._fit(self.first, width), style=_c("dim"), no_wrap=True)
        if self.second:
            yield Text(
                self._fit(self.second, width),
                style=_c("bad") if self.mismatch else _c("dim"),
                no_wrap=True,
            )


def record_text(version: Version) -> RecordLines:
    """The acquisition record of a version (one or two dim lines)."""
    return RecordLines(version)


def versions_sections(
    path: str,
    notify: Callable[[], None] | None = None,
    status: Text | None = None,
) -> list[Section]:
    """The Versions tab of a watched file in LIVE: the live copies, and one
    line naming the recordings that copied the file (:func:`recordings_of`).
    """
    every = load_versions(path)
    checks = _checks_of(path) if every else []
    rec_ids = _rec_ids(every, checks)
    versions = _live_of(every, checks) if rec_ids else every
    sections: list[Section] = []
    if rec_ids:
        sections.append(("", recordings_text(rec_ids)))
    if not versions:
        first = "No live copy yet — " if rec_ids else "Not pulled yet — "
        msg = Text(first, style=_c("dim"))
        msg.append("u", style="bold")
        msg.append(
            " pulls a first version; with auto-pull on, every write the file "
            "monitor sees is kept as one.",
            style=_c("dim"),
        )
        if status is not None:
            sections.append(("", status))
        sections.append(("", msg))
        return sections
    state = state_for(path)
    index = _selected_index(versions, state)
    groups = load_checks(path, versions)
    sections.append(("", VersionList(versions, index, state.base, groups, notify)))
    sections.append(("", Text(HINT_VERSIONS, style=_c("dim"))))
    if status is not None:
        sections.append(("", status))
    heading, body = version_diff_body(path, versions, index, state, notify, full=False)
    needles = _privacy_needles(path, versions[index].name)
    sections.append((heading, MatchHighlight(body, needles) if needles else body))
    sections += _privacy_sections(path, versions[index])
    return sections


def _diff_pair(
    versions: list[Version], index: int, state: InspectState
) -> tuple[Version | None, Version]:
    """``(older, newer)`` to diff for the selection (base or the one before)."""
    selected = versions[index]
    if state.base and state.base != selected.name:
        base = next((v for v in versions if v.name == state.base), None)
        if base is not None:
            return (
                (base, selected) if base.number < selected.number else (selected, base)
            )
    return (versions[index - 1] if index > 0 else None), selected


def version_diff_body(
    path: str,
    versions: list[Version],
    index: int,
    state: InspectState,
    notify,
    full: bool,
) -> tuple[str, Any]:
    older, newer = _diff_pair(versions, index, state)
    selected = versions[index]
    if older is None:
        heading = f"v{selected.number} · first kept version"
        body = Group(
            record_text(selected),
            Text(""),
            Text(
                "Nothing to compare with — the next pull is diffed against it. "
                "The Content tab shows what is inside.",
                style=_c("dim"),
            ),
        )
        return heading, body
    based = " (base)" if state.base in (older.name, newer.name) and state.base else ""
    heading = (
        f"Diff  v{newer.number} {_when(newer.when)} ← "
        f"v{older.number} {_when(older.when)}{based}"
    )
    parts: list = [record_text(selected), Text("")]
    if older.name == newer.name:
        parts.append(Text("The same copy: no change.", style=_c("dim")))
        return heading, Group(*parts)
    if older.number == newer.number - 1:
        # The diff kept with the version (diff.json) -- no copy is opened.
        stored = stored_structured(newer)
        if stored is not None:
            parts.append(DiffRenderable(stored, full))
            return heading, Group(*parts)
    if older.file.exists() and newer.file.exists():
        diff, pending = structured_for(older.file, newer.file, notify)
        if pending:
            parts.append(Text("Computing the diff…", style=f"italic {_c('muted')}"))
            return heading, Group(*parts)
        if diff is not None and not diff.error:
            parts.append(DiffRenderable(diff, full))
            return heading, Group(*parts)
    # Copies gone (legacy store) or not diffable: the stored text diff.
    stored = _stored_diff(newer) if older.number == newer.number - 1 else None
    parsed = fi.parse_text_diff(stored) if stored is not None else None
    if parsed is not None:
        parts.append(DiffRenderable(parsed, full))
    elif stored:
        from .files_panel import render_diff

        parts.append(render_diff(stored))
    else:
        parts.append(Text("No diff available for this pair.", style=_c("dim")))
    return heading, Group(*parts)


# ---------------------------------------------------------------------------
# content
# ---------------------------------------------------------------------------


def _facts_line(file: Path, preview: fi.Preview, label: str) -> Text:
    out = Text()
    out.append(file.name, style=f"bold {_c('text')}")
    out.append(f" · {label}" if label else "", style=_c("muted"))
    out.append(f" · {fi.format_size(_size_of(file))}", style=_c("dim"))
    if preview.kind != "sqlite":
        out.append(f" · {preview.type_guess}", style=_c("dim"))
    return out


def content_sections_for_file(
    file: Path | None,
    state: InspectState,
    label: str,
    notify=None,
    empty_message: str | None = None,
    marks: FileMarks | None = None,
) -> list[Section]:
    """The Content tab of one local copy.

    ``marks`` (:class:`FileMarks` of the row, against this copy) adds the
    marks legend first and colours the marked places; with no table
    picked yet, a database opens on its first marked table.
    """
    if file is None or not file.exists():
        return [
            (
                "",
                Text(
                    empty_message or "No local copy of this file yet.", style=_c("dim")
                ),
            )
        ]
    table = state.table
    if marks and table is None:
        table = marks.first_table()
    want = marks.want_rows(table) if marks and table else ()
    preview, pending = preview_for(file, table, notify, want)
    if pending or preview is None:
        return [("", Text("Reading the file…", style=f"italic {_c('muted')}"))]
    if state.table is None and table is not None and preview.table == table:
        # The first marked table stays picked ({ } and clicks start there).
        state.table = table
    sections: list[Section] = []
    if marks:
        legend = marks.legend(marks.status(file, notify))
        if legend is not None:
            sections.append((marks.heading(), legend))
    if preview.kind == "sqlite" and preview.tables:
        sections.append(("", table_list(preview, marks=marks)))
        sections.append(("", Text(HINT_TABLES, style=_c("dim"))))
        sections.append(("", _facts_line(file, preview, label)))
        if marks and marks.marked_rows(preview, SHOWN_ROWS)[0]:
            sections.append(("Marked rows", MarkedRows(preview, marks, SHOWN_ROWS)))
        shown = len(preview.rows)
        total = next((t.rows for t in preview.tables if t.name == preview.table), None)
        heading = f"{preview.table} · {shown if total is None else f'{shown} of {total:,}'} rows"
        sections.append((heading, PreviewRenderable(preview, marks=marks)))
        return sections
    sections.append(("", _facts_line(file, preview, label)))
    sections.append(("", PreviewRenderable(preview, marks=marks)))
    return sections


def table_list_line(sections: list[Section], line: int, lines_of) -> int | None:
    """Body line ``line`` of a Content tab as a line of its table list
    (``None``: not on it). ``lines_of(sections)`` gives the rendered height
    of the sections above the list (the Inspector's width).
    """
    index = next(
        (i for i, (_h, body) in enumerate(sections) if isinstance(body, TableList)),
        None,
    )
    if index is None:
        return None
    if index == 0:
        return line
    above = lines_of(sections[:index]) + 1  # the blank line between sections
    if sections[index][0]:
        above += 1
    return line - above if line >= above else None


def content_label(path: str) -> str:
    """``v3 10:42:07 (newest)`` -- the version the Content tab shows."""
    versions = live_versions(path)
    if not versions:
        return ""
    v = versions[_selected_index(versions, state_for(path))]
    return f"v{v.number} {_when(v.when)}" + (" (newest)" if v is versions[-1] else "")


def content_version(path: str) -> Version | None:
    """The live version the Content tab shows (the selected one)."""
    versions = live_versions(path)
    if not versions:
        return None
    return versions[_selected_index(versions, state_for(path))]


def content_sections(
    path: str, notify=None, marks: FileMarks | None = None
) -> list[Section]:
    """The Content tab of a watched file: the selected version's copy.

    Profile values found in it are drawn by their privacy marks (in
    ``marks``); a value without one gets the warn background
    (:class:`MatchHighlight`) and a note naming the values.
    """
    versions = live_versions(path)
    if not versions:
        msg = Text("Pull the file (", style=_c("dim"))
        msg.append("u", style="bold")
        msg.append(
            ") to look inside a local copy. Nothing here reads the device.",
            style=_c("dim"),
        )
        return [("", msg)]
    state = state_for(path)
    v = versions[_selected_index(versions, state)]
    sections = content_sections_for_file(
        v.file, state, content_label(path), notify, marks=marks
    )
    drawn = marks.privacy_groups() if marks else set()
    needles = _privacy_needles(path, v.name, skip=drawn)
    if not needles:
        return sections
    out: list[Section] = [
        (h, MatchHighlight(b, needles) if isinstance(b, PreviewRenderable) else b)
        for h, b in sections
    ]
    note = Text("Highlighted: profile values found in this version (", style=_c("dim"))
    note.append_text(_privacy_tag_text(path, v.name, skip=drawn))
    note.append(")", style=_c("dim"))
    out.append(("", note))
    return out


# ---------------------------------------------------------------------------
# identity profile values (privacy scan)
# ---------------------------------------------------------------------------


class MatchHighlight:
    """``inner`` drawn as is, with every occurrence of ``needles`` (case
    blind) on a warn-coloured background. Works over any renderable (a diff,
    a SQLite table, a JSON tree) because it marks the rendered lines; a match
    broken across two lines is not marked.
    """

    def __init__(
        self, inner: Any, needles: list[str], style: Style | None = None
    ) -> None:
        self.inner = inner
        self.needles = [n.lower() for n in needles if n]
        #: The marking style (default: the warn background); an AI content
        #: mark passes its own (slot colour + ``ai_mark`` meta).
        self.style = style

    def __rich_console__(
        self, console: Console, options: ConsoleOptions
    ) -> RenderResult:
        from sandroid.tui.themes import lens_palette

        mark = self.style
        if mark is None:
            pal = lens_palette()
            mark = Style(color=pal.bg, bgcolor=pal.warn, bold=True)
        lines = console.render_lines(self.inner, options, pad=False)
        for i, line in enumerate(lines):
            if i:
                yield Segment.line()
            yield from _mark_line(line, self.needles, mark)


def _mark_line(line: list[Segment], needles: list[str], mark: Style) -> list:
    raw = "".join(seg.text for seg in line if not seg.control)
    plain = raw.lower()
    if len(plain) != len(raw):  # a case change that alters the length
        plain = raw
    spans: list[tuple[int, int]] = []
    for needle in needles:
        start = plain.find(needle)
        while start >= 0:
            spans.append((start, start + len(needle)))
            start = plain.find(needle, start + 1)
    if not spans:
        return line
    hit = [False] * len(plain)
    for a, b in spans:
        for k in range(a, b):
            hit[k] = True
    out: list[Segment] = []
    pos = 0
    for seg in line:
        if seg.control:
            out.append(seg)
            continue
        text = seg.text
        k = 0
        while k < len(text):
            on = hit[pos + k]
            j = k
            while j < len(text) and hit[pos + j] == on:
                j += 1
            style = (
                (seg.style + mark)
                if (on and seg.style)
                else (mark if on else seg.style)
            )
            out.append(Segment(text[k:j], style))
            k = j
        pos += len(text)
    return out


def privacy_hits(path: str, version: str | None = None) -> list:
    """Hit records of ``path`` (any alias), optionally of one kept version."""
    from sandroid.core.adb_utils import device_path_aliases

    from .network_panel import privacy_service

    service = privacy_service()
    if service is None:
        return []
    try:
        aliases = device_path_aliases(path)
    except Exception:
        aliases = [path]
    out: list = []
    try:
        for alias in dict.fromkeys([path, *aliases]):
            out += service.hits_for_file(alias)
    except Exception:
        return []
    if version is not None:
        out = [h for h in out if h.source.get("version") == version]
    return out


def privacy_tags(path: str) -> list:
    """``TagInfo`` of every profile value found in ``path`` (any alias)."""
    from sandroid.core.adb_utils import device_path_aliases

    from .network_panel import privacy_service

    service = privacy_service()
    if service is None:
        return []
    try:
        for alias in dict.fromkeys([path, *device_path_aliases(path)]):
            tags = service.tags_for_file(alias)
            if tags:
                return list(tags)
    except Exception:
        return []
    return []


def _privacy_needles(path: str, version: str, skip: Iterable[str] = ()) -> list[str]:
    """The text found for each hit of the version (3+ printable chars; a
    binary match, holding bytes that are not text, is not searched for).
    *skip*: marker ids whose hits are drawn as content marks instead.
    """
    from sandroid.core.privacy_markers import NONPRINT

    skip = set(skip)
    out = []
    for hit in privacy_hits(path, version):
        if skip and getattr(hit, "marker_id", None) in skip:
            continue
        match = str((hit.snippet or ("", "", ""))[1] or "")
        if len(match) >= 3 and match.isprintable() and NONPRINT not in match:
            out.append(match)
    return list(dict.fromkeys(out))


def _privacy_tag_text(path: str, version: str, skip: Iterable[str] = ()) -> Text:
    from .network_panel import party_color

    skip = set(skip)
    labels = list(
        dict.fromkeys(
            h.label for h in privacy_hits(path, version) if h.marker_id not in skip
        )
    )
    text = Text()
    for i, label in enumerate(labels):
        if i:
            text.append(", ", style=_c("dim"))
        text.append(str(label), style=party_color("stored"))
    return text


def _privacy_sections(path: str, version: Version) -> list[Section]:
    """``[(heading, hits)]`` for the selected version (empty: none found)."""
    from .network_panel import hits_renderable

    hits = privacy_hits(path, version.name)
    if not hits:
        return []
    values = len({h.marker_id for h in hits})
    heading = (
        f"Profile values in v{version.number}: {values} "
        f"value{'s' if values != 1 else ''}"
    )
    return [(heading, hits_renderable(hits))]


# ---------------------------------------------------------------------------
# REVIEW scope (a run's files)
# ---------------------------------------------------------------------------


# Moved to the core (the AI tools use it too); re-exported here.
from sandroid.core.run_history import run_copies


def review_diff_body(
    scope: str | None,
    path: str,
    lines: list[str] | None,
    notify=None,
    full: bool = False,
):
    """The run's diff of ``path`` through the structured renderer: from the
    run's file copies when it kept them (column names), else parsed from the
    stored diff lines; None when neither works (caller shows the text).
    """
    before, after = run_copies(scope, path)
    if before is not None and after is not None:
        diff, pending = structured_for(before, after, notify)
        if pending:
            return Text("Computing the diff…", style=f"italic {_c('muted')}")
        if diff is not None and not diff.error:
            return DiffRenderable(diff, full)
    parsed = fi.parse_text_diff(lines) if lines else None
    if parsed is not None and not parsed.empty:
        return DiffRenderable(parsed, full)
    return None


def review_copy(scope: str | None, path: str, kind: str | None) -> cm.LocalCopy | None:
    """The run copy a review row's Content tab shows (its *before* copy for
    a deleted file, else its *after* copy).
    """
    before, after = run_copies(scope, path)
    file = before if kind == "deleted" else after
    if file is None:
        return None
    role = "before" if file is before else "after"
    return cm.LocalCopy(file, "run", role, label=f"{role} the run", scope=scope)


def review_content_sections(
    scope: str | None,
    path: str,
    kind: str,
    notify=None,
    marks: FileMarks | None = None,
) -> list[Section] | None:
    copy = review_copy(scope, path, kind)
    if copy is None:
        return None
    return content_sections_for_file(
        copy.file, state_for(f"{scope}|{path}"), copy.label, notify, marks=marks
    )


# ---------------------------------------------------------------------------
# a recording's copies (the Versions tab in a run's scope)
# ---------------------------------------------------------------------------

_RECORDINGS: dict[str, tuple[int, Any]] = {}
_RECORDINGS_LOCK = threading.Lock()


def recording_for(rec_id: str | None) -> Any:
    """The :class:`~sandroid.core.rewind.Recording` ``rec_id`` of this
    session folder (None: unknown), cached until its ``recording.json``
    changes (a whole device recording.json is large; any thread).
    """
    if not rec_id:
        return None
    from sandroid.core import rewind

    try:
        target = rewind.recording_dir(rec_id) / "recording.json"
        stamp = target.stat().st_mtime_ns
    except (OSError, ValueError):
        return None
    with _RECORDINGS_LOCK:
        hit = _RECORDINGS.get(rec_id)
    if hit is not None and hit[0] == stamp:
        return hit[1]
    rec = rewind.load_recording(rec_id)
    with _RECORDINGS_LOCK:
        _RECORDINGS[rec_id] = (stamp, rec)
        while len(_RECORDINGS) > 16:
            _RECORDINGS.pop(next(iter(_RECORDINGS)))
    return rec


def _roles_of(rec: Any, path: str) -> tuple[str, dict]:
    """``(key, roles)``: ``path``'s entry in ``rec.versions`` (a SQLite
    companion's rows use their database's copies).
    """
    from sandroid.core.rewind import main_database

    versions = getattr(rec, "versions", None) or {}
    for key in dict.fromkeys((path, main_database(path))):
        roles = versions.get(key)
        if isinstance(roles, dict) and roles:
            return key, roles
    return path, {}


@dataclass
class RunCopy:
    """One copy of a recording: Before, After (yours) or After (replay N).

    ``version`` is the kept copy (None: not copied, or its folder is gone);
    ``absent``: the file was not on the device then. ``verdict`` and
    ``left_out`` (why a replay is not counted) are set for replays.
    """

    label: str
    role: str
    version: Version | None
    absent: bool = False
    replay: int | None = None
    verdict: str | None = None
    left_out: str | None = None


def recording_copies(rec: Any, path: str) -> list[RunCopy]:
    """``path``'s copies in ``rec`` in device-state order: Before, After
    (yours), After (replay 1...n). Built from ``rec.versions`` (folder
    names) and ``rec.replay_runs`` (which run each replay copy is from).
    """
    from sandroid.core import rewind

    key, roles = _roles_of(rec, path)
    if not roles:
        return []
    by_name = {v.name: v for v in load_versions(key)}

    def copy(label: str, role: str, name: Any, **kw: Any) -> RunCopy:
        if name == rewind.ABSENT:
            return RunCopy(label, role, None, absent=True, **kw)
        return RunCopy(label, role, by_name.get(str(name)) if name else None, **kw)

    out = [
        copy("Before", "before", roles.get("before")),
        copy("After (yours)", "after", roles.get("after")),
    ]
    replays = roles.get("after_replay") or []
    if not isinstance(replays, list):
        replays = [replays]
    numbers = {run.get("n"): (i, run) for i, run in rewind.replays_of(rec)}
    runs = rec.replay_runs_of(key) if hasattr(rec, "replay_runs_of") else []
    for j, name in enumerate(replays):
        n = runs[j] if j < len(runs) else None
        i, run = numbers.get(n, (None, None))
        verdict = ((run or {}).get("verdicts") or {}).get(key)
        out.append(
            copy(
                f"After (replay {i})" if i else "After (replay)",
                "after_replay",
                name,
                replay=i,
                verdict=verdict if isinstance(verdict, str) else None,
                left_out=rewind.left_out_words(run) if run else None,
            )
        )
    return out


def has_recording_copies(rec: Any, path: str) -> bool:
    return bool(_roles_of(rec, path)[1])


def _copy_change(before: RunCopy, copy: RunCopy, notify=None) -> str:
    """What changed from Before to ``copy`` (plain words)."""
    if copy.absent and before.absent:
        return "not on the device"
    if copy.absent:
        return "deleted"
    if copy.version is None:
        return "not copied"
    if before.absent:
        return "new file"
    if before.version is None:
        return "Before not copied"
    return version_summary(copy.version, before.version, notify)


def _run_selected(copies: list[RunCopy], state: InspectState) -> int:
    index = state.copy_index
    if index is not None and 0 <= index < len(copies):
        return index
    return 1 if len(copies) > 1 else 0  # After (yours)


class RunVersionList:
    """A recording's copies, one line each (Before first), with what
    changed from Before and each replay's verdict.
    """

    def __init__(
        self,
        copies: list[RunCopy],
        selected: int,
        notify: Callable[[], None] | None = None,
    ) -> None:
        self.copies = copies
        self.selected = selected
        self.notify = notify

    def __rich_console__(
        self, console: Console, options: ConsoleOptions
    ) -> RenderResult:
        from sandroid.core import rewind

        width = options.max_width
        grid = Table.grid(padding=(0, 1), expand=True)
        grid.add_column(no_wrap=True)  # label
        grid.add_column(no_wrap=True)  # time
        if width >= 58:
            grid.add_column(no_wrap=True, justify="right")  # size
        grid.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        before = self.copies[0]
        for i, c in enumerate(self.copies):
            sel = i == self.selected
            v = c.version
            cells: list = [
                Text(
                    c.label,
                    style=f"bold {_c('title')}" if sel else f"bold {_c('text')}",
                ),
                Text(
                    _when(v.when) if v is not None else "",
                    style=_c("text") if sel else _c("muted"),
                ),
            ]
            if width >= 58:
                cells.append(Text(fi.format_size(v.size) if v else "", style=_c("dim")))
            if i == 0:
                start = "not copied" if v is None else "start point"
                what = Text("not on the device" if c.absent else start, style=_c("dim"))
            else:
                what = Text(
                    _copy_change(before, c, self.notify),
                    style=_c("text") if sel else _c("muted"),
                )
            if c.verdict:
                color = {
                    rewind.SAME: _c("ok"),
                    rewind.VOLATILE: _c("warn"),
                    rewind.DIFFERENT: _c("bad"),
                }.get(c.verdict, _c("muted"))
                what.append(" · ", style=_c("dim"))
                what.append(c.verdict, style=color)
            if c.left_out:
                what.append(f" · {c.left_out}, left out", style=_c("warn"))
            cells.append(what)
            grid.add_row(*cells, style=_sel() if sel else "")
        yield grid


#: Keys of the Versions tab in a run's scope (no base: Before is the base).
HINT_RUN_VERSIONS = "{ } up/down · z zoom · click picks"


def _run_diff_body(
    copies: list[RunCopy], index: int, notify, full: bool
) -> tuple[str, Any]:
    before, copy = copies[0], copies[index]
    if index == 0:
        body: list = []
        if before.version is not None:
            body += [record_text(before.version), Text("")]
        body.append(
            Text(
                "The file at the start point. Pick an After to see what "
                "changed from it.",
                style=_c("dim"),
            )
        )
        return "Before · the start point", Group(*body)
    heading = f"{copy.label} compared with Before"
    if before.version is None or copy.version is None:
        return heading, Text(_copy_change(before, copy), style=_c("dim"))
    versions = [before.version, copy.version]
    _heading, body = version_diff_body(
        "", versions, 1, InspectState(), notify, full=full
    )
    return heading, body


def run_versions_sections(
    scope: str | None, path: str, rec: Any, notify=None
) -> list[Section]:
    """The Versions tab in a run's scope: the recording's copies of
    ``path`` (:func:`recording_copies`) and the selected one's change
    from Before.
    """
    copies = recording_copies(rec, path)
    if not copies:
        return [("", Text("The recording kept no copy of this file.", style=_c("dim")))]
    state = state_for(f"{scope}|{path}")
    index = _run_selected(copies, state)
    sections: list[Section] = [
        ("", RunVersionList(copies, index, notify)),
        ("", Text(HINT_RUN_VERSIONS, style=_c("dim"))),
    ]
    heading, body = _run_diff_body(copies, index, notify, full=False)
    sections.append((heading, body))
    return sections


def step_run_version(scope: str | None, path: str, rec: Any, delta: int) -> bool:
    """``delta`` -1 = up (towards Before), +1 = down. True when it moved."""
    copies = recording_copies(rec, path)
    if not copies:
        return False
    state = state_for(f"{scope}|{path}")
    index = _run_selected(copies, state)
    new = max(0, min(len(copies) - 1, index + delta))
    if new == index:
        return False
    state.copy_index = new
    return True


def select_run_version_row(scope: str | None, path: str, rec: Any, row: int) -> bool:
    """Select the copy on list line ``row`` (0 = Before)."""
    copies = recording_copies(rec, path)
    if not 0 <= row < len(copies):
        return False
    state_for(f"{scope}|{path}").copy_index = row
    return True


def zoom_run_versions(scope: str | None, path: str, rec: Any) -> tuple[str, Any] | None:
    copies = recording_copies(rec, path)
    if not copies:
        return None
    index = _run_selected(copies, state_for(f"{scope}|{path}"))
    return _run_diff_body(copies, index, None, full=True)


# ---------------------------------------------------------------------------
# interaction (keys / clicks) and zoom
# ---------------------------------------------------------------------------


def step_version(path: str, delta: int) -> bool:
    """``delta`` -1 = older, +1 = newer. True when the selection moved."""
    versions = live_versions(path)
    if not versions:
        return False
    state = state_for(path)
    index = _selected_index(versions, state)
    new = max(0, min(len(versions) - 1, index + delta))
    if new == index:
        return False
    state.selected = None if new == len(versions) - 1 else versions[new].name
    return True


def select_version_row(path: str, row: int) -> bool:
    """Select the version on list line ``row`` (0 = the top line). A
    "checked, no change" line selects the version it found unchanged.
    """
    versions = live_versions(path)
    layout = list_layout(versions, load_checks(path, versions))
    if not 0 <= row < len(layout):
        return False
    index = layout[row][1]
    newest = index == len(versions) - 1
    state_for(path).selected = None if newest else versions[index].name
    return True


def toggle_base(path: str) -> str | None:
    """Mark the selected version as the diff base (again: clear). Returns a
    short notice for the user.
    """
    versions = live_versions(path)
    if len(versions) < 2:
        return "Needs two kept versions."
    state = state_for(path)
    selected = versions[_selected_index(versions, state)]
    if state.base == selected.name:
        state.base = None
        return "Base cleared: each version is diffed against the one before."
    state.base = selected.name
    return f"v{selected.number} is the base: pick another version to diff against it."


def _preview_of(key: str, file: Path | None) -> fi.Preview | None:
    if file is None or not file.exists():
        return None
    preview, _pending = preview_for(file, state_for(key).table)
    return preview


def content_file(path: str) -> Path | None:
    versions = live_versions(path)
    if not versions:
        return None
    return versions[_selected_index(versions, state_for(path))].file


def step_table(key: str, file: Path | None, delta: int) -> bool:
    preview = _preview_of(key, file)
    if preview is None or preview.kind != "sqlite" or not preview.tables:
        return False
    names = [t.name for t in preview.tables]
    index = names.index(preview.table) if preview.table in names else 0
    new = max(0, min(len(names) - 1, index + delta))
    if new == index:
        return False
    state_for(key).table = names[new]
    return True


def select_table_row(key: str, file: Path | None, row: int) -> bool:
    preview = _preview_of(key, file)
    if (
        preview is None
        or preview.kind != "sqlite"
        or not 0 <= row < len(preview.tables)
    ):
        return False
    state_for(key).table = preview.tables[row].name
    return True


def zoom_versions(path: str) -> tuple[str, Any] | None:
    versions = live_versions(path)
    if not versions:
        return None
    state = state_for(path)
    index = _selected_index(versions, state)
    heading, body = version_diff_body(path, versions, index, state, None, full=True)
    return heading, body


def zoom_content(
    key: str, file: Path | None, label: str = "", marks: FileMarks | None = None
) -> tuple[str, Any, bool] | None:
    if file is None or not file.exists():
        return None
    name = state_for(key).table
    want = marks.want_rows(name) if marks and name else ()
    preview = fi.preview_file(file, name, row_limit=fi.PREVIEW_ROWS, want_rows=want)
    if preview.kind == "text":
        preview.lines = preview.lines[: fi.PREVIEW_LINES]
    title = f"{file.name} · {label}" if label else file.name
    if preview.kind == "sqlite" and preview.table:
        title += f" · {preview.table}"
        shown = len(preview.rows)
        row_marks = marks.row_marks(preview, shown) if marks else None
        table, _hidden = _rows_table(
            preview.columns, preview.rows, 10_000, True, row_marks
        )
        extra = marked_rows_section(preview, marks, 10_000, shown)
        if extra is not None:
            head = Text("Marked rows", style=f"bold {_c('muted')}")
            return title, Group(head, extra, Text(""), table), True
        return title, table, True
    return title, PreviewRenderable(preview, full=True, marks=marks), False


def zoom_database(
    key: str, file: Path | None, label: str = "", marks: FileMarks | None = None
) -> Any:
    """``z`` on the Content tab of an SQLite file: the database browser
    (a ``DbBrowserModal``; ``None`` for any other file). ``key`` is the
    Content tab's state key; the browser starts on the table the tab shows
    and gets the row's marks inside the database.
    """
    if file is None or not file.exists() or fi.detect_kind(file) != "sqlite":
        return None
    from sandroid.tui.modals.db_browser_modal import DbBrowserModal

    title = f"{file.name} · {label}" if label else file.name
    return DbBrowserModal(
        file,
        title,
        state_for(key).table,
        marks=marks.table_marks() if marks else (),
    )


# ---------------------------------------------------------------------------
# quick look (``v``): one copy of a file nobody watches
# ---------------------------------------------------------------------------


def quicklook_label(path: str) -> str:
    """``quick look 10:42:07`` -- the copy the Content tab shows."""
    from sandroid.core import watchlist_store

    when = watchlist_store.quicklook_time(path)
    return f"quick look {_when(when)}" if when is not None else "quick look"


def quicklook_sections(
    path: str,
    notify=None,
    pulling: bool = False,
    marks: FileMarks | None = None,
) -> list[Section]:
    """The Content tab of a file nobody watches: its quick-look copy."""
    from sandroid.core import watchlist_store

    file = watchlist_store.quicklook_file(path)
    status: list[Section] = []
    if pulling:
        status.append(
            ("", Text("Pulling a fresh copy from the device…", style=_c("warn")))
        )
    if file is None:
        if pulling:
            return status
        msg = Text.assemble(
            ("v", "bold"), (" takes a quick look: one fresh copy, not watched, no versions. ", _c("dim")),
            ("w", "bold"), (" watches the file and keeps every change.", _c("dim")),
        )  # fmt: skip
        return [("", msg)]
    note = Text.assemble(
        ("Quick look: one copy, replaced by the next ", _c("dim")), ("v", "bold"),
        (". ", _c("dim")), ("w", "bold"), (" watches the file to keep versions.", _c("dim")),
    )  # fmt: skip
    label = quicklook_label(path)
    return [
        *status,
        *content_sections_for_file(file, state_for(path), label, notify, marks=marks),
        ("", note),
    ]


class InspectZoomModal(ForensicModal[None]):
    """Full-screen view of one Inspector renderable (diff or content).

    ``wide`` content (a table's rows) keeps its natural width and scrolls
    sideways; a diff is laid out for the modal's width with nothing cut.
    ``/`` finds text in it (every match marked), ``n`` / ``N`` scroll to
    the next / previous line with a match.
    """

    BINDINGS = [
        Binding("j", "scroll_by(1)", "Down", show=False),
        Binding("k", "scroll_by(-1)", "Up", show=False),
        Binding("slash", "search", "Search", show=False),
        Binding("n", "step_match(1)", "Next match", show=False),
        Binding("N", "step_match(-1)", "Previous match", show=False),
    ]

    ENTER_SUBMITS_FROM_INPUT = False  # Enter in the search field submits it

    AUTO_FOCUS = "#izoom-scroll"

    DEFAULT_CSS = """
    InspectZoomModal .modal-container {
        width: 94%;
        height: 90%;
        max-width: 94%;
        max-height: 90%;
    }
    InspectZoomModal #izoom-scroll {
        height: 1fr;
        background: $lens-bg;
        border: solid $lens-rule;
        scrollbar-size: 1 1;
    }
    InspectZoomModal #izoom-body {
        width: 100%;
        height: auto;
    }
    InspectZoomModal #izoom-body.-wide {
        width: auto;
    }
    InspectZoomModal #izoom-input {
        display: none;
        margin: 0;
    }
    InspectZoomModal #izoom-input.-shown {
        display: block;
    }
    """

    def __init__(
        self, title: str, renderable: RenderableType, wide: bool = False
    ) -> None:
        super().__init__()
        self._title = title
        self._renderable = renderable
        self._wide = wide
        self._needle = ""
        #: Rendered line numbers with a match, and the one shown last.
        self._match_lines: list[int] = []
        self._match_at = -1

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-container"):
            yield Label(self._title, classes="modal-title", id="izoom-title")
            with ScrollableContainer(id="izoom-scroll"):
                yield Static(
                    self._renderable,
                    id="izoom-body",
                    classes="-wide" if self._wide else "",
                )
            yield Input(id="izoom-input", placeholder="find text")
            yield KeyHintFooter(
                hints={
                    "default": (
                        "[dim]↑↓/j k scroll  ←→ sideways  / find  n N match  "
                        "Esc close[/dim]"
                    ),
                    "input": "[dim]Enter find  Esc cancel[/dim]",
                }
            )

    def action_scroll_by(self, delta: int) -> None:
        try:
            self.query_one("#izoom-scroll", ScrollableContainer).scroll_relative(
                y=delta, animate=False
            )
        except Exception:
            pass

    # -- search ------------------------------------------------------------------

    def action_search(self) -> None:
        field = self.query_one("#izoom-input", Input)
        field.value = self._needle
        field.set_class(True, "-shown")
        field.focus()
        field.cursor_position = len(field.value)

    def _close_search_field(self) -> None:
        self.query_one("#izoom-input", Input).set_class(False, "-shown")
        self.query_one("#izoom-scroll", ScrollableContainer).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "izoom-input":
            return
        event.stop()
        self._close_search_field()
        self._needle = event.value.strip()
        body = self.query_one("#izoom-body", Static)
        body.update(
            MatchHighlight(self._renderable, [self._needle])
            if self._needle
            else self._renderable
        )
        self._match_lines = []
        self._match_at = -1
        self.call_after_refresh(self._find_matches)

    def _find_matches(self) -> None:
        """The rendered lines holding the search text, then the first one."""
        if not self._needle:
            self._show_title()
            return
        body = self.query_one("#izoom-body", Static)
        width = body.content_region.width or self.size.width
        console = self.app.console
        options = console.options.update_width(max(20, width))
        needle = self._needle.lower()
        lines = console.render_lines(self._renderable, options, pad=False)
        self._match_lines = [
            i
            for i, line in enumerate(lines)
            if needle in "".join(s.text for s in line if not s.control).lower()
        ]
        if self._match_lines:
            self._goto_match(0)
        else:
            self._show_title()
            self.app.notify(f"No match for “{self._needle}”.", timeout=3)

    def action_step_match(self, delta: int) -> None:
        if not self._match_lines:
            if not self._needle:
                self.app.notify("/ finds text in this view.", timeout=3)
            return
        self._goto_match((self._match_at + delta) % len(self._match_lines))

    def _goto_match(self, index: int) -> None:
        self._match_at = index
        y = self._match_lines[index]
        scroll = self.query_one("#izoom-scroll", ScrollableContainer)
        scroll.scroll_to(y=max(0, y - 3), animate=False)
        self._show_title()

    def _show_title(self) -> None:
        title = Text(self._title)
        if self._needle:
            n = len(self._match_lines)
            found = (
                f"line {self._match_at + 1} of {n} with “{self._needle}”"
                if n
                else f"“{self._needle}” not found"
            )
            title.append(f"  ·  {found}", style=_c("warn") if n else _c("dim"))
        self.query_one("#izoom-title", Label).update(title)

    def action_cancel(self) -> None:
        """Esc: close the search field first, then the view (sync: the
        app's Esc calls it directly).
        """
        try:
            shown = self.query_one("#izoom-input", Input).has_class("-shown")
        except Exception:
            shown = False
        if shown:
            self._close_search_field()
            return
        super().action_cancel()


__all__ = [
    "DiffRenderable",
    "FileMarks",
    "InspectState",
    "InspectZoomModal",
    "MarkFound",
    "MarkedRows",
    "PreviewRenderable",
    "RowMarks",
    "TableList",
    "Version",
    "change_text",
    "clear_caches",
    "content_file",
    "content_sections",
    "content_version",
    "load_versions",
    "marked_rows_section",
    "quicklook_label",
    "quicklook_sections",
    "review_content_sections",
    "review_copy",
    "review_diff_body",
    "select_table_row",
    "select_version_row",
    "state_for",
    "step_table",
    "step_version",
    "table_list",
    "table_list_line",
    "toggle_base",
    "value_text",
    "version_summary",
    "versions_sections",
    "zoom_content",
    "zoom_database",
    "zoom_versions",
]
