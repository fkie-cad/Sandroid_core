"""Database browser: ``z`` on the Content tab of an SQLite file.

A full-screen, read-only browser of one pulled database (a watched file's
version, a quick-look copy or a Rewind run copy):

* the table list on the left (rows, views, and the matches of a search);
* the selected table's rows on the right, a page of
  :data:`~sandroid.core.file_inspect.BROWSE_PAGE_ROWS` rows at a time;
* ``s`` the table's schema (columns, CREATE statement, indexes, triggers);
* ``/`` a search through every cell of every table, ``n`` / ``N`` step
  through the matches;
* ``:`` one read-only query (SELECT, read pragmas) on the local copy;
* ``Enter`` one cell in full (long text, JSON, a BLOB as hex);
* AI content marks of the file (``marks``): marked tables say "N marked",
  marked column headers, rows (the row number too) and cells take their
  set's colour; with no search active ``n`` / ``N`` step through the marks
  ("AI mark 2 of 7 · reason"), and Esc on a search goes back to them.

Everything reads a private copy (:class:`~sandroid.core.file_inspect.SqliteBrowser`);
nothing here touches the device or the pulled files. The modal returns the
table it ended on, so the Inspector's Content tab can follow.
"""

from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.console import Group
from rich.style import Style
from rich.table import Table
from rich.text import Text
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.widgets import DataTable, Input, Label, OptionList, Static
from textual.widgets.option_list import Option

from sandroid.core import file_inspect as fi
from sandroid.services import content_marks as cm
from sandroid.tui.modals.base import ForensicModal, KeyHintFooter
from sandroid.tui.themes import lens_palette
from sandroid.tui.widgets.highlight_bar import mark_name_style, mark_style

if TYPE_CHECKING:
    from collections.abc import Iterable

    from textual.app import ComposeResult

logger = logging.getLogger(__name__)

#: Characters of one cell shown in the grid (Enter shows all of it).
CELL_CHARS = 60
#: Bytes of a BLOB shown as hex in the cell view.
CELL_HEX_BYTES = 4096

HINT_GRID = (
    "{ } table  [ ] page  / search  n N match  s schema  : query  Enter cell  Esc close"
)
HINT_GRID_MARKS = (
    "{ } table  [ ] page  / search  n N AI mark or match  s schema  : query  "
    "Enter cell  Esc close"
)
HINT_LIST = "↑↓ table  Enter rows  / search  s schema  : query  Esc close"
HINT_SEARCH = "Enter search all tables  Esc cancel"
HINT_SQL = "Enter run (read-only, on the local copy)  Esc cancel"


def _c(token: str) -> str:
    return str(getattr(lens_palette(), token))


def _mark() -> Style:
    pal = lens_palette()
    return Style(color=pal.bg, bgcolor=pal.warn, bold=True)


@dataclass(frozen=True)
class MarkHit:
    """One AI mark found in the database (the browser steps through them).

    Attributes:
        table: The table (its own spelling).
        row: The row's position in page order (``None``: a table or column
            mark).
        column: The column's index (``None``: a table or row mark).
        slot: The colour slot of the mark's highlight set.
        reason: Why it was marked.
        words: Where, in words (``table users column email row id=42``).
    """

    table: str
    row: int | None
    column: int | None
    slot: int
    reason: str = ""
    words: str = ""


def resolve_marks(
    browser: fi.SqliteBrowser, marks: Iterable[Any]
) -> tuple[list[MarkHit], int]:
    """Place the AI marks in the browser's tables: ``(hits in table-list,
    row and column order, marks not found)``. Rows are found by identity
    (:meth:`~sandroid.core.file_inspect.SqliteBrowser.locate`), so their
    positions match the pages and the search.
    """
    names = [t.name for t in browser.tables]
    folded: dict[str, str] = {}
    for name in names:
        folded.setdefault(name.casefold(), name)
    hits: list[MarkHit] = []
    missing = 0
    for m in marks:
        anchor = getattr(m, "anchor", None) or {}
        table = folded.get(str(anchor.get("table", "")).casefold())
        if table is None:
            missing += 1
            continue
        column = None
        if "column" in anchor:
            info = browser.table(table)
            want = str(anchor["column"]).casefold()
            column = next(
                (
                    i
                    for i, c in enumerate(info.columns if info is not None else [])
                    if str(c).casefold() == want
                ),
                None,
            )
            if column is None:
                missing += 1
                continue
        row = None
        if "row" in anchor:
            row = browser.locate(table, anchor["row"])
            if row is None:
                missing += 1
                continue
        hits.append(
            MarkHit(
                table,
                row,
                column,
                int(getattr(m, "slot", 0) or 0),
                str(getattr(m, "reason", "") or ""),
                cm.mark_words(anchor),
            )
        )
    order = {name: i for i, name in enumerate(names)}
    hits.sort(
        key=lambda h: (
            order.get(h.table, 0),
            -1 if h.row is None else h.row,
            -1 if h.column is None else h.column,
        )
    )
    return hits, missing


def cell_text(
    value: Any,
    column: str = "",
    needle: str = "",
    hit: bool = False,
    mark: Style | None = None,
) -> Text:
    """One grid cell: shortened, a time hint for epoch values, a search
    match marked (the whole cell when the match is inside a BLOB); ``mark``
    colours a cell the AI marked (its row or the cell itself).
    """
    if value is None:
        text = Text("NULL", style=f"italic {_c('dim')}")
        if mark is not None:
            text.stylize(mark)
        return text
    shown = fi.format_value(value)
    if len(shown) > CELL_CHARS:
        shown = shown[: CELL_CHARS - 1] + "…"
    text = Text(shown, style=_c("dim") if isinstance(value, bytes) else "")
    hint = fi.timestamp_hint(value, column)
    if hint:
        text.append(f" ({hint})", style=_c("dim"))
    if mark is not None:
        text.stylize(mark)
    if hit and needle:
        if not text.highlight_words([needle], _mark(), case_sensitive=False):
            text.stylize(_mark())
    return text


def cell_view(value: Any, column: str) -> Group:
    """The whole value of one cell, for the cell zoom."""
    from sandroid.tui.widgets.file_inspect import _hex_dump, _json_tree

    parts: list[Any] = []
    facts = Table.grid(padding=(0, 2))
    facts.add_column(style=_c("dim"), no_wrap=True)
    facts.add_column()
    if value is None:
        facts.add_row("value", Text("NULL", style=f"italic {_c('dim')}"))
        return Group(facts)
    if isinstance(value, bytes):
        import hashlib

        facts.add_row("type", "BLOB")
        facts.add_row("size", f"{len(value):,} bytes")
        facts.add_row("sha256", hashlib.sha256(value).hexdigest())
        parts.append(facts)
        decoded = value.decode("utf-8", errors="replace")
        printable = sum(ch.isprintable() or ch in "\n\t" for ch in decoded)
        if decoded and printable / len(decoded) > 0.85:
            parts.append(Text("\nAs text", style=f"bold {_c('muted')}"))
            parts.append(Text(decoded))
        head = value[:CELL_HEX_BYTES]
        label = (
            f"\nFirst {len(head):,} of {len(value):,} bytes"
            if len(value) > len(head)
            else f"\n{len(value):,} bytes"
        )
        parts.append(Text(label, style=f"bold {_c('muted')}"))
        parts.append(_hex_dump(head, 80))
        return Group(*parts)
    facts.add_row("type", type(value).__name__)
    hint = fi.timestamp_hint(value, column, with_offset=True)
    if hint:
        facts.add_row("time", hint)
    if isinstance(value, str):
        facts.add_row("length", f"{len(value):,} characters")
    parts.append(facts)
    if isinstance(value, str) and value.lstrip()[:1] in ("{", "["):
        try:
            data = json.loads(value)
        except ValueError:
            data = None
        if isinstance(data, (dict, list)):
            parts.append(Text("\nAs JSON", style=f"bold {_c('muted')}"))
            parts.append(_json_tree(data, "$", [10_000]))
            return Group(*parts)
    parts.append(Text(""))
    parts.append(Text(str(value)))
    return Group(*parts)


def schema_view(schema: fi.TableSchema) -> Group:
    """Columns, CREATE statement, indexes and triggers of one table."""
    parts: list[Any] = []
    cols = Table(
        box=None,
        padding=(0, 2),
        header_style=f"bold {_c('muted')}",
        show_edge=False,
        pad_edge=False,
    )
    for name in ("column", "type", "not null", "default", "key"):
        cols.add_column(name, no_wrap=True)
    for name, typ, notnull, default, pk in schema.columns:
        cols.add_row(
            Text(name, style=_c("text")),
            Text(typ or "—", style=_c("muted")),
            "yes" if notnull else "",
            "" if default is None else str(default),
            f"primary {pk}" if pk else "",
        )
    parts.append(Text(f"{schema.name} ({schema.kind})", style=f"bold {_c('title')}"))
    if schema.columns:
        parts.append(cols)
    if schema.sql:
        parts.append(Text("\nCREATE statement", style=f"bold {_c('muted')}"))
        parts.append(Text(schema.sql, style=_c("text")))
    if schema.indexes:
        parts.append(Text("\nIndexes", style=f"bold {_c('muted')}"))
        for name, unique, columns, sql in schema.indexes:
            line = Text(name, style=_c("text"))
            line.append(
                f"  {'unique ' if unique else ''}on {', '.join(columns) or '?'}",
                style=_c("dim"),
            )
            parts.append(line)
            if sql:
                parts.append(Text(f"  {sql}", style=_c("dim")))
    if schema.triggers:
        parts.append(Text("\nTriggers", style=f"bold {_c('muted')}"))
        for name, sql in schema.triggers:
            parts.append(Text(name, style=_c("text")))
            if sql:
                parts.append(Text(f"  {sql}", style=_c("dim")))
    return Group(*parts)


class _Grid(DataTable):
    """The rows: Enter opens the cell (a click only moves the cursor)."""

    BINDINGS = [Binding("enter", "open_cell", "Cell", show=False)]

    def action_open_cell(self) -> None:
        screen = self.screen
        if isinstance(screen, DbBrowserModal):
            screen.open_cell()


class DbBrowserModal(ForensicModal[str | None]):
    """Browse one SQLite file; dismisses with the table it ended on."""

    ENTER_SUBMITS_FROM_INPUT = False  # Enter in the search / query field submits it

    BINDINGS = [
        Binding("left_curly_bracket", "step_table(-1)", "Previous table", show=False),
        Binding("right_curly_bracket", "step_table(1)", "Next table", show=False),
        Binding("left_square_bracket", "step_page(-1)", "Previous page", show=False),
        Binding("right_square_bracket", "step_page(1)", "Next page", show=False),
        Binding("slash", "search", "Search", show=False),
        Binding("n", "step_hit(1)", "Next match", show=False),
        Binding("N", "step_hit(-1)", "Previous match", show=False),
        Binding("s", "toggle_schema", "Schema", show=False),
        Binding("colon", "query", "Query", show=False),
    ]

    AUTO_FOCUS = "#dbb-grid"

    DEFAULT_CSS = """
    DbBrowserModal .modal-container {
        width: 96%;
        height: 92%;
        max-width: 96%;
        max-height: 92%;
        padding: 0 1;
    }
    DbBrowserModal .modal-title {
        height: 1;
        margin-bottom: 0;
    }
    DbBrowserModal #dbb-main {
        height: 1fr;
    }
    DbBrowserModal #dbb-tables {
        width: 32;
        height: 100%;
        border: solid $lens-rule;
        background: $lens-bg;
        scrollbar-size: 1 1;
    }
    DbBrowserModal #dbb-right {
        width: 1fr;
        height: 100%;
        padding-left: 1;
    }
    DbBrowserModal #dbb-head {
        height: 1;
    }
    DbBrowserModal #dbb-grid {
        height: 1fr;
        background: $lens-bg;
        border: solid $lens-rule;
        scrollbar-size: 1 1;
    }
    DbBrowserModal #dbb-schema {
        height: 1fr;
        display: none;
        background: $lens-bg;
        border: solid $lens-rule;
        scrollbar-size: 1 1;
    }
    DbBrowserModal.-schema #dbb-schema {
        display: block;
    }
    DbBrowserModal.-schema #dbb-grid {
        display: none;
    }
    DbBrowserModal #dbb-input {
        display: none;
        margin: 0;
    }
    DbBrowserModal #dbb-input.-shown {
        display: block;
    }
    DbBrowserModal KeyHintFooter {
        margin-top: 0;
    }
    """

    def __init__(
        self,
        file: Path,
        title: str,
        table: str | None = None,
        marks: Iterable[Any] = (),
    ) -> None:
        super().__init__()
        self._file = Path(file)
        self._title = title
        self._want_table = table
        #: AI marks inside the database (``PlacedMark``-like: anchor,
        #: reason, slot); placed on the worker (:func:`resolve_marks`).
        self._marks = [m for m in marks if "table" in (m.anchor or {})]
        self._mark_hits: list[MarkHit] = []
        self._marks_missing = 0
        self._mark_index = -1
        self._browser: fi.SqliteBrowser | None = None
        self._table: str | None = None
        self._offset = 0
        self._columns: list[str] = []
        self._rows: list[tuple] = []
        #: "table" (the rows of ``_table``) or "query" (a query's result).
        self._view = "table"
        self._query: fi.QueryResult | None = None
        self._needle = ""
        self._hits: list[fi.SearchHit] = []
        self._hit_cells: dict[str, set[tuple[int, int]]] = {}
        self._hit_index = -1
        self._hits_capped = False
        self._searching: threading.Event | None = None
        self._last_sql = ""
        self._input_mode = "search"
        self._syncing_list = False
        self._error = ""
        self._closed = False
        #: The running query (a newer one makes an older result stale).
        self._query_token: object | None = None

    # -- layout ----------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-container"):
            yield Label(self._title, classes="modal-title")
            with Horizontal(id="dbb-main"):
                yield OptionList(id="dbb-tables")
                with Vertical(id="dbb-right"):
                    yield Static(
                        Text("Reading the database…", style=_c("muted")),
                        id="dbb-head",
                    )
                    yield _Grid(
                        id="dbb-grid",
                        cursor_type="cell",
                        zebra_stripes=True,
                        show_row_labels=True,
                    )
                    with ScrollableContainer(id="dbb-schema"):
                        yield Static(id="dbb-schema-body")
            yield Input(id="dbb-input")
            grid_hint = HINT_GRID_MARKS if self._marks else HINT_GRID
            yield KeyHintFooter(
                hints={
                    "default": f"[dim]{grid_hint}[/dim]",
                    "list": f"[dim]{HINT_LIST}[/dim]",
                    "input": f"[dim]{HINT_SEARCH}[/dim]",
                }
            )

    def on_mount(self) -> None:
        super().on_mount()
        app = self.app  # the worker thread has no app context of its own
        self.run_worker(lambda: self._open(app), thread=True, name="db_browser_open")

    def on_unmount(self) -> None:
        self._closed = True
        if self._searching is not None:
            self._searching.set()
        if self._browser is not None:
            self._browser.close()
            self._browser = None

    # -- opening ---------------------------------------------------------------

    def _open(self, app) -> None:
        """Worker: copy and open the database, then show the first table.

        Closed meanwhile (a big copy): the copy is deleted right here.
        """
        try:
            browser = fi.SqliteBrowser(self._file)
        except Exception as exc:
            logger.debug("db browser: open failed", exc_info=True)
            try:
                app.call_from_thread(self._show_error, f"Could not open it: {exc}")
            except Exception:
                pass
            return
        if self._closed:
            browser.close()
            return
        hits: list[MarkHit] = []
        missing = 0
        if self._marks:
            try:
                hits, missing = resolve_marks(browser, self._marks)
            except Exception:
                logger.debug("db browser: placing the AI marks failed", exc_info=True)
        try:
            app.call_from_thread(self._opened, browser, hits, missing)
        except Exception:
            browser.close()

    def _opened(
        self,
        browser: fi.SqliteBrowser,
        hits: list[MarkHit] | None = None,
        missing: int = 0,
    ) -> None:
        if self._closed or not self.is_attached:
            browser.close()
            return
        self._browser = browser
        self._mark_hits = list(hits or [])
        self._marks_missing = missing
        names = [t.name for t in browser.tables]
        if not names:
            self._show_error("No tables.")
            return
        self._fill_table_list()
        first = self._want_table if self._want_table in names else None
        self._show_table(first or browser.default_table() or names[0])

    def _show_error(self, message: str) -> None:
        if not self.is_attached:
            return
        self._error = message
        self.query_one("#dbb-head", Static).update(
            Text(message, style=f"bold {_c('bad')}")
        )

    # -- the table list ----------------------------------------------------------

    def _fill_table_list(self) -> None:
        if self._browser is None:
            return
        counts: dict[str, int] = {}
        for hit in self._hits:
            counts[hit.table] = counts.get(hit.table, 0) + 1
        marked: dict[str, list[MarkHit]] = {}
        for mark in self._mark_hits:
            marked.setdefault(mark.table, []).append(mark)
        options = []
        for t in self._browser.tables:
            prompt = Text(t.name, style=_c("text"), no_wrap=True, overflow="ellipsis")
            if t.kind == "virtual":
                detail = "virtual"
            else:
                detail = "?" if t.rows is None else f"{t.rows:,}"
                if t.kind == "view":
                    detail = f"view · {detail}"
            prompt.append(f"  {detail}", style=_c("dim"))
            if marked.get(t.name):
                mine = marked[t.name]
                prompt.append(
                    f"  {len(mine):,} marked", style=mark_name_style(mine[0].slot)
                )
            if counts.get(t.name):
                prompt.append(f"  {counts[t.name]:,} found", style=f"bold {_c('warn')}")
            options.append(Option(prompt, id=t.name))
        tables = self.query_one("#dbb-tables", OptionList)
        self._syncing_list = True
        try:
            tables.clear_options()
            tables.add_options(options)
            self._highlight_in_list(self._table)
        finally:
            self._syncing_list = False

    def _highlight_in_list(self, name: str | None) -> None:
        if self._browser is None or name is None:
            return
        names = [t.name for t in self._browser.tables]
        if name not in names:
            return
        tables = self.query_one("#dbb-tables", OptionList)
        self._syncing_list = True
        try:
            tables.highlighted = names.index(name)
        finally:
            self._syncing_list = False

    def on_option_list_option_highlighted(
        self, event: OptionList.OptionHighlighted
    ) -> None:
        # Only the user's own moves in the list (a refill or a search jump
        # moves the highlight too, and those messages arrive later).
        if self._syncing_list or event.option.id is None:
            return
        if not event.option_list.has_focus:
            return
        if event.option.id != self._table or self._view != "table":
            self._show_table(event.option.id)

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        self.query_one("#dbb-grid", DataTable).focus()

    # -- rows --------------------------------------------------------------------

    def _show_table(self, name: str, offset: int = 0) -> None:
        if self._browser is None:
            return
        self._view = "table"
        self._query = None
        self._query_token = None  # a query still running no longer takes over
        self.set_class(False, "-schema")
        self._table = name
        self._offset = max(0, offset)
        try:
            self._columns, self._rows = self._browser.page(name, self._offset)
            self._error = ""
        except Exception as exc:
            self._columns, self._rows = [], []
            self._error = f"Could not read {name}: {exc}"
        self._highlight_in_list(name)
        self._fill_grid()
        self._update_head()

    def _table_marks(
        self,
    ) -> tuple[dict[int, int], dict[int, int], dict[tuple[int, int], int]]:
        """The shown table's marks as slots: ``(columns, rows, cells)``."""
        cols: dict[int, int] = {}
        rows: dict[int, int] = {}
        cells: dict[tuple[int, int], int] = {}
        if self._view != "table":
            return cols, rows, cells
        for mark in self._mark_hits:
            if mark.table != self._table:
                continue
            if mark.row is None and mark.column is not None:
                cols.setdefault(mark.column, mark.slot)
            elif mark.row is not None and mark.column is None:
                rows.setdefault(mark.row, mark.slot)
            elif mark.row is not None and mark.column is not None:
                cells.setdefault((mark.row, mark.column), mark.slot)
        return cols, rows, cells

    def _fill_grid(self) -> None:
        grid = self.query_one("#dbb-grid", DataTable)
        grid.clear(columns=True)
        if not self._columns:
            return
        mark_cols, mark_rows, mark_cells = self._table_marks()
        for c, name in enumerate(self._columns):
            slot = mark_cols.get(c)
            header = (
                Text(name, style=Style.parse(mark_name_style(slot)) + mark_style(slot))
                if slot is not None
                else Text(name, style=f"bold {_c('muted')}")
            )
            grid.add_column(header, key=None)
        cells = (
            self._hit_cells.get(self._table or "", set())
            if self._view == "table"
            else set()
        )
        base = self._offset if self._view == "table" else 0
        for i, row in enumerate(self._rows):
            pos = base + i
            row_slot = mark_rows.get(pos)
            grid.add_row(
                *(
                    cell_text(
                        value,
                        self._columns[c] if c < len(self._columns) else "",
                        self._needle,
                        (pos, c) in cells,
                        self._mark_of(mark_cells.get((pos, c), row_slot)),
                    )
                    for c, value in enumerate(row)
                ),
                label=Text(
                    str(pos + 1),
                    style=(
                        mark_name_style(row_slot) if row_slot is not None else _c("dim")
                    ),
                ),
            )

    @staticmethod
    def _mark_of(slot: int | None) -> Style | None:
        return mark_style(slot) if slot is not None else None

    def _total_rows(self) -> int | None:
        if self._browser is None or self._table is None:
            return None
        info = self._browser.table(self._table)
        return info.rows if info is not None else None

    def _update_head(self) -> None:
        head = self.query_one("#dbb-head", Static)
        if self._error:
            head.update(Text(self._error, style=f"bold {_c('bad')}"))
            return
        if self._view == "query" and self._query is not None:
            q = self._query
            text = Text("Query", style=f"bold {_c('title')}")
            if q.error:
                text.append(f" · {q.error}", style=f"bold {_c('bad')}")
            else:
                n = len(q.rows)
                text.append(
                    f" · {n:,} row{'s' if n != 1 else ''}"
                    + (f" (the first {n:,})" if q.truncated else ""),
                    style=_c("muted"),
                )
            text.append("  Esc back to the table", style=_c("dim"))
            head.update(text)
            return
        text = Text(self._table or "", style=f"bold {_c('title')}")
        total = self._total_rows()
        shown = len(self._rows)
        if shown:
            first, last = self._offset + 1, self._offset + shown
            of = f" of {total:,}" if total is not None else ""
            text.append(f" · rows {first:,}–{last:,}{of}", style=_c("muted"))
            if total:
                page = self._offset // fi.BROWSE_PAGE_ROWS + 1
                pages = max(1, -(-total // fi.BROWSE_PAGE_ROWS))
                if pages > 1:
                    text.append(f" · page {page} of {pages}", style=_c("muted"))
        else:
            text.append(" · no rows", style=_c("dim"))
        if self.has_class("-schema"):
            text.append(" · schema", style=_c("muted"))
        if not self._needle and self._mark_hits:
            text.append_text(self._marks_words())
        if self._needle:
            n = len(self._hits)
            if self._searching is not None:
                text.append(f" · searching “{self._needle}”…", style=_c("warn"))
            elif n:
                where = f"{self._hit_index + 1} of " if self._hit_index >= 0 else ""
                more = "+" if self._hits_capped else ""
                text.append(
                    f" · “{self._needle}” match {where}{n:,}{more}",
                    style=f"bold {_c('warn')}",
                )
            else:
                text.append(f" · “{self._needle}” not found", style=_c("dim"))
        head.update(text)

    def _marks_words(self) -> Text:
        """`` · AI mark 2 of 7 · reason`` (or how many there are)."""
        text = Text()
        n = len(self._mark_hits)
        if 0 <= self._mark_index < n:
            mark = self._mark_hits[self._mark_index]
            text.append(" · ", style=_c("dim"))
            text.append(
                f"AI mark {self._mark_index + 1} of {n}",
                style=mark_name_style(mark.slot),
            )
            text.append(f" · {mark.reason or mark.words}", style=_c("muted"))
        else:
            text.append(
                f" · {n} AI mark{'s' if n != 1 else ''}, n steps through them",
                style=_c("muted"),
            )
        if self._marks_missing:
            text.append(f" · {self._marks_missing} not found", style=_c("dim"))
        return text

    # -- actions -----------------------------------------------------------------

    def _tables(self) -> list[str]:
        return [t.name for t in self._browser.tables] if self._browser else []

    def action_step_table(self, delta: int) -> None:
        names = self._tables()
        if not names:
            return
        current = names.index(self._table) if self._table in names else 0
        new = max(0, min(len(names) - 1, current + delta))
        if new != current or self._view != "table":
            self._show_table(names[new])

    def action_step_page(self, delta: int) -> None:
        if self._view != "table" or self._table is None:
            return
        total = self._total_rows()
        offset = self._offset + delta * fi.BROWSE_PAGE_ROWS
        if offset < 0 or (total is not None and offset >= total):
            return
        if total is None and delta > 0 and len(self._rows) < fi.BROWSE_PAGE_ROWS:
            return
        self._show_table(self._table, offset)

    def action_toggle_schema(self) -> None:
        if self._browser is None or self._table is None:
            return
        if self._view != "table":
            self._show_table(self._table, self._offset)
        on = not self.has_class("-schema")
        if on:
            try:
                body = schema_view(self._browser.schema(self._table))
            except Exception as exc:
                body = Text(f"Could not read the schema: {exc}", style=_c("bad"))
            self.query_one("#dbb-schema-body", Static).update(body)
        self.set_class(on, "-schema")
        self._update_head()

    def action_search(self) -> None:
        self._open_input("search", self._needle)

    def action_query(self) -> None:
        # Only the editable default of the query field; the query itself runs
        # read-only through the browser's authorizer.
        quoted = '"' + self._table.replace('"', '""') + '"' if self._table else ""
        default = self._last_sql or (
            f"SELECT * FROM {quoted} LIMIT 100"  # nosec B608
            if self._table
            else "SELECT "
        )
        self._open_input("sql", default)

    def _open_input(self, mode: str, value: str) -> None:
        if self._browser is None:
            return
        field = self.query_one("#dbb-input", Input)
        field.placeholder = (
            "find text in every table" if mode == "search" else "SELECT …"
        )
        field.value = value
        field.set_class(True, "-shown")
        field.focus()
        field.cursor_position = len(value)
        self._input_mode = mode
        self.query_one(KeyHintFooter).set_hint(
            "input", f"[dim]{HINT_SEARCH if mode == 'search' else HINT_SQL}[/dim]"
        )
        self.query_one(KeyHintFooter).update_for_widget(field)

    def _close_input(self) -> None:
        field = self.query_one("#dbb-input", Input)
        field.set_class(False, "-shown")
        self.query_one("#dbb-grid", DataTable).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "dbb-input":
            return
        event.stop()
        value = event.value.strip()
        mode = self._input_mode
        self._close_input()
        if mode == "search":
            self._start_search(value)
        else:
            self._run_query(value)

    def action_cancel(self) -> None:
        """Esc: close the field, then the schema / query view, then the
        browser (sync: the app's Esc calls it directly).
        """
        try:
            field = self.query_one("#dbb-input", Input)
        except Exception:
            field = None
        if field is not None and field.has_class("-shown"):
            self._close_input()
            return
        if self.has_class("-schema"):
            self.set_class(False, "-schema")
            self._update_head()
            return
        if self._view == "query" and self._table is not None:
            self._show_table(self._table, self._offset)
            return
        if self._needle and self._mark_hits:
            # A search over AI marks: Esc ends it, n / N step marks again.
            self._start_search("")
            return
        self._dismiss_with_refresh(self._table)

    # j / k (SandroidModal): move the focused grid / list.
    def action_cursor_down(self) -> None:
        focused = self.focused
        if hasattr(focused, "action_cursor_down"):
            focused.action_cursor_down()

    def action_cursor_up(self) -> None:
        focused = self.focused
        if hasattr(focused, "action_cursor_up"):
            focused.action_cursor_up()

    # -- search ------------------------------------------------------------------

    def _start_search(self, needle: str) -> None:
        if self._searching is not None:
            self._searching.set()
        self._needle = needle
        self._hits = []
        self._hit_cells = {}
        self._hit_index = -1
        self._hits_capped = False
        if not needle or self._browser is None:
            self._searching = None
            self._fill_table_list()
            self._refresh_rows_view()
            return
        cancel = threading.Event()
        self._searching = cancel
        self._update_head()
        browser = self._browser

        app = self.app

        def work() -> None:
            try:
                hits, capped = browser.search(needle, cancel)
            except Exception:
                logger.debug("db browser: search failed", exc_info=True)
                hits, capped = [], False
            if not cancel.is_set():
                try:
                    app.call_from_thread(self._search_done, cancel, hits, capped)
                except Exception:
                    pass  # closed meanwhile

        self.run_worker(work, thread=True, name="db_browser_search", exclusive=False)

    def _search_done(
        self, token: threading.Event, hits: list[fi.SearchHit], capped: bool
    ) -> None:
        if token is not self._searching or self._closed:
            return  # an older search, replaced meanwhile, or the browser closed
        self._searching = None
        self._hits = hits
        self._hits_capped = capped
        cells: dict[str, set[tuple[int, int]]] = {}
        for hit in hits:
            cells.setdefault(hit.table, set()).add((hit.row, hit.column))
        self._hit_cells = cells
        self._fill_table_list()
        if hits:
            self._goto_hit(self._first_hit_index())
        else:
            self._refresh_rows_view()

    def _first_hit_index(self) -> int:
        """The first match at or after the current table and page."""
        names = self._tables()
        here = names.index(self._table) if self._table in names else 0
        for i, hit in enumerate(self._hits):
            pos = names.index(hit.table) if hit.table in names else 0
            if (pos, hit.row) >= (here, self._offset if self._view == "table" else 0):
                return i
        return 0

    def _refresh_rows_view(self) -> None:
        if self._view == "table":
            self._fill_grid()
        self._update_head()

    def action_step_hit(self, delta: int) -> None:
        if not self._needle and self._mark_hits:
            self._step_mark(delta)
            return
        if not self._hits:
            if self._needle:
                self.app.notify(f"No match for “{self._needle}”.", timeout=3)
            else:
                self.app.notify("Search first: / finds text in every table.", timeout=3)
            return
        self._goto_hit((self._hit_index + delta) % len(self._hits))

    def _goto_hit(self, index: int) -> None:
        hit = self._hits[index]
        self._hit_index = index
        offset = (hit.row // fi.BROWSE_PAGE_ROWS) * fi.BROWSE_PAGE_ROWS
        if (
            self._view != "table"
            or hit.table != self._table
            or offset != self._offset
            or self.has_class("-schema")
        ):
            self._show_table(hit.table, offset)
        else:
            self._fill_grid()
            self._update_head()
        grid = self.query_one("#dbb-grid", DataTable)
        try:
            grid.move_cursor(row=hit.row - offset, column=hit.column, animate=False)
        except Exception:
            pass
        grid.focus()

    # -- AI marks ----------------------------------------------------------------

    def _step_mark(self, delta: int) -> None:
        n = len(self._mark_hits)
        if self._mark_index < 0:
            index = self._first_mark_index() if delta > 0 else n - 1
        else:
            index = (self._mark_index + delta) % n
        self._goto_mark(index)

    def _first_mark_index(self) -> int:
        """The first mark at or after the current table and page."""
        names = self._tables()
        here = names.index(self._table) if self._table in names else 0
        offset = self._offset if self._view == "table" else 0
        for i, mark in enumerate(self._mark_hits):
            pos = names.index(mark.table) if mark.table in names else 0
            if (pos, mark.row if mark.row is not None else offset) >= (here, offset):
                return i
        return 0

    def _goto_mark(self, index: int) -> None:
        mark = self._mark_hits[index]
        self._mark_index = index
        if mark.row is not None:
            offset = (mark.row // fi.BROWSE_PAGE_ROWS) * fi.BROWSE_PAGE_ROWS
        elif mark.table == self._table and self._view == "table":
            offset = self._offset
        else:
            offset = 0
        if (
            self._view != "table"
            or mark.table != self._table
            or offset != self._offset
            or self.has_class("-schema")
        ):
            self._show_table(mark.table, offset)
        else:
            self._update_head()
        grid = self.query_one("#dbb-grid", DataTable)
        row = mark.row - offset if mark.row is not None else grid.cursor_coordinate.row
        try:
            grid.move_cursor(row=row, column=mark.column or 0, animate=False)
        except Exception:
            pass
        grid.focus()

    # -- query -------------------------------------------------------------------

    def _run_query(self, sql: str) -> None:
        if self._browser is None or not sql:
            return
        self._last_sql = sql
        browser = self._browser
        app = self.app
        token = object()
        self._query_token = token
        self.query_one("#dbb-head", Static).update(
            Text("Running the query…", style=_c("muted"))
        )

        def work() -> None:
            result = browser.query(sql)
            try:
                app.call_from_thread(self._query_done, result, token)
            except Exception:
                pass  # closed meanwhile

        self.run_worker(work, thread=True, name="db_browser_query", exclusive=False)

    def _query_done(self, result: fi.QueryResult, token: object = None) -> None:
        if self._closed or not self.is_attached or token is not self._query_token:
            return  # closed, or a newer query (or a table) replaced it
        self._query_token = None
        self._view = "query"
        self._query = result
        self.set_class(False, "-schema")
        self._columns, self._rows = (result.columns, result.rows)
        self._fill_grid()
        self._update_head()
        if result.error:
            self.app.notify(result.error, severity="warning", timeout=5)

    # -- one cell ----------------------------------------------------------------

    def open_cell(self) -> None:
        """Enter on a cell: its whole value full-screen."""
        from sandroid.tui.widgets.file_inspect import InspectZoomModal

        grid = self.query_one("#dbb-grid", DataTable)
        row, col = grid.cursor_coordinate
        if not (0 <= row < len(self._rows)) or not (0 <= col < len(self._columns)):
            return
        value = self._rows[row][col] if col < len(self._rows[row]) else None
        column = self._columns[col]
        where = (
            f"row {self._offset + row + 1}"
            if self._view == "table"
            else f"query row {row + 1}"
        )
        source = self._table if self._view == "table" else "query"
        self.app.push_screen(
            InspectZoomModal(f"{source} · {where} · {column}", cell_view(value, column))
        )


__all__ = ["DbBrowserModal", "cell_text", "cell_view", "schema_view"]
