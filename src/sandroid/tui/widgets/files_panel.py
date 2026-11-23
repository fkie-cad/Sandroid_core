"""Files lens: one table of live file activity, with watch marks.

One question per screen -- *what is the app writing, and what changed in
it?* -- answered by ONE full-width table, collapsed per file, newest at the
bottom (watched ★ rows that saw no activity stay on top)::

    ★ shared_prefs/consent.xml    -    0x            (watched, idle)
      files/aaid.txt              C    1x  10:40:12
      cache/ · 340 files          CM 412x  10:41:58   (a cache group, Enter/Right opens)
    ★ databases/app.db            CM  11x  10:42:05   (watched, changed: tinted)

**Two views** (``tui.files_view``, Settings > Monitor; ``t`` switches for
the session; REVIEW is always by file). **Changes** (the default): one row
per change -- a :class:`~sandroid.tui.widgets.monitor_view.FileChange`, a
burst of writes that went quiet for 1.5 s, at most 30 s -- of every file,
oldest first, so what changed between two of the analyst's actions sits
between them::

    13:30:14  ★ @de/databases/alarms.db  M  2 writes · first copy as v1
    13:30:18    @de/shared_prefs/x.xml    M  1 write
    13:30:22  ★ @de/databases/alarms.db  M  4 writes in 1.3 s · kept as v3: …
    13:34:50    Note 2 'disable 09:00'
    13:35:01  ★ @de/databases/alarms.db  M  2 writes · kept as v4: …

Columns: time, ★, path, the change's ops, [type], result (``change_words``
plus what the auto-pull after it kept), [identity, highlight]. Notes,
sections and the monitor's lines (restart, lost events) are lines in place,
and ``B`` keeps the whole list (the by-file view jumps to the new
segment). A group folder's changes close together (the same quiet / 30 s
rules) are one row of a moment (``cache/ · 40 files``; Enter opens it); an
atomic save's temp file folds into the final file's change. Each row has
its own table key (``_Row.rid``: path + change seq, :data:`FileChange.seq`
is process-wide and never reused); ``_cursor_key()`` still says the path.
Enter on a change opens the file's Inspector (its whole history) on that
change's kept version, else on its Changes tab with the change marked;
another change of the same file moves that selection. Over the row cap
(``tui.monitor_max_lines``) the oldest rows go in chunks of
:data:`CHANGE_CAP_CHUNK` while following, and a dim top line counts what is
not listed. The redraw tick only appends new rows and redraws the written
files' newest changes when the table is the head of the new list.
**By file**: one row per file with its change count (below).

**Follow** (the Timeline / Network rules, ``follow.py``; the default
"recent" order, and always in the Changes view): a file that changes moves to the bottom and, while *live*,
the cursor sticks to that newest row. ↑, PgUp, Home, a wheel up or a click
on a row above the newest one stop following (the monitor keeps recording),
``End`` resumes, also with a file open in the Inspector (which then follows
the newest row); the caption title says ``live`` or ``scrolled back · 3 new
below · End = live`` (rows that changed since, ★ rows included; no
``live`` while the monitor is off or blind: it records nothing).
The frame title says ``monitor ● on`` / ``monitor ○ off`` for the monitor,
after the modes (``watched only``, ``by name``). The info line is short
(``191 paths + 11 groups · 3 watched · 298 hidden · 262 dropped (cap
500)``) and fitted to the frame: key hints, then hidden / dropped counts,
then the path count go first; filters and lost events stay.

Rows come from the file monitor (``o`` starts/stops it): each
``TASK_OUTPUT``/``source="monitor"`` batch is folded into
:class:`~sandroid.tui.widgets.monitor_view.FileActivity` (tally, per-path
collapse, path rules, mark segments). Watched files -- the Spotlight-Files
watchlist owned by the hidden
:class:`~sandroid.tui.widgets.watchlist_view.WatchlistView` engine -- carry
★ and are pinned on top until they see activity (wildcard patterns
included); a ★ file that changes moves down among the other rows like any
entry (newest last, followed) and keeps its ★ and a light tint of the ★
colour (``WATCHED_TINT``). Details live in the Inspector only (Enter): Summary
(full path, ops with times, processes, watch + last pull), Versions (every
kept pull, newest first; the selected one's structured diff against the
version before it or a marked base), Content (a first look inside the
selected version's local copy) and Events (with the marks as separator
lines) -- see ``file_inspect``. In the Inspector ``{``/``}`` pick an older/
newer version (or the previous/next table on Content) and ``*`` sets the
diff base; these are MainScreen keys bound nowhere else, so they never clash
with the lens's ``<``/``>``/``B`` marks. The Inspector forwards the lens keys
it advertises while it has focus (``lens_shell.Inspector.on_key``).

**Marks** (shell-level, ``MainScreen.marks``, a view over the session
timeline's labels): the global ``B`` drops a timestamped mark ("bookmark";
the time is taken when the key is pressed) and asks for an optional name
(⏎ on an empty name = unnamed, Esc = no mark); ``#`` starts and ``-`` stops
a top-level label, whose start and end are segment boundaries too ("label 7
'x'", "after label 7 (no label)"). The table then
shows only what happened since that mark: counts/ops per segment, rows
without activity in the segment hidden, ★ rows with activity in it among
them (tinted). The idle ★ rows (and patterns) fold into ONE row on top --
``★ 21 watched · idle since mark 3`` -- that ⏎/→ opens and ← folds like a
cache group (a single idle ★ row stays as it is). The everything view
(``A``) folds idle ★ rows only when they flood the table (4 or more never
touched this session: ``★ 20 watched · idle``). ``A`` toggles everything /
since the last mark; ``<``/``>`` step through the segments (before mark 1,
mark 1 → 2, ...). The caption names the segment ("since mark 3 'tap login'
· 10:42:07").

**Path rules** (``tui.files_noise_rules``): by default only OS paths
(``/proc/``, ``/system/``, ``/data/dalvik-cache/``...) and open-only rows are
hidden -- never the app's own data, nor ``/data/local/tmp``. ``cache/`` and
``code_cache/`` collapse into one row per folder (⏎ or → expands, ← folds).
``N`` shows every path raw. ``R`` opens the rule editor (add / remove /
toggle prefix, segment, suffix and glob rules; applies at once, persists in
the config, reset to defaults). The caption counts hidden rows by rule kind.
``M`` hides rows like the selected one: a small chooser (this folder /
parent folder / this file, each with the number of rows it would hide),
for this session only (Enter, listed in ``R`` as "this session") or always
(``a``: a saved hide rule).

**Auto-groups** (``tui.files_auto_group_min``, default 20, 0 = off): many
sibling files touched in one folder fold into one group row like a cache
folder (``…/x.files/ · 445 files``); machine-made names (digits, hex,
UUIDs) fold from 8. Watched, AI-highlighted and identity-hit files keep
their own rows.
With the Inspector open, the cursor on a group row shows its op counts
and time span.

**Atomic writes**: a temp file renamed onto its final file in the same
folder (``x.0.tmp`` -> ``x.0``, ``data.safe.tmp`` -> ``data.safe.bin``)
shows in the final file's row (summed ops and count), not as a second row;
the Inspector names the temp file and Events keep the rename. ``N`` shows
both rows raw. Display only: activity, pulls and results are untouched.

**Paths**: app-relative; the files below an open group show their path
inside it;
sibling rows that must be shortened share one shortened folder prefix.
``.`` shows full paths; the Inspector subtitle and toasts break paths
after a ``/``, never mid-word.

**Row cap** (``tui.monitor_max_lines``, default 500 rows, a group row is
one): rows hidden by a rule go first, then open-only rows, then the oldest
shown rows; watched, AI-highlighted and identity-hit rows never. The
caption says how many were dropped, and the first drop says so once.

**Auto-pull** (``tui.auto_pull_on_change``, default on): a write the monitor
reports for a ★ file pulls it once the writes are quiet (~1.5 s), see
``WatchlistView.note_write``. No polling: with the monitor off and files
watched the caption says "watched files not tracked · o starts".

**Monitor status** (``MonitorWatch`` of the running session): the caption
says what is recorded and how to stop it ("App org.x · 5 proc · following
· o stops", "Path /sdcard · every process", "N events lost"), and replaces
LIVE with "monitor blind since HH:MM:SS · target gone" once the session
records nothing for its app. The watch's timeline lines (app restarted +
gap, exited, events lost) are separators in every file's Events, next to
the marks; Summary "by" counts writes per app process (main, tab_17, gpu).

Keys (on this lens): ``w`` watch/unwatch · ``u`` pull the row · ``U`` pull
all watched · ``/`` filter · ``n`` watch a path or pattern that is not in
the table · ``A`` all / since mark · ``<``/``>`` mark
segments · ``N`` show everything raw (as in the Network lens) · ``R`` path
rules · ``.`` full paths · ``z`` zoom the diff · ``O`` sort (recent / name /
count; by file only) · ``t`` changes / by file · ``M`` hide rows like this
one · ``W`` watched only / all ·
``Home``/``End`` first/last row · ``Ctrl+L`` clear. Only ``w``/``u`` are
shown in the footer (the rest are in ``?``).

**Identity profile** (:mod:`sandroid.services.privacy_scan`): with a profile
active and ``identity.scan = "auto"`` + ``identity.scan_files``, every write
the monitor reports for a row this lens shows (not hidden by a rule, unless
the AI filter lifts it; never ``/proc``, ``/sys``, ``/dev`` and the other OS
folders; not ★ files, whose versions are scanned) goes to
``privacy_scan.queue_file``. Its worker pulls a probe copy (never a version)
and keeps it as the file's quick-look copy only on a hit. A file holding
profile values gets a faint warn tint, is never hidden by a rule, folded
into a group or dropped by the row cap, and -- from
``PRIVACY_COLUMN_MIN_WIDTH`` and once any file has hits -- names the values
in an Identity column. Before that the caption says so in dim words:
``identity: none found yet``, ``identity: 3 queued``, ``identity: paused``
(manual scan) or ``identity: files need the monitor``.

Jump target: ``reveal(path, version=None)`` puts the cursor on a file's row
and opens its Inspector on the Versions tab (the Timeline lens's ``J`` on a
``files/pull`` line).

REVIEW scope (``MainScreen.set_scope(run_dir)``): the same table lists the
run's changed/new/deleted files (from the run's ``RunRecord``, the data the
Runs lens shows) and Enter shows that file's diff for the run.

The inline input (``/`` and ``n``) must swallow Escape itself: the App binds
Escape with ``priority=True`` (quit confirmation), so :class:`_LensInput`
claims the key in ``check_consume_key``, which filters it out of every
ancestor's binding map -- see the same trick in the old Watchlist view.

Thread-safety: EventBus callbacks are marshalled with
``loop.call_soon_threadsafe`` (never ``call_from_thread``, which would
deadlock a publisher on a background thread).
"""

from __future__ import annotations

import functools
import heapq
import itertools
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from rich.style import Style
from rich.table import Table
from rich.text import Text
from textual.binding import Binding
from textual.containers import Horizontal
from textual.widget import Widget
from textual.widgets import Button, DataTable, Input, Static

from sandroid.config.schema import FILES_OS_HIDE
from sandroid.core import watchlist_store
from sandroid.core.adb_utils import (
    canonical_device_path,
    is_valid_package_name,
    watch_path_problem,
)
from sandroid.core.file_diff import is_legacy_markup_line
from sandroid.tui.row_annotations import (
    LENS_FILES,
    AnnotationFeed,
    AnnotationTintMixin,
    registry,
    row_tint,
)
from sandroid.tui.themes import lens_palette
from sandroid.tui.utils.ui_thread import UiDispatcher

from . import file_inspect
from .follow import Follow
from .highlight_bar import (
    HL_WIDTH,
    HighlightBar,
    HighlightView,
    canonical_key,
    escape_markup,
    file_snapshot,
    own_read_events,
)
from .lens_shell import (
    InspectorContent,
    Mark,
    SessionMarks,
    ShellHeader,
    SlashWrap,
    is_shown,
    toast_paths,
)
from .monitor_view import (
    CHANGE_MAX_S,
    CHANGE_QUIET_S,
    COMPANION_DELETES,
    OPS,
    FileActivity,
    FileChange,
    NoiseRule,
    NoiseRules,
    PathActivity,
    SegmentStats,
    app_package,
    app_relative,
    auto_group_folders,
    op_color,
    process_words,
    smart_truncate,
)
from .network_panel import (
    PRIVACY_COLUMN_MIN_WIDTH,
    privacy_annotations,
    privacy_call,
    privacy_caption_word,
    privacy_has_file_hits,
    privacy_service,
    tag_words,
)
from .watchlist_view import RowState, WatchlistView

if TYPE_CHECKING:
    from textual.app import ComposeResult

    from .lens_shell import MarksChanged, ScopeChanged

logger = logging.getLogger(__name__)

#: How often a dirty table is redrawn (monitor batches arrive every ~0.15 s).
_REFRESH_INTERVAL = 0.4

#: Fixed column widths (★, ops, count, last); the path takes the rest. The
#: count fits ``9999x`` exactly and ``94.8kx`` compact (``count_text``).
_W_MARK, _W_OPS, _W_COUNT, _W_LAST = 1, 5, 6, 8
#: The Identity column (values of the identity profile found in the file).
_W_IDENT = 16
#: The type column (``sqlite``, ``xml``, ``zip`` ...: ``FileType.word``).
_W_TYPE = 6


def _c(token: str) -> str:
    """A lens theme token (``"dim"``, ``"warn"`` ...) as a colour, read at
    render time so a theme switch recolours the lens.
    """
    return str(getattr(lens_palette(), token))


#: The row tint of a ★ file that changed (it moved down among the other
#: rows): (lens token, blend amount). The ★'s own colour, lightly.
WATCHED_TINT = ("title", 0.08)


@functools.lru_cache(maxsize=64)
def _bg(colour: str) -> Style:
    """A background-only style (cached: built for every rendered line)."""
    return Style(bgcolor=colour)


#: The ★ colour of a watched file by its pull state (token, bold); others
#: ``title``. Colour, not a symbol, says changed / failed / settling.
_STATE_STAR = {
    RowState.CHANGED: ("warn", True),
    RowState.ERROR: ("bad", True),
    RowState.SETTLING: ("muted", False),
}


def _state_star(state: RowState | None) -> str | None:
    """The ★ style of a watched file in ``state`` (None: the plain ★)."""
    spec = _STATE_STAR.get(state) if state is not None else None
    if spec is None:
        return None
    token, bold = spec
    return f"bold {_c(token)}" if bold else _c(token)


#: A run's file change kind -> its op category (letter and colour).
_REVIEW_OP = {"changed": "modify", "new": "create", "deleted": "delete"}


class _Sep(NamedTuple):
    """A separator line in the Events tab (a mark or a monitor note)."""

    when: datetime
    text: str
    #: ``"mark"`` (a note / section), ``"warning"`` (a monitor restart, exit,
    #: lost events) or ``"note"`` (a followed sub-process): its colour.
    kind: str


#: The style of an Events separator by kind (no rule line, no symbol);
#: ``"older"`` is the Changes view's "N older changes" line.
_SEP_STYLE = {
    "mark": lambda: f"bold {_c('title')}",
    "warning": lambda: f"bold {_c('warn')}",
    "note": lambda: _c("muted"),
    "older": lambda: _c("dim"),
}


def _load_run_record(scope: str):
    """The ``RunRecord`` of the run under review (``scope`` = run directory).

    Same loader as the Runs lens (``run_history.run_dir_for_scope`` +
    ``load_run_dir``); raises ``RunHistoryError`` for an unknown run.
    """
    from sandroid.core import run_history

    run_dir = run_history.run_dir_for_scope(scope)
    if run_dir is None:
        raise run_history.RunHistoryError(f"No run in '{scope}'")
    return run_history.load_run_dir(run_dir)


def render_diff(diff: str | list[str] | None) -> Text:
    """A diff (DiffView's markup lines) as one Rich ``Text``.

    Same size rule as :class:`~sandroid.tui.widgets.diff_view.DiffView`:
    below ``SOFT_LINE_THRESHOLD`` lines everything, else a ``PREVIEW_LINES``
    preview and a pointer to the zoom view (``z``).
    """
    from .diff_view import DiffView

    lines = diff.splitlines() if isinstance(diff, str) else list(diff or [])
    shown = lines
    if len(lines) >= DiffView.SOFT_LINE_THRESHOLD:
        shown = lines[: DiffView.PREVIEW_LINES]
    out = Text()
    for i, line in enumerate(shown):
        line = line.replace("\t", "  ")  # file_diff indents with tabs
        if i:
            out.append("\n")
        out.append_text(diff_line_text(line))
    if len(shown) < len(lines):
        out.append(f"\n… {len(lines)} lines — z for the full diff", style=_c("dim"))
    return out


#: Diff lines are plain text; only legacy SQLite lines of runs / versions
#: recorded before that (``\[[success]INSERT[/success]] ...``,
#: ``file_diff.is_legacy_markup_line``) and display lines that *start* with a
#: style tag carry Rich markup. Anything else -- XML paths such as
#: ``string[@name="k"]``, file content, row values -- must not be parsed as
#: markup (``[@...]`` is a tag to Rich).
_MARKUP_START = re.compile(
    r"\[/?(?:success|warning|error|green|red|yellow|cyan|blue|magenta|bold|dim|"
    r"italic|#[0-9a-fA-F]{3})"
)


def _is_markup(line: str) -> bool:
    return is_legacy_markup_line(line) or bool(_MARKUP_START.match(line.lstrip()))


_LINE_STYLES = (
    (("[ADDED]", "[LINE ADDED]", "[INSERT]", "+"), "ok"),
    (("[DELETED]", "[LINE DELETED]", "[DELETE]", "-"), "bad"),
    (("[UPDATED]", "[UPDATE]"), "warn"),
    (("@@",), "dim"),
)


def diff_line_text(line: str) -> Text:
    """One diff line as ``Text``: a legacy markup line rendered as markup,
    otherwise literal text coloured by its ``[ADDED]``/``[DELETED]``/... tag.
    """
    if _is_markup(line):
        try:
            return Text.from_markup(line)
        except Exception:
            pass
    text = Text(line)
    head = line.lstrip()
    for prefixes, token in _LINE_STYLES:
        if head.startswith(prefixes):
            text.stylize(_c(token))
            break
    return text


def diff_markup(diff: str | list[str]) -> str:
    """A diff as safe Rich markup (plain lines escaped) for the zoom view."""
    from rich.markup import escape

    lines = diff.splitlines() if isinstance(diff, str) else list(diff)
    return "\n".join(line if _is_markup(line) else escape(line) for line in lines)


def count_text(n: int) -> str:
    """A row's change count in at most ``_W_COUNT`` cells, the times sign
    kept: ``812x``, ``9999x``, ``94.8kx``, ``123kx``, ``1.2Mx`` (x = the
    times sign). Exact counts are in the Inspector.
    """
    if n < 10_000:
        return f"{n}×"
    for div, unit in ((1_000, "k"), (1_000_000, "M"), (1_000_000_000, "G")):
        value = n / div
        if round(value, 1) < 100:
            return f"{value:.1f}{unit}×"
        if round(value) < 1_000:
            return f"{round(value)}{unit}×"
    return f"{n // 1_000_000_000}G×"


def _local_time(stamp: Any) -> datetime | None:
    """An ISO time from a pull record as naive host local time."""
    if not isinstance(stamp, str):
        return None
    from sandroid.core import watchlist_store as store

    try:
        return store.local_naive(datetime.fromisoformat(stamp))
    except ValueError:
        return None


def _fmt_time(when: datetime | None) -> str:
    return when.strftime("%H:%M:%S") if when else ""


#: Follow notes this close to the first of a run are one Events line.
FOLLOW_BURST = timedelta(seconds=10)
_FOLLOW_NOTE_RE = re.compile(
    r"^\+ (?P<label>.+?) \(PID \d+\) followed(?: · (?P<gap>.*))?$"
)
_GAP_RE = re.compile(r"gap ≈(\d+(?:\.\d+)?) s")


def collapse_follow_notes(
    notes: list[tuple[datetime, str, str]],
) -> list[tuple[datetime, str, str]]:
    """One line per burst of ``follow`` notes (sub-processes joining).

    A restart brings 4-5 "+ tab_… (PID n) followed" lines; in a file's
    Events they pushed the file's own events down. Consecutive follow notes
    within :data:`FOLLOW_BURST` of the first become "+ N app processes
    followed · tab_17, gpu, … · gap ≤X s" (each process stays in the log).
    """
    out: list[tuple[datetime, str, str]] = []
    run: list[tuple[datetime, str, str]] = []

    def flush() -> None:
        if len(run) == 1:
            out.append(run[0])
        elif run:
            labels, gaps = [], []
            for _when, text, _level in run:
                m = _FOLLOW_NOTE_RE.match(text)
                labels.append(m.group("label") if m else text)
                g = _GAP_RE.search(text)
                if g:
                    gaps.append(float(g.group(1)))
            shown = ", ".join(labels[:4]) + (", …" if len(labels) > 4 else "")
            text = f"+ {len(run)} app processes followed · {shown}"
            if gaps:
                text += f" · gap ≤{max(gaps):.1f} s"
            out.append((run[0][0], text, "follow"))
        run.clear()

    for note in sorted(notes, key=lambda n: n[0]):
        if note[2] == "follow" and (not run or note[0] - run[0][0] <= FOLLOW_BURST):
            run.append(note)
            continue
        flush()
        if note[2] == "follow":
            run.append(note)
        else:
            out.append(note)
    flush()
    return out


def _event_kind(ev) -> tuple:
    """What makes two Events lines the same, apart from their time."""
    return (ev.label, ev.category, ev.via, ev.source, ev.other, ev.process, ev.pid)


def _fmt_span(span: timedelta) -> str:
    """``under 1 s`` / ``4 s`` / ``2 min 5 s`` / ``1 h 3 min``."""
    secs = int(span.total_seconds())
    if secs < 1:
        return "under 1 s"
    if secs < 60:
        return f"{secs} s"
    if secs < 3600:
        return f"{secs // 60} min {secs % 60} s"
    return f"{secs // 3600} h {secs % 3600 // 60} min"


def _fmt_size(size: int | None) -> str:
    if size is None:
        return "?"
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


@dataclass
class _Row:
    """One table row (live or review)."""

    key: str  # full path / pattern
    watched: str | None = None  # the path or pattern watching it
    activity: PathActivity | None = None
    pattern: bool = False
    review_kind: str | None = None  # "changed" / "new" / "deleted"
    review_diff: list[str] | None = None
    #: What the row shows: the whole session, or one mark segment.
    stats: SegmentStats | None = None
    #: A ★ row without activity in the viewed segment (drawn dim).
    dim: bool = False
    #: A collapsed group row: its folder and member rows.
    group: str | None = None
    members: list[_Row] = field(default_factory=list)
    #: 1 for a member row shown below its expanded group.
    depth: int = 0
    #: The folder of the expanded group a member row is shown under (its
    #: path is shown relative to it; None under the idle ★ fold).
    under: str | None = None
    #: The group row folding the idle ★ rows (``group`` is ``IDLE_FOLD``).
    fold: bool = False
    #: A group made by auto-grouping (many touched siblings), not a rule.
    auto: bool = False
    #: Temp files renamed onto this row's file (an atomic write: "x.tmp"
    #: renamed to "x"), shown in this row instead of their own (display
    #: only; see ``atomic_rename_target``).
    folded: list[_Row] = field(default_factory=list)
    #: Changes view: the change this row shows (None: a file row).
    change: FileChange | None = None
    #: Changes view: ``(temp name, temp change)`` of the temp files of an
    #: atomic save folded into this change.
    temps: list[tuple[str, FileChange]] = field(default_factory=list)
    #: Changes view: a line that is no file (a note / section, a monitor
    #: note, the "older changes" line).
    sep: _Sep | None = None
    #: Changes view: a group row's moment id (``folder/`` + seq of its
    #: first change); its open / folded state is keyed by it.
    moment: str | None = None
    #: The table row key when it is not ``key`` (change, moment, separator
    #: rows of the Changes view): see :attr:`rid`.
    row_id: str = ""

    @property
    def rid(self) -> str:
        """The table row key: the path for a by-file row (and every row
        before the Changes view), unique per change / moment / line in it.
        """
        return self.row_id or self.key

    @property
    def group_id(self) -> str | None:
        """The key of this group row's open / folded state (None: no group)."""
        return self.moment or self.group

    @property
    def seq(self) -> int:
        """The newest change sequence number this row shows (0: none)."""
        if self.change is not None:
            return self.change.seq
        if self.moment is not None:
            return max((m.seq for m in self.members), default=0)
        return 0

    @property
    def when(self) -> datetime | None:
        """The time the Changes view orders this row by."""
        if self.sep is not None:
            return self.sep.when
        if self.change is not None:
            return min([self.change.start, *(t.start for _n, t in self.temps)])
        if self.moment is not None:
            return min((m.when for m in self.members if m.when), default=None)
        return None


#: A shared, shortened folder prefix needs this many cells, else a row
#: truncates on its own (``FilesPanel._folder_rooms``).
_MIN_DIR_ROOM = 8


#: Temp names of Chromium's ImportantFileWriter (``base::CreateTemporaryFile
#: InDir``): ``.org.chromium.Chromium.XXXXXX`` (Chrome: ``.com.google.Chrome.``),
#: also with the target's name before the random part.
_CHROMIUM_TEMP_RE = re.compile(
    r"^\.(?:org\.chromium\.Chromium|com\.google\.Chrome)\.(?:.+\.)?[A-Za-z0-9_]{6}$"
)


def atomic_rename_target(act: PathActivity | None) -> str | None:
    """Where the temp file of an atomic write went, else None.

    An atomic write creates ``x.0.tmp`` (``.new``, ``-tmp``, ``-new.bin``,
    ``x.0~``, ``x.0.XXXXXX``, ``.x.0.XXXXXX`` ...), writes it and renames it
    onto ``x.0``. The lens showed two rows for it (about a third of
    Firefox's rows). The temp file folds into its final file's row when it
    was renamed away (and nothing re-created it) within its folder onto a
    name it starts with that is not longer than its own, or when it is
    Chromium's / Chrome's temp file (``.org.chromium.Chromium.XXXXXX``,
    ``.com.google.Chrome.XXXXXX``, also with the target's name before the
    random part). ``prefs.xml`` -> ``prefs.xml.bak`` (a backup) stays a
    row, and so do a restore or swap from another name
    (``backup.prefs.xml`` -> ``prefs.xml``, ``evil.history.db`` ->
    ``history.db``). Only a rename the monitor saw folds anything.
    """
    if act is None:
        return None
    return atomic_target(act.key, act.moved_to)


def atomic_target(src_key: str, moved: str | None) -> str | None:
    """:func:`atomic_rename_target` for a file ``src_key`` renamed onto
    ``moved`` (the Changes view asks it per change: ``FileChange.moved_to``
    stays when a later event re-creates the temp file).
    """
    if not moved:
        return None
    src_dir, _, src = src_key.rpartition("/")
    dst_dir, _, dst = moved.rpartition("/")
    if src_dir != dst_dir or not src or not dst or src == dst:
        return None
    if len(src) < len(dst):
        return None
    stem = dst.lstrip(".").split(".", 1)[0]
    core = src.lstrip(".")
    if stem and core.startswith(stem):
        return moved
    if _CHROMIUM_TEMP_RE.match(src):
        return moved
    return None


def _fold_stats(dest: SegmentStats, temps: list[SegmentStats]) -> SegmentStats:
    """``dest`` with the events of its temp files added (a new object: the
    activity's own stats share their ``ops`` dict). The temp file's
    "renamed away" event is the final file's own rename: counted once.
    """
    out = SegmentStats(dest.count, dict(dest.ops), dest.first, dest.last)
    # An atomic save writes the temp file and renames it onto the final one
    # within one change: the final file's changes, or the temps' if more.
    out.changes = max(dest.changes, sum(t.changes for t in temps))
    for stats in temps:
        for cat, n in stats.ops.items():
            if cat == "rename":
                continue
            out.ops[cat] = out.ops.get(cat, 0) + n
            out.count += n
        if stats.first and (out.first is None or stats.first < out.first):
            out.first = stats.first
        if stats.last and (out.last is None or stats.last > out.last):
            out.last = stats.last
    return out


def _temp_changes(
    changes: list[FileChange], temps: list[_Row]
) -> dict[int, list[tuple[str, FileChange]]]:
    """``{id(change): [(temp name, temp change)]}``: the changes of the
    temp files folded into a row (an atomic save), each with the row's
    change its rename onto the file falls in (the first one ending at or
    after the temp's writes, within :data:`CHANGE_MAX_S`).
    """
    out: dict[int, list[tuple[str, FileChange]]] = {}
    slack = timedelta(seconds=1)
    for temp in temps:
        act = temp.activity
        if act is None:
            continue
        name = temp.key.rpartition("/")[2]
        for tc in act.changes:
            for change in changes:
                if change.end + slack >= tc.end and (
                    (change.start - tc.end).total_seconds() <= CHANGE_MAX_S
                ):
                    out.setdefault(id(change), []).append((name, tc))
                    break
    return out


def change_words(
    change: FileChange, temps: list[tuple[str, FileChange]] | None = None
) -> Text:
    """What one change did, in plain words: ``3 writes in 0.4 s``,
    ``deleted``, ``deleted with its folder``, ``renamed from a.tmp``,
    ``1 write, then deleted``, ``4 writes in 0.3 s, saved via temp file
    x.tmp`` (``temps``: the folded temp files' changes, their writes
    included).
    """
    temps = temps or []
    writes = change.content_writes + sum(t.content_writes for _n, t in temps)
    start = min([change.start, *(t.start for _n, t in temps)])
    seconds = (change.end - start).total_seconds()
    parts: list[tuple[str, str, str]] = []  # (joiner, words, colour token)
    if writes:
        span = f" in {seconds:.1f} s" if seconds >= 0.1 else ""
        parts.append(("", f"{writes} write{'s' if writes != 1 else ''}{span}", "text"))
    if temps:
        names = sorted({n for n, _t in temps})
        words = (
            f"saved via temp file {names[0]}"
            if len(names) == 1
            else f"saved via {len(names)} temp files"
        )
        parts.append((", ", words, "text"))
    elif change.renamed_from:
        name = change.renamed_from.rpartition("/")[2]
        parts.append((", ", f"renamed from {name}", "text"))
    if change.moved_to:
        name = change.moved_to.rpartition("/")[2]
        parts.append((", then ", f"renamed to {name}", "text"))
    if change.deleted:
        words = "deleted with its folder" if change.folder else "deleted"
        parts.append((", then ", words, "bad"))
    if not parts:
        n = change.writes
        parts.append(("", f"{n} write{'s' if n != 1 else ''}", "text"))
    text = Text()
    for i, (joiner, words, color) in enumerate(parts):
        if i:
            text.append(joiner, style=_c("text"))
        text.append(words, style=op_color("delete") if color == "bad" else _c(color))
    return text


def _ops_text(ops: dict[str, int]) -> Text:
    """The ops letters with their counts and a companion's deletes in
    words (``-wal deleted 2x``: SQLite closing the database, no ``D``).
    """
    text = Text()
    for cat, (letter, _color) in OPS.items():
        n = ops.get(cat, 0)
        if n > 0:
            if text:
                text.append("  ")
            text.append(letter, style=op_color(cat))
            text.append(f" {n}×")
    for key in COMPANION_DELETES:
        n = ops.get(key, 0)
        if n > 0:
            if text:
                text.append("  ")
            text.append(f"{key[len('delete') :]} deleted {n}×", style=_c("dim"))
    return text


@dataclass
class _StorePulls:
    """What ``FilesPanel._store_pulls`` read for one file: its versions,
    ``(first write, version index or None for a check)`` per auto-pull, and
    each matched version's outcome (summarised on first use only).
    """

    versions: list[Any]
    #: The store signature they were read at (``_store_pulls``).
    signature: tuple = ()
    stamps: list[tuple[datetime, int | None]] = field(default_factory=list)
    outcomes: dict[int, tuple[str, str]] = field(default_factory=dict)

    def outcome(self, i: int) -> tuple[str, str]:
        """``(kind, text)`` of version ``i`` (``_change_outcomes``)."""
        cached = self.outcomes.get(i)
        if cached is None:
            cached = self.outcomes[i] = _version_outcome(self.versions, i)
        return cached


def _version_outcome(versions: list[Any], i: int) -> tuple[str, str]:
    """``("first", "first copy as v1")``; ``("same", "kept as v7: bytes
    only, same content")`` when its diff is empty (the bytes changed, e.g. a
    WAL checkpoint); else ``("version", "kept as v7: <summary>")`` (also
    when it could not be diffed).
    """
    version = versions[i]
    if i == 0:
        return "first", f"first copy as v{version.number}"
    summary = file_inspect.version_summary(version, versions[i - 1])
    stored = file_inspect.stored_structured(version)
    same = stored.empty if stored is not None else summary == "no change"
    if same:
        return "same", f"kept as v{version.number}: bytes only, same content"
    return "version", f"kept as v{version.number}" + (f": {summary}" if summary else "")


def _hl_key(row: _Row) -> str | None:
    """A row's AI highlight key (canonical path); group/fold/pattern: None."""
    if row.group is not None or row.pattern or row.fold:
        return None
    return canonical_key(row.key)


class FilesSubViewBase(Widget):
    """Shared base of the lens sub-views that still use it (``DiffsView``).

    ``glance_fragment()`` is kept for those callers; the Files lens itself no
    longer has sub-views.
    """

    can_focus = True

    DEFAULT_CSS = """
    FilesSubViewBase {
        layout: vertical;
        height: 1fr;
        background: $lens-bg;
        padding: 0 1;
    }
    FilesSubViewBase .files-subview-placeholder {
        color: $lens-dim;
    }
    """

    _LABEL = "Files"

    def compose(self) -> ComposeResult:
        yield Static(
            f"{self._LABEL} — coming soon",
            classes="files-subview-placeholder",
        )

    def glance_fragment(self) -> str:
        return f"{self._LABEL} —"


class _FilesTable(AnnotationTintMixin, DataTable):
    """The lens table: ``Home``/``End`` move the row cursor.

    DataTable binds them to *horizontal* scrolling (its ``ctrl+home`` is the
    row jump); this table never scrolls sideways, so Home/End jump rows.
    Rows are tinted by their row annotations (``row_annotations``: files
    holding identity-profile values, AI marks), keyed by canonical path.
    """

    annotation_lens = LENS_FILES

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._owner_panel: FilesPanel | None = None

    def annotation_key(self, row_key_value: Any) -> str | None:
        """Row key -> canonical device path (file rows only)."""
        panel = self._owner_panel
        if panel is None:
            panel = next((n for n in self.ancestors if isinstance(n, FilesPanel)), None)
            self._owner_panel = panel
        return panel.annotation_path(row_key_value) if panel is not None else None

    def action_scroll_home(self) -> None:
        self.action_scroll_top()

    def action_scroll_end(self) -> None:
        self.action_scroll_bottom()

    def _panel(self) -> FilesPanel | None:
        parent = self.parent
        return parent if isinstance(parent, FilesPanel) else None

    def _get_row_style(self, row_index: int, base_style):
        """A ★ row that changed (it moved down among the other rows) keeps
        a light tint of the ★ colour -- unless an annotation tints it.
        """
        style = super()._get_row_style(row_index, base_style)
        panel = self._panel()
        if panel is None or row_index < 0 or not panel._watched_active:
            return style
        try:
            from textual.coordinate import Coordinate

            cell = self.coordinate_to_cell_key(Coordinate(row_index, 0))
            key = cell.row_key.value
        except Exception:
            return style
        if key not in panel._watched_active:
            return style
        annotated = self.annotation_key(key)
        if annotated and self._annotation_tint(annotated):
            return style
        return style + _bg(row_tint(WATCHED_TINT[0], WATCHED_TINT[1]))

    def on_resize(self, event) -> None:
        """The table's own width changed (the Inspector closed or opened, a
        terminal resize): re-lay out the columns once this size is final --
        also when the panel's resize refresh ran before the table had it.
        """
        panel = self._panel()
        if panel is not None:
            panel.relayout_if_stale()

    # Moving up stops following the newest row; End resumes (follow.py).

    def _follow(self, live: bool) -> None:
        panel = self._panel()
        if panel is not None:
            panel.set_following(live)

    def action_cursor_up(self) -> None:
        super().action_cursor_up()
        self._follow(False)

    def action_page_up(self) -> None:
        super().action_page_up()
        self._follow(False)

    def action_scroll_top(self) -> None:
        super().action_scroll_top()
        self._follow(False)

    def action_scroll_bottom(self) -> None:
        super().action_scroll_bottom()
        self._follow(True)

    def on_click(self, event) -> None:
        try:
            row = event.style.meta.get("row")
        except Exception:
            row = None
        if isinstance(row, int) and 0 <= row < self.row_count - 1:
            self._follow(False)

    def on_mouse_scroll_up(self, _event) -> None:
        self._follow(False)

    def action_cursor_right(self) -> None:
        """→ opens a cache group row (the table never scrolls sideways)."""
        panel = self._panel()
        if panel is not None and panel.expand_current(True):
            return
        super().action_cursor_right()

    def action_cursor_left(self) -> None:
        """← folds the group of the row (from the group or one of its files)."""
        panel = self._panel()
        if panel is not None and panel.expand_current(False):
            return
        super().action_cursor_left()


def task_app(task: Any) -> str | None:
    """The ``app_name`` a monitor task was registered with (an app, a
    target path or "whole device": check before use).
    """
    name = getattr(task, "app_name", None)
    return name if isinstance(name, str) else None


@functools.lru_cache(maxsize=4096)
def _canonical_path(path: str) -> str:
    return canonical_device_path(path)


def _natural_key(text: str) -> list:
    """``f_2`` before ``f_10`` (digits compare as numbers)."""
    return [
        int(part) if part.isdigit() else part.lower() for part in _DIGITS.split(text)
    ]


_DIGITS = re.compile(r"(\d+)")

#: ``O`` cycles the order of the unpinned rows.
SORT_MODES = ("recent", "name", "count")
#: ``tui.files_view``: one row per change in time order, or one per file.
VIEWS = ("changes", "files")
#: Changes view: when the change rows pass the row cap, this many of the
#: oldest go at once (the top of the list moves now and then, not on every
#: new change).
CHANGE_CAP_CHUNK = 100
#: Changes view: the result column (what the change did, what its pull
#: found) needs this many cells, the path keeps at least ``_MIN_PATH``.
_W_RESULT_MIN = 20
_MIN_PATH = 24


def files_view_setting() -> str:
    """``tui.files_view`` ("changes" when the config is unavailable)."""
    try:
        from sandroid.config import get_config

        view = getattr(get_config().tui, "files_view", "changes")
    except Exception:
        return "changes"
    return view if view in VIEWS else "changes"


#: Group id (and row key) of the one row folding the idle ★ rows.
IDLE_FOLD = "\u2605 idle"
#: Idle ★ rows fold into one row from this many on: in a mark segment (the
#: E2E flood: 20 shared_prefs/*.xml watches without activity buried the
#: segment's real activity) and in the everything view (A), where only a
#: flood of never-touched watches folds.
FOLD_IDLE_IN_SEGMENT = 2
FOLD_IDLE_IN_ALL = 4


class _LensInput(Input):
    """The lens's one inline input: ``/`` filter or ``n`` add-a-path.

    Claims Escape (see module docstring) and hands Shift+←/→ to lens
    navigation while empty.
    """

    BINDINGS = [
        Binding("escape", "cancel_input", "Cancel", show=False),
        Binding("shift+left", "nav_or_select(-1)", show=False),
        Binding("shift+right", "nav_or_select(1)", show=False),
    ]

    mode = "filter"

    def check_consume_key(self, key: str, character: str | None) -> bool:
        if key == "escape":
            return True
        return super().check_consume_key(key, character)

    def action_nav_or_select(self, delta: int) -> None:
        if self.value:
            if delta < 0:
                self.action_cursor_left(select=True)
            else:
                self.action_cursor_right(select=True)
            return
        cycle = getattr(self.screen, "cycle_active_level", None)
        if cycle is not None:
            cycle(delta)

    def action_cancel_input(self) -> None:
        for node in self.ancestors:
            if isinstance(node, FilesPanel):
                node.close_input(cancel=True)
                return


class FilesPanel(Widget):
    """The Files lens (id ``files-panel``); see the module docstring."""

    can_focus = True

    BINDINGS = [
        Binding("w", "toggle_watch", "Watch"),
        Binding("u", "pull", "Pull"),
        Binding("U", "pull_all", "Pull all watched", show=False),
        Binding("v", "quick_look", "Quick look"),
        Binding("V", "quick_look_path", "Quick look at a path…", show=False),
        Binding("slash", "filter", "Filter", show=False),
        Binding("n", "add_path", "Watch a path…", show=False),
        Binding(
            "A",
            "toggle_since_mark",
            "All / since the last note or section",
            show=False,
        ),
        Binding(
            "less_than_sign",
            "step_mark(-1)",
            "Earlier note / section segment",
            show=False,
        ),
        Binding(
            "greater_than_sign",
            "step_mark(1)",
            "Later note / section segment",
            show=False,
        ),
        Binding("N", "toggle_noise", "Show everything (raw)", show=False),
        Binding("H", "cycle_highlight_filter", "AI filter: next set / off", show=False),
        Binding("X", "clear_highlights", "Clear the AI highlights", show=False),
        Binding("R", "noise_rules", "Hide / group rules…", show=False),
        Binding("M", "mute_row", "Hide rows like this one…", show=False),
        Binding("W", "toggle_watched_only", "Watched files only / all", show=False),
        Binding("full_stop", "toggle_full_paths", "Full paths", show=False),
        Binding("z", "zoom", "Zoom (a database: browse it)", show=False),
        Binding("O", "cycle_sort", "Sort: recent / name / count", show=False),
        Binding("t", "toggle_view", "Changes in time order / by file", show=False),
        Binding("ctrl+l", "clear", "Clear activity", show=False),
        Binding(
            "J",
            "open_recording",
            "Open the file's newest recording (In N recordings)",
            show=False,
        ),
    ]

    DEFAULT_CSS = """
    FilesPanel {
        layout: vertical;
        height: 1fr;
        background: #080c18;
    }
    FilesPanel > #files-notice {
        height: 1;
        display: none;
        padding: 0 1;
    }
    FilesPanel > #files-notice.-shown {
        display: block;
    }
    FilesPanel #files-notice-text {
        width: 1fr;
        color: #facc15;
    }
    FilesPanel #files-resume-btn {
        display: none;
        min-width: 20;
        height: 1;
        border: none;
        background: #facc15;
        color: #1f2937;
    }
    FilesPanel #files-resume-btn.-shown {
        display: block;
    }
    FilesPanel > #files-table {
        height: 1fr;
        background: #080c18;
        overflow-x: hidden;
        scrollbar-size-vertical: 1;
    }
    FilesPanel > #files-table > .datatable--cursor {
        background: #11203a;
        color: #e2e8f0;
    }
    FilesPanel > #files-empty {
        height: 1fr;
        content-align: center middle;
        color: #8f9bb3;
        display: none;
    }
    FilesPanel.-empty > #files-table {
        display: none;
    }
    FilesPanel.-empty > #files-empty {
        display: block;
    }
    FilesPanel > #files-input {
        display: none;
        height: 1;
        border: none;
        padding: 0 1;
        background: #0b1628;
    }
    FilesPanel > #files-input.-shown {
        display: block;
    }
    FilesPanel > #files-input-msg {
        display: none;
        height: 1;
        padding: 0 1;
    }
    FilesPanel > #files-input-msg.-shown {
        display: block;
    }
    """

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.activity = FileActivity(
            FileActivity.config_visibility(),
            FileActivity.config_max_paths(),
            rules=NoiseRules.from_config(),
            auto_group_min=FileActivity.config_auto_group_min(),
        )
        #: The row cap never drops watched or AI-highlighted files.
        self.activity.protected = self._protected_key
        #: The one-time notice of the first rows dropped at the cap.
        self._cap_noticed = False
        #: ``W``: only watched files (and patterns).
        self._watched_only = False
        self._filter = ""
        #: The ``n`` prefill: an absolute path typed after it replaces it.
        self._add_prefill = ""
        #: Marks of the session (a copy of ``MainScreen.marks``; a lens
        #: outside a MainScreen keeps its own list).
        self._marks: list[Mark] = []
        self._local_marks = SessionMarks()
        #: Viewed segment: None = everything, n = since mark n (0 = before
        #: the first mark).
        self._segment: int | None = None
        #: The time of a label / mark being named (prompt open; MarksChanged).
        self._pending_mark: datetime | None = None
        #: The pending boundaries (one, or two when the label being named
        #: ends an open one at the same instant: end + start).
        self._pending_times: list[datetime] = []
        #: Expanded group folders.
        self._expanded: set[str] = set()
        #: Hidden rows of the last live redraw, by rule kind / "open-only".
        self._hidden: dict[str, int] = {}
        self._full_paths = False
        self._sort = "recent"
        self._scope: str | None = None
        self._scope_label: str | None = None
        self._review_rows: list[_Row] = []
        self._review_record: Any = None
        self._review_error: str | None = None
        #: A file to inspect (Versions tab) once a run's scope has loaded
        #: ("In N recordings" opened the run).
        self._pending_inspect: str | None = None
        #: The recording copy (version folder) to select once the run of
        #: ``_pending_inspect`` loaded (``reveal`` of a Rewind copy).
        self._pending_copy: str | None = None
        self._rows: list[_Row] = []
        self._dirty = True
        self._path_width = 0
        #: Shown folder -> the cells its shared prefix may take (refresh_rows).
        self._dir_rooms: dict[str, int] = {}
        #: The table width the columns were last laid out for.
        self._layout_width = 0
        #: Keys of the ★ rows with activity in the view (tinted rows).
        self._watched_active: set[str] = set()
        self._notice_kind: str | None = None
        #: ``(when, text, level)`` monitor timeline lines (add_monitor_note).
        self._monitor_notes: list[tuple[datetime, str, str]] = []
        #: Per path: the pulls read from the store (``_store_pulls``); and
        #: the last outcomes built (``_change_outcomes``).
        self._pulls_cache: dict[str, _StorePulls] = {}
        self._outcomes_memo: tuple[tuple, list] | None = None
        self._resume_config: Any = None
        self._event_handlers: list = []
        self._main_loop = None
        self._ui = UiDispatcher()
        #: Follow the newest row (``follow.py``; the "recent" order only) and
        #: the paths that changed since following stopped.
        self._follow = Follow()
        self._new_keys: set[str] = set()
        #: The last refresh put the cursor on the newest row (following).
        self._followed_last = False
        #: Row annotations (privacy, AI marks) of files changed.
        self._privacy_feed = AnnotationFeed(self, LENS_FILES, self._privacy_flush)
        #: (rows, row key -> row): the annotation key of a table row.
        self._row_index: tuple[Any, dict[str, _Row]] = (None, {})
        #: "changes" (one row per change, time order) or "files" (one row
        #: per file): ``tui.files_view``; ``t`` switches for the session.
        self._view = files_view_setting()
        #: Changes view: ``(time, seq)`` of the oldest change row kept under
        #: the row cap (None: all), and the view it was set for
        #: (``_cap_signature``).
        self._cap_from: tuple | None = None
        self._cap_sig: tuple | None = None
        #: Changes view: the newest change seq when following stopped (the
        #: rows after it are "new below").
        self._seq_at_stop = 0
        #: Ctrl+L: notes before it are no lines of the Changes view.
        self._cleared_at: datetime | None = None
        #: The table row (rid) the Inspector shows: which change of the file
        #: in the Changes view (the Inspector key holds the path only).
        self._inspected_rid: str | None = None
        #: Changes view: what the table shows, ``[(rid, signature)]``, and
        #: the layout it was drawn for (the incremental redraw, ``_tick``).
        self._shown: list[str] = []
        self._shown_layout: tuple | None = None
        #: Files written since the last redraw (``refresh_rows``).
        self._touched_since: set[str] = set()
        #: Changes view: shown files with activity but no change (reads,
        #: attributes, new folders): the by-file view lists them.
        self._quiet_files = 0
        #: Per path: ``(signature, {change seq: (kind, text, version)})``,
        #: what the auto-pulls after its changes found (``_pull_outcomes``).
        self._outcome_cache: dict[str, tuple[tuple, dict]] = {}
        #: Per redraw: values computed once per path (privacy tags,
        #: outcomes); cleared at every redraw.
        self._per_redraw: dict[tuple, Any] = {}
        #: AI highlight sets (``highlight_bar``), keyed by canonical path.
        self._hl = HighlightView(LENS_FILES, noun="file", calm=True)
        #: A timer drops the key hint of a new highlight set (calm bar).
        self._hl_hint_timer = False

    # -- compose / mount -----------------------------------------------------

    def compose(self) -> ComposeResult:
        yield HighlightBar("", id="files-highlights")
        with Horizontal(id="files-notice"):
            yield Static("", id="files-notice-text")
            yield Button("Resume monitoring", id="files-resume-btn")
        table: DataTable = _FilesTable(
            id="files-table", cursor_type="row", show_header=False, zebra_stripes=False
        )
        yield table
        yield Static("", id="files-empty")
        # No select-all on focus: the `n` prefill (the app's data directory)
        # is meant to be extended, not replaced by the first key typed.
        yield _LensInput(id="files-input", select_on_focus=False)
        #: Why the ``n`` path was refused (red words under the field).
        yield Static("", id="files-input-msg")
        yield WatchlistView(id="files-watchlist")

    def on_mount(self) -> None:
        self._subscribe_events()
        self._privacy_feed.attach()
        self.set_interval(_REFRESH_INTERVAL, self._tick)
        marks = getattr(self.screen, "marks", None)
        if isinstance(marks, SessionMarks) and len(marks):
            self._set_marks(marks.marks)
        self.refresh_rows()
        self._hl.attach(self, self._redraw_highlights, self._highlight_rows_snapshot)
        try:
            self.app.theme_changed_signal.subscribe(self, self._repaint_for_theme)
        except Exception:
            pass
        try:
            # Textual can resize the table without a Resize event (its full
            # widget map rebuilt between a CSS change and the layout pass):
            # re-check the laid-out width after every layout as well.
            self.screen.screen_layout_refresh_signal.subscribe(
                self, lambda _screen: self.relayout_if_stale()
            )
        except Exception:
            pass
        try:
            from sandroid.config import add_update_listener

            add_update_listener(self._on_config_update)
        except Exception:
            logger.debug("Files lens: no config listener", exc_info=True)

    def _on_config_update(self, keys: frozenset[str]) -> None:
        """A config save (any thread): apply ``tui.files_view``."""
        if "tui.files_view" in keys:
            self._ui.post(self.set_view, files_view_setting())

    def _repaint_for_theme(self, _theme: Any = None) -> None:
        """A live theme switch: rows, bar and caption take the new palette
        (their Rich styles are built from ``lens_palette()`` at render time).
        """
        if self.is_attached:
            self.refresh_rows()

    def on_unmount(self) -> None:
        self._unsubscribe_events()
        self._privacy_feed.detach()
        self._hl.detach()
        try:
            from sandroid.config import remove_update_listener

            remove_update_listener(self._on_config_update)
        except Exception:
            pass

    # -- small accessors -------------------------------------------------------

    @property
    def watchlist(self) -> WatchlistView:
        return self.query_one("#files-watchlist", WatchlistView)

    @property
    def table(self) -> DataTable:
        return self.query_one("#files-table", DataTable)

    @property
    def review(self) -> bool:
        return self._scope is not None

    @staticmethod
    def _monitor_task():
        try:
            from sandroid.services import get_task_service

            svc = get_task_service()
            return bool(svc.is_running("monitor")), svc.get_task("monitor")
        except Exception:
            return False, None

    def _app_root(self) -> str | None:
        """``/data/data/<pkg>/`` of the monitored app, if known.

        Only a package name counts: a Path-mode task is registered under
        its target path (``/data/data/``) and a Whole device task as "whole
        device", neither is an app. A Path-mode target inside one app's
        directory names that app.
        """
        _running, task = self._monitor_task()
        config = getattr(getattr(task, "instance", None), "config", None)
        for name in (
            getattr(config, "app_name", None),
            None if getattr(config, "whole_device", False) else task_app(task),
        ):
            if is_valid_package_name(name):
                return f"/data/data/{name}/"
        target = self._monitor_target_path()
        # canonical_device_path drops the trailing "/": put it back, or the
        # app's own folder (the usual Path target) names no package.
        folder = canonical_device_path(target).rstrip("/") + "/" if target else None
        package = app_package(folder) if folder else None
        return f"/data/data/{package}/" if package else None

    def _monitor_target_path(self) -> str | None:
        """The monitor task's (first) target path in Path mode, else None."""
        _running, task = self._monitor_task()
        config = getattr(getattr(task, "instance", None), "config", None)
        if config is None or getattr(config, "whole_device", False):
            return None
        if getattr(config, "mode", "path") != "path":
            return None
        paths = list(getattr(config, "target_paths", None) or [])
        target = paths[0] if paths else getattr(config, "target_path", None)
        if not isinstance(target, str) or not target.startswith("/"):
            return None
        return target if target.endswith("/") else target + "/"

    def _prefill(self) -> str:
        """What ``n`` and Shift+V start with: the app's directory, else the
        monitored path (Path mode without an app), else nothing.
        """
        return self._own_root() or self._monitor_target_path() or ""

    @staticmethod
    def _selected_package() -> str | None:
        """The app selected in Sandroid (spotlight), monitor or not."""
        try:
            from sandroid.services import get_spotlight_service

            package = get_spotlight_service().get_effective_package()
        except Exception:
            return None
        return package if isinstance(package, str) and package else None

    def _own_root(self) -> str | None:
        """``/data/data/<pkg>/`` of the monitored app, else of the selected
        app (the monitor is off, in Path mode, or the app is stopped).
        """
        root = self._app_root()
        if root:
            return root
        package = self._selected_package()
        return f"/data/data/{package}/" if package else None

    def _absolute(self, path: str) -> str | None:
        if path.startswith("/"):
            return path
        root = self._own_root()
        return root + path if root else None

    def _main_screen(self):
        screen = getattr(self, "screen", None)
        return screen if hasattr(screen, "set_lens_caption") else None

    # -- lens hooks ------------------------------------------------------------

    def focus(self, scroll_visible: bool = True):
        """Focus the table (or this lens while the table is empty)."""
        try:
            table = self.table
            if not self.has_class("-empty"):
                table.focus(scroll_visible)
                return self
        except Exception:
            pass
        return super().focus(scroll_visible)

    def on_lens_activated(self) -> None:
        wl = self._watchlist_or_none()
        if wl is not None:
            wl.reload()
        self._dirty = True
        self.refresh_rows()

    def select_subtab(self, panel_id: str) -> None:
        """Legacy ``open_files_tab(sub_tab=...)`` target: just land on the table.

        ``files-watchlist`` (key ``l``) puts the cursor on the first watched
        row (an idle ★ row or their fold on top, else the first ★ row that
        changed).
        """
        if panel_id == "files-watchlist":
            index = next(
                (i for i, r in enumerate(self._rows) if r.watched or r.fold), 0
            )
            try:
                if self.table.row_count:
                    self.table.move_cursor(row=index, animate=False)
            except Exception:
                pass
        self.focus()

    def on_scope_changed(self, message: ScopeChanged) -> None:
        if message.run_id is None:
            self._pending_inspect = None
            self._pending_copy = None
        self._scope = message.run_id
        self._scope_label = message.label
        self._review_rows = []
        self._review_record = None
        self._review_error = None
        if self._scope is not None:
            self._start_review_load(self._scope)
        else:  # back to LIVE: follow the newest row again
            self._follow.resume()
            self._new_keys.clear()
        self._dirty = True
        self.refresh_rows()
        self.refresh_bindings()
        if self._scope is None:
            # A run's rows load later (``_apply_review`` re-inspects then).
            self._reinspect_in_scope()

    def _reinspect_in_scope(self) -> None:
        """The open Inspector still shows a Files row of the other scope
        (``L`` back to live kept the run's tabs and copies until it was
        closed): show the same file in this scope, else the cursor row.
        """
        ms = self._main_screen()
        if ms is None or not getattr(ms, "inspector_is_open", False):
            return
        key = getattr(ms.inspector_content, "key", None)
        if not (isinstance(key, tuple) and len(key) == 3 and key[0] == "files"):
            return
        if key[1] == (self._scope or "live"):
            return
        path = key[2]
        row = self._path_row(path)
        if row is None and self._scope is None:
            row = self._row_for(path)
        if row is None:
            row = self.current_row()
        if row is None or row.fold:
            ms.close_inspector()
        elif row.group is not None:
            ms.update_inspector(self._group_inspector(row))
        else:
            self._reinspect(row)

    # -- EventBus wiring (non-blocking, thread-safe) ----------------------------

    def _subscribe_events(self) -> None:
        try:
            from sandroid.core.events import EventBus, EventType

            # Thread -> UI hand-off in the UI's contextvars context (see
            # sandroid.tui.utils.ui_thread: a bare loop callback lacks
            # Textual's active_app and its timers raised LookupError).
            self._ui = UiDispatcher.capture()
            self._main_loop = self._ui.loop
            bus = EventBus.get()

            _schedule = self._ui.post

            def _output_cb(event) -> None:
                _schedule(self._on_task_output, event)

            def _lifecycle_cb(event) -> None:
                data = getattr(event, "data", None) or {}
                if data.get("task_name") == "monitor":
                    _schedule(self._on_monitor_lifecycle, event.type)

            for event_type, cb in (
                (EventType.TASK_OUTPUT, _output_cb),
                (EventType.TASK_STARTED, _lifecycle_cb),
                (EventType.TASK_STOPPED, _lifecycle_cb),
            ):
                bus.subscribe(event_type, cb)
                self._event_handlers.append((event_type, cb))
        except Exception as exc:
            logger.debug(f"FilesPanel event subscribe failed: {exc}")

    def _unsubscribe_events(self) -> None:
        try:
            from sandroid.core.events import EventBus

            bus = EventBus.get()
            for event_type, cb in self._event_handlers:
                bus.unsubscribe(event_type, cb)
        except Exception:
            pass
        self._event_handlers = []

    def _on_task_output(self, event) -> None:
        """A monitor batch (source-only match: other tasks never leak in)."""
        if getattr(event, "source", None) != "monitor":
            return
        data = getattr(event, "data", None) or {}
        note = data.get("monitor_note")
        if note:
            self.add_monitor_note(
                note.get("text", ""), note.get("when"), note.get("level", "warning")
            )
        if note or data.get("monitor_status"):
            self._update_caption()  # the caption shows the monitor's scope
        names = data.get("process_names")
        threads = data.get("process_threads")
        if names or threads:
            self.learn_process_names(names or {}, threads)
        batch = data.get("batch")
        if batch:
            self.ingest(batch)

    #: Monitor timeline lines kept for the Events tab.
    _MAX_NOTES = 200

    def add_monitor_note(
        self, text: str, when: datetime | None = None, level: str = "warning"
    ) -> None:
        """A monitor timeline line (restart + gap, exit, lost events).

        Shown as a separator in every file's Events, like a mark.
        """
        if not text:
            return
        self._monitor_notes.append((when or datetime.now(), text, level))
        del self._monitor_notes[: -self._MAX_NOTES]
        self._refresh_inspector()

    def _monitor_watch(self):
        """The running session's ``MonitorWatch`` (None: none / not running)."""
        running, task = self._monitor_task()
        watch = getattr(getattr(task, "instance", None), "watch", None)
        return watch if running and hasattr(watch, "caption") else None

    def learn_process_names(
        self,
        names: dict[int, str],
        threads: dict[int, tuple[int, str]] | None = None,
    ) -> None:
        """Process names the monitor learnt after their events: the rows'
        "pid N" becomes the process's name, "tid N" its thread's process.
        """
        touched = self.activity.learn_names(names, threads)
        if touched:
            self._dirty = True
            self._refresh_inspector(touched)

    def ingest(self, batch, now: datetime | None = None) -> None:
        """Fold a monitor batch in; the table redraws on the next tick."""
        now = now or datetime.now()
        batch = list(batch)
        touched = self.activity.ingest(batch, now=now)
        if self.activity.dropped and not self._cap_noticed:
            self._notice_cap()
        if touched and not self._follow.live:
            self._new_keys.update(touched)
        self._touched_since |= touched
        writes = self.activity.writes
        if writes:
            self._queue_privacy(writes)
        if writes or touched:
            wl = self._watchlist_or_none()
            if wl is not None and wl.has_watches:
                for key, when, _category in writes:
                    act = self.activity.paths.get(key)
                    if act is not None and (act.deleted or act.moved_to or act.is_dir):
                        continue  # gone again by the end of the batch
                    wl.note_write(key, when)
                for key in touched:
                    act = self.activity.paths.get(key)
                    if act is not None and act.events and (act.deleted or act.moved_to):
                        # Gone after an earlier batch's write armed its
                        # auto-pull: that pull would find no file.
                        wl.note_gone(key, act.events[-1].when)
        if touched:
            self._dirty = True
            self._refresh_inspector(touched)

    def _queue_privacy(self, writes) -> None:
        """Hand the batch's writes the lens would show to the privacy scan
        (``privacy_scan.queue_file``; it debounces, dedupes and rate-limits
        on its own worker). UI thread, no I/O.

        Only with an identity profile and the automatic file scan on
        (``wants_file_scan``), only real paths (no ``pipe:``/socket keys),
        never the OS folders (``FILES_OS_HIDE``, also while ``N`` shows
        them), never ★ files (their kept versions are scanned) and only
        rows the lens shows: not hidden by a path rule, open-only or own
        reads -- unless the AI filter lifts the rules for the row. Rows
        that ended the batch deleted, moved away or as a directory are
        skipped like for the ★ auto-pull.
        """
        if not privacy_call("wants_file_scan", False):
            return
        wl = self._watchlist_or_none()
        serial: str | None = None
        looked = False
        queued: set[str] = set()
        for key, when, _category in writes:
            if key in queued or not key.startswith("/"):
                continue
            if key.startswith(FILES_OS_HIDE):
                continue
            act = self.activity.paths.get(key)
            if act is None or act.deleted or act.moved_to or act.is_dir:
                continue
            if wl is not None and wl.watched_by(key) is not None:
                continue  # ★: the auto-pull keeps a version, which is scanned
            if self.activity.hide_reason(
                act, None
            ) is not None and not self._hl.bypass_noise(canonical_key(key)):
                continue
            if not looked:  # the monitored device, once per batch
                looked = True
                _running, task = self._monitor_task()
                serial = getattr(
                    getattr(task, "instance", None), "timeline_serial", None
                )
            queued.add(key)
            privacy_call("queue_file", None, key, when, serial=serial or None)

    def _has_file_hits(self) -> bool:
        """Any file carries identity-profile values (cheap: the service's
        flag, no per-file lookup).
        """
        return privacy_has_file_hits(privacy_service())

    def _privacy_keeper(self):
        """``keep(key)``: file ``key`` holds identity-profile values and
        stands alone (never hidden by a rule, grouped or folded), or None
        while no file has any (one flag check, no per-row lookup).
        """
        return self._key_has_privacy if self._has_file_hits() else None

    def _key_has_privacy(self, key: str) -> bool:
        """File ``key`` carries identity-profile values (cached provider
        lookup, keyed by canonical path).
        """
        provider = privacy_annotations()
        if provider is None:
            return False
        try:
            return bool(provider.file_tags(canonical_key(key)))
        except Exception:
            return False

    def _protected_key(self, key: str) -> bool:
        """A row the cap never drops: watched (★), AI-highlighted or
        holding identity-profile values.
        """
        wl = self._watchlist_or_none()
        if wl is not None and wl.watched_by(key) is not None:
            return True
        if self._hl.lookup(canonical_key(key)):
            return True
        return self._has_file_hits() and self._key_has_privacy(key)

    def _notice_cap(self) -> None:
        """The first rows dropped at ``tui.monitor_max_lines``: say so once."""
        self._cap_noticed = True
        text = (
            f"Files lens at its {self.activity.max_paths}-row limit: hidden rows "
            "are dropped first, watched and AI-highlighted rows never. "
            "tui.monitor_max_lines keeps more."
        )
        logger.info(text)
        try:
            self.app.notify(text, timeout=6, markup=False)
        except Exception:
            pass

    def _on_monitor_lifecycle(self, event_type) -> None:
        from sandroid.core.events import EventType

        if event_type == EventType.TASK_STARTED:
            self.clear_resume_offer()
            if self._notice_kind == "playback":
                self._set_notice(None)
            self._on_monitor_started()
        else:
            # Stopped: no read window can claim a held open any more than
            # now; the undecided ones count as the app's.
            self.activity.settle(force_all=True)
            if self._notice_kind == "backend":
                self._set_notice(None)
        self._dirty = True
        self.refresh_rows()

    def _on_monitor_started(self) -> None:
        """A device clock sample (``monitor-start``) and the session-start
        pulls of the monitored app's watched files, both in the background.
        """
        try:
            from sandroid.core import device_clock

            device_clock.record_async("monitor-start")
        except Exception:
            logger.debug("Files lens: device clock sample failed", exc_info=True)
        wl = self._watchlist_or_none()
        if wl is None:
            return
        root = self._app_root()
        package = root.strip("/").rsplit("/", 1)[-1] if root else None
        wl.pull_session_baselines(package)

    # -- notices (backend fallbacks, Play safety net, resume offer) -------------

    def _set_notice(self, text: str | None, kind: str | None = None) -> None:
        self._notice_kind = kind if text else None
        try:
            self.query_one("#files-notice-text", Static).update(
                Text(text) if text else ""
            )
            self.query_one("#files-notice").set_class(
                bool(text) or self._resume_config is not None, "-shown"
            )
        except Exception:
            pass

    @property
    def notice(self) -> str:
        try:
            return str(self.query_one("#files-notice-text", Static).render())
        except Exception:
            return ""

    def notify_monitor_stopped_for_playback(self) -> None:
        """Rewind's start point load auto-stopped the monitor (app.py callback)."""
        self._set_notice(
            "Monitor stopped: it cannot run while Rewind loads the start point.",
            "playback",
        )
        self.refresh_rows()

    def notify_pid_mode_fallback(self, path: str) -> None:
        """PID mode fell back to path mode (no fanotify on this kernel)."""
        self._set_notice(
            f"PID mode unavailable (no fanotify) — watching {path} by path.", "backend"
        )
        self.refresh_rows()

    def notify_backend_fallback(self, reason: str) -> None:
        """The kprobe backend was unavailable; the monitor uses fsmon."""
        self._set_notice(reason, "backend")
        self.refresh_rows()

    def offer_resume(self, config: Any) -> None:
        """One-click "Resume monitoring" once Play has finished."""
        self._resume_config = config
        target = "?"
        if config is not None:
            if getattr(config, "whole_device", False):
                target = "whole device"
            elif getattr(config, "mode", None) == "pid" and getattr(
                config, "app_name", None
            ):
                target = f"{config.app_name} (pid mode)"
            elif getattr(config, "target_path", None):
                target = config.target_path
        self._set_notice(f"Monitor was stopped for Play — {target}", "playback")
        try:
            self.query_one("#files-resume-btn").set_class(True, "-shown")
        except Exception:
            pass

    def clear_resume_offer(self) -> None:
        self._resume_config = None
        try:
            self.query_one("#files-resume-btn").set_class(False, "-shown")
        except Exception:
            pass
        if self._notice_kind == "playback":
            self._set_notice(None)

    @property
    def resume_offered(self) -> bool:
        return self._resume_config is not None

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "files-resume-btn":
            return
        event.stop()
        try:
            self.app.resume_monitor_after_playback(self._resume_config)
        except Exception:
            logger.warning("Resume monitoring failed", exc_info=True)

    # -- rows ----------------------------------------------------------------------

    def _shown_files(self) -> tuple[dict[str, _Row], list[_Row], bool]:
        """The file selection both views share: ``(pinned, plain,
        grouping)``.

        ``pinned``: the ★ rows (watched files and patterns; a watched file's
        row carries its activity and the viewed segment's stats, None when
        idle). ``plain``: the shown rows of the other files (the ``/``
        filter, ``W``, the AI filter and the hide rules applied; hidden
        rows counted per rule kind in ``self._hidden``). ``grouping``: group
        rules, auto-groups and atomic-save folding apply (not in the raw
        view, ``N``, nor under the AI filter).
        """
        wl = self._watchlist_or_none()
        segment = self._segment
        pinned: dict[str, _Row] = {}
        hidden: dict[str, int] = {}
        grouping = not (self.activity.show_all or self._hl.filter_id())
        plain: list[_Row] = []
        # A file holding profile values stands alone: never hidden by a rule
        # nor folded into a group (one flag check when nothing was found).
        ident = self._privacy_keeper() or (lambda _key: False)

        if wl is not None:
            for path in wl.rows:
                pinned[path] = _Row(key=path, watched=path, dim=segment is not None)
            for pattern in wl.patterns:
                pinned[pattern] = _Row(
                    key=pattern, watched=pattern, pattern=True, dim=segment is not None
                )
        for key, act in self.activity.paths.items():
            watched = wl.watched_by(key) if wl is not None else None
            if (
                watched is not None
                and watched != key
                and key not in wl.rows
                and (act.deleted or act.is_dir or act.moved_to)
            ):
                # A wildcard pattern watches files that exist: not a deleted
                # path or a directory it happens to match.
                watched = None
            stats = act.stats(segment)
            if stats is not None and stats.count == 0 and watched is not None:
                stats = None  # only Sandroid's own reads: still idle
            if watched is not None:
                row = pinned.setdefault(key, _Row(key=key, watched=watched))
                row.activity = act
                if self._hidden_only(stats):
                    stats = None  # only hidden OPEN events: still idle
                row.stats = stats
                row.dim = segment is not None and stats is None
                continue
            if stats is None:
                continue  # nothing in the viewed segment
            row = _Row(key=key, activity=act, stats=stats)
            if not self._matches(row):
                continue
            reason = self.activity.hide_reason(act, segment)
            if (
                reason is not None
                and not self._hl.bypass_noise(canonical_key(key))
                and not ident(key)
            ):
                hidden[reason] = hidden.get(reason, 0) + 1
                continue
            plain.append(row)
        self._hidden = hidden
        return pinned, plain, grouping

    def _grouped(
        self, plain: list[_Row], grouping: bool
    ) -> tuple[dict[str, list[_Row]], list[_Row], set[str]]:
        """``(groups, rest, auto)``: ``plain`` rows by group folder (group
        rules and auto-groups; an AI-highlighted file keeps its row), the
        rows of no group, and the auto-grouped folders.
        """
        groups: dict[str, list[_Row]] = {}
        rest: list[_Row] = []
        auto_min = self.activity.auto_group_min if grouping else 0
        candidates: list[_Row] = []
        ident = self._privacy_keeper() or (lambda _key: False)
        for row in plain:
            key = row.key
            if grouping and ident(key):
                rest.append(row)  # profile values: never in a group
                continue
            folder = self.activity.rules.group_of(key) if grouping else None
            if folder is not None:
                groups.setdefault(folder, []).append(row)
            elif auto_min and not self._hl.lookup(canonical_key(key)):
                candidates.append(row)  # an AI-highlighted file stays a row
            else:
                rest.append(row)
        auto = auto_group_folders((r.key for r in candidates), auto_min)
        for row in candidates:
            folder = row.key.rpartition("/")[0]
            if folder in auto:
                groups.setdefault(folder, []).append(row)
            else:
                rest.append(row)
        return groups, rest, auto

    def _idle_rows(self, idle: list[_Row]) -> list[_Row]:
        """The idle ★ rows on top: one fold row when they flood the table."""
        limit = FOLD_IDLE_IN_ALL if self._segment is None else FOLD_IDLE_IN_SEGMENT
        if len(idle) >= limit and not self._watched_only:
            return [_Row(key=IDLE_FOLD, group=IDLE_FOLD, members=idle, fold=True)]
        return idle

    def _live_rows(self) -> list[_Row]:
        """Idle ★ rows (or their fold) on top, then activity -- cache
        groups and the ★ rows that changed included -- in sort order.

        In a mark segment only rows with activity in it are listed (idle ★
        rows stay; many fold into one ``IDLE_FOLD`` row, see the module doc).
        Rows hidden by a rule are counted per rule kind in ``self._hidden``.
        The Changes view (``tui.files_view``, ``t``): :meth:`_change_rows`.
        """
        if self._view == "changes":
            return self._change_rows()
        pinned, plain, grouping = self._shown_files()
        if grouping:
            plain = self._fold_atomic_renames(plain, pinned, self._privacy_keeper())
        groups, rest, auto = self._grouped(plain, grouping)
        for folder, members in groups.items():
            rest.append(self._group_row(folder, members, auto=folder in auto))

        def recency(row: _Row):
            last = row.stats.last if row.stats else None
            return (last is None, -(last.timestamp() if last else 0), row.key)

        def newest_last(row: _Row):
            last = row.stats.last if row.stats else None
            return (last is not None, last.timestamp() if last else 0, row.key)

        def order(row: _Row):
            if self._sort == "name":
                return _natural_key(app_relative(row.group or row.key))
            if self._sort == "count":
                # Changes first (bursts of writes), raw events break ties.
                stats = row.stats
                changes = stats.changes if stats else 0
                count = stats.count if stats else 0
                return (-changes, -count, *recency(row))
            return newest_last(row)

        pinned_rows = sorted(
            (r for r in pinned.values() if self._matches(r)), key=order
        )
        # A ★ row that changed (activity in the viewed segment) moves among
        # the other rows like any entry (newest last, followed); it keeps
        # its ★ and a highlight tint (``_FilesTable``). Only idle ★ rows
        # stay on top.
        active = [r for r in pinned_rows if r.stats is not None]
        self._watched_active = {r.key for r in active}
        idle = [r for r in pinned_rows if r.stats is None]
        # Idle ★ rows (no activity in the viewed segment / ever) fold into
        # one expandable row: watching 20 prefs files must not push the
        # segment's real activity off the screen.
        rows = self._idle_rows(idle) + sorted(rest + active, key=order)
        out: list[_Row] = []
        for row in rows:
            out.append(row)
            if row.group is not None and row.group in self._expanded:
                for member in sorted(row.members, key=order):
                    member.depth = 1
                    member.under = None if row.fold else row.group
                    out.append(member)
        return out

    # -- the Changes view ------------------------------------------------------------

    def _segment_window(self) -> tuple[datetime | None, datetime | None]:
        """``(from, until)`` of the viewed mark segment (None: open end)."""
        seg = self._segment
        if seg is None:
            return None, None
        times = self.activity.mark_times
        lo = times[seg - 1] if 0 < seg <= len(times) else None
        hi = times[seg] if seg < len(times) else None
        return lo, hi

    def _changes_in_view(self, act: PathActivity | None):
        """``act``'s counted changes in the viewed mark segment, newest first
        (a change across a mark is in the segments on either side). Stops
        at the first change before the segment: changes are kept in time
        order.
        """
        if act is None or not act.changes:
            return
        lo, hi = self._segment_window()
        for change in reversed(act.changes):
            if not change.counted:
                continue
            if hi is not None and change.start >= hi:
                continue
            if lo is not None and change.end < lo:
                break
            yield change

    @staticmethod
    def _change_row(row: _Row, change: FileChange) -> _Row:
        """The Changes view row of ``change`` of ``row``'s file."""
        return _Row(
            key=row.key,
            watched=row.watched,
            activity=row.activity,
            stats=row.stats,
            change=change,
            row_id=f"{row.key}\x1f{change.seq}",
        )

    def _cap_signature(self) -> tuple:
        """What decides which changes the view lists: a change of it lets
        the row cap's boundary go (``_pick_changes``).
        """
        return (
            self._view,
            self._segment,
            self._filter,
            self._watched_only,
            self._hl.filter_id(),
            self.activity.show_all,
            self.activity.max_paths,
        )

    def _pick_changes(self, files: dict[str, _Row]) -> tuple[list, int]:
        """The changes the Changes view builds rows for: ``([(file row,
        change)] oldest first, how many in the view are left out)``.

        Only the newest ones within the row cap (``tui.monitor_max_lines``,
        counted in changes) are picked -- a merge of every file's newest
        changes, so a redraw costs the cap plus the files, not every kept
        change. While following, past the cap the oldest
        :data:`CHANGE_CAP_CHUNK` go at once (the top moves now and then);
        scrolled back the boundary stays (nothing above the viewport goes)
        up to twice the cap, then the oldest go in chunks too. Any change
        of the segment or a filter (:meth:`_cap_signature`) lets the
        boundary go.
        """
        cap = self.activity.max_paths
        chunk = max(1, min(CHANGE_CAP_CHUNK, cap // 5))
        sig = self._cap_signature()
        if sig != self._cap_sig:
            self._cap_sig = sig
            self._cap_from = None
        limit = cap if self._follow.live else 2 * cap

        def pick(bound: tuple | None) -> list:
            def newest_first(row: _Row):
                for change in self._changes_in_view(row.activity):
                    at = (change.start, change.seq)
                    if bound is not None and at < bound:
                        return
                    yield at, row, change

            merged = heapq.merge(
                *(newest_first(row) for row in files.values()),
                key=lambda item: item[0],
                reverse=True,
            )
            return list(itertools.islice(merged, limit + 1))

        picked = pick(self._cap_from)
        if (
            self._cap_from is not None
            and self._follow.live
            and len(picked) < cap - chunk
        ):
            self._cap_from = None  # files gone (cap, clear): list up to the cap
            picked = pick(None)
        if len(picked) > limit:
            keep = limit - chunk
            self._cap_from = picked[keep - 1][0]
            picked = picked[:keep]
        if self._segment is None:
            total = sum(row.activity.change_count for row in files.values())
        else:
            total = sum(
                sum(1 for _c in self._changes_in_view(row.activity))
                for row in files.values()
            )
        picked.reverse()
        return [(row, change) for _at, row, change in picked], max(
            0, total - len(picked)
        )

    def _fold_temp_changes(self, files: dict[str, list[_Row]]) -> None:
        """An atomic save's temp file change (written, then renamed onto its
        final file in the same folder: :func:`atomic_target` of the change's
        rename) folds into the final file's change it belongs to (the first
        one ending at or after it, within :data:`CHANGE_MAX_S`), as in the
        by-file view's ``_temp_changes``. An AI-highlighted temp file keeps
        its rows; a change with no matching final change too.
        """
        slack = timedelta(seconds=1)
        for key in list(files):
            if self._hl.lookup(canonical_key(key)):
                continue
            keep: list[_Row] = []
            for row in files[key]:
                change = row.change
                dest = atomic_target(key, change.moved_to) if change else None
                target = None
                for cand in files.get(dest, []) if dest and dest != key else []:
                    dc = cand.change
                    if (
                        dc is not None
                        and dc.end + slack >= change.end
                        and ((dc.start - change.end).total_seconds() <= CHANGE_MAX_S)
                    ):
                        target = cand
                        break
                if target is None:
                    keep.append(row)
                    continue
                name = key.rpartition("/")[2]
                target.temps.append((name, change))
            files[key] = keep

    def _moments(self, folder: str, rows: list[_Row], auto: bool) -> list[_Row]:
        """The change rows of a group folder (cache, auto-group) cut into
        moments like a file's changes: a change joins the moment when it
        starts within :data:`CHANGE_QUIET_S` of the moment's last write and
        :data:`CHANGE_MAX_S` of its first. A moment of two files or more is
        one group row (Enter opens it); one of a single file stays its
        change rows.
        """
        out: list[_Row] = []
        run: list[_Row] = []

        def flush() -> None:
            if len({r.key for r in run}) < 2:
                out.extend(run)
            else:
                out.append(self._moment_row(folder, list(run), auto))
            run.clear()

        start = end = None
        for row in sorted(rows, key=lambda r: (r.when, r.seq)):
            change = row.change
            if (
                run
                and (change.start - end).total_seconds() <= CHANGE_QUIET_S
                and (change.start - start).total_seconds() <= CHANGE_MAX_S
            ):
                run.append(row)
                end = max(end, change.end)
                continue
            if run:
                flush()
            run.append(row)
            start, end = change.start, change.end
        if run:
            flush()
        return out

    @staticmethod
    def _moment_row(folder: str, members: list[_Row], auto: bool) -> _Row:
        """One group row for a moment of changes in ``folder``."""
        total = SegmentStats()
        for member in members:
            change = member.change
            total.count += change.writes
            total.changes += 1
            for cat, n in change.ops.items():
                total.ops[cat] = total.ops.get(cat, 0) + n
            if total.first is None or change.start < total.first:
                total.first = change.start
            if total.last is None or change.end > total.last:
                total.last = change.end
        moment = f"{folder}/\x1f{members[0].seq}"
        return _Row(
            key=folder + "/",
            stats=total,
            group=folder,
            members=members,
            auto=auto,
            moment=moment,
            row_id=moment,
        )

    def _separator_rows(self) -> list[_Row]:
        """The notes and sections, and the monitor's timeline lines
        (restart + gap, exit, lost events, followed processes), as lines in
        the viewed segment (none from before a Ctrl+L).
        """
        lo, hi = self._segment_window()
        seps = [_Sep(m.when, m.label(), "mark") for m in self._marks]
        seps += [
            _Sep(when, text, "warning" if level == "warning" else "note")
            for when, text, level in collapse_follow_notes(self._notes())
        ]
        out: list[_Row] = []
        seen: set[str] = set()
        for sep in seps:
            if self._cleared_at is not None and sep.when < self._cleared_at:
                continue
            if (lo is not None and sep.when < lo) or (
                hi is not None and sep.when >= hi
            ):
                continue
            rid = f"\x1fsep\x1f{sep.when.isoformat()}\x1f{sep.kind}\x1f{sep.text}"
            if rid in seen:
                continue
            seen.add(rid)
            out.append(_Row(key="", sep=sep, row_id=rid))
        return out

    def _change_rows(self) -> list[_Row]:
        """The Changes view: one row per change (a burst of writes that went
        quiet, :class:`FileChange`) of every shown file, oldest first, with
        the notes / sections and monitor lines in place; idle ★ files on
        top (as in the by-file view). Group folders show a moment's changes
        as one row; atomic-save temp files fold into the final file's
        change. Over the row cap a dim top line counts the older changes.
        """
        pinned, plain, grouping = self._shown_files()
        changed: dict[str, _Row] = {}  # files with a change in the view
        idle: list[_Row] = []
        for row in sorted(pinned.values(), key=lambda r: r.key):
            if not self._matches(row):
                continue
            if not row.pattern and next(self._changes_in_view(row.activity), None):
                changed[row.key] = row
            else:
                row.dim = self._segment is not None
                idle.append(row)
        file_rows = {r.key: r for r in plain}
        quiet = 0  # shown files with activity but no change (reads, attrs)
        for row in plain:
            if next(self._changes_in_view(row.activity), None):
                changed[row.key] = row
            elif not row.pattern:
                quiet += 1
        self._quiet_files = quiet
        picked, older = self._pick_changes(changed)
        files: dict[str, list[_Row]] = {}
        for row, change in picked:
            files.setdefault(row.key, []).append(self._change_row(row, change))
        if grouping:
            self._fold_temp_changes(files)
            files = {k: rows for k, rows in files.items() if rows}
        groups, _rest, auto = self._grouped(
            [file_rows[k] for k in files if k in file_rows], grouping
        )
        grouped = {r.key: folder for folder, rows in groups.items() for r in rows}
        units: list[_Row] = []
        by_folder: dict[str, list[_Row]] = {}
        for key, rows in files.items():
            folder = grouped.get(key)
            if folder is None:
                units.extend(rows)
            else:
                by_folder.setdefault(folder, []).extend(rows)
        for folder, rows in by_folder.items():
            units.extend(self._moments(folder, rows, folder in auto))
        units.sort(key=lambda r: (r.when, r.seq))
        seps = self._separator_rows()
        if older and units:
            first = units[0].when
            seps = [s for s in seps if s.when >= first]
        self._watched_active = {
            r.rid
            for u in units
            for r in ([u, *u.members] if u.moment else [u])
            if r.watched is not None and r.change is not None
        }
        timeline = sorted(
            [*units, *seps],
            key=lambda r: (r.when, 0 if r.sep is not None else 1, r.seq),
        )
        out: list[_Row] = []
        for row in self._idle_rows(idle):
            out.append(row)
            if row.fold and row.group in self._expanded:
                for member in row.members:
                    member.depth = 1
                    member.under = None
                    out.append(member)
        if older:
            text = (
                f"{older:,} older change{'s' if older != 1 else ''} not listed"
                " · t lists by file"
            )
            when = units[0].when if units else None
            out.append(_Row(key="", sep=_Sep(when, text, "older"), row_id="\x1folder"))
        for row in timeline:
            out.append(row)
            if row.moment is not None and row.moment in self._expanded:
                for member in row.members:
                    member.depth = 1
                    member.under = row.group
                    out.append(member)
        return out

    def _hidden_only(self, stats: SegmentStats | None) -> bool:
        """Every event in ``stats`` is of a hidden (verbose) kind -- OPEN
        and the like -- while the raw view (``N``) is off.
        """
        if stats is None or not stats.ops or self.activity.show_all:
            return False
        return all(self.activity.category_mode(c) == "verbose" for c in stats.ops)

    def _fold_atomic_renames(
        self, plain: list[_Row], pinned: dict[str, _Row], keep=None
    ) -> list[_Row]:
        """Fold each atomic write's temp file into its final file's row
        (``atomic_rename_target``): one row per write instead of two.

        Only shown rows fold (both sides passed the filters and rules); an
        AI-highlighted temp file keeps its row, as does one ``keep(key)``
        names (a file holding identity-profile values). The final file's row shows
        the summed ops and counts; its Inspector names the temp file and its
        Events keep the rename. Display only: the activity is untouched.
        """
        by_key = {r.key: r for r in plain}
        out: list[_Row] = []
        for row in plain:
            target = atomic_rename_target(row.activity)
            dest = by_key.get(target) if target else None
            if dest is None and target in pinned and pinned[target].stats is not None:
                dest = pinned[target]
            if (
                dest is None
                or dest is row
                or row.stats is None
                or self._hl.lookup(canonical_key(row.key))
                or (keep is not None and keep(row.key))
            ):
                out.append(row)
                continue
            dest.folded.append(row)
        for dest in [*by_key.values(), *pinned.values()]:
            if dest.folded and dest.stats is not None:
                dest.stats = _fold_stats(
                    dest.stats, [t.stats for t in dest.folded if t.stats]
                )
        return out

    @staticmethod
    def _group_row(folder: str, members: list[_Row], auto: bool = False) -> _Row:
        """One row for a cache folder or an auto-group: summed counts, union
        of ops.
        """
        total = SegmentStats()
        for member in members:
            stats = member.stats
            if stats is None:
                continue
            total.count += stats.count
            total.changes += stats.changes
            for cat, n in stats.ops.items():
                total.ops[cat] = total.ops.get(cat, 0) + n
            if stats.first and (total.first is None or stats.first < total.first):
                total.first = stats.first
            if stats.last and (total.last is None or stats.last > total.last):
                total.last = stats.last
        return _Row(
            key=folder + "/", stats=total, group=folder, members=members, auto=auto
        )

    def _matches(self, row: _Row, *, ai: bool = True) -> bool:
        """The ``/`` filter, ``W`` (watched only) and (``ai``) the AI filter
        (``highlight_bar``).
        """
        if self._watched_only and not self.review and row.watched is None:
            return False
        if ai and not self._hl.passes(_hl_key(row)):
            return False
        if not self._filter:
            return True
        needle = self._filter.lower()
        return needle in row.key.lower()

    def _watchlist_or_none(self) -> WatchlistView | None:
        try:
            return self.watchlist
        except Exception:
            return None

    def _start_review_load(self, scope: str) -> None:
        def work() -> None:
            try:
                record, error = _load_run_record(scope), None
            except Exception as exc:
                record, error = None, str(exc)
            # The recording's copies (Versions tab): read here, not on the UI.
            file_inspect.recording_for(getattr(record, "rec_id", None))
            self._post(self._apply_review, scope, record, error)

        if self.is_running:
            self.run_worker(work, name="files_review_load", thread=True, exclusive=True)
        else:
            work()

    def _post(self, fn, *args) -> None:
        import threading

        if threading.current_thread() is threading.main_thread():
            fn(*args)
            return
        try:
            self.app.call_from_thread(fn, *args)
        except Exception:
            logger.debug("FilesPanel: call_from_thread failed", exc_info=True)

    def _apply_review(self, scope: str, record: Any, error: str | None) -> None:
        if scope != self._scope:
            return  # scope changed while loading
        self._review_record = record
        self._review_error = error
        rows: list[_Row] = []
        wl = self._watchlist_or_none()
        if record is not None:
            from sandroid.core import run_history

            rows = [
                _Row(key=r.path, review_kind=r.kind, review_diff=r.diff)
                for r in run_history.file_diff_rows(record)
            ]
        unique: dict[str, _Row] = {}
        for row in rows:  # a path listed twice keeps its first (changed) entry
            unique.setdefault(row.key, row)
            row.watched = wl.watched_by(row.key) if wl is not None else None
        self._review_rows = list(unique.values())
        self._dirty = True
        self.refresh_rows()
        pending, self._pending_inspect = self._pending_inspect, None
        copy, self._pending_copy = self._pending_copy, None
        if pending:
            if copy:
                self._select_pending_copy(pending, copy)
            self._inspect_pending(pending, unique.get(pending))
        else:
            self._reinspect_in_scope()

    def _select_pending_copy(self, path: str, version: str) -> None:
        """Select the recording's copy ``version`` of ``path`` in this run's
        Versions tab; a plain notice when the run does not list it.
        """
        rec = self._review_rec()
        copies = file_inspect.recording_copies(rec, path) if rec is not None else []
        for i, c in enumerate(copies):
            if c.version is not None and c.version.name == version:
                file_inspect.state_for(f"{self._scope}|{path}").copy_index = i
                return
        self.app.notify(
            "This recording does not list that copy; showing its copies.",
            severity="warning",
            timeout=4,
        )

    def _inspect_pending(self, path: str, row: _Row | None) -> None:
        """The run opened from "In N recordings": ``path`` under the cursor,
        its Inspector on the Versions tab.
        """
        if row is None:
            row = _Row(key=path, review_kind="changed")
        try:
            self.table.move_cursor(row=self.table.get_row_index(path), animate=False)
        except Exception:
            pass
        ms = self._main_screen()
        if ms is None:
            return
        ms.open_inspector(self._inspector_for(row))
        try:
            from .lens_shell import Inspector

            inspector = ms.query_one("#inspector", Inspector)
            names = [name for name, _sections in inspector.content.tabs]
            if "Versions" in names:
                inspector.select_tab(names.index("Versions"))
        except Exception:
            pass

    def _review_rec(self) -> Any:
        """The recording of the run under review (None: not a recording)."""
        return file_inspect.recording_for(getattr(self._review_record, "rec_id", None))

    def _review_title(self) -> str:
        record = self._review_record
        if self._scope_label:
            return self._scope_label
        if record is not None and getattr(record, "label", ""):
            return record.label
        return f"Run {Path(self._scope or '').name}"

    # -- identity profile values (privacy scan) --------------------------------
    #
    # A file holding values of the identity profile gets a faint warn tint and,
    # from PRIVACY_COLUMN_MIN_WIDTH, the value names in an Identity column.
    # The Versions / Content tabs highlight the found text (file_inspect).
    # New hits (scan worker) mark the table dirty, at most once a second.

    def _type_column(self, path_width: int) -> bool:
        """The type column: once a pulled copy has a type (a ★ file's
        version or a quick look) and the path keeps 24 cells beside it.
        """
        if path_width - (_W_TYPE + 2) < 24:
            return False
        wl = self._watchlist_or_none()
        return wl is not None and wl.has_types

    def _type_cell(self, row: _Row) -> Text:
        """``sqlite`` / ``xml`` / ``zip`` ... of the row's newest local copy
        (blank before a pull); in the warning colour when the content does
        not fit the file name (a ``.db`` that is no SQLite database).
        """
        if row.group is not None or row.pattern:
            return Text("")
        wl = self._watchlist_or_none()
        file_type = wl.type_of(row.key) if wl is not None else None
        if file_type is None:
            return Text("")
        style = _c("warn") if file_type.mismatch else _c("dim")
        if row.dim and not file_type.mismatch:
            style = _c("dim")
        return Text(file_type.word or file_type.kind, style=style, no_wrap=True)

    def _privacy_column(self, width: int, path_width: int) -> bool:
        """The Identity column: only once a file carries profile values
        (before that the caption says ``identity: none found yet`` etc.).
        """
        if width < PRIVACY_COLUMN_MIN_WIDTH or path_width - (_W_IDENT + 2) < 24:
            return False
        return self._has_file_hits()

    def _privacy_caption(self, running: bool) -> str | None:
        """The caption's dim words about the privacy scan, or None."""
        word = privacy_caption_word(
            privacy_service(), files=True, monitor_running=running
        )
        return f"[{_c('dim')}]{word}[/]" if word else None

    def _privacy_tags(self, row: _Row) -> list:
        if row.group is not None or row.pattern:
            return []
        provider = privacy_annotations()
        if provider is not None:
            return provider.file_tags(row.key)
        return file_inspect.privacy_tags(row.key)

    def _privacy_cell(self, row: _Row) -> Text:
        """The Identity cell (the row tint comes from the row annotations)."""
        return tag_words(self._privacy_tags(row), _W_IDENT)

    def annotation_path(self, key: Any) -> str | None:
        """The annotation key (canonical path) of table row ``key``; file rows only."""
        rows = self._rows
        owner, index = self._row_index
        if owner is not rows:
            index = {r.rid: r for r in rows}
            self._row_index = (rows, index)
        row = index.get(str(key)) if key is not None else None
        if row is None or row.group is not None or row.pattern or row.sep is not None:
            return None
        return _canonical_path(row.key)

    def _privacy_flush(self, paths: set[str] | None) -> None:
        """Row annotations of ``paths`` (canonical; None: every file) changed:
        redraw the table and the Inspector.
        """
        self._dirty = True
        if is_shown(self):
            self.refresh_rows()
        if paths is None:  # a session switch: every file
            self._refresh_inspector()
            return
        from sandroid.core.adb_utils import device_path_aliases

        touched = set(paths)
        for path in paths:
            touched.update(device_path_aliases(path))
        self._refresh_inspector(touched)

    # -- drawing ------------------------------------------------------------------

    def _tick(self) -> None:
        if not is_shown(self):
            return
        queued = self._privacy_queued()
        changed = queued != getattr(self, "_queued_seen", 0)
        self._queued_seen = queued
        if self._dirty:
            self.refresh_rows(incremental=True)
        elif changed:
            # "identity: N queued" changes without a row change (a probe
            # without hits marks nothing dirty).
            self._update_caption()

    @staticmethod
    def _privacy_queued() -> int:
        """Files waiting for a privacy probe (cheap; 0 without the service)."""
        service = privacy_service()
        try:
            return int(service.pending_files()) if service is not None else 0
        except Exception:
            return 0

    def on_resize(self, _event) -> None:
        self._dirty = True
        self.call_after_refresh(self.refresh_rows)

    def relayout_if_stale(self) -> None:
        """Rebuild the rows when the columns were laid out for another table
        width (the paths are truncated to the path column's width).
        """
        try:
            width = self.table.size.width
        except Exception:
            return
        if width and width != self._layout_width:
            self._dirty = True
            self.call_after_refresh(self.refresh_rows)

    def _cursor_rid(self) -> str | None:
        """The table row key under the cursor (see ``_Row.rid``)."""
        try:
            table = self.table
            if not table.row_count:
                return None
            row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
            return row_key.value
        except Exception:
            return None

    def _cursor_key(self) -> str | None:
        """The path of the row under the cursor (a group: ``folder/``; a
        line of the Changes view: None). The AI context reads it.
        """
        rid = self._cursor_rid()
        if rid is None:
            return None
        row = self._row_index[1].get(rid)
        if row is None:
            return rid
        return row.key if row.sep is None else None

    @property
    def follow_applies(self) -> bool:
        """Follow the newest row: the live table in the "recent" order (the
        Changes view is always in time order).
        """
        return not self.review and (self.changes_view or self._sort == "recent")

    @property
    def following(self) -> bool:
        return self._follow.live

    def set_following(self, live: bool) -> None:
        """Stop following (a move up) or resume it (End: the newest row).

        End always resumes, also with a file open in the Inspector: while
        live the Inspector follows the newest row.
        """
        if live:
            changed = self._follow.resume()
            self._new_keys.clear()
            if changed or self.follow_applies:
                self.refresh_rows()
        else:
            changed = self._follow.stop()
            if changed:  # a 2nd ↑ keeps what arrived since the first
                self._new_keys.clear()
                self._seq_at_stop = self._newest_seq()
        if changed:
            self._update_caption()

    def current_row(self) -> _Row | None:
        rid = self._cursor_rid()
        if rid is None:
            return None
        rows, index = self._row_index
        if rows is self._rows:
            return index.get(rid)
        return next((r for r in self._rows if r.rid == rid), None)

    def _ensure_columns(self, table: DataTable) -> None:
        """Fit the columns to the table width.

        When it gets narrow (beside the Inspector at 100 columns) the count
        goes first -- the time of the last change is the more useful of the
        two -- then the time too.
        """
        if self.changes_view:
            self._ensure_change_columns(table)
            return
        width = table.size.width or self.size.width or 100
        self._layout_width = table.size.width
        base = _W_MARK + _W_OPS + 2 * 3 + 1  # + cell padding, scrollbar
        path_width = width - base
        columns = ["mark", "path", "ops"]
        if path_width - (_W_COUNT + 2) - (_W_LAST + 2) >= 20:
            columns += ["count", "last"]
            path_width -= _W_COUNT + 2 + _W_LAST + 2
        elif path_width - (_W_LAST + 2) >= 16:
            columns += ["last"]
            path_width -= _W_LAST + 2
        elif path_width - (_W_COUNT + 2) >= 16:
            columns += ["count"]
            path_width -= _W_COUNT + 2
        if self._type_column(path_width):
            columns.insert(2, "type")
            path_width -= _W_TYPE + 2
        if self._privacy_column(width, path_width):
            columns.append("ident")
            path_width -= _W_IDENT + 2
        if self._hl.show_column(width) and path_width - (HL_WIDTH + 2) >= 30:
            columns.append("hl")
            path_width -= HL_WIDTH + 2
        path_width = max(8, path_width)
        current = [str(c.value) for c in table.columns]
        if path_width == self._path_width and current == columns:
            return
        self._path_width = path_width
        table.clear(columns=True)
        widths = {
            "mark": _W_MARK,
            "path": path_width,
            "ops": _W_OPS,
            "count": _W_COUNT,
            "last": _W_LAST,
            "ident": _W_IDENT,
            "hl": HL_WIDTH,
            "type": _W_TYPE,
        }
        for key in columns:
            label = "" if key == "mark" else key
            table.add_column(label, width=widths[key], key=key)

    @property
    def changes_view(self) -> bool:
        """The table lists changes (``tui.files_view``; never in REVIEW)."""
        return self._view == "changes" and not self.review

    def _ensure_change_columns(self, table: DataTable) -> None:
        """The Changes view's columns: time · ★ · path · ops · [type] ·
        result · [ident · hl]. Narrow, the result goes first, then the time.
        """
        width = table.size.width or self.size.width or 100
        self._layout_width = table.size.width
        avail = width - (_W_MARK + _W_OPS + 2 * 3 + 1)  # + cell padding, scrollbar
        columns = ["mark", "path", "ops"]
        widths = {"mark": _W_MARK, "ops": _W_OPS}
        if avail - (_W_LAST + 2) >= _MIN_PATH:
            columns.insert(0, "time")
            widths["time"] = _W_LAST
            avail -= _W_LAST + 2
        if self._type_column(avail):
            columns.append("type")
            widths["type"] = _W_TYPE
            avail -= _W_TYPE + 2
        tail = []
        if self._privacy_column(width, avail):
            tail.append("ident")
            widths["ident"] = _W_IDENT
            avail -= _W_IDENT + 2
        if self._hl.show_column(width) and avail - (HL_WIDTH + 2) >= 30:
            tail.append("hl")
            widths["hl"] = HL_WIDTH
            avail -= HL_WIDTH + 2
        path_width = max(8, avail)
        if avail - (_W_RESULT_MIN + 2) >= _MIN_PATH:
            path_width = max(_MIN_PATH, avail * 9 // 20)
            result = avail - path_width - 2
            if result < _W_RESULT_MIN:
                path_width, result = avail - _W_RESULT_MIN - 2, _W_RESULT_MIN
            columns.append("result")
            widths["result"] = result
        columns += tail
        widths["path"] = path_width
        current = [str(c.value) for c in table.columns]
        if path_width == self._path_width and current == columns:
            return
        self._path_width = path_width
        table.clear(columns=True)
        self._shown = []
        for key in columns:
            label = "" if key == "mark" else key
            table.add_column(label, width=widths[key], key=key)

    def _change_ops(self, row: _Row) -> Text:
        """The ops of one change (its temp files' writes in): ``C M R D``."""
        ops: dict[str, int] = dict(row.change.ops) if row.change else {}
        for _name, temp in row.temps:
            for cat, n in temp.ops.items():
                if cat != "rename":  # the temp's rename is the save itself
                    ops[cat] = ops.get(cat, 0) + n
        text = Text()
        for cat in OPS:
            if ops.get(cat):
                text.append(OPS[cat][0], style=op_color(cat) or OPS[cat][1])
        return text

    def _pull_outcomes(self, row: _Row) -> dict[int, tuple[str, str, str | None]]:
        """``{change seq: (kind, text, version)}`` of the auto-pulls after
        ``row``'s file's changes (``_change_outcomes``), read once per redraw
        and only for a file with pulls (watched, or kept versions): the
        store is read only when its signature changed.
        """
        memo_key = ("outcomes", row.key)
        cached = self._per_redraw.get(memo_key)
        if cached is not None:
            return cached
        act = row.activity
        out: dict[int, tuple[str, str, str | None]] = {}
        probe = _Row(key=row.key, activity=act, watched=row.watched)
        if act is not None and act.changes and self._unpulled_text(probe) is None:
            pulls = self._store_pulls(row.key)  # one store read per redraw
            sig = (
                id(act),
                act.change_count,
                act.changes[-1].end,
                act.changes[-1].writes,
                pulls.signature,
            )
            hit = self._outcome_cache.get(row.key)
            if hit is not None and hit[0] == sig:
                out = hit[1]
            else:
                out = {
                    change.seq: (kind, text, version)
                    for change, kind, text, version in self._change_outcomes(
                        probe, pulls
                    )
                    if kind
                }
                self._outcome_cache.pop(row.key, None)
                self._outcome_cache[row.key] = (sig, out)
                while len(self._outcome_cache) > 256:
                    self._outcome_cache.pop(next(iter(self._outcome_cache)))
        self._per_redraw[memo_key] = out
        return out

    def _settling(self, row: _Row) -> bool:
        """The row's ★ file waits for its auto-pull (writes not quiet yet)."""
        wl = self._watchlist_or_none()
        info = wl.rows.get(row.key) if wl is not None else None
        return info is not None and info.state == RowState.SETTLING

    def _result_cell(self, row: _Row) -> Text:
        """What the change did and what the auto-pull after it found:
        ``2 writes · kept as v3: alarm_templates ~1``; ``pulling…`` on the
        newest change of a ★ file still settling.
        """
        change = row.change
        text = Text(no_wrap=True, overflow="ellipsis")
        if change is None:
            return text
        text.append_text(change_words(change, row.temps))
        kind, words, _version = self._pull_outcomes(row).get(change.seq, ("", "", None))
        if kind == "version":
            text.append(f" · {words}", style=_c("ok"))
        elif kind in ("same", "first"):
            text.append(f" · {words}", style=_c("muted"))
        elif (
            row.watched is not None
            and row.activity is not None
            and row.activity.changes
            and row.activity.changes[-1] is change
            and self._settling(row)
        ):
            text.append(" · pulling…", style=_c("muted"))
        return text

    def _memo(self, kind: str, row: _Row, fn) -> Any:
        """``fn(row)`` once per path per redraw (privacy tags, type)."""
        key = (kind, row.key)
        if key not in self._per_redraw:
            self._per_redraw[key] = fn(row)
        return self._per_redraw[key]

    def _row_cells(self, row: _Row, columns: list[str]) -> list[Text]:
        """The cells of ``row`` for ``columns`` (both views)."""
        if self.changes_view:
            cells = self._change_cells(row, columns)
        else:
            mark, path, ops, count, last = self._cells(row)
            cells = {
                "mark": mark,
                "path": path,
                "ops": ops,
                "count": count,
                "last": last,
            }
        for col in columns:
            if col in cells:
                continue
            if row.sep is not None:
                cells[col] = Text("")
            elif col == "ident":
                cells[col] = self._memo("ident", row, self._privacy_cell)
            elif col == "hl":
                cells[col] = self._hl_cell(row)
            elif col == "type":
                cells[col] = self._memo("type", row, self._type_cell)
            else:
                cells[col] = Text("")
        return [cells[c] for c in columns]

    def _change_cells(self, row: _Row, columns: list[str]) -> dict[str, Text]:
        """The Changes view's cells of a change, moment, line or idle ★ row."""
        empty = Text("")
        if row.sep is not None:
            sep = row.sep
            line = Text(sep.text, style=_SEP_STYLE[sep.kind](), no_wrap=True)
            line.overflow = "ellipsis"
            when = Text(
                _fmt_time(sep.when) if sep.kind != "older" else "",
                style=_SEP_STYLE[sep.kind](),
            )
            return {"time": when, "mark": empty, "path": line, "ops": empty}
        if row.change is None and row.moment is None:
            # An idle ★ row (or their fold): as in the by-file view.
            mark, path, ops, _count, _last = self._cells(row)
            return {"time": empty, "mark": mark, "path": path, "ops": ops}
        when = Text(_fmt_time(row.when), style=_c("dim"))
        if row.moment is not None:
            stats = row.stats or SegmentStats()
            ops = Text()
            for letter, color in stats.op_letters():
                ops.append(letter, style=color)
            n = len(row.members)
            result = Text(f"{n} changes", style=_c("dim"), no_wrap=True)
            if stats.first and stats.last:
                span = (stats.last - stats.first).total_seconds()
                if span >= 0.1:
                    result.append(f" in {span:.1f} s", style=_c("dim"))
            return {
                "time": when,
                "mark": empty,
                "path": self._path_cell(row),
                "ops": ops,
                "result": result,
            }
        cells = {
            "time": when,
            "mark": self._mark_cell(row),
            "path": self._path_cell(row),
            "ops": self._change_ops(row),
        }
        if "result" in columns:
            cells["result"] = self._result_cell(row)
        return cells

    def _foreign_package(self, row: _Row) -> str | None:
        """The package to show in front of a short path, or None.

        In REVIEW every app path names its package (a run diffs the whole
        device); live, paths outside the monitored (else selected) app do,
        and every app path while no app is selected or the monitor watches
        the whole device (``@de/databases/x.db`` could be any app's).
        """
        package = app_package(row.key)
        if package is None:
            return None
        if row.review_kind is not None or self._whole_device():
            return package
        root = self._own_root()
        own = app_package(root) if root else None
        return package if own is None or package != own else None

    def _whole_device(self) -> bool:
        """The monitor task's config watches the whole device (its
        ``whole_device``), running or stopped: its rows stay. ``False``
        without a monitor task or for a config without that setting.
        """
        _running, task = self._monitor_task()
        config = getattr(getattr(task, "instance", None), "config", None)
        return bool(getattr(config, "whole_device", False))

    def _idle_label(self) -> str:
        """``idle since Note 3`` / ``idle Note 1 to Section 2`` / ``idle``
        (no notes or sections).
        """
        seg, marks = self._segment, self._marks
        if seg is None or not marks:
            return "idle"
        if seg == 0:
            return f"idle before {marks[0].label()}"
        if seg >= len(marks):
            return f"idle since {marks[seg - 1].label()}"
        return f"idle {marks[seg - 1].label()} to {marks[seg].label()}"

    def _fold_cell(self, row: _Row) -> Text:
        """``★ 21 watched · idle since Note 3`` (shortest form on a narrow
        table: ``★ 21 watched · idle``, ``★ 21 idle``).
        """
        n = len(row.members)
        idle = self._idle_label()
        for tail in (f" watched · {idle}", " watched · idle", " idle"):
            if 2 + len(str(n)) + len(tail) <= self._path_width:
                break
        text = Text(no_wrap=True, overflow="ellipsis")
        text.append("★ ", style=_c("title"))
        text.append(str(n), style=_c("screen"))
        text.append(tail, style=_c("dim"))
        return self._open_word(row, text)

    def _open_word(self, row: _Row, text: Text) -> Text:
        """`` · open`` after an expanded group / fold row (a folded one has
        no word; the group colour and ``· N files`` say it is a group).
        """
        if row.group_id in self._expanded and len(text) + 7 <= self._path_width:
            text.append(" · open", style=_c("muted"))
        return text

    def _group_cell(self, row: _Row) -> Text:
        if row.fold:
            return self._fold_cell(row)
        shown = self._display_path(row.group or "")
        # A moment (Changes view) lists changes: count its files.
        n = len({m.key for m in row.members}) if row.moment else len(row.members)
        tail = f" · {n} file{'s' if n != 1 else ''}"
        # Another app's group names its package, like its file rows.
        owner = None if self._full_paths else self._foreign_package(row)
        if not self._full_paths:
            width = self._path_width
            if owner:
                owner = smart_truncate(owner, max(6, min(len(owner), width // 2)))
                width -= len(owner) + 2
            # Keep the folder's own name ("…/Default/Cache/", never "…/"):
            # on a narrow table the file count gets shorter first.
            name = shown.rpartition("/")[2]
            for candidate in (tail, f" · {n}", ""):
                tail = candidate
                if len(name) + 1 + len(tail) <= width:
                    break
            shown = smart_truncate(shown, max(4, width - len(tail) - 1))
        shown += "/"
        text = Text(no_wrap=True, overflow="ellipsis")
        if owner:
            text.append(f"{owner}: ", style=_c("title"))
        text.append(shown, style=_c("screen"))
        text.append(tail, style=_c("dim"))
        return self._open_word(row, text)

    def _path_cell(self, row: _Row) -> Text:
        if row.group is not None:
            return self._group_cell(row)
        if row.depth:
            inner = self._path_cell_inner(row, indent=2)
            return Text("  ").append_text(inner)
        return self._path_cell_inner(row)

    def _display_path(self, path: str) -> str:
        """``path`` as the table shows it: app-relative (``.`` full
        paths: unchanged).
        """
        if self._full_paths:
            return path
        return app_relative(path)

    def _cell_layout(self, row: _Row, indent: int = 0) -> tuple:
        """``(owner, shown, suffix, width)`` of a file row's path cell:
        the path before truncation and the cells it may take.
        """
        moved = self._moved_to(row)
        # "old.txt renamed to new.txt": the renamed-away row says where the
        # file went (a change row: its result says it).
        suffix = (
            f" renamed to {moved.rsplit('/', 1)[-1]}"
            if moved and row.change is None
            else ""
        )
        under = None if self._full_paths else row.under
        if under and row.key.startswith(under + "/"):
            # Below its open group the folder is on the group row.
            shown = row.key[len(under) + 1 :]
        else:
            shown = self._display_path(row.key)
        # Short paths drop /data/data/<pkg>/: name the package whenever it
        # is not the monitored app's -- always in REVIEW, where a run lists
        # files of several apps (bugle_db must not read as Wikipedia's).
        owner = None if self._full_paths or under else self._foreign_package(row)
        width = self._path_width - len(suffix) - indent
        if self._full_paths:
            return owner, shown, suffix, width
        if suffix and width < 12:
            suffix = " renamed"
            width = self._path_width - len(suffix) - indent
        if owner:
            owner = smart_truncate(owner, max(6, min(len(owner), width // 2)))
            width -= len(owner) + 2
        return owner, shown, suffix, width

    def _folder_rooms(self, rows: list[_Row]) -> dict[str, int]:
        """Per shown folder, the cells its path may take so that every
        sibling row fits: siblings share one truncated prefix
        (``files/…/k3m7y….default/`` vs ``files/…/k3m7…default/`` was
        the old per-row result).
        """
        rooms: dict[str, int] = {}
        if self._full_paths:
            return rooms
        for row in rows:
            if row.group is not None or row.depth or row.sep is not None:
                continue
            _owner, shown, _suffix, width = self._cell_layout(row)
            head, sep, name = shown.rpartition("/")
            if not sep:
                continue
            room = width - len(name) - 1
            if room >= _MIN_DIR_ROOM:
                rooms[head] = min(rooms.get(head, room), room)
        return rooms

    @staticmethod
    def _moved_to(row: _Row) -> str | None:
        """Where the row's file went: its change's rename (Changes view),
        else the file's.
        """
        if row.change is not None:
            return row.change.moved_to
        act = row.activity
        return act.moved_to if act is not None else None

    def _path_cell_inner(self, row: _Row, indent: int = 0) -> Text:
        act = row.activity
        moved = self._moved_to(row)
        owner, shown, suffix, width = self._cell_layout(row, indent)
        if not self._full_paths:
            head, sep, name = shown.rpartition("/")
            room = self._dir_rooms.get(head) if sep and not row.depth else None
            if room is not None and len(head) > room:
                # The folder alone, its last part elided like any folder
                # (a stand-in name keeps smart_truncate from keeping it whole).
                cut = smart_truncate(f"{head}/\0", room + 2)
                cut = cut[:-2] if cut.endswith("/\0") else smart_truncate(head, room)
                shown = f"{cut}/{name}"
            elif len(shown) > width:
                shown = smart_truncate(shown, max(4, width))
        head, sep, name = shown.rpartition("/")
        text = Text(no_wrap=True, overflow="ellipsis")
        if owner:
            text.append(f"{owner}: ", style=_c("title"))
        if sep:
            text.append(head + sep, style=_c("dim"))
        if row.change is not None:
            gone = row.change.deleted or bool(moved)  # this change's end
        else:
            gone = act is not None and (act.deleted or bool(moved))
        style = "italic" if row.pattern else ""
        if gone:
            style = f"strike {_c('muted')}"  # deleted / renamed away: gone
        if row.dim:
            style = _c("dim")  # ★ row untouched in the viewed mark segment
        text.append(name, style=style)
        if suffix:
            text.append(suffix, style=_c("warn"))
        return text

    def _mark_cell(self, row: _Row) -> Text:
        if row.group is not None or row.watched is None:
            # A group says it in its path cell (colour, "· N files", "open").
            return Text("")
        wl = self._watchlist_or_none()
        info = wl.rows.get(row.key) if wl is not None else None
        state_style = _state_star(info.state) if info is not None else None
        style = state_style or _c("title")
        if row.dim and state_style is None:
            style = _c("dim")
        return Text("★", style=style)

    def _cells(self, row: _Row) -> tuple:
        if row.review_kind is not None:
            cat = _REVIEW_OP[row.review_kind]
            letter, color = OPS[cat][0], op_color(cat)
            return (
                self._mark_cell(row),
                self._path_cell(row),
                Text(letter, style=color),
                Text(""),
                Text(""),
            )
        stats = row.stats
        if stats is None and row.activity is not None and self._segment is None:
            stats = row.activity.stats(None)
        if self._hidden_only(stats):
            stats = None  # no empty ops column with a count of hidden events
        # Sandroid's own reads are no app activity: the model leaves them
        # out of the stats (``PathActivity``).
        ops = Text()
        if stats is not None:
            for letter, color in stats.op_letters():
                if letter == OPS["noise"][0] and not self.activity.show_all:
                    continue
                ops.append(letter, style=color)
        elif row.pattern:
            ops.append("*", style=_c("dim"))
        # The count is changes, not raw events: one save of a database is
        # many events (file, -wal, -journal); writes that settle within
        # CHANGE_QUIET_S are one change. Exact event counts: the Inspector.
        count = Text(
            count_text(stats.changes) if stats and stats.changes else "",
            style=_c("dim"),
            justify="right",
        )
        last = Text(_fmt_time(stats.last) if stats else "", style=_c("dim"))
        return self._mark_cell(row), self._path_cell(row), ops, count, last

    def refresh_rows(self, incremental: bool = False) -> None:
        """Rebuild the table from the current model (keeps the cursor row).

        ``incremental`` (the redraw tick after monitor batches, Changes
        view): when the table's rows are the head of the new list and the
        layout is the same, only the new rows are added and the rows of the
        files written since are redrawn (a full rebuild re-measured every
        cell of up to ``tui.monitor_max_lines`` rows every 0.4 s).
        """
        self._dirty = False
        try:
            table = self.table
        except Exception:
            return
        self._per_redraw = {}
        touched, self._touched_since = self._touched_since, set()
        keep = self._cursor_rid()
        keep_index = table.cursor_row if table.row_count else 0
        keep_scroll = table.scroll_y
        if (
            self._follow.live
            and self.follow_applies
            and self._followed_last
            and table.row_count
            and table.cursor_row < table.row_count - 1
        ):
            # The cursor was moved off the newest row (a jump, a select):
            # stop following, never yank it back.
            self._follow.stop()
            self._new_keys.clear()
            self._seq_at_stop = self._newest_seq()
        follow = self.follow_applies and self._follow.live
        self._followed_last = follow
        self._ensure_columns(table)
        if self.review:
            self._watched_active = set()
            rows = [r for r in self._review_rows if self._matches(r)]
        else:
            rows = self._live_rows()
        self._rows = rows
        self._row_index = (rows, {r.rid: r for r in rows})
        if self.follow_applies and not self._follow.live:
            if self.changes_view:
                # Changes (and moments with a change) newer than the stop.
                stop = self._seq_at_stop
                self._follow.new_below = sum(
                    1
                    for r in rows
                    if not r.depth
                    and (r.change is not None or r.moment is not None)
                    and r.seq > stop
                )
            else:
                # Rows that changed since (they move below), ★ rows
                # included; an idle ★ row (hidden OPENs only: no stats)
                # stays on top and is no "new below".
                new = self._new_keys
                self._follow.new_below = sum(
                    1
                    for r in rows
                    if not r.fold
                    and not (r.watched and r.stats is None)
                    and (
                        r.key in new
                        or any(m.key in new for m in r.members)
                        or any(t.key in new for t in r.folded)
                    )
                )
        self._dir_rooms = self._folder_rooms(rows)
        columns = [str(c.value) for c in table.columns]
        layout = (
            self.changes_view,
            tuple(columns),
            self._path_width,
            tuple(sorted(self._dir_rooms.items())),
            self._full_paths,
        )
        rids = [r.rid for r in rows]
        old = self._shown
        fast = (
            incremental
            and self.changes_view
            and layout == self._shown_layout
            and table.row_count == len(old)
            and len(old) <= len(rids)
            and rids[: len(old)] == old
        )
        with self.app.batch_update():
            if fast:
                for row in rows[: len(old)]:
                    if self._redraw_in_place(row, touched):
                        cells = self._row_cells(row, columns)
                        for col, cell in zip(columns, cells, strict=True):
                            table.update_cell(row.rid, col, cell)
                for row in rows[len(old) :]:
                    table.add_row(*self._row_cells(row, columns), key=row.rid)
                if rows and follow:
                    table.move_cursor(row=len(rows) - 1, animate=False)
            else:
                table.clear()
                for row in rows:
                    table.add_row(*self._row_cells(row, columns), key=row.rid)
                if rows and follow:
                    table.move_cursor(row=len(rows) - 1, animate=False)
                elif rows:
                    index = keep_index
                    if keep is not None:
                        try:
                            index = table.get_row_index(keep)
                        except Exception:
                            index = min(keep_index, len(rows) - 1)
                        else:
                            if self.changes_view:
                                # Rows left (or came) above the cursor row,
                                # the row cap's oldest: the viewport moves
                                # with it instead of creeping.
                                keep_scroll = max(0, keep_scroll - (keep_index - index))
                    index = max(0, min(index, len(rows) - 1))
                    # clear() scrolled to the top: put the viewport back
                    # unless the cursor row moved out of it (one row = one
                    # line).
                    height = max(1, table.scrollable_content_region.height)
                    in_view = keep_scroll <= index < keep_scroll + height
                    table.move_cursor(row=index, animate=False, scroll=not in_view)
                    if in_view and keep_scroll:
                        table.call_after_refresh(
                            table.scroll_to,
                            y=keep_scroll,
                            animate=False,
                            immediate=True,
                        )
        self._shown = rids
        self._shown_layout = layout
        empty = not rows
        # This screen's focus, not app.focused (the top screen's): with a
        # modal open the table could be hidden while it still held this
        # screen's focus, and Textual then dropped focus to nothing.
        focused = self.screen.focused
        had_focus = focused is table
        self.set_class(empty, "-empty")
        if empty:
            self.query_one("#files-empty", Static).update(self._empty_text())
            if had_focus:
                super().focus()
        elif focused is self:
            table.focus()
        self._update_highlight_bar()
        self._update_caption()

    @staticmethod
    def _redraw_in_place(row: _Row, touched: set[str]) -> bool:
        """An already drawn Changes row to redraw: the "older" line, the
        idle ★ rows on top, and a written file's newest two changes (the
        open change grows) or a moment with such a member.
        """
        if row.sep is not None:
            return row.sep.kind == "older"
        if row.moment is not None:
            return any(m.key in touched for m in row.members)
        change, act = row.change, row.activity
        if change is None:
            # An idle ★ row (or their fold) on top: its ops may change.
            return row.watched is not None or row.fold
        if act is None or row.key not in touched:
            return False
        return any(c is change for c in list(act.changes)[-2:])

    def _newest_seq(self) -> int:
        """The newest change's sequence number (0: none yet)."""
        # A rename-away line (no row of its own) has seq 0: max of the last
        # two of each file.
        return max(
            (
                c.seq
                for act in self.activity.paths.values()
                for c in list(act.changes)[-2:]
            ),
            default=0,
        )

    def _empty_text(self) -> Text:
        ai = self._hl.empty_text(self._filter)
        if ai is not None:
            return Text(f"{ai[0]} — {ai[1]}", style=_c("dim"))
        if self._filter:
            return Text(f"Nothing matches “{self._filter}”", style=_c("dim"))
        if self._watched_only and not self.review:
            return Text.assemble(
                ("No watched files — ", _c("dim")),
                ("w", "bold"),
                (" watches a row, ", _c("dim")),
                ("W", "bold"),
                (" shows all", _c("dim")),
            )
        if self.review:
            if self._review_error:
                return Text(f"Could not load this run: {self._review_error}")
            if self._review_record is None:
                return Text("Loading the run…", style=_c("dim"))
            return Text("This run changed no files.")
        if self._segment is not None and self.activity.paths:
            return Text.assemble(
                (f"Nothing {self._segment_title()} — ", _c("dim")),
                ("A", "bold"),
                (" shows everything", _c("dim")),
            )
        if self.changes_view and self._quiet_files:
            n = self._quiet_files
            return Text.assemble(
                (
                    f"No changes yet — {n} file{'s' if n != 1 else ''} only "
                    "read or touched; ",
                    _c("dim"),
                ),
                ("t", "bold"),
                (" lists by file", _c("dim")),
            )
        running, task = self._monitor_task()
        if not running:
            return Text.assemble(
                "Monitor off — press ", ("o", "bold"), " to watch file activity"
            )
        config = getattr(getattr(task, "instance", None), "config", None)
        hidden = self._hidden_count()
        tail = f" · {hidden} noisy paths hidden (N)" if hidden else ""
        if getattr(config, "whole_device", False):
            # Its config keeps the app selected in the dialog: never "in
            # <app>" -- every process on the device is watched.
            where = " on the whole device"
        else:
            target = getattr(config, "app_name", None) or getattr(
                config, "target_path", None
            )
            where = f" in {target}" if target else ""
        return Text(f"Watching for file activity{where} — nothing yet{tail}")

    #: Caption parts by priority (lower: kept longer when the caption is
    #: cut to the frame width): filters and losses, scope and watches,
    #: counts, hidden / dropped, key hints.
    _KEEP, _SCOPE, _COUNT, _HIDDEN, _HINT = range(5)

    def caption(self) -> tuple[str, str]:
        """``(title, info)`` for the lens frame.

        The title carries the state and the modes (``live · watched only ·
        by name · monitor ● on``; no ``live`` while the monitor is off or
        blind). The info line is short and fitted to the frame: the parts
        of least priority go first (:meth:`_fit_caption`).
        """
        rows = self._rows
        parts: list[tuple[int, str]] = []
        if self.review:
            title = self._review_title()
            if self._review_record is not None:
                parts.append((self._COUNT, f"{len(rows)} files"))
        else:
            running, _task = self._monitor_task()
            if self._segment is not None:
                title = self._segment_title()
            else:
                title = (
                    f"monitor [{_c('ok')}]● on[/]"
                    if running
                    else f"monitor [{_c('dim')}]○ off[/]"
                )
            # Modes are state: in the title, before the monitor's.
            modes = []
            if self._watched_only:
                modes.append("watched only")
            if self.changes_view:
                modes.append("changes")
            elif self._sort != "recent":
                modes.append(f"by {self._sort}")
            wl = self._watchlist_or_none()
            if self.changes_view:
                changes = [
                    m
                    for r in rows
                    if not r.depth
                    for m in (r.members if r.moment else [r])
                    if m.change is not None
                ]
                n_files = len({m.key for m in changes})
                count = (
                    f"{len(changes)} change{'s' if len(changes) != 1 else ''}"
                    f" in {n_files} file{'s' if n_files != 1 else ''}"
                )
                if self._quiet_files:
                    count += f" · {self._quiet_files} more without changes (t by file)"
            else:
                n_groups = sum(1 for r in rows if r.group is not None and not r.fold)
                n_paths = sum(
                    1 for r in rows if not r.pattern and r.group is None and not r.depth
                )
                n_patterns = sum(1 for r in rows if r.pattern)
                count = f"{n_paths} path{'s' if n_paths != 1 else ''}"
                if n_patterns:
                    count += f" + {n_patterns} pattern{'s' if n_patterns != 1 else ''}"
                if n_groups:
                    count += f" + {n_groups} group{'s' if n_groups != 1 else ''}"
            parts.append((self._COUNT, count))
            if wl is not None and wl.summary():
                parts.append((self._SCOPE, wl.summary()))
            watching = wl is not None and wl.has_watches
            if not running and watching:
                # The title says "monitor ○ off".
                parts.append((self._KEEP, "watched files not tracked · o starts"))
            hidden = self.hidden_summary()
            if hidden:
                parts.append((self._HIDDEN, hidden))
            if self.activity.dropped:
                parts.append(
                    (
                        self._HIDDEN,
                        f"{self.activity.dropped} dropped "
                        f"(cap {self.activity.max_paths})",
                    )
                )
            if self._segment is not None:
                parts.append((self._HINT, "A all · </> notes and sections"))
            if running and watching and not wl._auto_pull_enabled():
                parts.append((self._COUNT, "auto-pull off"))
            if (
                not rows
                and not self._filter
                and not self._watched_only
                and not (watching and not running)
            ):
                parts = []
            ident = self._privacy_caption(running)
            if ident:
                parts.append((self._COUNT, ident))
            # What the monitor records: scope, following, lost events, how to
            # stop -- and "blind" instead of LIVE once it records nothing.
            watch = self._monitor_watch() if running else None
            blind = None
            if watch is not None:
                try:
                    blind, status = watch.caption()
                except Exception:
                    blind, status = None, []
                if blind:
                    if self._segment is not None:
                        parts.insert(0, (self._SCOPE, title))
                    title = blind
                parts = [(self._status_priority(p), p) for p in status] + parts
            if modes:
                title = f"{' · '.join(modes)} · {title}"
            # A stopped or blind monitor records nothing: no "live" then
            # (the title said "live · monitor ○ off"); scrolled back stays.
            quiet = not running or bool(blind)
            if self.follow_applies and rows and not (quiet and self._follow.live):
                # Follow state: in ONE place, the title (as in every lens).
                title = f"{self._follow.text} · {title}"
        if self._filter:
            parts.insert(0, (self._KEEP, f"/{escape_markup(self._filter)}"))
        ai = self._hl.caption_count(self._hl.view_shown, self._hl.view_total)
        if ai is not None:
            # The frame caption is markup; the label is chat agent text.
            parts.insert(0, (self._KEEP, escape_markup(ai)))
        return title, self._fit_caption(parts)

    def _status_priority(self, part: str) -> int:
        """A ``MonitorWatch.caption`` part's priority: losses stay, the
        scope next, the stop hint goes first.
        """
        if "lost" in part or part.startswith("o stops ·"):
            return self._KEEP  # blind: "o stops · o again re-targets" stays
        if part == "o stops":
            return self._HINT
        return self._SCOPE

    def _fit_caption(self, parts: list[tuple[int, str]]) -> str:
        """The parts joined with `` · ``, the least important ones left out
        until the line fits the frame (the frame cut it mid-word before:
        at 120 columns, or with the Inspector open).
        """
        width = self.size.width
        budget = width - 4 if width else 0
        keep = list(parts)

        def plain(items) -> str:
            return " · ".join(text for _p, text in items)

        def cells(items) -> int:
            try:
                return Text.from_markup(plain(items)).cell_len
            except Exception:
                return len(plain(items))

        while budget and len(keep) > 1 and cells(keep) > budget:
            worst = max(p for p, _t in keep)
            if worst == self._KEEP:
                break
            index = max(i for i, (p, _t) in enumerate(keep) if p == worst)
            del keep[index]
        return plain(keep)

    def hidden_summary(self) -> str:
        """``"14 hidden"`` (empty when none; ``R`` lists the rules)."""
        if self.activity.show_all or not self._hidden:
            return ""
        return f"{sum(self._hidden.values())} hidden"

    def _hidden_count(self) -> int:
        """Rows hidden by a rule in the last redraw (0 while showing all)."""
        if self.activity.show_all:
            return 0
        return sum(self._hidden.values())

    def _update_caption(self) -> None:
        ms = self._main_screen()
        if ms is None:
            return
        title, info = self.caption()
        try:
            ms.set_lens_caption("files", title, info)
        except Exception:
            pass
        # The header's "LIVE" pill must not claim a recording monitor while
        # it is blind (the session's app is gone and nothing is followed).
        blind = None
        watch = self._monitor_watch()
        if watch is not None and getattr(watch, "blind_since", None) is not None:
            blind = "monitor blind"
        try:
            ms.query_one("#shell-header", ShellHeader).set_live_note(blind)
        except Exception:
            pass

    # -- marks + segments ---------------------------------------------------------

    def _segment_title(self) -> str:
        """Caption title of the viewed segment.

        A segment that starts at a label's end has no label:
        ``after Section 7 (no section)``; notes keep ``Note N``.
        """
        seg = self._segment
        marks = self._marks
        if seg is None or not marks:
            return "LIVE"
        if seg == 0:
            return f"before {marks[0].label()} · until {marks[0].when:%H:%M:%S}"
        start = marks[seg - 1]
        after_end = getattr(start, "kind", "point") == "end"
        head = f"{start.label()} (no section)" if after_end else start.label()
        if seg >= len(marks):
            if after_end:
                return f"{head} · {start.when:%H:%M:%S}"
            return f"since {head} · {start.when:%H:%M:%S}"
        end = marks[seg]
        return f"{head} to {end.label()} · {start.when:%H:%M:%S}–{end.when:%H:%M:%S}"

    def _set_marks(self, marks: list[Mark], follow: bool = True) -> None:
        """Adopt the session's marks; ``follow`` jumps to the newest segment
        (by file; the Changes view keeps its segment, an open-ended one
        moves on with the new mark).
        """
        old = len(self._marks)
        self._marks = list(marks)
        self.activity.set_marks(m.when for m in self._marks)
        wl = self._watchlist_or_none()
        if wl is not None:
            wl.marks = list(self._marks)  # kept versions record their mark
        if follow and self._marks:
            if self._view != "changes":
                self._segment = len(self._marks)
            elif self._segment is not None and self._segment == old:
                # The Changes view keeps its list (the new note is a line in
                # it); an open "since the newest note" stays open.
                self._segment = len(self._marks)
        elif not self._marks:
            self._segment = None
        self._dirty = True

    def on_marks_changed(self, message: MarksChanged) -> None:
        pending = getattr(message, "pending", None)
        if pending is not None:
            # A label name prompt is open: segment the activity from the key
            # press on, before anything is written (Esc settles it again).
            # ``pending_times`` has the boundaries the label will add (two
            # when it ends an open label), so the pre-split segment numbers
            # are the final ones.
            times = list(getattr(message, "pending_times", None) or [pending])
            self._pending_mark = pending
            self._pending_times = times
            self.activity.set_marks([*(m.when for m in self._marks), *times])
            self._dirty = True
            self.refresh_rows()
            return
        self._pending_mark = None
        self._pending_times = []
        self._set_marks(message.marks, follow=message.added is not None)
        self.refresh_rows()
        self._refresh_inspector()

    @property
    def marks(self) -> list[Mark]:
        return list(self._marks)

    @property
    def segment(self) -> int | None:
        return self._segment

    def drop_mark(self, name: str = "", when: datetime | None = None) -> Mark:
        """Add a mark through the shell (``MainScreen.add_mark``) if there is
        one, else to this lens's own list.
        """
        when = when or datetime.now()
        screen = self._main_screen()
        adder = getattr(screen, "add_mark", None)
        if adder is not None:
            return adder(name, when)  # posts MarksChanged back to this lens
        mark = self._local_marks.add(name, when)
        self._set_marks(self._local_marks.marks)
        self.refresh_rows()
        return mark

    # -- jump target ------------------------------------------------------------------

    def reveal(self, path: str, version: str | None = None) -> bool:
        """Show ``path`` (a device path): cursor on its row, its Inspector on
        the Versions tab, ``version`` (a version folder name) selected.

        Used by the Timeline and Identity lenses' ``J``. Lands on the file's
        own row: a group folding it (``shared_prefs/``) opens, and a mark
        segment or filter that hides it gives way, with a notice saying
        what changed (like the Network lens). False when the lens does not
        know the file. A recording's copy (a Rewind pull) is not in the LIVE
        list: its recording's run opens with that copy selected.
        """
        rec_id = self._recording_copy_of(path, version)
        if rec_id is not None:
            return self._open_recording(path, rec_id=rec_id, version=version)
        if self.review:
            self.app.notify("Files lens is in REVIEW (L goes back to live).")
            return False
        path = self._known_alias(path)
        lifted = self._lift_filters_for(path)
        row = self._path_row(path, version)
        if row is None:
            # The group holding the file (a cache folder; in the Changes
            # view the moment of the change that kept ``version``, else the
            # newest moment with the file).
            holders = [
                r
                for r in reversed(self._rows)
                if r.group is not None and any(m.key == path for m in r.members)
            ]
            hit = next(
                (
                    r
                    for r in holders
                    if version is not None
                    and any(
                        m.key == path and self._change_version(m) == version
                        for m in r.members
                    )
                ),
                holders[0] if holders else None,
            )
            folder = hit.group_id if hit is not None else None
            if folder is not None and folder not in self._expanded:
                self._expanded.add(folder)
                self.refresh_rows()
                row = self._path_row(path, version)
        if lifted:
            self.app.notify(
                "To show this file: " + "; ".join(lifted) + ".",
                timeout=6,
                markup=False,
            )
        if row is None:
            row = self._row_for(path)
        if row is None:
            return False
        self.set_following(False)
        self._inspected_rid = row.rid
        try:
            self.table.move_cursor(row=self.table.get_row_index(row.rid), animate=False)
        except Exception:
            pass
        # A privacy hit in a quick-look copy (``quicklook:<sha12>``) names
        # no version: its Content tab shows that copy.
        look = bool(version and version.startswith("quicklook:"))
        if version and not look:
            file_inspect.state_for(path).selected = version
        ms = self._main_screen()
        if ms is None:
            return True
        ms.open_inspector(self._inspector_for(row))
        try:
            from .lens_shell import Inspector

            inspector = ms.query_one("#inspector", Inspector)
            names = [name for name, _sections in inspector.content.tabs]
            tab = "Content" if look and "Content" in names else "Versions"
            if tab in names:
                inspector.select_tab(names.index(tab))
        except Exception:
            pass
        return True

    def _file_row(self, path: str) -> _Row | None:
        """The shown row of file ``path`` (not a group row), or None."""
        return self._path_row(path)

    def _path_row(self, path: str, version: str | None = None) -> _Row | None:
        """The shown row of file ``path`` (no group row): in the Changes view
        the change whose pull kept ``version``, else the inspected change,
        else the file's newest change row.
        """
        rows = [
            r for r in self._rows if r.key == path and r.group is None and r.sep is None
        ]
        if len(rows) < 2:
            return rows[0] if rows else None
        if version is not None:
            hit = next((r for r in rows if self._change_version(r) == version), None)
            if hit is not None:
                return hit
        hit = next((r for r in rows if r.rid == self._inspected_rid), None)
        return hit if hit is not None else rows[-1]

    def _lift_filters_for(self, path: str) -> list[str]:
        """Turn off what hides file ``path``'s row; what changed, in words.

        A group folding the file is not a filter (``reveal`` opens it). The
        mark segment (``A``), ``W``, the AI filter (``H``), the hide rules
        (``N``) and the ``/`` text filter each give way when they hide it.
        """
        if self._file_row(path) is not None or any(
            r.group is not None and any(m.key == path for m in r.members)
            for r in self._rows
        ):
            return []
        lifted: list[str] = []
        wl = self._watchlist_or_none()
        watched = wl.watched_by(path) if wl is not None else None
        act = self.activity.paths.get(path)
        probe = _Row(key=path, watched=watched, activity=act)
        if (
            self._segment is not None
            and watched is None
            and (act is None or act.stats(self._segment) is None)
        ):
            self._segment = None
            lifted.append("the whole session shown (A goes back to the segment)")
        if self._watched_only and watched is None:
            self._watched_only = False
            lifted.append("watched-only view off (W)")
        if not self._hl.passes(_hl_key(probe)) and self._hl.leave_filter():
            lifted.append("AI filter off (H)")
        if (
            watched is None
            and act is not None
            and not self.activity.show_all
            and self.activity.hide_reason(act, self._segment) is not None
        ):
            self.activity.show_all = True
            lifted.append("every path shown, raw (N hides the rest again)")
        if self._filter and self._filter.lower() not in path.lower():
            self._filter = ""
            lifted.append("text filter cleared (/)")
        self._dirty = True
        self.refresh_rows()
        return lifted

    # -- groups ----------------------------------------------------------------------

    def expand_current(self, expand: bool) -> bool:
        """→/⏎ open the cache group (or the idle ★ fold) under the cursor,
        ← folds it (also from one of its files). False when the row is not
        part of a group.
        """
        row = self.current_row()
        if row is None:
            return False
        # A cache folder / idle fold, or a moment of the Changes view.
        folder = row.group_id
        if folder is None and row.depth:
            folder = next(
                (r.group_id for r in self._rows if r.group and row in r.members),
                None,
            )
            if folder is None or expand:
                return False
        if folder is None:
            return False
        if expand == (folder in self._expanded):
            return row.group is not None  # already so: swallow on the group row
        if expand:
            self._expanded.add(folder)
        else:
            self._expanded.discard(folder)
        self.set_following(False)
        self.refresh_rows()
        try:
            rid = next(r.rid for r in self._rows if r.group_id == folder)
            self.table.move_cursor(row=self.table.get_row_index(rid), animate=False)
        except Exception:
            pass
        return True

    # -- inspector -----------------------------------------------------------------

    def inspect_selected(self) -> InspectorContent | None:
        row = self.current_row()
        if row is not None and row.group is not None:
            self.expand_current(row.group_id not in self._expanded)
            return None
        if row is None or row.sep is not None:
            return None
        self._inspected_rid = row.rid
        if row.change is not None:
            # Opened on the change: its kept version (and its diff), else
            # the Changes tab with its line marked.
            self._open_on_change(row)
            return None
        return self._inspector_for(row)

    def _change_version(self, row: _Row) -> str | None:
        """The kept version (folder name) the auto-pull after ``row``'s
        change made (None: none).
        """
        if row.change is None:
            return None
        hit = self._pull_outcomes(row).get(row.change.seq)
        # Any kept version ("bytes only, same content" too); a check: None.
        return hit[2] if hit is not None else None

    def _open_on_change(self, row: _Row) -> None:
        """Open the file's Inspector on ``row``'s change (Enter, ``J``)."""
        # A pull may have landed since the last redraw: read it again.
        self._per_redraw.pop(("outcomes", row.key), None)
        version = self._change_version(row)
        if version is not None:
            file_inspect.state_for(row.key).selected = version
        ms = self._main_screen()
        if ms is None:
            return
        ms.open_inspector(self._inspector_for(row))
        self._select_inspector_tab("Versions" if version is not None else "Changes")

    def _select_inspector_tab(self, name: str) -> None:
        ms = self._main_screen()
        if ms is None:
            return
        try:
            from .lens_shell import Inspector

            inspector = ms.query_one("#inspector", Inspector)
            names = [n for n, _sections in inspector.content.tabs]
            if name in names:
                inspector.select_tab(names.index(name))
        except Exception:
            pass

    def _inspector_key(self, path: str) -> tuple:
        return ("files", self._scope or "live", path)

    def _refresh_inspector(self, touched=None) -> None:
        ms = self._main_screen()
        if ms is None or not getattr(ms, "inspector_is_open", False):
            return
        content = ms.inspector_content
        key = getattr(content, "key", None)
        if not (isinstance(key, tuple) and len(key) == 3 and key[0] == "files"):
            return
        if key[1] != (self._scope or "live"):
            return
        path = key[2]
        inspected = self._row_index[1].get(self._inspected_rid or "")
        if inspected is not None and inspected.key != path:
            inspected = None
        group = (
            inspected
            if inspected is not None and inspected.group and not inspected.fold
            else next(
                # The inspected moment went (cap, a merge): the folder's
                # newest one.
                (
                    r
                    for r in reversed(self._rows)
                    if r.key == path and r.group and not r.fold
                ),
                None,
            )
        )
        if group is not None:
            if touched is None or any(m.key in touched for m in group.members):
                ms.update_inspector(self._group_inspector(group))
            return
        if touched is not None and path not in touched:
            return
        row = (
            inspected
            if inspected is not None and inspected.group is None
            else self._path_row(path)
        )
        if row is None:
            row = self._row_for(path)
        if row is not None:
            ms.update_inspector(self._inspector_for(row))

    def _known_alias(self, path: str) -> str:
        """The form of ``path`` the lens knows it by (rows, activity, the
        watchlist), else its canonical form.
        """
        from sandroid.core.adb_utils import device_path_aliases

        try:
            known = device_path_aliases(path)
        except Exception:
            return path
        aliases = list(dict.fromkeys([path, *known]))
        wl = self._watchlist_or_none()
        keys = {r.key for r in self._rows}
        for alias in aliases:
            if (
                alias in keys
                or alias in self.activity.paths
                or (wl is not None and alias in wl.rows)
            ):
                return alias
        return known[0] if known else path

    def _row_for(self, path: str) -> _Row | None:
        wl = self._watchlist_or_none()
        act = self.activity.paths.get(path)
        watched = wl.watched_by(path) if wl is not None else None
        if act is None and watched is None:
            # An unstarred file with kept versions (unstarred since), or one
            # with a quick-look copy (V on a path the list never showed, or
            # the privacy scan's copy of a file with profile values).
            if self._has_versions(path) or watchlist_store.quicklook_file(path):
                return _Row(key=path)
            return None
        return _Row(key=path, watched=watched, activity=act)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """⏎ on a cache group row opens/folds it (no Inspector for a group)."""
        row = self.current_row()
        if row is not None and row.group is not None:
            event.stop()
            self.expand_current(row.group_id not in self._expanded)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """While the Inspector shows a Files row, follow the cursor."""
        ms = self._main_screen()
        if ms is None or not getattr(ms, "inspector_is_open", False):
            return
        key = getattr(ms.inspector_content, "key", None)
        if not (isinstance(key, tuple) and key and key[0] == "files"):
            return
        row = self.current_row()
        if row is None or row.fold or row.sep is not None:
            return
        if key[2] == row.key and (
            row.rid == self._inspected_rid
            or (row.change is None and row.moment is None)
        ):
            # The same row (a redraw puts the cursor back); a file / group
            # row of the by-file view is one per path.
            return
        self._inspected_rid = row.rid
        if row.group is not None:
            ms.update_inspector(self._group_inspector(row))
            return
        if key[2] == row.key and row.change is not None:
            # Another change of the same file: its version selected (the
            # newest when it kept none), the tab kept.
            file_inspect.state_for(row.key).selected = self._change_version(row)
        ms.update_inspector(self._inspector_for(row))

    def _group_inspector(self, row: _Row) -> InspectorContent:
        """A group row (auto-group or group rule): files, op counts, span."""
        folder = row.group or row.key.rstrip("/")
        grid = self._grid()
        # A moment of the Changes view lists changes: count its files.
        n = len({m.key for m in row.members}) if row.moment else len(row.members)
        grid.add_row("files", f"{n} file{'s' if n != 1 else ''}")
        grid.add_row(
            "grouped",
            "many sibling files touched (auto)" if row.auto else "by a group rule (R)",
        )
        stats = row.stats or SegmentStats()
        ops = _ops_text(stats.ops)
        if ops:
            grid.add_row("ops", ops)
        changes = Text(f"{stats.changes:,}")
        changes.append(f" ({stats.count:,} events)", style=_c("dim"))
        grid.add_row("changes", changes)
        grid.add_row("first", _fmt_time(stats.first))
        grid.add_row("last", _fmt_time(stats.last))
        if stats.first is not None and stats.last is not None:
            grid.add_row("span", _fmt_span(stats.last - stats.first))
        name = app_relative(folder).rpartition("/")[2] or folder
        return InspectorContent(
            title=f"{name}/",
            subtitle=f"{folder}/",
            tabs=[("Summary", [("", grid)])],
            footer="Enter open / fold  M hide",
            key=self._inspector_key(row.key),
        )

    def _inspector_for(self, row: _Row) -> InspectorContent:
        title = app_relative(row.key).rpartition("/")[2] or row.key
        key = self._inspector_key(row.key)
        keys = {
            # { } * (MainScreen): never a lens key -- < > B are the marks.
            "left_curly_bracket": lambda tab: self._inspect_step(row, tab, -1),
            "right_curly_bracket": lambda tab: self._inspect_step(row, tab, 1),
            "asterisk": lambda tab: self._inspect_base(row, tab),
        }
        click = lambda tab, y: self._inspect_click(row, tab, y)  # noqa: E731
        marks = self._file_marks(row)
        marked = {"Content": marks.slot} if marks else {}
        mark_hint = " · ' next mark" if marks else ""
        if row.review_kind is not None:
            tabs = [
                ("Summary", self._review_summary(row) + self._hl_sections(row)),
                ("Diff", [("", self._review_diff(row))]),
            ]
            rec = self._review_rec()
            if rec is not None and file_inspect.has_recording_copies(rec, row.key):
                tabs.append(
                    (
                        "Versions",
                        file_inspect.run_versions_sections(
                            self._scope, row.key, rec, self._inspect_notify
                        ),
                    )
                )
            content = file_inspect.review_content_sections(
                self._scope,
                row.key,
                row.review_kind,
                self._inspect_notify,
                marks=marks,
            )
            if content is not None:
                tabs.append(("Content", content))
            return InspectorContent(
                title=title,
                subtitle=row.key,
                tabs=tabs,
                footer="z zoom" + mark_hint,
                key=key,
                keys=keys,
                click=click,
                marked_tabs=marked if content is not None else {},
            )
        return InspectorContent(
            title=title,
            subtitle=row.key,
            tabs=[
                ("Summary", self._live_summary(row) + self._hl_sections(row)),
                ("Versions", self._versions_tab(row)),
                ("Content", self._content_tab(row, marks)),
                ("Changes", [("", self._changes_text(row))]),
                ("Events", [("", self._events_text(row))]),
            ],
            footer="w watch  u pull  v look  z zoom" + mark_hint,
            key=key,
            keys=keys,
            click=click,
            marked_tabs=marked,
        )

    # AI content marks of a row (drawn by file_inspect on the Content tab).

    def _row_marks(self, row: _Row) -> list:
        """The row's content marks (every annotation source's)."""
        key = _hl_key(row)
        if not key:
            return []
        try:
            return list(registry().marks_for(LENS_FILES, key))
        except Exception:
            return []

    def _shown_copy(self, row: _Row) -> Any:
        """The local copy the Content tab shows
        (:class:`~sandroid.services.content_marks.LocalCopy`; ``None``: none).
        """
        from sandroid.services import content_marks as cm

        if row.review_kind is not None:
            return file_inspect.review_copy(self._scope, row.key, row.review_kind)
        if self._unpulled_text(row) is not None:
            return None if row.pattern else cm.quicklook_copy(row.key)
        version = file_inspect.content_version(row.key)
        if version is None:
            return None
        return cm.local_copy(row.key, version=version.name)

    def _file_marks(self, row: _Row) -> file_inspect.FileMarks | None:
        """The row's marks against the copy the Content tab shows."""
        placed = self._row_marks(row)
        if not placed:
            return None
        try:
            copy = self._shown_copy(row)
        except Exception:
            copy = None
        return file_inspect.FileMarks(placed, copy) or None

    # Versions / Content tabs: rendering and state live in file_inspect.

    def _inspect_notify(self) -> None:
        """A background diff/preview finished (worker thread): redraw."""
        self._post(self._refresh_inspector)

    def _unpulled_text(self, row: _Row) -> Text | None:
        """Why a row has no versions (not watched / a pattern), else None.

        A file with kept versions shows them whether or not it is starred
        (unstarred after its pulls). The privacy scan keeps no versions:
        its hit copy is the file's quick look (Content tab).
        """
        wl = self._watchlist_or_none()
        if wl is not None and row.key in wl.rows:
            return None
        if not row.pattern and self._has_versions(row.key):
            return None
        if row.pattern:
            return Text("Pull a matching file to see its versions.", style=_c("dim"))
        return Text.assemble(
            ("Watch (", _c("dim")), ("w", "bold"), (") and pull (", _c("dim")),
            ("u", "bold"), (") to diff this file — every pull is kept as a version.", _c("dim")),
        )  # fmt: skip

    @staticmethod
    def _has_versions(path: str) -> bool:
        """``path`` has kept versions this session (no I/O: the privacy
        scan's in-memory index of pulled files).
        """
        from .network_panel import privacy_service

        service = privacy_service()
        check = getattr(service, "has_versions", None)
        try:
            return bool(check is not None and check(path))
        except Exception:
            return False

    def _versions_tab(self, row: _Row) -> list:
        reason = self._unpulled_text(row)
        if reason is not None:
            return [("", reason)]
        wl = self._watchlist_or_none()
        info = wl.rows.get(row.key) if wl is not None else None
        status = None
        if info is not None and info.state is RowState.ERROR:
            status = Text(
                f"Pull failed: {info.detail or 'the last pull failed.'}",
                style=f"bold {_c('bad')}",
            )
        elif info is not None and info.state is RowState.SETTLING:
            status = Text(
                "Settling: a change is settling; auto-pull keeps it as a new version.",
                style=_c("muted"),
            )
        return file_inspect.versions_sections(row.key, self._inspect_notify, status)

    def _content_tab(
        self, row: _Row, marks: file_inspect.FileMarks | None = None
    ) -> list:
        reason = self._unpulled_text(row)
        if reason is not None and row.pattern:
            return [("", reason)]
        if reason is not None:
            # Not watched: its quick-look copy (v, or the AI's read of a
            # database), or how to take one.
            wl = self._watchlist_or_none()
            return file_inspect.quicklook_sections(
                row.key,
                self._inspect_notify,
                pulling=wl is not None and wl.is_looking(row.key),
                marks=marks,
            )
        wl = self._watchlist_or_none()
        if (
            wl is not None
            and wl.is_pulling(row.key)
            and not file_inspect.load_versions(row.key)
        ):
            return [
                ("", Text("Pulling a first version from the device…", style=_c("warn")))
            ]
        return file_inspect.content_sections(row.key, self._inspect_notify, marks)

    def _content_target(self, row: _Row) -> tuple[str, Path | None, str]:
        """``(state key, local file, label)`` the Content tab shows."""
        if row.review_kind is None:
            if self._unpulled_text(row) is not None:
                if row.pattern:
                    return row.key, None, ""
                # Not watched: the quick-look copy, if one was taken.
                file = watchlist_store.quicklook_file(row.key)
                return row.key, file, file_inspect.quicklook_label(row.key)
            file = file_inspect.content_file(row.key)
            return row.key, file, file_inspect.content_label(row.key)
        before, after = file_inspect.run_copies(self._scope, row.key)
        file = before if row.review_kind == "deleted" else after
        label = "before the run" if file is before else "after the run"
        return f"{self._scope}|{row.key}", file, label

    def _reinspect(self, row: _Row) -> None:
        ms = self._main_screen()
        if ms is not None and getattr(ms, "inspector_is_open", False):
            ms.update_inspector(self._inspector_for(row))

    def _inspect_step(self, row: _Row, tab: str | None, delta: int) -> None:
        if tab == "Versions" and row.review_kind is not None:
            rec = self._review_rec()
            moved = rec is not None and file_inspect.step_run_version(
                self._scope, row.key, rec, delta
            )
        elif tab == "Content":
            state_key, file, _label = self._content_target(row)
            moved = file_inspect.step_table(state_key, file, delta)
        elif tab == "Versions" and self._unpulled_text(row) is None:
            moved = file_inspect.step_version(row.key, delta)
        else:
            return
        if moved:
            self._reinspect(row)

    def _inspect_base(self, row: _Row, tab: str | None) -> None:
        if row.review_kind is not None or tab not in ("Versions", "Content"):
            return
        if self._unpulled_text(row) is not None:
            return
        notice = file_inspect.toggle_base(row.key)
        if notice:
            self.app.notify(notice, timeout=4)
        self._reinspect(row)

    def _inspect_click(self, row: _Row, tab: str | None, line: int) -> bool:
        if tab == "Versions" and row.review_kind is not None:
            rec = self._review_rec()
            done = rec is not None and file_inspect.select_run_version_row(
                self._scope, row.key, rec, line
            )
        elif tab == "Versions":
            if self._unpulled_text(row) is not None:
                return False
            if file_inspect.recordings_of(row.key):
                # Line 0: "In N recordings"; the list starts below it.
                if line == 0:
                    return self._open_recording(row.key)
                line -= file_inspect.RECORDINGS_LINES
            done = file_inspect.select_version_row(row.key, line)
        elif tab == "Content":
            at = self._table_list_line(line)
            if at is None:
                return False
            state_key, file, _label = self._content_target(row)
            done = file_inspect.select_table_row(state_key, file, at)
        else:
            return False
        if done:
            self._reinspect(row)
        return done

    def _table_list_line(self, line: int) -> int | None:
        """Body line ``line`` of the open Content tab as a table-list line
        (the "AI marks" legend can come first); ``None``: not on the list.
        """
        ms = self._main_screen()
        content = getattr(ms, "inspector_content", None) if ms is not None else None
        sections = dict(getattr(content, "tabs", None) or []).get("Content")
        if not sections:
            return line
        try:
            inspector = ms.query_one("#inspector")
            body = inspector.query_one("#inspector-body")
            width = body.content_region.width or inspector.content_region.width
            console = self.app.console
        except Exception:
            return line
        options = console.options.update_width(max(20, width or 60))

        def lines_of(above: list) -> int:
            return len(console.render_lines(inspector._body(above), options))

        at = file_inspect.table_list_line(list(sections), line, lines_of)
        if at is None and not any(
            isinstance(b, file_inspect.TableList) for _h, b in sections
        ):
            return line
        return at

    def _zoom_inspected(self, row: _Row) -> bool:
        """``z`` on the Versions / Content / (review) Diff tab: the structured
        view full-screen. False when there is nothing structured to show.
        """
        from rich.console import Group

        tab = None
        ms = self._main_screen()
        content = getattr(ms, "inspector_content", None) if ms is not None else None
        if (
            ms is not None
            and getattr(ms, "inspector_is_open", False)
            and getattr(content, "key", None) == self._inspector_key(row.key)
        ):
            try:
                tab = ms.query_one("#inspector").tab_name
            except Exception:
                tab = None
        if tab == "Content":
            state_key, file, label = self._content_target(row)
            marks = self._file_marks(row)
            browser = file_inspect.zoom_database(state_key, file, label, marks)
            if browser is not None:

                def follow(table: str | None) -> None:
                    # The Content tab shows the table the browser ended on.
                    if table:
                        file_inspect.state_for(state_key).table = table
                        self._reinspect(row)

                self.app.push_screen(browser, follow)
                return True
            zoom = file_inspect.zoom_content(state_key, file, label, marks)
            if zoom is None:
                return False
            title, body, wide = zoom
            self.app.push_screen(file_inspect.InspectZoomModal(title, body, wide))
            return True
        rec = self._review_rec() if row.review_kind is not None else None
        if tab == "Versions" and rec is not None:
            zoom = file_inspect.zoom_run_versions(self._scope, row.key, rec)
            if zoom is not None:
                heading, body = zoom
                self.app.push_screen(
                    file_inspect.InspectZoomModal(
                        Path(row.key).name or row.key,
                        Group(Text(heading, style=f"bold {_c('muted')}"), body),
                    )
                )
                return True
        if row.review_kind is not None:
            body = file_inspect.review_diff_body(
                self._scope, row.key, row.review_diff, full=True
            )
            if body is None:
                return False
            title = Path(row.key).name or row.key
            self.app.push_screen(
                file_inspect.InspectZoomModal(f"{title} · run diff", body)
            )
            return True
        zoom = (
            file_inspect.zoom_versions(row.key)
            if self._unpulled_text(row) is None
            else None
        )
        if zoom is None:
            return False
        heading, body = zoom
        self.app.push_screen(
            file_inspect.InspectZoomModal(
                Path(row.key).name or row.key,
                Group(Text(heading, style=f"bold {_c('muted')}"), body),
            )
        )
        return True

    @staticmethod
    def _grid() -> Table:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style=_c("dim"), no_wrap=True)
        grid.add_column()
        return grid

    def _watch_text(self, row: _Row) -> Text:
        if row.pattern:
            wl = self._watchlist_or_none()
            n = (
                sum(1 for p in wl.rows if wl._pattern_matches(row.key, p))
                if wl is not None
                else 0
            )
            return Text(f"★ pattern · {n} matching file{'s' if n != 1 else ''}")
        if row.watched is None:
            return Text.assemble("not watched — ", ("w", "bold"), " to watch")
        if row.watched != row.key:
            return Text(f"★ via {row.watched}")
        return Text("★ watched")

    def _live_summary(self, row: _Row) -> list:
        grid = self._grid()
        act = row.activity
        grid.add_row("watch", self._watch_text(row))
        if act is not None:
            # Sandroid's own reads (open/close noise) are no app activity:
            # the model leaves them out of the counts, "by" leaves them out
            # here (``processes`` / ``pids`` keep every event).
            ours = own_read_events(act, canonical_key(row.key))
            grid.add_row("ops", _ops_text(act.ops))
            grid.add_row("changes", self._changes_summary(row))
            grid.add_row("first", _fmt_time(act.first))
            mine = {id(ev) for ev in ours}
            app_times = [ev.when for ev in act.events if id(ev) not in mine]
            last = max(app_times) if mine and app_times else act.last
            grid.add_row("last", _fmt_time(last))
            pids = dict(act.pids)
            for ev in ours:
                if ev.pid in pids:
                    pids[ev.pid] -= 1
            # A thread reported as its own pid (no TGID on its first trace
            # lines, Path mode) counts for its process once that is known.
            owner = self.activity.thread_pids
            merged: dict[int, int] = {}
            for pid, n in pids.items():
                if n > 0:
                    real = owner.get(pid, pid)
                    merged[real] = merged.get(real, 0) + n
            pids = merged
            procs: dict[str, int] = {}
            for name, n in act.processes.items():
                head = name.split(" · ", 1)[0]
                procs[head] = procs.get(head, 0) + n
            for ev in ours:
                head = (ev.process or "").split(" · ", 1)[0]
                if head in procs:
                    procs[head] -= 1
            procs = {name: n for name, n in procs.items() if n > 0}
            if pids:
                # Per process (pid), never per thread: "main (4665), tab_17
                # (5395)"; a process without an app label is "PID n".
                top = sorted(pids.items(), key=lambda kv: -kv[1])[:3]
                names = []
                for pid, _n in top:
                    # A thread's process (merged above) may have no event
                    # of its own on this row: its late-learnt name.
                    label = act.pid_labels.get(pid) or (
                        self.activity.process_names.get(pid)
                    )
                    names.append(f"{label} ({pid})" if label else f"PID {pid}")
                grid.add_row("by", ", ".join(names))
            elif procs and not act.pids:
                # No pid reported: "tab_17 · DOM Worker" counts as tab_17.
                top = sorted(procs.items(), key=lambda kv: -kv[1])[:3]
                grid.add_row("by", ", ".join(name for name, _n in top))
            if act.moved_to:
                grid.add_row(
                    "now", SlashWrap(f"renamed to {app_relative(act.moved_to)}")
                )
            elif act.deleted:
                grid.add_row("now", Text("deleted", style=op_color("delete")))
            for temp in row.folded:
                grid.add_row("temp file", self._temp_text(temp))
        else:
            grid.add_row("activity", Text("none seen yet", style=_c("dim")))
        sections: list = [("", grid)]
        wl = self._watchlist_or_none()
        info = wl.rows.get(row.key) if wl is not None else None
        if info is not None:
            pull = self._grid()
            pull.add_row("state", self._state_text(info.state))
            if info.pulled_at:
                pull.add_row("pulled", info.pulled_at.replace("T", " "))
                pull.add_row("size", _fmt_size(info.size))
                if info.sha256:
                    # The set hash: the file with its -wal / -journal.
                    pull.add_row("set sha256", info.sha256[:16] + "…")
            self._type_rows(pull, info.file_type)
            clock = self._clock_text(info.device_clock)
            if clock is not None:
                pull.add_row("device clock", clock)
            if info.detail and info.state is not RowState.CHANGED:
                pull.add_row("", Text(info.detail, style=_c("dim")))
            sections.append(("Last pull", pull))
        elif wl is not None and not row.pattern:
            looked = wl.type_of(row.key)
            if looked is not None:
                quick = self._grid()
                self._type_rows(quick, looked)
                sections.append(("Quick look", quick))
        return sections

    @staticmethod
    def _type_rows(grid: Table, file_type: Any) -> None:
        """``type`` (the label and who made it) and, when the content does
        not fit the file name, why -- in the warning colour.
        """
        if file_type is None:
            return
        text = Text(file_type.label)
        if file_type.source:
            text.append(f"  {file_type.source}", style=_c("dim"))
        grid.add_row("type", text)
        if file_type.mismatch:
            grid.add_row("", Text(file_type.mismatch, style=_c("warn")))

    @staticmethod
    def _temp_text(temp: _Row) -> Text:
        """An atomic write's temp file folded into this row: its name, its
        own ops and "renamed to this file" (its row is not in the table).
        """
        text = Text(temp.key.rpartition("/")[2])
        stats = temp.activity.stats(None) if temp.activity is not None else None
        if stats is not None:
            for cat, (letter, _color) in OPS.items():
                n = stats.ops.get(cat, 0)
                if n > 0 and cat not in ("rename", "noise"):
                    text.append("  ")
                    text.append(letter, style=op_color(cat))
                    text.append(f" {n}×")
        text.append("  renamed to this file", style=_c("dim"))
        return text

    @staticmethod
    def _clock_text(sample: dict | None) -> Text | None:
        """``-75 min vs host`` (amber) when the device clock of the last pull
        was more than 1 s off; device times (mtimes, DB values) are on it.
        """
        from sandroid.core import device_clock

        if not device_clock.notable(sample):
            return None
        offset = device_clock.format_offset(device_clock.device_minus_host(sample))
        return Text(f"{offset} vs host (device times are on it)", style=_c("warn"))

    @staticmethod
    def _state_text(state: RowState) -> Text:
        return {
            RowState.NEVER_PULLED: Text("never pulled — u to pull", style=_c("dim")),
            RowState.BASELINE_ONLY: Text("baseline captured"),
            RowState.UNCHANGED: Text("unchanged since the pull before"),
            RowState.CHANGED: Text(
                "changed since the pull before", style=f"bold {_c('warn')}"
            ),
            RowState.ERROR: Text("last pull failed", style=f"bold {_c('bad')}"),
            RowState.SETTLING: Text("change detected, settling", style=_c("muted")),
        }[state]

    def _events_text(self, row: _Row) -> Text:
        act = row.activity
        if act is None or not act.events:
            return Text("No events seen.", style=_c("dim"))
        # Sandroid's own reads (the stat / sha256sum of a pull, the AI's
        # reads) are no app activity: left out here, unless N shows all.
        ours = (
            set()
            if self.activity.show_all
            else {id(ev) for ev in own_read_events(act, canonical_key(row.key))}
        )
        events = [ev for ev in act.events if id(ev) not in ours]
        if not events:
            note = "Only Sandroid's own reads (N shows them)."
            if act.event_total > len(act.events):
                note = f"last {len(act.events)} of {act.event_total:,} events · {note}"
            return Text(note, style=_c("dim"))
        out = Text()
        # Separators: the marks, and the monitor's own timeline lines
        # (restart + gap, exit, lost events) -- see add_monitor_note.
        seps = [
            _Sep(m.when, f"{m.label()} · {m.when:%H:%M:%S}", "mark")
            for m in self._marks
        ]
        seps += [
            # A restart / exit / loss stands out; a followed sub-process less.
            _Sep(when, text, "warning" if level == "warning" else "note")
            for when, text, level in collapse_follow_notes(self._notes())
        ]
        # Separators newer than an event are printed above it (newest
        # first). The newest mark before the oldest event closes the list;
        # a restart / exit / loss between that mark and the oldest event
        # is in the file's time range too (a file first touched after a
        # restart still shows the restart).
        pending = sorted(seps, key=lambda m: m.when, reverse=True)
        oldest = events[0].when
        older = [m for m in pending if m.when < oldest and m.kind == "mark"]
        start = older[0].when if older else None
        notes = [
            m
            for m in pending
            if m.when < oldest
            and m.kind == "warning"
            and (start is None or m.when >= start)
        ][: self._MAX_OLDER_NOTES]
        pending = [m for m in pending if m.when >= oldest] + notes + older[:1]
        kept = len(act.events)
        if act.event_total > kept:
            # Only the newest EVENTS_PER_PATH are kept per file (Sandroid's
            # own reads among them): say so.
            out.append(f"last {kept} of {act.event_total:,} events", style=_c("dim"))
        # Identical consecutive events (the same op, companion, process and
        # other side; times differ) are one line with a count, newest time.
        run: list = []

        def flush() -> None:
            if run:
                self._event_line(
                    out,
                    run[0],
                    len(run),
                    self.activity.process_names,
                    self.activity.thread_pids,
                )
                run.clear()

        for ev in reversed(events):
            if pending and pending[0].when > ev.when:
                flush()
                while pending and pending[0].when > ev.when:
                    mark = pending.pop(0)
                    if out:
                        out.append("\n")
                    out.append(mark.text, style=_SEP_STYLE[mark.kind]())
            elif run and _event_kind(run[0]) != _event_kind(ev):
                flush()
            run.append(ev)
        flush()
        for mark in pending:
            out.append("\n")
            out.append(mark.text, style=_SEP_STYLE[mark.kind]())
        return out

    # -- changes (bursts of writes) ---------------------------------------------

    def _store_pulls(self, path: str) -> _StorePulls:
        """The auto-pulls of ``path`` in the store: kept versions (with the
        first write of the change they pulled for, ``trigger_event_at``) and
        "no change" checks (``event_at``).

        Read again only when the store changed (another version folder, or
        ``checks.jsonl`` written): the Inspector rebuilds on every batch
        touching the open file.
        """
        dirs = watchlist_store.version_dirs(path)
        try:
            st = watchlist_store.checks_file(path).stat()
            checks_sig: tuple | None = (st.st_mtime_ns, st.st_size)
        except OSError:
            checks_sig = None
        signature = (tuple(d.name for d in dirs), checks_sig)
        cached = self._pulls_cache.get(path)
        if cached is not None and cached.signature == signature:
            return cached
        pulls = _StorePulls(file_inspect.load_versions(path) if dirs else [], signature)
        for i, version in enumerate(pulls.versions):
            when = _local_time((version.record or {}).get("trigger_event_at"))
            if when is not None:
                pulls.stamps.append((when, i))
        try:
            checks = watchlist_store.version_checks(path) if checks_sig else []
        except Exception:
            checks = []
        for check in checks:
            when = _local_time(check.get("event_at"))
            if when is not None:
                pulls.stamps.append((when, None))
        self._pulls_cache.pop(path, None)
        self._pulls_cache[path] = pulls
        while len(self._pulls_cache) > 512:
            self._pulls_cache.pop(next(iter(self._pulls_cache)))
        return pulls

    def _change_outcomes(
        self, row: _Row, pulls: _StorePulls | None = None
    ) -> list[tuple[Any, str, str, str | None]]:
        """``(change, kind, text, version)`` per kept change, newest first.

        ``kind`` (what the auto-pull after the change found): ``"version"``
        (kept a version whose content differs, or could not be diffed),
        ``"same"`` (no content change: a "no change" check, or a version
        kept for changed bytes only), ``"first"`` (the file's first copy),
        ``""`` (no pull matched: not watched, or still settling).
        ``version`` is the kept version's folder name (None: no version, a
        "no change" check). A pull
        belongs to the change its first write falls in (``trigger_event_at``
        / ``event_at``, 1 s slack). Built once per store and activity state.
        """
        act = row.activity
        if act is None or not act.changes:
            return []
        changes = list(act.changes)
        if pulls is None and self._unpulled_text(row) is None:
            pulls = self._store_pulls(row.key)  # else: read by the caller
        last = changes[-1]
        memo_key = (
            row.key,
            id(act),
            act.change_count,
            len(changes),
            last.start,
            last.end,
            last.writes,
            pulls.signature if pulls is not None else None,
        )
        memo = self._outcomes_memo
        if memo is not None and memo[0] == memo_key:
            return memo[1]
        slack = timedelta(seconds=1)
        claimed: dict[int, tuple[str, str, str | None]] = {}
        lo, hi = changes[0].start - slack, last.end + slack
        for when, index in pulls.stamps if pulls is not None else []:
            if not lo <= when <= hi:
                continue  # before the kept changes, or after them
            # Stamps are cut to whole seconds (the first write was in
            # [when, when + 1 s)), so a stamp can fall in the slack of the
            # change before too: each pull belongs to one change only, the
            # one whose start lies nearest that second.
            fits = [
                i
                for i, change in enumerate(changes)
                if change.counted and change.start - slack <= when <= change.end + slack
            ]
            if not fits:
                continue

            def distance(i: int, when: datetime = when) -> float:
                start = changes[i].start
                if when <= start <= when + slack:
                    return 0.0
                return min(
                    abs((start - when).total_seconds()),
                    abs((start - when - slack).total_seconds()),
                )

            best = min(fits, key=distance)
            if best in claimed:
                continue
            if index is None:
                claimed[best] = ("same", "no content change", None)
            else:
                name = pulls.versions[index].name
                claimed[best] = (*pulls.outcome(index), name)
        outcomes = [
            (change, *claimed.get(i, ("", "", None)))
            for i, change in reversed(list(enumerate(changes)))
        ]
        self._outcomes_memo = (memo_key, outcomes)
        return outcomes

    def _session_stats(self, row: _Row) -> SegmentStats | None:
        """The whole session's stats of ``row``, its folded temp files in
        (as its count cell sums them, ``_fold_stats``).
        """
        act = row.activity
        if act is None:
            return None
        temps = [t.activity.stats(None) for t in row.folded if t.activity is not None]
        stats = act.stats(None)
        return _fold_stats(stats, temps) if temps else stats

    def _changes_summary(self, row: _Row) -> Text:
        """``6 (64 events) · 4 changed the content · 2 left it unchanged``
        (``· 1 first copy`` for the file's first pull). Sandroid's own reads
        are no events here (the model leaves them out).

        In a mark segment the row's count cell shows that segment's
        changes: ``2 in this part (9 events) · 6 in the session (64
        events)``.
        """
        stats = self._session_stats(row)
        n = stats.changes if stats is not None else 0
        text = Text()
        if self._segment is not None:
            part = row.stats
            text.append(f"{part.changes if part else 0:,} in this part")
            if part is not None:
                text.append(f" ({part.count:,} events)", style=_c("dim"))
            text.append(f" · {n:,} in the session")
        else:
            text.append(f"{n:,}")
        if stats is not None:
            text.append(f" ({stats.count:,} events)", style=_c("dim"))
        outcomes = self._change_outcomes(row)
        buckets = (
            ("version", "changed the content", "text"),
            ("same", "left it unchanged", "muted"),
            ("first", "first copy", "muted"),
        )
        for kind, words, color in buckets:
            count = sum(1 for _c_, k, _t, _v in outcomes if k == kind)
            if count:
                text.append(f" · {count} {words}", style=_c(color))
        return text

    def _changes_text(self, row: _Row) -> Text:
        """The Changes tab: one line per change (a burst of writes that
        went quiet), newest first, with what its auto-pull found.
        """
        act = row.activity
        if act is None or not act.changes:
            return Text(
                "No changes seen: writes that settle within "
                f"{CHANGE_QUIET_S:g} s count as one change.",
                style=_c("dim"),
            )
        out = Text()
        kept = sum(1 for c in act.changes if c.counted)
        if act.change_count > kept:
            out.append(
                f"last {kept} of {act.change_count:,} changes\n", style=_c("dim")
            )
        temps = _temp_changes(list(act.changes), row.folded)
        for i, (change, kind, text, _v) in enumerate(self._change_outcomes(row)):
            if i:
                out.append("\n")
            via = temps.get(id(change), [])
            start = min([change.start, *(t.start for _n, t in via)])
            # The change the Changes view's row shows: its time and words
            # stand out (no symbol).
            chosen = row.change is not None and change.seq == row.change.seq
            out.append(
                _fmt_time(start), style=f"bold {_c('title')}" if chosen else _c("dim")
            )
            out.append("  ")
            words = change_words(change, via)
            if chosen:
                words.stylize("bold")
            out.append_text(words)
            members = [m for m in sorted(change.members) if m]
            if members:
                out.append(f"  with {' '.join(members)}", style=_c("dim"))
            if kind == "version":
                out.append(f"  {text}", style=_c("ok"))
            elif kind in ("same", "first"):
                out.append(f"  {text}", style=_c("muted"))
        return out

    @staticmethod
    def _event_line(
        out: Text,
        ev,
        n: int = 1,
        names: dict[int, str] | None = None,
        threads: dict[int, int] | None = None,
    ) -> None:
        """One Events line (``n`` > 1: a run of identical events)."""
        if out:
            out.append("\n")
        out.append(_fmt_time(ev.when), style=_c("dim"))
        out.append("  ")
        out.append(
            f"{ev.label or '?':<7}", style=op_color(ev.category) or ev.color or ""
        )
        extra = []
        if ev.via:
            extra.append(ev.via)
        if ev.source == "renamed" and ev.other:
            extra.append(f"to {app_relative(ev.other)}")
        elif ev.source == "parent" and ev.other:
            extra.append(f"directory {app_relative(ev.other)} deleted")
        elif ev.other:
            extra.append(f"from {app_relative(ev.other)}")
        if ev.process or ev.pid is not None:
            extra.append(process_words(ev.process, ev.pid, names, threads))
        if extra:
            out.append("  " + " · ".join(extra), style=_c("dim"))
        if n > 1:
            out.append(f"  ×{n}", style=_c("muted"))

    #: Restart/exit/loss lines shown before a file's first event (newest).
    _MAX_OLDER_NOTES = 5

    def _notes(self) -> list[tuple[datetime, str, str]]:
        return list(getattr(self, "_monitor_notes", ()))

    def _review_summary(self, row: _Row) -> list:
        grid = self._grid()
        word = {"changed": "changed", "new": "new file", "deleted": "deleted"}
        cat = _REVIEW_OP[row.review_kind or "changed"]
        letter, color = OPS[cat][0], op_color(cat)
        grid.add_row(
            "change",
            Text(f"{letter} {word[row.review_kind or 'changed']}", style=color),
        )
        grid.add_row("run", self._review_title())
        record = self._review_record
        when = getattr(record, "completed_at", "") or getattr(record, "recorded_at", "")
        if when:
            grid.add_row("when", str(when).replace("T", " ")[:19])
        runs = self._runs_words(row)
        if runs:
            grid.add_row("runs", runs)
        grid.add_row("watch", self._watch_text(row))
        return [("", grid)]

    def _runs_words(self, row: _Row) -> str:
        """``changed in 2 of 3 runs`` from the Sessions row ("" with one run)."""
        from sandroid.core import rewind

        info = getattr(self._review_record, "rewind", None) or {}
        counts = info.get("counts") if isinstance(info, dict) else None
        total = (counts or {}).get("runs")
        if not isinstance(total, int) or total < 2:
            return ""
        n = (counts.get("files") or {}).get(row.key)
        return rewind.count_words(n, total) if isinstance(n, int) else ""

    def _review_diff(self, row: _Row):
        body = file_inspect.review_diff_body(
            self._scope, row.key, row.review_diff, self._inspect_notify
        )
        if body is not None:
            return body
        if row.review_diff:
            return render_diff(row.review_diff)
        return Text(
            {
                "new": "New in this run — no earlier version to diff.",
                "deleted": "Deleted in this run.",
            }.get(row.review_kind or "", "Changed, but the run kept no diff for it."),
            style=_c("dim"),
        )

    # -- AI highlights (highlight_bar) --------------------------------------------

    def _hl_cell(self, row: _Row) -> Text:
        if row.group is not None:
            return self._hl.inside_cell(_hl_key(m) for m in row.members)
        return self._hl.cell(_hl_key(row), name=row.key.rpartition("/")[2])

    def _hl_sections(self, row: _Row) -> list:
        last = row.activity.last if row.activity is not None else None
        return self._hl.sections(
            _hl_key(row), last_change=last.timestamp() if last else None
        )

    def _update_highlight_bar(self) -> None:
        """Count the view per highlight set and redraw the bar."""
        try:
            bar = self.query_one("#files-highlights", HighlightBar)
        except Exception:
            return
        if self._hl.active:
            if self.review:
                items: Any = (
                    (_hl_key(r), self._matches(r, ai=False), None, None)
                    for r in self._review_rows
                )
            else:
                items = self._hl_live_items()
            self._hl.measure(items, live=not self.review, changes=True)
        bar.show_text(self._hl.bar_text(self.size.width or 160, self._scope))
        left = self._hl.hint_remaining() if self._hl.active else None
        if left is not None and not self._hl_hint_timer:
            # The key hint of a new set goes after a few seconds.
            def _expire() -> None:
                self._hl_hint_timer = False
                self._update_highlight_bar()

            self._hl_hint_timer = True
            self.set_timer(left + 0.1, _expire)

    def _hl_live_items(self):
        """``(key, passes the other filters, None, last change)`` per live path.

        Watched (★) files are listed whatever their activity -- idle ones in
        the idle fold -- so they count as present while the ``/`` filter
        lets them through.
        """
        segment = self._segment
        wl = self._watchlist_or_none()
        for key, act in self.activity.paths.items():
            canon = canonical_key(key)
            if wl is not None and wl.watched_by(key) is not None:
                ok = self._matches(_Row(key=key, activity=act, watched=key), ai=False)
            else:
                ok = (
                    act.stats(segment) is not None
                    and (
                        self.activity.hide_reason(act, segment) is None
                        or self._hl.bypass_noise(canon)
                    )
                    and self._matches(_Row(key=key, activity=act), ai=False)
                )
            last = act.last.timestamp() if act.last else None
            yield canon, ok, None, last
        if wl is not None:
            for path in wl.rows:
                if path not in self.activity.paths:
                    row = _Row(key=path, watched=path)
                    yield canonical_key(path), self._matches(row, ai=False), None, None

    def _redraw_highlights(self, _keys: set[str] | None = None) -> None:
        """Highlights changed (AnnotationFeed, H, X): redraw, keep the cursor."""
        self._dirty = True
        self.refresh_rows()
        self.refresh_bindings()
        self._refresh_inspector()

    def _highlight_rows_snapshot(self) -> list[dict]:
        """Every file row of this view for the AI tools (one per canonical path).

        Live: every path with activity plus the watched files; REVIEW: the
        run's changed / new / deleted files. ``shown`` = passes the lens's
        own filters (rules, ``/``; a member of a folded group counts as
        shown), NOT the AI filter: the same test as the bar's counts
        (``_hl_live_items``), so a new query or an extend of the filter set
        sees every row the lens filters let through.
        """
        wl = self._watchlist_or_none()
        if self.review:
            out = [
                file_snapshot(
                    r.key,
                    shown=self._matches(r, ai=False),
                    watched=r.watched is not None,
                    review_kind=r.review_kind,
                    scope=self._scope,
                    diff=r.review_diff,
                )
                for r in self._review_rows
            ]
        else:
            shown = {key for key, ok, _seq, _last in self._hl_live_items() if ok}
            paths = dict.fromkeys([*self.activity.paths, *(wl.rows if wl else ())])
            out = [
                file_snapshot(
                    path,
                    shown=canonical_key(path) in shown,
                    act=self.activity.paths.get(path),
                    watched=wl is not None and wl.watched_by(path) is not None,
                )
                for path in paths
            ]
        unique: dict[str, dict] = {}
        for row in out:
            unique.setdefault(row["key"], row)
        return list(unique.values())

    def handle_escape(self) -> bool:
        """Esc (MainScreen hook, input closed): clear an applied ``/`` filter,
        else leave the AI filter (the rows stay highlighted).
        """
        try:
            field = self.query_one("#files-input", _LensInput)
        except Exception:
            field = None
        if field is not None and self.screen.focused is field:
            self.close_input(cancel=True)
            return True
        if self._filter:
            self._filter = ""
            self.refresh_rows()
            self.app.notify("Filter cleared", timeout=2)
            return True
        if not self._hl.leave_filter():
            return False
        self._redraw_highlights()
        self.app.notify(
            "AI filter off — the rows stay highlighted", timeout=2, markup=False
        )
        return True

    def action_cycle_highlight_filter(self) -> None:
        """``H``: AI filter off -> set 1 -> ... -> off."""
        notice = self._hl.cycle_filter()
        self._redraw_highlights()
        if notice:
            # The notice holds the set's label (chat agent text): no markup.
            self.app.notify(notice, timeout=3, markup=False)

    def action_clear_highlights(self) -> None:
        """``X``: remove this lens's highlight sets (asks first)."""
        self._hl.confirm_clear(self.app, self._redraw_highlights)

    # -- actions ----------------------------------------------------------------------

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action in ("pull", "pull_all", "quick_look_path", "open_recording") and (
            self.review
        ):
            return False
        if (
            action
            in (
                "toggle_since_mark",
                "step_mark",
                "mute_row",
                "toggle_watched_only",
                "toggle_view",
            )
            and self.review
        ):
            return False
        if action in ("cycle_highlight_filter", "clear_highlights"):
            return self._hl.active
        return True

    def _group_row_hint(self, row: _Row) -> bool:
        """``w``/``u`` on a group row (cache folder, idle ★ fold): say how to
        reach its files instead of acting on the folder. A line of the
        Changes view (a note, a monitor line) is no file either.
        """
        if row.sep is not None:
            self.app.notify("A note line, not a file.", severity="warning", timeout=3)
            return True
        if row.group is None:
            return False
        self.app.notify(
            "A group row — Enter or Right lists its files.",
            severity="warning",
            timeout=3,
        )
        return True

    def _not_a_file_hint(self, row: _Row) -> bool:
        """``w``/``u``/``v`` on a pipe, socket or kernel file (the monitor's
        "Only files" off): say there is no file to act on.
        """
        act = row.activity
        if act is None or not act.pseudo:
            return False
        self.app.notify(
            "Not a file on the device's storage (a pipe, socket or kernel "
            "file): nothing to pull, watch or look at.",
            severity="warning",
            timeout=4,
        )
        return True

    def action_toggle_watch(self) -> None:
        row = self.current_row()
        if row is None:
            self.app.notify("No file selected.", severity="warning")
            return
        if self._group_row_hint(row) or self._not_a_file_hint(row):
            return
        wl = self.watchlist
        if row.watched is not None and row.watched != row.key and not row.pattern:
            self.app.notify(
                toast_paths(self.app, f"Watched via {row.watched} — unwatch that row."),
                severity="warning",
            )
            return
        if row.watched is not None:
            wl.unwatch(row.key)
            return
        path = self._absolute(row.key)
        if path is None:
            self.app.notify(
                "Unknown app root — use n to watch the full path.", severity="warning"
            )
            return
        from .monitor_view import split_companion

        wl.add_path(split_companion(path)[0])

    def action_pull(self) -> None:
        row = self.current_row()
        if row is None:
            self.app.notify("No file selected.", severity="warning")
            return
        if self._group_row_hint(row) or self._not_a_file_hint(row):
            return
        wl = self.watchlist
        if row.pattern:
            wl.pull([p for p in wl.rows if wl._pattern_matches(row.key, p)])
            return
        if row.key in wl.rows:
            wl.pull([row.key])
            return
        act = row.activity
        if act is not None and (act.deleted or act.moved_to or act.is_dir):
            what = (
                "a directory"
                if act.is_dir
                else "renamed away"
                if act.moved_to
                else "deleted on the device"
            )
            self.app.notify(
                toast_paths(self.app, f"Nothing to pull: {what}."), severity="warning"
            )
            return
        if row.watched is None:
            path = self._absolute(row.key)
            if path is not None and wl.add_path(path) and path in wl.rows:
                # Watching pulls a first version already: no second pull of
                # the same file on top of it.
                if not wl.is_pulling(path):
                    wl.pull([path])
                return
        self.app.notify("Nothing to pull for this row yet.", severity="warning")

    def action_pull_all(self) -> None:
        self.watchlist.pull_all()

    # -- quick look (v / V) -------------------------------------------------------

    def action_quick_look(self) -> None:
        """``v``: look inside the file without watching it.

        A watched file (or one with kept versions) opens on its newest
        version -- nothing is pulled. Any other file gets one fresh copy
        (it replaces the previous quick-look copy; never a version) and the
        Inspector opens on its Content tab.
        """
        row = self.current_row()
        if row is None:
            self.app.notify("No file selected.", severity="warning")
            return
        if self._group_row_hint(row) or self._not_a_file_hint(row):
            return
        if row.pattern:
            self.app.notify(
                "A pattern — v looks at one file. Pick one of its files.",
                severity="warning",
                timeout=3,
            )
            return
        if row.review_kind is not None:
            self._open_content(row)  # REVIEW: the run's own copies
            return
        act = row.activity
        if act is not None and (act.deleted or act.moved_to or act.is_dir):
            what = (
                "a directory"
                if act.is_dir
                else "renamed away"
                if act.moved_to
                else "deleted on the device"
            )
            self.app.notify(
                toast_paths(self.app, f"Nothing to look at: {what}."),
                severity="warning",
            )
            return
        if self._unpulled_text(row) is None:
            self._look_at_versions(row)
            return
        path = self._absolute(row.key)
        if path is None:
            self.app.notify(
                "Unknown app root — use V to look at the full path.",
                severity="warning",
            )
            return
        self._start_quick_look(path, row)

    def action_quick_look_path(self) -> None:
        """``V``: type a device path to look at (no row needed)."""
        self.open_input("look")

    def _look_at_versions(self, row: _Row) -> None:
        """A watched file: its newest version, nothing pulled. Never pulled
        yet: ``v`` pulls its first version (as ``u``), into its history.
        """
        if file_inspect.load_versions(row.key):
            file_inspect.state_for(row.key).selected = None
        else:
            wl = self._watchlist_or_none()
            if wl is not None and row.key in wl.rows and not wl.is_pulling(row.key):
                wl.pull([row.key])
        self._open_content(row)

    def action_open_recording(self) -> None:
        """``J``: open the newest recording that copied the inspected (else
        the selected) file, in its run's scope, on the Versions tab.
        """
        row = self._inspected_row() or self.current_row()
        if row is None or row.group is not None or row.sep is not None:
            self.app.notify("No file selected.", severity="warning", timeout=3)
            return
        if not file_inspect.recordings_of(row.key):
            self.app.notify(
                "No recording copied this file.", severity="warning", timeout=3
            )
            return
        self._open_recording(row.key)

    @staticmethod
    def _recording_copy_of(path: str, version: str | None) -> str | None:
        """The recording ``version`` of ``path`` was pulled for, when that
        copy is not in the LIVE Versions list (None: a live copy, unknown).
        """
        if not version:
            return None
        try:
            for v in file_inspect.load_versions(path):
                if v.name == version:
                    if v.rec_id is None:
                        return None
                    live = {x.name for x in file_inspect.live_versions(path)}
                    return None if version in live else v.rec_id
        except Exception:
            logger.debug("FilesPanel: version lookup failed", exc_info=True)
        return None

    def _open_recording(
        self, path: str, rec_id: str | None = None, version: str | None = None
    ) -> bool:
        """Switch to the run of the newest recording that copied ``path``
        (or of ``rec_id``; MainScreen.set_scope) and inspect ``path`` there
        once it loads, with the copy ``version`` (a folder name) selected.
        """
        from sandroid.core import run_history

        if rec_id is None:
            rec_ids = file_inspect.recordings_of(path)
            rec_id = rec_ids[-1] if rec_ids else None
        rec = file_inspect.recording_for(rec_id)
        run_id = ""
        if rec is not None:
            run_id = rec.run_id or (rec.runs[-1].get("run_id") if rec.runs else "")
        if not run_id or run_history.run_dir_for_scope(run_id) is None:
            self.app.notify(
                "That recording has no row in Sessions (it is from another "
                "session, or it was deleted).",
                severity="warning",
                timeout=4,
            )
            return True
        ms = self._main_screen()
        if ms is None:
            return False
        self._pending_inspect = path
        self._pending_copy = version
        ms.set_scope(run_history.scope_for_run(run_id), rec.name)
        return True

    def _inspected_row(self) -> _Row | None:
        """The file row the open Inspector shows, also one that is not in
        the list (``V`` on a path the monitor never saw); ``None`` when the
        Inspector shows something else or the row under the cursor.
        """
        ms = self._main_screen()
        if ms is None or not getattr(ms, "inspector_is_open", False):
            return None
        key = getattr(ms.inspector_content, "key", None)
        if not (isinstance(key, tuple) and len(key) == 3 and key[0] == "files"):
            return None
        if key[1] != (self._scope or "live"):
            return None
        current = self.current_row()
        if current is not None and current.key == key[2]:
            return current
        if any(r.key == key[2] for r in self._rows):
            return None  # a listed row: the cursor decides, as before
        return self._row_for(key[2])

    def _start_quick_look(self, path: str, row: _Row) -> None:
        key = row.key

        def done(_path: str, error: str | None) -> None:
            if error:
                self.app.notify(
                    toast_paths(self.app, f"Quick look failed: {error}"),
                    severity="warning",
                    timeout=6,
                )
            ms = self._main_screen()
            shown = (
                ms is not None
                and getattr(ms, "inspector_is_open", False)
                and getattr(ms.inspector_content, "key", None)
                == self._inspector_key(key)
            )
            if shown:
                current = self._row_for(key) or row
                ms.update_inspector(self._inspector_for(current))
            elif not error:
                name = app_relative(key).rpartition("/")[2] or key
                self.app.notify(f"Quick look ready: {name} (v shows it).", timeout=4)

        if not self.watchlist.quick_look(path, done):
            self.app.notify("Still pulling the last quick look of this file…")
        self._open_content(row)

    def _open_content(self, row: _Row) -> None:
        """Open the Inspector on ``row``'s Content tab."""
        ms = self._main_screen()
        if ms is None:
            return
        ms.open_inspector(self._inspector_for(row))
        try:
            from .lens_shell import Inspector

            inspector = ms.query_one("#inspector", Inspector)
            names = [name for name, _sections in inspector.content.tabs]
            if "Content" in names:
                inspector.select_tab(names.index("Content"))
        except Exception:
            pass

    def _look_at_path(self, path: str) -> None:
        """``V`` submitted: ``path`` (absolute, one file) like ``v`` on its row."""
        key = self._known_alias(canonical_device_path(path))
        row = self._path_row(key)
        if row is None:
            row = self._row_for(key) or _Row(key=key)
        if self._unpulled_text(row) is None:
            self._look_at_versions(row)
            return
        self._start_quick_look(path, row)

    def action_toggle_since_mark(self) -> None:
        """``A``: everything ↔ since the last mark."""
        if not self._marks:
            self.app.notify(
                "No notes or sections yet — B adds a note, # starts a section.",
                severity="warning",
            )
            return
        self._segment = None if self._segment is not None else len(self._marks)
        self.refresh_rows()

    def action_step_mark(self, delta: int) -> None:
        """``<``/``>``: the segment before / after the viewed one."""
        if not self._marks:
            self.app.notify(
                "No notes or sections yet — B adds a note, # starts a section.",
                severity="warning",
            )
            return
        last = len(self._marks)
        current = last if self._segment is None else self._segment
        self._segment = max(0, min(last, current + delta))
        self.refresh_rows()

    def action_noise_rules(self) -> None:
        """``R``: the live hide / group rule editor."""
        from sandroid.tui.modals.noise_rules_modal import NoiseRulesModal

        self.app.push_screen(
            NoiseRulesModal(self.activity.rules.to_list(), self.apply_noise_rules)
        )

    def apply_noise_rules(
        self, rules: list[dict], persist: bool = True, append: bool = False
    ) -> str | None:
        """Use ``rules`` now (and save them as ``tui.files_noise_rules``).

        ``append``: add ``rules`` to the current ones (an equal rule is not
        added twice; a saved rule replaces an equal session-only one).
        Session-only rules (``"session": True``, from ``M``) apply but are
        never saved. Returns an error text when the rules could not be saved
        (they still apply).
        """
        if append:
            merged = self.activity.rules.to_list()
            ident = [(r["action"], r["kind"], r["pattern"]) for r in merged]
            for rule in rules:
                key = (rule.get("action"), rule.get("kind"), rule.get("pattern"))
                if key not in ident:
                    merged.append(dict(rule))
                    ident.append(key)
                elif not rule.get("session"):
                    merged[ident.index(key)] = dict(rule)
            rules = merged
        self.activity.rules = NoiseRules(rules)
        self._dirty = True
        self.refresh_rows()
        if not persist:
            return None
        try:
            from sandroid.config import update_config
            from sandroid.config.schema import FILES_RULES_VERSION

            update_config(
                {
                    "tui.files_noise_rules": self.activity.rules.saved_list(),
                    "tui.files_noise_rules_version": FILES_RULES_VERSION,
                }
            )
        except Exception as exc:
            logger.warning(f"Could not save the Files rules: {exc}")
            return str(exc)
        return None

    def mute_choices(self, row: _Row) -> list[tuple[str, str, dict, int]]:
        """``M``: ``(label, shown path, hide rule, rows it would hide)`` per
        scope -- this folder, the parent folder, this file (a group row: its
        folder only). The parent is left out when it is the app's data root
        or shallower.
        """

        def folder_rule(folder: str) -> dict:
            return {"action": "hide", "kind": "prefix", "pattern": folder + "/"}

        out: list[tuple[str, str, dict, int]] = []
        if row.group is not None:
            folder = row.group
            out.append(("this folder", folder + "/", folder_rule(folder)))
        else:
            import glob

            folder = row.key.rpartition("/")[0]
            if folder:
                out.append(("this folder", folder + "/", folder_rule(folder)))
                parent = folder.rpartition("/")[0]
                if parent.count("/") >= 2 and app_relative(parent + "/x") != "x":
                    out.append(("parent folder", parent + "/", folder_rule(parent)))
            rule = {"action": "hide", "kind": "glob", "pattern": glob.escape(row.key)}
            out.append(("this file", row.key, rule))
        return [
            (label, shown, rule, self._mute_count(rule)) for label, shown, rule in out
        ]

    def _mute_count(self, rule: dict) -> int:
        """The rows ``rule`` would hide now (watched rows are never hidden)."""
        parsed = NoiseRule.from_dict(rule)
        if parsed is None:
            return 0
        wl = self._watchlist_or_none()
        n = 0
        for key, act in self.activity.paths.items():
            if parsed.folder_for(key) is None or act.stats(self._segment) is None:
                continue
            if wl is not None and wl.watched_by(key) is not None:
                continue
            if self.activity.hide_reason(act, self._segment) is None:
                n += 1
        return n

    def action_mute_row(self) -> None:
        """``M``: hide rows like the selected one (chooser, see the doc)."""
        row = self.current_row()
        if row is None or row.fold or row.pattern or row.sep is not None:
            self.app.notify("Select a file or folder row to hide.", severity="warning")
            return
        from sandroid.tui.modals.noise_rules_modal import MuteRowModal

        self.app.push_screen(MuteRowModal(self.mute_choices(row), self.apply_mute))

    def apply_mute(self, rule: dict, always: bool = False) -> None:
        """Add a hide rule from ``M``: session-only unless ``always``."""
        rule = {**rule, "enabled": True}
        if not always:
            rule["session"] = True
        error = self.apply_noise_rules([rule], persist=always, append=True)
        shown = app_relative(str(rule.get("pattern", "")))
        if error:
            self.app.notify(
                f"Hidden, but not saved: {error}", severity="warning", markup=False
            )
            return
        how = "saved" if always else "this session"
        self.app.notify(
            toast_paths(self.app, f"Hidden: {shown} ({how}; R undoes)"),
            timeout=4,
            markup=False,
        )

    def action_toggle_watched_only(self) -> None:
        """``W``: watched files only ↔ all rows."""
        self._watched_only = not self._watched_only
        self._dirty = True
        self.refresh_rows()

    def action_toggle_noise(self) -> None:
        self.activity.show_all = not self.activity.show_all
        self.app.notify(
            "Showing every path (raw)."
            if self.activity.show_all
            else "Hide / group rules on (R edits them)."
        )
        self.refresh_rows()

    def action_toggle_full_paths(self) -> None:
        self._full_paths = not self._full_paths
        self.refresh_rows()

    def action_cycle_sort(self) -> None:
        """``O``: order the rows by recency, name (natural) or change count."""
        if self.changes_view:
            self.app.notify("Changes are listed in time order · t lists by file.")
            return
        self._sort = SORT_MODES[(SORT_MODES.index(self._sort) + 1) % len(SORT_MODES)]
        self.app.notify(f"Sorted by {self._sort}.")
        self.refresh_rows()

    def action_clear(self) -> None:
        self.activity.reset()
        # The Changes view's lines (notes, monitor lines) start over too.
        self._cleared_at = datetime.now()
        self._cap_from = None
        self._expanded = {e for e in self._expanded if "\x1f" not in e}
        self._outcome_cache.clear()
        self.refresh_rows()

    def set_view(self, view: str) -> None:
        """List one row per change (``"changes"``) or per file (``"files"``)."""
        if view not in VIEWS or view == self._view:
            return
        current = self.current_row()
        self._view = view
        self._cap_from = None
        self._shown = []
        self._shown_layout = None
        self._dirty = True
        self.refresh_rows()
        self.refresh_bindings()
        if current is None or current.sep is not None or self.following:
            return
        # The same file in the other view: its row (by file), its newest
        # change row (Changes view), else the group holding it.
        path = current.key
        row = self._path_row(path) or next(
            (
                r
                for r in reversed(self._rows)
                if r.group is not None
                and (r.key == path or any(m.key == path for m in r.members))
            ),
            None,
        )
        if row is None:
            return
        self._inspected_rid = row.rid
        try:
            self.table.move_cursor(row=self.table.get_row_index(row.rid), animate=False)
        except Exception:
            pass

    def action_toggle_view(self) -> None:
        """``t``: one row per change in time order ↔ one row per file."""
        self.set_view("files" if self._view == "changes" else "changes")
        self.app.notify(
            "One row per change, in time order (t lists by file)."
            if self._view == "changes"
            else "One row per file (t lists the changes in time order).",
            timeout=3,
        )

    def action_zoom(self) -> None:
        row = self._inspected_row() or self.current_row()
        if row is not None and row.sep is not None:
            row = None  # a note line: no file to zoom
        if row is not None and self._zoom_inspected(row):
            return
        diff: Any = None
        if row is not None and row.review_diff:
            diff = row.review_diff
        elif row is not None:
            wl = self._watchlist_or_none()
            info = wl.rows.get(row.key) if wl is not None else None
            diff = info.diff_text if info is not None else None
        if not diff:
            self.app.notify("No diff for this row.", severity="warning")
            return
        from sandroid.tui.modals.diff_zoom_modal import DiffZoomModal

        self.app.push_screen(DiffZoomModal(diff_text=diff_markup(diff), title=row.key))

    # -- inline input (/ filter, n add path) ---------------------------------------

    def action_filter(self) -> None:
        self.open_input("filter")

    def action_add_path(self) -> None:
        self.open_input("add")

    def open_input(self, mode: str) -> None:
        field = self.query_one("#files-input", _LensInput)
        field.mode = mode
        if mode == "filter":
            field.placeholder = "filter paths   Enter keep · Esc clear"
            field.value = self._filter
        elif mode == "look":
            field.placeholder = (
                "/data/data/<pkg>/databases/app.db   Enter look · Esc cancel"
            )
            field.value = self._prefill()
        else:
            field.placeholder = (
                "/data/data/<pkg>/databases/*   Enter watch · Esc cancel"
            )
            field.value = self._prefill()
        self._add_prefill = field.value if mode in ("add", "look") else ""
        self._input_message("")
        field.set_class(True, "-shown")
        field.focus()
        field.cursor_position = len(field.value)
        if mode == "filter" and field.value:
            # Reopened: the old filter is selected, typing replaces it.
            from textual.widgets.input import Selection

            field.selection = Selection(0, len(field.value))

    def close_input(self, cancel: bool = False) -> None:
        field = self.query_one("#files-input", _LensInput)
        if cancel and field.mode == "filter" and self._filter:
            self._filter = ""
            self.refresh_rows()
        field.mode = "filter"
        field.value = ""
        field.set_class(False, "-shown")
        self._input_message("")
        self.focus()

    def _input_message(self, text: str) -> None:
        """Show (or with ``""`` hide) a refusal under the ``n`` field, in red."""
        try:
            msg = self.query_one("#files-input-msg", Static)
        except Exception:
            return
        msg.update(Text(text, style=f"bold {_c('bad')}"))
        msg.set_class(bool(text), "-shown")

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id != "files-input":
            return
        if event.input.mode != "filter":
            self._input_message("")  # an edit after a refusal
            return
        if not event.input.has_class("-shown"):
            return
        self._filter = event.value.strip()
        self.refresh_rows()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "files-input":
            return
        event.stop()
        if event.input.mode == "filter":
            self._filter = event.value.strip()
            if self._filter and self.following:
                # Enter keeps the match selected: stop following, so new rows
                # (and Esc clearing the filter later) leave the cursor on it.
                self.set_following(False)
            self.close_input()
            return
        path = event.value.strip()
        prefill = self._add_prefill
        if (
            prefill
            and path.startswith(prefill)
            and path[len(prefill) :].startswith("/")
        ):
            # An absolute path typed after the /data/data/<pkg>/ prefill.
            path = path[len(prefill) :]
        if path and not path.startswith("/"):
            # Relative to the monitored app, else the selected one (the app
            # may be stopped).
            path = self._absolute(path) or path
        if event.input.mode == "look":
            self._submit_look(path)
            return
        if path.endswith("/") and "*" not in path and path.startswith("/"):
            path += "*"  # a folder: everything in it
        if not path or (path.endswith("/") and "*" not in path):
            self.app.notify("Type a file path or a pattern with *.", severity="warning")
            return
        # Absolute device paths only, no shell metacharacters (quoting is
        # safe either way; such input is a typo or a smuggled command).
        problem = watch_path_problem(path)
        if problem is not None:
            self.app.notify(problem, severity="warning")
            return
        wl = self.watchlist
        if wl.already_watched(path):
            self.close_input()
            self.app.notify(f"Already watched: {path}", timeout=3)
            return
        missing = wl.missing_folder(path)
        if missing is not None:
            self._input_message(f"Not found on the device: {missing}")
            return
        if wl.add_path(path):
            self.close_input()

    def _submit_look(self, path: str) -> None:
        """Enter in the ``V`` field: one file path, then a quick look."""
        if not path or path.endswith("/") or any(c in path for c in "*?"):
            self._input_message("Type one file path (no folder, no * pattern).")
            return
        if any(part in (".", "..") for part in path.split("/")):
            self._input_message("Type the path without . or .. parts.")
            return
        problem = watch_path_problem(path)
        if problem is not None:
            self._input_message(problem)
            return
        missing = self.watchlist.missing_folder(path)
        if missing is not None:
            self._input_message(f"Not found on the device: {missing}")
            return
        self.close_input()
        self._look_at_path(path)

    # -- watchlist changes ------------------------------------------------------------

    def on_watchlist_view_changed(self, event: WatchlistView.Changed) -> None:
        event.stop()
        if self.review:
            wl = self._watchlist_or_none()
            for row in self._review_rows:
                row.watched = wl.watched_by(row.key) if wl is not None else None
        self.refresh_rows()
        self._refresh_inspector(event.paths)
