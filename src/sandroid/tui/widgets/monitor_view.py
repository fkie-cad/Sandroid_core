"""File-activity model behind the Files lens (non-visual).

The file monitor (``tui/controllers/monitor_controller.py``) publishes each
flush batch as ONE ``EventType.TASK_OUTPUT`` event with ``source="monitor"``
and ``data["batch"]`` a list of structured ``FileSystemMonitorItem``s. The
Files lens (:class:`~sandroid.tui.widgets.files_panel.FilesPanel`) feeds
those batches into :class:`FileActivity`, which owns everything that used to
live in the old Monitor sub-tab's ``MonitorView`` except the drawing:

* **tally** -- per-category counters, bumped for EVERY item unconditionally
  (the "always tally, conditionally render" invariant: the hidden-count in
  the lens caption must never undercount);
* **collapse per path** -- one :class:`PathActivity` per file (keyed by the
  full on-device path when the monitor provides it) with the ops seen, the
  event count, first/last time, the processes and a short event history.
  SQLite ``-wal``/``-journal``/``-shm`` events fold onto their database
  (that is what the watchlist pulls, companions included; a ``-shm`` write
  is no content change of the database, so it never counts as a write for
  auto-pull: SQLite touches it on every read). Keys are canonical
  (``adb_utils.canonical_device_path``): ``/data/user/0/<pkg>`` and
  ``/data/data/<pkg>`` are one row, ``databases/`` is ``databases``. A
  rename marks its source row "→ new name"; a deleted directory marks its
  known files deleted (``rm -r`` unlinks them by relative name, which the
  probes don't match);
* **visibility** -- ``tui.monitor_event_visibility`` (always/verbose/never per
  category, OPEN/CLOSE "noise" is verbose by default, i.e. open-only rows are
  hidden) plus the editable path rules ``tui.files_noise_rules``
  (:class:`NoiseRules`): *hide* rules (by default only OS paths such as
  ``/proc/`` or ``/data/dalvik-cache/`` -- never the app's own data, and not
  ``/data/local/tmp``) and *group* rules (``cache/``, ``code_cache/``: one
  expandable row per folder). ``show_all`` (key ``N`` in the lens) shows every
  path raw; "never" stays hidden;
* **segments** -- marks (``set_marks``) split the session into segments;
  every path keeps per-segment stats (:class:`SegmentStats`) so the lens can
  show "only what happened since mark N";
* **writes** -- after each :meth:`FileActivity.ingest`, ``writes`` lists the
  create/modify/rename-into events of that batch (what auto-pull acts on);
* **auto-groups** -- :func:`auto_group_folders`: many sibling files touched
  in one folder (``tui.files_auto_group_min``, default 20; machine-made
  names such as ``123`` / hex / UUIDs from 2/5 of it) fold into one group
  row, like a group rule's;
* **cap** -- ``tui.monitor_max_lines`` (default 500) bounds the number of
  rows (a group row is one slot). Over it, rule-hidden rows go first, then
  open-only rows, then the oldest shown rows; ``protected`` rows (the lens:
  watched and AI-highlighted files) are never dropped. ``dropped`` counts
  the files dropped, never silently.

Pure Python, no Textual imports: unit-testable without a Pilot harness.
"""

from __future__ import annotations

import bisect
import fnmatch
import itertools
import math
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING

from sandroid.config.schema import (
    FILES_OS_PREFIXES,
    FILES_RULE_ACTIONS,
    FILES_RULE_KINDS,
    default_files_noise_rules,
    files_noise_rules_overrides,
    merge_files_noise_rules,
)
from sandroid.core.adb_utils import canonical_device_path

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from sandroid.tui.controllers.monitor_controller import FileSystemMonitorItem

#: category -> (op letter, colour). Order = display order of the ops column.
OPS: dict[str, tuple[str, str]] = {
    "create": ("C", "#4ade80"),
    "modify": ("M", "#a78bfa"),
    "rename": ("R", "#facc15"),
    "delete": ("D", "#fb7185"),
    "attrs": ("A", "#7dd3fc"),
    "noise": ("o", "#5b6479"),
}
#: category -> the lens theme token its letter / label is drawn in (the
#: colours above are the default theme's; ``op_color`` follows the theme).
OP_TOKENS: dict[str, str] = {
    "create": "ok",
    "modify": "screen",
    "rename": "warn",
    "delete": "bad",
    "attrs": "title",
    "noise": "dim",
}


def op_color(category: str | None) -> str | None:
    """The running theme's colour of an op category (None: unknown)."""
    token = OP_TOKENS.get(category or "")
    if token is None:
        return None
    from sandroid.tui.themes import lens_palette

    return str(getattr(lens_palette(), token))


#: Events kept per path for the Inspector's Events tab.
EVENTS_PER_PATH = 30

#: App-private data roots; stripped for the app-relative display path. The
#: device-encrypted (``user_de``) and external (``Android/data``) roots are
#: different directories, so they keep a short marker (``@de/``, ``@ext/``)
#: and never read like the main data directory's ``files/x``.
_APP_ROOT_RE = re.compile(r"^/data/(?:data|user/\d+)/[^/]+/")
_DE_APP_ROOT_RE = re.compile(r"^/data/user_de/\d+/[^/]+/")
_EXT_APP_ROOT_RE = re.compile(r"^/(?:sdcard|storage/emulated/\d+)/Android/data/[^/]+/")

#: The default hide prefixes, rule kinds/actions and rules live with the
#: config schema (``tui.files_noise_rules``).
OS_PREFIXES = FILES_OS_PREFIXES
RULE_KINDS = FILES_RULE_KINDS
RULE_ACTIONS = FILES_RULE_ACTIONS
DEFAULT_NOISE_RULES: tuple[dict, ...] = tuple(default_files_noise_rules())


@dataclass(frozen=True)
class NoiseRule:
    """One path rule of the Files lens.

    ``kind``: ``prefix`` (absolute path starts with it), ``segment`` (a
    directory of the path is named so, case-insensitive), ``suffix`` (the
    file name ends with it, case-insensitive) or ``glob`` (``fnmatch`` on the
    absolute or the app-relative path). ``action``: ``hide`` the row, or
    ``group`` it into one row per folder.
    """

    action: str
    kind: str
    pattern: str
    enabled: bool = True
    #: A rule for this session only (``M`` in the lens): never saved.
    session: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> NoiseRule | None:
        try:
            action = str(data.get("action", "hide"))
            kind = str(data.get("kind", ""))
            pattern = str(data.get("pattern", ""))
        except AttributeError:
            return None
        if action not in RULE_ACTIONS or kind not in RULE_KINDS or not pattern:
            return None
        return cls(
            action,
            kind,
            pattern,
            bool(data.get("enabled", True)),
            bool(data.get("session", False)),
        )

    def to_dict(self) -> dict:
        out = {
            "action": self.action,
            "kind": self.kind,
            "pattern": self.pattern,
            "enabled": self.enabled,
        }
        if self.session:
            out["session"] = True
        return out

    def folder_for(self, path: str) -> str | None:
        """The folder this rule matches ``path`` by (``None``: no match).

        ``segment``: the path up to the matching directory; ``prefix``: the
        prefix itself; ``suffix``/``glob``: the file's own directory.
        """
        if not path:
            return None
        head, _sep, name = path.rpartition("/")
        if self.kind == "prefix":
            prefix = self.pattern
            if path.startswith(prefix) or path == prefix.rstrip("/"):
                return prefix.rstrip("/") or "/"
            return None
        if self.kind == "segment":
            wanted = self.pattern.strip("/").lower()
            parts = path.split("/")
            for i, part in enumerate(parts[:-1]):
                if part and part.lower() == wanted:
                    return "/".join(parts[: i + 1])
            return None
        if self.kind == "suffix":
            return head if name.lower().endswith(self.pattern.lower()) else None
        if self.kind == "glob":
            rel = app_relative(path)
            hit = fnmatch.fnmatchcase(path, self.pattern) or (
                rel != path and fnmatch.fnmatchcase(rel, self.pattern)
            )
            return head if hit else None
        return None

    def label(self) -> str:
        return f"{self.kind} {self.pattern}"


class NoiseRules:
    """The ordered rule list; :meth:`classify` answers per path (cached)."""

    def __init__(self, rules: Iterable[NoiseRule | dict] | None = None) -> None:
        parsed: list[NoiseRule] = []
        source = DEFAULT_NOISE_RULES if rules is None else rules
        for rule in source:
            if isinstance(rule, dict):
                rule = NoiseRule.from_dict(rule)
            if isinstance(rule, NoiseRule):
                parsed.append(rule)
        self.rules: list[NoiseRule] = parsed
        self._cache: dict[str, tuple[str, NoiseRule, str] | None] = {}

    @classmethod
    def from_config(cls) -> NoiseRules:
        """``tui.files_noise_rules`` of the live config (defaults on error)."""
        try:
            from sandroid.config import get_config

            tui = get_config().tui
            return cls(
                merge_files_noise_rules(
                    tui.files_noise_rules,
                    getattr(tui, "files_noise_rules_version", None),
                )
            )
        except Exception:
            return cls()

    def to_list(self) -> list[dict]:
        return [rule.to_dict() for rule in self.rules]

    def saved_list(self) -> list[dict]:
        """What to save in the config: the user's changes to the defaults
        (own rules, defaults turned off); session-only rules left out.
        """
        return files_noise_rules_overrides(
            [rule.to_dict() for rule in self.rules if not rule.session]
        )

    def classify(self, path: str) -> tuple[str, NoiseRule, str] | None:
        """``("hide", rule, folder)`` / ``("group", rule, folder)`` or None.

        Hide rules win over group rules; within an action the first enabled
        matching rule wins.
        """
        if path in self._cache:
            return self._cache[path]
        result = None
        for action in RULE_ACTIONS:
            for rule in self.rules:
                if not rule.enabled or rule.action != action:
                    continue
                folder = rule.folder_for(path)
                if folder is not None:
                    result = (action, rule, folder)
                    break
            if result is not None:
                break
        if len(self._cache) > 20000:
            self._cache.clear()
        self._cache[path] = result
        return result

    def hidden_by(self, path: str) -> NoiseRule | None:
        hit = self.classify(path)
        return hit[1] if hit is not None and hit[0] == "hide" else None

    def group_of(self, path: str) -> str | None:
        """The group folder of ``path`` (``None`` if not grouped)."""
        hit = self.classify(path)
        return hit[2] if hit is not None and hit[0] == "group" else None


_PKG_OF_RE = re.compile(
    r"^/(?:data/(?:data|user/\d+|user_de/\d+)|"
    r"(?:sdcard|storage/emulated/\d+)/Android/data)/([^/]+)/"
)


def app_package(path: str) -> str | None:
    """The package whose data directory holds ``path`` (``None`` otherwise)."""
    match = _PKG_OF_RE.match(path)
    return match.group(1) if match else None


def app_relative(path: str) -> str:
    """``/data/data/<pkg>/shared_prefs/x.xml`` -> ``shared_prefs/x.xml``.

    ``/data/user_de/0/<pkg>/x`` -> ``@de/x`` and
    ``/sdcard/Android/data/<pkg>/x`` -> ``@ext/x`` (other directories).
    """
    for regex, marker in (
        (_APP_ROOT_RE, ""),
        (_DE_APP_ROOT_RE, "@de/"),
        (_EXT_APP_ROOT_RE, "@ext/"),
    ):
        match = regex.match(path)
        if match:
            rest = path[match.end() :]
            return marker + rest if rest else path
    return path


#: A machine-made file name (after one short extension is dropped): all
#: digits, 8+ hex digits, or a UUID.
_MACHINE_NAME_RE = re.compile(
    r"^(?:\d+|[0-9a-f]{8,}|"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
    re.IGNORECASE,
)
_SHORT_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,5}$")


def machine_name(name: str) -> bool:
    """``123``, ``0a1b2c3d4e``, ``<uuid>.tmp``, ``<hash>.0.tmp`` (an atomic
    write's temp file): a name no person typed. Up to two short
    extensions are dropped.
    """
    stem = name
    for _ in range(2):
        if _MACHINE_NAME_RE.match(stem):
            return True
        stem = _SHORT_EXT_RE.sub("", stem) or stem
    return bool(_MACHINE_NAME_RE.match(stem))


def machine_group_min(min_count: int) -> int:
    """The auto-group threshold for machine-made names: 2/5 of
    ``min_count`` (8 at the default 20), at least 2; 0 when grouping is off.
    """
    if min_count <= 0:
        return 0
    return min(min_count, max(2, (min_count * 2) // 5))


def auto_group_folders(keys: Iterable[str], min_count: int) -> dict[str, list[str]]:
    """``{folder: member keys}`` for the folders with many touched siblings.

    A folder folds when ``min_count`` (0 = never) of ``keys`` are directly
    in it, or when :func:`machine_group_min` of them have machine-made names
    (an IndexedDB attachment store's ``1``, ``2``, ... ``445``) and those
    are at least 80 % of the members -- a few companions such as a
    DiskLruCache ``journal`` beside its ``<hash>.0`` files do not stop it.
    Generic on purpose: no app or path list.
    """
    if min_count <= 0:
        return {}
    by_folder: dict[str, list[str]] = {}
    for key in keys:
        folder, sep, name = key.rpartition("/")
        if sep and folder and name:
            by_folder.setdefault(folder, []).append(key)
    low = machine_group_min(min_count)
    out: dict[str, list[str]] = {}
    for folder, members in by_folder.items():
        n = len(members)
        machine = sum(1 for k in members if machine_name(k.rpartition("/")[2]))
        if n >= min_count or (machine >= low and machine * 5 >= n * 4):
            out[folder] = members
    return out


_DEFAULT_RULES: NoiseRules | None = None


def is_noise_path(path: str) -> bool:
    """A path the *default* hide rules hide (OS paths; never app data)."""
    global _DEFAULT_RULES
    if _DEFAULT_RULES is None:
        _DEFAULT_RULES = NoiseRules()
    return bool(path) and _DEFAULT_RULES.hidden_by(path) is not None


def smart_truncate(path: str, width: int) -> str:
    """Shorten ``path`` to ``width`` cells, keeping the filename whole.

    ``files/a/b/c/d/report.json`` -> ``files/…/d/report.json`` (head kept
    when it fits), ``databases/fittrack.db`` -> ``…/fittrack.db``; only a
    filename longer than ``width`` itself loses its start.

    A directory that does not fit whole is not dropped when there is room
    for a useful part of it: its middle is elided instead. The per-origin
    storage of a browser is ``…/storage/default/<origin>/ls/data.sqlite``
    -- the origin is what tells the rows apart (E2E: every one read
    ``files/…/ls/data.sqlite``), so at 40 cells it reads
    ``files/…/688012…,heise.de)/ls/data.sqlite`` (scheme dropped, %XX decoded).
    """
    if width <= 1:
        return "…" if path else ""
    if len(path) <= width:
        return path
    parts = path.split("/")
    name = parts[-1]
    dirs = parts[:-1]
    for head in ([dirs[0] + "/…/"] if len(dirs) > 1 else []) + ["…/"]:
        if not dirs or len(head) + len(name) > width:
            continue
        tail = name
        rest = list(dirs[1:] if head != "…/" else dirs)
        while rest:
            candidate = f"{rest[-1]}/{tail}"
            if len(head) + len(candidate) > width:
                break
            tail = candidate
            rest.pop()
        room = width - len(head) - len(tail) - 1
        if rest and room >= _MIN_PARTIAL:
            tail = f"{_mid_elide(_readable_dir(rest[-1]), room)}/{tail}"
        return head + tail
    return "…" + path[-(width - 1) :]


#: The smallest useful part of an elided directory name (``smart_truncate``).
_MIN_PARTIAL = 8


def _readable_dir(name: str) -> str:
    """A browser origin directory, shortened for an elided path:
    ``https+++a.net^partitionKey=%28https%2Cheise.de%29`` ->
    ``a.net^(https,heise.de)`` (scheme prefix dropped, %XX decoded).
    """
    from urllib.parse import unquote

    text = re.sub(r"^[a-z][a-z0-9.+-]*\+\+\+", "", name)
    return unquote(text.replace("^partitionKey=", "^"))


def _mid_elide(text: str, width: int) -> str:
    """``text`` in ``width`` cells: its start and (a bit more of) its end."""
    if len(text) <= width:
        return text
    left = (width - 1) * 2 // 5
    right = width - 1 - left
    return text[:left] + "…" + text[-right:]


@dataclass
class FileEvent:
    """One monitor event on a path (for the Inspector's Events tab)."""

    when: datetime
    label: str
    category: str | None
    color: str | None
    process: str = ""
    other: str | None = None  # rename: the other side of the rename
    via: str = ""  # "-wal"/"-journal" when folded onto the database
    #: Set when the event was derived rather than reported for this path:
    #: "parent" (its directory was deleted), "renamed" (moved away).
    source: str = ""
    #: The writing process (kprobe: its TGID; fsmon: as reported) and
    #: thread (kprobe only: ``process`` is then "<process> · <thread>" or
    #: the thread's name; fsmon's ``process`` is the process's name).
    pid: int | None = None
    tid: int | None = None
    #: kprobe: the process's full name when the monitor knew it ("").
    process_name: str = ""


#: Sequence numbers of :class:`FileChange` (process-wide, monotonic).
_CHANGE_SEQ = itertools.count(1)

#: Writes to a file closer together than this are one change: the quiet
#: period the watchlist's auto-pull waits for (``AUTO_PULL_QUIET``), so a
#: watched file's auto-pull usually follows one change (a change running
#: past ``CHANGE_MAX_S`` still gets a single pull).
CHANGE_QUIET_S = 1.5
#: A file written without a pause is cut into changes of at most this long.
CHANGE_MAX_S = 30.0
#: Changes kept per file for the Inspector (the count stays exact).
CHANGES_PER_PATH = 200
#: Event categories that change a file (opens, reads and attribute updates
#: do not).
CHANGE_CATEGORIES = ("create", "modify", "rename", "delete")


@dataclass
class FileChange:
    """One change of a file: a burst of writes that then went quiet for
    :data:`CHANGE_QUIET_S` (a database with its ``-wal``/``-journal``).
    """

    start: datetime
    end: datetime
    writes: int = 1
    #: ``""`` (the file), ``"-wal"``, ``"-journal"``: which members wrote.
    members: set[str] = field(default_factory=set)
    #: The change ended with the file deleted.
    deleted: bool = False
    #: Events per category (``create``, ``modify``, ``rename``, ``delete``).
    ops: dict[str, int] = field(default_factory=dict)
    #: The name the file was renamed from (a rename onto it in this change).
    renamed_from: str | None = None
    #: Where the file went (it was renamed away in this change).
    moved_to: str | None = None
    #: The deleted directory that took the file with it (``deleted`` by a
    #: directory delete, not the file's own).
    folder: str | None = None
    #: False for a rename-away with no change before it: shown, not counted.
    counted: bool = True
    #: Process-wide sequence number (:data:`_CHANGE_SEQ`): the change's
    #: identity in the Files lens Changes view, never reused (not by a
    #: cleared lens nor a file dropped at the row cap and seen again).
    #: 0 for a rename-away line (no row of its own).
    seq: int = 0

    @property
    def seconds(self) -> float:
        return (self.end - self.start).total_seconds()

    @property
    def content_writes(self) -> int:
        """Creates and writes (the file's and its ``-wal``/``-journal``'s)."""
        return self.ops.get("create", 0) + self.ops.get("modify", 0)

    def note(self, event: FileEvent) -> None:
        """Record what ``event`` did (its category, rename, folder delete)."""
        cat = event.category or "other"
        self.ops[cat] = self.ops.get(cat, 0) + 1
        if event.source == "renamed":
            self.moved_to = event.other
        elif cat == "rename" and event.other and not event.via:
            self.renamed_from = event.other
            self.moved_to = None
        if cat == "delete" and not event.via:
            self.folder = event.other if event.source == "parent" else None
        elif not event.via:
            self.folder = None


#: Ops keys of a companion's delete (``-wal``, ``-journal``, ``-shm``):
#: SQLite deletes them when it closes the database, which stays. They are
#: no ``D`` of the database and no change of it.
COMPANION_DELETES = ("delete-wal", "delete-journal", "delete-shm")


def stats_category(event: FileEvent) -> str:
    """The ops key ``event`` counts under: its category, except a
    companion's delete (``delete-wal`` ...: never the database's ``D``).
    """
    cat = event.category or "other"
    if cat == "delete" and event.via:
        return f"delete{event.via}"
    return cat


#: Sandroid's own reads (``ai.device_files``: the AI tool reads, the lens's
#: own pulls and checks) are decided against their read windows for this
#: long after the event; until then a window noted later still claims it.
OWN_READ_SETTLE_S = 120.0
#: Own-read candidates kept unsettled per file (the oldest settle early).
OWN_READ_PENDING_MAX = 500

_DEVICE_FILES: list = []


def _device_files():
    """``sandroid.ai.device_files`` (imported on first use; None if not)."""
    if not _DEVICE_FILES:
        try:
            from sandroid.ai import device_files
        except Exception:
            device_files = None
        _DEVICE_FILES.append(device_files)
    return _DEVICE_FILES[0]


def own_read_candidate(event: FileEvent) -> bool:
    """An open/read (noise) by one of Sandroid's own read commands
    (``OWN_READ_PROCESSES``): ours only inside one of its read windows.
    """
    if event.category != "noise" or not event.process:
        return False
    files = _device_files()
    return files is not None and bool(files.is_own_read_process(event.process))


def own_read_windows(key: str) -> list[tuple[float, float]]:
    """The read windows (host epoch, with slack) Sandroid noted on ``key``
    on the recorded device; ``[]`` fast when it read nothing there.
    """
    files = _device_files()
    if files is None or not files.has_tool_reads(key):
        return []
    try:
        return files.tool_read_windows(key, serial=files.recorded_serial_cached())
    except Exception:
        return []


def _within(when: datetime, windows: list[tuple[float, float]]) -> bool:
    t = when.timestamp()
    return any(lo <= t <= hi for lo, hi in windows)


@dataclass
class SegmentStats:
    """What happened to one path within one mark segment."""

    count: int = 0
    ops: dict[str, int] = field(default_factory=dict)
    first: datetime | None = None
    last: datetime | None = None
    #: Changes (bursts of writes, see :class:`FileChange`) with writes in
    #: this segment: a change across a mark counts in both segments.
    changes: int = 0
    #: The change counted last (each counts once per segment).
    last_change: FileChange | None = field(default=None, repr=False, compare=False)

    def op_letters(self) -> list[tuple[str, str]]:
        return [(OPS[c][0], op_color(c) or OPS[c][1]) for c in OPS if self.ops.get(c)]

    def add(self, event: FileEvent, change: FileChange | None = None) -> None:
        """Count ``event``; ``change`` is the change it belongs to (None:
        no write), counted on its first write in this segment.
        """
        self.count += 1
        if change is not None and change is not self.last_change:
            self.changes += 1
            self.last_change = change
        cat = stats_category(event)
        self.ops[cat] = self.ops.get(cat, 0) + 1
        if self.first is None or event.when < self.first:
            self.first = event.when
        if cat != "noise" or self.last is None or set(self.ops) == {"noise"}:
            self.last = event.when if self.last is None else max(self.last, event.when)


@dataclass
class PathActivity:
    """Everything the monitor reported for one file, collapsed.

    ``count``, ``ops``, ``first``, ``last`` and :meth:`stats` leave out
    Sandroid's own reads (an open by ``OWN_READ_PROCESSES`` inside a read
    window noted with ``ai.device_files.note_tool_read``). Such an open is
    claimed at once when its window is known at ingest; else it is held in
    ``own_pending`` and claimed as soon as a window covering it is noted (a
    read is noted when it ends). A claim is final. An open no window claims
    within :data:`OWN_READ_SETTLE_S` (or by the monitor's stop) counts as
    the app's: the safe side. The events stay in ``events`` (the Events
    tab) and in ``processes`` / ``pids`` (the Summary's "by" leaves them
    out itself). Without held opens every read is a plain field read.
    """

    key: str  # full on-device path when known, else the monitor's display path
    #: The settled counts (everything but the unsettled own-read
    #: candidates): read them through ``count`` / ``ops`` / ``first`` /
    #: ``last``.
    base_count: int = 0
    base_ops: dict[str, int] = field(default_factory=dict)  # category -> count
    base_first: datetime | None = None
    base_last: datetime | None = None
    processes: dict[str, int] = field(default_factory=dict)
    #: Events per writing process (pid), and the app-process label each
    #: pid was seen with ("main", "tab_17"; "" when none).
    pids: dict[int, int] = field(default_factory=dict)
    pid_labels: dict[int, str] = field(default_factory=dict)
    events: deque[FileEvent] = field(
        default_factory=lambda: deque(maxlen=EVENTS_PER_PATH)
    )
    #: Where the file went when it was renamed away (cleared by any later
    #: event on this path, e.g. a re-create).
    moved_to: str | None = None
    #: A directory (mkdir seen, or files below it).
    is_dir: bool = False
    #: Not a file on the device's storage: a pipe, socket, anonymous inode
    #: or kernel file the monitor named with "Only files" off. Never
    #: pulled or watched.
    pseudo: bool = False
    #: Per mark segment (0 = before the first mark): see ``FileActivity``.
    #: Settled counts only; :meth:`stats` adds the unsettled app events.
    segments: dict[int, SegmentStats] = field(default_factory=dict)
    #: How many changes (bursts of writes) the file had, and the newest
    #: :data:`CHANGES_PER_PATH` of them.
    change_count: int = 0
    changes: deque[FileChange] = field(
        default_factory=lambda: deque(maxlen=CHANGES_PER_PATH)
    )
    #: Opens by Sandroid's own read commands not settled yet (event,
    #: segment), and how many were settled as Sandroid's own reads.
    own_pending: list[tuple[FileEvent, int]] = field(default_factory=list)
    own_reads: int = 0
    #: Claimed own reads per mark segment.
    own_segments: dict[int, int] = field(default_factory=dict)
    #: Every event the monitor reported for the file, own reads included
    #: (the Events tab's "last 30 of N").
    event_total: int = 0

    @property
    def rel(self) -> str:
        return app_relative(self.key)

    @property
    def last_category(self) -> str | None:
        return self.events[-1].category if self.events else None

    @property
    def deleted(self) -> bool:
        """The last real (non-noise) event on the file itself deleted it.

        Companion events (``-wal``/``-journal`` folded onto the database)
        never decide: SQLite deletes its rollback journal at the end of
        every transaction while the database stays.
        """
        for event in reversed(self.events):
            if event.category != "noise" and not event.via:
                return event.category == "delete"
        return False

    def _claim(self, event: FileEvent, segment: int) -> None:
        self.own_reads += 1
        self.own_segments[segment] = self.own_segments.get(segment, 0) + 1

    def _pending_app(self) -> list[tuple[FileEvent, int]]:
        """The held opens no read window claims (yet); the ones a window
        now covers are claimed for good.
        """
        if not self.own_pending:
            return self.own_pending
        windows = own_read_windows(self.key)
        if not windows:
            return self.own_pending
        keep = []
        for event, segment in self.own_pending:
            if _within(event.when, windows):
                self._claim(event, segment)
            else:
                keep.append((event, segment))
        self.own_pending = keep
        return keep

    @property
    def count(self) -> int:
        """Events on the file, Sandroid's own reads left out."""
        if not self.own_pending:
            return self.base_count
        return self.base_count + len(self._pending_app())

    @property
    def ops(self) -> dict[str, int]:
        """Events per ops key (category), Sandroid's own reads left out."""
        if not self.own_pending:
            return self.base_ops
        extra = self._pending_app()
        if not extra:
            return self.base_ops
        ops = dict(self.base_ops)
        ops["noise"] = ops.get("noise", 0) + len(extra)
        return ops

    @property
    def first(self) -> datetime | None:
        if not self.own_pending:
            return self.base_first
        stats = self.stats(None)
        return stats.first if stats is not None else None

    @property
    def last(self) -> datetime | None:
        if not self.own_pending:
            return self.base_last
        stats = self.stats(None)
        return stats.last if stats is not None else None

    @property
    def only_own_reads(self) -> bool:
        """Sandroid's own reads are all the file saw (nothing of the app)."""
        return self.count == 0 and bool(self.own_reads or self.own_pending)

    def op_letters(self) -> list[tuple[str, str]]:
        """``[(letter, colour)]`` in display order (``C M R D A o``), in the
        running theme's colours.
        """
        ops = self.ops
        return [(OPS[c][0], op_color(c) or OPS[c][1]) for c in OPS if ops.get(c)]

    def stats(self, segment: int | None) -> SegmentStats | None:
        """The stats of one segment (``None``: the whole session); None
        when nothing happened there, an empty one (``count`` 0) when only
        Sandroid's own reads did.
        """
        if segment is None:
            base: SegmentStats | None = SegmentStats(
                self.base_count,
                self.base_ops,
                self.base_first,
                self.base_last,
                self.change_count,
            )
        else:
            base = self.segments.get(segment)
        if not self.own_pending:
            if segment is not None and base is None and self.own_segments.get(segment):
                return SegmentStats()
            return base
        extra = self._pending_app()
        if segment is not None:
            extra = [p for p in extra if p[1] == segment]
        if extra:
            base = (
                SegmentStats(
                    base.count,
                    dict(base.ops),
                    base.first,
                    base.last,
                    base.changes,
                )
                if base is not None
                else SegmentStats()
            )
            for event, _segment in sorted(extra, key=lambda p: p[0].when):
                base.add(event)
        if base is None and segment is not None:
            held = any(p[1] == segment for p in self.own_pending)
            if held or self.own_segments.get(segment):
                return SegmentStats()
        return base

    def _note_change(self, event: FileEvent) -> FileChange | None:
        """Fold a write into the current change, or start a new one (the
        last write is more than :data:`CHANGE_QUIET_S` ago, or the current
        change already runs :data:`CHANGE_MAX_S`). Returns the change the
        event belongs to; None for an event that changes nothing.

        The "moved away" event a rename leaves on its source (``source ==
        "renamed"``) is the rename's own: it joins an open change but never
        starts one (the rename is counted on its destination). After the
        file's last change went quiet it is noted on that change ("2 writes,
        then renamed to b.txt"), or with no change before, on a line of its
        own that is not counted (``counted`` False). A companion's delete
        (``-wal`` / ``-journal`` / ``-shm``, at the database's close) is no
        change of the database, and a companion's create never starts one:
        a read-only ``SELECT`` on a WAL database creates and deletes
        ``-wal`` / ``-shm``; a real transaction writes the ``-wal`` or the
        file.
        """
        if (
            event.category not in CHANGE_CATEGORIES
            or event.via in _INDEX_COMPANIONS
            or event.label == "CREATE DIR"
            or (event.category == "delete" and event.via)
        ):
            return None
        gone = event.category == "delete" and not event.via
        last = self.changes[-1] if self.changes else None
        if last is not None and not last.counted:
            last = None  # a rename-away's own line: nothing joins it
        if (
            last is not None
            and (event.when - last.end).total_seconds() <= CHANGE_QUIET_S
            and (event.when - last.start).total_seconds() <= CHANGE_MAX_S
        ):
            last.start = min(last.start, event.when)
            last.end = max(last.end, event.when)
            last.writes += 1
            last.members.add(event.via)
            last.deleted = gone or (last.deleted and bool(event.via))
            last.note(event)
            return last
        if event.source == "renamed":
            if last is not None:
                last.note(event)  # "..., then renamed to b.txt"
            else:
                line = FileChange(event.when, event.when, 1, set(), counted=False)
                line.note(event)
                self.changes.append(line)
            return None
        if event.via and event.category == "create":
            return None  # a companion's create joins a change, never starts one
        change = FileChange(event.when, event.when, 1, {event.via}, gone)
        change.seq = next(_CHANGE_SEQ)
        change.note(event)
        self.changes.append(change)
        self.change_count += 1
        return change

    def _count(self, event: FileEvent, segment: int, change: FileChange | None) -> None:
        """Add ``event`` to the settled counts."""
        self.segments.setdefault(segment, SegmentStats()).add(event, change)
        self.base_count += 1
        cat = stats_category(event)
        self.base_ops[cat] = self.base_ops.get(cat, 0) + 1
        if self.base_first is None or event.when < self.base_first:
            self.base_first = event.when
        # OPEN/CLOSE noise never re-dates a row that has real activity; an
        # event captured before the newest one never dates it back.
        if cat != "noise" or self.base_last is None or set(self.base_ops) == {"noise"}:
            self.base_last = (
                event.when
                if self.base_last is None
                else max(self.base_last, event.when)
            )

    def add(self, event: FileEvent, segment: int = 0) -> bool:
        """Fold ``event`` in. True when it is held as a possible own read
        (counted only once it is known not to be one, see the class doc).
        """
        self.event_total += 1
        held = own_read_candidate(event)
        if held:
            windows = own_read_windows(self.key)
            if windows and _within(event.when, windows):
                self._claim(event, segment)  # its window is known: decided
                held = False
            else:
                self.own_pending.append((event, segment))
        else:
            self._count(event, segment, self._note_change(event))
        cat = event.category or "other"
        if event.process:
            self.processes[event.process] = self.processes.get(event.process, 0) + 1
        if event.pid is not None:
            self.pids[event.pid] = self.pids.get(event.pid, 0) + 1
            head, sep, _thread = event.process.partition(" · ")
            if sep and not head.startswith(("pid ", "tid ")):
                self.pid_labels[event.pid] = head
            elif event.process_name:
                # A main thread: "com.x" alone (its thread is its name).
                self.pid_labels[event.pid] = event.process_name
            elif event.tid is None and event.process:
                self.pid_labels[event.pid] = event.process  # fsmon
            else:
                self.pid_labels.setdefault(event.pid, "")
        if event.source != "renamed" and cat != "noise":
            self.moved_to = None
        if event.label == "CREATE DIR":
            self.is_dir = True
        self.events.append(event)
        return held

    def settle(self, now: datetime, force_all: bool = False) -> bool:
        """Decide the held own-read candidates older than
        :data:`OWN_READ_SETTLE_S` (and the oldest over
        :data:`OWN_READ_PENDING_MAX`; ``force_all``: every one): inside a
        read window they are Sandroid's (``own_reads``), else app activity
        (counted). Returns whether any stay held.
        """
        if not self.own_pending:
            return False
        force = (
            len(self.own_pending)
            if force_all
            else len(self.own_pending) - OWN_READ_PENDING_MAX
        )
        keep: list[tuple[FileEvent, int]] = []
        windows: list[tuple[float, float]] | None = None
        for i, (event, segment) in enumerate(self.own_pending):
            if i >= force and (now - event.when).total_seconds() < OWN_READ_SETTLE_S:
                keep.append((event, segment))
                continue
            if windows is None:
                windows = own_read_windows(self.key)
            if windows and _within(event.when, windows):
                self._claim(event, segment)
            else:
                self._count(event, segment, None)
        self.own_pending = keep
        return bool(keep)


_COMPANIONS = ("-wal", "-journal", "-shm")
#: Companions whose writes say nothing about the database's content
#: (``-shm`` is the WAL index, rewritten on reads too): no auto-pull.
_INDEX_COMPANIONS = ("-shm",)


def process_words(
    process: str,
    pid: int | None,
    names: dict[int, str] | None = None,
    threads: dict[int, int] | None = None,
) -> str:
    """An event's writer in plain words for the Inspector:
    ``"android.process.acore · ackgroundThread (pid 1234)"``.

    A ``"pid N · <thread>"`` (the name was not known yet when the event
    came) takes the name ``names`` learnt for N since. A ``"tid N ·
    <thread>"`` (a thread-only event: ``pid`` is the tid) takes its
    process from ``threads`` (tid -> pid) and that process's name:
    ``"com.google.android.gms · tid 12771 (pid 5000)"``.
    """
    head, sep, thread = (process or "").partition(" · ")
    if pid is None:
        return process or ""
    if head == f"tid {pid}":
        owner = (threads or {}).get(pid, pid)
        name = (names or {}).get(owner) or (names or {}).get(pid)
        if name:
            return f"{name} · {thread if sep else head} (pid {owner})"
        return process  # its process is not known: no "(pid N)" either
    if head == f"pid {pid}" and names and names.get(pid):
        head = names[pid]
        process = f"{head} · {thread}" if sep else head
    if not process:
        return f"pid {pid}"
    if head == f"pid {pid}":
        return process
    return f"{process} (pid {pid})"


def split_companion(path: str) -> tuple[str, str]:
    """``app.db-wal`` -> ``("app.db", "-wal")`` (also ``-journal``,
    ``-shm``); other paths pass through.
    """
    for suffix in _COMPANIONS:
        if path.endswith(suffix) and len(path) > len(suffix):
            return path[: -len(suffix)], suffix
    return path, ""


#: File-name endings of SQLite databases (``looks_like_database``).
_DB_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".db3", ".sqlitedb")


def looks_like_database(path: str) -> bool:
    """A path named like a SQLite database, or in a ``databases/`` folder."""
    return path.lower().endswith(_DB_SUFFIXES) or "/databases/" in path


def _join(directory: str | None, filename: str | None) -> str:
    directory = directory or ""
    filename = filename or ""
    return f"{directory}/{filename}" if directory else filename


def captured_at(item: object, now: datetime) -> datetime:
    """When the reader captured ``item`` (its ``timestamp``, epoch seconds),
    as the same kind of time as ``now`` (host local, naive unless ``now`` is
    aware). ``now`` when the item has no usable stamp or one later than
    ``now`` (a capture never follows its ingest).
    """
    stamp = getattr(item, "timestamp", None)
    if (
        isinstance(stamp, bool)
        or not isinstance(stamp, (int, float))
        or not math.isfinite(stamp)
    ):
        return now
    try:
        when = datetime.fromtimestamp(stamp, now.tzinfo)
    except (OverflowError, OSError, ValueError):
        return now
    return now if when > now else when


class FileActivity:
    """Collapses monitor batches into one :class:`PathActivity` per file."""

    _CATEGORIES = ("create", "modify", "delete", "rename", "attrs", "noise")

    #: Categories whose event on a path means its content may have changed.
    WRITE_CATEGORIES = ("create", "modify", "rename")

    #: Tracked files never exceed this many times ``max_paths``, groups
    #: included (memory bound; the oldest group members go, counted).
    HARD_CAP_FACTOR = 20

    def __init__(
        self,
        visibility: dict[str, str] | None = None,
        max_paths: int = 500,
        rules: NoiseRules | None = None,
        auto_group_min: int = 20,
    ) -> None:
        self.visibility: dict[str, str] = dict(visibility or {})
        self.max_paths = max(50, int(max_paths or 500))
        #: ``tui.files_auto_group_min`` (0 = no auto-groups).
        self.auto_group_min = max(0, int(auto_group_min or 0))
        #: ``protected(key)``: a row the cap never drops (the lens: watched
        #: and AI-highlighted files).
        self.protected: Callable[[str], bool] | None = None
        #: Files dropped at the row cap (never silently: the caption says
        #: so), each counted once however often it comes back and goes again.
        self._dropped_keys: set[str] = set()
        self.show_all = False
        self.rules: NoiseRules = rules if rules is not None else NoiseRules()
        self.paths: dict[str, PathActivity] = {}
        self.counts: dict[str, int] = dict.fromkeys(self._CATEGORIES, 0)
        self.total = 0
        #: Sorted mark times; an event's segment = marks at or before it.
        self.mark_times: list[datetime] = []
        #: ``(key, when, category)`` of the last batch's writes (create,
        #: modify, rename-into; companions folded onto their database).
        self.writes: list[tuple[str, datetime, str]] = []
        #: thread id -> its process (TGID), from every event that carried
        #: both: a thread's first events may name only the thread (kprobe
        #: "(-------)" without a follow table, i.e. Path mode).
        self.thread_pids: dict[int, int] = {}
        #: Rows holding own-read candidates (``PathActivity.settle``).
        self._pending_keys: set[str] = set()
        #: pid -> process name the monitor learnt AFTER events of it were
        #: shown as "pid N" (see :meth:`learn_names`).
        self.process_names: dict[int, str] = {}

    @property
    def dropped(self) -> int:
        """How many different files the row cap has dropped."""
        return len(self._dropped_keys)

    def set_marks(self, times: Iterable[datetime]) -> None:
        self.mark_times = sorted(times)

    def segment_of(self, when: datetime) -> int:
        """0 before the first mark, N after the N-th mark."""
        return bisect.bisect_right(self.mark_times, when)

    # -- config ---------------------------------------------------------------

    @staticmethod
    def config_max_paths() -> int:
        """``tui.monitor_max_lines`` (the old log cap), default 500."""
        try:
            from sandroid.config.loader import ConfigLoader

            return ConfigLoader().load().tui.monitor_max_lines
        except Exception:
            return 500

    @staticmethod
    def config_auto_group_min() -> int:
        """``tui.files_auto_group_min``, default 20 (0 = off)."""
        try:
            from sandroid.config.loader import ConfigLoader

            return int(ConfigLoader().load().tui.files_auto_group_min)
        except Exception:
            return 20

    @staticmethod
    def config_visibility() -> dict[str, str]:
        """``tui.monitor_event_visibility``; ``{}`` (all "always") on error."""
        try:
            from sandroid.config.loader import ConfigLoader

            return dict(ConfigLoader().load().tui.monitor_event_visibility)
        except Exception:
            return {}

    # -- ingest ---------------------------------------------------------------

    def reset(self) -> None:
        self.paths.clear()
        self.counts = dict.fromkeys(self._CATEGORIES, 0)
        self.total = 0
        self._dropped_keys.clear()
        self.thread_pids.clear()
        self._pending_keys.clear()
        self.process_names.clear()

    def settle(self, now: datetime | None = None, force_all: bool = False) -> None:
        """Settle the own-read candidates due (``PathActivity.settle``);
        ``force_all`` (the monitor stopped): every held one.
        """
        if not self._pending_keys:
            return
        now = now or datetime.now()
        for key in list(self._pending_keys):
            row = self.paths.get(key)
            if row is None or not row.settle(now, force_all):
                self._pending_keys.discard(key)

    def learn_names(
        self,
        names: dict[int, str],
        threads: dict[int, tuple[int, str]] | None = None,
    ) -> set[str]:
        """Process names learnt late: rows whose events said "pid N" are
        by that process from now on (Summary "by", Events). ``threads``
        (``{tid: (pid, name)}``): rows whose events said "tid N" count for
        that process (:attr:`thread_pids`). Returns the touched row keys.
        """
        names = {int(pid): str(name) for pid, name in names.items() if name}
        for tid, (pid, name) in (threads or {}).items():
            if not name:
                continue
            tid, pid = int(tid), int(pid)
            if pid != tid:
                self.thread_pids[tid] = pid
            names.setdefault(pid, str(name))
            # A row's "tid N" entry is keyed by the tid (its events' pid).
            names.setdefault(tid, str(name))
        self.process_names.update(names)
        touched: set[str] = set()
        for key, row in self.paths.items():
            for pid in row.pids.keys() & names.keys():
                if not row.pid_labels.get(pid):
                    row.pid_labels[pid] = names[pid]
                    touched.add(key)
        return touched

    def _tally(self, category: str | None) -> None:
        """Bump the counters -- for EVERY item, visible or not."""
        self.total += 1
        if category in self.counts:
            self.counts[category] += 1

    def ingest(
        self, batch: Iterable[FileSystemMonitorItem], now: datetime | None = None
    ) -> set[str]:
        """Fold one monitor batch in; returns the keys of the touched paths.

        A rename is recorded on its destination (the file that exists
        afterwards) with the source noted on the event.
        """
        now = now or datetime.now()
        touched: set[str] = set()
        self.writes = []
        self.settle(now)
        for item in batch:
            category = getattr(item, "category", None)
            self._tally(category)
            if self.category_mode(category) == "never":
                continue
            # The capture time, not the batch's arrival: the reader can hold
            # the tail of a save until its next line comes in.
            when = captured_at(item, now)
            segment = self.segment_of(when)
            old = getattr(item, "path", "") or _join(item.directory, item.filename)
            new = getattr(item, "new_path", None)
            if new is None and getattr(item, "new_filename", None) is not None:
                new = _join(item.new_directory, item.new_filename)
            old = canonical_device_path(old) if old else old
            new = canonical_device_path(new) if new else new
            key, other = (new, old) if new else (old, None)
            if not key:
                continue
            if category == "attrs" and "/" not in key:
                continue  # an unresolved dentry basename: no orphan rows
            key, via = self._split_companion(key, category)
            row = self.paths.get(key)
            if row is None:
                row = self.paths[key] = PathActivity(key=key)
                parent = self.paths.get(key.rsplit("/", 1)[0])
                if parent is not None:
                    parent.is_dir = True
            event = FileEvent(
                when=when,
                label=getattr(item, "label", "") or "",
                category=category,
                color=getattr(item, "color", None),
                process=getattr(item, "process", "") or "",
                process_name=getattr(item, "process_name", "") or "",
                other=other,
                via=via,
                pid=getattr(item, "pid", None),
                tid=getattr(item, "tid", None),
            )
            if event.pid is not None and event.tid is not None:
                if event.pid != event.tid:
                    self.thread_pids[event.tid] = event.pid
            if row.add(event, segment):
                self._pending_keys.add(key)
            touched.add(key)
            if getattr(item, "pseudo", False):
                row.pseudo = True
                continue  # no file: nothing to pull (auto-pull) or watch
            if (
                category in self.WRITE_CATEGORIES
                and event.label != "CREATE DIR"
                and via not in _INDEX_COMPANIONS
            ):
                self.writes.append((key, when, category))
            if other and category == "rename":
                touched |= self._mark_moved(
                    split_companion(other)[0], key, event, segment
                )
            if category == "delete" and not via:
                touched |= self._mark_descendants_deleted(row, event, segment)
        self._evict()
        return touched

    def _split_companion(self, key: str, category: str | None) -> tuple[str, str]:
        """``split_companion`` for an event, when ``key`` is a database's
        companion: its database is a known row or looks like a database
        (:func:`looks_like_database`). ``-wal`` / ``-shm`` writes always
        fold (a WAL database writes only its ``-wal`` until a checkpoint);
        a ``-journal`` and any companion's delete need that evidence, so a
        plain ``trip-journal`` stays its own file with its own ``D``. A
        name already a row of its own stays one.
        """
        base, via = split_companion(key)
        if not via or key in self.paths:
            return key, ""
        if (
            base in self.paths
            or looks_like_database(base)
            or (via in ("-wal", "-shm") and category != "delete")
        ):
            return base, via
        return key, ""

    def _mark_moved(
        self, old: str, new: str, event: FileEvent, segment: int = 0
    ) -> set[str]:
        """The source row of a rename says where the file went."""
        row = self.paths.get(old)
        if row is None or old == new:
            return set()
        row.add(
            FileEvent(
                when=event.when,
                label="RENAMED",
                category="rename",
                color=event.color,
                process=event.process,
                process_name=event.process_name,
                other=new,
                source="renamed",
                pid=event.pid,
                tid=event.tid,
            ),
            segment,
        )
        row.moved_to = new
        return {old}

    def _mark_descendants_deleted(
        self, row: PathActivity, event: FileEvent, segment: int = 0
    ) -> set[str]:
        """A deleted directory takes its known files with it.

        ``rm -r`` unlinks the children with relative names, which the
        path-filtered probes don't match; only the directory itself shows up.
        """
        prefix = row.key.rstrip("/") + "/"
        touched: set[str] = set()
        for key, child in self.paths.items():
            if key.startswith(prefix) and not child.deleted:
                child.add(
                    FileEvent(
                        when=event.when,
                        label="DELETE",
                        category="delete",
                        color=event.color,
                        process=event.process,
                        process_name=event.process_name,
                        other=row.key,
                        source="parent",
                        pid=event.pid,
                        tid=event.tid,
                    ),
                    segment,
                )
                touched.add(key)
        if touched:
            row.is_dir = True
        return touched

    def _is_protected(self, key: str) -> bool:
        check = self.protected
        if check is None:
            return False
        try:
            return bool(check(key))
        except Exception:
            return False

    def drop_tier(self, row: PathActivity) -> int:
        """Eviction order at the cap: 0 hidden by a rule, 1 open-only,
        2 shown (whatever ``show_all`` says: the default view decides).
        """
        if self.rules.hidden_by(row.key) is not None:
            return 0
        if all(self.category_mode(c) == "verbose" for c in row.ops):
            return 1  # also a row with only Sandroid's own reads
        return 2

    @staticmethod
    def _age(row: PathActivity) -> float:
        return row.last.timestamp() if row.last else 0.0

    def slots(self) -> tuple[list[tuple[int, float, list[str]]], int]:
        """``([(tier, last, keys)], protected)``: the rows the cap counts.

        A group row (a group rule's folder or an auto-group) is ONE slot
        with all its files; protected rows are counted, never listed.
        """
        out: list[tuple[int, float, list[str]]] = []
        groups: dict[str, list[PathActivity]] = {}
        candidates: list[PathActivity] = []
        n_protected = 0
        for key, row in self.paths.items():
            if self._is_protected(key):
                n_protected += 1
                continue
            tier = self.drop_tier(row)
            if tier < 2:
                out.append((tier, self._age(row), [key]))
                continue
            folder = self.rules.group_of(key)
            if folder is not None:
                groups.setdefault(folder, []).append(row)
            else:
                candidates.append(row)
        auto = auto_group_folders((r.key for r in candidates), self.auto_group_min)
        grouped = {k for members in auto.values() for k in members}
        for row in candidates:
            if row.key in grouped:
                groups.setdefault(row.key.rpartition("/")[0], []).append(row)
            else:
                out.append((2, self._age(row), [row.key]))
        for members in groups.values():
            last = max(self._age(r) for r in members)
            out.append((2, last, [r.key for r in members]))
        return out, n_protected

    def _evict(self) -> None:
        """Keep the rows within ``max_paths`` (see the module docstring)."""
        if len(self.paths) <= self.max_paths:
            return  # never more slots than files
        slots, n_protected = self.slots()
        excess = len(slots) + n_protected - self.max_paths
        if excess > 0:
            slots.sort(key=lambda s: (s[0], s[1]))
            for _tier, _last, keys in slots[:excess]:
                for key in keys:
                    if self.paths.pop(key, None) is not None:
                        self._dropped_keys.add(key)
        hard = self.max_paths * self.HARD_CAP_FACTOR
        if len(self.paths) > hard:
            rows = sorted(
                (r for k, r in self.paths.items() if not self._is_protected(k)),
                key=lambda r: (self.drop_tier(r), self._age(r)),
            )
            for row in rows[: len(self.paths) - hard]:
                self.paths.pop(row.key, None)
                self._dropped_keys.add(row.key)

    # -- visibility -------------------------------------------------------------

    def category_mode(self, category: str | None) -> str:
        if not category:
            return "always"
        return self.visibility.get(category, "always")

    def hide_reason(self, row: PathActivity, segment: int | None = None) -> str | None:
        """Why ``row`` is hidden by default: a rule kind or ``"open-only"``.

        ``None`` when it is shown (also for every row while ``show_all``).
        ``segment`` judges "open-only" by that segment's ops.
        """
        if self.show_all:
            return None
        rule = self.rules.hidden_by(row.key)
        if rule is not None:
            return rule.kind
        stats = row.stats(segment)
        if stats is not None and stats.count == 0:
            return "own-reads"  # only Sandroid's own reads: shown with N
        ops = stats.ops if stats is not None else row.ops
        if all(self.category_mode(c) == "verbose" for c in ops):
            return "open-only"
        return None

    def is_quiet(self, row: PathActivity) -> bool:
        """True if ``row`` is hidden by a rule or has only verbose-tier ops."""
        if self.rules.hidden_by(row.key) is not None:
            return True
        return all(self.category_mode(c) == "verbose" for c in row.ops)

    def is_visible(self, row: PathActivity) -> bool:
        return self.show_all or not self.is_quiet(row)

    def visible_rows(self) -> list[PathActivity]:
        return [r for r in self.paths.values() if self.is_visible(r)]

    def hidden_count(self) -> int:
        """Paths currently hidden (0 while showing all)."""
        if self.show_all:
            return 0
        return sum(1 for r in self.paths.values() if self.is_quiet(r))


__all__ = [
    "COMPANION_DELETES",
    "DEFAULT_NOISE_RULES",
    "OPS",
    "OS_PREFIXES",
    "OWN_READ_SETTLE_S",
    "RULE_ACTIONS",
    "RULE_KINDS",
    "FileActivity",
    "FileChange",
    "FileEvent",
    "NoiseRule",
    "NoiseRules",
    "PathActivity",
    "SegmentStats",
    "app_package",
    "app_relative",
    "auto_group_folders",
    "is_noise_path",
    "looks_like_database",
    "machine_group_min",
    "machine_name",
    "own_read_candidate",
    "own_read_windows",
    "smart_truncate",
    "split_companion",
    "stats_category",
]
