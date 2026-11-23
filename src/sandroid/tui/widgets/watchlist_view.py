"""The Spotlight-Files watchlist behind the Files lens (non-visual).

``WatchlistView`` is a hidden child widget of the Files lens
(:class:`~sandroid.tui.widgets.files_panel.FilesPanel`): it owns the
``ForensicService`` spotlight-file watchlist -- add/remove (paths and
wildcard patterns), pull one/all, membership persistence -- and every pull
diffs the fresh copy against the previous version (``core/file_diff.py``, the
same engine behind :class:`~sandroid.tui.widgets.diff_view.DiffView`). It
draws nothing: whenever its rows change it posts :class:`WatchlistView.Changed`
and the lens re-renders its table (watched files carry ★ and are pinned on
top) and the Inspector. It is a widget only so it can own timers and thread
workers.

**Pulls** run in the UI-free core ``core/watch_pull.py`` (shared with Rewind
and the AI tools). Every pull, whoever made it, reports on the pull signal
(``watchlist_store.subscribe_pulls``); this view listens while mounted and
updates the row on the UI thread through its ``UiDispatcher``.

**Storage** (``core/watchlist_store.py``): the ★ membership persists per
package in the user config directory; every pull is a new version folder in
the *session results folder* (``files/<package>/<app path>/vNNN_HH-MM-SS/``)
with the copy, ``diff.json`` (structured, canonical) + ``diff.txt`` (plain
text rendered from it) and ``acquisition.json`` (device path; per member --
the file and its ``-wal``/``-journal`` -- the device mtime + size, the sha256
computed on the device before the pull and the local sha256 after it; the
combined set hash; pull time, trigger and the active mark). Nothing is
pruned. A pull whose on-device hashes equal the newest version's keeps no
copy: it is one line in ``checks.jsonl`` (shown as "checked, no change").

**Baseline**: ``w``/``n`` pull a first version of every newly watched file
right away (``trigger: "watch"``), so the first change can be diffed. Watches
persist across sessions but versions do not: when the file monitor starts,
every watched file of the monitored app is pulled once per session
(``trigger: "session-start"``, at most ``SESSION_BASELINE_CAP``). Every
acquisition record and check carries the ``device_clock`` sample of its pull
(``core/device_clock.py``).

**Auto-pull on change** (``tui.auto_pull_on_change``, default on): there is
ONE change detector, the file monitor. The lens hands every write it sees
(create / modify / rename-into, ``FileActivity.writes``) to
:meth:`WatchlistView.note_write`; for a ★ file this (re)arms a per-file
timer, and once writes have been quiet for ``AUTO_PULL_QUIET`` seconds the
file is pulled, versioned and diffed (``trigger: "auto"``). A database and
its ``-wal``/``-journal`` are one group: the monitor folds companion writes
onto the database row, and a pull always takes the companions along. A write
to a file that only a ★ *pattern* covers adds that file to the watchlist
first. A delete or rename-away the monitor sees before the pull drops the
pending pull (:meth:`WatchlistView.note_gone`), and a file gone by the time
it is pulled is no error either (``watch_pull.KIND_ABSENT``, no timeline
line): an atomic write's ``.bak`` lives for milliseconds. There is no
polling: with the monitor off nothing is tracked, and the lens says so.
``u``/``U`` pull by hand (``trigger: "manual"``).

**Naming note** (also in ``spotlight_controller.py``): "Spotlight" is
overloaded in this codebase. This module is about the *forensic* Spotlight
Files watchlist (``ForensicService._spotlight_files``) -- it is unrelated to
the *Frida* spotlight app-under-test (``spotlight_panel.py``/
``SpotlightService``, keys ``c``/``Shift+C``).
"""

from __future__ import annotations

import fnmatch
import functools
import logging
import os
import re
import threading
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING

from textual.message import Message
from textual.widget import Widget

from sandroid.core import file_diff, file_inspect, watch_pull, watchlist_store
from sandroid.core.adb_utils import (
    canonical_device_path,
    device_glob_arg,
    watch_path_problem,
)

# Moved to the UI-free pull core (``core/watch_pull.py``); re-exported here
# for the existing imports.
from sandroid.core.watch_pull import (
    _file_facts,
    _pull_serial,
    _says_missing,
    _set_summary,
    _timeline_rel,
    device_set_of,
    parse_device_facts,
    timeline_check,
    timeline_pull,
)
from sandroid.services import get_file_extraction_service, get_forensic_service
from sandroid.services.file_extraction_service import is_sqlite_file
from sandroid.tui.utils.ui_thread import UiDispatcher

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

#: Seconds without a new write before a ★ file is auto-pulled.
AUTO_PULL_QUIET = 1.5
#: At most this many watched files get a ``session-start`` pull.
SESSION_BASELINE_CAP = 50


class RowState(Enum):
    """Per-row pull/diff state (in memory, this session only)."""

    NEVER_PULLED = "never_pulled"  #: ○ gray -- never pulled at all
    BASELINE_ONLY = "baseline_only"  #: ✓ gray -- one pull, nothing to diff against yet
    UNCHANGED = "unchanged"  #: ✓ gray -- diffed against baseline, no changes
    CHANGED = "changed"  #: ◆ yellow -- diffed against baseline, real changes
    ERROR = "error"  #: ✕ red -- last pull failed
    #: ◇ dim-yellow -- the monitor saw a write; the auto-pull waits for the
    #: writes to go quiet (``AUTO_PULL_QUIET``).
    SETTLING = "settling"


@dataclass
class _RowInfo:
    """In-memory state for one watched path."""

    path: str
    state: RowState = RowState.NEVER_PULLED
    detail: str = ""  # short status line shown in the Inspector
    diff_text: str | None = None  # last computed diff, if state is CHANGED
    # -- last successful pull (shown in the Inspector) ---------------------
    pulled_at: str | None = None  #: ISO timestamp
    size: int | None = None  #: bytes of the file + its -wal/-journal
    #: combined sha256 of the local copy's set (file + -wal/-journal; see
    #: ``watchlist_store.set_sha256``)
    sha256: str | None = None
    version: str | None = None  #: name of the version folder
    checked_at: str | None = None  #: last "checked, no change" (ISO)
    #: ``device_clock`` sample of the last pull / check (``off_wall`` etc.)
    device_clock: dict | None = None
    #: Type of the newest version's main file (``file_inspect.FileType``;
    #: ``None`` until a first pull).
    file_type: file_inspect.FileType | None = None
    #: The state before a write made the row SETTLING: back to it when the
    #: file is gone before its auto-pull (nothing was pulled).
    settled_from: RowState | None = None


#: SQLite files that belong to a database: pulled with it (a WAL-mode write
#: only touches ``-wal`` until a checkpoint). ``-shm`` is left out on
#: purpose: it changes on every read.
SQLITE_COMPANIONS = watchlist_store.SQLITE_COMPANIONS


def _compute_diff(previous_main: Path, current_main: Path) -> tuple[str, bool]:
    """Diff *current_main* against *previous_main*.

    Thin delegator to :func:`sandroid.core.file_diff.diff_files` with
    ``file_extraction_service.is_sqlite_file`` (an uncached magic-header
    read; ``file_diff``'s own cache is keyed by path and must not be used for
    a staging folder that is reused). Returns ``(diff_text, changed)``.
    """
    return file_diff.diff_files(previous_main, current_main, is_sqlite_file)


class WatchlistView(Widget):
    """Non-visual watchlist engine of the Files lens (see module docstring).

    Public API used by the lens: ``rows``/``patterns``/``watched_by``
    (state), ``add_path``/``remove_path``/``unwatch``/``pull``/``pull_all``/
    ``note_write`` (mutations), ``summary`` (text). Every state change posts
    :class:`WatchlistView.Changed`.
    """

    can_focus = False

    DEFAULT_CSS = """
    WatchlistView {
        display: none;
    }
    """

    class Changed(Message):
        """The watchlist rows changed (bubbles to the Files lens)."""

        def __init__(self, paths: frozenset[str] | None = None) -> None:
            super().__init__()
            #: The paths whose row changed, or None for "anything".
            self.paths = paths

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        #: path -> _RowInfo, keyed the same way ForensicService keys them.
        self._rows: dict[str, _RowInfo] = {}
        #: Patterns (containing "*") the user added; ForensicService only
        #: keeps the expanded literal matches.
        self._watched_patterns: set[str] = set()
        #: path -> (timer, first write time) of a pending auto-pull.
        self._auto_timers: dict[str, tuple[object, datetime]] = {}
        #: Paths with a pull in flight (a write meanwhile re-arms the timer).
        self._pulling: set[str] = set()
        #: A ``u`` pull of one file: its "no change" result gets a toast
        #: (else nothing visible happened outside the Inspector).
        self._toast_check: set[str] = set()
        #: Paths that got their ``session-start`` pull in this session.
        self._session_baselined: set[str] = set()
        #: Type of each quick-look copy read so far (``None``: no copy).
        self._look_types: dict[str, file_inspect.FileType | None] = {}
        #: The monitored app (from the monitor start): its privacy auto-watch.
        self._monitored_package: str | None = None
        #: The session's marks (``lens_shell.Mark``), kept current by the
        #: Files lens: each kept version records the mark it was pulled in.
        self.marks: list = []
        #: Paths with a quick-look pull (``v``) in flight.
        self._looking: set[str] = set()
        #: Hands worker results to the UI loop (bound on mount).
        self._ui = UiDispatcher()

    def compose(self):
        return ()

    def on_mount(self) -> None:
        try:
            get_forensic_service().load_watchlist_index()
        except Exception:
            logger.debug(
                "Watchlist: failed to load persisted membership", exc_info=True
            )
        try:
            self._watched_patterns = set(watchlist_store.load_patterns())
        except Exception:
            logger.debug("Watchlist: failed to load patterns", exc_info=True)
        self._reload_rows()
        # Every pull (this lens, Rewind, the AI tools) reports here.
        self._ui = UiDispatcher.capture()
        watchlist_store.subscribe_pulls(self._on_pull_signal)

    def on_unmount(self) -> None:
        watchlist_store.unsubscribe_pulls(self._on_pull_signal)
        for timer, _when in self._auto_timers.values():
            self._stop_timer(timer)
        self._auto_timers.clear()

    # -- public state ---------------------------------------------------------

    @property
    def rows(self) -> dict[str, _RowInfo]:
        """Row state per watched path (do not mutate)."""
        return self._rows

    @property
    def patterns(self) -> list[str]:
        return sorted(self._watched_patterns)

    @property
    def has_types(self) -> bool:
        """A local copy has a type: a ★ file's version or a quick look."""
        return any(i.file_type is not None for i in self._rows.values()) or any(
            t is not None for t in self._look_types.values()
        )

    @property
    def has_watches(self) -> bool:
        return bool(self._rows or self._watched_patterns)

    @property
    def privacy_watching(self) -> bool:
        """An identity profile auto-watches the monitored app's data folders
        (session only, never persisted; see ``services/privacy_scan.py``).
        """
        return bool(self._privacy_patterns())

    def _privacy_patterns(self) -> list[str]:
        try:
            from sandroid.services.privacy_scan import get_privacy_scan_service

            service = get_privacy_scan_service()
            return service.auto_watch_patterns(self._monitored_package)
        except Exception:
            return []

    def _privacy_covers(self, path: str) -> bool:
        try:
            from sandroid.services.privacy_scan import get_privacy_scan_service

            service = get_privacy_scan_service()
            return service.auto_watch_covers(path, self._monitored_package)
        except Exception:
            return False

    def watched_by(self, path: str) -> str | None:
        """The literal path or pattern that watches ``path``, else None."""
        if path in self._rows:
            return path
        path = canonical_device_path(path)
        if path in self._rows:
            return path
        for pattern in sorted(self._watched_patterns):
            if self._pattern_matches(pattern, path):
                return pattern
        return None

    def is_watched(self, path: str) -> bool:
        return self.watched_by(path) is not None

    def already_watched(self, path: str) -> bool:
        """``path`` (a file or a ``*`` pattern) is watched already."""
        if "*" in path:
            return canonical_device_path(path) in self._watched_patterns
        return self.is_watched(path)

    def missing_folder(self, path: str) -> str | None:
        """The folder of ``path`` (a file or pattern) when the device says it
        does not exist (one ``ls -d``), else None -- also when it cannot be
        checked (no device, no permission).
        """
        literal = re.split(r"[*?]", path, maxsplit=1)[0]
        folder = literal.rpartition("/")[0]
        if not folder:
            return None
        try:
            out, err = self._adb().send_adb_command(
                f"shell ls -d {device_glob_arg(folder)}"
            )
        except Exception:
            return None
        text = f"{out or ''}\n{err or ''}"
        return folder if "No such file" in text else None

    def summary(self) -> str:
        """``"3 watched · 1 changed"`` (empty when nothing is watched)."""
        total = len(self._rows) + len(self._watched_patterns)
        if total == 0:
            return ""
        text = f"{total} watched"
        # "changed" is an adjective here -- it never takes an "s".
        changed = sum(1 for r in self._rows.values() if r.state is RowState.CHANGED)
        if changed:
            text += f" · {changed} changed"
        return text

    def reload(self) -> None:
        """Resync with ForensicService (paths may be watched elsewhere)."""
        self._reload_rows()

    # -- services (lazy) ------------------------------------------------------

    @staticmethod
    def _adb():
        from sandroid.core.adb import Adb

        return Adb

    @staticmethod
    def _auto_pull_enabled() -> bool:
        """``tui.auto_pull_on_change`` of the live config (default on)."""
        try:
            from sandroid.config import get_config

            return bool(get_config().tui.auto_pull_on_change)
        except Exception:
            return True

    # -- row bookkeeping ------------------------------------------------------

    def _persist_index(self) -> None:
        """Persist the ★ membership (paths + patterns), per package."""
        get_forensic_service().save_watchlist_index(
            patterns=sorted(self._watched_patterns)
        )

    def _reload_rows(self) -> None:
        """Resync ``self._rows`` from ForensicService without losing state."""
        paths = get_forensic_service().get_spotlight_files()
        for path in paths:
            if path in self._rows:
                continue
            info = _RowInfo(path=path)
            versions = watchlist_store.version_dirs(path)
            if versions:
                # Pulled earlier in this session (the versions live in the
                # session results folder).
                info.state = RowState.BASELINE_ONLY
                info.detail = f"{len(versions)} version(s) in this session."
                info.version = versions[-1].name
                info.file_type = watchlist_store.version_type(versions[-1], path)
            self._rows[path] = info
        for path in list(self._rows):
            if path not in paths:
                del self._rows[path]
        self._changed()

    def _changed(self, paths=None) -> None:
        """Tell the lens the rows changed (``paths``: which ones, or all)."""
        try:
            self.post_message(
                self.Changed(frozenset(paths) if paths is not None else None)
            )
        except Exception:
            pass

    # -- add / remove -----------------------------------------------------

    @staticmethod
    def _pattern_matches(pattern: str, path: str) -> bool:
        if pattern.endswith("/*") and path.startswith(pattern[:-1]):
            return True  # "dir/*" expands recursively (find -type f)
        return fnmatch.fnmatchcase(path, pattern)

    def add_path(self, path: str, *, pull_first: bool = True) -> bool:
        """Watch a path or wildcard pattern; False (with a toast) if rejected.

        ``pull_first=False``: no first-version pull (Rewind pulls the file
        itself, tagged as its After).
        """
        forensic = get_forensic_service()
        problem = watch_path_problem(path)
        if problem is not None:
            self._notify(problem, "warning")
            return False
        # One key per file: /data/user/0/<pkg>/x is /data/data/<pkg>/x.
        path = canonical_device_path(path)
        if "*" in path and path in self._watched_patterns:
            self._notify(f"Already watching: {path}", "warning")
            return False
        before = set(self._rows)
        # add_spotlight_file() expands a wildcard through a device listing.
        added = forensic.add_spotlight_file(path, adb=self._adb())
        if "*" in path:
            # Remember (and persist) the pattern even when it matches nothing
            # yet: the lens pins it, and monitor writes add new matches.
            self._watched_patterns.add(path)
        elif not added:
            self._notify(f"Already watching or invalid: {path}", "warning")
            return False
        self._persist_index()
        self._reload_rows()
        baseline = (
            self._pull_baselines(sorted(set(self._rows) - before)) if pull_first else 0
        )
        tail = ""
        if baseline == 1:
            tail = " — pulling a first version"
        elif baseline:
            tail = f" — pulling first versions of {baseline} files"
        self._notify(f"Watching {path}{tail}")
        return True

    def _pull_baselines(self, paths: list[str]) -> int:
        """Pull a first version (v001) of newly watched files right away, so
        the first change after watching can be diffed. Files that already
        have versions in this session are left alone. Returns how many.
        """
        todo = [p for p in paths if not watchlist_store.has_baseline(p)]
        if todo:
            self._start_pull(todo, trigger="watch")
        return len(todo)

    def pull_session_baselines(self, package: str | None = None) -> int:
        """Pull every watched file once per session (``trigger:
        "session-start"``), so the first change after a restart has a
        version to diff against (watches persist across sessions, pulled
        versions do not).

        Called when the file monitor starts. ``package``: only that app's
        files (the monitored app); ``None``: all. Files already pulled for
        this reason, or with a pull in flight, are skipped; a file whose
        on-device hashes equal its newest version this session only gets a
        ``checks.jsonl`` line (the usual no-change path). At most
        :data:`SESSION_BASELINE_CAP` files; the rest are named in a log
        warning. Runs on the pull worker. Returns how many were started.
        """
        self._monitored_package = package
        todo = [
            p
            for p in sorted(self._rows)
            if p not in self._session_baselined
            and p not in self._pulling
            and (package is None or watchlist_store.package_of(p) == package)
        ]
        if len(todo) > SESSION_BASELINE_CAP:
            rest = todo[SESSION_BASELINE_CAP:]
            todo = todo[:SESSION_BASELINE_CAP]
            logger.warning(
                f"Watchlist: session-start baseline limited to "
                f"{SESSION_BASELINE_CAP} files; not pulled: {', '.join(rest)}"
            )
        if todo:
            self._session_baselined.update(todo)
            logger.info(f"Watchlist: pulling session baselines of {len(todo)} files")
            self._start_pull(todo, trigger="session-start")
        return len(todo)

    def remove_path(self, path: str) -> bool:
        """Unwatch a literal path (its pulled versions stay on disk)."""
        forensic = get_forensic_service()
        if not forensic.remove_spotlight_file(path):
            return False
        self._persist_index()
        self._rows.pop(path, None)
        self._cancel_auto(path)
        self._reload_rows()
        return True

    def unwatch(self, path: str) -> bool:
        """Unwatch a literal path, or a pattern together with its matches."""
        if path in self._watched_patterns:
            self._watched_patterns.discard(path)
            for match in [p for p in self._rows if self._pattern_matches(path, p)]:
                if not self._from_watched_pattern(match):
                    get_forensic_service().remove_spotlight_file(match)
                    self._rows.pop(match, None)
                    self._cancel_auto(match)
            self._persist_index()
            self._reload_rows()
            self._notify(f"Stopped watching {path}")
            return True
        if self.remove_path(path):
            self._notify(f"Stopped watching {path}")
            return True
        return False

    def _from_watched_pattern(self, path: str) -> bool:
        """Whether ``path`` is covered by one of the watched wildcard patterns."""
        return any(self._pattern_matches(p, path) for p in self._watched_patterns)

    # -- auto-pull on change (driven by the file monitor) -------------------

    def note_write(self, path: str, when: datetime | None = None) -> bool:
        """The monitor saw a write to ``path``: arm its debounced auto-pull.

        Only ★ files count (a file a ★ pattern covers is added first); a
        database's ``-wal``/``-journal`` count for the database. Every write
        re-arms the per-file timer, so the pull happens once the writes have
        been quiet for ``AUTO_PULL_QUIET`` seconds. Returns True if a pull
        is now pending.
        """
        if not self._auto_pull_enabled():
            return False
        from .monitor_view import split_companion

        path = split_companion(canonical_device_path(path))[0]
        when = when or datetime.now()
        if path not in self._rows:
            pattern = self.watched_by(path)
            if pattern is None and self._privacy_covers(path):
                # Privacy auto-watch: pulled like a ★ file, but no row and
                # nothing persisted.
                timer, first = self._auto_timers.pop(path, (None, when))
                self._stop_timer(timer)
                self._auto_timers[path] = (self._start_timer(path), first)
                return True
            if pattern is None or pattern == path:
                return False
            if not get_forensic_service().add_spotlight_file(path):
                return False
            self._persist_index()
            self._reload_rows()
            if path not in self._rows:
                return False
        timer, first = self._auto_timers.pop(path, (None, when))
        self._stop_timer(timer)
        new_timer = self._start_timer(path)
        self._auto_timers[path] = (new_timer, first)
        info = self._rows[path]
        if info.state is not RowState.SETTLING:
            info.settled_from = info.state
            info.state = RowState.SETTLING
            info.detail = f"Write seen {when:%H:%M:%S} — pulling when it settles…"
            self._changed([path])
        return True

    def note_gone(self, path: str, when: datetime | None = None) -> bool:
        """The monitor saw ``path`` deleted or renamed away: drop its armed
        auto-pull (it would only find no file, e.g. an atomic write's
        ``.bak``). A later write arms a new one. The exact path only: a
        database's ``-journal`` going away is no reason to skip the
        database. Returns True if a pending pull was dropped.
        """
        path = canonical_device_path(path)
        if path not in self._auto_timers:
            return False
        self._cancel_auto(path)
        if path in self._pulling:
            return True  # that pull's outcome updates the row
        when = when or datetime.now()
        self._apply_gone(
            path,
            f"Deleted or moved away on the device at {when:%H:%M:%S}, before "
            "the auto-pull; nothing pulled.",
        )
        return True

    def _apply_gone(self, path: str, detail: str) -> None:
        """Main thread: an automatic pull of ``path`` has nothing to pull
        (gone from the device). No error: the row goes back to what it
        showed before the write (the newest version stays the newest).
        """
        self._pulling.discard(path)
        self._toast_check.discard(path)
        info = self._rows.get(path)
        if info is None:
            return  # a privacy auto-watch path (no row)
        if path in self._auto_timers:
            return  # written again: the pending auto-pull follows (SETTLING)
        if info.state is RowState.SETTLING:
            before = info.settled_from
            if before in (None, RowState.SETTLING, RowState.ERROR):
                before = RowState.UNCHANGED if info.version else RowState.NEVER_PULLED
            info.state = before
        info.settled_from = None
        info.detail = detail
        self._changed([path])

    @property
    def pending_auto(self) -> list[str]:
        """Paths with an armed auto-pull (tests, caption)."""
        return sorted(self._auto_timers)

    def _start_timer(self, path: str, delay: float = AUTO_PULL_QUIET):
        try:
            return self.set_timer(delay, functools.partial(self.fire_auto_pull, path))
        except Exception:
            return None  # not mounted (unit tests drive fire_auto_pull)

    @staticmethod
    def _stop_timer(timer) -> None:
        if timer is not None:
            try:
                timer.stop()
            except Exception:
                pass

    def _cancel_auto(self, path: str) -> None:
        timer, _when = self._auto_timers.pop(path, (None, None))
        self._stop_timer(timer)

    def fire_auto_pull(self, path: str) -> None:
        """The writes to ``path`` went quiet: pull it (``trigger: auto``)."""
        entry = self._auto_timers.pop(path, None)
        privacy = path not in self._rows and self._privacy_covers(path)
        if entry is None or (path not in self._rows and not privacy):
            return
        _timer, first = entry
        if path in self._pulling:
            # A pull is still running: try again after another quiet period.
            self._auto_timers[path] = (self._start_timer(path), first)
            return
        if privacy:
            from sandroid.services.privacy_scan import get_privacy_scan_service

            wait = get_privacy_scan_service().auto_watch_delay(path)
            if wait > 0:  # at most one pull per AUTO_WATCH_MIN_INTERVAL_S
                self._auto_timers[path] = (self._start_timer(path, wait), first)
                return
        self._start_pull(
            [path], trigger="privacy" if privacy else "auto", event_time=first
        )

    # -- pull / diff --------------------------------------------------------

    def is_pulling(self, path: str) -> bool:
        """A pull of ``path`` was started and has not reported back yet."""
        return path in self._pulling

    def pull(self, paths: list[str]) -> None:
        """Pull (and diff) these watched paths on a worker thread."""
        paths = [p for p in paths if p in self._rows]
        if not paths:
            self._notify("Nothing watched to pull.", "warning")
            return
        if len(paths) == 1:
            self._toast_check.add(paths[0])
        self._start_pull(paths)

    # -- quick look (``v``): one copy, no versions ---------------------------

    def is_looking(self, path: str) -> bool:
        """A quick-look pull of ``path`` is in flight."""
        return canonical_device_path(path) in self._looking

    def type_of(self, path: str) -> file_inspect.FileType | None:
        """Type of ``path``'s newest local copy: the newest version of a
        watched file, else the quick-look copy (``None``: neither yet).
        """
        path = canonical_device_path(path)
        info = self._rows.get(path)
        if info is not None and info.file_type is not None:
            return info.file_type
        if path not in self._look_types:
            try:
                record = watchlist_store.quicklook_record(path) or {}
            except Exception:  # no session results folder (yet)
                record = {}
            self._look_types[path] = file_inspect.FileType.from_dict(record.get("type"))
        return self._look_types[path]

    def quick_look(self, path: str, done=None) -> bool:
        """Pull one fresh copy of ``path`` for a look, without watching it.

        The copy replaces the previous quick-look copy (see
        ``watchlist_store.quicklook_dir``); it is never a version. Runs on a
        worker; ``done(path, error)`` is called on the main thread after
        (``error`` ``None`` on success). False when one is already running.
        """
        path = canonical_device_path(path)
        if path in self._looking:
            return False
        self._looking.add(path)
        self._run_bg(
            functools.partial(self._quick_look_worker, path, done), "quicklook_pull"
        )
        return True

    def _quick_look_worker(self, path: str, done) -> None:
        error = self._pull_quicklook_one(path)
        self._post(self._quick_look_done, path, error, done)

    def _quick_look_done(self, path: str, error: str | None, done) -> None:
        self._looking.discard(path)
        self._look_types.pop(path, None)  # read again from the new copy
        if done is not None:
            done(path, error)

    def _pull_quicklook_one(self, path: str) -> str | None:
        """Pull ``path`` (+ ``-wal``/``-journal``) into its quick-look folder
        (:func:`sandroid.core.watch_pull.pull_quicklook`).

        Runs on the worker. Returns the error, ``None`` when the copy was
        kept. A failed pull leaves the previous copy in place.
        """
        outcome = watch_pull.pull_quicklook(
            path, access=self._access(), active_mark=self._active_mark
        )
        return outcome.error

    def pull_all(self) -> None:
        paths = sorted(self._rows)
        if not paths:
            self._notify("No watched files to pull.", "warning")
            return
        self._start_pull(paths)

    def _start_pull(
        self,
        paths: list[str],
        trigger: str = "manual",
        event_time: datetime | None = None,
    ) -> None:
        for path in paths:
            self._cancel_auto(path)
            self._pulling.add(path)
        self._run_bg(
            functools.partial(self._pull_worker, list(paths), trigger, event_time),
            "watchlist_pull",
        )

    def _pull_worker(
        self,
        paths: list[str],
        trigger: str = "manual",
        event_time: datetime | None = None,
    ) -> None:
        for path in paths:
            # One pull of a file at a time (pull_version holds
            # watchlist_store.pull_lock); failures come back as outcomes.
            self._pull_and_diff_one(path, trigger, event_time)

    def _access(self) -> watch_pull.PullAccess:
        """The device access of the lens's pulls. Every member looks the
        static helpers up at call time (tests patch them on the class).
        """
        return watch_pull.PullAccess(
            pull_file=lambda remote, local: get_file_extraction_service().pull_file(
                remote, local
            ),
            facts=lambda paths: WatchlistView._device_facts(paths),
            is_dir=lambda path: WatchlistView._device_is_dir(path),
            clock=lambda: WatchlistView._device_clock(),
            serial=lambda: _pull_serial(),
        )

    @staticmethod
    def _device_facts(paths: list[str]) -> dict[str, dict]:
        """mtime, size and sha256 of ``paths`` ON THE DEVICE (one adb call;
        :func:`sandroid.core.watch_pull.device_facts` through ``_adb``).
        """
        return watch_pull.device_facts(paths, adb=WatchlistView._adb())

    @staticmethod
    def _device_is_dir(path: str) -> bool:
        """``path`` is a folder on the device (one adb call; ``False`` when
        it cannot be told).
        """
        return watch_pull.device_is_dir(path, adb=WatchlistView._adb())

    @staticmethod
    def _device_clock() -> dict | None:
        """The device clock sample recorded with a pull
        (:func:`sandroid.core.watch_pull.device_clock_sample`).
        """
        return watch_pull.device_clock_sample()

    def pull_role(self, path: str, role: str, rec_id: str, run: int) -> tuple:
        """Pull ``path`` for a recording's ``role`` (Before / After / After
        (replay)); blocking, for a worker thread. Returns ``(version, error)``:
        the version folder name that holds the content (a new one, or the
        newest one when nothing changed), ``"absent"`` when the file is not
        on the device, ``None`` with the error otherwise.
        """
        self._post(self._pulling.add, path)
        tag = {"role": role, "rec_id": rec_id, "run": run}
        return self._pull_and_diff_one(path, f"rewind-{role}", None, tag)

    def _pull_and_diff_one(
        self,
        path: str,
        trigger: str = "manual",
        event_time: datetime | None = None,
        rewind: dict | None = None,
    ) -> tuple[str | None, str | None]:
        """One pull through the shared core
        (:func:`sandroid.core.watch_pull.pull_version`); runs on a worker.

        The row is updated from the outcome on the main thread. ``rewind``
        (role, rec_id, run) tags the version / check for a recording.
        Returns ``(version name, error)`` as :meth:`pull_role`.
        """
        outcome = watch_pull.pull_version(
            path,
            access=self._access(),
            trigger=trigger,
            event_time=event_time,
            rewind=rewind,
            active_mark=self._active_mark,
        )
        if not watchlist_store.has_pull_listener(self._on_pull_signal):
            # Not mounted: no signal reaches this view; apply it here.
            self._on_pull_signal(path, outcome)
        return outcome.role_result

    def _on_pull_signal(self, path: str, outcome: watch_pull.PullOutcome) -> None:
        """The pull signal (any thread, must not block): whoever pulled --
        this lens, Rewind or the AI tools -- the row is updated on the UI.
        """
        self._post(self._apply_signal, outcome)

    def _apply_signal(self, outcome: watch_pull.PullOutcome) -> None:
        """Main thread: one pull's outcome, from the pull signal."""
        path = outcome.path
        if outcome.quicklook:
            # The type column reads the new copy (the ``v`` caller's own
            # ``done`` callback runs on its own path).
            self._look_types.pop(path, None)
            if outcome.ok:
                self._changed([path])
            return
        if path not in self._rows:
            try:
                known = path in get_forensic_service().get_spotlight_files()
            except Exception:
                known = False
            if known:  # watched elsewhere (the AI tools) since the last reload
                self._reload_rows()
                try:
                    self._persist_index()  # also when the pull found no change
                except Exception:
                    logger.debug("Watchlist: persist failed", exc_info=True)
        self._apply_outcome(outcome)

    def _apply_outcome(self, outcome: watch_pull.PullOutcome) -> None:
        """Main thread: apply one pull's outcome to its row."""
        path = outcome.path
        if outcome.quicklook:
            return
        if outcome.kind == watch_pull.KIND_ABSENT:
            if outcome.trigger.startswith("rewind-"):
                self._pulling.discard(path)
            elif outcome.trigger == "session-start":
                self._apply_gone(
                    path, "Not on the device at the session start; nothing pulled."
                )
            else:
                self._apply_gone(
                    path,
                    f"Gone before the auto-pull at {datetime.now():%H:%M:%S} "
                    "(deleted or moved away on the device); nothing pulled.",
                )
        elif outcome.kind == watch_pull.KIND_ERROR:
            self._apply_pull_result(path, RowState.ERROR, outcome.error, None)
        elif outcome.kind == watch_pull.KIND_CHECK:
            self._apply_check_result(path, outcome.version or "", outcome.check or {})
        else:
            if outcome.baseline:
                state = RowState.BASELINE_ONLY
            else:
                state = RowState.CHANGED if outcome.changed else RowState.UNCHANGED
            self._apply_pull_result(
                path,
                state,
                outcome.detail,
                outcome.diff_text,
                outcome.facts,
                outcome.version,
                outcome.clock,
                outcome.file_type,
            )

    def _active_mark(self, when: datetime) -> dict | None:
        """The label ``when`` falls in: the innermost open label, else the
        latest point label before it (``None``: none).
        """
        from sandroid.core.timeline import active_label

        return watch_pull.mark_of(active_label(list(self.marks), when))

    @staticmethod
    def _acquisition_record(*args, **kwargs) -> dict:
        """The ``acquisition.json`` of one pull
        (:func:`sandroid.core.watch_pull.acquisition_record`).
        """
        return watch_pull.acquisition_record(*args, **kwargs)

    @staticmethod
    def _baseline_message(version: Path) -> str:
        return watch_pull.baseline_message(version)

    def _apply_check_result(self, path: str, version: str, entry: dict) -> None:
        """Main-thread callback: a pull found no change (nothing was kept)."""
        self._pulling.discard(path)
        info = self._rows.get(path)
        if info is None:
            return
        at = str(entry.get("at") or "")
        info.state = (
            RowState.SETTLING if path in self._auto_timers else RowState.UNCHANGED
        )
        info.checked_at = at
        info.device_clock = entry.get("device_clock") or info.device_clock
        info.diff_text = None
        info.version = version
        clock = at[11:19] if len(at) >= 19 else at
        info.detail = (
            f"Checked {clock}: no change since {entry.get('same_as') or version} "
            "(on-device sha256 of the file and its -wal/-journal identical); "
            "not pulled again."
        )
        if "identical" in str(entry.get("note") or ""):
            info.detail = (
                f"Checked {clock}: the pulled copy is identical to "
                f"{entry.get('same_as') or version}, so it was not kept."
            )
        if path in self._toast_check:
            self._toast_check.discard(path)
            name = os.path.basename(path.rstrip("/")) or path
            self._notify(f"{name}: no change since {entry.get('same_as') or version}")
        self._changed([path])

    def _apply_pull_result(
        self,
        path: str,
        state: RowState,
        detail: str | None,
        diff_text: str | None,
        facts: tuple[int | None, str | None] | None = None,
        version: str | None = None,
        clock: dict | None = None,
        file_type: file_inspect.FileType | None = None,
    ) -> None:
        """Main-thread callback (via ``_post``) applying one pull's outcome."""
        self._pulling.discard(path)
        self._toast_check.discard(path)
        info = self._rows.get(path)
        if info is None:
            return  # removed from the watchlist while the pull was in flight
        if path in self._auto_timers and state is not RowState.ERROR:
            # Written again while pulling: the pending auto-pull follows.
            state_after = RowState.SETTLING
        else:
            state_after = state
        info.state = state_after
        info.detail = detail or ""
        if state is not RowState.ERROR:
            info.diff_text = diff_text
            info.pulled_at = datetime.now().isoformat(timespec="seconds")
            if facts is not None:
                info.size, info.sha256 = facts
            info.version = version or info.version
            info.device_clock = clock or info.device_clock
            info.file_type = file_type or info.file_type
            # A path watched elsewhere (``l``, the AI tools) is remembered too.
            self._persist_index()
        self._changed([path])

    # -- thread marshalling ---------------------------------------------------

    def _run_bg(self, fn, name: str) -> None:
        """Run ``fn`` on a worker thread, or inline if no app context exists."""
        if self._run_worker_available():
            self.run_worker(fn, name=name, exclusive=False, thread=True)
        else:
            fn()

    def _run_worker_available(self) -> bool:
        try:
            return bool(self.is_running)
        except Exception:
            return False

    def _post(self, fn, *args) -> None:
        """Run ``fn(*args)`` on the UI thread without blocking the caller
        (:class:`UiDispatcher`; never ``call_from_thread``, which waits for
        the UI and deadlocked before). Inline on the main thread or when
        not mounted yet (no dispatcher loop). Every hand-off goes through
        the one dispatcher, so they run in the order they were posted
        (``pull_role``'s ``_pulling.add`` before its result). A worker's
        call after the loop closed (the app is exiting) is dropped, never
        run on the worker.
        """
        if (
            threading.current_thread() is threading.main_thread()
            or self._ui.loop is None
        ):
            fn(*args)
            return
        if not self._ui.post(fn, *args):
            logger.debug("WatchlistView: UI loop gone, dropped %s", fn)

    def _notify(self, message: str, severity: str = "information") -> None:
        try:
            from .lens_shell import toast_paths

            # Paths wrap after a "/", never mid-word.
            self.app.notify(toast_paths(self.app, message), severity=severity)
        except Exception:
            pass


__all__ = [
    "AUTO_PULL_QUIET",
    "SESSION_BASELINE_CAP",
    "RowState",
    "WatchlistView",
    "parse_device_facts",
]
