"""The Files / Network lens half of the privacy file scan.

The scan follows the file monitor: the Files lens hands every write it would
show (and that is not ★) to ``privacy_scan.queue_file``; the Identity column
of both lenses only appears once that lens's kind of hit exists (before
that the caption says so in words); a file holding profile values is never
hidden by a rule, folded into a group or dropped by the row cap. The
backend functions are faked here (``privacy_fakes`` + monkeypatched module
functions): no device, no worker.
"""

from __future__ import annotations

from datetime import datetime

import privacy_fakes
import pytest
from pilot_helpers import settle, until
from privacy_fakes import file_hit
from textual.app import App, ComposeResult

from sandroid.core.events import EventBus
from sandroid.services import get_forensic_service, get_task_service, privacy_scan
from sandroid.services.file_extraction_service import (
    ExtractionResult,
    FileExtractionService,
)
from sandroid.tui.controllers.monitor_controller import (
    MonitorConfig,
    build_monitor_item,
)
from sandroid.tui.widgets import network_panel as np_mod
from sandroid.tui.widgets.files_panel import FilesPanel
from sandroid.tui.widgets.watchlist_view import WatchlistView

PKG = "com.example.fit"
ROOT = f"/data/data/{PKG}"
PREFS = f"{ROOT}/shared_prefs/consent.xml"
AAID = f"{ROOT}/files/aaid.txt"
CACHE = f"{ROOT}/cache/okhttp/journal"
LOGFILE = f"{ROOT}/files/debug.log"
VENDOR = "/vendor/etc/keystore/x"
PROC = "/proc/self/attr/current"
SERIAL = "emulator-5560"


def _no_pull(self, remote_path, local_path, compute_hash=False):
    return ExtractionResult(
        source_path=remote_path, local_path=local_path, success=False, error="no"
    )


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_PATH", str(tmp_path))
    monkeypatch.setattr(WatchlistView, "_device_facts", staticmethod(lambda p: {}))
    monkeypatch.setattr(FileExtractionService, "pull_file", _no_pull)
    svc = get_task_service()
    svc._tasks.pop("monitor", None)
    get_forensic_service()._spotlight_files.clear()
    EventBus.get().clear_history()
    yield tmp_path
    svc._tasks.pop("monitor", None)
    get_forensic_service()._spotlight_files.clear()
    EventBus.get().clear_history()


@pytest.fixture
def scan(monkeypatch):
    """The backend's module functions, faked: ``scan.queued`` records the
    ``queue_file`` calls, ``scan.wants`` / ``scan.mode`` steer the gates.
    """

    class Scan:
        wants = True
        mode = "auto"

        def __init__(self) -> None:
            self.queued: list[tuple[str, datetime | None, str | None]] = []
            self.modes: list[str] = []

        def queue_file(self, path, first_write=None, *, serial=None) -> None:
            self.queued.append((path, first_write, serial))

        def set_scan_mode(self, mode: str) -> None:
            self.modes.append(mode)
            self.mode = mode

        @property
        def paths(self) -> list[str]:
            return [p for p, _w, _s in self.queued]

    s = Scan()
    monkeypatch.setattr(privacy_scan, "wants_file_scan", lambda: s.wants, raising=False)
    monkeypatch.setattr(privacy_scan, "queue_file", s.queue_file, raising=False)
    monkeypatch.setattr(privacy_scan, "scan_mode", lambda: s.mode, raising=False)
    monkeypatch.setattr(privacy_scan, "set_scan_mode", s.set_scan_mode, raising=False)
    return s


def _fse(event_type: str, path: str) -> str:
    return f'{event_type}\t123\t"fitness"\t{path}'


def _items(*lines: str):
    return [build_monitor_item(line, (ROOT + "/",)) for line in lines]


def _writes(*paths: str):
    return _items(*(_fse("FSE_CONTENT_MODIFIED", p) for p in paths))


def _register_monitor(serial: str | None = SERIAL) -> None:
    instance = type(
        "W", (), {"config": MonitorConfig(app_name=PKG), "timeline_serial": serial}
    )()
    get_task_service().register(
        name="monitor",
        display_name="Monitor",
        instance=instance,
        stop_callback=lambda: None,
        app_name=PKG,
    )


class _Harness(App):
    def compose(self) -> ComposeResult:
        yield FilesPanel(id="files-panel")

    def resume_monitor_after_playback(self, config) -> None:
        pass


def _keys(panel: FilesPanel) -> list[str]:
    panel.refresh_rows()
    return [row.key for row in panel._rows]


def _plain(markup: str) -> str:
    from rich.text import Text

    return Text.from_markup(markup).plain


# --------------------------------------------------------------------------
# the visibility predicate (FilesPanel.ingest -> queue_file)
# --------------------------------------------------------------------------


async def test_visible_unwatched_writes_are_queued_with_the_device(scan) -> None:
    _register_monitor()
    app = _Harness()
    async with app.run_test() as pilot:
        panel = app.query_one(FilesPanel)
        panel.ingest(_writes(AAID, AAID, CACHE))
        await settle(pilot)
        # Once per path and batch; a cache folder is grouped, not hidden.
        assert scan.paths == [AAID, CACHE]
        assert all(serial == SERIAL for _p, _w, serial in scan.queued)
        assert all(isinstance(when, datetime) for _p, when, _s in scan.queued)


async def test_hidden_os_watched_and_gone_writes_are_not_queued(scan) -> None:
    get_forensic_service().add_spotlight_file(PREFS)  # ★: its versions scan
    app = _Harness()
    async with app.run_test() as pilot:
        panel = app.query_one(FilesPanel)
        await settle(pilot)
        hidden = {LOGFILE}
        real = panel.activity.hide_reason
        panel.activity.hide_reason = lambda act, seg=None: (
            "suffix" if act.key in hidden else real(act, seg)
        )
        panel.ingest(_writes(PREFS, VENDOR, LOGFILE))
        panel.ingest(
            _items(
                _fse("FSE_CREATE_FILE", f"{ROOT}/files/tmp.bin"),
                _fse("FSE_DELETE", f"{ROOT}/files/tmp.bin"),
            )
        )
        await settle(pilot)
        assert scan.queued == []
        # No monitor registered: no serial, still queued.
        panel.ingest(_writes(AAID))
        assert scan.queued == [(AAID, scan.queued[0][1], None)]


async def test_show_all_never_queues_os_paths_and_ai_bypass_queues(scan) -> None:
    app = _Harness()
    async with app.run_test() as pilot:
        panel = app.query_one(FilesPanel)
        await settle(pilot)
        panel.activity.show_all = True  # N: every path shown, /proc too
        panel.ingest(_writes(PROC, VENDOR))
        assert scan.queued == []
        panel.activity.show_all = False
        # Hidden by a rule but in the active AI filter set: shown, queued.
        panel.activity.hide_reason = lambda act, seg=None: "suffix"
        panel._hl.bypass_noise = lambda key: key == LOGFILE
        panel.ingest(_writes(LOGFILE, AAID))
        assert scan.paths == [LOGFILE]


async def test_only_real_paths_and_only_with_the_file_scan_on(scan) -> None:
    app = _Harness()
    async with app.run_test() as pilot:
        panel = app.query_one(FilesPanel)
        await settle(pilot)
        now = datetime.now()
        panel._queue_privacy([("pipe:[4711]", now, "modify")])
        panel._queue_privacy([("socket:[12]", now, "modify")])
        assert scan.queued == []
        scan.wants = False  # no profile / manual / identity.scan_files off
        panel.ingest(_writes(AAID))
        assert scan.queued == []
        scan.wants = True
        panel.ingest(_writes(AAID))
        assert scan.paths == [AAID]


def test_unwatched_writes_no_longer_go_through_the_watchlist() -> None:
    """The privacy auto-watch is gone: an unwatched write arms nothing."""
    view = WatchlistView()
    assert not hasattr(view, "privacy_watching")
    assert not view.note_write(AAID)
    assert view.pending_auto == []


# --------------------------------------------------------------------------
# the Identity column and the caption words
# --------------------------------------------------------------------------


def test_caption_words_for_each_state(monkeypatch, scan) -> None:
    fake = privacy_fakes.install(monkeypatch, [], active=False)
    word = np_mod.privacy_caption_word
    assert word(fake) is None  # no profile: nothing
    assert word(fake, files=True, monitor_running=False) is None
    fake.is_active = True
    assert word(fake) == "identity: none found yet"
    assert word(fake, files=True) == "identity: none found yet"
    assert word(fake, files=True, monitor_running=False) == (
        "identity: files need the monitor"
    )
    scan.wants = False  # scan_files off: quick looks still scan
    assert word(fake, files=True, monitor_running=False) == ("identity: none found yet")
    fake.pending = 3
    assert word(fake, files=True) == "identity: 3 queued"
    assert word(fake) == "identity: none found yet"  # Network: no queue
    scan.mode = "manual"
    assert word(fake) == word(fake, files=True) == "identity: paused"
    scan.mode = "auto"
    fake.pending = 0
    fake.add(file_hit(AAID))
    assert word(fake, files=True) is None  # the column says it now
    assert word(fake) == "identity: none found yet"  # no flow hit yet
    assert word(None) is None


async def test_files_column_only_with_file_hits_and_caption_words(
    monkeypatch, scan
) -> None:
    fake = privacy_fakes.install(monkeypatch, [], active=True)
    app = _Harness()
    async with app.run_test(size=(160, 40)) as pilot:
        panel = app.query_one(FilesPanel)
        panel.ingest(_writes(AAID))
        await until(pilot, lambda: AAID in _keys(panel))
        assert not panel._privacy_column(160, 120)
        assert "ident" not in [str(c.value) for c in panel.table.columns]
        info = _plain(panel.caption()[1])
        assert "identity: files need the monitor" in info
        _register_monitor()
        assert "identity: none found yet" in _plain(panel.caption()[1])
        fake.pending = 2
        assert "identity: 2 queued" in _plain(panel.caption()[1])
        scan.mode = "manual"
        assert "identity: paused" in _plain(panel.caption()[1])
        scan.mode = "auto"
        fake.pending = 0
        fake.add(file_hit(AAID, "Advertising ID", "Ad ID"))
        await until(
            pilot, lambda: "ident" in [str(c.value) for c in panel.table.columns]
        )
        assert "identity:" not in _plain(panel.caption()[1])
        assert str(panel.table.get_cell(AAID, "ident")) == "Ad ID"


async def test_no_caption_words_without_a_profile(monkeypatch, scan) -> None:
    privacy_fakes.install(monkeypatch, [], active=False)
    _register_monitor()
    app = _Harness()
    async with app.run_test(size=(160, 40)) as pilot:
        panel = app.query_one(FilesPanel)
        panel.ingest(_writes(AAID))
        await until(pilot, lambda: AAID in _keys(panel))
        assert "identity" not in _plain(panel.caption()[1])


# --------------------------------------------------------------------------
# a file with profile values stands alone
# --------------------------------------------------------------------------


async def test_hit_rows_leave_auto_and_rule_groups(monkeypatch, scan) -> None:
    many = [f"{ROOT}/files/blob/part{i:02d}.bin" for i in range(25)]
    hit_part, hit_cache = many[7], CACHE
    privacy_fakes.install(
        monkeypatch, [file_hit(hit_part), file_hit(hit_cache)], active=True
    )
    app = _Harness()
    async with app.run_test(size=(160, 40)) as pilot:
        panel = app.query_one(FilesPanel)
        panel.ingest(_writes(*many, CACHE, f"{ROOT}/cache/okhttp/other"))
        await settle(pilot)
        keys = _keys(panel)
        assert hit_part in keys  # own rows
        assert hit_cache in keys
        assert f"{ROOT}/files/blob/" in keys  # the rest still folds
        assert f"{ROOT}/cache/okhttp/other" not in keys
        assert many[0] not in keys


async def test_hit_rows_bypass_the_noise_rules_and_the_row_cap(
    monkeypatch, scan
) -> None:
    fake = privacy_fakes.install(monkeypatch, [], active=True)
    app = _Harness()
    async with app.run_test(size=(160, 40)) as pilot:
        panel = app.query_one(FilesPanel)
        panel.ingest(_writes(VENDOR, AAID))
        await settle(pilot)
        assert VENDOR not in _keys(panel)  # an OS path: hidden by a rule
        assert not panel._protected_key(VENDOR)
        fake.add(file_hit(VENDOR))  # e.g. from a quick look or the sweep
        await settle(pilot)
        assert VENDOR in _keys(panel)
        assert panel._protected_key(VENDOR)
        assert not panel._protected_key(AAID)


async def test_reveal_of_a_quick_look_hit_selects_no_version(monkeypatch, scan) -> None:
    from sandroid.tui.widgets import file_inspect

    privacy_fakes.install(
        monkeypatch, [file_hit(AAID, version="quicklook:0123456789ab")]
    )
    app = _Harness()
    async with app.run_test(size=(160, 40)) as pilot:
        panel = app.query_one(FilesPanel)
        panel.ingest(_writes(AAID))
        await until(pilot, lambda: AAID in _keys(panel))
        assert panel.reveal(AAID, version="quicklook:0123456789ab")
        assert file_inspect.state_for(AAID).selected is None


async def test_queued_caption_follows_the_queue_without_row_changes(
    monkeypatch, scan
) -> None:
    """A probe without hits marks no row dirty: the tick still redraws the
    "identity: N queued" words once the queue count changes.
    """
    fake = privacy_fakes.install(monkeypatch, [], active=True)
    app = _Harness()
    async with app.run_test(size=(160, 40)) as pilot:
        panel = app.query_one(FilesPanel)
        calls: list[int] = []
        real = panel._update_caption
        monkeypatch.setattr(
            panel, "_update_caption", lambda: (calls.append(1), real())[1]
        )
        await settle(pilot)
        panel._dirty = False
        fake.pending = 1
        panel._tick()
        assert calls, "the queue grew: the caption is redrawn"
        calls.clear()
        panel._tick()
        assert not calls  # unchanged count: no redraw
        fake.pending = 0
        panel._tick()
        assert calls  # the queue drained: redrawn again
