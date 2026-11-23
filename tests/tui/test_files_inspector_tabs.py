"""Files lens Inspector: Versions / Content tabs and the structured diff
renderer (``tui/widgets/file_inspect``), incl. keys, clicks and zoom in the
real app. No device: versions are written into the (per-test) watchlist
store directly.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from datetime import datetime, timedelta
from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console, Group
from rich.text import Text

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))

from file_inspect_samples import (
    PREFS_NEW,
    PREFS_OLD,
    make_places,
    write_pairs,
)
from pilot_helpers import boot, settle, until

from sandroid.core import file_diff
from sandroid.core import file_inspect as fi
from sandroid.core import rewind as rewind_mod
from sandroid.core import watchlist_store as store
from sandroid.services import get_forensic_service
from sandroid.tui.widgets import file_inspect as fins

PKG = "org.mozilla.firefox"
PLACES = f"/data/data/{PKG}/files/mozilla/x.default/places.sqlite"
PREFS = f"/data/data/{PKG}/shared_prefs/prefs.xml"


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    monkeypatch.setenv("RESULTS_PATH", str(tmp_path / "results"))
    fins.clear_caches()
    get_forensic_service()._spotlight_files.clear()
    yield
    fins.clear_caches()
    get_forensic_service()._spotlight_files.clear()


def _minutes_ago(minutes: int) -> datetime:
    """``minutes`` before now, but never before 00:02 today.

    The Inspector shows today's times as HH:MM:SS and older ones as a date,
    so a run just after midnight must not put its versions on yesterday.
    """
    now = datetime.now().replace(microsecond=0)
    floor = now.replace(hour=0, minute=2, second=0)
    return max(now - timedelta(minutes=minutes), floor)


def _render(renderable, width: int = 55) -> str:
    console = Console(file=StringIO(), width=width, color_system=None)
    console.print(renderable)
    return console.file.getvalue()


def _sections_text(sections, width: int = 55) -> str:
    console = Console(file=StringIO(), width=width, color_system=None)
    for heading, body in sections:
        if heading:
            console.print(heading)
        console.print(body)
    return console.file.getvalue()


def _add_version(path: str, when: datetime, files: dict, diff=None, record=None):
    """One kept version in the real session-folder layout (``vNNN_HH-MM-SS``
    + ``acquisition.json``), written through the store's own write API.
    """
    staging = store.reset_current(path)
    for name, src in files.items():
        shutil.copyfile(src, staging / name)
    return store.promote(path, diff, record, when=when)


def _record(file: Path, when: datetime, trigger: str, match: bool = True) -> dict:
    """An ``acquisition.json`` as ``WatchlistView`` writes it."""
    sha = hashlib.sha256(file.read_bytes()).hexdigest()
    size = file.stat().st_size
    return {
        "schema_version": 1,
        "device": {
            "mtime": int(when.timestamp()) - 5,
            "size": size,
            "sha256": sha if match else "0" * 64,
        },
        "local": {"file": file.name, "size": size, "sha256": sha},
        "sha256_match": match,
        "pulled_at": when.isoformat(timespec="seconds"),
        "trigger": trigger,
    }


def _places_versions(tmp_path) -> list[Path]:
    t0 = _minutes_ago(10)
    dirs = []
    for v in (1, 2, 3):
        db = make_places(tmp_path / f"src{v}" / "places.sqlite", v)
        when = t0 + timedelta(minutes=v)
        dirs.append(
            _add_version(
                PLACES,
                when,
                {"places.sqlite": db},
                diff=None if v == 1 else "",
                record=_record(db, when, "manual" if v == 1 else "auto"),
            )
        )
    return dirs


# ---------------------------------------------------------------------------
# renderer
# ---------------------------------------------------------------------------


def test_sqlite_diff_renders_tables_named_columns_and_hints(tmp_path):
    old = make_places(tmp_path / "a" / "places.sqlite", 2)
    new = make_places(tmp_path / "b" / "places.sqlite", 3)
    diff = fi.structured_diff(old, new)
    narrow = _render(fins.DiffRenderable(diff), 55)
    assert "moz_historyvisits" in narrow
    assert "moz_meta" in narrow
    assert "+ inserted" in narrow
    assert "visit_date" in narrow
    assert "1794994868383" in narrow
    assert "2026-11-1" in narrow  # dim time hint under the raw value
    assert "origin_frecency_count" in narrow
    assert "7 → 8" in narrow
    assert "https://accounts.example.com/" in narrow
    assert "%2Finbox" not in narrow  # clipped at the Inspector width ...
    assert "…" in narrow
    wide = _render(fins.DiffRenderable(diff, full=True), 140)
    assert "https://accounts.example.com/login?next=%2Finbox" in wide  # ... not here
    assert all(len(line) <= 55 for line in narrow.splitlines())


def test_xml_text_binary_render(tmp_path):
    pairs = write_pairs(tmp_path)
    xml = _render(fins.DiffRenderable(fi.structured_diff(*pairs["xml"])))
    assert "~4 changed" in xml
    assert "+2 added" in xml
    assert "−1 removed" in xml
    assert "consent_state" in xml
    assert "pending → granted" in xml
    assert "session_token" in xml
    text = _render(fins.DiffRenderable(fi.structured_diff(*pairs["text"])), 70)
    assert "@@ −9,7 +9,7 @@" in text
    assert "12    − line 12: steady state" in text
    assert "   12 + line 12: user logged in" in text
    binary = _render(fins.DiffRenderable(fi.structured_diff(*pairs["binary"])), 70)
    assert "at byte 300 (0x12c)" in binary
    assert "de ad be ef" in binary
    parsed = fi.parse_text_diff(file_diff.xml_diff(*map(str, pairs["xml"])))
    assert "consent_state" in _render(fins.DiffRenderable(parsed))


def test_change_text_emphasises_the_changed_part_of_long_values():
    old = "x" * 80 + "OLD" + "y" * 80
    new = "x" * 80 + "NEW" + "y" * 80
    text = fins.change_text(old, new, budget=30)
    plain = text.plain
    assert "OLD" in plain
    assert "NEW" in plain
    assert plain.startswith("− …")


# ---------------------------------------------------------------------------
# versions / content tabs (no app)
# ---------------------------------------------------------------------------


def test_versions_tab_newest_first_selection_base_and_clicks(tmp_path):
    _places_versions(tmp_path)
    sections = fins.versions_sections(PLACES)
    listing = _render(sections[0][1], 60).splitlines()
    assert listing[0].startswith("v3")
    assert listing[2].lstrip().startswith("v1")
    assert "first pull" in listing[2]
    assert "moz_meta ~3" in listing[0]  # summary from the structured diff
    assert "auto" in listing[0]
    assert "manual" in listing[2]
    text = _sections_text(sections)
    assert "Diff  v3" in text
    assert "← v2" in text

    assert fins.step_version(PLACES, -1)  # <: older
    assert "Diff  v2" in _sections_text(fins.versions_sections(PLACES))
    assert fins.step_version(PLACES, 1)
    assert not fins.step_version(PLACES, 1)  # already the newest

    assert fins.select_version_row(PLACES, 2)  # click on the v1 line
    assert "first kept version" in _sections_text(fins.versions_sections(PLACES))
    assert "v1" in fins.toggle_base(PLACES)
    assert fins.select_version_row(PLACES, 0)
    text = _sections_text(fins.versions_sections(PLACES))
    assert "v3" in text
    assert "← v1" in text
    assert "(base)" in text
    assert "base" in _render(fins.versions_sections(PLACES)[0][1], 60)
    fins.select_version_row(PLACES, 2)
    assert "cleared" in fins.toggle_base(PLACES)
    assert not fins.select_version_row(PLACES, 9)


def test_versions_tab_without_pulls_says_how(tmp_path):
    text = _sections_text(fins.versions_sections(PLACES))
    assert "Not pulled yet" in text
    assert "u" in text


def test_content_tab_tables_rows_and_table_selection(tmp_path):
    _places_versions(tmp_path)
    sections = fins.content_sections(PLACES)
    text = _sections_text(sections, 60)
    assert "moz_places" in text
    assert "8 rows · 15 cols" in text
    assert "moz_historyvisits · 9 of 9 rows" in text
    assert "visit_date" in text
    file = fins.content_file(PLACES)
    assert fins.step_table(PLACES, file, 1)  # >: next table
    assert "moz_meta · 3 of 3 rows" in _sections_text(fins.content_sections(PLACES))
    assert fins.select_table_row(PLACES, file, 4)  # click on moz_places
    assert "moz_places · 8 of 8 rows" in _sections_text(fins.content_sections(PLACES))
    # the selected version's copy is shown
    fins.select_version_row(PLACES, 2)
    text = _sections_text(fins.content_sections(PLACES))
    assert "v1" in text
    assert "moz_places · 5 of 5 rows" in text


def test_content_tab_for_prefs_json_and_binary(tmp_path):
    a, b = tmp_path / "a.xml", tmp_path / "b.xml"
    a.write_text(PREFS_OLD, encoding="utf-8")
    b.write_text(PREFS_NEW, encoding="utf-8")
    t0 = _minutes_ago(3)
    _add_version(PREFS, t0, {"prefs.xml": a})
    _add_version(PREFS, t0 + timedelta(minutes=1), {"prefs.xml": b}, diff="x")
    text = _sections_text(fins.content_sections(PREFS), 70)
    assert "consent_state" in text
    assert "granted" in text
    assert "boolean" in text
    pairs = write_pairs(tmp_path / "pairs")
    state = fins.InspectState()
    js = _sections_text(fins.content_sections_for_file(pairs["json"][1], state, ""))
    assert "Pixel 7" in js
    assert "flags" in js
    blob = _sections_text(
        fins.content_sections_for_file(pairs["binary"][1], state, ""), 80
    )
    assert "First 512 bytes" in blob
    assert "000000" in blob
    assert "binary data" in blob


def test_review_diff_uses_the_runs_copies_or_parses_the_lines(tmp_path):
    run_dir = tmp_path / "results" / "runs" / "r1"
    for slot, version in (("first_pull", 1), ("second_pull", 2)):
        make_places(run_dir / "raw" / slot / PLACES.lstrip("/"), version)
    (run_dir / "run.json").write_text("{}", encoding="utf-8")
    body = fins.review_diff_body(str(run_dir), PLACES, None)
    assert "visit_date" in _render(body)  # column names from the copies
    content = fins.review_content_sections(str(run_dir), PLACES, "changed")
    assert "moz_places" in _sections_text(content)
    lines = file_diff.xml_diff(
        *map(str, write_pairs(tmp_path / "p")["xml"])
    ).splitlines()
    parsed = fins.review_diff_body(None, PREFS, lines)
    assert "consent_state" in _render(parsed)
    assert fins.review_diff_body(None, PREFS, ["[red]- a[/red]"]) is None


# ---------------------------------------------------------------------------
# in the app: keys, clicks, zoom
# ---------------------------------------------------------------------------


async def test_versions_and_content_tabs_in_the_app(tmp_path):
    from sandroid.tui.app import SandroidTUI
    from sandroid.tui.modals.db_browser_modal import DbBrowserModal
    from sandroid.tui.widgets.file_inspect import InspectZoomModal

    _places_versions(tmp_path)
    get_forensic_service().add_spotlight_file(PLACES)
    app = SandroidTUI()
    async with app.run_test(size=(160, 45)) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("3")
        await settle(pilot)
        panel = ms.lens_widget("files")
        panel.refresh_rows()
        panel.table.focus()
        await settle(pilot)
        assert panel.current_row().key == PLACES
        await pilot.press("enter")
        await until(pilot, lambda: ms.inspector_is_open)
        inspector = ms.query_one("#inspector")
        assert [t for t, _s in ms.inspector_content.tabs] == [
            "Summary",
            "Versions",
            "Content",
            "Changes",
            "Events",
        ]
        # No "found by a re-stat" note on database rows any more: the write
        # probes name writes through files opened before the monitor.
        assert "re-stat" not in _sections_text(ms.inspector_content.tabs[0][1])
        await pilot.press("right_square_bracket")
        assert inspector.tab_name == "Versions"
        assert "Diff  v3" in _sections_text(ms.inspector_content.tabs[1][1])

        await pilot.press("left_curly_bracket")  # older
        await settle(pilot)
        assert "Diff  v2" in _sections_text(ms.inspector_content.tabs[1][1])
        await pilot.press("asterisk")  # v2 is the base
        await settle(pilot)
        assert fins.state_for(PLACES).base is not None
        await pilot.click("#inspector-body", offset=(3, 0))  # newest line
        await settle(pilot)
        text = _sections_text(ms.inspector_content.tabs[1][1])
        assert "Diff  v3" in text
        assert "(base)" in text
        # A click focuses the Inspector (to scroll it); { } still work.
        await pilot.press("left_curly_bracket")
        await settle(pilot)
        assert "Diff  v2" in _sections_text(ms.inspector_content.tabs[1][1])
        await pilot.press("right_curly_bracket")
        await settle(pilot)

        await pilot.press("z")
        await until(pilot, lambda: isinstance(app.screen, InspectZoomModal))
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is ms)

        await pilot.press("right_square_bracket")
        assert inspector.tab_name == "Content"
        assert "moz_historyvisits · 9 of 9" in _sections_text(
            ms.inspector_content.tabs[2][1]
        )
        await pilot.press("right_curly_bracket")  # next table
        await settle(pilot)
        assert "moz_meta · 3 of 3" in _sections_text(ms.inspector_content.tabs[2][1])
        await pilot.click("#inspector-body", offset=(3, 4))  # moz_places line
        await settle(pilot)
        assert "moz_places · 8 of 8" in _sections_text(ms.inspector_content.tabs[2][1])
        # z on a database's Content: the database browser, on the same table.
        await pilot.press("z")
        await until(pilot, lambda: isinstance(app.screen, DbBrowserModal))
        await until(pilot, lambda: app.screen._table == "moz_places")
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is ms)

        # { } * do nothing (and are not offered) without the Inspector.
        await pilot.press("escape")
        await settle(pilot)
        assert not ms.inspector_is_open
        assert ms.check_action("inspector_key", ("asterisk",)) is False


# ---------------------------------------------------------------------------
# quick look (v / V) and the database browser (z)
# ---------------------------------------------------------------------------


def _fake_device(monkeypatch, tmp_path, files: dict):
    """No device: ``pull_file`` copies ``files[remote]()`` (a callable giving
    a local file, so a test can change what the "device" holds).
    """
    from sandroid.services.file_extraction_service import (
        ExtractionResult,
        FileExtractionService,
    )
    from sandroid.tui.widgets.watchlist_view import WatchlistView

    pulls: list[str] = []

    def pull(self, remote, local, compute_hash=False):
        pulls.append(remote)
        if remote not in files:
            return ExtractionResult(remote, local, False, error="No such file")
        Path(local).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(files[remote](), local)
        return ExtractionResult(source_path=remote, local_path=local, success=True)

    monkeypatch.setattr(FileExtractionService, "pull_file", pull)
    monkeypatch.setattr(WatchlistView, "_device_facts", staticmethod(lambda p: {}))
    monkeypatch.setattr(WatchlistView, "_device_clock", staticmethod(lambda: None))
    monkeypatch.setattr(WatchlistView, "_device_is_dir", staticmethod(lambda p: False))
    monkeypatch.setattr(WatchlistView, "missing_folder", lambda self, p: None)
    return pulls


def _activity_row(panel, path: str) -> None:
    from sandroid.tui.controllers.monitor_controller import build_monitor_item

    line = f'FSE_CONTENT_MODIFIED\t123\t"firefox"\t{path}'
    panel.activity.ingest(
        [build_monitor_item(line, (f"/data/data/{PKG}/",))], now=datetime.now()
    )
    panel.refresh_rows()


async def test_v_takes_one_fresh_copy_without_watching(tmp_path, monkeypatch):
    from sandroid.tui.app import SandroidTUI

    device = {"version": 1}
    pulls = _fake_device(
        monkeypatch,
        tmp_path,
        {
            PLACES: lambda: make_places(
                tmp_path / f"dev{device['version']}" / "places.sqlite",
                device["version"],
            )
        },
    )
    app = SandroidTUI()
    async with app.run_test(size=(160, 45)) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("3")
        await settle(pilot)
        panel = ms.lens_widget("files")
        _activity_row(panel, PLACES)
        panel.table.focus()
        await settle(pilot)
        assert panel.current_row().key == PLACES
        wl = panel.watchlist

        await pilot.press("v")
        await until(pilot, lambda: not wl.is_looking(PLACES))
        await settle(pilot)
        assert ms.inspector_is_open
        assert ms.query_one("#inspector").tab_name == "Content"
        text = _sections_text(ms.inspector_content.tabs[2][1], width=90)
        assert "moz_historyvisits · 5 of 5" in text
        assert "Quick look: one copy" in text
        # Not watched, no version: the copy lives beside the versions.
        assert not wl.is_watched(PLACES)
        assert store.version_dirs(PLACES) == []
        record = store.quicklook_record(PLACES)
        assert record["trigger"] == "quicklook"
        assert record["device_path"] == PLACES
        first = store.quicklook_file(PLACES)
        assert first is not None
        assert first.is_relative_to(store.quicklook_root())

        # The next v replaces the copy with what the device holds now.
        device["version"] = 3
        await pilot.press("v")
        await until(pilot, lambda: not wl.is_looking(PLACES))
        await settle(pilot)
        text = _sections_text(ms.inspector_content.tabs[2][1], width=90)
        assert "moz_historyvisits · 9 of 9" in text
        assert store.version_dirs(PLACES) == []
        assert pulls.count(PLACES) == 2


async def test_v_on_a_watched_file_shows_its_newest_version(tmp_path, monkeypatch):
    from sandroid.tui.app import SandroidTUI

    dirs = _places_versions(tmp_path)
    get_forensic_service().add_spotlight_file(PLACES)
    pulls = _fake_device(monkeypatch, tmp_path, {})
    fins.state_for(PLACES).selected = dirs[0].name  # v1 picked earlier
    app = SandroidTUI()
    async with app.run_test(size=(160, 45)) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("3")
        await settle(pilot)
        panel = ms.lens_widget("files")
        panel.refresh_rows()
        panel.table.focus()
        await settle(pilot)
        await pilot.press("v")
        await until(pilot, lambda: ms.inspector_is_open)
        await settle(pilot)
        assert ms.query_one("#inspector").tab_name == "Content"
        assert fins.state_for(PLACES).selected is None  # the newest
        assert "v3" in _sections_text(ms.inspector_content.tabs[2][1], width=90)
        assert pulls == []  # nothing pulled: the watch keeps it current
        assert store.quicklook_file(PLACES) is None


async def test_v_on_a_watched_file_never_pulled_pulls_its_first_version(
    tmp_path, monkeypatch
):
    from sandroid.tui.app import SandroidTUI

    db = make_places(tmp_path / "device" / "places.sqlite", 2)
    pulls = _fake_device(monkeypatch, tmp_path, {PLACES: lambda: db})
    get_forensic_service().add_spotlight_file(PLACES)  # watched, no version
    app = SandroidTUI()
    async with app.run_test(size=(160, 45)) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("3")
        await settle(pilot)
        panel = ms.lens_widget("files")
        panel.refresh_rows()
        panel.table.focus()
        await settle(pilot)
        assert panel.current_row().key == PLACES
        await pilot.press("v")
        await until(pilot, lambda: len(store.version_dirs(PLACES)) == 1)
        await until(pilot, lambda: not panel.watchlist.is_pulling(PLACES))
        await settle(pilot)
        assert ms.query_one("#inspector").tab_name == "Content"
        text = _sections_text(ms.inspector_content.tabs[2][1], width=90)
        assert "moz_historyvisits · 8 of 8" in text
        assert store.quicklook_file(PLACES) is None  # a version, not a look
        assert pulls.count(PLACES) == 1
        await pilot.press("v")  # now it has a version: nothing pulled
        await settle(pilot)
        assert pulls.count(PLACES) == 1
        assert len(store.version_dirs(PLACES)) == 1


async def test_shift_v_looks_at_a_typed_path(tmp_path, monkeypatch):
    from sandroid.tui.app import SandroidTUI
    from sandroid.tui.modals.db_browser_modal import DbBrowserModal

    prefs = tmp_path / "device" / "prefs.xml"
    prefs.parent.mkdir(parents=True)
    prefs.write_text(PREFS_NEW, encoding="utf-8")
    db = make_places(tmp_path / "device" / "places.sqlite", 2)
    _fake_device(monkeypatch, tmp_path, {PREFS: lambda: prefs, PLACES: lambda: db})
    app = SandroidTUI()
    async with app.run_test(size=(160, 45)) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("3")
        await settle(pilot)
        panel = ms.lens_widget("files")
        panel.table.focus()
        await settle(pilot)
        await pilot.press("V")
        await settle(pilot)
        field = panel.query_one("#files-input")
        assert field.mode == "look"
        for refused in (
            f"/data/data/{PKG}/shared_prefs/*",  # a pattern
            f"/data/data/{PKG}/../files/x.db",  # a .. part
        ):
            field.value = refused
            await pilot.press("enter")
            await settle(pilot)
            assert field.has_class("-shown"), refused
        field.value = PREFS
        await pilot.press("enter")
        await until(pilot, lambda: store.quicklook_file(PREFS) is not None)
        await until(pilot, lambda: not panel.watchlist.is_looking(PREFS))
        await settle(pilot)
        assert not field.has_class("-shown")
        assert ms.inspector_is_open
        assert ms.inspector_content.key == ("files", "live", PREFS)
        text = _sections_text(ms.inspector_content.tabs[2][1], width=90)
        assert "advertising_id" in text
        assert not panel.watchlist.is_watched(PREFS)

        # A database that is not in the list: z still browses it.
        await pilot.press("V")
        await settle(pilot)
        field.value = PLACES
        await pilot.press("enter")
        await until(pilot, lambda: store.quicklook_file(PLACES) is not None)
        await until(pilot, lambda: not panel.watchlist.is_looking(PLACES))
        await settle(pilot)
        assert ms.inspector_content.key == ("files", "live", PLACES)
        await pilot.press("z")
        await until(pilot, lambda: isinstance(app.screen, DbBrowserModal))
        await until(pilot, lambda: app.screen._table is not None)
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is ms)


async def test_the_database_browser(tmp_path, monkeypatch):
    from textual.widgets import DataTable, Input

    from sandroid.tui.app import SandroidTUI
    from sandroid.tui.modals.db_browser_modal import DbBrowserModal
    from sandroid.tui.widgets.file_inspect import InspectZoomModal

    _places_versions(tmp_path)
    get_forensic_service().add_spotlight_file(PLACES)
    app = SandroidTUI()
    async with app.run_test(size=(160, 45)) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("3")
        await settle(pilot)
        panel = ms.lens_widget("files")
        panel.refresh_rows()
        panel.table.focus()
        await settle(pilot)
        await pilot.press("v")  # watched: the Content tab on the newest version
        await until(pilot, lambda: ms.inspector_is_open)
        await pilot.press("z")
        await until(pilot, lambda: isinstance(app.screen, DbBrowserModal))
        browser = app.screen
        await until(pilot, lambda: browser._table == "moz_historyvisits")
        grid = browser.query_one("#dbb-grid", DataTable)
        assert grid.row_count == 9
        assert browser._columns[:3] == ["id", "from_visit", "place_id"]

        await pilot.press("right_curly_bracket")  # next table
        await settle(pilot)
        assert browser._table == "moz_meta"
        await pilot.press("s")  # schema
        await settle(pilot)
        assert browser.has_class("-schema")
        assert "WITHOUT ROWID" in _render(
            browser.query_one("#dbb-schema-body").content, 120
        )
        await pilot.press("escape")  # closes the schema, not the browser
        await settle(pilot)
        assert not browser.has_class("-schema")
        assert app.screen is browser

        # / searches every table; n steps through the matches.
        await pilot.press("slash")
        await settle(pilot)
        field = browser.query_one("#dbb-input", Input)
        assert field.has_class("-shown")
        await pilot.press("question_mark")  # typed, never the Help
        await settle(pilot)
        assert app.screen is browser
        assert field.value.endswith("?")
        field.value = "DuckDuckGo"
        await pilot.press("enter")
        await until(pilot, lambda: browser._searching is None and browser._hits)
        await settle(pilot)
        # Case blind: the host "duckduckgo.com" of moz_origins counts too.
        assert {h.table for h in browser._hits} == {"moz_origins", "moz_places"}
        # The first match at or after the shown table (moz_meta).
        assert browser._table == "moz_origins"
        first = browser._hit_index
        await pilot.press("n")
        await settle(pilot)
        assert browser._hit_index == (first + 1) % len(browser._hits)

        # Enter: the whole cell.
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, InspectZoomModal))
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is browser)

        # : runs one read-only query; Esc goes back to the table.
        await pilot.press("colon")
        await settle(pilot)
        field.value = "SELECT count(*) FROM moz_places"
        await pilot.press("enter")
        await until(pilot, lambda: browser._view == "query")
        assert browser._rows == [(8,)]
        await pilot.press("colon")
        await settle(pilot)
        field.value = "DELETE FROM moz_places"
        await pilot.press("enter")
        await until(pilot, lambda: browser._query.error)
        assert "Only reading queries" in browser._query.error
        await pilot.press("escape")
        await settle(pilot)
        assert browser._view == "table"

        await pilot.press("escape")
        await until(pilot, lambda: app.screen is ms)
        # The Content tab follows the table the browser ended on.
        assert fins.state_for(PLACES).table == browser._table
        assert browser._browser is None  # the private copy is gone


async def test_zoom_search_marks_and_steps_through_matches():
    from textual.app import App

    from sandroid.tui.widgets.file_inspect import InspectZoomModal

    body = Text(
        "\n".join(f"line {i}" + (" token" if i % 7 == 0 else "") for i in range(1, 80))
    )

    class Host(App):
        def on_mount(self) -> None:
            self.push_screen(InspectZoomModal("demo", body))

    app = Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await until(pilot, lambda: isinstance(app.screen, InspectZoomModal))
        zoom = app.screen
        await pilot.press("slash")
        await settle(pilot)
        field = zoom.query_one("#izoom-input")
        field.value = "TOKEN"
        await pilot.press("enter")
        await until(pilot, lambda: zoom._match_lines)
        assert zoom._match_lines == [i - 1 for i in range(7, 80, 7)]
        assert zoom._match_at == 0
        assert "line 1 of 11" in str(zoom.query_one("#izoom-title").content)
        await pilot.press("n")
        await pilot.press("N")
        await pilot.press("N")
        await settle(pilot)
        assert zoom._match_at == 10
        await pilot.press("slash")
        await settle(pilot)
        await pilot.press("escape")  # closes the field, not the view
        await settle(pilot)
        assert app.screen is zoom
        await pilot.press("escape")
        await settle(pilot)
        assert not isinstance(app.screen, InspectZoomModal)


# ---------------------------------------------------------------------------
# keys: no key means two things on the Files lens
# ---------------------------------------------------------------------------


def _binding_map(cls) -> dict[str, set[str]]:
    from textual.binding import Binding

    out: dict[str, set[str]] = {}
    for entry in cls.__dict__.get("BINDINGS", []):
        key, action = (
            (entry.key, entry.action) if isinstance(entry, Binding) else entry[:2]
        )
        for k in key.split(","):
            out.setdefault(k.strip(), set()).add(action)
    return out


#: Inspector-content keys the MainScreen binds (``inspector_key``).
INSPECTOR_KEYS = {"left_curly_bracket", "right_curly_bracket", "asterisk"}


def test_files_lens_and_inspector_keys_never_clash():
    """The Files lens's own keys (marks ``B`` ``A`` ``<`` ``>``, ``w`` ``u``
    ...) and the keys of the open Inspector (tabs, versions, tables, base)
    are disjoint, so no key changes meaning with the focus or the Inspector.
    The Inspector-content keys are free in every lens and app-wide too.
    """
    from sandroid.tui.app import SandroidTUI
    from sandroid.tui.screens.help_screen import _panel_bindings
    from sandroid.tui.screens.main_screen import MainScreen, _LensHost
    from sandroid.tui.widgets.diffs_view import DiffsView
    from sandroid.tui.widgets.files_panel import FilesPanel
    from sandroid.tui.widgets.lens_shell import Inspector
    from sandroid.tui.widgets.network_panel import NetworkPanel
    from sandroid.tui.widgets.spotlight_panel import SpotlightPanel

    files = _binding_map(FilesPanel)
    screen = _binding_map(MainScreen)
    for key in ("A", "less_than_sign", "greater_than_sign"):
        assert key in files  # the since-mark keys stay on the lens
    assert "B" not in files  # B is the global point-label key now
    inspector_side = {**_binding_map(Inspector)}
    for key, actions in [*screen.items(), *_binding_map(_LensHost).items()]:
        inspector_side.setdefault(key, set()).update(actions)
    clashes = {
        key: (files[key], inspector_side[key])
        for key in files.keys() & inspector_side.keys()
    }
    assert clashes == {}

    bound = {k for k, acts in screen.items() if any("inspector_key" in a for a in acts)}
    assert bound == INSPECTOR_KEYS
    for cls in (SandroidTUI, FilesPanel, NetworkPanel, DiffsView, SpotlightPanel):
        assert not INSPECTOR_KEYS & _binding_map(cls).keys(), cls.__name__
    rows = _panel_bindings("sandroid.tui.screens.main_screen", "MainScreen")
    shown = {desc: key for key, desc in rows}
    assert shown["Inspector: older version / previous table"] == "{"
    assert shown["Inspector: newer version / next table"] == "}"
    assert shown["Inspector: diff against this version (base)"] == "*"


def test_versions_tab_shows_the_acquisition_record(tmp_path):
    dirs = _places_versions(tmp_path)
    text = _sections_text(fins.versions_sections(PLACES), 70)
    assert "pulled" in text
    assert "auto" in text
    assert "device sha256 matches local · changed" in text
    # A copy that does not match the on-device sha256 is flagged.
    record = store.version_record(dirs[-1])
    record["sha256_match"] = False
    record["device"]["sha256"] = "f" * 64
    (dirs[-1] / "acquisition.json").write_text(json.dumps(record), encoding="utf-8")
    fins.clear_caches()
    text = _sections_text(fins.versions_sections(PLACES), 70)
    assert "device sha256 differs from local" in text
    assert "sha256 mismatch" in _render(fins.versions_sections(PLACES)[0][1], 70)
    # Without a record (older pulls) the line still shows time and size.
    (dirs[-1] / "acquisition.json").unlink()
    fins.clear_caches()
    assert "pulled" in _sections_text(fins.versions_sections(PLACES), 70)


def test_listing_versions_of_an_unpulled_file_creates_no_folder(tmp_path):
    root = store.files_root()
    assert fins.load_versions(PLACES) == []
    assert fins.versions_sections(PLACES)
    assert fins.content_sections(PLACES)
    assert not root.exists() or not any(root.rglob("*"))


# ---------------------------------------------------------------------------
# diff.json, "checked, no change" lines and the file-set hash line
# ---------------------------------------------------------------------------


def _keep(path: str, src: Path, when: datetime, record: dict | None = None) -> Path:
    """One version kept the way the Files lens keeps it (``keep_version``:
    acquisition.json + diff.json + diff.txt).
    """
    staging = store.reset_current(path)
    for suffix in ("", "-wal"):
        if Path(f"{src}{suffix}").exists():
            shutil.copyfile(f"{src}{suffix}", staging / f"{src.name}{suffix}")
    return store.keep_version(path, record, when).dir


def test_versions_tab_reads_diff_json_not_the_copies(tmp_path):
    t0 = _minutes_ago(5)
    _keep(PLACES, make_places(tmp_path / "a" / "places.sqlite", 1), t0)
    v2 = _keep(
        PLACES,
        make_places(tmp_path / "b" / "places.sqlite", 2),
        t0 + timedelta(minutes=1),
    )
    doc = store.version_diff_doc(v2)
    assert doc["kind"] == "sqlite"
    # Prove the Inspector draws diff.json: rename a table there only, and
    # drop the copies (a diff is still shown, from the record).
    doc["tables"][0]["name"] = "renamed_in_diff_json"
    doc["summary"] = "renamed_in_diff_json +1"
    (v2 / "diff.json").write_text(json.dumps(doc), encoding="utf-8")
    for version in store.version_dirs(PLACES):
        (version / "places.sqlite").unlink()
    fins.clear_caches()
    text = _sections_text(fins.versions_sections(PLACES), 90)
    assert "renamed_in_diff_json" in text
    assert "Column names: the stored text diff has none" not in text
    assert "visit_date" in text or "frecency" in text or "id" in text


def test_checks_collapse_into_one_line_between_versions(tmp_path):
    t0 = _minutes_ago(5)
    _keep(PLACES, make_places(tmp_path / "a" / "places.sqlite", 1), t0)
    _keep(
        PLACES,
        make_places(tmp_path / "b" / "places.sqlite", 2),
        t0 + timedelta(minutes=2),
    )
    for minute, trigger in ((1, "auto"), (1, "auto")):
        store.append_check(
            PLACES,
            {
                "at": store.iso_tz(t0 + timedelta(minutes=minute, seconds=7)),
                "trigger": trigger,
                "event_at": None,
                "device_sha256": {"places.sqlite": "a" * 64},
                "same_as": "v001",
                "note": "no change",
            },
        )
    store.append_check(
        PLACES,
        {
            "at": store.iso_tz(t0 + timedelta(minutes=3)),
            "trigger": "manual",
            "same_as": "v002",
            "note": "no change",
        },
    )
    fins.clear_caches()
    listing = _render(fins.versions_sections(PLACES)[0][1], 90).splitlines()
    assert len(listing) == 4
    assert listing[0].lstrip().startswith("·")
    assert "manual" in listing[0]
    assert "checked, no change" in listing[0]
    assert "×" not in listing[0]
    assert "v2" in listing[1]
    stamp = (t0 + timedelta(minutes=1, seconds=7)).strftime("%H:%M:%S")
    assert stamp in listing[2]
    assert "auto" in listing[2]
    assert "checked, no change (2×)" in listing[2]
    assert "v1" in listing[3]
    # A click on a check line selects the version it found unchanged.
    assert fins.select_version_row(PLACES, 2) is True
    assert fins.state_for(PLACES).selected == store.version_dirs(PLACES)[0].name
    assert fins.select_version_row(PLACES, 1) is True
    assert fins.state_for(PLACES).selected is None  # v2 = newest
    assert fins.select_version_row(PLACES, 4) is False


def test_the_hash_line_covers_the_wal(tmp_path):
    t0 = _minutes_ago(5)
    src = make_places(tmp_path / "a" / "places.sqlite", 3, wal=True)
    main_sha = hashlib.sha256(src.read_bytes()).hexdigest()
    wal = Path(f"{src}-wal")
    wal_sha = hashlib.sha256(wal.read_bytes()).hexdigest()
    mtime = int(t0.timestamp())
    record = {
        "schema_version": 2,
        "device_path": PLACES,
        "device": {"mtime": mtime - 60, "size": src.stat().st_size, "sha256": main_sha},
        "local": {
            "file": "places.sqlite",
            "size": src.stat().st_size,
            "sha256": main_sha,
        },
        "companions": [
            {
                "device_path": f"{PLACES}-wal",
                "device": {
                    "mtime": mtime,
                    "size": wal.stat().st_size,
                    "sha256": wal_sha,
                },
                "local": {
                    "file": "places.sqlite-wal",
                    "size": wal.stat().st_size,
                    "sha256": wal_sha,
                },
                "sha256_match": True,
            }
        ],
        "set": {
            "local_sha256": store.set_sha256(
                {"places.sqlite": main_sha, "places.sqlite-wal": wal_sha}
            ),
            "missing_locally": [],
        },
        "sha256_match": True,
        "pulled_at": store.iso_tz(t0),
        "trigger": "auto",
    }
    version = _keep(PLACES, src, t0, record)
    text = _sections_text(fins.versions_sections(PLACES), 100)
    set_sha = record["set"]["local_sha256"]
    assert f"sha256 (db+wal) {set_sha[:10]}" in text
    assert main_sha[:10] not in text  # not the main file's hash alone
    assert "device sha256 matches local (both)" in text
    assert f"changed {t0:%H:%M:%S} (wal)" in text
    assert " wal" in text.split("pulled", 1)[1].splitlines()[0]  # "… + 2.0 KB wal"
    # A WAL that differs from the device is named.
    stored = store.version_record(version)
    stored["companions"][0]["device"]["sha256"] = "0" * 64
    stored["sha256_match"] = False
    (version / "acquisition.json").write_text(json.dumps(stored), encoding="utf-8")
    fins.clear_caches()
    text = _sections_text(fins.versions_sections(PLACES), 100)
    assert "device sha256 differs from local (wal)" in text


# ---------------------------------------------------------------------------
# identity profile values (privacy scan)
# ---------------------------------------------------------------------------

AD_ID = "38400000-8cf0-11bd-b23e-10b96e40000d"


def _prefs_with_ad_id(tmp_path, monkeypatch):
    import privacy_fakes
    from privacy_fakes import file_hit

    a, b = tmp_path / "a.xml", tmp_path / "b.xml"
    a.write_text(PREFS_OLD, encoding="utf-8")
    b.write_text(PREFS_NEW, encoding="utf-8")
    t0 = _minutes_ago(3)
    _add_version(PREFS, t0, {"prefs.xml": a})
    newest = _add_version(PREFS, t0 + timedelta(minutes=1), {"prefs.xml": b}, diff="x")
    hit = file_hit(
        PREFS,
        "Advertising ID",
        "Ad ID",
        version=newest.name,
        snippet=('<string name="advertising_id">', AD_ID, "</string>"),
    )
    return privacy_fakes.install(monkeypatch, [hit])


def _marked_texts(renderable, width: int = 70) -> list[str]:
    """Text drawn on a background colour (the highlighted matches)."""
    console = Console(file=StringIO(), width=width)
    lines = console.render_lines(renderable, console.options, pad=False)
    out = []
    for line in lines:
        out += [s.text for s in line if s.style is not None and s.style.bgcolor]
    return out


def test_versions_and_content_highlight_profile_values(tmp_path, monkeypatch):
    import privacy_fakes

    _prefs_with_ad_id(tmp_path, monkeypatch)
    sections = fins.versions_sections(PREFS)
    heading, body = sections[-1]
    assert heading == "Profile values in v2: 1 value"
    text = _sections_text([(heading, body)], 80)
    assert "Advertising ID" in text
    assert "file, as is" in text
    assert "stored on the device, high confidence" in text
    assert not set(privacy_fakes.GLYPHS) & set(text)
    # The diff above draws the found text on a background colour.
    diff = sections[-2][1]
    assert isinstance(diff, fins.MatchHighlight)
    assert AD_ID[:8] in "".join(_marked_texts(diff))
    content = fins.content_sections(PREFS)
    assert any(isinstance(b, fins.MatchHighlight) for _h, b in content)
    note = _sections_text(content[-1:], 100)
    assert "profile values found in this version (Advertising ID)" in note
    marked = "".join(
        t for _h, b in content if isinstance(b, fins.MatchHighlight)
        for t in _marked_texts(b, 100)
    )  # fmt: skip
    assert AD_ID[:8] in marked
    # The older version holds no profile value: nothing extra.
    assert fins.step_version(PREFS, -1)
    assert "Profile values" not in _sections_text(fins.versions_sections(PREFS), 80)


async def test_files_lens_tags_and_tints_files_with_profile_values(
    tmp_path, monkeypatch
):
    from rich.style import Style

    from sandroid.tui.app import SandroidTUI
    from sandroid.tui.themes import lens_palette

    _prefs_with_ad_id(tmp_path, monkeypatch)
    get_forensic_service().add_spotlight_file(PREFS)
    app = SandroidTUI()
    async with app.run_test(size=(160, 45)) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("3")
        await settle(pilot)
        panel = ms.lens_widget("files")
        panel.refresh_rows()
        table = panel.table

        def tint(key):
            return table._get_row_style(table.get_row_index(key), Style()).bgcolor

        await until(pilot, lambda: PREFS in table.rows and tint(PREFS) is not None)
        assert "ident" in [str(c.value) for c in table.columns]
        assert str(table.get_cell(PREFS, "ident")) == "Ad ID"
        assert table.get_cell(PREFS, "ident").spans[0].style == lens_palette().accent


async def test_auto_pulled_unstarred_files_show_their_versions(tmp_path, monkeypatch):
    """The identity profile's auto-watch pulls app files that are not
    starred: their Inspector shows the pulled versions and the profile
    values, and J from the Identity lens lands on them.
    """
    from sandroid.tui.app import SandroidTUI

    fake = _prefs_with_ad_id(tmp_path, monkeypatch)
    newest = fake.hits()[0].source["version"]
    app = SandroidTUI()
    async with app.run_test(size=(160, 45)) as pilot:
        ms = await boot(app, pilot)
        panel = ms.lens_widget("files")
        # No versions known: the lens does not know the file.
        assert not panel.reveal(PREFS, version=newest)
        fake.version_paths.add(PREFS)
        ms.switch_lens("files")
        await settle(pilot)
        alias = PREFS.replace("/data/data/", "/data/user/0/")
        assert panel.reveal(alias, version=newest)
        await until(pilot, lambda: ms.inspector_is_open)
        assert ms.inspector_content.subtitle == PREFS  # the canonical path
        tabs = dict(ms.inspector_content.tabs)
        versions = _sections_text(tabs["Versions"], 80)
        assert "Watch (" not in versions
        assert "Diff  v2" in versions
        assert "Profile values in v2: 1 value" in versions
        assert "Watch (" not in _sections_text(tabs["Content"], 80)


def test_privacy_needles_skip_binary_matches(monkeypatch):
    """A match of bytes that are not text (a binary UUID) is drawn as dim
    dots in the lenses; the file view does not search for it.
    """
    from types import SimpleNamespace

    from sandroid.core.privacy_markers import NONPRINT

    hits = [
        SimpleNamespace(snippet=("a", "jane.canary@example.org", "b")),
        SimpleNamespace(snippet=("a", NONPRINT * 16, "b")),
        SimpleNamespace(snippet=("a", "ab", "b")),
    ]
    monkeypatch.setattr(fins, "privacy_hits", lambda path, version=None: hits)
    assert fins._privacy_needles("/data/data/x/f.db", "v1") == [
        "jane.canary@example.org"
    ]


# ---------------------------------------------------------------------------
# live copies vs a recording's copies (Versions split by scope)
# ---------------------------------------------------------------------------

TXT = f"/data/data/{PKG}/files/state.txt"
REC = "rec-20261123-103800-abcd"


def _txt(tmp_path: Path, name: str, text: str) -> Path:
    src = tmp_path / name / "state.txt"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_text(text)
    return src


def _tag(role: str, run: int) -> dict:
    return {"rewind": {"role": role, "rec_id": REC, "run": run}}


def _recording_versions(tmp_path) -> list[Path]:
    """v1 live, v2 After, v3 Before, v4 After (replay) of REC."""
    t0 = _minutes_ago(10)
    return [
        _keep(TXT, _txt(tmp_path, "a", "one\n"), t0),
        _keep(TXT, _txt(tmp_path, "b", "two\n"), t0 + timedelta(minutes=1),
              _tag("after", 1)),
        _keep(TXT, _txt(tmp_path, "c", "one\n"), t0 + timedelta(minutes=2),
              _tag("before", 2)),
        _keep(TXT, _txt(tmp_path, "d", "two\n"), t0 + timedelta(minutes=3),
              _tag("after_replay", 2)),
    ]  # fmt: skip


def test_live_versions_leave_a_recordings_copies_out(tmp_path):
    dirs = _recording_versions(tmp_path)
    t0 = _minutes_ago(5)
    # A recording's check is listed in its run only; a live pull that found
    # the device unchanged since After (replay) keeps that copy in the list.
    store.append_check(
        TXT,
        {"at": store.iso_tz(t0), "trigger": "rewind-after_replay",
         "same_as": "v002", "note": "no change",
         "rewind": {**_tag("after_replay", 3)["rewind"], "version": dirs[1].name}},
    )  # fmt: skip
    store.append_check(
        TXT,
        {"at": store.iso_tz(t0 + timedelta(minutes=1)), "trigger": "manual",
         "same_as": "v004", "note": "no change"},
    )  # fmt: skip
    fins.clear_caches()
    live = fins.live_versions(TXT)
    assert [v.number for v in live] == [1, 4]  # the global numbers stay
    assert fins.recordings_of(TXT) == [REC]
    sections = fins.versions_sections(TXT)
    assert sections[0][1].plain.startswith("In 1 recording: 10:38")
    listing = _render(sections[1][1], 100).splitlines()
    assert len(listing) == 3
    assert "manual" in listing[0]
    assert "checked, no change" in listing[0]
    assert listing[1].lstrip().startswith("v4")
    assert "same as After (replay) (recording 10:38)" in listing[1]
    assert listing[2].lstrip().startswith("v1")
    # v4 against v1 (not neighbours): never v4's own diff.json (against v3).
    assert "Diff  v4" in _sections_text(sections, 100)
    assert "← v1" in _sections_text(sections, 100)
    # Keys and clicks act on the live list.
    assert fins.select_version_row(TXT, 2)
    assert fins.state_for(TXT).selected == dirs[0].name
    assert not fins.step_version(TXT, -1)
    assert fins.step_version(TXT, 1)
    assert fins.content_file(TXT) == live[-1].file


def test_a_file_without_live_copies_names_its_recordings(tmp_path):
    t0 = _minutes_ago(5)
    _keep(TXT, _txt(tmp_path, "a", "one\n"), t0, _tag("after", 1))
    fins.clear_caches()
    assert fins.live_versions(TXT) == []
    text = _sections_text(fins.versions_sections(TXT), 90)
    assert text.startswith("In 1 recording: 10:38")
    assert "No live copy yet" in text


def _recording(versions: list[Path]) -> rewind_mod.Recording:
    rec = rewind_mod.Recording(rec_id=REC, name="Login", pkg=PKG, serial="s")
    rec.runs = [
        {"n": 2, "kind": "rewind-replay", "result": "replayed",
         "changed_paths": [TXT], "verdicts": {TXT: rewind_mod.SAME}},
        {"n": 3, "kind": "rewind", "result": "rewound"},
        {"n": 4, "kind": "rewind-replay", "result": "diverged",
         "diverged_at_step": 2, "verdicts": {TXT: rewind_mod.DIFFERENT}},
    ]  # fmt: skip
    rec.set_role(TXT, "after", versions[1].name)
    rec.set_role(TXT, "before", versions[2].name)
    rec.set_role(TXT, "after_replay", versions[3].name, 2)
    rec.set_role(TXT, "after_replay", versions[0].name, 4)
    return rec


def test_run_scope_lists_before_after_and_each_replay(tmp_path):
    dirs = _recording_versions(tmp_path)
    fins.clear_caches()
    rec = _recording(dirs)
    copies = fins.recording_copies(rec, TXT)
    assert [c.label for c in copies] == [
        "Before",
        "After (yours)",
        "After (replay 1)",
        "After (replay 2)",
    ]
    assert copies[0].version.number == 3  # ordered by device state, not pulls
    sections = fins.run_versions_sections("scope", TXT, rec)
    listing = _render(sections[0][1], 110).splitlines()
    assert listing[0].startswith("Before")
    assert "start point" in listing[0]
    assert "same change in the replay" in listing[2]
    assert "replay changed it differently" in listing[3]
    assert "diverged at step 2, left out" in listing[3]
    assert "no change" in listing[3]  # v1 holds what Before holds
    text = _sections_text(sections, 110)
    # After (yours) is picked first.
    assert "After (yours) compared with Before" in text
    assert fins.step_run_version("scope", TXT, rec, 1)
    text = _sections_text(fins.run_versions_sections("scope", TXT, rec), 110)
    assert "After (replay 1) compared with Before" in text
    assert fins.select_run_version_row("scope", TXT, rec, 0)
    text = _sections_text(fins.run_versions_sections("scope", TXT, rec), 110)
    assert "Before · the start point" in text
    assert not fins.select_run_version_row("scope", TXT, rec, 9)
    assert fins.zoom_run_versions("scope", TXT, rec)[0] == "Before · the start point"
    # The live list's state is its own.
    assert fins.state_for(TXT).selected is None


def test_run_scope_selects_copies_by_index_not_label(monkeypatch):
    """Old recordings: replays of unknown number share one label; each
    can still be selected (keys and clicks).
    """
    copies = [
        fins.RunCopy("Before", "before", None),
        fins.RunCopy("After (yours)", "after", None),
        fins.RunCopy("After (replay)", "after_replay", None),
        fins.RunCopy("After (replay)", "after_replay", None),
    ]
    monkeypatch.setattr(fins, "recording_copies", lambda rec, path: copies)
    fins.clear_caches()
    state = fins.state_for(f"s|{TXT}")
    assert fins._run_selected(copies, state) == 1
    assert fins.step_run_version("s", TXT, object(), 1)
    assert fins.step_run_version("s", TXT, object(), 1)
    assert fins._run_selected(copies, state) == 3
    assert not fins.step_run_version("s", TXT, object(), 1)
    assert fins.select_run_version_row("s", TXT, object(), 2)
    assert fins._run_selected(copies, state) == 2


def test_first_live_copy_after_hidden_recording_copies(tmp_path):
    """v1 is a recording's copy (hidden in LIVE): v2's stored diff is
    against it, so v2's line names it the first live copy instead.
    """
    t0 = _minutes_ago(10)
    _keep(TXT, _txt(tmp_path, "a", "one\n"), t0, _tag("after", 1))
    _keep(TXT, _txt(tmp_path, "b", "two\nthree\n"), t0 + timedelta(minutes=1))
    fins.clear_caches()
    live = fins.live_versions(TXT)
    assert [v.number for v in live] == [2]
    assert fins.version_summary(live[0], None) == "first live copy"
    listing = _render(fins.versions_sections(TXT)[1][1], 100)
    assert "first live copy" in listing


def test_version_summaries_of_larger_copies_are_computed_off_the_ui_thread(
    tmp_path, monkeypatch
):
    """With a notify, a non-adjacent pair's diff runs on a thread: the line
    says so meanwhile (never cached) and the notify redraws it.
    """
    import threading

    t0 = _minutes_ago(10)
    body_a = "".join(f"line {i}\n" for i in range(9000))
    body_b = body_a + "extra\n"
    _keep(TXT, _txt(tmp_path, "a", body_a), t0)
    _keep(TXT, _txt(tmp_path, "b", "x\n"), t0 + timedelta(minutes=1))
    _keep(TXT, _txt(tmp_path, "c", body_b), t0 + timedelta(minutes=2))
    fins.clear_caches()
    v1, _v2, v3 = fins.load_versions(TXT)
    assert fins._size_of(v1.file, v3.file) > fins.SUMMARY_INLINE_BYTES
    threads: list[str] = []
    real = fi.structured_diff

    def spy(old, new):
        threads.append(threading.current_thread().name)
        return real(old, new)

    monkeypatch.setattr(fi, "structured_diff", spy)
    done = threading.Event()
    assert fins.version_summary(v3, v1, done.set) == fins.SUMMARY_PENDING
    assert done.wait(10)
    assert threads == ["file-inspect"]
    summary = fins.version_summary(v3, v1, done.set)
    assert summary != fins.SUMMARY_PENDING
    assert "1" in summary
    # Without a notify (tests, zoom), the old inline behaviour.
    fins.clear_caches()
    assert fins.version_summary(v3, v1) == summary


def test_run_scope_says_new_deleted_and_not_copied(tmp_path):
    dirs = _recording_versions(tmp_path)
    fins.clear_caches()
    rec = rewind_mod.Recording(rec_id=REC, name="R", pkg=PKG, serial="s")
    rec.set_role(TXT, "before", rewind_mod.ABSENT)
    rec.set_role(TXT, "after", dirs[1].name)
    rec.set_role(TXT, "after_replay", rewind_mod.ABSENT, 2)
    rec.set_role(TXT, "after_replay", None, 3)
    listing = _render(fins.run_versions_sections("s", TXT, rec)[0][1], 110)
    lines = listing.splitlines()
    assert "not on the device" in lines[0]
    assert "new file" in lines[1]
    assert "not on the device" in lines[2]
    assert "not copied" in lines[3]
    assert fins.recording_copies(rec, "/data/data/x/other") == []


def _recording_run(tmp_path, monkeypatch) -> tuple[list[Path], Path]:
    """REC saved with its Sessions row ``run-1`` (its run folder)."""
    from sandroid.core import run_history
    from sandroid.tui.widgets import files_panel

    dirs = _recording_versions(tmp_path)
    monkeypatch.setattr(rewind_mod, "recordings_root", lambda: tmp_path / "recs")
    rec = _recording(dirs)
    rec.run_id = "run-1"
    rewind_mod.save_recording(rec)
    record = run_history.RunRecord(
        schema_version=run_history.SCHEMA_VERSION,
        run_id="run-1",
        label="Login",
        recorded_at="2026-11-23T10:38:00",
        completed_at="2026-11-23T10:40:00",
        device_name="d",
        recording_path="",
        duration=10,
        changed_files=[TXT],
        mode="rewind-replay",
        rec_id=REC,
        rewind={"counts": {"runs": 2, "files": {TXT: 2}, "left_out": []}},
    )
    run_dir = tmp_path / "runs" / "run-1"
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text("{}")
    monkeypatch.setattr(run_history, "run_dir_for_scope", lambda scope: run_dir)
    monkeypatch.setattr(run_history, "scope_for_run", lambda run_id: str(run_dir))
    monkeypatch.setattr(files_panel, "_load_run_record", lambda scope: record)
    return dirs, run_dir


async def test_reveal_of_a_recording_copy_opens_its_run(tmp_path, monkeypatch):
    """Timeline J on a Rewind pull: that copy is not in the LIVE list, so
    its recording's run opens with that copy selected.
    """
    from sandroid.tui.app import SandroidTUI

    dirs, run_dir = _recording_run(tmp_path, monkeypatch)
    app = SandroidTUI()
    async with app.run_test(size=(160, 45)) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("3")
        await settle(pilot)
        panel = ms.lens_widget("files")
        assert panel._recording_copy_of(TXT, dirs[0].name) is None  # live
        assert panel._recording_copy_of(TXT, dirs[3].name) == REC
        assert panel.reveal(TXT, dirs[3].name)  # After (replay 1)
        await until(pilot, lambda: ms.scope_run == str(run_dir))
        await until(pilot, lambda: ms.query_one("#inspector").tab_name == "Versions")
        text = _sections_text(dict(ms.inspector_content.tabs)["Versions"], 110)
        assert "After (replay 1) compared with Before" in text


async def test_j_opens_the_newest_recording_on_its_versions(tmp_path, monkeypatch):
    """Live Versions name the recordings; J (or a click on that line)
    switches to the newest one's run with the file's Versions open.
    """
    from sandroid.tui.app import SandroidTUI

    _dirs, run_dir = _recording_run(tmp_path, monkeypatch)
    get_forensic_service().add_spotlight_file(TXT)
    app = SandroidTUI()
    async with app.run_test(size=(160, 45)) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("3")
        await settle(pilot)
        panel = ms.lens_widget("files")
        panel.refresh_rows()
        panel.table.focus()
        await settle(pilot)
        assert panel.current_row().key == TXT
        await pilot.press("enter")
        await until(pilot, lambda: ms.inspector_is_open)
        text = _sections_text(ms.inspector_content.tabs[1][1], 90)
        assert text.startswith("In 1 recording: 10:38")
        await pilot.press("J")
        await until(pilot, lambda: ms.scope_run == str(run_dir))
        await until(pilot, lambda: ms.query_one("#inspector").tab_name == "Versions")
        tabs = dict(ms.inspector_content.tabs)
        assert list(tabs) == ["Summary", "Diff", "Versions"]
        assert "changed in 2 of 2 runs" in _sections_text(tabs["Summary"], 90)
        listing = _render(tabs["Versions"][0][1], 110)
        assert listing.splitlines()[0].startswith("Before")
        # { } move through the recording's copies; J does nothing here.
        await pilot.press("right_curly_bracket")
        await settle(pilot)
        text = _sections_text(dict(ms.inspector_content.tabs)["Versions"], 110)
        assert "After (replay 1) compared with Before" in text
        # Back to live: a click on the "In 1 recording" line opens it again.
        await pilot.press("L")
        await until(pilot, lambda: ms.scope_run is None)
        await settle(pilot)
        panel.table.focus()
        await pilot.press("enter")
        await until(pilot, lambda: ms.inspector_is_open)
        await pilot.press("right_square_bracket")
        await until(pilot, lambda: ms.query_one("#inspector").tab_name == "Versions")
        await pilot.click("#inspector-body", offset=(3, 0))
        await until(pilot, lambda: ms.scope_run == str(run_dir))


async def test_back_to_live_refreshes_the_open_inspector(tmp_path, monkeypatch):
    """E2E: after ``L`` an open Inspector kept the run's tabs and copies
    until it was closed and reopened.
    """
    from sandroid.tui.app import SandroidTUI

    _dirs, run_dir = _recording_run(tmp_path, monkeypatch)
    get_forensic_service().add_spotlight_file(TXT)
    app = SandroidTUI()
    async with app.run_test(size=(160, 45)) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("3")
        await settle(pilot)
        panel = ms.lens_widget("files")
        panel.refresh_rows()
        panel.table.focus()
        await settle(pilot)
        await pilot.press("enter")
        await until(pilot, lambda: ms.inspector_is_open)
        await pilot.press("J")
        await until(pilot, lambda: ms.scope_run == str(run_dir))
        await until(pilot, lambda: ms.inspector_content.key[1] == str(run_dir))
        assert list(dict(ms.inspector_content.tabs)) == ["Summary", "Diff", "Versions"]
        await pilot.press("L")
        await until(pilot, lambda: ms.scope_run is None)
        await until(pilot, lambda: ms.inspector_content.key == ("files", "live", TXT))
        assert ms.inspector_is_open
        tabs = dict(ms.inspector_content.tabs)
        assert "Diff" not in tabs
        text = _sections_text(tabs["Versions"], 90)
        assert text.startswith("In 1 recording: 10:38")


# ---------------------------------------------------------------------------
# AI content marks: Content tab, ' stepping, database browser
# ---------------------------------------------------------------------------

APPDB = f"/data/data/{PKG}/databases/app.db"


def _app_db(path: Path, users: int = 150) -> Path:
    """``users`` (the largest table, keyed by id) and ``notes`` (rowid)."""
    import sqlite3

    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, name TEXT);"
        "CREATE TABLE notes (body TEXT);"
    )
    con.executemany(
        "INSERT INTO users VALUES (?, ?, ?)",
        [(i, f"user{i}@example.com", f"name {i}") for i in range(1, users + 1)],
    )
    con.executemany("INSERT INTO notes VALUES (?)", [(f"note {i}",) for i in range(5)])
    con.commit()
    con.close()
    return path


def _placed(anchor: dict, reason: str = "", slot: int = 1, copy=None):
    from sandroid.services.content_marks import PlacedMark

    return PlacedMark(anchor, reason, slot=slot, role=f"highlight_{slot}", copy=copy)


def _db_marks() -> list:
    return [
        _placed({"table": "notes"}, "notes table"),
        _placed({"table": "users", "column": "email"}, "emails", slot=2),
        _placed({"table": "users", "row": {"pk": {"id": 3}}}, "row three"),
        _placed(
            {"table": "users", "column": "name", "row": {"pk": {"id": 5}}}, "a name"
        ),
        _placed({"table": "users", "row": {"pk": {"id": 120}}}, "far row"),
        _placed({"table": "users", "row": {"pk": {"id": 999}}}, "gone"),
    ]


def _ai_marked(renderable, width: int = 100) -> list[tuple[str, object]]:
    """``(text, ai_mark_id)`` of every drawn segment carrying an AI mark."""
    console = Console(file=StringIO(), width=width)
    out = []
    for line in console.render_lines(renderable, console.options, pad=False):
        for seg in line:
            meta = seg.style.meta if seg.style is not None else None
            if meta and "ai_mark" in meta and seg.text.strip():
                out.append((seg.text.strip(), meta.get("ai_mark_id")))
    return out


def test_content_marks_on_a_database(tmp_path):
    db = _app_db(tmp_path / "app.db")
    marks = fins.FileMarks(_db_marks())
    state = fins.InspectState()
    sections = fins.content_sections_for_file(db, state, "v1", marks=marks)
    # No table picked: the first marked table opens (users is the largest).
    assert state.table == "notes"
    assert sections[0][0] == "AI marks"
    legend = sections[0][1].plain
    assert "table notes · 5 rows · notes table" in legend
    assert "table users column email · emails" in legend
    assert (
        "table users row id=3 · id=3, email=user3@example.com, name=name 3 · row three"
    ) in legend
    assert "table users column name row id=5 · name 5 · a name" in legend
    assert "table users row id=999 · not found in this copy · gone" in legend
    assert legend.endswith("1 mark not found in this copy")
    listing = next(b for _h, b in sections if isinstance(b, fins.TableList))
    lines = _render(listing, 80).splitlines()
    assert "1 marked" in lines[0]
    assert lines[0].startswith("notes")
    assert "5 marked" in lines[1]
    assert lines[1].startswith("users")
    texts = dict(_ai_marked(listing))
    assert texts["notes"] == 0  # the shown table's own mark: its name
    assert "5 marked" in texts  # a table not shown: its marks start here

    state.table = "users"
    sections = fins.content_sections_for_file(db, state, "v1", marks=marks)
    headings = [h for h, _b in sections]
    assert headings[0] == "AI marks"
    assert "Marked rows" in headings
    assert headings.index("Marked rows") < headings.index("users · 150 of 150 rows")
    extra = dict(sections)["Marked rows"]
    text = _render(extra, 100)
    assert "row 120 of 150" in text
    assert "user120@example.com" in text
    assert "row 3 " not in text  # shown in the grid already
    assert {i for _t, i in _ai_marked(extra)} == {4}
    grid = sections[-1][1]
    marked = _ai_marked(grid)
    by_text = dict(marked)
    assert by_text["email"] == 1  # the column's header
    assert by_text["user3@example.com"] == by_text["name 3"] == 2  # the row
    assert by_text["name 5"] == 3  # one cell
    assert "user5@example.com" not in by_text
    assert "user120@example.com" not in by_text  # past the shown rows


def test_preview_cache_keys_on_the_marked_rows(tmp_path):
    db = _app_db(tmp_path / "app.db")
    far, _ = fins.preview_for(db, "users", None, [{"pk": {"id": 120}}])
    plain, _ = fins.preview_for(db, "users", None, [])
    assert [p for _i, p, _v in far.marked_rows] == [119]
    assert plain.marked_rows == []
    assert far is not plain


def test_content_marks_in_json_prefs_and_text(tmp_path):
    from sandroid.services import content_marks as cm

    js = tmp_path / "state.json"
    js.write_text(
        json.dumps({"user": {"email": "a@b.example", "tags": ["x", "y"]}, "n": 1}),
        encoding="utf-8",
    )
    marks = fins.FileMarks(
        [
            _placed({"json": "$.user.email"}, "mail"),
            _placed({"json": "$.user.tags[1]"}, "tag"),
            _placed({"json": "$.missing"}, "nope"),
        ]
    )
    sections = fins.content_sections_for_file(js, fins.InspectState(), "", marks=marks)
    legend = sections[0][1].plain
    assert 'field $.user.email · "a@b.example" · mail' in legend
    assert "field $.missing · not found in this copy · nope" in legend
    by_id: dict = {}
    for text, mark_id in _ai_marked(sections[-1][1]):
        by_id.setdefault(mark_id, []).append(text)
    assert "email" in by_id[0]
    assert "a@b.example" in by_id[0]
    assert "[1]" in by_id[1]
    assert "y" in by_id[1]
    assert 2 not in by_id

    prefs = tmp_path / "prefs.xml"
    prefs.write_text(PREFS_NEW, encoding="utf-8")
    marks = fins.FileMarks([_placed({"key": "consent_state"}, "consent")])
    sections = fins.content_sections_for_file(
        prefs, fins.InspectState(), "", marks=marks
    )
    assert "key consent_state · granted · consent" in sections[0][1].plain
    assert {t for t, _i in _ai_marked(sections[-1][1])} >= {"consent_state", "granted"}

    txt = tmp_path / "log.txt"
    txt.write_text(
        "\n".join(f"line {i} token{i}" for i in range(1, 11)), encoding="utf-8"
    )
    copy = cm.LocalCopy(
        txt, "version", version="v002_10-42-07", pulled_at="x", label="v2 10:42:07"
    )
    older = {"source": "version", "version": "v001_10-40-00", "label": "v1 10:40:00"}
    marks = fins.FileMarks(
        [
            _placed({"lines": [2, 3]}, "two lines", copy=copy.info()),
            _placed({"text": "token7"}, "a token", copy=copy.info()),
            _placed({"lines": [5, 6]}, "old lines", copy=older),
        ],
        copy,
    )
    assert len(marks.items) == 2
    assert len(marks.elsewhere) == 1
    sections = fins.content_sections_for_file(txt, fins.InspectState(), "", marks=marks)
    legend = sections[0][1].plain
    assert "lines 2 to 3 · line 2 token2 / line 3 token3 · two lines" in legend
    assert "lines 5 to 6 · marked on v1 10:40:00 · old lines" in legend
    drawn = _ai_marked(sections[-1][1])
    assert ("line 2 token2", 0) in drawn
    assert ("line 3 token3", 0) in drawn
    assert ("token7", 1) in drawn
    assert not any("line 5" in t for t, _i in drawn)


def test_legend_caps_its_lines_and_never_wraps(tmp_path):
    db = _app_db(tmp_path / "app.db", users=30)
    marks = fins.FileMarks(
        [
            _placed({"table": "users", "row": {"pk": {"id": i}}}, "r" * 200)
            for i in range(1, 16)
        ]
    )
    legend = marks.legend(marks.status(db))
    lines = legend.plain.splitlines()
    assert len(lines) == fins.LEGEND_LINES + 1
    assert lines[-1] == "and 3 more"
    # Drawn the way the Inspector draws a section (in a Group): one line each.
    console = Console(file=StringIO(), width=60)
    drawn = console.render_lines(Group(legend), console.options, pad=False)
    assert len(drawn) == len(lines)


def test_table_list_line_counts_the_legend_above_it():
    listing = fins.TableList.grid()
    sections = [("AI marks", Text("a\nb")), ("", listing), ("", Text("hint"))]
    # Heading + 2 legend lines = 3 rendered lines, then one blank line.
    assert fins.table_list_line(sections, 4, lambda above: 3) == 0
    assert fins.table_list_line(sections, 6, lambda above: 3) == 2
    assert fins.table_list_line(sections, 2, lambda above: 3) is None
    assert fins.table_list_line([("", listing)], 2, lambda above: 0) == 2
    assert fins.table_list_line([("", Text("x"))], 2, lambda above: 0) is None


@pytest.fixture
def mark_store(monkeypatch):
    from sandroid.ai import results
    from sandroid.services import row_highlights

    monkeypatch.setattr(results, "session_root", lambda: None)
    row_highlights.reset_for_tests()
    yield row_highlights.get_row_highlights()
    row_highlights.reset_for_tests()


async def test_marks_in_the_files_inspector_and_the_database_browser(
    tmp_path, mark_store
):
    from textual.widgets import DataTable, OptionList

    from sandroid.services.content_marks import make_mark
    from sandroid.tui.app import SandroidTUI
    from sandroid.tui.modals.db_browser_modal import DbBrowserModal
    from sandroid.tui.widgets.highlight_bar import canonical_key
    from sandroid.tui.widgets.lens_shell import Inspector

    db = _app_db(tmp_path / "src" / "app.db")
    when = _minutes_ago(2)
    _add_version(APPDB, when, {"app.db": db}, record=_record(db, when, "manual"))
    key = canonical_key(APPDB)
    hs = mark_store.create("files", "accounts", reasons={key: "user data"})
    mark_store.apply_marks(
        hs.id, {key: [make_mark(p.anchor, p.reason) for p in _db_marks()]}
    )
    get_forensic_service().add_spotlight_file(APPDB)
    app = SandroidTUI()
    async with app.run_test(size=(160, 45)) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("3")
        await settle(pilot)
        panel = ms.lens_widget("files")
        panel.refresh_rows()
        panel.table.focus()
        await settle(pilot)
        assert panel.current_row().key == APPDB
        await pilot.press("enter")
        await until(pilot, lambda: ms.inspector_is_open)
        content = ms.inspector_content
        assert content.marked_tabs == {"Content": 1}
        assert "' next mark" in content.footer
        tabs = dict(content.tabs)
        summary = _sections_text(tabs["Summary"], 120)
        assert "marks: table notes, table users column email" in summary
        assert tabs["Content"][0][0] == "AI marks"
        inspector = ms.query_one("#inspector", Inspector)
        assert inspector.tab_name == "Summary"
        # ' goes to the Content tab's first mark, then mark by mark.
        await pilot.press("apostrophe")
        await settle(pilot)
        assert inspector.tab_name == "Content"
        assert inspector._mark_pos == 0
        assert len(inspector.mark_lines()) == 2  # notes: name; users: "5 marked"
        await pilot.press("apostrophe")
        await settle(pilot)
        assert inspector._mark_pos == 1
        # } to users: the grid's marks join (header, row, cell; Marked rows).
        await pilot.press("right_curly_bracket")
        await settle(pilot)
        assert fins.state_for(APPDB).table == "users"
        tabs = dict(ms.inspector_content.tabs)
        assert "Marked rows" in [h for h, _b in tabs["Content"]]
        assert len(inspector.mark_lines()) >= 5
        # A click on a table line still picks that table below the legend
        # (heading, 6 marks, "1 mark not found", a blank line: line 9).
        row = panel.current_row()
        assert not panel._inspect_click(row, "Content", 3)  # on the legend
        assert panel._inspect_click(row, "Content", 9)
        assert fins.state_for(APPDB).table == "notes"
        assert panel._inspect_click(row, "Content", 10)
        assert fins.state_for(APPDB).table == "users"

        # z: the database browser with the marks.
        await pilot.press("z")
        await until(pilot, lambda: isinstance(app.screen, DbBrowserModal))
        browser = app.screen
        await until(pilot, lambda: browser._browser is not None)
        assert browser._table == "users"
        assert len(browser._mark_hits) == 5
        assert browser._marks_missing == 1
        head = str(browser.query_one("#dbb-head").content)
        assert "5 AI marks, n steps through them" in head
        assert "1 not found" in head
        prompts = [
            str(o.prompt) for o in browser.query_one("#dbb-tables", OptionList).options
        ]
        assert "1 marked" in prompts[0]
        assert "4 marked" in prompts[1]
        cols, rows, cells = browser._table_marks()
        # One highlight set: every mark takes its slot (1).
        assert cols == {1: 1}
        assert rows == {2: 1, 119: 1}
        assert cells == {(4, 2): 1}
        grid = browser.query_one("#dbb-grid", DataTable)
        assert grid.ordered_columns[1].label.style.bgcolor is not None
        # The row number of a marked row in its colour, others dim.
        assert str(grid.ordered_rows[2].label.style).startswith("bold")
        assert not str(grid.ordered_rows[3].label.style).startswith("bold")
        await pilot.press("n")  # the first mark at or after users
        await settle(pilot)
        assert browser._mark_index == 1
        head = str(browser.query_one("#dbb-head").content)
        assert "AI mark 2 of 5 · emails" in head
        await pilot.press("n")
        await settle(pilot)
        assert grid.cursor_coordinate.row == 2
        await pilot.press("n", "n")
        await settle(pilot)
        assert browser._mark_index == 4
        assert browser._offset == 0
        assert grid.cursor_coordinate.row == 119
        await pilot.press("n")  # wraps to the notes table
        await settle(pilot)
        assert browser._table == "notes"
        await pilot.press("N")
        await settle(pilot)
        assert browser._table == "users"
        assert browser._mark_index == 4

        # With a search active n / N step the matches; Esc ends the search.
        browser._start_search("user7@")
        await until(pilot, lambda: browser._searching is None and browser._hits)
        await pilot.press("n")
        await settle(pilot)
        assert browser._mark_index == 4
        assert "match" in str(browser.query_one("#dbb-head").content)
        await pilot.press("escape")
        await settle(pilot)
        assert app.screen is browser
        assert browser._needle == ""
        await pilot.press("n")
        await settle(pilot)
        assert browser._mark_index == 0
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is ms)


def test_marks_on_the_quick_look_copy(tmp_path):
    """The AI's read of an unwatched database is its quick-look copy: the
    Content tab draws the marks there like on any copy.
    """
    from sandroid.services import content_marks as cm

    db = _app_db(tmp_path / "src" / "app.db", users=10)
    staging = store.quicklook_staging(APPDB)
    shutil.copyfile(db, staging / "app.db")
    store.keep_quicklook(
        APPDB, staging, {"pulled_at": _minutes_ago(1).isoformat(), "trigger": "ai"}
    )
    copy = cm.quicklook_copy(APPDB)
    assert copy is not None
    assert copy.source == "quicklook"
    assert cm.local_copy(APPDB) == copy  # what the AI resolved its marks on
    marks = fins.FileMarks(
        [_placed({"table": "users", "column": "email", "row": {"pk": {"id": 2}}})],
        copy,
    )
    sections = fins.quicklook_sections(APPDB, marks=marks)
    assert sections[0][0] == "AI marks"
    assert "table users column email row id=2 · user2@example.com" in (
        sections[0][1].plain
    )
    assert ("user2@example.com", 0) in _ai_marked(sections[-2][1])


def test_content_draws_profile_values_as_privacy_marks(tmp_path, monkeypatch):
    """The privacy provider's marks: the preference key of the hit's byte
    offset, drawn on the version it was found in, a "Profile values" legend,
    no warn background for it; a value without a mark keeps the background.
    """
    import dataclasses

    from privacy_fakes import file_hit

    from sandroid.services import content_marks as cm
    from sandroid.services import privacy_scan
    from sandroid.tui.row_annotations import LENS_FILES, registry

    fake = _prefs_with_ad_id(tmp_path, monkeypatch)
    (hit,) = fake._hits
    offset = PREFS_NEW.encode().index(AD_ID.encode())
    granted = file_hit(
        PREFS,
        "Email",
        "Email",
        version=hit.source["version"],
        snippet=('<string name="consent_state">', "granted", "</string>"),
    )
    fake._hits = [dataclasses.replace(hit, offsets=(offset,))]
    fake.revision += 1
    privacy_scan.clear_place_caches()
    placed = registry().marks_for(LENS_FILES, PREFS)
    assert [m.anchor for m in placed] == [{"key": "advertising_id"}]
    newest = fins.content_version(PREFS)
    marks = fins.FileMarks(placed, cm.local_copy(PREFS, version=newest.name))
    assert marks.slot == 0  # the warn colour on the tab strip
    content = fins.content_sections(PREFS, marks=marks)
    heading, legend = content[0]
    assert heading == "Profile values"
    assert (
        f"key advertising_id · {AD_ID} · profile value: Advertising ID" in legend.plain
    )
    assert not any(isinstance(b, fins.MatchHighlight) for _h, b in content)
    assert "Highlighted: profile values" not in _sections_text(content, 100)
    drawn = {t for t, _i in _ai_marked(content[-1][1])}
    assert {"advertising_id", AD_ID} <= drawn
    # The Versions tab's diff keeps the background (no marks there).
    assert isinstance(fins.versions_sections(PREFS)[-2][1], fins.MatchHighlight)
    # A second value with no mark drawn: its found text keeps the background.
    fake._hits.append(granted)
    content = fins.content_sections(PREFS, marks=marks)
    assert any(isinstance(b, fins.MatchHighlight) for _h, b in content)
    note = _sections_text(content[-1:], 100)
    assert "profile values found in this version (Email)" in note
    # The older version: the newer version's marks are not drawn or listed.
    assert fins.step_version(PREFS, -1)
    older = fins.content_version(PREFS)
    assert not fins.FileMarks(placed, cm.local_copy(PREFS, version=older.name))


# --------------------------------------------------------------------------
# Content tab rows: marked columns always show; spare width widens cells
# --------------------------------------------------------------------------


def _wide_table() -> tuple[list[str], list[tuple]]:
    """13 columns; the last one (``carrier``) is the one that gets marked."""
    columns = ["_id", *(f"col{i:02d}" for i in range(1, 12)), "carrier"]
    rows = [
        (n, *(f"value{n}_{i:02d}_xxxxxxxx" for i in range(1, 12)), f"Carrier{n}")
        for n in range(1, 4)
    ]
    return columns, rows


def _header(table) -> list[str]:
    return [str(c.header) for c in table.columns]


def test_rows_table_keeps_a_marked_last_column_in_a_narrow_width():
    """E2E C25: a column mark on the 13th column was dropped with "+N more
    columns" and the marked value never showed.
    """
    columns, rows = _wide_table()
    style = fins.Style.parse("on red")
    marks = fins.RowMarks(columns={"carrier": style})
    table, hidden = fins._rows_table(columns, rows, 80, False, marks)
    header = _header(table)
    assert header[0] == "_id"  # the identity column stays
    assert header[-1] == "carrier"  # the marked column shows
    assert hidden == len(columns) - len(header) > 0
    out = _render(table, 80)
    assert "Carrier1" in out
    assert max(len(line) for line in out.splitlines()) <= 80
    # Unmarked columns go first: without the mark the last column is left out.
    plain, plain_hidden = fins._rows_table(columns, rows, 80, False)
    assert "carrier" not in _header(plain)
    assert plain_hidden > 0


def test_rows_table_keeps_a_cell_marks_column_with_row_labels():
    """The "Marked rows" layout (labels): a cell mark's column shows too."""
    columns, rows = _wide_table()
    style = fins.Style.parse("on red")
    marks = fins.RowMarks(cells={(1, "carrier"): style, (0, "col05"): style})
    labels = ["row 1 of 3", "row 2 of 3", "row 3 of 3"]
    table, hidden = fins._rows_table(columns, rows, 90, False, marks, labels=labels)
    header = _header(table)
    assert header[0] == ""  # the row label column
    assert header[1] == "_id"
    assert "col05" in header
    assert header[-1] == "carrier"
    assert hidden > 0
    out = _render(table, 90)
    assert "Carrier2" in out
    assert max(len(line) for line in out.splitlines()) <= 90


def test_rows_table_gives_spare_width_to_long_values():
    """Values were cut at 22 characters even with room to spare."""
    columns = ["_id", "url"]
    url = "https://example.org/some/rather/long/path/to/a/resource?q=1"
    table, hidden = fins._rows_table(columns, [(1, url)], 120, False)
    assert hidden == 0
    out = _render(table, 120)
    assert url in out
    # Still an ellipsis when the width is short.
    table, _hidden = fins._rows_table(columns, [(1, url)], 30, False)
    out = _render(table, 30)
    assert url not in out
    assert "…" in out
