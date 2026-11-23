"""Review modal (``tui/modals/review_modal.py``) and the Rewind controller.

Pilot tests use condition waits (``pilot_helpers``) only. The controller
tests drive ``RecordingController`` with fakes for the device side.
"""

from __future__ import annotations

import json
import threading
from types import SimpleNamespace
from typing import Any

import pytest
from pilot_helpers import settle, until
from textual.app import App
from textual.widgets import Button, SelectionList, Static

from sandroid.core import rewind
from sandroid.tui.modals.review_modal import ReviewModal


class FakeController:
    def __init__(self, problem: str | None = None) -> None:
        self.problem = problem
        self.is_replaying = False
        self.selected: list[tuple[str, bool]] = []
        self.flows: list[tuple[dict, bool]] = []
        self.rewinds: list[bool] = []
        self.stopped = False
        self.closed = False
        self.names: list[str] = []

    def rewind_problem(self, rec=None):
        return self.problem

    def select_file(self, path, on):
        self.selected.append((path, on))

    def select_flow(self, row, on):
        self.flows.append((row, on))

    def start_rewind(self, replay):
        self.rewinds.append(replay)
        return True

    def stop_rewind(self):
        self.stopped = True
        return True

    def review_closed(self, modal):
        self.closed = True

    def rename(self, name):
        self.names.append(name)

    def set_pinned(self, pinned, rec=None):
        pass

    def results(self, rec):
        return {"files": [], "flows": []}

    def run_requests(self, rec):
        return {"Your run": rec.requests}


def _rec(requests=True, emulator=True) -> rewind.Recording:
    rec = rewind.Recording(
        rec_id="rec-1",
        name="Recording 13:36",
        pkg="org.x",
        serial="emulator-5560",
        emulator=emulator,
        start_point={"name": "sandroid_rec_20261120_133600", "saved_ok": True},
        started=100.0,
        stopped=114.0,
    )
    rec.changed = [
        {"path": "/data/data/org.x/databases/c.sqlite", "state": "changed", "size": 96000},
        {"path": "/data/data/org.x/files/new.json", "state": "new", "size": 10},
    ]  # fmt: skip
    if requests:
        rec.requests = rewind.requests_in(
            [
                {"src": "net", "kind": "flow", "seq": 5, "ref": {"id": "f5"},
                 "data": {"method": "POST", "host": "c.example", "path": "/v1", "status": 200}},
            ]
        )  # fmt: skip
    return rec


class Host(App):
    def __init__(self, modal: ReviewModal) -> None:
        super().__init__()
        self.modal = modal

    def on_mount(self) -> None:
        self.push_screen(self.modal)


async def test_review_lists_files_and_requests_and_selecting_calls_the_controller():
    ctl = FakeController()
    modal = ReviewModal(_rec(), ctl)
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        files = modal.query_one("#review-files", SelectionList)
        # The group header ("In the app's folders (2)") and the two files.
        assert files.option_count == 3
        assert "In the app's folders (2)" in str(files.get_option_at_index(0).prompt)
        reqs = modal.query_one("#review-requests", SelectionList)
        assert reqs.display
        assert reqs.option_count == 1
        hint = str(modal.query_one("#requests-hint", Static).render())
        assert "compared after Rewind + Replay" in hint
        files.focus()
        files.highlighted = 1
        await pilot.press("space")  # a user toggle (not a programmatic select)
        await until(pilot, lambda: ctl.selected)
        assert ctl.selected == [("/data/data/org.x/databases/c.sqlite", True)]
        reqs.focus()
        reqs.highlighted = 0
        await pilot.press("space")
        await until(pilot, lambda: ctl.flows)
        assert ctl.flows[0][0]["flow_id"] == "f5"


async def test_review_shows_nothing_for_requests_without_network_data():
    modal = ReviewModal(_rec(requests=False), FakeController())
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await settle(pilot)
        assert not modal.query_one("#review-requests", SelectionList).display
        assert not modal.query_one("#requests-title", Static).display


async def test_rewind_buttons_disabled_on_a_physical_device():
    problem = "Rewind needs an emulator: physical devices have no snapshots."
    modal = ReviewModal(_rec(emulator=False), FakeController(problem))
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await settle(pilot)
        assert modal.query_one("#rewind", Button).disabled
        assert modal.query_one("#rewind-replay", Button).disabled
        shown = str(modal.query_one("#review-problem", Static).render())
        assert "physical devices have no snapshots" in shown


async def test_buttons_start_rewind_and_esc_closes():
    ctl = FakeController()
    rec = _rec()
    rec.selected = [rec.changed[0]["path"]]
    modal = ReviewModal(rec, ctl)
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        modal.query_one("#rewind", Button).press()
        await until(pilot, lambda: ctl.rewinds)
        modal.query_one("#rewind-replay", Button).press()
        await until(pilot, lambda: len(ctl.rewinds) == 2)
        assert ctl.rewinds == [False, True]
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is not modal)
        assert ctl.closed


async def test_esc_while_a_rewind_runs_asks_before_stopping():
    from sandroid.tui.modals import ConfirmModal

    ctl = FakeController()
    ctl.is_replaying = True
    modal = ReviewModal(_rec(), ctl)
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, ConfirmModal))
        await pilot.press("escape")  # Continue
        await until(pilot, lambda: app.screen is modal)
        assert not ctl.stopped
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, ConfirmModal))
        await pilot.press("y")
        await until(pilot, lambda: ctl.stopped)
        assert app.screen is modal


# ---------------------------------------------------------------------------
# controller (no widgets)
# ---------------------------------------------------------------------------


class FakeView:
    def __init__(self) -> None:
        self.watched: list[str] = []
        self.pulls: list[tuple] = []

    def add_path(self, path, *, pull_first=True):
        self.watched.append(path)
        return True

    def is_watched(self, path):
        return path in self.watched

    def unwatch(self, path):
        self.watched.remove(path)
        return True

    def pull_role(self, path, role, rec_id, run):
        self.pulls.append((path, role, run))
        return "v001_10-00-00", None


@pytest.fixture
def controller(tmp_path, monkeypatch):
    from sandroid.core import run_history
    from sandroid.tui.controllers.recording_controller import RecordingController

    monkeypatch.setattr(rewind, "recordings_root", lambda: tmp_path)
    # Sessions rows of this test only (a delete is told by the index).
    monkeypatch.setattr(run_history, "_results_path", lambda: tmp_path / "results")
    view = FakeView()
    spawned: list[Any] = []
    ctl = RecordingController(watchlist=lambda: view)
    ctl._spawn = lambda fn, name: (spawned.append(name), fn())[1]
    ctl.view = view
    ctl.spawned = spawned
    return ctl


def test_select_file_watches_and_pulls_after(controller):
    rec = _rec()
    controller._rec = rec
    path = rec.changed[0]["path"]
    controller.select_file(path, True)
    assert controller.view.watched == [path]
    assert controller.view.pulls == [(path, "after", 1)]
    assert rec.role_version(path, "after") == "v001_10-00-00"
    controller.select_file(path, False)
    assert rec.selected == []


def test_select_after_a_rewind_does_not_pull_after(controller):
    rec = _rec()
    rec.runs = [{"n": 2, "kind": "rewind"}]
    controller._rec = rec
    states: list[tuple[str, str]] = []
    controller._review_file_state = lambda path, text: states.append((path, text))
    path = rec.changed[0]["path"]
    controller.select_file(path, True)
    assert controller.view.pulls == []
    assert rec.selected == [path]
    assert rec.late_selected == [path]
    assert states == [(path, "no After from your run: selected after a Rewind")]
    # its result says so in plain words
    res = rewind.file_result(rec, path)
    assert res.late
    assert rewind.LATE_WORDS in rewind.result_lines(res)


def test_rewind_problems_in_plain_words(controller, monkeypatch):
    assert controller.rewind_problem() == "Nothing recorded yet."
    controller._rec = _rec(emulator=False)
    assert "physical devices have no snapshots" in controller.rewind_problem()
    rec = _rec()
    rec.start_point = {"name": None, "saved_ok": False}
    controller._rec = rec
    assert "start point is gone" in controller.rewind_problem()
    controller._rec = _rec()
    controller._state = "recording"
    assert "Stop the recording first" in controller.rewind_problem()
    controller._state = "idle"
    device = type("D", (), {"serial": "emulator-5562", "is_emulator": True})()
    monkeypatch.setattr(
        type(controller), "_active_device", staticmethod(lambda: device)
    )
    assert "emulator-5560" in controller.rewind_problem()


def test_start_rewind_refuses_while_recording(controller):
    controller._rec = _rec()
    controller._state = "recording"
    assert controller.start_rewind(replay=False) is False
    assert controller.spawned == []


def test_start_point_replaced_unless_pinned(controller, monkeypatch):
    deleted: list[tuple] = []

    class Emu:
        def delete_snapshot(self, name, serial=None):
            deleted.append((name, serial))
            return True

    from sandroid import services

    monkeypatch.setattr(services, "get_emulator_service", lambda: Emu())
    old, new = _rec(), _rec()
    new.rec_id = "rec-2"
    new.start_point = {"name": "sandroid_rec_20261120_140000", "saved_ok": True}
    old.start_point["pinned"] = True
    controller._replace_start_point(old, new)
    assert deleted == []
    old.start_point["pinned"] = False
    controller._replace_start_point(old, new)
    assert deleted == [("sandroid_rec_20261120_133600", "emulator-5560")]
    assert old.start_point_name is None
    # Never a name Sandroid did not make.
    other = _rec()
    other.start_point = {"name": "clean_8g", "saved_ok": True}
    controller._replace_start_point(other, new)
    assert len(deleted) == 1


def test_failed_start_point_records_nothing(controller, monkeypatch):
    from sandroid import services

    class Emu:
        def create_snapshot(self, name, serial=None):
            return False

    monkeypatch.setattr(services, "get_emulator_service", lambda: Emu())
    monkeypatch.setattr(rewind, "disk_problem", lambda _f: None)
    monkeypatch.setattr(controller, "_active_device_name", lambda: None)
    rec = _rec()
    controller._state = "saving"
    result = controller._start_worker(rec)
    assert result["success"] is False
    assert result["message"].startswith("Could not save the start point")
    assert controller.state == "idle"
    assert controller.recording is None


def test_monitor_is_stopped_before_the_load_and_its_config_returned(controller):
    from types import SimpleNamespace

    stopped: list[str] = []
    config = SimpleNamespace(mode="path")
    tasks = SimpleNamespace(
        is_running=lambda name: True,
        get_task=lambda name: SimpleNamespace(instance=SimpleNamespace(config=config)),
        stop=lambda name: stopped.append(name),
    )
    controller._get_task_service = lambda: tasks
    assert controller._stop_monitor_before_revert() is config
    assert stopped == ["monitor"]
    tasks.is_running = lambda name: False
    assert controller._stop_monitor_before_revert() is None


def test_monitor_restarts_after_a_rewind_or_is_offered(controller):
    offered: list = []
    controller._on_monitor_resume_available = offered.append
    controller._resume_monitor = lambda cfg: True
    controller._resume_after("cfg")
    assert offered == []
    controller._resume_monitor = lambda cfg: False
    controller._resume_after("cfg")
    assert offered == ["cfg"]


# ---------------------------------------------------------------------------
# edge cases (review round)
# ---------------------------------------------------------------------------


async def test_enter_in_the_name_field_never_starts_a_rewind():
    from textual.widgets import Input

    ctl = FakeController()
    modal = ReviewModal(_rec(), ctl)
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        name = modal.query_one("#review-name", Input)
        name.focus()
        await until(pilot, lambda: app.focused is name)
        await pilot.press("x", "enter")
        await settle(pilot)
        assert ctl.rewinds == []
        assert ctl.names
        assert app.screen is modal


async def test_review_opens_on_the_file_list_so_q_quits_and_keeps_the_name():
    """R1-B2: Review opened in the Name field with its text selected, so q
    renamed the recording to "q" and never reached the quit dialog.
    """
    from textual.widgets import Input

    quits: list[bool] = []

    class QuitHost(Host):
        def action_request_quit(self) -> None:
            quits.append(True)

    ctl = FakeController()
    modal = ReviewModal(_rec(), ctl)
    app = QuitHost(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        files = modal.query_one("#review-files", SelectionList)
        await until(pilot, lambda: app.focused is files)
        await pilot.press("q")
        await until(pilot, lambda: quits)
        name = modal.query_one("#review-name", Input)
        assert name.value == "Recording 13:36"
        assert set(ctl.names) <= {"Recording 13:36"}  # never renamed to "q"
        await pilot.press("tab")  # the Name field is still reachable
        await settle(pilot)
        assert app.focused is not files


async def test_esc_on_the_stop_question_keeps_the_rewind_running():
    from sandroid.tui.modals import ConfirmModal

    ctl = FakeController()
    ctl.is_replaying = True
    modal = ReviewModal(_rec(), ctl)
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await settle(pilot)
        assert modal.query_one("#rewind", Button).disabled  # running
        modal.query_one("#close", Button).press()  # Close behaves like Esc
        await until(pilot, lambda: isinstance(app.screen, ConfirmModal))
        assert hasattr(type(app.screen), "action_cancel")
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is modal)
        assert not ctl.stopped
        assert not ctl.closed


async def test_keep_checkbox_clicks_and_keys_pin_the_start_point(
    controller, monkeypatch
):
    """E2E: the stock ``▐X▌`` looked the same on and off, so a click seemed
    to do nothing (a second click undid it). The box reads ``[x]`` / ``[ ]``
    and every click, Space and Enter pins or unpins THIS recording's start
    point, saved at once (quit deletes only an unkept one).
    """
    from textual.widgets import Checkbox

    from sandroid import services

    deleted: list = []

    class Emu:
        def delete_snapshot(self, name, serial=None, **kw):
            deleted.append(name)
            return True

    monkeypatch.setattr(services, "get_emulator_service", lambda: Emu())
    monkeypatch.setattr(controller, "rewind_problem", lambda rec=None: None)
    rec = _rec()
    controller._rec = rec
    modal = ReviewModal(rec, controller)
    app = Host(modal)
    async with app.run_test(size=(200, 55)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await settle(pilot)
        keep = modal.query_one("#review-keep", Checkbox)
        assert not keep.disabled
        assert keep.value is False
        assert str(keep.render().plain).startswith("[ ] Keep this start point")

        def saved_pinned() -> bool:
            saved = rewind.recording_dir(rec.rec_id) / "recording.json"
            return bool(json.loads(saved.read_text())["start_point"].get("pinned"))

        await pilot.click("#review-keep")
        await until(pilot, lambda: keep.value is True)
        assert rec.pinned
        assert saved_pinned()
        assert str(keep.render().plain).startswith("[x]")
        # A click on the label toggles too.
        await pilot.click("#review-keep", offset=(8, 0))
        await until(pilot, lambda: keep.value is False)
        assert not rec.pinned
        assert not saved_pinned()
        # Keyboard: Space and Enter on the focused box.
        keep.focus()
        await settle(pilot)
        await pilot.press("space")
        await until(pilot, lambda: keep.value is True)
        assert rec.pinned
        await pilot.press("enter")
        await until(pilot, lambda: keep.value is False)
        assert not rec.pinned
        await pilot.press("space")
        await until(pilot, lambda: rec.pinned)
        assert app.screen is modal  # Enter never closed Review
    # Kept: quit leaves this start point alone.
    assert controller.delete_session_start_point() is False
    assert deleted == []


async def test_huge_diff_lines_are_clipped_in_the_review():
    from sandroid.tui.modals.review_modal import _clip_lines

    text = "+ " + "x" * 200_000 + "\n" + "\n".join(f"+ {i}" for i in range(500))
    clipped = _clip_lines(text)
    assert len(clipped) < 5_000
    assert clipped.splitlines()[-1].startswith("…")

    class Results(FakeController):
        def results(self, rec):
            res = rewind.FileResult(rec.selected[0], "v1", "v2", "v3",
                                    text, text, rewind.DIFFERENT)  # fmt: skip
            res.only_run = [text.splitlines()[0]]
            return {"files": [res], "flows": []}

    rec = _rec()
    rec.selected = [rec.changed[0]["path"]]
    rec.runs = [{"n": 2, "kind": "rewind-replay", "result": "replayed"}]
    modal = ReviewModal(rec, Results())
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await until(pilot, lambda: modal.query("#review-results Static"))
        longest = max(
            len(str(s.render())) for s in modal.query("#review-results Static")
        )
        assert longest < 20_000


def test_tls_failure_rows_read_as_plain_words():
    rec = _rec(requests=False)
    rec.requests = rewind.requests_in(
        [{"src": "net", "kind": "tls-fail", "seq": 3, "data": {"host": "h"}}]
    )
    assert rec.requests[0]["kind"] == "tls-fail"
    assert rewind.request_text(rec.requests[0]) == "TLS failed  h"


def _warnings(controller) -> list[str]:
    out: list[str] = []
    controller._log_warning = out.append
    return out


def test_r_during_a_rewind_or_while_stopping_starts_nothing(controller):
    warned = _warnings(controller)
    controller._rec = _rec()
    for state in ("running", "stopping", "saving"):
        controller._state = state
        assert controller.toggle_recording() is False
        assert controller.state == state
    assert controller.spawned == []
    assert "A rewind is still running" in warned[0]


def test_rewind_problem_while_recording_says_stop_first(controller):
    old = _rec()
    controller._rec = old
    controller._state = "saving"
    assert "Stop the recording first" in controller.rewind_problem()
    # Once recording, the current recording has not stopped yet.
    new = _rec()
    new.stopped = None
    controller._rec = new
    controller._state = "recording"
    assert "Stop the recording first" in controller.rewind_problem()


def test_p_during_recording_does_not_open_review(controller):
    pushed: list = []
    controller._push_modal = lambda modal, cb: pushed.append(modal)
    rec = _rec()
    rec.stopped = None
    controller._rec = rec
    controller._state = "recording"
    assert controller.open_review() is False
    assert pushed == []


def _emu(created: list, deleted: list, ok: bool = True):
    class Emu:
        def create_snapshot(self, name, serial=None):
            created.append((name, serial))
            return ok

        def delete_snapshot(self, name, serial=None):
            deleted.append((name, serial))
            return True

    return Emu()


def _start_fakes(controller, monkeypatch, created, deleted, capture_error=None):
    from sandroid import services

    monkeypatch.setattr(
        services, "get_emulator_service", lambda: _emu(created, deleted)
    )
    monkeypatch.setattr(rewind, "disk_problem", lambda _f: None)
    monkeypatch.setattr(controller, "_active_device_name", lambda: None)
    monkeypatch.setattr(controller, "_begin_capture", lambda rec: capture_error)
    monkeypatch.setattr(controller, "_start_ticker", lambda rec: None)


def test_physical_device_records_without_a_start_point(controller, monkeypatch):
    created: list = []
    deleted: list = []
    _start_fakes(controller, monkeypatch, created, deleted)
    previous = _rec()  # an emulator recording with a start point
    controller._rec = previous
    rec = _rec(emulator=False)
    rec.rec_id = "rec-2"
    rec.start_point = {}
    rec.stopped = None
    controller._state = "saving"
    result = controller._start_worker(rec)
    assert result["success"] is True
    assert result["start_point"] is None
    assert created == []
    assert deleted == []  # the old start point is kept
    assert controller.state == "recording"
    assert controller.recording is rec
    rec.stopped = 2.0
    controller._state = "idle"
    assert "physical devices have no snapshots" in controller.rewind_problem()


def test_failed_capture_deletes_the_new_start_point(controller, monkeypatch):
    created: list = []
    deleted: list = []
    _start_fakes(controller, monkeypatch, created, deleted,
                 capture_error="Could not start the recording: no input.")  # fmt: skip
    previous = _rec()
    controller._rec = previous
    rec = _rec()
    rec.rec_id = "rec-2"
    rec.start_point = {}
    controller._state = "saving"
    result = controller._start_worker(rec)
    assert result["success"] is False
    assert controller.state == "idle"
    assert controller.recording is previous
    assert len(created) == 1
    # Only the new, unused start point goes; the previous one stays.
    assert deleted == [created[0]]
    assert previous.start_point_name == "sandroid_rec_20261120_133600"


def test_a_new_recording_closes_the_old_review(controller, monkeypatch):
    created: list = []
    deleted: list = []
    _start_fakes(controller, monkeypatch, created, deleted)

    class OldReview:
        dismissed = False
        rec = None

        def close_for_new_recording(self):
            self.dismissed = True

    old = OldReview()
    controller._review = old
    controller._rec = _rec()
    rec = _rec()
    rec.rec_id = "rec-2"
    rec.start_point = {}
    controller._state = "saving"
    assert controller._start_worker(rec)["success"] is True
    assert old.dismissed
    assert controller._review is None


def test_open_review_replaces_a_review_of_an_older_recording(controller):
    pushed: list = []
    controller._push_modal = lambda modal, cb: pushed.append(modal)
    first = _rec()
    controller._rec = first
    assert controller.open_review() is True
    second = _rec()
    second.rec_id = "rec-2"
    controller._rec = second
    assert controller.open_review() is True
    assert [m.rec for m in pushed] == [first, second]
    assert controller._review is pushed[-1]


def test_late_writes_wait_out_a_rewind_or_a_new_recording(controller, monkeypatch):
    calls: list = []
    monkeypatch.setattr(controller, "_collect_changes",
                        lambda rec, name: calls.append(name))  # fmt: skip
    rec = _rec()
    controller._rec = rec
    for state in ("running", "saving"):
        controller._state = state
        controller._late_writes(rec, wait=0)
    assert calls == []
    controller._state = "idle"
    controller._late_writes(rec, wait=0)
    assert calls == ["files_late.tsv"]


def _capture_fakes(controller, monkeypatch, lists):
    from types import SimpleNamespace

    import sandroid.tui.utils.recording_wrapper as rw

    class Wrapper:
        def __init__(self, **_kw):
            pass

        def start(self):
            return True

        def stop(self):
            return None

    monkeypatch.setattr(rw, "RecordingWrapper", Wrapper)
    monkeypatch.setattr(type(controller), "_wait_tracking",
                        staticmethod(lambda serial, timeout=5.0: True))  # fmt: skip
    monkeypatch.setattr(type(controller), "_emit_phase",
                        staticmethod(lambda *a, **k: 7))  # fmt: skip
    controller._get_task_service = lambda: SimpleNamespace(
        register=lambda **_k: None, unregister=lambda _n: None
    )
    monkeypatch.setattr(rewind, "timeline_size", lambda: 0)
    monkeypatch.setattr(rewind, "lines_between", lambda *a, **k: [])
    monkeypatch.setattr(controller, "_file_list", lambda rec, name: lists.pop(0))
    monkeypatch.setattr(type(controller), "_shell",
                        staticmethod(lambda serial: lambda cmd: "Asia/Tokyo\n"))  # fmt: skip


def test_late_list_is_diffed_against_its_own_start_list(controller, monkeypatch):
    F = rewind.FileFact
    a_start = {"/data/data/org.x/a": F(1, 1, "t1")}
    b_start = {"/data/data/org.x/a": F(2, 2, "t2"), "/data/data/org.x/b": F(1, 1, "t")}
    a_late = {"/data/data/org.x/a": F(2, 2, "t2"), "/data/data/org.x/b": F(1, 1, "t")}
    lists = [a_start, b_start, a_late]
    _capture_fakes(controller, monkeypatch, lists)
    a, b = _rec(), _rec()
    b.rec_id = "rec-2"
    assert controller._begin_capture(a) is None
    controller._rec = a  # what _start_worker does after the capture began
    assert controller._begin_capture(b) is None  # a newer recording starts
    controller._collect_changes(a, "files_late.tsv")
    assert {(e["path"], e["state"]) for e in a.changed} == {
        ("/data/data/org.x/a", "changed"),
        ("/data/data/org.x/b", "new"),
    }


def test_a_failed_first_list_does_not_make_every_file_new(controller, monkeypatch):
    F = rewind.FileFact
    stop = {f"/data/data/org.x/f{i}": F(1, 1, "t") for i in range(5)}
    _capture_fakes(controller, monkeypatch, [None, stop])
    rec = _rec()
    assert controller._begin_capture(rec) is None
    controller._collect_changes(rec, "files_stop.tsv")
    assert rec.changed == []
    # The device's timezone is kept for the verdict's zoneless ISO times.
    assert rec.device_tz == "Asia/Tokyo"


def test_stop_worker_failure_still_returns_to_idle(controller, monkeypatch):
    from types import SimpleNamespace

    def boom(rec, name):
        raise RuntimeError("list failed")

    controller._collect_changes = boom
    controller._late_writes = lambda rec, wait=None: None
    controller._get_task_service = lambda: SimpleNamespace(unregister=lambda _n: None)
    monkeypatch.setattr(type(controller), "_emit_phase",
                        staticmethod(lambda *a, **k: 3))  # fmt: skip
    indicator: list = []
    controller._set_recording_indicator = indicator.append
    rec = _rec()
    controller._rec = rec
    controller._state = "stopping"
    controller._stop_worker(rec, open_review=False)
    assert controller.state == "idle"
    assert indicator == [False]


def _sweep_calls(monkeypatch) -> list[dict]:
    """Patch ``privacy_scan.sweep_after_run``; its calls, with the thread."""
    import threading

    from sandroid.services import privacy_scan

    calls: list[dict] = []

    def sweep(package=None, serial=None, *, run_id=None, wait=0.0):
        calls.append(
            {
                "package": package,
                "serial": serial,
                "run_id": run_id,
                "wait": wait,
                "thread": threading.current_thread().name,
            }
        )
        return True

    monkeypatch.setattr(privacy_scan, "sweep_after_run", sweep)
    return calls


def test_stopping_a_recording_sweeps_the_apps_data_on_its_own_thread(
    controller, monkeypatch
):
    """The end-of-recording privacy file sweep lost its caller in the
    Rewind redesign: stopping a recording sweeps the recorded app's data
    folders again, on a worker thread (never the UI thread).
    """
    import threading
    import time as _time
    from types import SimpleNamespace

    from sandroid.services.privacy_scan import SWEEP_WAIT_S

    calls = _sweep_calls(monkeypatch)
    controller._collect_changes = lambda rec, name: None
    controller._late_writes = lambda rec, wait=None: None
    controller._get_task_service = lambda: SimpleNamespace(unregister=lambda _n: None)
    monkeypatch.setattr(type(controller), "_emit_phase",
                        staticmethod(lambda *a, **k: 3))  # fmt: skip
    rec = _rec()
    controller._rec = rec
    controller._state = "stopping"
    controller._stop_worker(rec, open_review=False)
    deadline = _time.monotonic() + 5
    while not calls and _time.monotonic() < deadline:
        _time.sleep(0.01)
    # The records carry the recording's Sessions row, saved at Stop.
    assert rec.run_id
    assert calls == [
        {
            "package": "org.x",
            "serial": "emulator-5560",
            "run_id": rec.run_id,
            "wait": SWEEP_WAIT_S,
            "thread": "rewind-privacy-sweep",
        }
    ]
    assert calls[0]["thread"] != threading.main_thread().name
    while controller._sweeping.is_set() and _time.monotonic() < deadline:
        _time.sleep(0.01)
    assert not controller._sweeping.is_set()
    # Quitting: no sweep on the way out.
    calls.clear()
    controller._quitting = True
    controller._state = "stopping"
    controller._stop_worker(rec, open_review=False)
    _time.sleep(0.1)
    assert calls == []


def test_rewind_replay_sweeps_before_the_run_is_saved_with_its_id(
    controller, monkeypatch
):
    """After a Rewind + Replay the sweep runs before the recording's row is
    saved and its records carry the id the row is saved with (the row's
    Privacy tab includes them), also when a sealed row moves the recording
    to a new id. A plain Rewind (the device back at the start point)
    sweeps nothing.
    """
    from sandroid.core import run_history

    calls = _sweep_calls(monkeypatch)
    order: list[str] = []
    saved: list = []
    real_save = controller._save_row

    def run(self, replay=False):
        return rewind.RunOutcome(
            n=2, mode="rewind-replay" if replay else "rewind", result="replayed"
        )

    def save_row(rec, notify=True, run_id=None):
        order.append("persist")
        out = real_save(rec, notify=notify, run_id=run_id)
        saved.append(out)
        return out

    monkeypatch.setattr(rewind.RewindRunner, "run", run)
    monkeypatch.setattr(controller, "_save_row", save_row)
    real = controller._privacy_sweep
    controller._privacy_sweep = lambda rec, run_id=None: (
        order.append("sweep"),
        real(rec, run_id=run_id),
    )[1]
    rec = _rec()
    controller._rec = rec
    controller._state = "running"
    out = controller._rewind_worker(rec, True, controller.view)
    assert order == ["sweep", "persist"]
    assert out["run_id"] == saved[0] == rec.run_id
    assert [c["run_id"] for c in calls] == [saved[0]]
    assert calls[0]["package"] == "org.x"
    # The row was sealed (a report written): the recording moves to a new
    # id, and the sweep's records carry that new id.
    calls.clear()
    order.clear()
    sealed = rec.run_id
    monkeypatch.setattr(run_history, "is_sealed", lambda run_id: run_id == sealed)
    controller._state = "running"
    out = controller._rewind_worker(rec, True, controller.view)
    assert order == ["sweep", "persist"]
    assert out["run_id"] == saved[1] != sealed
    assert [c["run_id"] for c in calls] == [saved[1]]
    # Rewind only: no sweep.
    calls.clear()
    order.clear()
    controller._state = "running"
    controller._rewind_worker(rec, False, controller.view)
    assert order == ["persist"]
    assert calls == []


def test_quit_during_a_recording_finalises_it(controller, monkeypatch, tmp_path):
    """N4-B8: quitting while recording left recording.json with stopped=None
    and changed=0; now the capture stops and the recording is finalised.
    """
    from types import SimpleNamespace

    stopped: list = []

    def collect(rec, name):
        rec.changed = [{"path": "/data/data/org.x/f", "state": "changed"}]

    controller._collect_changes = collect
    controller._late_writes = lambda rec, wait=None: None
    controller._get_task_service = lambda: SimpleNamespace(unregister=lambda _n: None)
    monkeypatch.setattr(type(controller), "_emit_phase",
                        staticmethod(lambda *a, **k: 3))  # fmt: skip
    opened: list = []
    controller.open_review = lambda: opened.append(1)
    rec = _rec()
    rec.stopped = None
    rec.changed = []
    controller._rec = rec
    controller._wrapper = SimpleNamespace(stop=lambda: stopped.append(1))
    controller._state = "recording"
    controller.finish_for_quit(budget=1.0)
    assert stopped == [1]
    assert controller.state == "idle"
    assert opened == []  # no Review on the way out
    saved = rewind.load_recording(rec.rec_id)
    assert saved.stopped is not None
    assert len(saved.changed) == 1


def test_quit_during_a_replay_stops_it_by_quit_and_waits_for_the_save(controller):
    controller._state = "running"
    controller._run_replays = True
    controller._run_done.clear()
    assert controller.quit_note() == "stops the replay"

    def worker_saves() -> None:
        controller._cancel.wait(2.0)
        controller._state = "idle"
        controller._run_done.set()

    import threading

    threading.Thread(target=worker_saves, daemon=True).start()
    controller.finish_for_quit(budget=2.0)
    assert controller._stop_reason == "stopped by quit"
    assert controller._run_done.is_set()
    assert controller.quit_note() is None


@pytest.mark.parametrize(
    ("start_point", "deleted"),
    [
        ({"name": "sandroid_rec_20261120_133600", "saved_ok": True}, True),
        ({"name": "sandroid_rec_20261120_133600", "saved_ok": True,
          "pinned": True}, False),  # kept
        ({"name": "sandroid_rec_20261120_133600", "saved_ok": True,
          "imported": True}, False),
        ({"name": "clean_8g", "saved_ok": True}, False),  # never another name
        ({"name": "sandroid_rec_20261120_133600", "saved_ok": False}, False),
    ],
)  # fmt: skip
def test_quit_deletes_only_this_sessions_unkept_start_point(
    controller, monkeypatch, start_point, deleted
):
    """N4-B8: each session left its last start point (70+ MB) behind."""
    from sandroid import services

    calls: list = []

    class Emu:
        def delete_snapshot(self, name, serial=None, **kw):
            calls.append((name, serial))
            return True

    monkeypatch.setattr(services, "get_emulator_service", lambda: Emu())
    rec = _rec()
    rec.start_point = dict(start_point)
    controller._rec = rec
    assert controller.delete_session_start_point() is deleted
    assert calls == ([("sandroid_rec_20261120_133600", "emulator-5560")]
                     if deleted else [])  # fmt: skip
    controller._state = "running"
    assert controller.delete_session_start_point() is False  # never mid-run


def test_rewind_worker_failure_never_leaves_it_running(controller):
    def broken(*_a):
        raise RuntimeError("no deps")

    controller._deps = broken
    indicator: list = []
    controller._set_replay_indicator = indicator.append
    controller._state = "running"
    out = controller._rewind_worker(_rec(), True, controller.view)
    assert out["success"] is False
    assert controller.state == "idle"
    assert indicator == [False]


def test_snapshot_load_failure_resumes_the_monitor_and_pulls_nothing(
    controller, monkeypatch
):
    from sandroid import services

    class Emu:
        def load_snapshot(self, name, serial=None, **_kw):
            return False

    monkeypatch.setattr(services, "get_emulator_service", lambda: Emu())
    # The emulator answered (refused the load): the device is unchanged.
    monkeypatch.setattr(
        "sandroid.tui.controllers.recording_controller._device_ready",
        lambda serial: True,
    )
    monkeypatch.setattr(rewind.RewindRunner, "_emit", lambda self, *a, **k: 1)
    monkeypatch.setattr(controller, "_stop_monitor_before_revert", lambda: "cfg")
    monkeypatch.setattr(
        controller, "_save_row", lambda rec, notify=True, run_id=None: None
    )
    resumed: list = []
    toasts: list = []
    controller._resume_monitor = lambda cfg: resumed.append(cfg) or True
    controller._notify = lambda message, severity: toasts.append(message)
    rec = _rec()
    rec.selected = [rec.changed[0]["path"]]
    controller._rec = rec
    controller._state = "running"
    out = controller._rewind_worker(rec, False, controller.view)
    assert out["success"] is False
    assert "The device was not changed." in out["error"]
    assert controller.view.pulls == []
    assert resumed == ["cfg"]
    assert any("not changed" in t for t in toasts)
    assert controller.state == "idle"


def test_requests_are_compared_only_after_rewind_and_replay(controller, monkeypatch):
    rec = _rec()
    rec.selected_flows = [dict(rec.requests[0])]
    replay_line = {"src": "net", "kind": "flow", "seq": 50, "ref": {"id": "f50"},
                   "data": {"method": "POST", "host": "c.example", "path": "/v1",
                            "status": 500}}  # fmt: skip
    monkeypatch.setattr(rewind, "lines_between", lambda *a, **k: [replay_line])
    monkeypatch.setattr(rewind, "flow_detail_reader", lambda: (lambda _i: None))
    rec.runs = [{"n": 2, "kind": "rewind", "seq": {"start": 40, "end": 60}}]
    assert controller.results(rec)["flows"] == []
    assert "Replay" not in controller.run_requests(rec)
    rec.runs.append({"n": 3, "kind": "rewind-replay", "seq": {"start": 40, "end": 60}})
    (flow,) = controller.results(rec)["flows"]
    assert flow.found == "found in the replay"
    assert flow.status == "different"
    assert flow.body == "not captured"
    monkeypatch.setattr(rewind, "lines_between", lambda *a, **k: [])
    (flow,) = controller.results(rec)["flows"]
    assert flow.found == "not seen in the replay"


# -- Files lens pulls for a role --------------------------------------------------


@pytest.fixture
def role_view(tmp_path, monkeypatch):
    from sandroid.core import watchlist_store
    from sandroid.services.file_extraction_service import (
        ExtractionResult,
        FileExtractionService,
    )
    from sandroid.tui.widgets.watchlist_view import WatchlistView

    monkeypatch.setenv(watchlist_store.FILES_DIR_ENV, str(tmp_path / "files"))
    state: dict[str, Any] = {"facts": {}, "error": "File not found on device"}

    def pull(self, remote_path, local_path, compute_hash=False):
        return ExtractionResult(remote_path, local_path, False, error=state["error"])

    monkeypatch.setattr(FileExtractionService, "pull_file", pull)
    monkeypatch.setattr(WatchlistView, "_device_facts",
                        staticmethod(lambda paths: state["facts"]))  # fmt: skip
    monkeypatch.setattr(WatchlistView, "_device_clock", staticmethod(lambda: None))
    view = WatchlistView()
    view.state = state
    return view


def test_pull_role_says_absent_only_when_the_file_is_missing(role_view):
    path = "/data/data/org.x/files/new.json"
    assert role_view.pull_role(path, "before", "rec-1", 2) == ("absent", None)
    # The device did not answer: an error, never "not on the device".
    role_view.state["error"] = "error: device 'emulator-5560' not found"
    version, error = role_view.pull_role(path, "before", "rec-1", 2)
    assert version is None
    assert "not found" in error
    role_view.state["error"] = "Permission denied"
    assert role_view.pull_role(path, "before", "rec-1", 2) == (
        None,
        "Permission denied",
    )


def test_a_new_files_missing_before_is_no_warning(role_view, monkeypatch, caplog):
    """E2E: a Rewind logged a WARNING pulling Before of a file new in the
    recording (it has none): expected, logged at info; a real failure of a
    role pull still warns.
    """
    import logging

    from sandroid.core.adb_utils import adb_warnings_quiet
    from sandroid.services.file_extraction_service import (
        ExtractionResult,
        FileExtractionService,
    )

    quiet: list[bool] = []

    def pull(self, remote_path, local_path, compute_hash=False):
        quiet.append(adb_warnings_quiet())
        # The real service's check, as adb answers for a missing file.
        err = self._detect_pull_error(
            "adb: error: failed to stat remote object: No such file", remote_path
        )
        return ExtractionResult(remote_path, local_path, False, error=err)

    monkeypatch.setattr(FileExtractionService, "pull_file", pull)
    path = "/data/local/tmp/gfd/new2.txt"
    with caplog.at_level(logging.DEBUG):
        assert role_view.pull_role(path, "before", "rec-1", 2) == ("absent", None)
    assert quiet == [True]
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("not on the device" in r.getMessage() for r in caplog.records)
    # Outside a Rewind (a plain watch pull) a missing file still warns.
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        FileExtractionService()._detect_pull_error("failed to stat remote object", path)
    assert [r.levelno for r in caplog.records] == [logging.WARNING]
    # A real failure of a role pull still warns.
    caplog.clear()
    role_view.state["error"] = "Permission denied"
    monkeypatch.setattr(
        FileExtractionService,
        "pull_file",
        lambda self, r, loc, compute_hash=False: ExtractionResult(
            r, loc, False, error="Permission denied"
        ),
    )
    with caplog.at_level(logging.DEBUG):
        assert role_view.pull_role(path, "before", "rec-1", 2)[1] == "Permission denied"
    assert any(r.levelno == logging.WARNING for r in caplog.records)


def test_a_failed_load_still_allows_after(controller):
    rec = _rec()
    rec.runs = [{"n": 2, "kind": "rewind", "result": "stopped", "loaded": False}]
    controller._rec = rec
    path = rec.changed[0]["path"]
    controller.select_file(path, True)
    assert controller.view.pulls == [(path, "after", 1)]


async def test_results_are_computed_off_the_ui_thread():
    import threading

    seen: list[bool] = []

    class Slow(FakeController):
        def results(self, rec):
            seen.append(threading.current_thread() is threading.main_thread())
            return {"files": [], "flows": []}

    rec = _rec()
    rec.runs = [{"n": 2, "kind": "rewind", "result": "rewound", "loaded": True}]
    modal = ReviewModal(rec, Slow())
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: seen)
        assert seen == [False]
        await until(
            pilot,
            lambda: "Results of the last Rewind"
            in " ".join(str(w.render()) for w in modal.query("#review-results Static")),
        )


def test_no_selection_while_a_rewind_runs(controller):
    rec = _rec()
    controller._rec = rec
    controller._state = "running"
    controller.select_file(rec.changed[0]["path"], True)
    assert rec.selected == []
    assert controller.view.pulls == []
    controller.select_flow(rec.requests[0], True)
    assert rec.selected_flows == []


def test_rewind_waits_for_after_pulls(controller):
    controller._rec = _rec()
    controller._pending_after.add("/data/data/org.x/databases/c.sqlite")
    assert "Saving After of 1 file" in controller.rewind_problem()


def test_replay_without_recorded_steps_is_an_error(controller, monkeypatch):
    monkeypatch.setattr(rewind, "lines_between", lambda *a, **k: [])
    runner = type("R", (), {"start_seq": 5, "deps": None})()
    report = controller._replay(_rec(), runner)
    assert "No steps were recorded" in report["error"]


def test_late_list_and_rewind_never_overlap(controller, monkeypatch):
    import threading

    rec = _rec()
    controller._rec = rec
    entered = threading.Event()
    release = threading.Event()

    def slow_collect(r, name):
        entered.set()
        release.wait(5)

    monkeypatch.setattr(controller, "_collect_changes", slow_collect)
    t = threading.Thread(target=controller._late_writes, args=(rec, 0))
    t.start()
    assert entered.wait(5)

    def free() -> bool:  # from this thread: the lock is re-entrant
        if controller._list_lock.acquire(blocking=False):
            controller._list_lock.release()
            return True
        return False

    assert not free()  # a Rewind's worker waits here
    release.set()
    t.join(5)
    assert free()


def test_replay_requests_are_taken_by_time_including_late_ones(controller, monkeypatch):
    lines = [
        {"src": "net", "kind": "flow", "seq": 50, "t": 1000.0, "ref": {"id": "a"},
         "data": {"method": "GET", "host": "h", "path": "/early"}},
        {"src": "net", "kind": "flow", "seq": 60, "t": 1011.0, "ref": {"id": "b"},
         "data": {"method": "GET", "host": "h", "path": "/late"}},
        {"src": "net", "kind": "flow", "seq": 70, "t": 1100.0, "ref": {"id": "c"},
         "data": {"method": "GET", "host": "h", "path": "/after"}},
    ]  # fmt: skip
    monkeypatch.setattr(rewind, "lines_between", lambda *a, **k: lines)
    run = {"seq": {"replay": 40, "end": 55}, "replay_started": 999.0, "ended": 1010.0}
    got = [ln["data"]["path"] for ln in controller._replay_lines(_rec(), run)]
    assert got == ["/early", "/late"]


def test_a_timed_out_save_is_deleted_when_it_shows_up(monkeypatch):
    from types import SimpleNamespace

    from sandroid import services
    from sandroid.tui.controllers.recording_controller import RecordingController

    calls = {"list": 0, "deleted": []}

    class Emu:
        def list_snapshots(self):
            calls["list"] += 1
            names = ["clean_8g"] + (
                ["sandroid_rec_20261120_011933"] if calls["list"] > 1 else []
            )
            return [SimpleNamespace(name=n) for n in names]

        def delete_snapshot(self, name, serial=None):
            calls["deleted"].append((name, serial))
            return True

    monkeypatch.setattr(services, "get_emulator_service", lambda: Emu())
    ok = RecordingController._reap_start_point(
        "sandroid_rec_20261120_011933", "emulator-5560", wait_s=5, every_s=0.01
    )
    assert ok
    assert calls["deleted"] == [("sandroid_rec_20261120_011933", "emulator-5560")]
    assert RecordingController._reap_start_point("clean_8g", "x", wait_s=1) is False


async def test_results_are_visible_at_200x55():
    rec = _rec()
    rec.runs = [{"n": 2, "kind": "rewind", "result": "rewound", "loaded": True}]
    modal = ReviewModal(rec, FakeController())
    app = Host(modal)
    async with app.run_test(size=(200, 55)) as pilot:
        await until(
            pilot,
            lambda: any(
                "Results of the last" in str(w.render())
                for w in modal.query("#review-results Static")
            ),
        )
        row = modal.query_one("#review-name-row")
        assert row.size.height <= 3  # was ~17 empty rows (height 1fr)


def test_the_recording_row_keeps_its_window_and_lists_each_rewind(
    controller, monkeypatch
):
    from datetime import datetime

    from sandroid.core import run_history

    saved = []
    monkeypatch.setattr(run_history, "save_run", saved.append)
    monkeypatch.setattr(
        "sandroid.core.timeline.timeline_folder", lambda: rewind.recordings_root()
    )
    notified: list[str] = []
    controller._on_run_saved = notified.append
    rec = _rec()
    # At Stop: one row for the recording, no Rewind yet.
    run_id = controller._save_row(rec)
    assert run_id
    assert rec.run_id == run_id
    assert notified == [run_id]
    row = saved[-1]
    assert (row.mode, row.result) == ("record", "recorded")
    assert row.counts == {"changed": 1, "new": 1, "deleted": 0,
                          "recorded": 2, "compared": 0}  # fmt: skip
    assert row.changed_files == ["/data/data/org.x/databases/c.sqlite"]
    assert row.new_files == ["/data/data/org.x/files/new.json"]
    assert row.rewind["runs"] == []
    assert row.rewind["start_point_gone"] is False
    # After a Rewind: the same row, the recording's window, the run's own
    # times in rewind["runs"].
    rec.runs = [{"n": 2, "kind": "rewind", "started": 5000.0, "ended": 5010.0,
                 "result": "rewound", "loaded": True}]  # fmt: skip
    assert controller._save_row(rec, notify=False) == run_id
    row = saved[-1]
    assert datetime.fromisoformat(row.recorded_at).timestamp() == rec.started
    assert datetime.fromisoformat(row.completed_at).timestamp() == 5010.0
    assert row.record_window == [rec.started, rec.stopped]
    assert (row.mode, row.result) == ("rewind", "rewound")
    (run,) = row.rewind["runs"]
    assert (run["n"], run["started"], run["result_words"]) == (2, 5000.0, "rewound")
    assert rec.runs[-1]["run_id"] == run_id
    assert notified == [run_id]  # the Rewind worker notifies itself


def test_a_sealed_row_is_never_rewritten(controller, monkeypatch):
    from sandroid.core import run_history, run_report

    monkeypatch.setattr(
        "sandroid.core.timeline.timeline_folder", lambda: rewind.recordings_root()
    )
    rec = _rec()
    first = controller._save_row(rec, notify=False)
    folder = run_history.run_dir_for_scope(first)
    run_report.write_hash_manifest(folder)  # a report was written for it
    before = (folder / "run.json").read_bytes()
    rec.runs = [{"n": 2, "kind": "rewind", "result": "rewound", "loaded": True}]
    second = controller._save_row(rec, notify=False)
    assert second != first
    assert rec.run_id == second
    assert (folder / "run.json").read_bytes() == before
    assert run_report.verify_hash_manifest(folder).ok
    assert run_history.load_run(second).mode == "rewind"


def test_selecting_a_wal_file_watches_its_database(controller):
    rec = _rec()
    rec.changed.append(
        {"path": "/data/data/org.x/cookies.sqlite-wal", "state": "changed", "size": 9}
    )
    controller._rec = rec
    controller.select_file("/data/data/org.x/cookies.sqlite-wal", True)
    assert rec.selected == ["/data/data/org.x/cookies.sqlite"]
    assert controller.view.pulls == [("/data/data/org.x/cookies.sqlite", "after", 1)]


async def test_review_body_scrolls_to_the_last_result():
    from textual.containers import VerticalScroll

    rec = _rec()
    rec.runs = [{"n": 2, "kind": "rewind", "result": "rewound", "loaded": True}]

    class Many(FakeController):
        def results(self, rec):
            res = rewind.FileResult("/data/data/org.x/f", "v1", "v2")
            res.action_text = "\n".join(f"line {i}" for i in range(80))
            return {"files": [res], "flows": []}

    modal = ReviewModal(rec, Many())
    app = Host(modal)
    async with app.run_test(size=(200, 55)) as pilot:
        body = modal.query_one("#review-body", VerticalScroll)
        await until(pilot, lambda: body.max_scroll_y > 0)
        body.scroll_end(animate=False)
        await settle(pilot)
        assert body.scroll_y == body.max_scroll_y > 0


def test_load_timeout_with_the_device_offline_is_not_reported_as_unchanged(
    controller, monkeypatch
):
    from sandroid import services
    from sandroid.tui.controllers import recording_controller as rc

    class Emu:
        def load_snapshot(self, name, serial=None, **_kw):
            return False

    monkeypatch.setattr(services, "get_emulator_service", lambda: Emu())
    monkeypatch.setattr(rc, "_device_ready", lambda serial: False)
    deps = controller._deps(_rec(), None, replay=False)
    with pytest.raises(rewind.RewindStoppedError, match="state is unknown"):
        deps.load_snapshot("sandroid_rec_20261120_133600", "emulator-5560")
    monkeypatch.setattr(rc, "_device_ready", lambda serial: True)
    assert deps.load_snapshot("sandroid_rec_20261120_133600", "emulator-5560") is False


def test_start_point_load_resets_the_network_before_step_1(controller, monkeypatch):
    """N4-B2: a Rewind's load resets the network (and waits until it is
    back) through the shared step; a stop during the wait stops the run.
    """
    from sandroid import services
    from sandroid.services import emulator_service as es

    calls: list = []

    class Emu:
        def load_snapshot(self, name, serial=None, **kw):
            calls.append(("load", kw))
            return True

    def reset(serial, *, sleep=None, **kw):
        calls.append(("network", serial))
        sleep(0.01)  # the wait for the network to come back
        return True

    monkeypatch.setattr(services, "get_emulator_service", lambda: Emu())
    monkeypatch.setattr(es, "reset_network_after_load", reset)
    deps = controller._deps(_rec(), None, replay=True)
    assert deps.load_snapshot("sandroid_rec_20261120_133600", "emulator-5560")
    assert calls == [("load", {"reset_network": False}), ("network", "emulator-5560")]
    controller._state = "running"
    controller.stop_rewind()
    with pytest.raises(rewind.RewindStoppedError, match=r"^Replay stopped\.$"):
        deps.load_snapshot("sandroid_rec_20261120_133600", "emulator-5560")


def test_stop_reasons_are_the_real_ones(controller):
    """N4-B10: Stop records "stopped", a quit "stopped by quit", never
    "you pressed Esc"; the first reason wins.
    """
    deps = controller._deps(_rec(), None, replay=True)
    controller._state = "running"
    assert controller.stop_playback() is True  # the quit path
    controller.stop_rewind()  # a later Stop does not overwrite it
    assert deps.stop_reason() == "stopped by quit"
    controller._stop_reason = "stopped"
    assert deps.stop_reason() == "stopped"


def test_replay_waits_the_recorded_tail_not_the_after_copy(controller, monkeypatch):
    """N4-B6: the wait after the last step is your run's tail (last input
    to Stop), never the time until a file was selected in Review.
    """
    seen: dict = {}

    class Rep:
        def __init__(self, **kw):
            seen["tail"] = kw.get("tail_s")

        def run(self, steps):
            return {"steps": [], "stopped_at_step": None, "error": None}

    import sandroid.features.player as player_mod

    monkeypatch.setattr(player_mod, "StepReplayer", Rep)
    tap = {"src": "input", "kind": "tap", "seq": 3, "t": 100.0, "actor": "user",
           "data": {"x": 1, "y": 2}}  # fmt: skip
    monkeypatch.setattr(rewind, "lines_between", lambda *a, **k: [tap])
    monkeypatch.setattr(
        "sandroid.services.tracking_service.get_tracking",
        lambda: (_ for _ in ()).throw(RuntimeError("no tracking")),
    )
    rec = _rec()
    rec.stopped = 115.0
    rec.selected = ["/data/data/org.x/databases/c.sqlite"]
    rec.after_at = {"/data/data/org.x/databases/c.sqlite": 143.0}
    runner = type("R", (), {"start_seq": 9, "deps": type("D", (), {"shell": None})()})()
    controller._replay(rec, runner)
    assert seen["tail"] == pytest.approx(15.0)  # stop 115 - last tap 100


async def test_companion_rows_keep_their_own_names():
    rec = _rec()
    rec.changed = [
        {"path": "/data/data/org.x/c.sqlite", "state": "changed", "size": 98304},
        {"path": "/data/data/org.x/c.sqlite-wal", "state": "changed", "size": 7},
    ]
    rec.selected = ["/data/data/org.x/c.sqlite"]
    modal = ReviewModal(rec, FakeController())
    app = Host(modal)
    async with app.run_test(size=(160, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        modal.set_file_state("/data/data/org.x/c.sqlite", "After saved")
        await settle(pilot)
        sel = modal.query_one("#review-files", SelectionList)
        # Row 0 is the group header.
        prompts = [str(sel.get_option_at_index(i).prompt) for i in range(3)]
        assert "c.sqlite-wal" in prompts[2]
        assert "its database" in prompts[2]


def test_run_kind_and_stop_words_follow_the_phase(controller):
    """The running run is named Rewind or Replay (no "Play" wording)."""
    statuses: list[str | None] = []
    controller._status = statuses.append
    assert controller.run_kind is None
    controller._set_state("running")
    controller._run_replays = False
    assert controller.run_kind == "Rewind"
    controller.stop_rewind()
    assert statuses[-1] == "Stopping the rewind"
    controller._run_replays = True
    assert controller.run_kind == "Replay"
    controller.stop_rewind()
    assert statuses[-1] == "Stopping the replay"
    controller._set_state("idle")
    assert controller.run_kind is None


def test_a_diverged_replay_is_never_reported_as_success(controller, monkeypatch):
    from types import SimpleNamespace

    from sandroid.core import run_history
    from sandroid.tui.widgets import diffs_view
    from sandroid.tui.widgets.diffs_view import DiffsView

    saved: list = []
    monkeypatch.setattr(run_history, "save_run", saved.append)
    monkeypatch.setattr(
        "sandroid.core.timeline.timeline_folder", lambda: rewind.recordings_root()
    )
    why = "field reads 'sgelde', expected 'spiegel.de'"
    report = {
        "steps": [
            {"i": 1, "seq": 3, "what": 'typed "spiegel.de" into the address bar',
             "way": "diverged", "reason": why, "check": "diverged"},
        ],
        "stopped_at_step": None,
        "error": None,
        "diverged_at_step": 1,
        "diverged": f"step 1 of 1: {why}",
    }  # fmt: skip
    controller._deps = lambda rec, view, replay: rewind.RewindDeps(
        load_snapshot=lambda name, serial: True,
        shell=lambda cmd: "",
        pull=lambda path, role, rec_id, run: rewind.PullOutcome(f"v-{role}"),
        replay=lambda rec, runner: report,
        emit=lambda *a, **k: 1,
    )
    success: list[str] = []
    warnings: list[str] = []
    toasts: list[tuple[str, str]] = []
    controller._log_success = success.append
    controller._log_warning = warnings.append
    controller._notify = lambda message, severity: toasts.append((message, severity))
    rec = _rec()
    rec.selected = [rec.changed[0]["path"]]
    controller._rec = rec
    controller._state = "running"
    out = controller._rewind_worker(rec, True, controller.view)

    assert out["success"] is False
    assert out["result"] == "diverged"
    assert out["diverged_at_step"] == 1
    assert success == []
    assert any(f"The replay diverged at step 1 of 1: {why}" in w for w in warnings)
    assert all(sev == "warning" for _m, sev in toasts)
    assert not any("Done" in m for m, _sev in toasts)
    # run.json, the Review results and the Sessions lens say diverged
    record = saved[0]
    assert record.result == "diverged"
    assert record.rewind["diverged_at_step"] == 1
    assert "diverged at step 1" in record.rewind["note"]
    lines = next(iter(record.changed_files[0].values()))
    assert any(ln.startswith("Note: The replay diverged at step 1") for ln in lines)
    assert rec.runs[-1]["result"] == "diverged"
    summary = run_history._summary_from_record(record)
    assert summary["result"] == "diverged"
    problem = DiffsView._problem(SimpleNamespace(_facts={}), summary)
    assert problem == ("diverged", diffs_view._c("bad"))
    fake = SimpleNamespace(_short_path=DiffsView._short_path)
    sections = dict(DiffsView._rewind_sections(fake, record))
    assert why in sections["The replay diverged"].plain
    assert f"diverged: {why}" in sections["Replayed steps"].plain
    assert controller.review_dict(rec)["runs"][-1]["diverged_at_step"] == 1


async def test_review_results_say_the_replay_diverged():
    ctl = FakeController()
    rec = _rec()
    rec.runs = [
        {"n": 2, "kind": "rewind-replay", "result": "diverged",
         "diverged_at_step": 2, "diverged": "step 2 of 3: field text differs",
         "steps": [{"i": 2, "what": "typed 7 characters into password field",
                    "way": "diverged", "reason": "field text differs"}]},
    ]  # fmt: skip
    modal = ReviewModal(rec, ctl)
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)

        def text() -> str:
            return " ".join(
                str(w.render()) for w in modal.query("#review-results Static")
            )

        await until(pilot, lambda: "diverged" in text())
        body = text()
        assert "Results of the last Rewind + Replay (diverged at step 2)" in body
        assert "The replay diverged at step 2 of 3: field text differs" in body
        assert "diverged: field text differs" in body
        assert "Done" not in body


def test_unchecked_steps_are_never_reported_as_success(controller, monkeypatch):
    from types import SimpleNamespace

    from sandroid.core import run_history
    from sandroid.tui.widgets import diffs_view, timeline_lens
    from sandroid.tui.widgets.diffs_view import DiffsView

    saved: list = []
    monkeypatch.setattr(run_history, "save_run", saved.append)
    monkeypatch.setattr(
        "sandroid.core.timeline.timeline_folder", lambda: rewind.recordings_root()
    )
    report = {
        "steps": [
            {"i": 1, "seq": 3, "what": "tap 'spi' (View)", "way": "by position",
             "reason": "not found", "check": "unchecked"},
            {"i": 2, "seq": 4, "what": "tap at 539,1826 on spiegel.de",
             "way": "by position", "reason": "element off-screen",
             "check": "unchecked"},
        ],
        "stopped_at_step": None, "error": None, "diverged_at_step": None,
        "diverged": None, "unchecked_steps": [1, 2],
    }  # fmt: skip
    controller._deps = lambda rec, view, replay: rewind.RewindDeps(
        load_snapshot=lambda name, serial: True,
        shell=lambda cmd: "",
        pull=lambda path, role, rec_id, run: rewind.PullOutcome(f"v-{role}"),
        replay=lambda rec, runner: report,
        emit=lambda *a, **k: 1,
    )
    success: list[str] = []
    warnings: list[str] = []
    toasts: list[tuple[str, str]] = []
    controller._log_success = success.append
    controller._log_warning = warnings.append
    controller._notify = lambda message, severity: toasts.append((message, severity))
    rec = _rec()
    rec.selected = [rec.changed[0]["path"]]
    controller._rec = rec
    controller._state = "running"
    out = controller._rewind_worker(rec, True, controller.view)

    assert out["success"] is False
    assert out["result"] == "unchecked"
    assert out["unchecked_steps"] == [1, 2]
    assert success == []
    assert any(w.startswith("Replay done, 2 steps unchecked") for w in warnings)
    assert toasts
    assert all(sev == "warning" for _m, sev in toasts)
    record = saved[0]
    assert record.result == "unchecked"
    assert record.unchecked_count == 2
    assert record.rewind["result_words"] == "done, 2 steps unchecked"
    summary = run_history._summary_from_record(record)
    problem = DiffsView._problem(SimpleNamespace(_facts={}), summary)
    assert problem == ("done, 2 steps unchecked", diffs_view._c("warn"))
    fake = SimpleNamespace(_short_path=DiffsView._short_path)
    sections = dict(DiffsView._rewind_sections(fake, record))
    assert "done, 2 steps unchecked" in sections["Replay steps unchecked"].plain
    assert "by position (element off-screen), unchecked" in (
        sections["Replayed steps"].plain
    )
    assert controller.review_dict(rec)["runs"][-1]["unchecked_steps"] == [1, 2]
    # the timeline colours such a run line as a warning, a diverged one as bad
    row = SimpleNamespace(data={"result": "unchecked", "rec_id": "r"}, level="info")
    assert timeline_lens._run_failed(row)
    row = SimpleNamespace(data={"result": "replayed", "rec_id": "r"}, level="info")
    assert not timeline_lens._run_failed(row)


async def test_rewind_with_no_file_selected_asks_once():
    from sandroid.tui.modals.confirm_modal import ConfirmModal

    ctl = FakeController()
    rec = _rec()
    modal = ReviewModal(rec, ctl)
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        modal.query_one("#rewind-replay", Button).press()
        await until(pilot, lambda: isinstance(app.screen, ConfirmModal))
        text = " ".join(str(w.render()) for w in app.screen.query(Static))
        assert "No files selected: nothing will be compared. Go on?" in text
        assert ctl.rewinds == []
        await pilot.press("escape")  # Back: nothing starts
        await until(pilot, lambda: app.screen is modal)
        assert ctl.rewinds == []
        # asked once: the next press goes on at once
        modal.query_one("#rewind", Button).press()
        await until(pilot, lambda: ctl.rewinds == [False])


async def test_go_on_after_the_question_starts_the_rewind():
    from sandroid.tui.modals.confirm_modal import ConfirmModal

    ctl = FakeController()
    modal = ReviewModal(_rec(), ctl)
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        modal.query_one("#rewind", Button).press()
        await until(pilot, lambda: isinstance(app.screen, ConfirmModal))
        app.screen.query_one("#yes", Button).press()
        await until(pilot, lambda: ctl.rewinds == [False])


def test_sessions_say_how_many_changed_and_how_many_were_compared():
    from types import SimpleNamespace

    from sandroid.tui.widgets.diffs_view import DiffsView

    fake = SimpleNamespace(
        _facts={}, _problem=lambda s: None, divergence=lambda run_id: []
    )
    summary = {"run_id": "r1", "mode": "rewind-replay",
               "counts": {"changed": 0, "new": 0, "deleted": 0,
                          "recorded": 159, "compared": 0}}  # fmt: skip
    cell = DiffsView._changes_cell(fake, summary).plain
    assert cell == "159 changed, 0 compared"
    assert "no changes" not in cell
    summary["counts"].update(changed=2, compared=2)
    assert DiffsView._changes_cell(fake, summary).plain == "159 changed, 2 compared"
    # older runs (no recorded count) keep their words
    old = {"run_id": "r2", "counts": {"changed": 0}}
    assert DiffsView._changes_cell(fake, old).plain == "no changes"


# ---------------------------------------------------------------------------
# the next r removes old unpinned start points of the AVD
# ---------------------------------------------------------------------------


def _avd_with(tmp_path, names, size=1_000_000):
    avd = tmp_path / "avd" / "Dev3.avd"
    for name in names:
        folder = avd / "snapshots" / name
        folder.mkdir(parents=True)
        (folder / "ram.bin").write_bytes(b"\0" * size)
    return avd


def _old_recording(results, session, name, **sp):
    rec_id = "rec-" + name.removeprefix("sandroid_rec_").replace("_", "-")
    folder = results / session / "Dev3" / "recordings" / rec_id
    folder.mkdir(parents=True)
    rec = _rec()
    rec.rec_id = rec_id
    rec.start_point = {"name": name, "saved_ok": True, **sp}
    (folder / "recording.json").write_text(json.dumps(rec.to_dict(), default=str))


@pytest.fixture
def cleanup(controller, tmp_path, monkeypatch):
    from sandroid import services
    from sandroid.core import emulator, timeline

    results = tmp_path / "results"
    session = results / "now"
    session.mkdir(parents=True)
    deleted: list[tuple] = []
    logs: list[tuple[str, str]] = []

    class Emu:
        fail: set[str] = set()

        def delete_snapshot(self, name, serial=None):
            from sandroid.core.snapshot_policy import current_actor

            # The snapshot policy refuses start-point deletes by anyone else.
            assert current_actor()[0] == "rewind"
            deleted.append((name, serial))
            return name not in self.fail

    emu = Emu()
    monkeypatch.setattr(services, "get_emulator_service", lambda: emu)
    monkeypatch.setattr(timeline, "session_folder", lambda: session)
    monkeypatch.setattr(
        rewind, "recordings_root", lambda: session / "Dev3" / "recordings"
    )
    controller._log_info = lambda text: logs.append(("info", text))
    controller._log_warning = lambda text: logs.append(("warn", text))
    controller._ui = lambda fn, *a: fn(*a)
    return controller, results, emulator, emu, deleted, logs


def test_old_unpinned_start_points_are_removed_pinned_and_foreign_kept(
    cleanup, tmp_path, monkeypatch
):
    controller, results, emulator, _emu, deleted, logs = cleanup
    old, pinned, imported, new = (
        "sandroid_rec_20261101_090000",
        "sandroid_rec_20261102_090000",
        "sandroid_rec_20261103_090000",
        "sandroid_rec_20261120_140000",
    )
    avd = _avd_with(tmp_path, [old, pinned, imported, new, "clean_8g", "default_boot"])
    monkeypatch.setattr(emulator, "avd_dir", lambda name: avd)
    _old_recording(results, "s1", old)
    _old_recording(results, "s1", pinned, pinned=True)
    _old_recording(results, "s2", imported, pinned=True, imported=True)
    rec = _rec()
    rec.avd = "Dev3"
    rec.start_point = {"name": new, "saved_ok": True}
    rewind.save_recording(rec)
    assert controller._remove_old_start_points(rec) == 1
    assert deleted == [(old, "emulator-5560")]
    assert logs == [("info", "Removed 1 old start point (1 MB)")]


def test_an_unreadable_recording_keeps_the_start_points_it_names(
    cleanup, tmp_path, monkeypatch
):
    controller, results, emulator, _emu, deleted, _logs = cleanup
    name = "sandroid_rec_20261101_090000"
    avd = _avd_with(tmp_path, [name])
    monkeypatch.setattr(emulator, "avd_dir", lambda n: avd)
    folder = results / "s1" / "Dev3" / "recordings" / "rec-1"
    folder.mkdir(parents=True)
    (folder / "recording.json").write_text('{"start_point": {"name": "' + name)
    rec = _rec()
    rec.avd = "Dev3"
    rec.start_point = {"name": "sandroid_rec_20261120_140000", "saved_ok": True}
    rewind.save_recording(rec)
    assert controller._remove_old_start_points(rec) == 0
    assert deleted == []


def test_a_failed_delete_is_one_plain_line_and_never_blocks(
    cleanup, tmp_path, monkeypatch
):
    controller, _results, emulator, emu, deleted, logs = cleanup
    a, b = "sandroid_rec_20261101_090000", "sandroid_rec_20261102_090000"
    avd = _avd_with(tmp_path, [a, b])
    monkeypatch.setattr(emulator, "avd_dir", lambda n: avd)
    emu.fail = {a}
    rec = _rec()
    rec.avd = "Dev3"
    rec.start_point = {"name": "sandroid_rec_20261120_140000", "saved_ok": True}
    rewind.save_recording(rec)
    assert controller._remove_old_start_points(rec) == 1
    assert [n for n, _s in deleted] == [a, b]
    assert logs[0] == ("info", "Removed 1 old start point (1 MB)")
    assert logs[1][0] == "warn"
    assert a in logs[1][1]
    assert "recording goes on" in logs[1][1]


def test_nothing_is_removed_when_the_new_start_point_did_not_save(
    controller, monkeypatch
):
    from sandroid import services

    class Emu:
        def create_snapshot(self, name, serial=None):
            return False

        def delete_snapshot(self, name, serial=None):
            raise AssertionError("nothing may be deleted")

    started: list = []
    monkeypatch.setattr(services, "get_emulator_service", lambda: Emu())
    monkeypatch.setattr(rewind, "disk_problem", lambda _f: None)
    monkeypatch.setattr(controller, "_active_device_name", lambda: "Dev3")
    monkeypatch.setattr(
        controller, "_start_cleanup", lambda rec, prev: started.append(rec)
    )
    controller._state = "saving"
    assert controller._start_worker(_rec())["success"] is False
    assert started == []
    # and the cleanup itself does nothing without a saved start point
    rec = _rec()
    rec.start_point = {"name": None, "saved_ok": False}
    assert controller._remove_old_start_points(rec) == 0


def test_unknown_pinned_flags_delete_nothing(cleanup, tmp_path, monkeypatch):
    from sandroid.core import timeline

    controller, results, emulator, _emu, deleted, _logs = cleanup
    avd = _avd_with(tmp_path, ["sandroid_rec_20261101_090000"])
    monkeypatch.setattr(emulator, "avd_dir", lambda n: avd)
    rec = _rec()
    rec.avd = "Dev3"
    rec.start_point = {"name": "sandroid_rec_20261120_140000", "saved_ok": True}
    # the current recording is not saved where the scan looks: unknown layout
    assert controller._remove_old_start_points(rec) == 0
    rewind.save_recording(rec)
    # no session folder at all
    monkeypatch.setattr(timeline, "session_folder", lambda: None)
    assert controller._remove_old_start_points(rec) == 0
    # no serial: never the console of whatever device is current
    monkeypatch.setattr(timeline, "session_folder", lambda: results / "now")
    rec.serial = None
    assert controller._remove_old_start_points(rec) == 0
    assert deleted == []


_VOLATILE = {
    "field": "cookies, row name=sid, column expiry",
    "your_run": "1795136440",
    "replay": "1795140033",
    "rule": "same distance from its run",
}


def _volatile_result(path: str) -> rewind.FileResult:
    res = rewind.FileResult(path, "v1", "v2", "v3", "+ a", "+ b", rewind.VOLATILE)
    res.compared = "field by field"
    res.volatile = [dict(_VOLATILE)]
    return res


async def test_review_shows_volatile_fields_in_the_warning_colour():
    class Results(FakeController):
        def results(self, rec):
            vol = _volatile_result(rec.selected[0])
            byte = rewind.FileResult(rec.selected[1], "v1", "v2", "v3", "x", "y",
                                     rewind.DIFFERENT, compared="byte for byte")  # fmt: skip
            return {"files": [vol, byte], "flows": []}

    rec = _rec()
    rec.selected = [rec.changed[0]["path"], rec.changed[1]["path"]]
    rec.runs = [{"n": 2, "kind": "rewind-replay", "result": "replayed"}]
    modal = ReviewModal(rec, Results())
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await until(pilot, lambda: modal.query("#review-results .verdict-volatile"))
        volatile = [str(w.render()) for w in modal.query(".verdict-volatile")]
        assert rewind.VOLATILE in volatile
        listed = " ".join(volatile)
        assert "1795136440 in your run, 1795140033 in the replay" in listed
        assert "(same distance from its run)" in listed
        different = [str(w.render()) for w in modal.query(".verdict-different")]
        assert rewind.DIFFERENT in different
        body = " ".join(str(w.render()) for w in modal.query("#review-results Static"))
        assert rewind.BYTE_WORDS in body


def test_volatile_verdicts_reach_run_json_recording_json_and_the_ai(
    controller, monkeypatch
):
    from types import SimpleNamespace

    from sandroid.core import run_history
    from sandroid.tui.widgets import diffs_view
    from sandroid.tui.widgets.diffs_view import DiffsView

    saved: list = []
    monkeypatch.setattr(run_history, "save_run", saved.append)
    monkeypatch.setattr(
        "sandroid.core.timeline.timeline_folder", lambda: rewind.recordings_root()
    )
    readers: list[str] = []
    monkeypatch.setattr(
        rewind,
        "hidden_texts",
        lambda rec, reader="ui": readers.append(reader) or frozenset(),
    )
    monkeypatch.setattr(
        rewind, "file_result", lambda rec, path, **kw: _volatile_result(path)
    )
    rec = _rec()
    rec.selected = [rec.changed[0]["path"]]
    rec.runs = [{"n": 2, "kind": "rewind-replay", "result": "replayed"}]
    controller._save_row(rec, notify=False)

    path = rec.selected[0]
    record = saved[0]
    assert record.verdicts == {path: rewind.VOLATILE}
    assert record.rewind["volatile"] == {path: [_VOLATILE]}
    assert any(
        "same distance from its run" in ln for ln in record.changed_files[0][path]
    )
    stored = json.loads(rewind.save_recording(rec).read_text())
    assert stored["runs"][-1]["verdicts"] == {path: rewind.VOLATILE}
    fake = SimpleNamespace(_short_path=DiffsView._short_path)
    body = dict(DiffsView._rewind_sections(fake, record))["What your action changed"]
    assert any(
        span.style == diffs_view._c("warn")
        and rewind.VOLATILE in body.plain[span.start : span.end]
        for span in body.spans
    )

    ai = controller.review_dict(rec)
    (entry,) = ai["results"]
    assert entry["verdict"] == rewind.VOLATILE
    assert entry["volatile_fields"] == [_VOLATILE]
    assert entry["compared"] == "field by field"
    assert ai["runs"][-1]["verdicts"] == {path: rewind.VOLATILE}
    assert readers == ["any", "ai"]


_COOKIE = '{"meta.wikimedia.org":["WMF-Uniq=abc[/b]","[bold]x"]}'


def test_markup_helpers_show_device_text_literally():
    """N4-B1: ``rich.markup.escape`` leaves ``["`` alone; Textual reads it as
    a tag (``MarkupError``). The helpers keep any text literal.
    """
    from textual.content import Content

    from sandroid.tui.utils.markup import escape, plain

    for text in (_COOKIE, '["', "[Foo=bar]", "a\\[b]", "C:\\x\\", "[$var]"):
        assert Content.from_markup(escape(text)).plain.rstrip("\u200b") == text
        assert (
            Content.from_markup(f"[b]{escape(text)}[/b]").plain.rstrip("\u200b") == text
        )
        assert plain(text).plain == text


async def test_review_with_brackets_and_quotes_in_the_diff_does_not_crash():
    """N4-B1: a cookie_map value ``{"meta.wikimedia.org":["WMF-Uniq=...``
    in the diff, the error, a request body and the name crashed Sandroid.
    """

    class Results(FakeController):
        def results(self, rec):
            res = rewind.FileResult(rec.selected[0], "v1", "v2", "v3",
                                    f"+ {_COOKIE}", f"+ {_COOKIE}",
                                    rewind.DIFFERENT)  # fmt: skip
            res.only_run = [_COOKIE]
            res.note = _COOKIE
            return {"files": [res], "flows": []}

    rec = _rec()
    rec.name = _COOKIE
    rec.note = _COOKIE
    rec.selected = [rec.changed[0]["path"]]
    rec.runs = [{"n": 2, "kind": "rewind-replay", "result": "replayed",
                 "error": _COOKIE,
                 "steps": [{"i": 1, "what": _COOKIE, "way": "failed",
                            "reason": _COOKIE}]}]  # fmt: skip
    modal = ReviewModal(rec, Results())
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await until(pilot, lambda: modal.query("#review-results .review-warn"))
        await settle(pilot)
        modal.set_progress(_COOKIE)
        await settle(pilot)
        body = " ".join(str(w.render()) for w in modal.query("#review-results Static"))
        assert _COOKIE in body
        assert _COOKIE in str(modal.query_one("#review-progress", Static).render())
        assert app.is_running


def test_a_notice_with_invalid_markup_is_shown_as_plain_text(monkeypatch):
    """N4-B1 safety net: ``notify(f"Failed: {exc}")`` with ``["`` in the
    exception must not raise ``MarkupError`` when the toast renders.
    """
    from textual.app import App

    from sandroid.tui.app import SandroidTUI

    seen: list[tuple[str, bool]] = []
    monkeypatch.setattr(
        App, "notify", lambda self, message, **kw: seen.append((message, kw["markup"]))
    )
    app = SandroidTUI.__new__(SandroidTUI)
    app.notify(f"Failed: {_COOKIE}")
    app.notify("[b]bold[/b] fine")
    app.notify("x", markup=False)
    assert seen == [(f"Failed: {_COOKIE}", False), ("[b]bold[/b] fine", True),
                    ("x", False)]  # fmt: skip


def test_deselect_unwatches_only_what_review_watched(controller):
    """N4-B5: a deselected file stayed ★ watched in the watchlist."""
    rec = _rec()
    controller._rec = rec
    mine, theirs = rec.changed[0]["path"], rec.changed[1]["path"]
    controller.view.watched.append(theirs)  # watched before Review
    controller.select_file(mine, True)
    controller.select_file(theirs, True)
    controller.select_file(mine, False)
    controller.select_file(theirs, False)
    assert controller.view.watched == [theirs, theirs]  # add_path again, kept
    assert mine not in controller.view.watched


async def test_first_click_on_the_unfocused_file_list_selects_that_row():
    """N4-B5: the focus border appeared between press and release and
    shifted the rows: the click selected the row above.
    """
    ctl = FakeController()
    modal = ReviewModal(_rec(), ctl)
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        files = modal.query_one("#review-files", SelectionList)
        modal.query_one("#review-name").focus()
        await settle(pilot)
        assert not files.has_focus
        await pilot.click(files, offset=(4, 2))  # the second file (0: header)
        await until(pilot, lambda: ctl.selected)
        assert ctl.selected == [("/data/data/org.x/files/new.json", True)]


# ---------------------------------------------------------------------------
# whole device lists: r without an app, owners, scope and groups in Review
# ---------------------------------------------------------------------------


def _device_rec() -> rewind.Recording:
    rec = _rec(requests=False)
    rec.owners = {"10100": ["org.x"], "10200": ["com.other"]}
    rec.custom_paths = ["/sdcard/Download"]
    rec.monitor_on = rec.monitor_on_stop = False
    rec.changed = [
        {"path": "/data/data/org.x/files/a", "state": "changed", "uid": 10100,
         "detail": "time unchanged", "written_by": ["org.x:sync"]},
        {"path": "/data/system/packages.xml", "state": "changed", "uid": 1000},
        {"path": "/data/data/com.other/c", "state": "new", "uid": 10200},
        {"path": "/sdcard/Download/d.pdf", "state": "new", "uid": 1023},
    ]  # fmt: skip
    return rec


def test_r_needs_no_app_and_never_starts_the_monitor(controller, monkeypatch):
    from types import SimpleNamespace

    from sandroid import services

    monkeypatch.setattr(
        controller, "_active_device", lambda: SimpleNamespace(serial="emulator-5560")
    )
    monkeypatch.setattr(
        services,
        "get_spotlight_service",
        lambda: SimpleNamespace(get_effective_package=lambda: None),
    )
    problem, device, pkg = controller._start_problem()
    assert problem is None
    assert pkg is None
    assert device.serial == "emulator-5560"
    import inspect

    from sandroid.tui.controllers.recording_controller import RecordingController

    assert "ensure_monitor" not in inspect.signature(RecordingController).parameters


def test_file_list_reads_owners_in_the_same_call_and_warns_when_short(
    controller, monkeypatch
):
    calls: list = []
    out = (
        "5|10|t|c|7|10100|660|/data/data/org.x/files/a\n"
        "--sandroid-owners--\n"
        "org.x 10100 0 /data/user/0/org.x default 3003\n"
    )

    def shell(serial, timeout=60):
        def run(cmd):
            calls.append((cmd, timeout))
            return out

        return run

    monkeypatch.setattr(type(controller), "_shell", staticmethod(shell))
    warnings: list[str] = []
    controller._log_warning = warnings.append
    rec = _rec()
    rewind.recording_dir(rec.rec_id).mkdir(parents=True)  # _begin_capture does
    facts = controller._file_list(rec, "files_start.tsv")
    assert set(facts) == {"/data/data/org.x/files/a"}
    assert rec.owners == {"10100": ["org.x"]}
    (cmd, timeout), (app_cmd, _timeout) = calls
    assert timeout == 180
    assert cmd.startswith(rewind.file_list_command())
    assert rewind.PACKAGES_LIST_COMMAND in cmd
    # Short (no root): the app's own folders are listed too, and it says so.
    assert app_cmd == rewind.app_dirs_list_command("org.x")
    assert any(
        "adb may not run as root" in w and "app's own folders" in w for w in warnings
    )
    kept = rewind.recording_dir(rec.rec_id) / "files_start.tsv"
    assert rewind.list_version(kept) == 2


def test_a_short_list_adds_the_apps_own_folders(controller, monkeypatch):
    """No adb root: /data lists almost nothing, but shared storage is
    readable -- the app's folders there still reach Review.
    """
    media = "/sdcard/Android/media/org.x/photo.jpg"
    answers = [
        "--sandroid-owners--\n",
        f"5|10|t|c|9|10100|660|{media}\n",
    ]
    monkeypatch.setattr(
        type(controller),
        "_shell",
        staticmethod(lambda serial, timeout=60: lambda cmd: answers.pop(0)),
    )
    rec = _rec()
    rewind.recording_dir(rec.rec_id).mkdir(parents=True)
    assert set(controller._file_list(rec, "files_start.tsv")) == {media}
    # Without an app there is nothing to add.
    answers[:] = [""]
    rec.pkg = ""
    assert controller._file_list(rec, "files_stop.tsv") == {}
    assert answers == []


def test_begin_capture_copies_custom_paths_and_the_monitor_state(
    controller, monkeypatch
):
    from types import SimpleNamespace

    _capture_fakes(controller, monkeypatch, [{}, {}])
    controller._get_task_service = lambda: SimpleNamespace(
        register=lambda **_k: None,
        unregister=lambda _n: None,
        is_running=lambda name: name == "monitor",
    )
    controller._custom_paths = lambda: ["/sdcard/Download"]
    old = _rec()
    old.rec_id = "rec-0"
    controller._start_facts = {"rec-0": {}, "rec-old": {}}
    controller._rec = old
    rec = _rec()
    rec.rec_id = "rec-9"
    assert controller._begin_capture(rec) is None
    assert rec.custom_paths == ["/sdcard/Download"]
    assert rec.monitor_on is True
    # Older recordings' lists are dropped; the previous one may still refresh.
    assert set(controller._start_facts) == {"rec-0", "rec-9"}


def test_a_recording_started_before_whole_device_lists_diffs_its_app_folders(
    controller, monkeypatch
):
    rec = _rec()
    folder = rewind.recording_dir(rec.rec_id)
    folder.mkdir(parents=True)
    (folder / "files_start.tsv").write_text("1\t1\tt\t/data/data/org.x/a\n")
    rec.file_lists["start"] = "files_start.tsv"
    stop = {
        "/data/data/org.x/a": rewind.FileFact(2, 2, "t2", "c", 1, 10100, "660"),
        "/data/system/x": rewind.FileFact(1, 1, "t", "c", 2, 1000, "600"),
    }
    monkeypatch.setattr(controller, "_file_list", lambda r, name: stop)
    monkeypatch.setattr(rewind, "lines_between", lambda *a, **k: [])
    controller._collect_changes(rec, "files_stop.tsv")
    assert [(e["path"], e["state"]) for e in rec.changed] == [
        ("/data/data/org.x/a", "changed")
    ]


def test_ai_review_is_scoped_capped_and_counted(controller, monkeypatch):
    rec = _device_rec()
    out = controller.review_dict(rec)
    assert out["scope"] == "app"
    assert [e["path"] for e in out["changed_files"]] == ["/data/data/org.x/files/a"]
    assert out["changed_files"][0]["owner"] == "the app"
    assert (out["changed_files_in_scope"], out["changed_files_total"]) == (1, 4)
    assert out["hidden_by_scope"] == 3
    assert any("scope='device'" in n for n in out["notes"])
    assert any("Monitor was off" in n for n in out["notes"])
    whole = controller.review_dict(rec, scope="device")
    assert [g["files"] for g in whole["groups"]] == [1, 1, 1, 1]
    monkeypatch.setattr(type(controller), "AI_ROWS", 2)
    capped = controller.review_dict(rec, scope="device")
    assert len(capped["changed_files"]) == 2
    assert any("first 2 of 4" in n for n in capped["notes"])
    rec.pkg = None
    assert controller.review_dict(rec)["scope"] == "device"


async def test_review_groups_rows_and_filters_by_scope():
    from textual.widgets import Select

    rec = _device_rec()
    modal = ReviewModal(rec, FakeController())
    app = Host(modal)
    async with app.run_test(size=(160, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await settle(pilot)
        files = modal.query_one("#review-files", SelectionList)

        def prompts() -> list[str]:
            return [
                str(files.get_option_at_index(i).prompt)
                for i in range(files.option_count)
            ]

        shown = prompts()
        assert shown[0] == "In the app's folders (1)"
        assert "changed, time unchanged" in shown[1]
        assert "written by org.x:sync" in shown[1]
        assert files.get_option_at_index(0).disabled
        more = str(modal.query_one("#files-more", Static).render())
        assert (
            more == "3 more files changed elsewhere on the device (Show: Whole device)"
        )
        monitor = str(modal.query_one("#review-monitor", Static).render())
        assert monitor == "Monitor was off: which process wrote a file is not shown."
        modal.query_one("#review-scope", Select).value = "device"
        await until(pilot, lambda: files.option_count == 8)
        shown = prompts()
        assert "Elsewhere on the device: Android system (1)" in shown
        assert "Elsewhere on the device: other app com.other (1)" in shown
        assert any("shared storage" in p for p in shown)
        assert not modal.query_one("#files-more", Static).display
        modal.query_one("#review-scope", Select).value = "custom"
        await until(pilot, lambda: files.option_count == 2)
        assert "d.pdf" in prompts()[1]
        rec.custom_paths = []
        modal.query_one("#review-scope", Select).value = "device"
        await until(pilot, lambda: files.option_count == 8)
        modal.query_one("#review-scope", Select).value = "custom"
        await until(pilot, lambda: not files.display)
        hint = str(modal.query_one("#files-hint", Static).render())
        assert hint == "No custom paths set."


async def test_review_without_an_app_shows_the_whole_device():
    from textual.widgets import Select

    rec = _device_rec()
    rec.pkg = None
    modal = ReviewModal(rec, FakeController())
    app = Host(modal)
    async with app.run_test(size=(160, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await settle(pilot)
        scope = modal.query_one("#review-scope", Select)
        assert scope.value == "device"
        assert [v for _w, v in modal._scope_options()] == ["custom", "device"]
        files = modal.query_one("#review-files", SelectionList)
        first = str(files.get_option_at_index(0).prompt)
        assert "In the app's folders" not in first


async def test_esc_closes_an_open_show_list_before_the_review():
    from textual.widgets import Select

    ctl = FakeController()
    modal = ReviewModal(_device_rec(), ctl)
    app = Host(modal)
    async with app.run_test(size=(160, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        scope = modal.query_one("#review-scope", Select)
        scope.expanded = True
        await settle(pilot)
        modal.action_cancel()
        await settle(pilot)
        assert app.screen is modal
        assert not scope.expanded
        assert not ctl.closed
        modal.action_cancel()
        await until(pilot, lambda: app.screen is not modal)
        assert ctl.closed


async def test_review_head_says_when_the_start_point_is_gone():
    rec = _rec()
    rec.start_point = {"name": "sandroid_rec_20261120_133600", "saved_ok": False,
                       "deleted": True}  # fmt: skip
    modal = ReviewModal(rec, FakeController())
    app = Host(modal)
    async with app.run_test(size=(140, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        head = str(modal.query_one("#review-head", Static).render())
        assert "start point gone, cannot rewind" in head


def test_renaming_in_review_renames_the_sessions_row(controller, monkeypatch):
    from sandroid.core import run_history

    labels: list = []
    monkeypatch.setattr(
        run_history,
        "update_label",
        lambda run_id, label: labels.append((run_id, label)),
    )
    saves: list[tuple[str, str]] = []
    real_save = rewind.save_recording
    monkeypatch.setattr(
        rewind,
        "save_recording",
        lambda rec: saves.append((threading.current_thread().name, rec.name))
        or real_save(rec),
    )
    rec = _rec()
    controller._rec = rec
    controller.rename("Login")  # not saved yet: no row to rename
    rec.run_id = "20261123_100000_aaaaaa"
    controller.rename("Login flow")
    assert labels == [("20261123_100000_aaaaaa", "Login flow")]
    # recording.json is written by the rename worker, not by rename itself.
    assert [name for _t, name in saves] == ["Login", "Login flow"]
    assert controller.spawned == ["rewind_rename", "rewind_rename"]
    assert rewind.load_recording(rec.rec_id).name == "Login flow"


def test_rename_writes_nothing_on_the_ui_thread(controller, monkeypatch):
    """Each key only queues the newest name; the one worker saves."""
    pending: list = []
    controller._spawn = lambda fn, name: pending.append(fn)
    saves: list[str] = []
    monkeypatch.setattr(rewind, "save_recording", lambda rec: saves.append(rec.name))
    rec = _rec()
    controller._rec = rec
    for name in ("L", "Lo", "Log"):
        controller.rename(name)
    assert saves == []
    assert len(pending) == 1
    pending[0]()
    assert saves == ["Log"]


def test_a_recording_saves_while_a_worker_adds_copies():
    """Saving never fails on "dictionary changed size": set_role waits for
    the copy, and a copy that still meets a change is taken again.
    """
    rec = _rec()
    stop = threading.Event()

    def grow() -> None:
        i = 0
        while not stop.is_set():
            rec.set_role(f"/data/data/org.x/f{i}", "after_replay", f"v{i}", i)
            i += 1

    worker = threading.Thread(target=grow, daemon=True)
    worker.start()
    try:
        for _ in range(50):
            rewind.save_recording(rec)
    finally:
        stop.set()
        worker.join(5)
    assert rewind.load_recording(rec.rec_id) is not None


def test_a_deleted_sessions_row_does_not_come_back(controller, monkeypatch):
    from sandroid.core import run_history

    monkeypatch.setattr(
        "sandroid.core.timeline.timeline_folder", lambda: rewind.recordings_root()
    )
    rec = _rec()
    run_id = controller._save_row(rec, notify=False)
    assert run_history.load_run(run_id)
    run_history.delete_run(run_id)  # Sessions: deleted by the user
    assert run_history.was_deleted(run_id)
    rec.runs = [{"n": 2, "kind": "rewind", "result": "rewound", "loaded": True}]
    assert controller._save_row(rec, notify=False) is None
    assert run_history.load_index() == []
    assert rec.run_id == run_id
    # recording.json is still saved.
    assert rewind.load_recording(rec.rec_id).runs[-1]["n"] == 2


def test_the_row_carries_the_latest_runs_verdicts(controller, monkeypatch):
    from sandroid.core import run_history

    saved: list = []
    monkeypatch.setattr(run_history, "save_run", saved.append)
    monkeypatch.setattr(
        "sandroid.core.timeline.timeline_folder", lambda: rewind.recordings_root()
    )
    path = "/data/data/org.x/databases/c.sqlite"
    monkeypatch.setattr(
        controller,
        "results",
        lambda rec, reader="ui": {
            "files": [SimpleNamespace(path=path, verdict=rewind.SAME, volatile=None)],
            "flows": [],
        },
    )
    monkeypatch.setattr(rewind, "result_lines", lambda fr: ["same"])
    rec = _rec()
    rec.runs = [{"n": 2, "kind": "rewind-replay", "result": "replayed"}]
    run_id = controller._save_row(rec, notify=False)
    row = saved[-1]
    assert row.verdicts == {path: rewind.SAME}
    assert row.rewind["runs"][-1]["verdicts"] == {path: rewind.SAME}
    assert rec.runs[-1]["run_id"] == run_id


def test_the_ai_review_caps_requests_and_run_verdicts(controller):
    rec = _rec(requests=False)
    rec.requests = [
        {"kind": "flow", "method": "GET", "host": "h", "path": f"/{i}"}
        for i in range(controller.AI_ROWS + 5)
    ]
    verdicts = {f"/data/data/org.x/f{i}": rewind.SAME for i in range(250)}
    verdicts["/data/data/org.x/odd"] = rewind.DIFFERENT
    rec.runs = [{"n": 2, "kind": "rewind", "result": "rewound",
                 "verdicts": verdicts}]  # fmt: skip
    controller.results = lambda rec, reader="ui": {"files": [], "flows": []}
    out = controller.review_dict(rec)
    assert len(out["requests"]) == controller.AI_ROWS
    assert out["requests_total"] == controller.AI_ROWS + 5
    (run,) = out["runs"]
    assert len(run["verdicts"]) == controller.AI_ROWS
    assert run["verdicts_total"] == 251
    assert run["verdict_counts"] == {rewind.SAME: 250, rewind.DIFFERENT: 1}
    assert any("requests are listed" in n for n in out["notes"])
    assert any("verdicts_total" in n for n in out["notes"])


def test_stop_from_the_chat_builds_the_review_once(controller, monkeypatch):
    calls: list = []
    real = controller.review_dict
    monkeypatch.setattr(
        controller,
        "review_dict",
        lambda rec=None, scope=None: calls.append(scope) or real(rec, scope=scope),
    )
    monkeypatch.setattr(controller, "_collect_changes", lambda rec, name: None)
    monkeypatch.setattr(controller, "_save_row", lambda rec, notify=True: None)
    monkeypatch.setattr(controller, "_late_writes", lambda rec, wait=None: None)
    controller._rec = _rec()
    controller._state = "recording"
    out = controller.stop_recording_chat(scope="device")
    assert out["success"] is True
    assert out["scope"] == "device"
    assert calls == ["device"]


# ---------------------------------------------------------------------------
# repeat runs: "changed in N of M runs"
# ---------------------------------------------------------------------------


def test_a_replays_file_lists_skip_owners_and_follow_an_old_first_list(
    controller, monkeypatch
):
    calls: list[str] = []
    out = (
        "5|10|t|c|7|10100|660|/data/data/org.x/files/a\n"
        "5|10|t|c|8|1000|600|/data/system/x\n"
    )

    def shell(serial, timeout=60):
        return lambda cmd: calls.append(cmd) or out

    monkeypatch.setattr(type(controller), "_shell", staticmethod(shell))
    warnings: list[str] = []
    controller._log_warning = warnings.append
    rec = _rec()
    folder = rewind.recording_dir(rec.rec_id)
    folder.mkdir(parents=True)
    assert set(controller._replay_list(rec, "start", 2)) == {
        "/data/data/org.x/files/a",
        "/data/system/x",
    }
    assert (folder / "files_run2_start.tsv").is_file()
    assert controller._replay_list(rec, "end", 2) is not None
    assert (folder / "files_run2.tsv").is_file()
    assert all(rewind.PACKAGES_LIST_COMMAND not in c for c in calls)
    assert warnings == []  # a short list warns at the recording only
    # A first list of the app's folders only (older recording): the same.
    (folder / "files_start.tsv").write_text("1\t1\tt\t/data/data/org.x/files/a\n")
    rec.file_lists["start"] = "files_start.tsv"
    assert set(controller._replay_list(rec, "end", 3)) == {"/data/data/org.x/files/a"}


def test_each_replay_adds_a_run_and_the_row_carries_the_counts(controller, monkeypatch):
    from sandroid.core import run_history

    saved: list = []
    monkeypatch.setattr(run_history, "save_run", saved.append)
    monkeypatch.setattr(
        "sandroid.core.timeline.timeline_folder", lambda: rewind.recordings_root()
    )
    replay_lines = [
        {"src": "net", "kind": "flow", "seq": 50, "t": 1000.0, "ref": {"id": "a"},
         "data": {"method": "POST", "host": "c.example", "path": "/v1"}},
    ]  # fmt: skip
    monkeypatch.setattr(controller, "_replay_lines", lambda rec, run: replay_lines)
    sqlite = "/data/data/org.x/databases/c.sqlite"
    lists = {
        "start": {sqlite: rewind.FileFact(1, 1, "a")},
        "end": {sqlite: rewind.FileFact(2, 2, "b")},
    }
    controller._deps = lambda rec, view, replay: rewind.RewindDeps(
        load_snapshot=lambda name, serial: True,
        shell=lambda cmd: "",
        pull=lambda path, role, rec_id, run: rewind.PullOutcome(f"v-{role}"),
        replay=lambda rec, runner: {"steps": []},
        emit=lambda *a, **k: 1,
        list_files=lambda stage, run: lists[stage],
    )
    rec = _rec()
    rec.selected = [sqlite]
    controller._rec = rec
    for _ in range(2):
        controller._state = "running"
        assert controller._rewind_worker(rec, True, controller.view)["success"]
    assert [r["n"] for r in rec.runs] == [2, 3]
    assert rec.runs[-1]["request_keys"] == ["POST c.example /v1"]
    assert rec.versions[sqlite]["after_replay"] == ["v-after_replay"] * 2
    assert rec.replay_runs_of(sqlite) == [2, 3]
    counts = saved[-1].rewind["counts"]
    assert counts["runs"] == 3
    assert counts["files"] == {sqlite: 3, "/data/data/org.x/files/new.json": 1}
    assert counts["requests"] == {"POST c.example /v1": 3}
    ai = controller.review_dict(rec)
    assert ai["run_counts"] == {"runs": 3, "left_out": []}
    assert {r["path"]: r["changed_in_runs"] for r in ai["changed_files"]} == {
        sqlite: 3,
        "/data/data/org.x/files/new.json": 1,
    }
    assert ai["requests"][0]["seen_in_runs"] == 3
    from types import SimpleNamespace

    from sandroid.tui.widgets.diffs_view import DiffsView

    fake = SimpleNamespace(_short_path=DiffsView._short_path)
    sections = dict(DiffsView._rewind_sections(fake, saved[-1]))
    assert sections["Runs"].plain == "3"


def _counted_rec() -> rewind.Recording:
    rec = _rec()
    rec.runs = [
        {"n": 2, "kind": "rewind-replay", "result": "replayed",
         "changed_paths": ["/data/data/org.x/databases/c.sqlite"],
         "request_keys": []},
        {"n": 3, "kind": "rewind-replay", "result": "diverged",
         "diverged_at_step": 2},
    ]  # fmt: skip
    return rec


async def test_review_counts_runs_and_filters_by_them():
    from textual.widgets import Select

    modal = ReviewModal(_counted_rec(), FakeController())
    app = Host(modal)
    async with app.run_test(size=(160, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await settle(pilot)
        files = modal.query_one("#review-files", SelectionList)

        def prompts() -> list[str]:
            return [
                str(files.get_option_at_index(i).prompt)
                for i in range(files.option_count)
            ]

        shown = prompts()
        assert "changed in 2 of 2 runs" in shown[1]
        assert "changed in 1 of 2 runs" in shown[2]
        counts = str(modal.query_one("#review-counts", Static).render())
        assert "2 runs: yours and 1 replay." in counts
        assert "Replay 2 diverged at step 2: left out of the counts." in counts
        reqs = modal.query_one("#review-requests", SelectionList)
        assert "seen in 1 of 2 runs" in str(reqs.get_option_at_index(0).prompt)
        runs = modal.query_one("#review-runs", Select)
        assert runs.display
        runs.value = "every"
        await until(pilot, lambda: files.option_count == 2)
        assert "c.sqlite" in prompts()[1]
        more = str(modal.query_one("#files-more", Static).render())
        assert more == "1 more file not shown (Runs: in every run)"
        assert reqs.option_count == 0
        runs.value = "not_every"
        await until(pilot, lambda: "new.json" in prompts()[-1])
        assert files.option_count == 2
        assert reqs.option_count == 1


async def test_review_with_one_run_shows_no_counts():
    modal = ReviewModal(_rec(), FakeController())
    app = Host(modal)
    async with app.run_test(size=(160, 50)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await settle(pilot)
        files = modal.query_one("#review-files", SelectionList)
        assert all(
            "runs" not in str(files.get_option_at_index(i).prompt)
            for i in range(files.option_count)
        )
        assert not modal.query_one("#review-runs").display
        assert not modal.query_one("#review-counts", Static).display


async def test_still_filling_names_no_app_without_one():
    """E2E: "the app is writing" showed with no app selected."""
    rec = _rec()
    rec.pkg = None
    modal = ReviewModal(rec, FakeController())
    app = Host(modal)
    async with app.run_test(size=(200, 55)) as pilot:
        await settle(pilot)
        modal.refresh_lists(filling=True)
        await settle(pilot)
        title = str(modal.query_one("#files-title", Static).render())
        assert "(still filling: files are still being written)" in title
        assert "the app" not in title
        rec.pkg = "org.x"
        modal.refresh_lists(filling=True)
        await settle(pilot)
        title = str(modal.query_one("#files-title", Static).render())
        assert "(still filling: the app is writing)" in title


async def test_show_runs_and_name_labels_sit_beside_their_fields():
    """E2E: "Show" and "Runs" rendered a line below their (compact) Select
    lists, "Name" above its field.
    """
    from textual.widgets import Input, Label, Select

    rec = _rec()
    rec.runs = [
        {"n": 2, "kind": "rewind-replay", "result": "replayed",
         "changed_paths": [rec.changed[0]["path"]]},
    ]  # fmt: skip
    modal = ReviewModal(rec, FakeController())
    app = Host(modal)
    async with app.run_test(size=(200, 55)) as pilot:
        await settle(pilot)
        row = modal.query_one("#review-scope-row")
        show, scope, runs_label, runs = list(row.children)
        assert runs_label.display  # two runs: "Runs" shows
        assert runs.display
        for label, field in ((show, scope), (runs_label, runs)):
            assert isinstance(label, Label)
            assert isinstance(field, Select)
            assert label.content_region.y == field.content_region.y
            assert label.content_region.right <= field.region.x
        name = modal.query_one("#review-name-row Label", Label)
        field = modal.query_one("#review-name", Input)
        assert name.content_region.y == field.content_region.y
