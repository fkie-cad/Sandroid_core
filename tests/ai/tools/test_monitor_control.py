"""Unit tests for sandroid.ai.tools.monitor_control.

Every tool lazily imports its real dependency inside the function body
(mirroring ``session_control.py``'s documented convention), so tests
monkeypatch those modules' attributes directly (``sandroid.tui.
controller_registry.get_monitor_controller``, ``sandroid.core.
watchlist_store``, ``sandroid.services.file_extraction_service.
is_sqlite_file``, etc.) rather than patching names on ``monitor_control``
itself.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from sandroid.ai.errors import ToolExecutionError
from sandroid.ai.tools import monitor_control
from sandroid.core import watchlist_store
from sandroid.services import file_extraction_service
from sandroid.tui import controller_registry

if TYPE_CHECKING:
    from sandroid.tui.controllers.monitor_controller import MonitorConfig


class _FakeMonitorController:
    def __init__(self) -> None:
        self.start_with_config_calls: list[MonitorConfig] = []
        self.start_with_config_result: dict[str, Any] = {
            "success": True,
            "backend": "fsmon",
            "mode": "path",
            "target": "/data/",
            "pending": False,
        }
        self.stop_result = True
        self.status_result: dict[str, Any] = {"running": True}
        self.recent_events_result: dict[str, Any] = {
            "events": [],
            "next_seq": 0,
            "count": 0,
            "truncated": False,
        }
        self.recent_events_calls: list[tuple] = []

    def start_with_config(self, config: MonitorConfig) -> dict[str, Any]:
        self.start_with_config_calls.append(config)
        return self.start_with_config_result

    def stop_from_ai(self) -> bool:
        return self.stop_result

    def get_status(self) -> dict[str, Any]:
        return self.status_result

    def get_recent_events(self, since_seq=None, limit=200) -> dict[str, Any]:
        self.recent_events_calls.append((since_seq, limit))
        return self.recent_events_result


@pytest.fixture(autouse=True)
def _reset_registry():
    """Isolate the module-level controller registry across tests."""
    controller_registry._monitor_controller = None
    yield
    controller_registry._monitor_controller = None


# =============================================================================
# _require_monitor_controller
# =============================================================================


def test_tools_raise_when_controller_not_registered():
    with pytest.raises(ToolExecutionError, match="not available"):
        monitor_control.start_file_monitor(mode="all")
    with pytest.raises(ToolExecutionError, match="not available"):
        monitor_control.stop_file_monitor()
    with pytest.raises(ToolExecutionError, match="not available"):
        monitor_control.get_file_monitor_status()
    with pytest.raises(ToolExecutionError, match="not available"):
        monitor_control.get_recent_file_changes()


# =============================================================================
# start_file_monitor / _build_monitor_config
# =============================================================================


def test_start_file_monitor_rejects_invalid_mode(monkeypatch):
    monkeypatch.setattr(
        controller_registry, "get_monitor_controller", _FakeMonitorController
    )
    with pytest.raises(ToolExecutionError, match="mode must be one of"):
        monitor_control.start_file_monitor(mode="bogus")


def test_start_file_monitor_pid_mode_requires_pid(monkeypatch):
    monkeypatch.setattr(
        controller_registry, "get_monitor_controller", _FakeMonitorController
    )
    with pytest.raises(ToolExecutionError, match="pid is required"):
        monitor_control.start_file_monitor(mode="pid")


def test_start_file_monitor_pid_mode_builds_config(monkeypatch):
    fake = _FakeMonitorController()
    monkeypatch.setattr(controller_registry, "get_monitor_controller", lambda: fake)

    result = monitor_control.start_file_monitor(
        mode="pid", pid=1234, app_name="com.example.app"
    )

    assert result == fake.start_with_config_result
    (config,) = fake.start_with_config_calls
    assert config.mode == "pid"
    assert config.target_pid == 1234
    assert config.app_name == "com.example.app"
    assert config.target_path == "/data/"  # default filter, none given


def test_start_file_monitor_path_mode_requires_path_or_paths(monkeypatch):
    monkeypatch.setattr(
        controller_registry, "get_monitor_controller", _FakeMonitorController
    )
    with pytest.raises(ToolExecutionError, match="path or paths is required"):
        monitor_control.start_file_monitor(mode="path")


def test_start_file_monitor_path_mode_single_path(monkeypatch):
    fake = _FakeMonitorController()
    monkeypatch.setattr(controller_registry, "get_monitor_controller", lambda: fake)

    monitor_control.start_file_monitor(mode="path", path="/data/data/com.example/")

    (config,) = fake.start_with_config_calls
    assert config.mode == "path"
    assert config.target_path == "/data/data/com.example/"
    assert config.target_paths == ["/data/data/com.example/"]
    assert config.target_pid is None


def test_start_file_monitor_path_mode_multiple_paths(monkeypatch):
    fake = _FakeMonitorController()
    monkeypatch.setattr(controller_registry, "get_monitor_controller", lambda: fake)

    monitor_control.start_file_monitor(mode="path", paths=["/a/", "/b/"])

    (config,) = fake.start_with_config_calls
    assert config.target_path == "/a/"
    assert config.target_paths == ["/a/", "/b/"]


def test_start_file_monitor_all_mode_is_the_whole_device_scope(monkeypatch):
    """mode='all' is the dialog's Whole device: Path mode over /data and
    shared storage, never a PID; "Only files" from the setting.
    """
    fake = _FakeMonitorController()
    monkeypatch.setattr(controller_registry, "get_monitor_controller", lambda: fake)
    monkeypatch.setattr(monitor_control, "_kprobe_unavailable", lambda: False)
    monkeypatch.setattr(monitor_control, "_files_only_default", lambda: False)

    monitor_control.start_file_monitor(mode="all")

    (config,) = fake.start_with_config_calls
    assert config.mode == "path"
    assert config.whole_device is True
    assert config.target_path == "/data"
    assert config.target_paths == ["/data", "/sdcard"]
    assert config.target_pid is None
    assert config.files_only is False


def test_start_file_monitor_all_mode_is_refused_without_kprobe(monkeypatch):
    """Whole device never falls back to fsmon: the tool says so, nothing
    starts.
    """
    fake = _FakeMonitorController()
    monkeypatch.setattr(controller_registry, "get_monitor_controller", lambda: fake)
    monkeypatch.setattr(monitor_control, "_kprobe_unavailable", lambda: True)

    with pytest.raises(ToolExecutionError, match="needs the kprobe monitor"):
        monitor_control.start_file_monitor(mode="all")
    assert fake.start_with_config_calls == []
    # Path mode still starts (fsmon can watch a path).
    monitor_control.start_file_monitor(mode="path", path="/data/")
    assert len(fake.start_with_config_calls) == 1


def test_kprobe_unavailable_reads_the_backend_and_the_verdict(monkeypatch):
    from types import SimpleNamespace

    import sandroid.config as config_module
    from sandroid.core.kprobe_tracer import KprobeTracer

    cfg = SimpleNamespace(tui=SimpleNamespace(monitor_backend="fsmon"))
    monkeypatch.setattr(config_module, "get_config", lambda: cfg)
    monkeypatch.setattr(
        KprobeTracer, "cached_availability", classmethod(lambda c: True)
    )
    assert monitor_control._kprobe_unavailable() is True
    cfg.tui.monitor_backend = "kprobe"
    assert monitor_control._kprobe_unavailable() is False
    monkeypatch.setattr(
        KprobeTracer, "cached_availability", classmethod(lambda c: False)
    )
    assert monitor_control._kprobe_unavailable() is True
    # Never probed: the start probes (and refuses on its own if it must).
    monkeypatch.setattr(
        KprobeTracer, "cached_availability", classmethod(lambda c: None)
    )
    assert monitor_control._kprobe_unavailable() is False


# =============================================================================
# stop_file_monitor
# =============================================================================


def test_stop_file_monitor_success(monkeypatch):
    fake = _FakeMonitorController()
    fake.stop_result = True
    monkeypatch.setattr(controller_registry, "get_monitor_controller", lambda: fake)

    assert monitor_control.stop_file_monitor() == {
        "success": True,
        "message": "Monitor stopped",
    }


def test_stop_file_monitor_not_running(monkeypatch):
    fake = _FakeMonitorController()
    fake.stop_result = False
    monkeypatch.setattr(controller_registry, "get_monitor_controller", lambda: fake)

    result = monitor_control.stop_file_monitor()
    assert result["success"] is False


# =============================================================================
# get_file_monitor_status / get_recent_file_changes
# =============================================================================


def test_get_file_monitor_status_passthrough(monkeypatch):
    fake = _FakeMonitorController()
    fake.status_result = {"running": False, "backend": None}
    monkeypatch.setattr(controller_registry, "get_monitor_controller", lambda: fake)

    assert monitor_control.get_file_monitor_status() == {
        "running": False,
        "backend": None,
    }


def test_get_recent_file_changes_passes_arguments_through(monkeypatch):
    fake = _FakeMonitorController()
    monkeypatch.setattr(controller_registry, "get_monitor_controller", lambda: fake)

    monitor_control.get_recent_file_changes(since_cursor=42, limit=10)

    assert fake.recent_events_calls == [(42, 10)]


# =============================================================================
# get_file_diff
# =============================================================================


class _FakeForensicService:
    def __init__(self) -> None:
        self.added: list[str] = []

    def add_spotlight_file(self, path, adb=None):
        self.added.append(path)
        return True


SERIAL = "emulator-5560"
PREFS = "/data/data/com.example/shared_prefs/prefs.xml"
NOTES = "/data/data/com.example/files/notes.txt"
DB = "/data/data/com.example/databases/app.db"


class _AiDevice:
    """A fake device behind ``get_file_diff``'s pull core: file contents,
    the serial every step ran on, the pulls made.
    """

    def __init__(self) -> None:
        self.files: dict[str, str] = {}
        self.dirs: set[str] = set()
        self.pulls: list[tuple[str, str | None]] = []
        self.fact_calls: list[tuple[list[str], str | None]] = []
        self.pull_error: str | None = None
        self.forensic = _FakeForensicService()

    @staticmethod
    def _target() -> str | None:
        from sandroid.core.adb import Adb

        return Adb.get_target_device()

    def stat(self, paths, adb=None):
        out = {}
        for p in paths:
            if p in self.dirs:
                out[p] = {"size": 4096, "type": "directory"}
            elif p in self.files:
                out[p] = {"size": len(self.files[p]), "type": "regular file"}
        return out

    def facts(self, paths, adb=None):
        import hashlib

        self.fact_calls.append((list(paths), self._target()))
        return {
            p: {
                "mtime": 1763473501,
                "size": len(self.files[p]),
                "sha256": hashlib.sha256(self.files[p].encode()).hexdigest(),
            }
            for p in paths
            if p in self.files
        }

    def pull_file(self, remote, local):
        from pathlib import Path

        self.pulls.append((remote, self._target()))
        ok = remote in self.files and self.pull_error is None
        if ok:
            Path(local).parent.mkdir(parents=True, exist_ok=True)
            Path(local).write_text(self.files[remote], encoding="utf-8")
        error = self.pull_error or "File not found on device"
        return type("R", (), {"success": ok, "error": None if ok else error})()


@pytest.fixture
def device(monkeypatch):
    """``get_file_diff`` on a fake device, selected serial ``SERIAL``."""
    from sandroid.ai import device_files as df
    from sandroid.core import watch_pull

    dev = _AiDevice()
    monkeypatch.setattr(df, "world_busy", lambda: False)
    monkeypatch.setattr(df, "selected_serial", lambda: SERIAL)
    monkeypatch.setattr(watch_pull, "device_stat", dev.stat)
    monkeypatch.setattr(watch_pull, "device_facts", dev.facts)
    monkeypatch.setattr(watch_pull, "device_clock_sample", lambda: None)
    monkeypatch.setattr(
        "sandroid.services.get_file_extraction_service",
        lambda: type(
            "Fx", (), {"pull_file": staticmethod(lambda r, l: dev.pull_file(r, l))}
        )(),
    )
    monkeypatch.setattr("sandroid.services.get_forensic_service", lambda: dev.forensic)
    monkeypatch.setattr(file_extraction_service, "is_sqlite_file", lambda p: False)
    return dev


def test_get_file_diff_rejects_empty_path():
    with pytest.raises(ToolExecutionError, match="must not be empty"):
        monitor_control.get_file_diff("")


def test_get_file_diff_first_pull_is_a_full_version_on_the_pinned_device(device):
    """The AI pull is the lens's pull: acquisition.json (trigger ai, serial,
    type), a files/pull timeline line by the AI on the pinned device.
    """
    from sandroid.core import timeline

    device.files[PREFS] = "<map />\n"
    with timeline.capture() as lines:
        result = monitor_control.get_file_diff(PREFS)

    assert result == {
        "path": PREFS,
        "baseline": True,
        "changed": None,
        "message": "Baseline captured, no prior version to diff against.",
        "diff": None,
    }
    assert device.forensic.added == [PREFS]
    (version,) = watchlist_store.version_dirs(PREFS)
    record = watchlist_store.version_record(version)
    assert record["trigger"] == "ai"
    assert record["serial"] == SERIAL
    assert record["device"]["sha256"] == record["local"]["sha256"]
    assert record["sha256_match"] is True
    assert record["type"] is not None
    # Every step ran on the selected device (Adb.targeting), none elsewhere.
    assert {serial for _p, serial in device.pulls} == {SERIAL}
    assert {serial for _p, serial in device.fact_calls} == {SERIAL}
    (pull,) = [x for x in lines if x["src"] == "files"]
    assert (pull["kind"], pull["actor"], pull["dev"]) == ("pull", "ai", SERIAL)
    assert pull["data"]["trigger"] == "ai"
    assert pull["ref"]["path"].endswith("acquisition.json")


def test_get_file_diff_identical_device_hash_is_a_check_not_a_version(device):
    from sandroid.core import timeline

    device.files[PREFS] = "<map />\n"
    monitor_control.get_file_diff(PREFS)
    pulls = len(device.pulls)
    with timeline.capture() as lines:
        result = monitor_control.get_file_diff(PREFS)

    assert result["baseline"] is False
    assert result["changed"] is False
    assert result["diff"] is None
    assert "v001" in result["message"]
    assert len(device.pulls) == pulls  # nothing pulled again
    assert len(watchlist_store.version_dirs(PREFS)) == 1
    (check,) = watchlist_store.version_checks(PREFS)
    assert (check["trigger"], check["same_as"]) == ("ai", "v001")
    (line,) = [x for x in lines if x["src"] == "files"]
    assert (line["kind"], line["actor"], line["dev"]) == ("check", "ai", SERIAL)


def test_get_file_diff_keeps_a_real_version_with_diff_json(device):
    """End to end through the real store: plain diff text, diff.json written."""
    device.files[NOTES] = "a\n"
    first = monitor_control.get_file_diff(NOTES)
    device.files[NOTES] = "a\nb\n"
    second = monitor_control.get_file_diff(NOTES)

    assert first["baseline"] is True
    assert second["changed"] is True
    assert "+b" in second["diff"]
    assert "[success]" not in second["diff"]
    newest = watchlist_store.version_dirs(NOTES)[-1]
    assert watchlist_store.version_diff_doc(newest)["kind"] == "text"
    assert watchlist_store.version_record(newest)["trigger"] == "ai"


def test_get_file_diff_refuses_before_pulling_or_watching(device, monkeypatch):
    """Stat first: a missing file, a folder or a too-big set is refused
    with nothing pulled and nothing added to the watchlist.
    """
    with pytest.raises(ToolExecutionError, match="not on the device"):
        monitor_control.get_file_diff(PREFS)
    device.dirs.add("/data/data/com.example/files")
    with pytest.raises(ToolExecutionError, match="not a regular file"):
        monitor_control.get_file_diff("/data/data/com.example/files")
    device.files[DB] = "x"
    device.files[DB + "-wal"] = "y" * 10
    monkeypatch.setattr(monitor_control, "MAX_PULL_BYTES", 10)
    with pytest.raises(ToolExecutionError, match="too big"):
        monitor_control.get_file_diff(DB)
    assert device.pulls == []
    assert device.forensic.added == []


def test_get_file_diff_raises_on_pull_failure(device):
    device.files[PREFS] = "<map />\n"
    device.pull_error = "device offline"

    with pytest.raises(ToolExecutionError, match="device offline"):
        monitor_control.get_file_diff(PREFS)

    # N1-B9: no staging folder left behind by the failed pull.
    assert not (watchlist_store.row_dir(PREFS) / ".current").exists()
    assert watchlist_store.version_dirs(PREFS) == []


def test_get_file_diff_stops_between_steps(device, monkeypatch):
    """Ctrl+X / the deadline / a WORLD lease stop the pull, nothing kept."""
    device.files[PREFS] = "<map />\n"
    monkeypatch.setattr(monitor_control, "_stop_check", lambda: lambda: "cancelled")

    with pytest.raises(ToolExecutionError, match="cancelled"):
        monitor_control.get_file_diff(PREFS)
    assert device.pulls == []
    assert watchlist_store.version_dirs(PREFS) == []


def test_get_file_diff_is_busy_while_the_world_is_replaced(device, monkeypatch):
    from sandroid.ai import device_files as df

    monkeypatch.setattr(df, "world_busy", lambda: True)
    with pytest.raises(ToolExecutionError, match="busy"):
        monitor_control.get_file_diff(PREFS)


def test_get_file_diff_notes_its_own_reads_and_signals_once(device):
    """The monitor must not show the AI's stat/sha256sum/pull as app
    activity, and the Files lens hears of the pull once.
    """
    from sandroid.ai import device_files as df
    from sandroid.core import watch_pull

    device.files[PREFS] = "<map />\n"
    heard: list[tuple[str, object]] = []

    def listener(path, outcome):
        heard.append((path, outcome))

    watchlist_store.subscribe_pulls(listener)
    try:
        monitor_control.get_file_diff(PREFS)
    finally:
        watchlist_store.unsubscribe_pulls(listener)

    assert df.tool_read_at(PREFS, serial=SERIAL)
    assert df.is_own_read_process("sha256sum")
    ((path, outcome),) = heard
    assert path == PREFS
    assert outcome.kind == watch_pull.KIND_VERSION
    assert (outcome.trigger, outcome.actor, outcome.serial) == ("ai", "ai", SERIAL)


def test_get_file_diff_pulls_sqlite_companions(device, monkeypatch):
    device.files[DB] = "SQLite format 3"
    device.files[DB + "-wal"] = "wal"
    monkeypatch.setattr(file_extraction_service, "is_sqlite_file", lambda p: True)

    from sandroid.core import adb_utils

    quiet: list[int] = []
    pull = device.pull_file

    def _pull(remote_path, local_path):
        quiet.append(getattr(adb_utils._quiet, "depth", 0))
        return pull(remote_path, local_path)

    device.pull_file = _pull

    monitor_control.get_file_diff(DB)

    assert [p for p, _s in device.pulls] == [DB, DB + "-wal", DB + "-journal"]
    # e2e3 bug 10: a missing companion is no WARNING (quiet adb), the main
    # file's pull still warns.
    assert quiet == [0, 1, 1]
    (version,) = watchlist_store.version_dirs(DB)
    record = watchlist_store.version_record(version)
    assert record["set"]["members"] == ["app.db", "app.db-wal"]


def test_get_file_diff_asks_for_approval():
    """It adds the path to the watchlist and keeps a version: not read-only."""
    from sandroid.ai.tools.registry import RiskTier, get_tool_registry

    spec = get_tool_registry().get_spec("get_file_diff")
    assert spec.risk == RiskTier.REVERSIBLE
    assert spec.can_remember_choice is True
    assert not spec.resources
