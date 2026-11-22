"""SELinux: the mode found first is restored on quit (after a crash too, via
the on-device marker), and the quit cleanup restores it before the timeline
closes.

No device: adb is faked.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

SERIAL = "emulator-5554"


class _SelinuxAdb:
    """getenforce answers the mode; setenforce 0/1 sets it; ``gone`` = no device."""

    def __init__(self, mode: str):
        self.mode = mode
        self.gone = False
        self.calls: list[str] = []

    def send_adb_command(self, command: str, serial=None, timeout=30):
        self.calls.append(command)
        if self.gone:
            return "", f"adb: device '{SERIAL}' not found"
        if command == "shell getenforce":
            return self.mode + "\n", ""
        if command.endswith("setenforce 0"):
            self.mode = "Permissive"
        elif command.endswith("setenforce 1"):
            self.mode = "Enforcing"
        return "", ""


@pytest.fixture
def selinux(monkeypatch):
    from sandroid.core.adb import Adb
    from sandroid.services import setup_checks

    monkeypatch.setattr(setup_checks, "_selinux_found", {})
    monkeypatch.setattr(setup_checks, "_selinux_changed", set())
    monkeypatch.setattr(Adb, "get_target_device", classmethod(lambda cls: SERIAL))
    return setup_checks


def test_selinux_changed_at_startup_is_restored_on_quit(selinux, caplog) -> None:
    """Also when a snapshot load brought Enforcing back in between."""
    import logging

    from sandroid.services.emulator_service import EmulatorService

    adb = _SelinuxAdb("Enforcing")
    assert selinux.check_and_set_selinux(adb).passed
    adb.mode = "Enforcing"  # a snapshot saved before startup's setenforce 0
    assert EmulatorService()._restore_selinux_permissive(adb, SERIAL)
    assert adb.mode == "Permissive"
    with caplog.at_level(logging.INFO, logger="sandroid.services.setup_checks"):
        assert selinux.restore_selinux_on_quit(adb) == [SERIAL]
    assert adb.mode == "Enforcing"
    assert "shell setenforce 1" in adb.calls
    (line,) = [
        r.getMessage() for r in caplog.records if "restore on quit" in r.getMessage()
    ]
    assert f"on {SERIAL}: Permissive -> Enforcing" in line
    # Done once: a second quit path does nothing more.
    adb.calls.clear()
    assert selinux.restore_selinux_on_quit(adb) == []
    assert adb.calls == []


def test_selinux_found_permissive_is_left_alone(selinux) -> None:
    adb = _SelinuxAdb("Permissive")
    assert selinux.check_and_set_selinux(adb).passed
    adb.calls.clear()
    assert selinux.restore_selinux_on_quit(adb) == []
    assert adb.calls == []
    assert adb.mode == "Permissive"


def test_selinux_found_permissive_stays_after_a_snapshot_flip(selinux) -> None:
    """Found Permissive; a snapshot made it Enforcing and Sandroid set it back:
    the mode found first is Permissive, so quitting changes nothing.
    """
    from sandroid.services.emulator_service import EmulatorService

    adb = _SelinuxAdb("Permissive")
    assert selinux.check_and_set_selinux(adb).passed
    adb.mode = "Enforcing"
    assert EmulatorService()._restore_selinux_permissive(adb, SERIAL)
    assert selinux.restore_selinux_on_quit(adb) == []
    assert adb.mode == "Permissive"


def test_selinux_restore_skips_a_device_that_is_gone(selinux, caplog) -> None:
    import logging

    adb = _SelinuxAdb("Enforcing")
    assert selinux.check_and_set_selinux(adb).passed
    adb.gone = True
    with caplog.at_level(logging.WARNING):
        assert selinux.restore_selinux_on_quit(adb) == []
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert not any("setenforce 1" in c for c in adb.calls)


class _MarkerAdb(_SelinuxAdb):
    """Also keeps the on-device marker file and a boot id."""

    def __init__(self, mode: str, boot: str = "boot-1"):
        super().__init__(mode)
        self.boot = boot
        self.marker: str | None = None

    def send_adb_command(self, command: str, serial=None, timeout=30):
        from sandroid.services.setup_checks import SELINUX_MARKER

        if SELINUX_MARKER in command and "mkdir" in command:
            self.calls.append(command)
            self.marker = f"Enforcing {self.boot}"
            return "", ""
        if command.startswith("shell 'cat " + SELINUX_MARKER):
            self.calls.append(command)
            return f"{self.marker or ''}\n{self.boot}\n", ""
        if command == f"shell rm -f {SELINUX_MARKER}":
            self.calls.append(command)
            self.marker = None
            return "", ""
        return super().send_adb_command(command, serial, timeout)


def test_selinux_after_a_crash_is_restored_by_the_next_session(selinux) -> None:
    """N4: a crash left Permissive; the next session took Permissive as the
    original state. The on-device marker (same boot) says Enforcing.
    """
    adb = _MarkerAdb("Enforcing")
    assert selinux.check_and_set_selinux(adb).passed
    assert adb.marker == "Enforcing boot-1"
    # Crash: no restore. A new session starts with fresh state.
    selinux._selinux_found.clear()
    selinux._selinux_changed.clear()
    assert selinux.check_and_set_selinux(adb).passed
    assert adb.mode == "Permissive"
    assert selinux.restore_selinux_on_quit(adb) == [SERIAL]
    assert adb.mode == "Enforcing"
    assert adb.marker is None  # removed by the restore


def test_selinux_marker_from_another_boot_is_ignored(selinux) -> None:
    adb = _MarkerAdb("Permissive", boot="boot-2")
    adb.marker = "Enforcing boot-1"
    assert selinux.check_and_set_selinux(adb).passed
    assert selinux.restore_selinux_on_quit(adb) == []
    assert adb.mode == "Permissive"


def test_post_tui_cleanup_restores_selinux(monkeypatch) -> None:
    """A crash skips the quit dialog's restore; run_tui's finally does it."""
    from sandroid.services import setup_checks
    from sandroid.tui import launcher

    called: list[int] = []
    monkeypatch.setattr(
        setup_checks, "restore_selinux_on_quit", lambda: called.append(1) or []
    )
    services = SimpleNamespace(stop_all=lambda: None, is_capturing=lambda: False)
    launcher._shutdown_services(lambda: services, lambda: services, "crash")
    assert called == [1]


def test_quit_cleanup_restores_selinux_before_timeline_close(monkeypatch) -> None:
    from sandroid.services import setup_checks
    from sandroid.tui.controllers import quit_controller as qc

    steps: list[str] = []
    monkeypatch.setattr(qc, "shutdown_network", lambda timeout=0: None)
    monkeypatch.setattr(
        qc, "run_bounded", lambda name, fn, timeout: steps.append(name) or True
    )
    monkeypatch.setattr(setup_checks, "restore_selinux_on_quit", list)
    fake = SimpleNamespace(
        _stop_frida_sessions=lambda: None,
        _cleanup_rest=lambda: steps.append("rest"),
    )
    qc.QuitController.force_exit(fake)
    # The timeline is closed last so the SELinux restore is still recorded.
    assert steps[-1] == "timeline close"
    assert steps.index("rest") < steps.index("SELinux restore")
    assert steps.index("SELinux restore") < steps.index("timeline close")
