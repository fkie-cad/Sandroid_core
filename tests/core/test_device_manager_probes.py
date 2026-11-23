"""DeviceManager.refresh_devices(): parallel background probes.

A device that is neither pinned nor the session's device is probed on a
daemon thread with short adb timeouts. One slow or hung emulator (booting,
another session's busy device) must not hold up the other devices, must
never read as ready, must not be probed twice at once, and must never make
interpreter exit wait. The pinned device is still probed inline with the
default timeouts.
"""

import subprocess
import sys
import textwrap
import threading
import time

import pytest

from sandroid.core import device_manager as dm_module
from sandroid.core.adb import Adb
from sandroid.core.device_manager import DeviceManager

HUNG = "emulator-5562"
SERIALS = ("emulator-5560", HUNG, "emulator-5568")


def _listing(*serials: str) -> str:
    lines = ["List of devices attached"]
    lines += [
        f"{s}          device product:sdk model:sdk transport_id:1" for s in serials
    ]
    return "\n".join(lines)


class _FakeAdb:
    """``Adb.send_adb_command`` stub: ``HUNG`` answers only once released."""

    def __init__(self, serials=SERIALS):
        self.serials = serials
        self.release = threading.Event()
        self.calls: list[tuple[str, str | None, float | None]] = []
        self._lock = threading.Lock()

    def __call__(self, command, serial=None, timeout=30):
        with self._lock:
            self.calls.append((command, serial, timeout))
        if command == "devices -l":
            return _listing(*self.serials), ""
        if serial == HUNG and not self.release.wait(timeout):
            return "", f"Command timed out after {timeout:g} seconds"
        if "ro.build.version.release" in command:
            return "15\n", ""
        if "ro.build.version.sdk" in command:
            return "35\n", ""
        if "id -u" in command:
            return "0\n", ""
        return "", ""

    def version_calls(self, serial: str) -> int:
        with self._lock:
            return sum(
                1
                for c, s, _t in self.calls
                if s == serial and "ro.build.version.release" in c
            )


@pytest.fixture
def fake_adb(monkeypatch):
    DeviceManager.reset()
    DeviceManager.set_preferred_serial(None)
    monkeypatch.delenv("ANDROID_SERIAL", raising=False)
    Adb.set_target_device(None)
    fake = _FakeAdb()
    monkeypatch.setattr(Adb, "send_adb_command", fake)
    monkeypatch.setattr(dm_module, "PROBE_DEADLINE_S", 0.4)
    yield fake
    fake.release.set()  # let a parked probe thread finish
    DeviceManager.reset()
    DeviceManager.set_preferred_serial(None)
    Adb.set_target_device(None)


def _wait_for(predicate, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def test_a_hung_device_holds_up_no_other_device(fake_adb):
    dm = DeviceManager.get()
    started = time.monotonic()
    dm.refresh_devices(auto_select=False)
    elapsed = time.monotonic() - started

    assert elapsed < 2.0  # the 0.4 s deadline, not 3 x 30 s
    for serial in ("emulator-5560", "emulator-5568"):
        device = dm.get_device(serial)
        assert device.android_version == "15"
        assert device.api_level == 35
        assert device.probe_state == ""
    hung = dm.get_device(HUNG)
    assert hung.android_version == ""
    assert hung.probe_state == "not answering"
    assert dm.active_device is None


def test_background_probes_use_short_adb_timeouts(fake_adb):
    DeviceManager.get().refresh_devices(auto_select=False)
    timeouts = {
        t for _c, s, t in fake_adb.calls if s == "emulator-5560" and "getprop" in _c
    }
    assert timeouts == {dm_module.PROBE_CMD_TIMEOUT_S}


def test_a_device_in_flight_is_never_probed_twice(fake_adb, monkeypatch):
    # No cooldown: the next refresh would re-probe the hung device at once.
    monkeypatch.setattr(dm_module, "PROBE_RETRY_COOLDOWN_SECONDS", 0.0)
    dm = DeviceManager.get()
    dm.refresh_devices(auto_select=False)
    dm.refresh_devices(auto_select=False)
    dm.refresh_devices(auto_select=False)

    assert fake_adb.version_calls(HUNG) == 1
    assert dm.get_device(HUNG).probe_state == "not answering"


def test_a_late_answer_fills_the_device_in_and_notifies(fake_adb):
    dm = DeviceManager.get()
    updates: list[list] = []
    dm.on_devices_updated(updates.append)
    dm.refresh_devices(auto_select=False)
    assert len(updates) == 1

    fake_adb.release.set()

    hung = dm.get_device(HUNG)
    assert _wait_for(lambda: hung.probe_state == "" and len(updates) == 2)
    assert hung.android_version == "15"


def test_probe_threads_never_hold_up_exit(fake_adb):
    DeviceManager.get().refresh_devices(auto_select=False)
    probes = [t for t in threading.enumerate() if t.name.startswith("device-probe-")]
    assert probes  # the hung device's probe still runs
    assert all(t.daemon for t in probes)


def test_interpreter_exit_does_not_wait_for_a_hung_probe():
    script = textwrap.dedent(
        """
        import threading
        from sandroid.core import device_manager as m
        from sandroid.core.adb import Adb
        from sandroid.core.device_manager import DeviceManager

        m.PROBE_DEADLINE_S = 0.2
        never = threading.Event()

        def fake(command, serial=None, timeout=30):
            if command == "devices -l":
                return (
                    "List of devices attached\\n"
                    "emulator-5562 device product:sdk model:sdk\\n"
                    "emulator-5560 device product:sdk model:sdk\\n"
                ), ""
            never.wait()  # hangs forever, ignoring its timeout
            return "", ""

        Adb.send_adb_command = fake
        DeviceManager.set_preferred_serial(None)
        DeviceManager.get().refresh_devices(auto_select=False)
        print("refreshed")
        """
    )
    started = time.monotonic()
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
        env={**__import__("os").environ, "ANDROID_SERIAL": ""},
    )
    assert result.returncode == 0, result.stderr
    assert "refreshed" in result.stdout
    assert time.monotonic() - started < 15


def test_the_pinned_device_is_probed_inline_with_default_timeouts(
    fake_adb, monkeypatch
):
    DeviceManager.set_preferred_serial("emulator-5560")
    dm = DeviceManager.get()
    dm.refresh_devices(auto_select=False)

    device = dm.get_device("emulator-5560")
    assert device.android_version == "15"
    assert device.probe_state == ""
    pinned_calls = [c for c in fake_adb.calls if c[1] == "emulator-5560"]
    assert pinned_calls
    assert all(t == 30 for _c, _s, t in pinned_calls)
    # Pinned: no other device is probed at all (the device guard's rule).
    assert not [c for c in fake_adb.calls if c[1] in (HUNG, "emulator-5568")]
    assert not [t for t in threading.enumerate() if t.name.startswith("device-probe-")]
