"""Result folders are created by their writers, not with the session: a
fresh device folder has no empty subfolders, and a reader takes a missing
folder as empty.
"""

from __future__ import annotations

import pytest

_LAZY = (
    "dexray_insight",
    "fritap",
    "forensic_apks",
    "spotlight_files",
    "raw/first_pull",
    "raw/second_pull",
    "raw/noise_pull",
    "raw/new_pull",
    "raw/network_trace_pull",
    "raw/screenshots",
    "raw/spotlight_files",
)


@pytest.fixture
def env(monkeypatch):
    for name in ("SESSION_PATH", "RESULTS_PATH", "RAW_RESULTS_PATH"):
        monkeypatch.delenv(name, raising=False)


def test_a_fresh_device_folder_has_no_empty_subfolders(tmp_path, env) -> None:
    from sandroid.services.initialization_service import InitializationService

    service = InitializationService(base_path=tmp_path)
    service.create_session(timestamp="s1", setup_logging=False)
    device = service.create_device_folder("Pixel")
    assert (device / "raw").is_dir()
    assert [p for p in _LAZY if (device / p).exists()] == []
    # Switching back to it (no clean) creates none either.
    service.switch_device("Pixel")
    assert [p for p in _LAZY if (device / p).exists()] == []


def test_configuration_switch_device_creates_no_empty_subfolders(
    tmp_path, env, monkeypatch
) -> None:
    from pathlib import Path

    from sandroid.services.configuration_service import ConfigurationService

    monkeypatch.chdir(tmp_path)
    service = ConfigurationService()
    device = Path(service.switch_device("Pixel"))
    assert (device / "raw").is_dir()
    assert [p for p in _LAZY if (device / p).exists()] == []


def test_writers_create_their_own_folder_and_readers_take_none_as_empty(
    tmp_path, env, monkeypatch
) -> None:
    from sandroid.analysis.network import Network
    from sandroid.services.file_extraction_service import FileExtractionService
    from sandroid.services.initialization_service import InitializationService

    service = InitializationService(base_path=tmp_path)
    service.create_session(timestamp="s1", setup_logging=False)
    device = service.create_device_folder("Pixel")

    # Readers: a missing folder is empty.
    extraction = FileExtractionService(results_path=str(device) + "/")
    hashes = extraction.calculate_hashes()
    assert hashes["new_file_hashes"] == {}
    assert hashes["changed_file_hashes(old,new)"] == {}
    assert Network.__new__(Network)._run_pcap_paths() == []

    # A writer creates its own folder (and only that one).
    pulled: list[str] = []

    class _Adb:
        def send_adb_command(self, command, serial=None, timeout=30):
            pulled.append(command)
            return "1 file pulled", ""

    monkeypatch.setattr(extraction, "_get_adb", _Adb)
    extraction.pull_file_legacy("first", "/data/data/x/databases/a.db")
    assert pulled
    assert (device / "raw" / "first_pull" / "data/data/x/databases").is_dir()
    assert [p for p in _LAZY if (device / p).exists()] == ["raw/first_pull"]

    extraction.pull_spotlight_files(["/data/x.db"])
    assert (device / "spotlight_files").is_dir()
