"""Unit tests for core/watchlist_store.py (the Files lens watchlist on disk).

Covers the module's contract: ★ membership per package in the user config
directory (readable JSON, corruption-safe), and pulled versions in the
session results folder (``files/<package>/<app path>/vNNN_HH-MM-SS/`` with
the copy, ``diff.txt`` and ``acquisition.json``; never pruned), plus the
storage API the Inspector reads (version_dirs/time/diff/record/file).

The autouse conftest fixture points both directories at the test's tmp_path
(``SDROID_WATCHLIST_DIR``, ``SDROID_FILES_DIR``).
"""

from __future__ import annotations

import json
from datetime import datetime

import pytest

from sandroid.core import watchlist_store


@pytest.fixture(autouse=True)
def _isolated_results_path(tmp_path, monkeypatch):
    monkeypatch.setenv("RESULTS_PATH", str(tmp_path))
    return tmp_path


class TestLayout:
    def test_app_paths_keep_their_package_and_relative_path(self):
        assert watchlist_store.owner_and_relative(
            "/data/user/0/com.app/databases/app.db"
        ) == ("com.app", "databases/app.db")
        assert watchlist_store.owner_and_relative("/data/user_de/0/com.app/x") == (
            "com.app",
            "@de/x",
        )
        assert watchlist_store.owner_and_relative(
            "/sdcard/Android/data/com.app/files/a.txt"
        ) == ("com.app", "@ext/files/a.txt")
        assert watchlist_store.owner_and_relative("/data/local/tmp/drop.bin") == (
            "_device",
            "data/local/tmp/drop.bin",
        )

    def test_row_dir_is_under_files_package_and_app_path(self, tmp_path):
        directory = watchlist_store.row_dir("/data/data/com.app/databases/app.db")
        root = watchlist_store.files_root()
        assert directory == root / "com.app" / "databases" / "app.db"
        assert directory.is_dir()
        device = watchlist_store.row_dir("/data/local/tmp/drop.bin")
        assert device == root / "_device" / "data" / "local" / "tmp" / "drop.bin"

    def test_dot_dot_components_cannot_climb_out(self):
        directory = watchlist_store.row_dir("/data/data/com.app/files/../../x")
        root = watchlist_store.files_root()
        assert root in directory.parents

    def test_files_root_is_the_session_results_folder(self, tmp_path, monkeypatch):
        monkeypatch.delenv(watchlist_store.FILES_DIR_ENV, raising=False)
        session = tmp_path / "results" / "20261118_101500" / "Emu_A"
        monkeypatch.setenv("RESULTS_PATH", str(session))

        class _Init:
            @staticmethod
            def get_device_path():
                return None

        from sandroid import services

        monkeypatch.setattr(services, "get_initialization_service", lambda: _Init)
        assert watchlist_store.files_root() == session / "files"

        class _Session:
            @staticmethod
            def get_device_path():
                return tmp_path / "session_dev"

        # A Play pins RESULTS_PATH to its bundle; the session folder wins.
        monkeypatch.setattr(services, "get_initialization_service", lambda: _Session)
        assert watchlist_store.files_root() == tmp_path / "session_dev" / "files"


class TestMembershipPersistence:
    def test_save_then_load_round_trip(self):
        paths = ["/data/data/com.app/a.db", "/data/data/com.app/b.xml"]
        watchlist_store.save_membership(paths)
        assert watchlist_store.load_membership() == paths

    def test_one_readable_file_per_package(self):
        watchlist_store.save_membership(
            ["/data/data/com.app/a.db", "/data/local/tmp/x"],
            patterns=["/data/data/com.app/shared_prefs/*"],
        )
        data = json.loads(
            watchlist_store.membership_file("com.app").read_text(encoding="utf-8")
        )
        assert data == {
            "schema_version": watchlist_store.SCHEMA_VERSION,
            "package": "com.app",
            "paths": ["/data/data/com.app/a.db"],
            "patterns": ["/data/data/com.app/shared_prefs/*"],
        }
        device = json.loads(
            watchlist_store.membership_file("_device").read_text(encoding="utf-8")
        )
        assert device["paths"] == ["/data/local/tmp/x"]
        assert watchlist_store.load_patterns() == ["/data/data/com.app/shared_prefs/*"]

    def test_load_missing_returns_empty_list(self):
        assert watchlist_store.load_membership() == []
        assert watchlist_store.load_patterns() == []

    def test_load_corrupt_file_is_skipped_with_a_warning(self, caplog):
        watchlist_store.save_membership(["/data/data/com.ok/a.db"])
        bad = watchlist_store.watchlist_dir() / "com.bad.json"
        bad.write_text("{ not valid json", encoding="utf-8")
        with caplog.at_level("WARNING"):
            loaded = watchlist_store.load_membership()
        assert loaded == ["/data/data/com.ok/a.db"]
        assert any("com.bad.json unreadable" in msg for msg in caplog.messages)

    def test_unwatching_the_last_path_of_a_package_empties_its_file(self):
        watchlist_store.save_membership(["/data/data/com.a/x", "/data/data/com.b/y"])
        watchlist_store.save_membership(["/data/data/com.b/y"])
        assert watchlist_store.load_membership() == ["/data/data/com.b/y"]
        data = json.loads(
            watchlist_store.membership_file("com.a").read_text(encoding="utf-8")
        )
        assert data["paths"] == []

    def test_no_leftover_temp_files_after_save(self):
        watchlist_store.save_membership(["/data/data/com.app/a"])
        assert list(watchlist_store.watchlist_dir().glob(".*.tmp-*")) == []

    def test_default_dir_is_per_user_not_per_session(self, tmp_path, monkeypatch):
        monkeypatch.delenv(watchlist_store.WATCHLIST_DIR_ENV, raising=False)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
        watchlist_store.save_membership(["/data/data/com.app/a.db"])
        assert watchlist_store.watchlist_dir() == tmp_path / "cfg" / "sandroid" / (
            "watchlists"
        )
        assert (tmp_path / "cfg" / "sandroid" / "watchlists" / "com.app.json").exists()
        # A new session (another results folder) loads the same watches.
        monkeypatch.setenv("RESULTS_PATH", str(tmp_path / "other_session"))
        assert watchlist_store.load_membership() == ["/data/data/com.app/a.db"]

    def test_the_old_per_device_store_is_ignored(self, tmp_path):
        old = watchlist_store.watchlist_dir() / "Emu_A"
        old.mkdir()
        (old / "index.json").write_text(
            json.dumps({"paths": ["/data/data/com.old/x"]}), encoding="utf-8"
        )
        assert watchlist_store.load_membership() == []
        assert (old / "index.json").exists()  # not migrated, not deleted

    def test_override_env_vars_are_not_sandroid_config_variables(self):
        assert not watchlist_store.WATCHLIST_DIR_ENV.startswith("SANDROID_")
        assert not watchlist_store.FILES_DIR_ENV.startswith("SANDROID_")


class TestVersions:
    PATH = "/data/data/com.app/shared_prefs/p.xml"

    def _pull(self, text, diff=None, record=None, when=None):
        current = watchlist_store.reset_current(self.PATH)
        (current / "p.xml").write_text(text, encoding="utf-8")
        return watchlist_store.promote(self.PATH, diff, record, when=when)

    def test_has_baseline_false_before_any_pull(self):
        assert watchlist_store.has_baseline(self.PATH) is False
        assert watchlist_store.version_dirs(self.PATH) == []

    def test_reset_current_clears_stale_leftovers(self):
        current = watchlist_store.reset_current(self.PATH)
        (current / "p.xml").write_text("stale", encoding="utf-8")
        assert list(watchlist_store.reset_current(self.PATH).iterdir()) == []

    def test_each_pull_is_a_numbered_version_with_its_diff_and_record(self):
        t1 = datetime(2026, 11, 18, 10, 42, 7)
        v1 = self._pull("one", record={"trigger": "manual"}, when=t1)
        v2 = self._pull("two", diff="\t[UPDATED] /map text: one → two\n")
        assert v1.name == "v001_10-42-07"
        assert v2.name.startswith("v002_")
        assert watchlist_store.version_dirs(self.PATH) == [v1, v2]
        assert (v1 / "p.xml").read_text(encoding="utf-8") == "one"
        assert watchlist_store.version_diff(v1) is None  # first: nothing before
        assert "one → two" in watchlist_store.version_diff(v2)
        assert watchlist_store.version_record(v1) == {
            "trigger": "manual",
            "version": "v001_10-42-07",
        }
        assert watchlist_store.version_record(v2) is None
        assert watchlist_store.version_file(v2, self.PATH) == v2 / "p.xml"
        assert watchlist_store.previous_dir(self.PATH) == v2
        # The staging folder is gone; only versions remain.
        assert sorted(d.name for d in v1.parent.iterdir()) == [v1.name, v2.name]

    def test_version_time_prefers_the_record(self):
        v1 = self._pull("one", record={"pulled_at": "2026-11-18T10:42:07"})
        assert watchlist_store.version_time(v1) == datetime(2026, 11, 18, 10, 42, 7)
        v2 = self._pull("two", when=datetime(2026, 11, 18, 11, 0, 5))
        when = watchlist_store.version_time(v2)
        assert (when.hour, when.minute, when.second) == (11, 0, 5)

    def test_nothing_is_ever_pruned(self):
        made = [self._pull(f"v{i}", diff="") for i in range(12)]
        assert watchlist_store.version_dirs(self.PATH) == made
        assert made[-1].name.startswith("v012_")

    def test_version_numbers_sort_numerically_past_999(self):
        root = watchlist_store.row_dir(self.PATH)
        (root / "v999_10-00-00").mkdir()
        newer = self._pull("x")
        assert newer.name.startswith("v1000_")
        assert watchlist_store.version_dirs(self.PATH)[-1] == newer


# ---------------------------------------------------------------------------
# diff.json / diff.txt, the file set, checks, marks and the timeline
# ---------------------------------------------------------------------------


def _offset(stamp: str) -> bool:
    """An ISO 8601 timestamp that carries its UTC offset."""
    return datetime.fromisoformat(stamp).utcoffset() is not None


class TestEvidenceRecords:
    PATH = "/data/data/org.mozilla.firefox/files/places.sqlite"

    def _stage(self, version: int, wal: bool = False):
        import shutil

        from file_inspect_samples import make_places

        staging = watchlist_store.reset_current(self.PATH)
        src = make_places(
            staging.parent / f"src{version}" / "places.sqlite", version, wal
        )
        for suffix in ("", "-wal"):
            if (src.parent / f"places.sqlite{suffix}").exists():
                shutil.copyfile(
                    src.parent / f"places.sqlite{suffix}",
                    staging / f"places.sqlite{suffix}",
                )
        shutil.rmtree(src.parent)
        return staging

    def test_iso_tz_always_carries_the_offset(self):
        assert _offset(watchlist_store.iso_tz())
        assert _offset(watchlist_store.iso_tz(datetime(2026, 11, 18, 12, 33, 13)))
        assert _offset(watchlist_store.iso_tz(1795001590))
        naive = watchlist_store.local_naive(
            datetime.fromisoformat(
                watchlist_store.iso_tz(datetime(2026, 1, 2, 3, 4, 5))
            )
        )
        assert naive == datetime(2026, 1, 2, 3, 4, 5)

    def test_set_hash_covers_every_member(self):
        one = watchlist_store.set_sha256({"a.db": "1" * 64})
        two = watchlist_store.set_sha256({"a.db": "1" * 64, "a.db-wal": "2" * 64})
        changed_wal = watchlist_store.set_sha256(
            {"a.db": "1" * 64, "a.db-wal": "3" * 64}
        )
        assert len({one, two, changed_wal}) == 3
        assert two == watchlist_store.set_sha256(
            {"a.db-wal": "2" * 64, "a.db": "1" * 64}
        )

    def test_record_set_reads_new_and_legacy_records(self):
        legacy = {
            "device_path": self.PATH,
            "device": {"sha256": "a" * 64},
            "local": {"file": "places.sqlite", "sha256": "a" * 64},
            "companions": [
                {
                    "device": {"sha256": "b" * 64},
                    "local": {"file": "places.sqlite-wal", "sha256": "b" * 64},
                }
            ],
        }
        expected = {"places.sqlite": "a" * 64, "places.sqlite-wal": "b" * 64}
        assert watchlist_store.record_set(legacy, "device") == expected
        assert watchlist_store.record_set(legacy, "local") == expected
        legacy["companions"][0]["device"]["sha256"] = None
        assert watchlist_store.record_set(legacy, "device") is None  # unknown
        new = {"set": {"device": expected, "local": {}}}
        assert watchlist_store.record_set(new, "device") == expected
        assert watchlist_store.record_set(new, "local") is None
        assert watchlist_store.record_set(None, "device") is None

    def test_keep_version_writes_diff_json_and_a_plain_diff_txt(self):
        self._stage(1)
        first = watchlist_store.keep_version(self.PATH)
        assert first.diff is None
        assert first.text is None
        assert watchlist_store.version_diff_doc(first.dir) is None
        assert sorted(p.name for p in first.dir.iterdir()) == ["places.sqlite"]

        self._stage(3, wal=True)
        kept = watchlist_store.keep_version(self.PATH)
        assert kept.changed
        doc = watchlist_store.version_diff_doc(kept.dir)
        assert doc["schema"] == "sandroid.file_diff"
        assert doc["schema_version"] == 1
        assert doc["engine"]["version"]
        assert doc["engine"]["sandroid"]
        assert doc["version"] == kept.dir.name
        assert doc["base_version"] == first.dir.name
        assert _offset(doc["created_at"])
        new_files = {f["file"]: f for f in doc["compared"]["new"]}
        assert set(new_files) == {"places.sqlite", "places.sqlite-wal"}
        assert new_files["places.sqlite-wal"]["role"] == "-wal"
        assert new_files["places.sqlite-wal"]["sha256"] == watchlist_store.sha256_file(
            kept.dir / "places.sqlite-wal"
        )
        assert [f["file"] for f in doc["compared"]["base"]] == ["places.sqlite"]
        tables = {t["name"]: t for t in doc["tables"]}
        visits = tables["moz_historyvisits"]
        assert visits["primary_key"] == ["id"]
        assert "visit_date" in visits["columns"]
        insert = next(r for r in visits["rows"] if r["op"] == "insert")
        assert insert["values"]["visit_date"] > 10**12
        # The WAL-only title change is in the diff (the -wal was folded in).
        places = tables["moz_places"]
        assert any(
            c["column"] == "title"
            for r in places["rows"]
            if r["op"] == "update"
            for c in r["changes"]
        )

        text = (kept.dir / "diff.txt").read_text(encoding="utf-8")
        assert text == watchlist_store.version_diff(kept.dir) == kept.text
        for tag in ("[success]", "[warning]", "[error]", "[/", "\\["):
            assert tag not in text
        assert "Table moz_historyvisits" in text
        assert "visit_date" in text  # column names
        assert "ms epoch" in text  # readable time hint next to the raw value
        hint = text.split("ms epoch")[0].rsplit("(", 1)[1]
        assert datetime.fromisoformat(hint.rstrip(", ")).utcoffset() is not None
        assert "  ->  " in text  # updates: old -> new

    def test_bytes_changed_but_not_the_content_is_explained(self):
        self._stage(1)
        watchlist_store.keep_version(self.PATH)
        staging = self._stage(1)
        # Same rows, different bytes (a free page): a version, but no change.
        (staging / "places.sqlite").write_bytes(
            (staging / "places.sqlite").read_bytes() + b"\x00" * 4096
        )
        kept = watchlist_store.keep_version(self.PATH)
        assert not kept.changed
        doc = watchlist_store.version_diff_doc(kept.dir)
        assert doc["changed"] is False
        assert "bytes changed" in doc["note"]

    def test_checks_are_appended_not_rewritten(self):
        for n in range(3):
            watchlist_store.append_check(
                self.PATH,
                {"at": watchlist_store.iso_tz(), "same_as": "v001", "n": n},
            )
        checks = watchlist_store.version_checks(self.PATH)
        assert [c["n"] for c in checks] == [0, 1, 2]
        file = watchlist_store.row_dir(self.PATH) / "checks.jsonl"
        assert len(file.read_text(encoding="utf-8").splitlines()) == 3
        # No version folder for a check.
        assert watchlist_store.version_dirs(self.PATH) == []

    def test_mark_entry_names_the_label_kind_and_seq(self):
        when = datetime(2026, 11, 18, 12, 30, 0)
        plain = watchlist_store.mark_entry(1, "open wikipedia", when)
        assert set(plain) == {"number", "name", "at"}
        assert plain["at"].startswith("2026-11-18T12:30:00.000")  # milliseconds
        assert _offset(plain["at"])
        label = watchlist_store.mark_entry(7, "", when, kind="start", seq=42)
        assert (label["kind"], label["seq"], label["name"]) == ("start", 42, "")
        # The old per-topic logs are gone (the session timeline replaces them).
        for name in ("append_mark", "append_timeline", "marks_file", "timeline_file"):
            assert not hasattr(watchlist_store, name)

    def test_readers_tolerate_unknown_fields_and_bad_lines(self, tmp_path):
        file = tmp_path / "evidence.jsonl"
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(
            '{"number": 1, "name": "a", "at": "x", "recorded_at": "x", "new": 1}\n'
            "not json\n",
            encoding="utf-8",
        )
        (mark,) = watchlist_store.read_jsonl(file)
        assert mark["new"] == 1


class TestQuickLook:
    """``v``: one copy per file beside the versions, replaced every time."""

    PATH = "/data/user/0/com.app/databases/app.db"

    def _keep(self, content: str, wal: str | None = None):
        staging = watchlist_store.quicklook_staging(self.PATH)
        (staging / "app.db").write_text(content)
        if wal is not None:
            (staging / "app.db-wal").write_text(wal)
        record = {"pulled_at": "2026-11-22T10:42:07+01:00", "trigger": "quicklook"}
        return watchlist_store.keep_quicklook(self.PATH, staging, record)

    def test_the_copy_lives_beside_the_versions_never_among_them(self, tmp_path):
        directory = self._keep("one")
        root = watchlist_store.files_root()
        assert directory == root.with_name("quicklook") / "com.app/databases/app.db"
        assert not directory.is_relative_to(root)
        assert watchlist_store.version_dirs(self.PATH) == []
        assert not watchlist_store.has_baseline(self.PATH)
        assert watchlist_store.quicklook_file(self.PATH).read_text() == "one"
        assert watchlist_store.quicklook_record(self.PATH)["trigger"] == "quicklook"
        assert watchlist_store.quicklook_time(self.PATH) == watchlist_store.local_naive(
            datetime.fromisoformat("2026-11-22T10:42:07+01:00")
        )

    def test_the_next_look_replaces_the_copy_and_its_companions(self):
        self._keep("one", wal="old wal")
        self._keep("two")
        directory = watchlist_store.quicklook_dir(self.PATH)
        assert sorted(p.name for p in directory.iterdir()) == [
            "acquisition.json",
            "app.db",
        ]
        assert watchlist_store.quicklook_file(self.PATH).read_text() == "two"

    def test_a_failed_pull_keeps_the_previous_copy(self):
        self._keep("one")
        staging = watchlist_store.quicklook_staging(self.PATH)
        (staging / "app.db").write_text("half")
        watchlist_store.discard_quicklook_staging(self.PATH)
        assert not staging.exists()
        assert watchlist_store.quicklook_file(self.PATH).read_text() == "one"

    def test_dot_dot_never_climbs_out(self):
        for path in ("/data/data/../files/com.app/databases/a.db", "/data/data/.."):
            for directory in (
                watchlist_store.quicklook_dir(path),
                watchlist_store.row_dir(path),
            ):
                assert ".." not in directory.parts
        root = watchlist_store.files_root()
        assert watchlist_store.row_dir("/data/data/../x").is_relative_to(root)

    def test_a_pulled_folder_is_not_kept(self):
        self._keep("one")
        staging = watchlist_store.quicklook_staging(self.PATH)
        (staging / "app.db").mkdir()
        with pytest.raises(ValueError, match="folder"):
            watchlist_store.keep_quicklook(self.PATH, staging, {})
        assert watchlist_store.quicklook_file(self.PATH).read_text() == "one"

    def test_no_copy_yet(self):
        assert watchlist_store.quicklook_file(self.PATH) is None
        assert watchlist_store.quicklook_record(self.PATH) is None
        assert watchlist_store.quicklook_time(self.PATH) is None


def test_version_type_prefers_the_record_then_identifies_the_copy(
    tmp_path, monkeypatch
):
    from sandroid.core import file_inspect

    monkeypatch.setenv("RESULTS_PATH", str(tmp_path))
    monkeypatch.setattr(file_inspect, "_LIBMAGIC", (None, ""))
    path = "/data/data/com.app/shared_prefs/p.xml"
    current = watchlist_store.reset_current(path)
    (current / "p.xml").write_text("<map/>", encoding="utf-8")
    old = watchlist_store.promote(path)  # no record: identified from the copy
    found = watchlist_store.version_type(old, path)
    assert (found.kind, found.source) == ("xml", "sandroid")
    current = watchlist_store.reset_current(path)
    (current / "p.xml").write_text("<map/>", encoding="utf-8")
    recorded = {"label": "XML document", "kind": "xml", "source": "libmagic 5.46"}
    new = watchlist_store.promote(path, record={"type": recorded})
    assert watchlist_store.version_type(new, path).source == "libmagic 5.46"


# -- the pull core (core/watch_pull.py) and the pull signal -------------------


class _Device:
    """A fake device for :class:`watch_pull.PullAccess`."""

    def __init__(self, files: dict[str, str]) -> None:
        self.files = files
        self.pulls: list[str] = []

    def access(self, **kw):
        from sandroid.core import watch_pull

        return watch_pull.PullAccess(
            pull_file=self.pull_file,
            facts=self.facts,
            is_dir=lambda path: False,
            clock=lambda: {"off_wall": 0.0},
            serial=lambda: "emu-7",
            **kw,
        )

    def facts(self, paths):
        import hashlib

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

        self.pulls.append(remote)
        ok = remote in self.files
        if ok:
            Path(local).parent.mkdir(parents=True, exist_ok=True)
            Path(local).write_text(self.files[remote], encoding="utf-8")
        error = None if ok else "adb: error: failed to stat remote object: No such file"
        return type("R", (), {"success": ok, "error": error})()


CORE_PATH = "/data/data/com.app/shared_prefs/p.xml"


class TestPullCore:
    def test_a_version_records_trigger_serial_type_and_mark(self):
        from sandroid.core import timeline, watch_pull

        device = _Device({CORE_PATH: "<map />\n"})
        mark = {"number": 2, "name": "login"}
        heard: list = []
        watchlist_store.subscribe_pulls(lambda p, o: heard.append((p, o)))
        with timeline.capture() as lines:
            outcome = watch_pull.pull_version(
                CORE_PATH,
                access=device.access(),
                trigger="ai",
                actor="ai",
                active_mark=lambda when: mark,
            )
        assert (outcome.kind, outcome.baseline, outcome.changed) == (
            "version",
            True,
            None,
        )
        assert outcome.role_result == (outcome.version, None)
        record = watchlist_store.version_record(outcome.version_dir)
        assert (record["trigger"], record["serial"]) == ("ai", "emu-7")
        assert record["mark"] == mark
        assert record["actor"] == "ai"
        assert record["device_clock"] == {"off_wall": 0.0}
        assert record["type"]["kind"]
        assert outcome.file_type is not None
        ((path, signalled),) = heard  # the signal fired once
        assert (path, signalled) == (CORE_PATH, outcome)
        (line,) = lines
        assert (line["actor"], line["dev"], line["data"]["trigger"]) == (
            "ai",
            "emu-7",
            "ai",
        )

    def test_an_unchanged_device_hash_is_one_check_line_and_no_pull(self):
        from sandroid.core import watch_pull

        device = _Device({CORE_PATH: "<map />\n"})
        first = watch_pull.pull_version(CORE_PATH, access=device.access())
        again = watch_pull.pull_version(
            CORE_PATH, access=device.access(), trigger="auto"
        )
        assert again.kind == "check"
        assert again.version == first.version
        assert device.pulls == [CORE_PATH]  # the check pulled nothing
        assert len(watchlist_store.version_dirs(CORE_PATH)) == 1
        (check,) = watchlist_store.version_checks(CORE_PATH)
        assert (check["trigger"], check["same_as"]) == ("auto", "v001")
        assert again.check == check

    def test_pulls_checks_and_quick_looks_are_own_reads(self):
        """Every pull, check and quick look notes a read window on the file
        and its SQLite companions, so the monitor leaves Sandroid's own
        stat / sha256sum / sh / adbd reads out of the app's activity.
        """
        import time

        from sandroid.ai import device_files as df
        from sandroid.core import watch_pull

        device = _Device({CORE_PATH: "<map />\n"})
        before = time.time()
        watch_pull.pull_version(CORE_PATH, access=device.access(), trigger="auto")
        watch_pull.pull_version(CORE_PATH, access=device.access(), trigger="auto")
        watch_pull.pull_quicklook(CORE_PATH, access=device.access())
        windows = df.tool_read_windows(CORE_PATH, serial="emu-7")
        assert len(windows) >= 3  # the pull, the check, the quick look
        assert df.tool_read_at(CORE_PATH, before + 0.01, serial="emu-7")
        assert df.tool_read_windows(CORE_PATH + "-wal", serial="emu-7")
        assert not df.tool_read_windows(CORE_PATH, serial="other-device")
        for name in ("sha256sum", "sh", "adbd", "stat"):
            assert df.is_own_read_process(name)

    def test_a_failed_pull_still_notes_its_reads(self):
        from sandroid.ai import device_files as df
        from sandroid.core import watch_pull

        path = CORE_PATH + ".gone"
        watch_pull.pull_version(path, access=_Device({}).access())
        assert df.tool_read_windows(path, serial="emu-7")

    def test_missing_for_a_rewind_is_absent_else_an_error(self):
        from sandroid.core import watch_pull

        device = _Device({})
        rewind = {"role": "before", "rec_id": "r", "run": 1}
        absent = watch_pull.pull_version(
            CORE_PATH, access=device.access(), trigger="rewind-before", rewind=rewind
        )
        assert absent.role_result == ("absent", None)
        failed = watch_pull.pull_version(CORE_PATH, access=device.access())
        assert failed.kind == "error"
        assert failed.error == watch_pull.NOT_ON_DEVICE
        assert not (watchlist_store.row_dir(CORE_PATH) / ".current").exists()

    def test_a_manual_pull_of_a_missing_file_says_not_on_the_device(self):
        """Asked for: still an answer (an error outcome, a warn line), in
        plain words instead of "pull failed"; adb's words stay in the data.
        """
        from sandroid.core import timeline, watch_pull

        device = _Device({})
        rewind = {"role": "after", "rec_id": "r", "run": 1}
        with timeline.capture() as lines:
            manual = watch_pull.pull_version(CORE_PATH, access=device.access())
            look = watch_pull.pull_quicklook(CORE_PATH, access=device.access())
            watch_pull.pull_version(
                CORE_PATH, access=device.access(), trigger="rewind-after",
                rewind=rewind,
            )  # fmt: skip
        assert (manual.kind, manual.error) == ("error", watch_pull.NOT_ON_DEVICE)
        assert (look.kind, look.error) == ("error", watch_pull.NOT_ON_DEVICE)
        rel = "shared_prefs/p.xml"
        assert [(ln["summary"], ln["level"]) for ln in lines] == [
            (f"not on the device · {rel}", "warn"),
            (f"not on the device · {rel}", "warn"),
            # Rewind's absent role: a fact, info (it said "pull failed").
            (f"not on the device · {rel}", "info"),
        ]
        assert "No such file" in lines[0]["data"]["error"]
        assert lines[0]["data"]["absent"] is True

    @pytest.mark.parametrize("trigger", ["auto", "privacy", "session-start"])
    def test_a_file_gone_before_an_automatic_pull_is_no_error(self, trigger, caplog):
        """E2E (com.weather.Weather): SharedPreferences' ``<name>.xml.bak``
        is renamed in and deleted within milliseconds; the auto-pull found
        it gone and wrote a "pull failed" warn line every ~10 s. Gone is a
        fact: an ``absent`` outcome, no timeline line, no WARNING.
        """
        import logging

        from sandroid.core import timeline, watch_pull

        path = CORE_PATH + ".bak"
        heard: list = []
        watchlist_store.subscribe_pulls(lambda p, o: heard.append(o))
        with caplog.at_level(logging.DEBUG), timeline.capture() as lines:
            outcome = watch_pull.pull_version(
                path, access=_Device({}).access(), trigger=trigger
            )
        assert (outcome.kind, outcome.ok, outcome.error) == ("absent", True, None)
        assert outcome.detail == watch_pull.NOT_ON_DEVICE
        assert lines == []
        assert heard == [outcome]  # the row still hears it
        assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
        assert not (watchlist_store.row_dir(path) / ".current").exists()
        assert watchlist_store.version_dirs(path) == []

    @pytest.mark.parametrize(
        "error",
        ["error: device 'emulator-5560' not found", "Permission denied"],
    )
    def test_a_real_failure_of_an_automatic_pull_stays_an_error(self, error, caplog):
        import logging

        from sandroid.core import timeline, watch_pull

        device = _Device({})
        device.pull_file = lambda remote, local: type(
            "R", (), {"success": False, "error": error}
        )()
        with caplog.at_level(logging.DEBUG), timeline.capture() as lines:
            outcome = watch_pull.pull_version(
                CORE_PATH, access=device.access(), trigger="auto"
            )
        assert (outcome.kind, outcome.error) == ("error", error)
        ((summary, level),) = [(ln["summary"], ln["level"]) for ln in lines]
        assert (summary, level) == ("pull failed · shared_prefs/p.xml", "warn")
        if "not found" in error:
            # quiet_adb_warnings held the service's warning back: ours.
            assert [r for r in caplog.records if r.levelno >= logging.WARNING]

    def test_should_stop_keeps_nothing(self):
        from sandroid.core import watch_pull

        device = _Device({CORE_PATH: "x"})
        outcome = watch_pull.pull_version(
            CORE_PATH, access=device.access(should_stop=lambda: "cancelled")
        )
        assert outcome.kind == "error"
        assert "cancelled" in outcome.error
        assert device.pulls == []
        assert watchlist_store.version_dirs(CORE_PATH) == []

    def test_a_quick_look_replaces_its_copy_and_records_the_serial(self):
        from sandroid.core import watch_pull

        device = _Device({CORE_PATH: "one"})
        first = watch_pull.pull_quicklook(CORE_PATH, access=device.access())
        assert first.kind == "quicklook"
        # No actor given: the record names none.
        assert "actor" not in watchlist_store.quicklook_record(CORE_PATH)
        device.files[CORE_PATH] = "two"
        second = watch_pull.pull_quicklook(
            CORE_PATH, access=device.access(), actor="ai"
        )
        assert second.version_dir == first.version_dir
        assert watchlist_store.quicklook_file(CORE_PATH).read_text() == "two"
        record = watchlist_store.quicklook_record(CORE_PATH)
        assert (record["trigger"], record["serial"]) == ("quicklook", "emu-7")
        # The AI's quick look says so in the record itself, not only the
        # timeline; the trigger stays "quicklook".
        assert record["actor"] == "ai"
        assert second.record["actor"] == "ai"
        assert watchlist_store.version_dirs(CORE_PATH) == []

    def test_a_failing_core_step_is_an_error_outcome_never_raised(self):
        from sandroid.core import watch_pull

        def boom(paths):
            raise RuntimeError("adb went away")

        access = watch_pull.PullAccess(facts=boom, serial=lambda: None)
        outcome = watch_pull.pull_version(CORE_PATH, access=access)
        assert (outcome.kind, outcome.error) == ("error", "adb went away")


class TestPullSignal:
    def test_subscribe_notify_unsubscribe(self):
        heard: list = []

        def listener(path, outcome):
            heard.append((path, outcome))

        def broken(path, outcome):
            raise RuntimeError("never stops the others")

        watchlist_store.subscribe_pulls(broken)
        watchlist_store.subscribe_pulls(listener)
        watchlist_store.subscribe_pulls(listener)  # once only
        assert watchlist_store.has_pull_listener(listener)
        watchlist_store.notify_pull("/x", "outcome")
        assert heard == [("/x", "outcome")]
        watchlist_store.unsubscribe_pulls(listener)
        watchlist_store.unsubscribe_pulls(listener)  # unknown: ignored
        watchlist_store.notify_pull("/y", "outcome")
        assert heard == [("/x", "outcome")]

    def test_device_stat_parses_size_and_type(self):
        from sandroid.core import watch_pull

        class FakeAdb:
            @staticmethod
            def send_adb_command(cmd):
                return (
                    "12|regular file|/data/a\n4096|directory|/data/d\nSDROID_STAT_DONE\n",
                    "",
                )

        got = watch_pull.device_stat(["/data/a", "/data/d", "/data/gone"], FakeAdb)
        assert got == {
            "/data/a": {"size": 12, "type": "regular file"},
            "/data/d": {"size": 4096, "type": "directory"},
        }

        class DeadAdb:
            @staticmethod
            def send_adb_command(cmd):
                return "", "error: no devices"

        assert watch_pull.device_stat(["/data/a"], DeadAdb) is None

    def test_device_stat_follows_symlinks(self):
        """A link to a regular file passes get_file_diff's type check, a link
        to a folder does not (the stat follows links, like the pull).
        """
        from sandroid.ai.errors import ToolExecutionError
        from sandroid.ai.tools.monitor_control import _check_pullable
        from sandroid.core import watch_pull

        seen: list[str] = []

        class LinkAdb:
            @staticmethod
            def send_adb_command(cmd):
                seen.append(cmd)
                if "stat -L " in cmd:
                    lines = "12|regular file|/data/f\n4096|directory|/data/d\n"
                else:
                    lines = "7|symbolic link|/data/f\n7|symbolic link|/data/d\n"
                return lines + "SDROID_STAT_DONE\n", ""

        got = watch_pull.device_stat(["/data/f", "/data/d"], LinkAdb)
        assert "stat -L -c" in seen[0]
        assert got["/data/f"] == {"size": 12, "type": "regular file"}
        _check_pullable("/data/f", ["/data/f"], got)
        with pytest.raises(ToolExecutionError, match="not a regular file"):
            _check_pullable("/data/d", ["/data/d"], got)
