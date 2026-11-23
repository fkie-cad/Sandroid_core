"""Whole device file lists of a recording (``core/rewind.py``): parsing (v2
and older v1 lines), the kept TSV, classification, owners, and the Review
list's scope filter, groups and monitor marks. Pure logic, no device.
"""

from __future__ import annotations

import pytest

from sandroid.core import rewind

F = rewind.FileFact


def _fact(size=1, mtime=10, stamp="t1", ctime="c1", inode=7, uid=10100, perm="660"):
    return F(size, mtime, stamp, ctime, inode, uid, perm)


# -- parsing -----------------------------------------------------------------


def test_parse_v2_lines_with_pipes_in_the_name_and_shared_storage():
    text = (
        "96000|1763642162|2026-11-20 13:36:02.123456789 +0100|"
        "2026-11-20 13:36:03.000000001 +0100|4242|10123|660|"
        "/data/data/p/files/a|b c.sqlite\n"
        "5|1763642100|2026-11-20 13:35:00.0 +0100|2026-11-20 13:35:00.0 +0100|"
        "99|1023|664|/data/media/0/Download/x.pdf\n"
        "garbage|line\n"
    )
    facts = rewind.parse_file_list(text)
    fact = facts["/data/data/p/files/a|b c.sqlite"]
    assert fact == F(96000, 1763642162, "2026-11-20 13:36:02.123456789 +0100",
                     "2026-11-20 13:36:03.000000001 +0100", 4242, 10123, "660")  # fmt: skip
    # Shared storage's lower filesystem is keyed as /sdcard.
    assert facts["/sdcard/Download/x.pdf"].uid == 1023
    assert len(facts) == 2


def test_parse_v1_lines_still_work_and_are_canonical():
    text = (
        "12 1763642100 2026-11-20 13:35:00.0 +0100 /data/user/0/p/files/x\n"
        "3 1763642100 /data/data/p/short\n"
    )
    facts = rewind.parse_file_list(text)
    assert facts["/data/data/p/files/x"] == F(12, 1763642100,
                                             "2026-11-20 13:35:00.0 +0100")  # fmt: skip
    assert facts["/data/data/p/short"].ctime is None


def test_list_path_maps_shared_storage_and_aliases():
    assert rewind.list_path("/data/media/0/DCIM/a.jpg") == "/sdcard/DCIM/a.jpg"
    assert rewind.list_path("/storage/emulated/0/x") == "/sdcard/x"
    assert rewind.list_path("/data/user/0/p/f") == "/data/data/p/f"
    assert rewind.list_path("/data/system/packages.xml") == "/data/system/packages.xml"


# -- the kept TSV -------------------------------------------------------------


def test_tsv_v2_round_trip(tmp_path):
    facts = {
        "/data/data/p/a b": _fact(),
        "/data/system/x": F(3, 4, "s", None, None, None, None),
    }
    path = tmp_path / "files_start.tsv"
    rewind.write_file_list(path, facts)
    assert path.read_text().splitlines()[0] == rewind.LIST_HEADER
    assert rewind.read_file_list(path) == facts
    assert rewind.list_version(path) == 2


def test_tsv_v1_of_older_recordings_still_reads(tmp_path):
    path = tmp_path / "files_start.tsv"
    path.write_text(
        "12\t1763642100\t2026-11-20 13:35:00.0 +0100\t/data/data/p/x\n"
        "3\t5\t5\t/sdcard/Android/data/p/y\n"
    )
    facts = rewind.read_file_list(path)
    assert facts == {
        "/data/data/p/x": F(12, 1763642100, "2026-11-20 13:35:00.0 +0100"),
        "/sdcard/Android/data/p/y": F(3, 5, "5"),
    }
    assert rewind.list_version(path) == 1
    assert rewind.read_file_list(tmp_path / "missing.tsv") is None
    assert rewind.list_version(tmp_path / "missing.tsv") is None


def test_only_app_dirs_keeps_the_app_folders_for_an_old_start_list():
    facts = {
        "/data/data/p/x": _fact(),
        "/sdcard/Android/data/p/y": _fact(),
        "/data/system/z": _fact(),
        "/sdcard/Download/w": _fact(),
    }
    assert set(rewind.only_app_dirs(facts, "p")) == {
        "/data/data/p/x",
        "/sdcard/Android/data/p/y",
    }
    assert rewind.only_app_dirs(facts, None) == {}


# -- classification -----------------------------------------------------------


def test_monitor_writers_name_the_process_never_its_thread():
    lines = [
        # known at the time: the full name (data.proc)
        {"src": "files", "kind": "modify", "dev": "emu", "pid": 1234, "tid": 1300,
         "data": {"path": "/data/data/com.android.providers.contacts/db",
                  "process": "android.process.acore · ackgroundThread",
                  "proc": "android.process.acore"}},
        # unknown then, named by a later monitor/names line
        {"src": "files", "kind": "modify", "dev": "emu", "pid": 1897, "tid": 1901,
         "data": {"path": "/sdcard/Alarms/a", "process": "pid 1897 · Alarm"}},
        # exited before any read: stays "pid N"
        {"src": "files", "kind": "create", "dev": "emu", "pid": 4242, "tid": 4242,
         "data": {"path": "/sdcard/Alarms/a", "process": "pid 4242 · sh"}},
        # App scope (no full name): the label, not the thread
        {"src": "files", "kind": "modify", "dev": "emu", "pid": 4665, "tid": 4700,
         "data": {"path": "/data/data/org.x/f", "process": "main · Cache2 I/O"}},
        {"src": "monitor", "kind": "names", "dev": "emu",
         "data": {"names": {"1897": "com.google.android.deskclock"}}},
        # another device's pid 4242 says nothing about this one's
        {"src": "monitor", "kind": "names", "dev": "other",
         "data": {"names": {"4242": "elsewhere"}}},
    ]  # fmt: skip
    writers = rewind.monitor_writers(lines)
    assert writers == {
        "/data/data/com.android.providers.contacts/db": ["android.process.acore"],
        "/sdcard/Alarms/a": ["com.google.android.deskclock", "pid 4242"],
        "/data/data/org.x/f": ["main"],
    }


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        (None, _fact(), ("new", "")),
        (_fact(), None, ("deleted", "")),
        (_fact(), _fact(size=2, stamp="t2", ctime="c2"), ("changed", "")),
        # atomic replace (rename over it): a new inode, even with equal facts
        (_fact(), _fact(inode=8, ctime="c2"), ("changed", "replaced")),
        (_fact(), _fact(perm="600", ctime="c2"), ("changed", "permissions changed")),
        (_fact(), _fact(uid=10200, ctime="c2"), ("changed", "permissions changed")),
        # same-size overwrite with the modification time set back
        (_fact(), _fact(ctime="c2"), ("changed", "time unchanged")),
        (_fact(), _fact(), None),
    ],
)
def test_classify(old, new, expected):
    assert rewind.classify(old, new) == expected


def test_v1_facts_compare_only_size_and_stamp():
    old = F(1, 10, "t1")  # an older list: no ctime, inode, owner
    assert rewind.classify(old, _fact()) is None
    assert rewind.classify(old, _fact(size=2)) == ("changed", "")


def test_diff_entries_carry_detail_and_owner_and_state_words():
    out = rewind.diff_file_lists(
        {"/a": _fact(), "/b": _fact()}, {"/a": _fact(ctime="c9"), "/b": _fact()}
    )
    (entry,) = out
    assert (entry["path"], entry["state"], entry["detail"]) == (
        "/a",
        "changed",
        "time unchanged",
    )
    assert entry["uid"] == 10100
    assert rewind.state_words(entry) == "changed, time unchanged"
    assert rewind.state_words({"state": "new", "detail": ""}) == "new"


def test_sandroids_own_helper_files_are_left_out_of_the_diff():
    """E2E: the first recording listed Sandroid's own uihelper.jar push as
    "new". Only its exact helper paths go; other /data/local/tmp files stay.
    """
    tmp = "/data/local/tmp"
    start = {f"{tmp}/frida-server": _fact(), f"{tmp}/sandroid/clock_hold": _fact()}
    stop = {
        f"{tmp}/sandroid-uihelper.jar": _fact(),
        f"{tmp}/sandroid-shots/1-1.png": _fact(),
        f"{tmp}/gost": _fact(),
        f"{tmp}/dropped.bin": _fact(),  # not ours: malware drops files here
        f"{tmp}/sandroid-uihelper.jar.bak": _fact(),  # not an exact match
    }
    out = rewind.diff_file_lists(start, stop)
    assert sorted(e["path"] for e in out) == [
        f"{tmp}/dropped.bin",
        f"{tmp}/sandroid-uihelper.jar.bak",
    ]


def test_own_helper_paths_match_the_modules_that_write_them():
    from sandroid.core import device_clock, device_guard, fsmon, uihelper
    from sandroid.core.kprobe_tracer import KprobeTracer
    from sandroid.core.proxy_manager import _CA_STAGE_PATH
    from sandroid.services import identity, setup_checks, tracking_service
    from sandroid.world import helper

    for path in (
        uihelper.REMOTE_JAR,
        device_guard.RELAY_CONFIG,
        _CA_STAGE_PATH,
        KprobeTracer._CHECK_FILE,
        tracking_service.PIDFILE,
        fsmon.FSMon.FS_MON_BINARY,
        f"{uihelper.REMOTE_SHOT_DIR}/1-1.png",
        device_clock.HOLD_MARKER,
        setup_checks.SELINUX_MARKER,
        f"{helper.DEVICE_DIR}/x",
        f"{identity.DEVICE_DIR}/x",
    ):
        assert rewind.is_own_device_file(path), path


# -- owners -------------------------------------------------------------------

_PACKAGES = (
    "com.app 10100 0 /data/user/0/com.app default:targetSdkVersion=34 3003\n"
    "com.other 10200 0 /data/user/0/com.other default 3003\n"
    "com.shared.a 10300 0 /data/user/0/com.shared.a platform none\n"
    "com.shared.b 10300 0 /data/user/0/com.shared.b platform none\n"
    "com.android.providers.media.module 10050 0 /data/x default none\n"
    "broken line\n"
)


def test_parse_packages_list_joins_shared_uids():
    owners = rewind.parse_packages_list(_PACKAGES)
    assert owners[10100] == ["com.app"]
    assert owners[10300] == ["com.shared.a", "com.shared.b"]
    assert len(owners) == 4


@pytest.mark.parametrize(
    ("uid", "pkg", "path", "words"),
    [
        (10100, "com.app", None, "the app"),
        (10200, "com.app", None, "other app com.other"),
        (10200, None, None, "app com.other"),
        (1010200, "com.app", None, "other app com.other"),  # user 10: app id
        (10300, "com.app", None, "other app com.shared.a, com.shared.b"),
        (1000, "com.app", None, "Android system"),
        (0, "com.app", None, "Android system"),
        (10999, "com.app", None, "unknown app (uid 10999)"),
        (20100, "com.app", None, "the app"),  # its SDK sandbox
        (90012, "com.app", None, "isolated process"),
        (None, "com.app", None, "owner unknown"),
        # shared storage: an app's folder by its path, the rest by MediaProvider
        (10050, "com.app", "/sdcard/Android/data/com.app/files/x", "the app"),
        (1023, "com.app", "/data/media/0/Android/media/com.other/y",
         "other app com.other"),
        (1023, "com.app", "/sdcard/Download/z.pdf", "shared storage"),
        (10050, "com.app", "/sdcard/DCIM/a.jpg", "shared storage"),
        (10200, "com.app", "/sdcard/Documents/b", "other app com.other"),
    ],
)  # fmt: skip
def test_owner_words(uid, pkg, path, words):
    owners = {str(k): v for k, v in rewind.parse_packages_list(_PACKAGES).items()}
    assert rewind.owner_words(uid, owners, pkg, path) == words


# -- the Review list ------------------------------------------------------------


def _entries():
    return [
        {"path": "/data/data/com.app/files/a", "state": "changed", "uid": 10100},
        {"path": "/sdcard/Android/data/com.app/b", "state": "new", "uid": 1023},
        {"path": "/data/system/packages.xml", "state": "changed", "uid": 1000},
        {"path": "/data/misc/x", "state": "new", "uid": 1000},
        {"path": "/data/data/com.other/c", "state": "deleted", "uid": 10200},
        {"path": "/sdcard/Download/d", "state": "new", "uid": 1023},
    ]


def test_scope_filter_app_custom_device():
    entries = _entries()
    app = rewind.scope_filter(entries, "app", "com.app", [])
    assert [e["path"] for e in app] == [
        "/data/data/com.app/files/a",
        "/sdcard/Android/data/com.app/b",
    ]
    custom = rewind.scope_filter(entries, "custom", "com.app", ["/storage/emulated/0/"])
    assert [e["path"] for e in custom] == [
        "/sdcard/Android/data/com.app/b",
        "/sdcard/Download/d",
    ]
    assert rewind.scope_filter(entries, "custom", "com.app", []) == []
    assert rewind.scope_filter(entries, "device", None, []) == entries
    assert rewind.scope_filter(entries, "app", None, []) == []
    assert rewind.default_scope("com.app") == "app"
    assert rewind.default_scope(None) == "device"


def test_group_changes_app_first_then_owners_with_counts():
    owners = {str(k): v for k, v in rewind.parse_packages_list(_PACKAGES).items()}
    groups = rewind.group_changes(_entries(), "com.app", owners)
    assert [(title, len(items)) for title, items in groups] == [
        ("In the app's folders", 2),
        ("Elsewhere on the device: Android system", 2),
        ("Elsewhere on the device: other app com.other", 1),
        ("Elsewhere on the device: shared storage", 1),
    ]
    # Nothing is dropped.
    assert sum(len(items) for _t, items in groups) == len(_entries())


def test_group_changes_without_an_app_has_no_app_group():
    owners = {str(k): v for k, v in rewind.parse_packages_list(_PACKAGES).items()}
    titles = [t for t, _ in rewind.group_changes(_entries(), None, owners)]
    assert "In the app's folders" not in titles
    assert titles[0] == "Android system"
    assert "App com.app" in titles


def test_monitor_writers_key_shared_storage_like_the_list():
    lines = [
        {"src": "files", "kind": "modify",
         "data": {"path": "/data/media/0/Download/d", "process": "mp"}},
        {"src": "files", "kind": "rename",
         "data": {"path": "/data/data/com.app/t", "new_path": "/data/data/com.app/u",
                  "process": "com.app"}},
        {"src": "files", "kind": "modify", "data": {"path": "/data/x"}},  # no process
    ]  # fmt: skip
    writers = rewind.monitor_writers(lines)
    assert writers == {
        "/sdcard/Download/d": ["mp"],
        "/data/data/com.app/t": ["com.app"],
        "/data/data/com.app/u": ["com.app"],
    }
    listed = [{"path": "/sdcard/Download/d", "state": "new", "written_by": ["old"]},
              {"path": "/data/system/y", "state": "new", "written_by": ["old"]}]  # fmt: skip
    out = rewind.annotate_changes(listed, writers)
    assert out[0]["written_by"] == ["mp"]
    assert "written_by" not in out[1]  # a re-collect drops a stale mark


@pytest.mark.parametrize(
    ("start", "stop", "words"),
    [
        (True, True, ""),
        (None, None, ""),  # an older recording: unknown, say nothing
        (False, False, "Monitor was off: which process wrote a file is not shown."),
        (True, False, "Monitor was on for part of the recording"),
        (False, True, "Monitor was on for part of the recording"),
    ],
)
def test_monitor_words(start, stop, words):
    out = rewind.monitor_words(start, stop)
    assert out.startswith(words) if words else out == ""


def test_old_recording_json_loads_with_the_new_fields_defaulted():
    rec = rewind.Recording.from_dict(
        {"rec_id": "rec-1", "name": "R", "pkg": "p", "serial": "s", "unknown": 1}
    )
    assert (rec.run_id, rec.owners, rec.custom_paths) == ("", {}, [])
    assert rec.monitor_on is None
    assert rec.monitor_on_stop is None
