"""Tests for sandroid.services.row_highlights (the AI highlight store)."""

from __future__ import annotations

import json
import stat
import threading
import time

import pytest

from sandroid.services import row_highlights as rh
from sandroid.services.row_highlights import (
    MAX_KEYS_PER_SET,
    MAX_SETS_PER_LENS,
    HighlightError,
    HighlightStore,
)
from sandroid.tui.row_annotations import PRIORITY_AI, RowAnnotationRegistry


class _Calls(list):
    reg: RowAnnotationRegistry


@pytest.fixture
def notes(monkeypatch):
    """A private annotation registry; returns the recorded notify calls."""
    reg = RowAnnotationRegistry()
    calls = _Calls()
    calls.reg = reg
    reg.subscribe(lambda lens, keys: calls.append((lens, keys)))
    monkeypatch.setattr(rh, "registry", lambda: reg)
    return calls


@pytest.fixture
def store(notes):
    return HighlightStore()


def test_create_assigns_ids_slots_and_short_labels(store):
    a = store.create("network", "POST requests to api.example.com", reasons={"f1": "x"})
    b = store.create("network", "tracking", reasons={})
    c = store.create("files", "personal data")
    assert (a.id, a.slot) == ("h1", 1)
    assert (b.id, b.slot) == ("h2", 2)
    assert (c.id, c.slot) == ("h3", 1)
    assert len(a.short) <= 14
    # Filler words go, content words stay; a cut word gets an ellipsis.
    assert a.short == "POST api.exam…"
    assert [s.id for s in store.sets("network")] == ["h1", "h2"]


@pytest.mark.parametrize(
    ("label", "short"),
    [
        ("files with personal data", "personal data"),
        ("show only requests that contain email", "email"),
        ("POST requests to api.x", "POST api.x"),
        ("all requests to tracker hosts", "tracker hosts"),
        ("tracking", "tracking"),
        ("Supercalifragilisticexpialidocious", "Supercalifrag…"),
        ("highlight all files", "highlight all"),  # nothing but filler
    ],
)
def test_short_label_keeps_content_words(label, short):
    assert rh.short_label(label) == short
    assert len(rh.short_label(label)) <= rh.SHORT_MAX


def test_lowest_free_slot_and_ids_never_reused(store):
    for i in range(MAX_SETS_PER_LENS):
        store.create("network", f"s{i}")
    with pytest.raises(HighlightError, match="already has 4"):
        store.create("network", "too many")
    store.remove("h2")
    new = store.create("network", "again")
    assert new.slot == 2
    assert new.id == "h5"


def test_bad_lens_unknown_set_and_key_cap(store):
    with pytest.raises(HighlightError):
        store.create("timeline", "x")
    with pytest.raises(HighlightError):
        store.add("h9", {"a": "b"})
    with pytest.raises(HighlightError):
        store.create(
            "network", "big", reasons={f"k{i}": "" for i in range(MAX_KEYS_PER_SET + 1)}
        )
    hs = store.create("network", "x", reasons={f"k{i}": "" for i in range(4999)})
    store.add(hs.id, {"k0": "again"})  # existing key: no growth
    with pytest.raises(HighlightError):
        store.add(hs.id, {"n1": "", "n2": ""})


def test_add_remove_replace_and_lookup(store):
    hs = store.create("network", "x", reasons={"f1": "first"})
    assert store.add(hs.id, {"f2": "second", "f3": "third"}) == 3
    assert store.remove_keys(hs.id, ["f1", "nope"]) == 2
    assert store.lookup("network", "f2") == ((hs.id, 1, "x", "second"),)
    assert store.lookup("network", "f1") == ()
    assert store.replace_keys(hs.id, {"f9": "nine"}) == 1
    assert store.lookup("network", "f2") == ()
    assert store.keys(hs.id) == ["f9"]


def test_reasons_are_clipped_and_files_keys_canonical(store):
    hs = store.create(
        "files",
        "x",
        reasons={"/data/user/0/com.a/shared_prefs/p.xml": "r" * 300},
    )
    (key,) = store.keys(hs.id)
    assert key == "/data/data/com.a/shared_prefs/p.xml"
    assert len(store.get(hs.id).reasons[key]) == 120


def test_annotations_and_filter_priority(store):
    a = store.create("network", "aa", reasons={"f1": "ra"})
    b = store.create("network", "bb", reasons={"f1": "rb"}, filter=True)
    notes_ = store.annotations_for("network", "f1")
    assert [n.group for n in notes_] == [b.id, a.id]
    first = notes_[0]
    assert first.source == "ai"
    assert first.colour_role == "highlight_2" == first.tint_role
    assert first.tint_amount == pytest.approx(0.18)
    assert first.priority == PRIORITY_AI + 1
    assert notes_[1].priority == PRIORITY_AI
    assert store.annotations_for("network", "f2") == []
    assert store.annotations_for("files", "f1") == []


def test_filter_predicate_one_per_lens(store):
    a = store.create("network", "a", reasons={"f1": ""})
    b = store.create("network", "b", reasons={"f2": ""})
    assert store.filter_predicate("network") is None
    store.set_filter("network", a.id)
    pred = store.filter_predicate("network")
    assert pred("f1")
    assert not pred("f2")
    assert store.filter_predicate("network") is pred  # cached per revision
    store.set_filter("network", b.id)
    assert store.filter_set("network") == b.id
    pred = store.filter_predicate("network")
    assert pred("f2")
    assert not pred("f1")
    with pytest.raises(HighlightError):
        store.set_filter("files", b.id)
    store.set_filter("network", None)
    assert store.filter_predicate("network") is None
    store.set_filter("network", b.id)
    store.remove(b.id)
    assert store.filter_set("network") is None


def test_registry_passes_with_store_registered(store, notes):
    notes.reg.register(store)
    hs = store.create("files", "x", reasons={"/sdcard/a": ""}, filter=True)
    assert notes.reg.passes("files", "/sdcard/a")
    assert not notes.reg.passes("files", "/sdcard/b")
    assert notes.reg.passes("network", "anything")
    assert notes.reg.tint_for("files", "/sdcard/a") == ("highlight_1", 0.18)
    store.clear("files")
    assert store.get(hs.id) is None
    assert notes.reg.passes("files", "/sdcard/b")


def test_notify_after_mutations(store, notes):
    hs = store.create("network", "x", reasons={"f1": ""})
    # A new set changes the bar / column / filter: the whole lens redraws.
    assert notes[-1] == ("network", None)
    store.add(hs.id, {"f2": ""})
    assert notes[-1] == ("network", frozenset({"f2"}))
    store.finish(hs.id, complete=False, stats={"scanned": 3})
    assert notes[-1] == ("network", None)
    assert store.get(hs.id).complete is False
    assert store.get(hs.id).stats == {"scanned": 3}
    empty = store.create("network", "empty")
    assert notes[-1] == ("network", None)
    store.remove(empty.id)
    assert notes[-1] == ("network", None)
    rev = store.revision
    store.clear()
    assert store.revision > rev
    assert notes[-1] == (None, None)


def test_notify_runs_outside_the_lock(notes):
    store = HighlightStore()
    seen: list[bool] = []

    def listener(lens, keys):
        # Another thread must be able to take the lock while we are notified.
        t = threading.Thread(target=lambda: seen.append(bool(store.sets())))
        t.start()
        t.join(1.0)
        seen.append(not t.is_alive())

    notes.reg.subscribe(listener)
    store.create("network", "x", reasons={"f1": ""})
    assert seen
    assert seen[-1] is True


def test_copies_are_detached(store):
    hs = store.create("network", "x", reasons={"f1": ""})
    copy = store.get(hs.id)
    copy.reasons["f2"] = "y"
    assert store.keys(hs.id) == ["f1"]


def test_persistence_round_trip(tmp_path, notes):
    store = HighlightStore()
    store.bind_folder(tmp_path)
    a = store.create(
        "network", "posts", reasons={"f1": "r"}, origin="structural", filter=True
    )
    store.create("files", "pii", reasons={"/sdcard/x": "email"}, origin="ai")
    store.finish(a.id, complete=False, stats={"scanned": 9})
    assert store.flush()
    path = tmp_path / "ai" / "highlights.json"
    assert path.is_file()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    data = json.loads(path.read_text())
    assert data["filters"] == {"network": "h1"}

    other = HighlightStore()
    other.bind_folder(tmp_path)
    assert [s.id for s in other.sets()] == ["h1", "h2"]
    loaded = other.get("h1")
    assert loaded.complete is False
    assert loaded.stats == {"scanned": 9}
    assert other.filter_set("network") == "h1"
    assert other.lookup("files", "/sdcard/x") == (("h2", 1, "pii", "email"),)
    # ids are not reused after a reload
    assert other.create("files", "next").id == "h3"


def test_bind_folder_switches_sessions(tmp_path, notes):
    one, two = tmp_path / "one", tmp_path / "two"
    store = HighlightStore()
    store.create("network", "memory only")  # unbound: memory
    store.bind_folder(None)
    assert len(store.sets()) == 1  # None while never bound keeps memory
    store.bind_folder(one)
    assert store.sets() == []
    store.create("network", "in one", reasons={"f1": ""})
    store.bind_folder(two)
    assert store.sets() == []
    assert store.lookup("network", "f1") == ()
    assert notes[-1] == (None, None)
    store.bind_folder(one)
    assert [s.label for s in store.sets()] == ["in one"]
    store.bind_folder(one)  # same folder: no reload, no notify
    store.bind_folder(None)
    assert store.sets() == []
    assert store.path is None


def test_corrupt_file_starts_empty(tmp_path, notes):
    path = tmp_path / "ai" / "highlights.json"
    path.parent.mkdir(parents=True)
    path.write_text("{not json")
    store = HighlightStore()
    store.bind_folder(tmp_path)
    assert store.sets() == []
    assert (tmp_path / "ai" / "highlights.json.bad").read_text() == "{not json"


_GOOD_SET = {
    "id": "h1",
    "lens": "network",
    "label": "posts",
    "short": "posts",
    "slot": 1,
    "reasons": {"f1": "r"},
}


@pytest.mark.parametrize(
    "data",
    [
        {"sets": [], "filters": ["x"]},  # filters not an object (verifier R6)
        {"sets": {"h1": _GOOD_SET}},
        {"sets": [{**_GOOD_SET, "label": 7}]},
        {"sets": [{**_GOOD_SET, "short": None}]},
        {"sets": [{**_GOOD_SET, "reasons": ["f1"]}]},
        {"sets": [{**_GOOD_SET, "reasons": {"f1": 3}}]},
        {"sets": [{**_GOOD_SET, "slot": "1"}]},
        {"sets": [{**_GOOD_SET, "slot": 9}]},
        {"sets": [{**_GOOD_SET, "complete": "yes"}]},
        {"sets": [{**_GOOD_SET, "basis": 3}]},
        {"sets": [{**_GOOD_SET, "id": 1}]},
        {"sets": [_GOOD_SET, {**_GOOD_SET, "id": "h2"}]},  # duplicate slot
        {"sets": [_GOOD_SET], "filters": {"network": "h9"}},
        {"sets": [_GOOD_SET], "next_id": "2"},
        ["not", "an", "object"],
    ],
)
def test_malformed_file_never_half_applies(tmp_path, notes, data):
    folder = tmp_path / "s"
    path = folder / "ai" / "highlights.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(data))
    store = HighlightStore()
    store.create("network", "mem", reasons={"a": "b"}, filter=True)
    store.bind_folder(folder)  # must not raise
    assert store.sets() == []
    assert store.lookup("network", "a") == ()
    assert store.filter_set("network") is None
    assert store.filter_predicate("network") is None
    assert not path.exists()
    assert json.loads((folder / "ai" / "highlights.json.bad").read_text()) == data
    # The store keeps working and writes a fresh file.
    assert store.create("network", "fresh", reasons={"f": "r"}).id == "h1"
    assert store.flush()
    assert json.loads(path.read_text())["sets"][0]["label"] == "fresh"


def test_valid_file_with_optional_fields_missing_loads(tmp_path, notes):
    path = tmp_path / "ai" / "highlights.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"sets": [_GOOD_SET], "filters": {"network": "h1"}}))
    store = HighlightStore()
    store.bind_folder(tmp_path)
    assert [s.id for s in store.sets()] == ["h1"]
    assert store.filter_set("network") == "h1"
    assert store.create("network", "next").id == "h2"


def test_generation_guards_mutations_after_a_session_switch(tmp_path, notes):
    store = HighlightStore()
    store.bind_folder(tmp_path / "one")
    hs = store.create("network", "run", reasons={"f1": ""})
    gen = hs.generation
    assert gen == store.generation
    assert store.get(hs.id).generation == gen
    store.add(hs.id, {"f2": ""}, generation=gen)
    store.bind_folder(tmp_path / "two")
    other = store.create("network", "other session", reasons={"z": ""})
    assert other.id == "h1"  # same id as the stale set
    assert store.generation != gen
    stale = [
        lambda: store.add("h1", {"f3": ""}, generation=gen),
        lambda: store.finish("h1", complete=True, generation=gen),
        lambda: store.set_filter("network", "h1", generation=gen),
        lambda: store.replace_keys("h1", {"f3": ""}, generation=gen),
        lambda: store.remove_keys("h1", ["z"], generation=gen),
        lambda: store.remove("h1", generation=gen),
        lambda: store.update_meta("h1", label="x", generation=gen),
        lambda: store.create("network", "late", generation=gen),
    ]
    for call in stale:
        with pytest.raises(rh.StaleGenerationError):
            call()
    assert isinstance(rh.StaleGenerationError("x"), HighlightError)
    # The other session's set is untouched.
    assert store.keys("h1") == ["z"]
    assert store.get("h1").label == "other session"
    assert store.filter_set("network") is None
    assert len(store.sets()) == 1


def test_writes_happen_off_the_caller_and_outside_the_lock(
    tmp_path, notes, monkeypatch
):
    from sandroid.config import loader

    gate = threading.Event()
    writing = threading.Event()
    written: list[dict] = []
    real = loader.atomic_write_bytes

    def slow_write(path, data, **kw):
        # Only this store's file: a writer thread of another store (an
        # earlier test in the same process) may still flush meanwhile.
        if not str(path).startswith(str(tmp_path)):
            return real(path, data, **kw)
        writing.set()
        assert gate.wait(5.0)
        written.append(json.loads(data))
        return real(path, data, **kw)

    monkeypatch.setattr(loader, "atomic_write_bytes", slow_write)
    store = HighlightStore()
    store.bind_folder(tmp_path)
    hs = store.create("network", "a", reasons={"f1": ""})
    assert writing.wait(2.0)  # the writer thread is stuck in the write
    started = time.monotonic()
    store.set_filter("network", hs.id)  # the UI's H: must not wait for the disk
    store.add(hs.id, {"f2": ""})
    store.update_meta(hs.id, label="last")
    assert time.monotonic() - started < 0.5
    # Another thread can read the store while the write is in progress.
    seen: list[int] = []
    t = threading.Thread(target=lambda: seen.append(len(store.sets())))
    t.start()
    t.join(1.0)
    assert seen == [1]
    gate.set()
    assert store.flush()
    # Coalesced: the first snapshot, then only the newest one (last wins).
    assert len(written) == 2
    data = json.loads((tmp_path / "ai" / "highlights.json").read_text())
    assert data["sets"][0]["label"] == "last"
    assert sorted(data["sets"][0]["reasons"]) == ["f1", "f2"]
    assert data["filters"] == {"network": "h1"}
    assert "generation" not in data["sets"][0]


class _Dispatcher:
    """Runs posted callables on its own thread (like the UI loop)."""

    def __init__(self, delay: float = 0.0, accept: bool = True):
        self.delay = delay
        self.accept = accept
        self.threads: list[str] = []

    def post(self, fn, *args):
        if not self.accept:
            return False

        def run():
            time.sleep(self.delay)
            self.threads.append(threading.current_thread().name)
            fn(*args)

        threading.Thread(target=run, name="fake-ui", daemon=True).start()
        return True


def test_snapshot_rows_runs_on_the_dispatcher(store):
    disp = _Dispatcher()
    rows = [{"key": "f1", "shown": True}]
    store.register_row_source("network", lambda: rows, disp)
    got = store.snapshot_rows("network")
    assert got == rows
    assert got[0] is not rows[0]
    assert disp.threads == ["fake-ui"]
    assert store.snapshot_rows("files") is None


def test_snapshot_rows_timeout_and_unposted(store):
    slow = _Dispatcher(delay=0.5)
    store.register_row_source("network", lambda: [{"key": "a"}], slow)
    assert store.snapshot_rows("network", timeout=0.05) is None
    fn = list
    store.register_row_source("files", fn, _Dispatcher(accept=False))
    assert store.snapshot_rows("files") is None
    store.unregister_row_source("files", fn)
    assert not store.has_row_source("files")


def test_snapshot_rows_without_dispatcher_and_failing_source(store):
    store.register_row_source("network", lambda: [{"key": "a"}], None)
    assert store.snapshot_rows("network") == [{"key": "a"}]

    def boom():
        raise RuntimeError("x")

    store.register_row_source("network", boom, None)
    assert store.snapshot_rows("network") is None


def test_singleton_registers_into_registry(monkeypatch, notes):
    rh.reset_for_tests()
    monkeypatch.setattr("sandroid.ai.results.session_root", lambda: None)
    try:
        store = rh.get_row_highlights()
        assert rh.get_row_highlights() is store
        assert notes.reg.provider("ai") is store
    finally:
        rh.reset_for_tests()
    assert notes.reg.provider("ai") is None


# -- scan state: scanning / partial / complete --------------------------------------------


def test_scan_state_scanning_partial_complete(store):
    hs = store.create("network", "trackers", origin="ai", scanning=True)
    assert (hs.scanning, hs.complete, hs.state) == (True, False, "scanning")
    store.add(hs.id, {"tls-12": "tracker host"})
    assert store.get(hs.id).state == "scanning"  # rows arrive while it runs
    store.finish(hs.id, complete=False)  # stopped / cancelled / deadline
    assert store.get(hs.id).state == "partial"
    store.start_scan(hs.id)  # classify_rows extends the set
    assert store.get(hs.id).state == "scanning"
    store.finish(hs.id, complete=True)
    done = store.get(hs.id)
    assert (done.scanning, done.complete, done.state) == (False, True, "complete")
    plain = store.create("network", "found")
    assert plain.state == "complete"
    with pytest.raises(HighlightError):
        store.start_scan("h99")


def test_a_set_saved_mid_scan_loads_as_partial(tmp_path, notes):
    store = HighlightStore()
    store.bind_folder(tmp_path)
    hs = store.create("network", "trackers", origin="ai", scanning=True)
    store.add(hs.id, {"tls-12": "tracker host"})
    assert store.flush()
    data = json.loads((tmp_path / "ai" / "highlights.json").read_text())
    assert data["sets"][0]["scanning"] is True  # the process "crashed" here

    reloaded = HighlightStore()
    reloaded.bind_folder(tmp_path)
    got = reloaded.get(hs.id)
    assert (got.scanning, got.complete, got.state) == (False, False, "partial")
    assert got.reasons == {"tls-12": "tracker host"}


def test_store_follows_analysis_session_changes(tmp_path, monkeypatch):
    """Tracking's on_session_change: a switch rebinds, a close drops the sets."""
    import sandroid.services as services_pkg
    from sandroid.ai import results as ai_results

    current = {"root": tmp_path / "s1"}
    listeners = []

    class _Service:
        def on_session_change(self, cb):
            listeners.append(cb)
            return lambda: listeners.remove(cb)

    monkeypatch.setattr(services_pkg, "get_initialization_service", lambda: _Service())
    monkeypatch.setattr(ai_results, "session_root", lambda: current["root"])
    rh.reset_for_tests()
    try:
        store = rh.get_row_highlights()
        assert len(listeners) == 1
        store.create("network", "first session", reasons={"f1": "x"})
        store.flush()
        assert (tmp_path / "s1" / "ai" / "highlights.json").exists()

        current["root"] = tmp_path / "s2"
        listeners[0](object())
        assert store.sets() == []
        store.create("files", "second", reasons={"/sdcard/a": "y"})
        store.flush()

        current["root"] = tmp_path / "s1"
        listeners[0](object())
        assert [s.label for s in store.sets()] == ["first session"]

        current["root"] = None
        listeners[0](object())
        assert store.sets() == []
    finally:
        rh.reset_for_tests()
    assert listeners == []


# --------------------------------------------------------------------------
# content marks
# --------------------------------------------------------------------------


def _mark(name: str, reason: str = "r") -> dict:
    from sandroid.services.content_marks import make_mark

    return make_mark(
        {"part": "header", "side": "request", "name": name}, reason, found=1, at=1.0
    )


def test_marks_add_imply_rows_and_index(store, notes):
    hs = store.create("network", "auth", reasons={"f1": "row"})
    notes.clear()
    out = store.apply_marks(hs.id, {"f1": [_mark("a")], "f2": [_mark("b", "why b")]})
    assert out == {"applied": 2, "removed": 0, "rows": 2, "capped": 0}
    got = store.get(hs.id)
    assert got.reasons == {"f1": "row", "f2": "why b"}  # a mark implies its row
    assert got.mark_count == 2
    placed = store.marks_for("network", "f2")
    assert len(placed) == 1
    assert placed[0].slot == 1
    assert placed[0].group == hs.id
    assert placed[0].role == "highlight_1"
    assert placed[0].reason == "why b"
    assert store.lookup("network", "f2")  # the row index has it too
    assert notes
    assert notes[-1][0] == "network"
    # Same anchor again: replaces, no duplicate.
    store.apply_marks(hs.id, {"f1": [_mark("a", "new")]})
    assert [m.reason for m in store.marks_for("network", "f1")] == ["new"]


def test_marks_remove_and_replace(store):
    hs = store.create("network", "auth", reasons={"f1": "row"})
    store.apply_marks(hs.id, {"f1": [_mark("a"), _mark("b")]})
    out = store.apply_marks(
        hs.id,
        {"f1": [{"part": "header", "side": "request", "name": "a"}]},
        action="remove",
    )
    assert out["removed"] == 1
    assert [m.anchor["name"] for m in store.marks_for("network", "f1")] == ["b"]
    out = store.apply_marks(hs.id, {"f2": [_mark("c")]}, action="replace")
    assert out["removed"] == 1
    assert out["applied"] == 1
    assert store.marks_for("network", "f1") == ()
    assert "f1" in store.get(hs.id).reasons  # rows stay
    with pytest.raises(HighlightError):
        store.apply_marks(hs.id, {}, action="bogus")


def test_marks_go_with_their_rows(store):
    hs = store.create("network", "auth", reasons={"f1": "r", "f2": "r"})
    store.apply_marks(hs.id, {"f1": [_mark("a")], "f2": [_mark("b")]})
    store.remove_keys(hs.id, ["f1"])
    assert store.marks_for("network", "f1") == ()
    store.replace_keys(hs.id, {"f3": "r"})
    assert store.marks_for("network", "f2") == ()
    store.apply_marks(hs.id, {"f3": [_mark("c")], "f4": [_mark("d")]})
    # create(replace_id=...) carries over only marks of rows still in the set.
    store.create("network", "auth again", reasons={"f3": "r"}, replace_id=hs.id)
    assert len(store.marks_for("network", "f3")) == 1
    assert store.marks_for("network", "f4") == ()
    store.remove(hs.id)
    assert store.marks_for("network", "f3") == ()


def test_mark_caps(store, monkeypatch):
    monkeypatch.setattr(rh, "MAX_MARKS_PER_ROW", 2)
    monkeypatch.setattr(rh, "MAX_MARKS_PER_SET", 3)
    monkeypatch.setattr(rh, "MAX_MARKS_TOTAL", 4)
    a = store.create("network", "a")
    out = store.apply_marks(a.id, {"f1": [_mark("x"), _mark("y"), _mark("z")]})
    assert (out["applied"], out["capped"]) == (2, 1)
    out = store.apply_marks(a.id, {"f2": [_mark("x"), _mark("y")]})
    assert (out["applied"], out["capped"]) == (1, 1)
    b = store.create("network", "b")
    out = store.apply_marks(b.id, {"f9": [_mark("x"), _mark("y")]})
    assert (out["applied"], out["capped"]) == (1, 1)


def test_a_row_whose_marks_are_all_capped_does_not_join(store, monkeypatch):
    monkeypatch.setattr(rh, "MAX_MARKS_PER_SET", 1)
    hs = store.create("network", "a", reasons={"f1": "row"})
    out = store.apply_marks(hs.id, {"f1": [_mark("x")], "f2": [_mark("y")]})
    assert out == {"applied": 1, "removed": 0, "rows": 1, "capped": 1}
    assert store.get(hs.id).reasons == {"f1": "row"}
    assert not store.lookup("network", "f2")


def test_marks_persist_and_load_leniently(tmp_path, notes):
    store = HighlightStore()
    store.bind_folder(tmp_path)
    hs = store.create("network", "auth", reasons={"f1": "r"})
    store.apply_marks(hs.id, {"f1": [_mark("a")]})
    assert store.flush()
    path = tmp_path / "ai" / "highlights.json"
    data = json.loads(path.read_text())
    assert data["schema"] == "sandroid-row-highlights/2"
    assert data["sets"][0]["marks"]["f1"][0]["anchor"]["name"] == "a"
    # One bad mark, one mark of a row not in the set, one bad row entry.
    data["sets"][0]["marks"]["f1"].append({"anchor": {"part": "bogus"}})
    data["sets"][0]["marks"]["zz"] = [_mark("q")]
    data["sets"][0]["marks"]["f2"] = "nope"
    path.write_text(json.dumps(data))
    other = HighlightStore()
    other.bind_folder(tmp_path)
    assert [m.anchor["name"] for m in other.marks_for("network", "f1")] == ["a"]
    assert other.marks_for("network", "zz") == ()
    assert other.get(hs.id).reasons == {"f1": "r"}


def test_schema_1_file_still_loads(tmp_path, notes):
    path = tmp_path / "ai" / "highlights.json"
    path.parent.mkdir(parents=True)
    path.write_text(
        json.dumps(
            {
                "schema": "sandroid-row-highlights/1",
                "next_id": 2,
                "filters": {},
                "sets": [
                    {
                        "id": "h1",
                        "lens": "network",
                        "label": "old",
                        "short": "old",
                        "slot": 1,
                        "reasons": {"f1": "r"},
                    }
                ],
            }
        )
    )
    store = HighlightStore()
    store.bind_folder(tmp_path)
    assert store.get("h1").marks == {}
    assert store.marks_for("network", "f1") == ()


def test_unknown_schema_warns_but_loads(tmp_path, notes, caplog):
    path = tmp_path / "ai" / "highlights.json"
    path.parent.mkdir(parents=True)
    path.write_text(
        json.dumps(
            {
                "schema": "sandroid-row-highlights/9",
                "next_id": 2,
                "filters": {},
                "sets": [
                    {
                        "id": "h1",
                        "lens": "network",
                        "label": "new",
                        "short": "new",
                        "slot": 1,
                        "reasons": {"f1": "r"},
                    }
                ],
            }
        )
    )
    store = HighlightStore()
    with caplog.at_level("WARNING", logger=rh.logger.name):
        store.bind_folder(tmp_path)
    assert store.get("h1").reasons == {"f1": "r"}
    assert "unknown schema" in caplog.text


def test_snapshot_copies_one_level(store):
    hs = store.create("network", "auth", reasons={"f1": "r"})
    store.apply_marks(hs.id, {"f1": [_mark("a")]})
    with store._lock:
        snap = store._snapshot()
    data = snap["sets"][0]
    assert data["reasons"] is not store._sets[hs.id].reasons
    assert data["marks"]["f1"][0] is store._sets[hs.id].marks["f1"][0]


def test_registry_collects_marks_via_getattr(store, notes):
    notes.reg.register(store)
    hs = store.create("network", "auth", reasons={"f1": "r"})
    store.apply_marks(hs.id, {"f1": [_mark("a")]})
    assert [m.group for m in notes.reg.marks_for("network", "f1")] == [hs.id]
