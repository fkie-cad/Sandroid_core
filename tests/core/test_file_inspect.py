"""Structured diffs + content previews (``core/file_inspect``), and the proof
that the existing text diff formats (stored diffs, run results, CLI) did not
change.
"""

from __future__ import annotations

import hashlib
import json
import struct
import zlib
from pathlib import Path

import pytest
from file_inspect_samples import (
    PREFS_NEW,
    PREFS_OLD,
    T_MS,
    make_places,
    write_pairs,
)

from sandroid.core import file_diff
from sandroid.core import file_inspect as fi


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# the text formats are unchanged
# ---------------------------------------------------------------------------

#: What ``sqldiff`` prints for the two directions of a small places.sqlite
#: change (old→new, new→old), as used by ``_db_diff_copies``.
_SQLDIFF_NEW = (
    "INSERT INTO moz_historyvisits(id,from_visit,place_id,visit_date,visit_type,"
    "session,source,triggeringPlaceId) VALUES(6,1,NULL,6,1794994868383,6,NULL);\n"
    "UPDATE moz_meta SET value=7 WHERE \"key\"='origin_frecency_count';\n"
    "UPDATE moz_places SET visit_count=3, frecency=374 WHERE id=2;\n"
)
_SQLDIFF_OLD = (
    "UPDATE moz_meta SET value=4 WHERE \"key\"='origin_frecency_count';\n"
    "UPDATE moz_places SET visit_count=2, frecency=274 WHERE id=2;\n"
    "INSERT INTO moz_bookmarks(id,type,title) VALUES(9,1,'gone, really');\n"
)

#: The exact text ``db_diff`` produces (sealed run results, the AI tools):
#: plain text, no display markup.
_DB_PLAIN = (
    "\t[INSERT] Table [moz_historyvisits] row "
    "[6,1,NULL,6,1794994868383,6,NULL] has been added\n"
    "\t[UPDATE] Table [moz_meta] row where "
    "[\"key\"='origin_frecency_count'] changed: value=(4 → 7)\n"
    "\t[UPDATE] Table [moz_places] row where [id=2] "
    "changed: visit_count=(2 → 3), frecency=(274 → 374)\n"
    "\t[DELETE] Table [moz_bookmarks] row "
    "[9,1,'gone, really'] has been removed"
)

#: What ``db_diff`` produced before diffs became plain text (runs recorded
#: then still hold it): Rich markup in every line.
_DB_TEXT = (
    "\t\\[[success]INSERT[/success]] Table \\[moz_historyvisits] row "
    "\\[[success]6,1,NULL,6,1794994868383,6,NULL[/success]] has been added\n"
    "\t\\[[warning]UPDATE[/warning]] Table \\[moz_meta] row where "
    "\\[\"key\"='origin_frecency_count'] changed: value=([warning]4 → 7[/warning])\n"
    "\t\\[[warning]UPDATE[/warning]] Table \\[moz_places] row where \\[id=2] "
    "changed: visit_count=([warning]2 → 3[/warning]), "
    "frecency=([warning]274 → 374[/warning])\n"
    "\t\\[[error]DELETE[/error]] Table \\[moz_bookmarks] row "
    "\\[[error]9,1,'gone, really'[/error]] has been removed"
)

_XML_TEXT = (
    '\t[DELETED] /map/string[@name="session_token"] '
    'text="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.old"\n'
    '\t[UPDATED] /map/string[@name="consent_state"] text: "pending" → "granted"\n'
    '\t[UPDATED] /map/boolean[@name="analytics_enabled"] value: "false" → "true"\n'
    '\t[UPDATED] /map/int[@name="launch_count"] value: "3" → "4"\n'
    '\t[ADDED] /map/long[@name="consent_granted_at"] value="1794994868383"\n'
    '\t[ADDED] /map/string[@name="advertising_id"] '
    'text="38400000-8cf0-11bd-b23e-10b96e40000d"\n'
    '\t[ADDED] /map/set[@name="seen_tips"]/string[2] text="sync"\n'
)

_TXT_TEXT = (
    "\t@@ line 12 @@\n"
    "\t[LINE DELETED] line 12: steady state\n"
    "\t[LINE ADDED] line 12: user logged in\n"
    "\t@@ line 26 @@\n"
    "\t[LINE ADDED] line 25b: token refreshed\n"
)


def test_existing_text_diff_formats_are_byte_identical(tmp_path, monkeypatch):
    """The text diffs (run results, ``changedfiles``, CLI) are plain text --
    SQLite lines without the display markup they used to carry, XML and line
    diffs exactly what they were; the structured diff is computed next to them.
    """
    calls = []

    def fake_run(source, target):
        calls.append((source, target))
        # _db_diff_copies asks for (new→old) first, then (old→new).
        return (_SQLDIFF_OLD if len(calls) == 1 else _SQLDIFF_NEW), None

    monkeypatch.setattr(file_diff, "_run_sqldiff", fake_run)
    db_text = file_diff._db_diff_copies("old.db", "new.db", "old.db")
    assert db_text == _DB_PLAIN
    # The legacy markup form is the same text once its markup is removed.
    assert [file_diff.plain_diff_line(x) for x in _DB_TEXT.splitlines()] == (
        _DB_PLAIN.splitlines()
    )
    # And both parse to the same structure.
    assert fi.parse_text_diff(_DB_PLAIN).summary() == (
        fi.parse_text_diff(_DB_TEXT).summary()
    )

    pairs = write_pairs(tmp_path)
    old_xml, new_xml = pairs["xml"]
    assert file_diff.xml_diff(str(old_xml), str(new_xml)) == _XML_TEXT
    old_txt, new_txt = pairs["text"]
    assert file_diff.txt_diff_paths(str(old_txt), str(new_txt)) == _TXT_TEXT
    raw = tmp_path / "raw"
    for slot, src in (("first_pull", old_txt), ("second_pull", new_txt)):
        dest = raw / slot / "data/data/app/files/app.log"
        dest.parent.mkdir(parents=True)
        dest.write_bytes(src.read_bytes())
    monkeypatch.setenv("RAW_RESULTS_PATH", str(raw))
    assert file_diff.txt_diff("/data/data/app/files/app.log") == _TXT_TEXT

    # diff_files_structured: same text as diff_files, plus the structure.
    def is_sqlite(p):
        return fi.detect_kind(p) == "sqlite"

    text, changed, structured = file_diff.diff_files_structured(
        old_xml, new_xml, is_sqlite
    )
    assert (text, changed) == file_diff.diff_files(old_xml, new_xml, is_sqlite)
    assert text == _XML_TEXT
    assert changed
    assert structured.kind == "xml"
    assert structured.counts() == (2, 4, 1)


def test_parse_text_diff_reads_the_stored_sqlite_format():
    parsed = fi.parse_text_diff(_DB_TEXT)
    assert parsed.kind == "sqlite"
    assert parsed.source == "text"
    by_name = {t.name: t for t in parsed.tables}
    visits = by_name["moz_historyvisits"]
    assert visits.inserted == 1
    assert list(visits.rows[0].values.values()) == [6, 1, None, 6, T_MS, 6, None]
    meta = by_name["moz_meta"].rows[0]
    assert meta.op == "update"
    assert meta.key == [("key", "origin_frecency_count")]
    assert meta.changes == [("value", 4, 7)]
    places = by_name["moz_places"].rows[0]
    assert places.changes == [("visit_count", 2, 3), ("frecency", 274, 374)]
    gone = by_name["moz_bookmarks"]
    assert gone.deleted == 1
    assert list(gone.rows[0].values.values()) == [9, 1, "gone, really"]
    assert parsed.summary() == (
        "moz_bookmarks −1 · moz_historyvisits +1 · moz_meta ~1 · +1 more"
    )


def test_parse_text_diff_xml_text_and_unknown():
    xml = fi.parse_text_diff(_XML_TEXT)
    ops = {(k.op, k.key, k.type) for k in xml.keys}
    assert ("changed", "consent_state", "string") in ops
    assert ("removed", "session_token", "string") in ops
    assert ("added", "seen_tips/string[2]", "set") in ops
    changed = next(k for k in xml.keys if k.key == "launch_count")
    assert (changed.old, changed.new) == ("3", "4")

    text = fi.parse_text_diff(_TXT_TEXT)
    assert text.kind == "text"
    assert text.counts() == (2, 0, 1)

    assert fi.parse_text_diff("\tNo changes detected").empty
    assert (
        fi.parse_text_diff(["[red]- a=true[/red]", "[green]+ a=false[/green]"]) is None
    )
    assert fi.parse_text_diff(None) is None


# ---------------------------------------------------------------------------
# structured diffs from the copies
# ---------------------------------------------------------------------------


def test_sqlite_structured_diff_has_column_names_keys_and_changed_cells(tmp_path):
    old = make_places(tmp_path / "a" / "places.sqlite", 1)
    new = make_places(tmp_path / "b" / "places.sqlite", 2)
    diff = fi.structured_diff(old, new)
    assert diff.kind == "sqlite"
    assert not diff.error
    tables = {t.name: t for t in diff.tables}
    visits = tables["moz_historyvisits"]
    assert (visits.inserted, visits.updated, visits.deleted) == (3, 0, 0)
    assert visits.columns[:4] == ["id", "from_visit", "place_id", "visit_date"]
    first = visits.rows[0]
    assert first.op == "insert"
    assert first.key == [("id", 6)]
    assert first.values["place_id"] == 6
    meta = tables["moz_meta"]  # WITHOUT ROWID, TEXT primary key
    assert meta.updated == 3
    count = next(r for r in meta.rows if r.key == [("key", "origin_frecency_count")])
    assert count.changes == [("value", 4, 7)]
    places = tables["moz_places"]
    assert (places.inserted, places.updated) == (2, 1)
    upd = next(r for r in places.rows if r.op == "update")
    assert upd.key == [("id", 2)]
    assert [c for c, _o, _n in upd.changes] == [
        "visit_count",
        "frecency",
        "last_visit_date",
    ]
    assert "moz_bookmarks" in tables
    assert tables["moz_bookmarks"].inserted == 1
    assert diff.summary() == (
        "moz_historyvisits +3 · moz_meta ~3 · moz_places +2 ~1 · +2 more"
    )


def test_sqlite_diff_reads_wal_and_never_touches_the_copies(tmp_path):
    old = make_places(tmp_path / "a" / "places.sqlite", 3)
    new = make_places(tmp_path / "b" / "places.sqlite", 3, wal=True)
    wal = Path(str(new) + "-wal")
    assert wal.exists()
    before = {p.name: _sha(p) for p in new.parent.iterdir()}
    diff = fi.structured_diff(old, new)
    # The title change exists only in the -wal: it must show up.
    places = next(t for t in diff.tables if t.name == "moz_places")
    assert places.rows[0].changes == [("title", "Firefox", "Firefox — Get the browser")]
    preview = fi.preview_file(new, "moz_places")
    assert preview.rows[0][2] == "Firefox — Get the browser"
    after = {p.name: _sha(p) for p in new.parent.iterdir()}
    assert after == before  # no -shm created, nothing rewritten


def test_sqlite_diff_limits_rows_but_keeps_exact_counts(tmp_path):
    import sqlite3

    paths = []
    for name, n in (("a.db", 10), ("b.db", 40)):
        p = tmp_path / name
        con = sqlite3.connect(p)
        con.execute("CREATE TABLE t (v TEXT)")  # rowid table, no primary key
        con.executemany("INSERT INTO t VALUES (?)", [(f"r{i}",) for i in range(n)])
        con.execute("UPDATE t SET v='changed' WHERE rowid=1")
        con.commit()
        con.close()
        paths.append(p)
    con = sqlite3.connect(paths[0])
    con.execute("UPDATE t SET v='old' WHERE rowid=1")
    con.commit()
    con.close()
    diff = fi.sqlite_structured_diff(*paths, row_limit=5)
    (table,) = diff.tables
    assert (table.inserted, table.updated, table.deleted) == (30, 1, 0)
    assert len(table.rows) == 5
    assert table.truncated
    assert table.rows[0].key[0][0] == "rowid"


def test_xml_json_text_binary_structured(tmp_path):
    pairs = write_pairs(tmp_path)
    xml = fi.structured_diff(*pairs["xml"])
    keys = {k.key: k for k in xml.keys}
    assert keys["consent_state"].op == "changed"
    assert (keys["consent_state"].old, keys["consent_state"].new) == (
        "pending",
        "granted",
    )
    assert keys["seen_tips"].new == ["sync", "welcome"]
    assert keys["advertising_id"].op == "added"
    assert keys["session_token"].op == "removed"
    assert keys["launch_count"].type == "int"

    js = fi.structured_diff(*pairs["json"])
    assert js.kind == "json"
    assert {k.key: k.op for k in js.keys} == {
        "sync.enabled": "changed",
        "sync.last": "changed",
        "device": "added",
        "user.flags[1]": "added",
    }

    text = fi.structured_diff(*pairs["text"])
    assert text.kind == "text"
    first = text.hunks[0]
    assert first.old_start == 9
    assert first.new_start == 9
    removed = [ln for ln in first.lines if ln.tag == "-"]
    assert removed[0].old_no == 12
    assert removed[0].text == "line 12: steady state"

    binary = fi.structured_diff(*pairs["binary"])
    change = binary.binary
    assert binary.kind == "binary"
    assert change.offset == 300
    assert (change.old_size, change.new_size) == (1024, 1040)
    assert change.window_start <= 300 < change.window_start + len(change.new_bytes)
    assert b"\xde\xad\xbe\xef" in change.new_bytes

    same = fi.structured_diff(pairs["xml"][0], pairs["xml"][0])
    assert same.empty
    assert same.summary() == "no change"


def test_abx_is_diffed_like_xml(tmp_path, monkeypatch):
    old, new = tmp_path / "a.xml", tmp_path / "b.xml"
    old.write_bytes(b"ABX\x00old")
    new.write_bytes(b"ABX\x00new")
    docs = {str(old): PREFS_OLD, str(new): PREFS_NEW}
    monkeypatch.setattr(
        file_diff,
        "_convert_abx_to_xml_string",
        lambda p: docs[str(p)].split("?>", 1)[1],
    )
    diff = fi.structured_diff(old, new)
    assert diff.kind == "abx"
    assert {k.key for k in diff.keys} >= {"consent_state", "advertising_id"}


@pytest.mark.parametrize(
    ("value", "column", "expected"),
    [
        (T_MS, "", True),  # ms
        (T_MS * 1000, "", True),  # µs (PRTime)
        (T_MS // 1000, "visit_date", True),  # s with a time-like name
        (T_MS // 1000, "size", False),  # s without one
        (42, "date", False),
        ("1794994868383", "", True),
        (True, "", False),
    ],
)
def test_timestamp_hint(value, column, expected):
    hint = fi.timestamp_hint(value, column)
    assert (hint is not None) == expected
    if expected:
        assert hint.startswith("2026-11-1")


# ---------------------------------------------------------------------------
# previews
# ---------------------------------------------------------------------------


def _png(width: int, height: int) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data))
        )

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x00" * width * 3 for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def test_previews_of_every_kind(tmp_path):
    pairs = write_pairs(tmp_path)
    db = fi.preview_file(pairs["sqlite"][1])
    assert db.kind == "sqlite"
    counts = {t.name: t.rows for t in db.tables}
    assert counts["moz_places"] == 7
    assert counts["moz_meta"] == 3
    assert db.table == "moz_historyvisits"  # the largest table first
    assert db.columns[:3] == ["id", "from_visit", "place_id"]
    meta = fi.preview_file(pairs["sqlite"][1], "moz_meta")
    assert meta.columns == ["key", "value"]
    assert len(meta.rows) == 3

    prefs = fi.preview_file(pairs["xml"][1])
    assert ("consent_state", "string", "granted") in prefs.keys
    assert ("seen_tips", "set", ["sync", "welcome"]) in prefs.keys

    js = fi.preview_file(pairs["json"][1])
    assert js.kind == "json"
    assert js.data["device"] == "Pixel 7"

    text = fi.preview_file(pairs["text"][1])
    assert text.kind == "text"
    assert text.total_lines == 31
    assert text.lines[11] == "line 12: user logged in"

    png = tmp_path / "shot.png"
    png.write_bytes(_png(7, 3))
    img = fi.preview_file(png)
    assert img.kind == "image"
    assert img.image == {"format": "PNG", "width": 7, "height": 3, "bit_depth": 8}

    blob = fi.preview_file(pairs["binary"][1])
    assert blob.kind == "binary"
    assert blob.type_guess == "binary data"
    assert len(blob.head) == fi.PREVIEW_BYTES

    gz = tmp_path / "x.gz"
    gz.write_bytes(b"\x1f\x8b\x08\x00" + b"\x00" * 20)
    assert fi.preview_file(gz).type_guess == "gzip compressed data"
    assert fi.preview_file(tmp_path / "missing").error


def test_flatten_json_paths():
    flat = fi.flatten_json(json.loads('{"a": {"b": [1, {"c": null}]}, "e": {}}'))
    assert flat == {
        "a.b[0]": ("int", 1),
        "a.b[1].c": ("null", None),
        "e": ("dict", {}),
    }


# ---------------------------------------------------------------------------
# diff.json round trip and the plain diff.txt
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["sqlite", "xml", "json", "text", "binary"])
def test_diff_json_round_trips_every_kind(tmp_path, kind):
    old, new = write_pairs(tmp_path)[kind]
    diff = fi.structured_diff(old, new)
    assert not diff.empty
    doc = json.loads(json.dumps(fi.diff_document(diff, version="v002_10-00-00")))
    assert doc["schema"] == fi.DIFF_SCHEMA
    assert doc["engine"]["version"] == fi.ENGINE_VERSION
    assert doc["kind"] == diff.kind
    assert doc["changed"] is True
    assert doc["summary"] == diff.summary()
    back = fi.diff_from_dict(doc)
    assert back.source == "json"
    assert back.summary() == diff.summary()
    assert back.counts() == diff.counts()
    assert fi.diff_to_dict(back) == fi.diff_to_dict(diff)
    text = fi.render_plain_diff(doc)
    assert text.endswith("\n")
    for tag in ("[success]", "[warning]", "[error]", "[/"):
        assert tag not in text


def test_diff_json_keeps_blobs_and_odd_floats():
    table = fi.TableDiff(name="t", columns=["id", "data", "x"], inserted=1)
    table.rows.append(
        fi.RowChange(
            "insert",
            key=[("id", 1)],
            values={"id": 1, "data": fi.Blob(3, b"\x00\x01\x02"), "x": float("nan")},
        )
    )
    diff = fi.StructuredDiff(kind="sqlite", tables=[table])
    doc = json.loads(json.dumps(fi.diff_document(diff), allow_nan=False))
    row = doc["tables"][0]["rows"][0]
    assert row["key"] == {"id": 1}
    assert row["values"]["data"] == {"$blob": {"size": 3, "head_hex": "000102"}}
    assert row["values"]["x"] == {"$float": "nan"}
    back = fi.diff_from_dict(doc).tables[0].rows[0].values
    assert back["data"] == fi.Blob(3, b"\x00\x01\x02")
    assert "<blob 3 B>" in fi.render_plain_diff(doc)


def test_plain_diff_txt_names_columns_and_converts_times(tmp_path):
    old, new = write_pairs(tmp_path)["sqlite"]
    doc = fi.diff_document(
        fi.structured_diff(old, new),
        file="places.sqlite",
        version="v002_10-00-00",
        base_version="v001_09-59-00",
        created_at="2026-11-18T10:00:00+01:00",
        compared={"base": [{"file": "places.sqlite", "size": 1, "sha256": "ab"}]},
    )
    text = fi.render_plain_diff(doc)
    lines = text.splitlines()
    assert lines[0] == "places.sqlite  v002_10-00-00  <-  v001_09-59-00"
    assert "created 2026-11-18T10:00:00+01:00" in lines
    assert "base places.sqlite  1 B  sha256 ab" in lines
    assert any(ln.startswith("Table moz_historyvisits  (+") for ln in lines)
    assert any(ln.startswith("  INSERT  id=") for ln in lines)
    visit = next(ln for ln in lines if ln.strip().startswith("visit_date"))
    assert "ms epoch" in visit
    assert visit.split()[1].isdigit()  # the raw value first, then the hint
    assert "  ->  " in text


def test_timestamp_hint_with_offset():
    plain = fi.timestamp_hint(T_MS)
    with_offset = fi.timestamp_hint(T_MS, with_offset=True)
    assert plain
    assert with_offset.startswith(plain)
    assert with_offset.endswith(", ms epoch")
    assert with_offset[len(plain) : len(plain) + 1] in "+-"


@pytest.mark.parametrize("download_rows", [1, 0])
def test_content_opens_on_a_data_table_not_android_metadata(
    tmp_path, download_rows
) -> None:
    """E2E (Firefox downloads DB): every table had one row and the Content
    tab opened on ``android_metadata`` (first by name). Bookkeeping tables
    come last -- even after an empty data table.
    """
    import sqlite3

    db = tmp_path / "mozac_downloads_database"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE android_metadata (locale TEXT)")
    con.execute("INSERT INTO android_metadata VALUES ('en_US')")
    con.execute("CREATE TABLE room_master_table (id INTEGER, identity_hash TEXT)")
    con.execute("INSERT INTO room_master_table VALUES (42, 'abc')")
    con.execute("CREATE TABLE downloads (id TEXT, url TEXT, file_name TEXT)")
    for i in range(download_rows):
        con.execute(
            "INSERT INTO downloads VALUES (?, ?, ?)",
            (str(i), "https://example.com/1Mb.dat", "1Mb.dat"),
        )
    con.commit()
    con.close()
    preview = fi.preview_file(db)
    assert preview.table == "downloads"
    assert {t.name for t in preview.tables} >= {"android_metadata", "downloads"}


def test_summary_says_one_key_not_one_keys() -> None:
    """N1-V7: "~1 keys"."""
    one = fi.StructuredDiff(kind="xml", keys=[fi.KeyChange("a", "changed")])
    assert one.summary() == "~1 key"
    two = fi.StructuredDiff(
        kind="xml",
        keys=[fi.KeyChange("a", "changed"), fi.KeyChange("b", "added")],
    )
    assert two.summary() == "+1 ~1 keys"


# ---------------------------------------------------------------------------
# the database browser (z on an SQLite Content tab)
# ---------------------------------------------------------------------------


def _big_db(path: Path, rows: int = 1_200) -> Path:
    import sqlite3

    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.execute(
        "CREATE TABLE contacts (id INTEGER PRIMARY KEY, name TEXT NOT NULL, "
        "photo BLOB, created_at INTEGER)"
    )
    con.executemany(
        "INSERT INTO contacts (name, photo, created_at) VALUES (?, ?, ?)",
        [
            (f"user{i}", b"\x08\x01\x12\x05Alice" + bytes([i % 256]), T_MS + i)
            for i in range(rows)
        ],
    )
    con.execute("CREATE INDEX contacts_name ON contacts(name)")
    con.execute(
        "CREATE TRIGGER contacts_touch AFTER UPDATE ON contacts BEGIN SELECT 1; END"
    )
    con.execute("CREATE VIEW recent AS SELECT name FROM contacts WHERE id <= 3")
    con.execute("CREATE TABLE android_metadata (locale TEXT)")
    con.execute("INSERT INTO android_metadata VALUES ('de_DE')")
    con.commit()
    con.close()
    return path


class TestSqliteBrowser:
    def test_tables_pages_and_the_default_table(self, tmp_path):
        db = _big_db(tmp_path / "contacts.db")
        browser = fi.SqliteBrowser(db)
        try:
            names = {t.name: (t.rows, t.kind) for t in browser.tables}
            assert names["contacts"] == (1_200, "table")
            assert names["recent"] == (3, "view")
            # The largest real table, never a bookkeeping one.
            assert browser.default_table() == "contacts"
            cols, rows = browser.page("contacts", 0)
            assert cols == ["id", "name", "photo", "created_at"]
            assert len(rows) == fi.BROWSE_PAGE_ROWS
            _cols, rows = browser.page("contacts", 1_000)
            assert len(rows) == 200
            assert rows[0][:2] == (1_001, "user1000")
            assert isinstance(rows[0][2], bytes)  # raw BLOB, whole
        finally:
            browser.close()

    def test_close_deletes_the_private_copy_and_leaves_the_file(self, tmp_path):
        db = _big_db(tmp_path / "contacts.db")
        before = _sha(db)
        browser = fi.SqliteBrowser(db)
        copy_dir = Path(browser._tmp)
        assert copy_dir.is_dir()
        browser.close()
        assert not copy_dir.exists()
        assert _sha(db) == before

    def test_pending_wal_writes_are_shown(self, tmp_path):
        db = make_places(tmp_path / "places.sqlite", 3, wal=True)
        browser = fi.SqliteBrowser(db)
        try:
            assert browser.table("moz_places").rows == 8
        finally:
            browser.close()

    def test_schema_lists_columns_indexes_and_triggers(self, tmp_path):
        browser = fi.SqliteBrowser(_big_db(tmp_path / "contacts.db"))
        try:
            schema = browser.schema("contacts")
            assert schema.kind == "table"
            assert schema.sql.startswith("CREATE TABLE contacts")
            assert schema.columns[0] == ("id", "INTEGER", False, None, 1)
            assert schema.columns[1][:3] == ("name", "TEXT", True)
            assert schema.indexes == [
                (
                    "contacts_name",
                    False,
                    ["name"],
                    "CREATE INDEX contacts_name ON contacts(name)",
                )
            ]
            assert [name for name, _sql in schema.triggers] == ["contacts_touch"]
            assert browser.schema("recent").kind == "view"
        finally:
            browser.close()

    def test_search_finds_cells_in_every_table_case_blind(self, tmp_path):
        browser = fi.SqliteBrowser(_big_db(tmp_path / "contacts.db"))
        try:
            hits, capped = browser.search("USER11")
            assert not capped
            # user11, user110..119 and user1100..1199 -- in contacts and
            # in the view (user1 is not one of them).
            in_contacts = [h for h in hits if h.table == "contacts"]
            assert len(in_contacts) == 111
            assert in_contacts[0] == fi.SearchHit("contacts", 11, 1)
            # Strings inside a BLOB are found too (as text, never as hex).
            hits, _capped = browser.search("alice")
            assert {h.column for h in hits} == {2}
            assert browser.search("de_de")[0] == [
                fi.SearchHit("android_metadata", 0, 0)
            ]
            assert browser.search("")[0] == []
            hits, capped = browser.search("user", max_hits=10)
            assert (len(hits), capped) == (10, True)
        finally:
            browser.close()

    def test_a_cancelled_search_stops(self, tmp_path):
        import threading

        browser = fi.SqliteBrowser(_big_db(tmp_path / "contacts.db"))
        try:
            cancel = threading.Event()
            cancel.set()
            assert browser.search("user", cancel) == ([], True)
        finally:
            browser.close()

    def test_queries_only_read(self, tmp_path):
        db = _big_db(tmp_path / "contacts.db")
        before = _sha(db)
        browser = fi.SqliteBrowser(db)
        try:
            ok = browser.query(
                "SELECT count(*) FROM contacts WHERE name LIKE 'user11%'"
            )
            assert (ok.error, ok.columns, ok.rows) == ("", ["count(*)"], [(111,)])
            assert browser.query("PRAGMA table_info(contacts)").rows[0][1] == "id"
            assert browser.query("PRAGMA user_version").rows == [(0,)]
            refused = "Only reading queries run here (SELECT, read pragmas)."
            for sql in (
                "DELETE FROM contacts",
                "UPDATE contacts SET name = 'x'",
                "DROP TABLE contacts",
                "CREATE TABLE x (a)",
                f"ATTACH DATABASE '{db}' AS other",
                "PRAGMA user_version = 7",
            ):
                assert browser.query(sql).error == refused, sql
            assert (
                browser.query("SELECT 1; SELECT 2").error == "One statement at a time."
            )
            assert browser.query("  ").error == "Type a SELECT statement."
            assert "no such table" in browser.query("SELECT * FROM nope").error
        finally:
            browser.close()
        assert _sha(db) == before

    def test_a_query_keeps_the_first_rows_and_stops_when_too_slow(self, tmp_path):
        browser = fi.SqliteBrowser(_big_db(tmp_path / "contacts.db"))
        try:
            result = browser.query("SELECT * FROM contacts")
            assert len(result.rows) == fi.QUERY_MAX_ROWS
            assert result.truncated
            endless = (
                "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
                "SELECT count(*) FROM c"
            )
            slow = browser.query(endless, timeout=0.2)
            assert slow.error == "Stopped after 0.2 s (the query ran too long)."
            # The browser still works after a stopped query.
            assert browser.page("contacts", 0, 1)[1][0][0] == 1
        finally:
            browser.close()

    def test_cell_search_text(self):
        assert fi.cell_search_text(None) == ""
        assert fi.cell_search_text("ÄBC") == "äbc"
        assert fi.cell_search_text(b"\xffhello") == "hello"
        assert fi.cell_search_text(1.5) == "1.5"


def _identity_db(path: Path) -> Path:
    """One table per identity case (rows inserted out of key order)."""
    import sqlite3

    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE plain (name TEXT);
        INSERT INTO plain VALUES ('a'), ('b'), ('c');
        CREATE TABLE ipk (id INTEGER PRIMARY KEY, name TEXT);
        INSERT INTO ipk VALUES (30, 'x'), (10, 'y'), (20, 'z');
        CREATE TABLE tpk (code TEXT PRIMARY KEY, n INTEGER);
        INSERT INTO tpk VALUES ('zz', 1), ('aa', 2), ('mm', 3);
        CREATE TABLE comp (a TEXT, b INTEGER, v TEXT, PRIMARY KEY (a, b))
            WITHOUT ROWID;
        INSERT INTO comp VALUES ('k', 2, 'k2'), ('j', 9, 'j9'), ('k', 1, 'k1');
        CREATE TABLE shadow (rowid TEXT, v TEXT);
        INSERT INTO shadow VALUES ('r1', 'one'), ('r2', 'two');
        CREATE VIEW v_ipk AS SELECT name FROM ipk;
        """)
    con.commit()
    con.close()
    return path


def _secret_db(path: Path) -> Path:
    import sqlite3

    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT);
        INSERT INTO users VALUES (1, 'a@x.org', 'hunter2'), (2, 'b@x.org', 's3cr3t');
        CREATE INDEX users_pw ON users(password);
        CREATE VIEW logins AS SELECT email, password AS pw FROM users;
        CREATE VIRTUAL TABLE notes USING fts5(title, password);
        INSERT INTO notes VALUES ('hello world', 'hunter2');
        CREATE VIRTUAL TABLE docs USING fts4(title, body);
        INSERT INTO docs VALUES ('plain', 'nothing secret');
        ANALYZE;
        """)
    con.commit()
    con.close()
    return path


def _is_secret(name: str) -> bool:
    return name.lower() in ("password", "pw")


class TestRowIdentity:
    def test_identity_cases(self, tmp_path):
        browser = fi.SqliteBrowser(_identity_db(tmp_path / "i.db"))
        try:
            assert browser.identity("plain") == fi.RowIdentity((), "rowid")
            assert browser.identity("ipk") == fi.RowIdentity(("id",), "rowid")
            assert browser.identity("tpk") == fi.RowIdentity(("code",), "rowid")
            assert browser.identity("comp") == fi.RowIdentity(("a", "b"), None)
            # A real column called rowid: the rowid is reached as _rowid_.
            assert browser.identity("shadow") == fi.RowIdentity((), "_rowid_")
            assert browser.identity("v_ipk") is None
            assert browser.identity("nope") is None
            assert browser.identity("plain").describe() == "rowid"
            assert browser.identity("comp").describe() == ["a", "b"]
        finally:
            browser.close()

    def test_rowid_tables_read_in_rowid_order_without_rowid_by_key(self, tmp_path):
        browser = fi.SqliteBrowser(_identity_db(tmp_path / "i.db"))
        try:
            _cols, rows, keys = browser.page_with_keys("tpk")
            # A TEXT key only names the row: the order stays the rowid's.
            assert [r[0] for r in rows] == ["zz", "aa", "mm"]
            assert keys == [("pk", (("code", c),)) for c in ("zz", "aa", "mm")]
            _cols, rows, keys = browser.page_with_keys("ipk")
            assert [r[0] for r in rows] == [10, 20, 30]
            assert keys[0] == ("pk", (("id", 10),))
            cols, rows, keys = browser.page_with_keys("comp")
            assert cols == ["a", "b", "v"]
            assert [r[2] for r in rows] == ["j9", "k1", "k2"]
            assert keys[1] == ("pk", (("a", "k"), ("b", 1)))
            cols, rows, keys = browser.page_with_keys("shadow")
            assert cols == ["rowid", "v"]  # the extra rowid column is gone
            assert keys == [("rowid", 1), ("rowid", 2)]
            cols, rows, keys = browser.page_with_keys("v_ipk")
            assert keys == [None, None, None]
            assert browser.page("plain") == (["name"], [("a",), ("b",), ("c",)])
        finally:
            browser.close()

    def test_page_and_search_agree(self, tmp_path):
        browser = fi.SqliteBrowser(_identity_db(tmp_path / "i.db"))
        try:
            for needle, table in (("k1", "comp"), ("mm", "tpk"), ("z", "ipk")):
                hits = [h for h in browser.search(needle)[0] if h.table == table]
                _cols, rows = browser.page(table)
                assert hits, needle
                for hit in hits:
                    assert needle in str(rows[hit.row][hit.column]).lower()
        finally:
            browser.close()

    def test_locate_and_find_row(self, tmp_path):
        browser = fi.SqliteBrowser(_identity_db(tmp_path / "i.db"))
        try:
            assert browser.locate("ipk", {"pk": {"id": 30}}) == 2
            assert browser.locate("ipk", {"pk": {"ID": "20"}}) == 1  # affinity
            assert browser.locate("ipk", {"rowid": 10}) == 0
            assert browser.locate("tpk", {"pk": {"code": "mm"}}) == 2
            # The rowid of a table with a key: the key names the row.
            ident, pos, cols, values = browser.find_row("tpk", {"rowid": 2})
            assert (ident, pos, values) == (("pk", (("code", "aa"),)), 1, ("aa", 2))
            assert browser.locate("comp", {"pk": {"a": "k", "b": 2}}) == 2
            assert browser.locate("comp", ("pk", (("a", "j"), ("b", 9)))) == 0
            assert browser.locate("comp", {"rowid": 1}) is None  # WITHOUT ROWID
            assert browser.locate("comp", {"pk": {"a": "k"}}) is None  # half key
            assert browser.locate("plain", {"pk": {"name": "a"}}) is None
            assert browser.locate("plain", {"rowid": 3}) == 2
            assert browser.locate("shadow", {"rowid": 2}) == 1
            assert browser.locate("v_ipk", {"rowid": 1}) is None
            assert browser.locate("ipk", {"pk": {"id": 99}}) is None
        finally:
            browser.close()

    def test_preview_row_keys_and_marked_rows(self, tmp_path):
        db = _big_db(tmp_path / "contacts.db")
        preview = fi.preview_file(
            db,
            "contacts",
            row_limit=5,
            want_rows=[{"pk": {"id": 1100}}, {"rowid": 2}, {"pk": {"id": 9999}}],
        )
        assert preview.identity == fi.RowIdentity(("id",), "rowid")
        assert preview.columns == ["id", "name", "photo", "created_at"]
        assert preview.row_keys[:2] == [("pk", (("id", 1),)), ("pk", (("id", 2),))]
        assert [(m[0], m[1], m[2][1]) for m in preview.marked_rows] == [
            (("pk", (("id", 1100),)), 1099, "user1099"),
            (("rowid", 2), 1, "user1"),
        ]
        assert fi.row_ident({"pk": {"b": 1, "a": 2}}) == ("pk", (("a", 2), ("b", 1)))
        assert fi.ident_spec(("pk", (("a", 2),))) == {"pk": {"a": 2}}
        assert fi.row_ident("x") is None


class TestReadFilter:
    def test_secret_columns_read_as_null_however_they_are_reached(self, tmp_path):
        browser = fi.SqliteBrowser(_secret_db(tmp_path / "s.db"))
        try:

            def q(sql):
                result = browser.query(sql, read_filter=_is_secret)
                assert result.error == "", (sql, result.error)
                return result

            plain = q("SELECT * FROM users ORDER BY id")
            assert plain.rows == [(1, "a@x.org", None), (2, "b@x.org", None)]
            assert plain.masked_columns == ["users.password"]
            assert q("SELECT password AS p FROM users").rows == [(None,), (None,)]
            assert q("SELECT upper(password) FROM users").rows == [(None,), (None,)]
            # Used in WHERE: NULL there too (no probing).
            assert q("SELECT id FROM users WHERE password = 'hunter2'").rows == []
            assert q("SELECT count(*) FROM users WHERE password LIKE 'h%'").rows == [
                (0,)
            ]
            # Through a view (and its alias).
            assert q("SELECT pw FROM logins").rows == [(None,), (None,)]
            # Unfiltered, the same query reads the value.
            assert browser.query("SELECT password FROM users").rows[0] == ("hunter2",)
        finally:
            browser.close()

    def test_fts_content_masked_index_and_stats_refused(self, tmp_path):
        browser = fi.SqliteBrowser(_secret_db(tmp_path / "s.db"))
        try:
            got = browser.query("SELECT * FROM notes", read_filter=_is_secret)
            assert got.rows == [("hello world", None)]
            shadow = browser.query(
                "SELECT * FROM notes_content", read_filter=_is_secret
            )
            assert shadow.error == ""
            assert shadow.rows == [(1, "hello world", None)]
            assert "notes.password" in shadow.masked_columns
            for sql in (
                "SELECT * FROM notes WHERE notes MATCH 'hunter2'",
                "SELECT * FROM notes_data",
                "SELECT * FROM sqlite_stat1",
            ):
                refused = browser.query(sql, read_filter=_is_secret)
                assert refused.rows == [], sql
                assert refused.error.startswith("Masking is on"), sql
            # An FTS table with nothing masked keeps its full-text search.
            ok = browser.query(
                "SELECT title FROM docs WHERE docs MATCH 'secret'",
                read_filter=_is_secret,
            )
            assert (ok.error, ok.rows) == ("", [("plain",)])
            assert browser.query("SELECT * FROM sqlite_stat1").error == ""
        finally:
            browser.close()

    def test_generated_columns_of_a_masked_table_read_as_null(self, tmp_path):
        import sqlite3

        path = tmp_path / "g.db"
        con = sqlite3.connect(path)
        con.executescript(
            "CREATE TABLE g (id INTEGER PRIMARY KEY, password TEXT,"
            " up TEXT GENERATED ALWAYS AS (upper(password)) VIRTUAL,"
            " st TEXT GENERATED ALWAYS AS ('x' || password) STORED, note TEXT);"
            "INSERT INTO g (password, note) VALUES ('hunter2', 'n');"
            "CREATE TABLE plain (a TEXT, b TEXT GENERATED ALWAYS AS (a || '!'));"
            "INSERT INTO plain (a) VALUES ('hi');"
            "CREATE VIEW gv AS SELECT up AS u FROM g;"
        )
        con.commit()
        con.close()
        browser = fi.SqliteBrowser(path)
        try:
            got = browser.query("SELECT * FROM g", read_filter=_is_secret)
            assert got.columns == ["id", "password", "up", "st", "note"]
            assert got.rows == [(1, None, None, None, "n")]
            assert got.masked_columns == ["g.password", "g.st", "g.up"]
            assert (
                browser.query(
                    "SELECT u FROM gv WHERE u LIKE 'HUN%'", read_filter=_is_secret
                ).rows
                == []
            )
            # No masked column: its generated column stays readable.
            assert browser.query(
                "SELECT b FROM plain", read_filter=_is_secret
            ).rows == [("hi!",)]
            # Column lists line up with SELECT * (generated included).
            assert browser.table("g").columns == got.columns
            schema = browser.schema("g")
            assert [c[0] for c in schema.columns] == got.columns
            assert schema.generated == ["up", "st"]
        finally:
            browser.close()

    def test_fts_content_columns_match_the_whole_name(self, tmp_path):
        import sqlite3

        con = sqlite3.connect(":memory:")
        con.executescript(
            "CREATE VIRTUAL TABLE f4 USING fts4(body, password);"
            "CREATE VIRTUAL TABLE f5 USING fts5(body, secret);"
        )
        assert fi.fts_content_columns(con) == {
            "f4_content": {"c0body": "body", "c1password": "password"},
            "f5_content": {"c0": "body", "c1": "secret"},
        }
        cols = ["body", "password"]
        assert fi._fts_content_column("c1password", cols) == (True, "password")
        assert fi._fts_content_column("c1", cols) == (True, "password")
        # c<digits> that fits neither form: an unknown column (masked).
        assert fi._fts_content_column("c1body", cols) == (True, None)
        assert fi._fts_content_column("c9", cols) == (True, None)
        assert fi._fts_content_column("docid", cols) == (False, None)
        # Hidden columns of a virtual table are not in SELECT *.
        assert fi.visible_columns(con, "f5") == ["body", "secret"]
        assert [t.columns for t in fi.sqlite_tables(con) if t.name == "f4"] == [
            ["body", "password"]
        ]

    def test_null_keys_of_a_rowid_table_are_named_by_rowid(self, tmp_path):
        import sqlite3

        path = tmp_path / "n.db"
        con = sqlite3.connect(path)
        con.executescript(
            "CREATE TABLE t (name TEXT PRIMARY KEY, v);"
            "INSERT INTO t VALUES ('b', 1), (NULL, 2), ('a', 3), (NULL, 4);"
        )
        con.commit()
        con.close()
        browser = fi.SqliteBrowser(path)
        try:
            _cols, _rows, keys = browser.page_with_keys("t")
            assert keys == [
                ("pk", (("name", "b"),)),
                ("rowid", 2),
                ("pk", (("name", "a"),)),
                ("rowid", 4),
            ]
            assert len(set(keys)) == 4
            assert [browser.locate("t", k) for k in keys] == [0, 1, 2, 3]
        finally:
            browser.close()


# ---------------------------------------------------------------------------
# identify: the type of a pulled copy (libmagic, else our own list)
# ---------------------------------------------------------------------------


class _FakeMagic:
    """Stands in for ``python-magic``: a fixed answer per file name."""

    def __init__(self, answers: dict[str, str]) -> None:
        self.answers = answers

    def from_file(self, path: str) -> str:
        return self.answers.get(Path(path).name, "data")


@pytest.fixture
def no_libmagic(monkeypatch):
    monkeypatch.setattr(fi, "_LIBMAGIC", (None, ""))


def _sqlite_file(path: Path) -> Path:
    import sqlite3

    con = sqlite3.connect(path)
    con.execute("CREATE TABLE t (a)")
    con.commit()
    con.close()
    return path


def test_identify_without_libmagic_uses_our_own_list(tmp_path, no_libmagic):
    db = fi.identify(_sqlite_file(tmp_path / "app.db"))
    assert (db.label, db.kind, db.word, db.source) == (
        "SQLite 3 database", "sqlite", "sqlite", "sandroid",
    )  # fmt: skip
    assert db.mismatch is None
    abx = tmp_path / "prefs.xml"
    abx.write_bytes(b"ABX\x00" + bytes(60))
    found = fi.identify(abx)
    assert (found.kind, found.word, found.mismatch) == ("abx", "abx", None)
    assert fi.identify(tmp_path / "missing") is None


def test_identify_flags_content_that_does_not_fit_the_name(tmp_path, no_libmagic):
    encrypted = tmp_path / "secure.db"
    encrypted.write_bytes(bytes(range(256)) * 4)  # SQLCipher: no plain header
    found = fi.identify(encrypted)
    assert (found.kind, found.word) == ("binary", "binary")
    assert found.mismatch == "named .db, but not a SQLite database"
    payload = tmp_path / "banner.png"
    payload.write_bytes(b"PK\x03\x04" + bytes(60))
    found = fi.identify(payload)
    assert found.word == "zip"
    assert found.mismatch == "named .png, but not an image"
    empty = tmp_path / "new.db"
    empty.write_bytes(b"")
    found = fi.identify(empty)
    assert (found.word, found.mismatch) == ("empty", None)
    # The device name decides, not the local copy's.
    assert fi.identify(payload, name="update.apk").mismatch is None


def test_identify_takes_libmagics_label_unless_it_says_data(tmp_path, monkeypatch):
    db = _sqlite_file(tmp_path / "app.db")
    abx = tmp_path / "prefs.xml"
    abx.write_bytes(b"ABX\x00" + bytes(60))
    magic = _FakeMagic({"app.db": "SQLite 3.x database, user version 7"})
    monkeypatch.setattr(fi, "_LIBMAGIC", (magic, "libmagic 5.46"))
    found = fi.identify(db)
    assert (found.label, found.source) == (
        "SQLite 3.x database, user version 7", "libmagic 5.46",
    )  # fmt: skip
    assert found.kind == "sqlite"  # the renderer pick stays ours
    found = fi.identify(abx)  # libmagic: "data" -> our list knows it
    assert (found.label, found.source) == ("Android binary XML (ABX)", "sandroid")


def test_identify_survives_a_failing_libmagic(tmp_path, monkeypatch):
    class _Broken:
        def from_file(self, path):
            raise RuntimeError("magic database broken")

    monkeypatch.setattr(fi, "_LIBMAGIC", (_Broken(), "libmagic 5.46"))
    found = fi.identify(_sqlite_file(tmp_path / "app.db"))
    assert (found.label, found.source) == ("SQLite 3 database", "sandroid")


def test_identify_with_the_real_libmagic_when_installed(tmp_path, monkeypatch):
    monkeypatch.setattr(fi, "_LIBMAGIC", None)  # load it for real
    magic, source = fi._libmagic()
    if magic is None:
        pytest.skip("python-magic / libmagic not installed")
    assert source.startswith("libmagic")
    found = fi.identify(_sqlite_file(tmp_path / "app.db"))
    assert found.label.startswith("SQLite 3.x database")
    assert (found.kind, found.source) == ("sqlite", source)


def test_file_type_round_trips_through_a_record():
    file_type = fi.FileType("Zip archive data", "binary", "libmagic 5.46", None, "zip")
    data = file_type.as_dict()
    assert data["word"] == "zip"
    assert fi.FileType.from_dict(json.loads(json.dumps(data))) == file_type
    assert fi.FileType.from_dict(None) is None
    assert fi.FileType.from_dict({"label": 3}) is None
    # An older record without a word falls back to the kind.
    assert fi.FileType.from_dict({"label": "x", "kind": "xml"}).word == "xml"
