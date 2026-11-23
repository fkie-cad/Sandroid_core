"""Tests for sandroid.services.content_marks (anchors, JSON paths, resolution)."""

from __future__ import annotations

import json

import pytest

from sandroid.services import content_marks as cm
from sandroid.services.content_marks import MarkError

# --------------------------------------------------------------------------
# JSON paths
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "segs", "canonical"),
    [
        ("$", (), "$"),
        ("$.user.email", ("user", "email"), "$.user.email"),
        ("user.email", ("user", "email"), "$.user.email"),
        ("$.items[0].id", ("items", 0, "id"), "$.items[0].id"),
        ('$["e-mail"]', ("e-mail",), '$["e-mail"]'),
        ("$.a-b", ("a-b",), '$["a-b"]'),
        ("$.items[*].id", ("items", cm.STAR, "id"), "$.items[*].id"),
        ('$["ü"]', ("ü",), '$["ü"]'),
    ],
)
def test_json_path_grammar(text, segs, canonical):
    assert cm.parse_json_path(text) == segs
    assert cm.format_json_path(segs) == canonical


@pytest.mark.parametrize(
    "text", ["", "$.", "$[x]", '$["a"', "$..a", "a b", 3, "$." + "a" * 300]
)
def test_bad_json_paths(text):
    with pytest.raises(MarkError):
        cm.parse_json_path(text)


def test_json_path_segment_limit():
    cm.parse_json_path("$" + "[0]" * cm.PATH_MAX_SEGS)
    with pytest.raises(MarkError, match="segments"):
        cm.parse_json_path("$" + "[0]" * (cm.PATH_MAX_SEGS + 1))


def test_path_matches_wildcard():
    pat = cm.parse_json_path("$.a[*].b")
    assert cm.path_matches(pat, ("a", 3, "b"))
    assert not cm.path_matches(pat, ("a", 3))
    assert not cm.path_matches(pat, ("x", 3, "b"))


# --------------------------------------------------------------------------
# scanner
# --------------------------------------------------------------------------


def test_scan_json_paths_and_spans():
    obj = {"a": [1, {"b": 'x"y', "c": []}, {}], "é": None, "d": {"e": [True]}}
    text = json.dumps(obj, indent=2, ensure_ascii=False)
    nodes = cm.scan_json(text)
    by_path = {nd.path: nd for nd in nodes}
    assert set(by_path) == {
        (),
        ("a",),
        ("a", 0),
        ("a", 1),
        ("a", 1, "b"),
        ("a", 1, "c"),
        ("a", 2),
        ("é",),
        ("d",),
        ("d", "e"),
        ("d", "e", 0),
    }
    b = by_path[("a", 1, "b")]
    assert text[b.start : b.end] == '"x\\"y"'
    assert text[b.key_start : b.key_end] == '"b"'
    assert json.loads(text[by_path[("a",)].start : by_path[("a",)].end]) == obj["a"]
    assert all(nd.closed for nd in nodes)


def test_scan_json_truncated_prefix():
    text = '{"user": {"email": "a@b.c", "name": "Al'
    nodes = cm.scan_json(text)
    paths = {nd.path: nd for nd in nodes}
    assert ("user", "email") in paths
    assert paths[("user", "email")].closed
    assert ("user", "name") in paths
    assert not paths[("user", "name")].closed
    assert not paths[()].closed
    assert paths[()].end == len(text)


def test_scan_json_not_json():
    assert cm.scan_json("hello") == [] or cm.scan_json("hello")[0].kind == "scalar"
    assert cm.scan_json("") == []


# --------------------------------------------------------------------------
# anchors
# --------------------------------------------------------------------------


def test_canonical_network_anchors():
    assert cm.canonical_network_anchor({"part": "url"}) == {"part": "url"}
    assert cm.canonical_network_anchor(
        {"part": "header", "side": "req", "name": " Authorization "}
    ) == {"part": "header", "side": "request", "name": "authorization"}
    assert cm.canonical_network_anchor(
        {"part": "query", "name": "q", "index": "1"}
    ) == {"part": "query", "name": "q", "index": 1}
    assert cm.canonical_network_anchor(
        {"part": "body", "side": "response", "json": "user.email"}
    ) == {"part": "body", "side": "response", "json": "$.user.email"}


@pytest.mark.parametrize(
    "place",
    [
        {"part": "nope"},
        {"part": "header", "name": "x"},  # no side
        {"part": "body", "side": "request"},  # no kind
        {"part": "body", "side": "request", "json": "$", "text": "abc"},
        {"part": "body", "side": "request", "text": "ab"},  # too short
        {"part": "body", "side": "request", "text": "x" * 201},
        {"part": "url", "name": "x"},  # extra field
        {"part": "query", "name": "q", "index": -1},
        {"part": "query", "name": "q", "index": True},
        "header",
    ],
)
def test_bad_network_anchors(place):
    with pytest.raises(MarkError):
        cm.canonical_network_anchor(place)


def test_files_anchor_grammar():
    assert cm.canonical_files_anchor(
        {"table": "users", "column": "email", "row": {"pk": {"id": 42}}}
    ) == {"table": "users", "column": "email", "row": {"pk": {"id": 42}}}
    assert cm.canonical_files_anchor({"lines": [3, 9]}) == {"lines": [3, 9]}
    assert cm.canonical_files_anchor({"json": "a"}) == {"json": "$.a"}
    for bad in (
        {"column": "x"},
        {"table": "t", "row": {"rowid": 1, "pk": {}}},
        {"lines": [5, 2]},
        {"key": "a", "text": "abc"},
        {"table": "t", "json": "$"},
    ):
        with pytest.raises(MarkError):
            cm.canonical_files_anchor(bad)
    assert cm.is_files_place({"table": "t"})
    assert not cm.is_files_place({"part": "url"})


def test_anchor_id_is_order_independent():
    a = cm.anchor_id({"part": "header", "side": "request", "name": "x"})
    b = cm.anchor_id({"name": "x", "side": "request", "part": "header"})
    assert a == b


def test_split_place_and_stored_mark_validation():
    place, reason = cm.split_place({"part": "url", "reason": "  the  url "})
    assert place == {"part": "url"}
    assert reason == "the url"
    mark = cm.make_mark({"part": "url"}, "why", found=2, at=5)
    assert cm.valid_stored_mark(mark, "network") == mark
    assert (
        cm.valid_stored_mark({"anchor": {"part": "x"}, "reason": ""}, "network") is None
    )
    assert (
        cm.valid_stored_mark({"anchor": {"part": "url"}, "reason": 3}, "network")
        is None
    )


def test_mark_words():
    assert cm.mark_words({"part": "url"}) == "URL"
    assert (
        cm.mark_words({"part": "header", "side": "response", "name": "set-cookie"})
        == "response header set-cookie"
    )
    assert cm.mark_words({"part": "header", "side": "request", "name": "x"}) == (
        "header x"
    )
    assert cm.mark_words({"part": "query", "name": "q", "index": 1}) == (
        "query parameter q (number 2)"
    )
    assert cm.mark_words({"part": "body", "side": "request", "json": "$.a"}) == (
        "request body $.a"
    )
    assert cm.mark_words({"part": "body", "side": "request", "form": "e"}) == (
        "request body field e"
    )
    assert cm.mark_words({"table": "users", "column": "email"}) == (
        "table users column email"
    )
    # The privacy views' words come from here too.
    assert cm.where_words("req.header:Cookie") == "header Cookie"
    assert cm.where_words("url", {"host": "h", "path": "/p?a=1"}, [5]) == (
        "query string"
    )


def test_query_spans():
    url = "h/p?a=1&b=x+y&a=&c#frag"
    spans = cm.query_spans(url)
    assert [(n, v) for n, v, *_ in spans] == [
        ("a", "1"),
        ("b", "x y"),
        ("a", ""),
        ("c", ""),
    ]
    name, _value, start, vstart, end = spans[1]
    assert url[start:end] == "b=x+y"
    assert url[vstart:end] == "x+y"
    assert cm.query_spans("h/p") == []


# --------------------------------------------------------------------------
# resolution
# --------------------------------------------------------------------------

DETAIL = {
    "request_headers": [["Authorization", "Bearer abc"], ["X-A", "1"], ["x-a", "2"]],
    "response_headers": [["Content-Type", "application/json"]],
    "request_body": {
        "content": "email=a%40b.c&name=Al",
        "size_bytes": 21,
    },
    "response_body": {
        "content": '{"user": {"email": "a@b.c", "tags": ["x", "y"]}}',
        "size_bytes": 48,
    },
}
ROW = {"url": "api.x/v1?q=1&q=2", "kind": "flow"}


def _res(place, detail=DETAIL, row=ROW, masked=False):
    return cm.resolve_network(cm.canonical_network_anchor(place), detail, row, masked)


def test_resolve_url_query_headers():
    assert _res({"part": "url"})[:2] == (True, 1)
    assert _res({"part": "query", "name": "q"})[:2] == (True, 2)
    assert _res({"part": "query", "name": "q", "index": 1})[:2] == (True, 1)
    assert _res({"part": "query", "name": "q", "index": 2})[0] is False
    ok, _n, why, has = _res({"part": "query", "name": "z"})
    assert not ok
    assert "query" in why
    assert has == ["q"]
    assert _res({"part": "header", "side": "request", "name": "x-a"})[:2] == (True, 2)
    ok, _n, _why, has = _res({"part": "header", "side": "request", "name": "nope"})
    assert not ok
    assert has == ["Authorization", "X-A", "x-a"]


def test_resolve_body_json_form_text():
    assert _res({"part": "body", "side": "response", "json": "$.user.email"})[:2] == (
        True,
        1,
    )
    assert _res({"part": "body", "side": "response", "json": "$.user.tags[*]"})[1] == 2
    ok, _n, _why, has = _res(
        {"part": "body", "side": "response", "json": "$.user.phone"}
    )
    assert not ok
    assert has == ["email", "tags"]
    assert _res({"part": "body", "side": "request", "form": "email"})[:2] == (True, 1)
    ok, *_rest, has = _res({"part": "body", "side": "request", "form": "x"})
    assert not ok
    assert has == ["email", "name"]
    assert _res({"part": "body", "side": "response", "text": "A@B.C"})[:2] == (True, 1)
    assert _res({"part": "body", "side": "response", "text": "zzz"})[0] is False


def test_resolve_truncated_json_on_the_prefix():
    detail = {
        "response_body": {
            "content": '{"a": {"b": 1, "c": "long',
            "size_bytes": 999,
            "truncated": True,
        }
    }
    assert _res({"part": "body", "side": "response", "json": "$.a.b"}, detail)[0]
    ok, _n, why, _has = _res(
        {"part": "body", "side": "response", "json": "$.a.z"}, detail
    )
    assert not ok
    assert "cut" in why


def test_resolve_refuses_tls_binary_and_missing_details():
    tls = {"kind": "tls", "host": "h"}
    assert not _res({"part": "header", "side": "request", "name": "x"}, row=tls)[0]
    binary = {
        "request_body": {"content": "AAEC", "encoding": "base64", "size_bytes": 3}
    }
    ok, _n, why, _ = _res({"part": "body", "side": "request", "text": "AAEC"}, binary)
    assert not ok
    assert "binary" in why
    ok, _n, why, _ = _res({"part": "header", "side": "request", "name": "x"}, None)
    assert not ok
    assert "not stored" in why


def test_masked_text_must_appear_in_the_masked_body():
    detail = {
        "request_body": {
            "content": '{"token": "secret-value-123", "city": "Berlin"}',
            "size_bytes": 46,
        }
    }
    place = {"part": "body", "side": "request", "text": "secret-value"}
    assert _res(place, detail)[0] is True
    ok, _n, why, _ = _res(place, detail, masked=True)
    assert not ok
    assert "masked" in why
    city = {"part": "body", "side": "request", "text": "Berlin"}
    assert _res(city, detail, masked=True)[0] is True


def test_masked_text_probe_gets_one_answer_and_masked_counts():
    """With masking on, a text probe cannot tell "in raw" from "not anywhere"."""
    detail = {
        "request_body": {
            "content": '{"token": "Berlin-secret-1", "city": "Berlin"}',
            "size_bytes": 46,
        }
    }

    def text(needle, masked=True):
        place = {"part": "body", "side": "request", "text": needle}
        return _res(place, detail, masked=masked)

    assert text("secret-1", masked=False)[0] is True
    assert text("secret-1") == text("nowhere")
    assert text("secret-1")[0] is False
    # Counted in the masked body only: the token's "Berlin" is hidden there.
    assert text("berlin", masked=False)[:2] == (True, 2)
    assert text("berlin")[:2] == (True, 1)
    # Text only in the masked rendering (a placeholder) is not drawable.
    assert text("chars]")[0] is False
    assert text("chars]") == text("nowhere")


def test_masked_json_hides_members_inside_secret_named_objects():
    detail = {
        "response_body": {
            "content": json.dumps(
                {"auth": {"refresh": "r1", "scope": "all"}, "user": {"id": 7}}
            ),
            "size_bytes": 70,
        }
    }
    inner = {"part": "body", "side": "response", "json": "$.auth.refresh"}
    assert _res(inner, detail)[0] is True
    ok, n, why, has = _res(inner, detail, masked=True)
    assert (ok, n) == (False, 0)
    # The probe for a real inner key and for a made-up one look the same.
    made_up = {"part": "body", "side": "response", "json": "$.auth.nope"}
    assert _res(made_up, detail, masked=True) == (ok, n, why, has)
    assert "refresh" not in has
    assert "scope" not in has
    # The secret-named key itself shows in the masked body; it stays listed.
    assert has == ["auth", "user"]
    assert _res(made_up, detail)[3] == ["refresh", "scope"]
    # The secret-named member itself still resolves, other members too.
    top = {"part": "body", "side": "response", "json": "$.auth"}
    assert _res(top, detail, masked=True)[:2] == (True, 1)
    user = {"part": "body", "side": "response", "json": "$.user.id"}
    assert _res(user, detail, masked=True)[:2] == (True, 1)


# --------------------------------------------------------------------------
# Files: local copies and resolution
# --------------------------------------------------------------------------

DB_PATH = "/data/data/com.x/databases/app.db"


def _app_db(path):
    import sqlite3

    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT);"
        "INSERT INTO users VALUES (42, 'a@x.org', 'pw1'), (7, 'b@x.org', 'pw2');"
        "CREATE TABLE tokens (token TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;"
        "INSERT INTO tokens VALUES ('t1', 'x');"
        "CREATE TABLE log (line TEXT);"
        "INSERT INTO log VALUES ('one'), ('two');"
        "CREATE VIEW mails AS SELECT email FROM users;"
    )
    con.commit()
    con.close()
    return path


def _keep(path, when, content=None, file=None):
    """A kept version folder of *path* (``vNNN_HH-MM-SS``) with a record."""
    from sandroid.core import watchlist_store as store

    root = store.row_dir(path)
    n = len(store.version_dirs(path)) + 1
    d = root / f"v{n:03d}_{when.replace(':', '-')}"
    d.mkdir()
    target = d / path.rsplit("/", 1)[-1]
    if file is not None:
        target.write_bytes(file.read_bytes())
    else:
        target.write_text(content or "")
    (d / "acquisition.json").write_text(
        json.dumps({"pulled_at": f"2026-11-23T{when}+00:00"})
    )
    return target


def _look(path, when, content):
    from sandroid.core import watchlist_store as store

    d = store.quicklook_dir(path)
    d.mkdir(parents=True)
    (d / path.rsplit("/", 1)[-1]).write_text(content)
    (d / "acquisition.json").write_text(
        json.dumps({"pulled_at": f"2026-11-23T{when}+00:00"})
    )


@pytest.fixture
def files_dir(tmp_path, monkeypatch):
    from sandroid.core import watchlist_store as store

    monkeypatch.setenv(store.FILES_DIR_ENV, str(tmp_path / "s" / "files"))
    return tmp_path


def test_local_copy_order(files_dir, monkeypatch):
    path = "/data/data/com.x/files/a.json"
    assert cm.local_copy(path) is None
    _look(path, "09:00:00", '{"q": 1}')
    look = cm.local_copy(path)
    assert (look.source, look.version) == ("quicklook", None)
    assert look.label.startswith("quick look")
    assert look.info()["pulled_at"].startswith("2026-11-23T09:00:00")
    _keep(path, "10:00:00", '{"v": 1}')
    _keep(path, "11:00:00", '{"v": 2}')
    newest = cm.local_copy(path)
    assert (newest.source, newest.version) == ("version", "v002_11-00-00")
    assert newest.label.startswith("v2 ")
    assert newest.file.read_text() == '{"v": 2}'
    assert cm.local_copy(path, version=1).version == "v001_10-00-00"
    assert cm.local_copy(path, version="v001_10-00-00").label.startswith("v1 ")
    # A newer quick look wins over an older kept version.
    import shutil

    from sandroid.core import watchlist_store as store

    shutil.rmtree(store.quicklook_dir(path))
    _look(path, "12:00:00", '{"q": 2}')
    assert cm.local_copy(path).source == "quicklook"
    # Review rows: the run's copy only.
    run = files_dir / "run"
    (run / "raw" / "second_pull" / path.lstrip("/")).parent.mkdir(parents=True)
    (run / "raw" / "second_pull" / path.lstrip("/")).write_text("{}")
    (run / "run.json").write_text("{}")
    got = cm.local_copy(path, scope=str(run))
    assert (got.source, got.version, got.label) == ("run", "after", "after the run")
    assert got.info()["run"] == "run"
    assert cm.local_copy(path, scope=str(files_dir / "nope")) is None
    # A -wal row stands for its database.
    assert cm.local_copy(path + "-wal").file == cm.local_copy(path).file


def _resolve(place, copy, masked=False):
    with cm.FileResolver(copy, masked=masked) as r:
        return r.resolve(cm.canonical_files_anchor(place))


def test_resolve_sqlite_tables_columns_rows_cells(tmp_path):
    db = _app_db(tmp_path / "app.db")
    ok = _resolve({"table": "USERS", "column": "Email"}, db)
    assert (ok.ok, ok.found, dict(ok.anchor)) == (
        True,
        2,
        {"table": "users", "column": "email"},
    )
    row = _resolve({"table": "users", "row": {"pk": {"id": "42"}}}, db)
    assert row.ok
    assert row.position == 1
    assert row.anchor["row"] == {"pk": {"id": 42}}  # the database's own value
    # A rowid is canonicalised to the key when the table has one.
    by_rowid = _resolve({"table": "users", "column": "email", "row": {"rowid": 7}}, db)
    assert by_rowid.anchor == {
        "table": "users",
        "column": "email",
        "row": {"pk": {"id": 7}},
    }
    assert by_rowid.position == 0
    assert _resolve({"table": "log", "row": {"rowid": 2}}, db).anchor["row"] == {
        "rowid": 2
    }
    assert _resolve({"table": "tokens", "row": {"pk": {"token": "t1"}}}, db).ok
    no_rowid = _resolve({"table": "tokens", "row": {"rowid": 1}}, db)
    assert not no_rowid.ok
    assert "WITHOUT ROWID" in no_rowid.why
    view = _resolve({"table": "mails", "row": {"rowid": 1}}, db)
    assert not view.ok
    assert "no row identity" in view.why
    assert _resolve({"table": "mails", "column": "email"}, db).ok
    missing = _resolve({"table": "nope"}, db)
    assert (missing.ok, missing.why) == (False, "no such table")
    assert {"users", "tokens", "log", "mails"} <= set(missing.has)
    col = _resolve({"table": "users", "column": "mail"}, db)
    assert "id" in col.has
    assert "email" in col.has
    gone = _resolve({"table": "users", "row": {"pk": {"id": 1}}}, db)
    assert gone.why == "no such row in users"
    wrong_key = _resolve({"table": "users", "row": {"pk": {"email": "a@x.org"}}}, db)
    assert "the key of users is id" in wrong_key.why
    # The 4-tuple API.
    assert cm.resolve_file(cm.canonical_files_anchor({"table": "users"}), db) == (
        True,
        1,
        "",
        [],
    )


def test_resolve_masked_rows_by_rowid_only(tmp_path):
    import sqlite3

    db = tmp_path / "s.db"
    con = sqlite3.connect(db)
    con.executescript(
        "CREATE TABLE creds (token TEXT PRIMARY KEY, user TEXT);"
        "INSERT INTO creds VALUES ('secret-1', 'u');"
        "CREATE TABLE keys (password TEXT PRIMARY KEY) WITHOUT ROWID;"
        "INSERT INTO keys VALUES ('p');"
    )
    con.commit()
    con.close()
    by_key = _resolve(
        {"table": "creds", "row": {"pk": {"token": "secret-1"}}}, db, True
    )
    assert not by_key.ok
    assert "by its rowid" in by_key.why
    by_rowid = _resolve({"table": "creds", "row": {"rowid": 1}}, db, True)
    # Masked: the anchor keeps the rowid, never the secret key value.
    assert by_rowid.ok
    assert by_rowid.anchor["row"] == {"rowid": 1}
    unmasked = _resolve({"table": "creds", "row": {"rowid": 1}}, db)
    assert unmasked.anchor["row"] == {"pk": {"token": "secret-1"}}
    assert not _resolve(
        {"table": "keys", "row": {"pk": {"password": "p"}}}, db, True
    ).ok


def test_resolve_masked_keys_use_the_digest_name_rule(tmp_path):
    """A key the digest masks (session_id, device_key) is no row name and
    no oracle: a guess of its value gets the same refusal as any other.
    """
    import sqlite3

    db = tmp_path / "k.db"
    con = sqlite3.connect(db)
    con.executescript(
        "CREATE TABLE sessions (session_id TEXT PRIMARY KEY, user TEXT);"
        "INSERT INTO sessions VALUES ('sess-abcdef123456', 'bob');"
        "CREATE TABLE devkeys (device_key TEXT PRIMARY KEY, v) WITHOUT ROWID;"
        "INSERT INTO devkeys VALUES ('K3Y-VALUE-998877', 'x');"
    )
    con.commit()
    con.close()
    by_rowid = _resolve({"table": "sessions", "row": {"rowid": 1}}, db, True)
    assert by_rowid.anchor["row"] == {"rowid": 1}  # never the session id
    right = {"table": "devkeys", "row": {"pk": {"device_key": "K3Y-VALUE-998877"}}}
    wrong = {"table": "devkeys", "row": {"pk": {"device_key": "nope"}}}
    assert not _resolve(right, db, True).ok
    assert _resolve(right, db, True) == _resolve(wrong, db, True)
    assert _resolve(right, db).ok  # unmasked: the key names the row


def test_resolve_masked_json_hides_members_inside_secret_ones(tmp_path):
    js = tmp_path / "c.json"
    js.write_text(
        json.dumps({"user": "a", "auth_token": {"tok_9f8e7d6c5b4a": {"exp": 1}}})
    )
    inner = {"json": "$.auth_token.tok_9f8e7d6c5b4a"}
    made_up = {"json": "$.auth_token.nope"}
    assert _resolve(inner, js).ok
    hidden = _resolve(inner, js, masked=True)
    assert not hidden.ok
    assert hidden == _resolve(made_up, js, masked=True)
    assert "tok_9f8e7d6c5b4a" not in hidden.has
    assert _resolve({"json": "$.auth_token"}, js, masked=True).ok


def test_resolve_masked_text_counts_the_shown_text(tmp_path):
    js = tmp_path / "c.json"
    js.write_text(json.dumps({"password": "abc-xyz-1", "note": "abc-xyz-1 again"}))
    assert _resolve({"text": "abc-xyz-1"}, js).found == 2
    # Masked: the password's value is shown as its type and length only.
    assert _resolve({"text": "abc-xyz-1"}, js, masked=True).found == 1


def test_resolve_json_keys_lines_text(tmp_path):
    js = tmp_path / "c.json"
    js.write_text(json.dumps({"user": {"email": "a@x.org", "token": "abc123xyz"}}))
    assert _resolve({"json": "$.user.email"}, js).found == 1
    miss = _resolve({"json": "$.user.mail"}, js)
    assert miss.why == "no such JSON field"
    assert set(miss.has) == {"email", "token"}
    assert not _resolve({"key": "x"}, js).ok
    prefs = tmp_path / "p.xml"
    prefs.write_text(
        '<?xml version="1.0"?>\n<map>\n<string name="uid">u-1</string>\n'
        '<string name="uid">u-2</string>\n<int name="n" value="3" />\n</map>\n'
    )
    assert _resolve({"key": "uid'"}, prefs).ok  # the repeated entry
    nokey = _resolve({"key": "nope"}, prefs)
    assert set(nokey.has) == {"uid", "uid'", "n"}
    text = tmp_path / "log.txt"
    text.write_text("one\ntwo\nthree token=abc123xyz\n")
    assert _resolve({"lines": [2, 3]}, text).found == 2
    assert _resolve({"lines": [2, 9]}, text).why == "the file has 3 lines"
    assert _resolve({"text": "TWO"}, text).found == 1
    assert _resolve({"text": "four"}, text).why == "the text is not in the file"
    db = _app_db(tmp_path / "app.db")
    assert "mark a table" in _resolve({"text": "a@x"}, db).why
    assert "not a database" in _resolve({"table": "users"}, text).why
    assert (
        _resolve({"table": "x"}, tmp_path / "gone").why == "the local copy is missing"
    )


def test_resolve_masked_text_must_appear_in_the_masked_file(tmp_path):
    js = tmp_path / "c.json"
    js.write_text(json.dumps({"password": "hunter2-long", "note": "hello world"}))
    assert _resolve({"text": "hunter2"}, js).ok
    hidden = _resolve({"text": "hunter2"}, js, masked=True)
    assert not hidden.ok
    assert "masked" in hidden.why
    assert _resolve({"text": "hello"}, js, masked=True).ok


def test_marks_record_their_copy_and_bound_marks_stay_on_it():
    info = {"source": "version", "version": "v002_x", "label": "v2 10:00"}
    mark = cm.make_mark({"lines": [1, 2]}, "r", copy=info)
    assert mark["copy"] == info
    again = cm.valid_stored_mark(mark, "files")
    assert again["copy"] == info
    assert cm.on_copy(mark, info)
    assert not cm.on_copy(mark, {**info, "version": "v003_y"})
    table = cm.make_mark({"table": "users"}, "r", copy=info)
    assert cm.on_copy(table, {"source": "quicklook", "pulled_at": "t"})
    assert cm.copy_bound({"text": "abc"})
    assert not cm.copy_bound({"json": "$.a"})
    assert "copy" not in cm.make_mark({"part": "url"}, "r")
    assert "copy" not in cm.make_mark({"key": "a"}, "r", copy={"label": "x"})


def test_json_node_at_values_keys_and_punctuation():
    text = '{"a": {"bé": [1, "x☃y"]}, "c": null}'
    nodes = cm.scan_json(text)

    def path_at(pos):
        node = cm.json_node_at(nodes, pos)
        return None if node is None else node.path

    assert path_at(text.index("☃")) == ("a", "bé", 1)
    assert path_at(text.index("1")) == ("a", "bé", 0)
    assert path_at(text.index("bé")) == ("a", "bé")  # inside the key
    assert path_at(text.index("null")) == ("c",)
    assert path_at(text.index("[")) is None  # punctuation
    assert path_at(len(text) + 5) is None


def test_same_copy_and_marks_heading():
    made = {"source": "version", "version": "v002_x", "label": "v2"}
    info = {"source": "version", "version": "v002_x", "pulled_at": "t", "label": "v2"}
    assert cm.same_copy(made, info)
    assert not cm.same_copy(made, {**info, "version": "v003_y"})
    assert not cm.same_copy(made, {"source": "quicklook", "pulled_at": "t"})
    assert not cm.same_copy(None, info)
    assert not cm.same_copy(made, None)
    assert cm.marks_heading([]) == "AI marks"
    assert cm.marks_heading(["ai", "ai"]) == "AI marks"
    assert cm.marks_heading(["privacy"]) == "Profile values"
    assert cm.marks_heading(["ai", "privacy"]) == "AI marks and profile values"
