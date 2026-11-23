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
