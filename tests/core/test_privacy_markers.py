"""Tests for sandroid.core.privacy_markers (identity-profile marker search)."""

from __future__ import annotations

import base64
import gc
import hashlib
import json
import random
import threading
import time
import urllib.parse
import weakref

import pytest

from sandroid.core import privacy_markers
from sandroid.core.privacy_markers import (
    MAX_HITS_PER_NEEDLE,
    MIN_NEEDLE_LEN,
    Marker,
    Needle,
    NeedleSet,
    _reference_scan,
    build_needles,
    snippet,
)

AD_ID = "cafe0001-7f3a-4000-8000-c0ffee00a1d0"
EMAIL = "Canary.7f3a9c2e@example.org"
PHONE = "+4930555012345"


@pytest.fixture(autouse=True)
def _same_hits_as_the_reference_loop(monkeypatch):
    """Every scan in this module also runs the old per-needle find loop."""
    automaton_scan = NeedleSet.scan

    def checked(self, data):
        hits = automaton_scan(self, data)
        assert hits == _reference_scan(self, data)
        return hits

    monkeypatch.setattr(NeedleSet, "scan", checked)


def _transforms(hits, marker_id):
    return {h.transform for h in hits if h.marker_id == marker_id}


def test_plain_value_in_json_is_found_case_insensitively():
    needles = build_needles([Marker("ad_id", AD_ID, kind="uuid", label="Ad ID")])
    body = json.dumps({"gaid": AD_ID.upper(), "x": 1}).encode()

    hits = needles.scan(body)

    assert [(h.label, h.transform, h.confidence) for h in hits] == [
        ("Ad ID", "value", "high")
    ]
    assert body[hits[0].offset : hits[0].end].lower() == AD_ID.encode()


def test_uuid_without_dashes():
    needles = build_needles([Marker("ad_id", AD_ID, kind="uuid")])
    hits = needles.scan(b"id=" + AD_ID.replace("-", "").encode())
    assert _transforms(hits, "ad_id") == {"strip_dashes(value)"}


def test_url_encoded_email_in_query_string():
    needles = build_needles([Marker("email", EMAIL, kind="email")])
    query = "https://t.example/c?u=" + urllib.parse.quote(EMAIL, safe="")
    assert _transforms(needles.scan(query), "email") == {"url(value)"}


@pytest.mark.parametrize("prefix_len", range(6))
@pytest.mark.parametrize("encode", [base64.b64encode, base64.urlsafe_b64encode])
def test_base64_at_every_alignment(prefix_len, encode):
    needles = build_needles([Marker("email", EMAIL, kind="email")])
    blob = encode(b"{" * prefix_len + EMAIL.encode() + b'","t":1}')

    transforms = _transforms(needles.scan(b"payload=" + blob), "email")

    assert transforms & {"base64(value)", "base64url(value)"}


@pytest.mark.parametrize("algo", ["md5", "sha1", "sha256"])
def test_hashed_lowercase_email_hex_and_base64(algo):
    needles = build_needles([Marker("email", EMAIL, kind="email")])
    digest = hashlib.new(algo, EMAIL.lower().encode()).digest()

    hex_hits = needles.scan(b'{"em":"' + digest.hex().upper().encode() + b'"}')
    b64_hits = needles.scan(base64.b64encode(digest))

    assert _transforms(hex_hits, "email") == {f"{algo}(lower(value))"}
    assert _transforms(b64_hits, "email") == {f"base64({algo}(lower(value)))"}


def test_phone_digits_and_00_forms():
    needles = build_needles([Marker("phone", PHONE, kind="phone")])
    assert _transforms(needles.scan(b"msisdn=4930555012345&"), "phone") == {
        "digits(value)"
    }
    assert _transforms(needles.scan(b"tel:004930555012345"), "phone") == {
        "intl_00(value)"
    }
    # The digits form lies inside the E.164 match: reported once, as the value.
    assert _transforms(needles.scan(PHONE.encode()), "phone") == {"value"}


def test_hash_labels_keep_the_plainest_case_for_values_without_letters():
    """A digits-only value equals its lower and upper case: its hashes are
    labelled with the plain form, never ``upper(...)`` or ``lower(...)``.
    """
    digits = "4930555012345"
    needles = build_needles([Marker("phone", digits, kind="phone")])
    labels = {n.transform for n in needles.needles}
    digest = hashlib.sha256(digits.encode()).hexdigest()

    assert "sha256(value)" in labels
    assert not [t for t in labels if "upper(" in t or "lower(" in t]
    assert _transforms(needles.scan(digest.encode()), "phone") == {"sha256(value)"}

    mixed = build_needles([Marker("email", EMAIL, kind="email")])
    mixed_labels = {n.transform for n in mixed.needles}
    assert {"sha256(value)", "sha256(lower(value))", "sha256(upper(value))"} <= (
        mixed_labels
    )


def test_extra_forms_from_the_caller():
    needles = build_needles(
        [Marker("phone", PHONE, kind="phone", forms=("030 555012345",))]
    )
    assert needles.scan(b"Tel. 030 555012345")


def test_mac_separator_variants():
    needles = build_needles([Marker("bssid", "02:ca:fe:7e:57:01", kind="mac")])
    assert needles.scan(b"02-CA-FE-7E-57-01")
    assert needles.scan(b"bssid=02cafe7e5701")


def test_coordinates_rounded_truncated_and_pair_boost():
    needles = build_needles(
        [
            Marker("lat", "50.734170", kind="latitude", group="gps"),
            Marker("lon", "7.098230", kind="longitude", group="gps"),
        ]
    )

    lone = needles.scan(b'{"lat":50.7342}')
    pair = needles.scan(b'{"lat":50.7342,"lng":7.0982}')

    assert [(h.transform, h.confidence) for h in lone] == [
        ("round(value, 4)", "medium")
    ]
    assert {h.marker_id: h.confidence for h in pair} == {"lat": "high", "lon": "high"}


def test_trailing_zero_rounding_is_named_by_its_real_decimals():
    # round(52.514499, 5) = 52.51450: sent as "52.5145", that is 4 places.
    needles = build_needles([Marker("lat", "52.514499", kind="latitude")])
    hits = needles.scan(b'{"lat": 52.5145}')
    assert [(h.transform, h.confidence) for h in hits] == [
        ("round(value, 4)", "medium")
    ]


def test_weaker_form_inside_stronger_one_is_reported_once():
    needles = build_needles([Marker("lat", "50.734170", kind="latitude")])
    hits = needles.scan(b"lat=50.73417000000001")
    assert len(hits) == 1
    assert hits[0].confidence == "high"


def test_coordinate_e7_integer():
    needles = build_needles([Marker("lat", "50.734170", kind="latitude")])
    assert _transforms(needles.scan(b'"latE7":507341700'), "lat") == {"e7(value)"}


def test_utf16_text_in_binary_file():
    needles = build_needles([Marker("name", "Kanari 7f3a9c2e", kind="text")])
    blob = b"\x00\x01SQLite" + "Kanari 7f3a9c2e".encode("utf-16-le") + b"\xff"
    assert _transforms(needles.scan(blob), "name") == {"utf16(value)"}


def test_non_ascii_value():
    needles = build_needles([Marker("name", "Jürgen Kanari 7f3a", kind="text")])
    assert needles.scan("Name: Jürgen Kanari 7f3a".encode())


def test_short_values_produce_no_plain_needle():
    needles = build_needles([Marker("pin", "1234", kind="text")])
    assert all(len(n.pattern) >= MIN_NEEDLE_LEN for n in needles.needles)
    assert not needles.scan(b"year 1234 and 12345")


def test_empty_value_and_unknown_kind():
    assert len(build_needles([Marker("x", "  ")])) == 0
    with pytest.raises(ValueError):
        Marker("x", "y", kind="nope")


def test_no_false_positive_on_unrelated_traffic():
    needles = build_needles(
        [
            Marker("ad_id", AD_ID, kind="uuid"),
            Marker("email", EMAIL, kind="email"),
            Marker("phone", PHONE, kind="phone"),
        ]
    )
    other = json.dumps(
        {"id": "3f2b9a10-1111-4000-8000-000000000000", "mail": "a@example.org"}
    )
    assert needles.scan(other.encode()) == []


def test_snippet_marks_the_match_and_hides_binary():
    from sandroid.core.privacy_markers import NONPRINT

    needles = build_needles([Marker("ad_id", AD_ID, kind="uuid")])
    data = b"\x00\x01gaid=" + AD_ID.encode() + b"&x=1"
    before, match, after = snippet(data, needles.scan(data)[0], width=8)
    # One stand-in per byte that is not text (the lenses draw a dim dot).
    assert (before, match, after) == (NONPRINT * 2 + "gaid=", AD_ID, "&x=1")


def test_snippet_keeps_the_shape_of_binary_bodies():
    """A protobuf body showed replacement characters and spaces: every byte
    that is not text is one stand-in (a broken UTF-8 sequence too), tabs
    and line breaks a space, real text (also UTF-8) stays.
    """
    from sandroid.core.privacy_markers import NONPRINT

    needles = build_needles([Marker("ad_id", AD_ID, kind="uuid")])
    data = b"\x0a\x8c\xff\xe2\x82 T\xc3\xa9l\t" + AD_ID.encode() + b"\r\n\x08("
    before, match, after = snippet(data, needles.scan(data)[0], width=16)
    assert before == " " + NONPRINT * 4 + " T\u00e9l "
    assert match == AD_ID
    assert after == "  " + NONPRINT + "("


def test_scan_is_fast_enough_for_flow_bodies():
    markers = [Marker(f"id{i}", f"c0ffee00{i:08x}", kind="hex_id") for i in range(20)]
    markers += [Marker("email", EMAIL, kind="email"), Marker("ad", AD_ID, "uuid")]
    needles = build_needles(markers)
    body = (b'{"k":"' + b"x" * 60 + b'"},') * 1000  # ~64 KiB

    start = time.perf_counter()
    needles.scan(body)
    assert time.perf_counter() - start < 0.5


def test_uuid_as_raw_16_bytes_and_base64_of_them():
    import uuid

    needles = build_needles([Marker("ad_id", AD_ID, kind="uuid")])
    raw = uuid.UUID(AD_ID).bytes
    assert _transforms(needles.scan(b"\x0a\x10" + raw + b"\x18"), "ad_id") == {
        "bytes(value)"
    }
    assert _transforms(needles.scan(base64.b64encode(b"\x0a\x10" + raw)), "ad_id") == {
        "base64(bytes(value))"
    }


def test_coordinate_as_protobuf_double():
    import struct

    needles = build_needles([Marker("lat", "50.734170", kind="latitude")])
    proto = b"\x09" + struct.pack("<d", 50.73417)  # field 1, wire type 1 (64-bit)
    assert _transforms(needles.scan(proto), "lat") == {"double_le(value)"}


def test_max_needle_len_for_chunk_overlap():
    needles = build_needles([Marker("email", EMAIL, kind="email")])
    assert needles.max_needle_len == max(len(n.pattern) for n in needles.needles)
    assert build_needles([]).max_needle_len == 0


def _gps():
    return build_needles(
        [
            Marker("lat", "52.520008", kind="latitude", group="gps"),
            Marker("lon", "13.404954", kind="longitude", group="gps"),
        ]
    )


def test_pair_boost_needs_the_two_close_together():
    needles = _gps()
    near = needles.scan(b"lat=52.520&lon=13.405")
    assert {h.marker_id: h.confidence for h in near} == {"lat": "high", "lon": "high"}
    # A price and a weight a kilobyte apart are no GPS fix.
    far = needles.scan(b"price=52.520&" + b"x" * 1024 + b"&weight=13.405")
    assert {h.marker_id for h in far} == {"lat", "lon"}
    assert "high" not in {h.confidence for h in far}


def test_pair_boost_only_raises_the_hits_near_a_partner():
    needles = _gps()
    data = b"a=52.520 " + b"x" * 400 + b" lat=52.520,lon=13.405"
    lats = sorted(
        (h.offset, h.confidence) for h in needles.scan(data) if h.marker_id == "lat"
    )
    assert [c for _o, c in lats] == ["low", "high"]


def test_no_float_needles_and_no_short_needles():
    needles = _gps()
    transforms = {n.transform for n in needles.needles}
    assert not any(t.startswith("float_") for t in transforms)
    assert {"double_le(value)", "double_be(value)"} <= transforms
    assert all(len(n.pattern) >= MIN_NEEDLE_LEN for n in needles.needles)


def test_base64_never_raises_confidence():
    needles = _gps()
    base64_low = [
        n
        for n in needles.needles
        if n.transform.startswith("base64") and "3)" in n.transform
    ]
    assert base64_low
    # 3 decimals is "low"; a short base64 fragment of it stays low.
    assert {n.confidence for n in base64_low} == {"low"}


# ------------------------------------------------- automaton vs. find loop


def _marker(mid="m", **kw):
    return Marker(mid, "v", **kw)


def test_automaton_matches_overlapping_contained_and_nul_needles():
    a, b = _marker("a"), _marker("b", group="g")
    c = _marker("c", group="g")
    needles = NeedleSet(
        [
            Needle(b"abab", True, a, "t1", "high"),
            Needle(b"ababab", True, a, "t2", "medium"),  # contains t1, overlaps
            Needle(b"bab", True, a, "t3", "low"),  # inside both
            Needle(b"ABAB", False, a, "t4", "high"),  # exact twin of t1
            Needle(b"abab", False, a, "t5", "low"),  # exact, same as folded t1
            Needle(b"abab", True, b, "t6", "medium"),  # same pattern, other marker
            Needle(b"\0\0ab\0", False, c, "t7", "high"),
            Needle(b"\0ab", False, c, "t8", "low"),  # NUL prefix of nothing
            Needle(b"zzzzzz", True, b, "t9", "low"),  # never present
            # Exact ties: the earlier needle's hit wins and comes first.
            Needle(b"q1w2e3", True, c, "f", "high"),
            Needle(b"q1w2e3", False, c, "e", "high"),
            Needle(b"q1w2e3", True, b, "other", "high"),
        ]
    )
    data = b"xABABABab\0\0ab\0ababa" + b"\0" * 3 + b"abAB:q1w2e3"

    hits = needles.scan(data)  # the autouse fixture compares with the loop

    assert {h.transform for h in hits} >= {"t2", "t6", "t7"}
    # "f" beats its exact twin "e"; marker b's hits come first (t6 precedes
    # every needle of marker c), so "other" sorts before "f".
    tied = [h.transform for h in hits if h.offset == len(data) - 6]
    assert tied == ["other", "f"]


def test_equal_hits_of_two_markers_keep_the_needle_order():
    x, y = _marker("x"), _marker("y")
    needles = NeedleSet(
        [
            Needle(b"zxcvbn", True, y, "late", "high"),  # found after "qwerty"
            Needle(b"qwerty", True, x, "x", "high"),
            Needle(b"qwerty", True, y, "y", "high"),
        ]
    )

    hits = needles.scan(b"qwerty zxcvbn")

    # y's first needle comes first, so y's hit at offset 0 sorts first.
    assert [h.marker_id for h in hits] == ["y", "x", "y"]


def test_automaton_caps_each_needle_at_the_first_occurrences():
    m = _marker("m")
    needles = NeedleSet(
        [
            Needle(b"aaaaaa", True, m, "run", "low"),
            Needle(b"aaaaaaaa", False, _marker("n"), "longer", "high"),
            Needle(b"bAbAbA", False, m, "alt", "high"),
        ]
    )
    data = b"A" * 300 + b"bAbA" * 200 + b"a" * 70

    hits = needles.scan(data)

    longer = [h.offset for h in hits if h.transform == "longer"]
    assert longer == list(range(1100, 1100 + MAX_HITS_PER_NEEDLE))  # exact case
    alt = [h.offset for h in hits if h.transform == "alt"]
    assert len(alt) == MAX_HITS_PER_NEEDLE
    assert alt == list(range(300, 300 + 2 * MAX_HITS_PER_NEEDLE, 2))
    run = [h.offset for h in hits if h.transform == "run"]
    assert run == list(range(MAX_HITS_PER_NEEDLE))


def _random_markers(rng):
    hexd = "0123456789abcdef"
    markers = []
    for i in range(rng.randint(1, 12)):
        kind = rng.choice(privacy_markers.KINDS)
        if kind == "uuid":
            value = "-".join(
                "".join(rng.choice(hexd) for _ in range(n)) for n in (8, 4, 4, 4, 12)
            )
        elif kind == "phone":
            value = "+49" + "".join(rng.choice("0123456789") for _ in range(10))
        elif kind == "mac":
            value = ":".join(rng.choice(hexd) + rng.choice(hexd) for _ in range(6))
        elif kind in ("latitude", "longitude"):
            value = f"{rng.uniform(-80, 80):.6f}"
        elif kind == "email":
            value = f"Can.{rng.getrandbits(32):08x}@ex.org"
        else:
            # Short, repetitive values: many overlapping and nested needles.
            alphabet = rng.choice(["ab", "aB0", "xyz", "0123456789", "Aé1"])
            value = "".join(rng.choice(alphabet) for _ in range(rng.randint(4, 12)))
        group = rng.choice(["", "", "gps", "g2"])
        markers.append(Marker(f"m{i}", value, kind=kind, group=group))
        if rng.random() < 0.2:  # the same value under another id (filler)
            markers.append(Marker(f"d{i}", value, kind=kind, group=group))
    return markers


@pytest.mark.parametrize("seed", range(40))
def test_automaton_equals_find_loop_on_random_markers_and_haystacks(seed):
    rng = random.Random(seed)  # noqa: S311 - reproducible test data
    needles = build_needles(_random_markers(rng))
    patterns = [n.pattern for n in needles.needles] or [b"none"]
    noise = bytes(range(256)) + b"abAB0123456789xyz" * 8
    for _ in range(5):
        parts = []
        for _ in range(rng.randint(0, 120)):
            pick = rng.random()
            if pick < 0.5:
                pattern = rng.choice(patterns)
                if rng.random() < 0.5:
                    pattern = pattern.upper()
                if rng.random() < 0.3:  # truncated: a prefix, not a match
                    pattern = pattern[: rng.randint(1, len(pattern))]
                parts.append(pattern * rng.choice([1, 1, 1, 2, 60]))
            else:
                parts.append(
                    bytes(rng.choice(noise) for _ in range(rng.randint(0, 40)))
                )
        needles.scan(b"".join(parts))  # compared by the autouse fixture


def test_automata_are_built_once_and_shared_by_threads():
    needles = build_needles(
        [Marker("email", EMAIL, kind="email"), Marker("ad", AD_ID, kind="uuid")]
    )
    body = (b"x=" + EMAIL.lower().encode() + b"&g=" + AD_ID.encode() + b";") * 50
    expected = _reference_scan(needles, body)
    results, built = [], set()
    barrier = threading.Barrier(8)

    def worker():
        barrier.wait()
        hits = needles.scan(body)
        built.add(id(needles._compiled()))
        results.append(hits)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(built) == 1
    assert len(results) == 8
    assert all(r == expected for r in results)


def test_empty_pattern_is_rejected():
    with pytest.raises(ValueError, match="empty"):
        NeedleSet([Needle(b"", True, _marker(), "t", "low")])


def test_failed_automaton_build_is_cached_and_falls_back(monkeypatch, caplog):
    calls = []

    def broken(*args, **kwargs):
        calls.append(args)
        raise MemoryError("no room for the automaton")

    monkeypatch.setattr(privacy_markers.ahocorasick_rs, "BytesAhoCorasick", broken)
    needles = build_needles([Marker("email", EMAIL, kind="email")])
    body = b"u=" + EMAIL.lower().encode()

    with caplog.at_level("WARNING", logger=privacy_markers.__name__):
        hits = [needles.scan(body) for _ in range(3)]  # fixture: == the loop

    assert len(calls) == 1  # the first pass failed; never retried
    assert _transforms(hits[0], "email") == {"value"}
    assert len([r for r in caplog.records if "automaton" in r.message]) == 1


def test_dense_runs_are_found_with_find_not_the_automaton(monkeypatch):
    real = privacy_markers.ahocorasick_rs.BytesAhoCorasick
    reported = []

    class Counting:
        def __init__(self, patterns, **kwargs):
            self._ac = real(patterns, **kwargs)

        def find_matches_as_indexes(self, haystack, overlapping=False):
            out = self._ac.find_matches_as_indexes(haystack, overlapping=overlapping)
            reported.append(len(out))
            return out

    monkeypatch.setattr(privacy_markers.ahocorasick_rs, "BytesAhoCorasick", Counting)
    m = _marker("m")
    needles = NeedleSet(
        [
            Needle(b"0000", True, m, "four", "low"),  # short
            Needle(b"000000", True, m, "six", "low"),
            Needle(b"00000000", True, _marker("n"), "eight", "low"),
            Needle(b"\0" * 8, False, _marker("d"), "double", "high"),
            Needle(b"\0\0\0\0\0\x01", False, m, "tail", "high"),  # not periodic
            Needle(b"abcabd", True, m, "plain", "high"),
        ]
    )
    data = b"\0" * (256 * 1024) + b"\x01" + b"0" * (256 * 1024) + b"abcabd"

    hits = needles.scan(data)  # the fixture compares with the find loop

    assert sum(reported) == 2  # only "tail" and "plain" go through it
    assert sum(h.transform == "double" for h in hits) == MAX_HITS_PER_NEEDLE
    assert sum(h.transform == "eight" for h in hits) == MAX_HITS_PER_NEEDLE


@pytest.mark.parametrize(
    ("pattern", "by_find"),
    [
        (b"000000", True),
        (b"ababab", True),
        (b"abcabcab", True),  # period 3 <= 8 / 2
        (b"abcdab", False),  # period 4 > 6 / 2
        (b"abcabd", False),
        (b"aaaaab", False),
        (b"\0\0\0\0\0\x01", False),
        (b"abcab", True),  # shorter than MIN_NEEDLE_LEN
    ],
)
def test_which_patterns_bypass_the_automaton(pattern, by_find):
    assert privacy_markers._needs_find(pattern) is by_find


def test_a_dropped_set_frees_its_automata():
    needles = build_needles([Marker("email", EMAIL, kind="email")])
    needles.scan(b"x")
    automata = weakref.ref(needles._compiled())

    del needles
    gc.collect()

    assert automata() is None


def test_world_fields_default_empty_and_change_no_needle_or_digest():
    from sandroid.services import privacy_scan as ps

    plain = Marker("email", EMAIL, kind="email", label="E-mail", tag="Email")
    assert (plain.origin, plain.population, plain.dataset) == ("canary", "", "")
    assert (plain.record, plain.field, plain.refs) == ("", "", ())
    world = Marker(
        "world.contacts.3.email",
        EMAIL,
        "email",
        "E-mail",
        tag="Email",
        origin="world",
        population="world.contacts",
        dataset="contacts",
        record="world.contacts.3",
        field="email",
        refs=("world.contacts.3", "world.sms.7"),
    )
    assert ps._marker_digest(world) == ps._marker_digest(plain)
    assert [(n.pattern, n.transform) for n in _needles(plain)] == [
        (n.pattern, n.transform) for n in _needles(world)
    ]
    with pytest.raises(TypeError):
        Marker("x", "value", "text", "x", (), "", "", "world")  # keyword only


def _needles(marker: Marker) -> list[Needle]:
    return list(build_needles([marker]).needles)


# ------------------------------------------------------- coarse positions


def _weather_gps():
    # The E2E profile position; com.weather.Weather sent "52.51,13.41".
    return build_needles(
        [
            Marker("gps.latitude", "52.520385", kind="latitude", group="gps"),
            Marker("gps.longitude", "13.389285", kind="longitude", group="gps"),
        ]
    )


@pytest.mark.parametrize(
    "body",
    [
        b"GET /v3/wx/point?geocode=52.51,13.41&format=json",
        b"geocode=52.51%2C13.41&units=m",
        b"lat=52.51&lng=13.41",
        b'{"lat":52.51,"lon":13.41}',
        b'{"coordinates":[13.41,52.51]}',  # GeoJSON: longitude first
        b"pos=52.51;13.41",
        b"52.51 N 13.41 E",
        b'{"userLatitude":52.51,"userLongitude":13.41}',
    ],
)
def test_coarse_pair_is_matched_in_common_shapes(body):
    hits = _weather_gps().scan(body)
    assert {(h.marker_id, h.transform, h.confidence) for h in hits} == {
        ("gps.latitude", "coarse(value, 2)", "low"),
        ("gps.longitude", "coarse(value, 2)", "low"),
    }
    lat = next(h for h in hits if h.marker_id == "gps.latitude")
    assert body[lat.offset : lat.end] == b"52.51"


def test_coarse_fudged_double_is_medium_and_snippet_offsets_hold():
    body = b'{"latitude":52.5107890123,"longitude":13.4112654}'
    hits = _weather_gps().scan(body)
    assert {h.confidence for h in hits} == {"medium"}
    assert {h.transform for h in hits} == {"coarse(value, 10)", "coarse(value, 7)"}
    for h in hits:
        assert body[h.offset : h.end] in (b"52.5107890123", b"13.4112654")


@pytest.mark.parametrize(
    "body",
    [
        b"price=52.51",  # a lone number is no position
        b"temp=13.41 humidity=52.51",  # words that name no coordinate
        b"price=52.51, total 13.41",
        b"a=52.51&" + b"x" * 40 + b"&b=13.41",  # too far apart
        b"52.51,1,13.41",  # another number in between
        b"52.5,13.4",  # 1 decimal: ~10 km, too coarse
        b"52.60,13.41",  # 9 km north: outside the window
        b"52.51,13.60",  # 14 km east
        b"13.41,13.41",
    ],
)
def test_coarse_pair_rejects_lone_far_and_unrelated_numbers(body):
    assert _weather_gps().scan(body) == []


def test_coarse_is_not_reported_where_an_exact_spelling_is():
    hits = _weather_gps().scan(b"lat=52.5204&lon=13.41")
    by_marker = {h.marker_id: h.transform for h in hits}
    assert by_marker == {
        "gps.latitude": "round(value, 4)",
        "gps.longitude": "coarse(value, 2)",
    }


def test_coarse_needs_a_group_and_reports_the_nearest_one():
    alone = build_needles(
        [
            Marker("lat", "52.520385", kind="latitude"),
            Marker("lon", "13.389285", kind="longitude"),
        ]
    )
    assert alone.scan(b"52.51,13.41") == []
    two = build_needles(
        [
            Marker("a.lat", "52.520385", kind="latitude", group="a"),
            Marker("a.lon", "13.389285", kind="longitude", group="a"),
            Marker("b.lat", "52.512000", kind="latitude", group="b"),
            Marker("b.lon", "13.408000", kind="longitude", group="b"),
        ]
    )
    assert {h.marker_id for h in two.scan(b"52.51,13.41")} == {"b.lat", "b.lon"}


def test_coarse_pair_widens_the_chunk_overlap():
    assert _weather_gps().max_needle_len >= privacy_markers._COARSE_PAIR_SPAN


def test_coarse_transform_in_words():
    from sandroid.core.report_engine import encoding_class, transform_words
    from sandroid.services.privacy_scan import is_approx
    from sandroid.tui.widgets.identity_lens import describe_transform

    assert transform_words("coarse(value, 2)") == "a coarse position, 2 decimals"
    assert encoding_class("coarse(value, 2)") == "rounded"
    assert describe_transform("coarse(value, 2)") == (
        "a coarse position near the value, 2 decimals"
    )
    assert is_approx(Marker("lat", "52.52", kind="latitude"), "coarse(value, 2)")
