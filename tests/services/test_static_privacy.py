"""Static privacy layer: summary, states, the may/does join, wording.

The two fixtures under ``tests/fixtures/insight/`` are verbatim copies of
the shared contract fixtures (``privacy_section.json`` is Insight's section,
``privacy_summary.json`` the summary Sandroid keeps in ``meta.json``).
No device, no Dexray Insight with the privacy layer needed.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from sandroid.services import app_info_service as ais
from sandroid.services import static_privacy as sp
from sandroid.services.app_info_service import StaticOverview

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "insight"
# privacy_fakes lives next to the lens tests (tests/tui), not in a package.
_TUI_TESTS = str(Path(__file__).resolve().parent.parent / "tui")
if _TUI_TESTS not in sys.path:
    sys.path.append(_TUI_TESTS)
PKG = "com.example.scooter"
H1 = "1" * 64


def _section() -> dict:
    data = json.loads((FIXTURES / "privacy_section.json").read_text())
    return data["privacy_analysis"]


def _summary() -> dict:
    data = json.loads((FIXTURES / "privacy_summary.json").read_text())
    return data["privacy_analysis"]


# ---------------------------------------------------------------------------
# the vocabulary rule (design §4.5), shared by the other test files' copies
# ---------------------------------------------------------------------------

_BANNED = re.compile(
    r"\b(collects|collected|shares|shared|sends|sent|reads|are read|passes)\b",
    re.IGNORECASE,
)
_ALLOWED_BEFORE = ("can", "may", "code that", "documents", "documentation", "declared")


def claims(text: str) -> list[str]:
    """Matches of a banned word not preceded (within 3 words) by an allowed
    hedge. Empty = the text passes the vocabulary rule.
    """
    out = []
    for match in _BANNED.finditer(text or ""):
        window = " ".join(text[: match.start()].lower().split()[-3:])
        if any(re.search(rf"\b{re.escape(w)}\b", window) for w in _ALLOWED_BEFORE):
            continue
        out.append(f"{match.group(0)!r} in {text!r}")
    return out


def test_the_vocabulary_check_itself() -> None:
    assert claims("The app collects contacts.")
    assert claims("Data is sent to Adjust.")
    assert not claims("Adjust contains code that reads ANDROID_ID.")
    assert not claims("The SDK documents that it collects crash logs.")
    assert not claims("The app may collect the advertising ID.")
    assert not claims("likely_collected")  # an enum value, not a word


def test_fixture_and_fixed_texts_pass_the_vocabulary_rule() -> None:
    section = _section()
    texts = [section["disclaimer"], *section["coverage"]["notes"]]
    for row in section["data_safety"]["rows"]:
        texts += [row["label"], row["category_label"]]
        if row["sharing_hint"]:
            texts.append(row["sharing_hint"]["reason"])
        texts += [e.get("note", "") for e in row["evidence"]]
    for finding in section["findings"]:
        texts += [finding["title"], finding["summary"]]
    for site in section["call_sites"]:
        texts.append(site["api_label"])
    texts += [
        sp.DISCLAIMER,
        sp.NOT_FOUND_WORDS,
        sp.NO_INSIGHT_WORDS,
        sp.NOT_ANALYSED_WORDS,
        *sp.STATUS_WORDS.values(),
        *sp.SHARING_REASONS.values(),
        *sp.REACHABILITY_WORDS.values(),
        *sp.COLLECTS_STATUS_WORDS.values(),
        *sp.CONSENT_WORDS.values(),
        *sp.EVIDENCE_WORDS.values(),
    ]
    summary = _summary()
    for row in summary["rows"]:
        texts.append(sp.via_text(summary, row)[0])
    texts += [sp.call_site_line(c) for c in summary["call_sites"]]
    texts.append(sp.consent_text(summary))
    problems = [p for t in texts for p in claims(t)]
    assert not problems, problems


# ---------------------------------------------------------------------------
# privacy_summary (design §1.6)
# ---------------------------------------------------------------------------


def test_summary_of_the_fixture_is_the_contract_summary() -> None:
    expected = _summary()
    assert sp.privacy_summary(_section()) == expected
    # The whole Insight result works too (the key is looked up).
    assert sp.privacy_summary({"privacy_analysis": _section(), "x": 1}) == expected


def test_absent_key_and_malformed_sections_are_none() -> None:
    assert sp.privacy_summary({"apk_overview": {}}) is None
    assert sp.privacy_summary({}) is None
    assert sp.privacy_summary(None) is None
    assert sp.privacy_summary({"privacy_analysis": None}) is None
    assert sp.privacy_summary({"privacy_analysis": "oops"}) is None
    broken = _section()
    broken["call_sites"] = "not a list"
    assert sp.privacy_summary(broken) is None
    broken = _section()
    del broken["consent"]
    assert sp.privacy_summary(broken) is None
    broken = _section()
    broken["data_safety"] = []
    assert sp.privacy_summary(broken) is None


def test_failure_and_other_schema_versions_give_a_stub() -> None:
    failed = {
        "schema_version": 1,
        "status": "failure",
        "errors": [f"e{i}" for i in range(15)],
    }
    assert sp.privacy_summary({"privacy_analysis": failed}) == {
        "summary_version": 1,
        "schema_version": 1,
        "status": "failure",
        "errors": [f"e{i}" for i in range(10)],
    }
    newer = {**_section(), "schema_version": 2}
    stub = sp.privacy_summary(newer)
    assert stub == {
        "summary_version": 1,
        "schema_version": 2,
        "status": "success",
        "errors": [],
    }


def test_extra_fields_are_ignored() -> None:
    section = _section()
    section["future_top_level"] = {"x": 1}
    section["data_safety"]["rows"][0]["future"] = "y"
    section["data_safety"]["rows"][0]["sharing_hint"]["future"] = "z"
    section["sdks"][0]["future"] = 1
    section["sdks"][0]["collects"][0]["future"] = 2
    section["call_sites"][0]["future"] = 3
    section["compliance_refs"]["GDPR-13"]["future"] = 4
    section["consent"]["future"] = 5
    assert sp.privacy_summary(section) == _summary()


def test_unknown_enum_values_are_shown_as_other() -> None:
    summary = _summary()
    row = {**summary["rows"][0], "status": "newer_status"}
    assert sp.word_of(sp.STATUS_WORDS, row["status"]) == "other"
    site = {**summary["call_sites"][0], "reachability": "warp"}
    assert " · other · " in sp.call_site_line(site)
    summary["consent"]["verdict"] = "something_new"
    assert sp.consent_text(summary) == "other"
    rows = sp.report_rows({**summary, "rows": [row]}, {})
    assert rows[0]["static"] == "other"


def _worst_case() -> dict:
    """Port of ``make_fixtures.worst_case()``: over every cap."""
    s = _section()
    base_site = s["call_sites"][5]
    sites = []
    for i in range(600):
        c = copy.deepcopy(base_site)
        c["id"] = f"cs-{i + 1:04d}"
        c["caller"]["class"] = (
            f"Lcom/example/scooter/feature{i:03d}/"
            "VeryLongClassNameForWorstCaseSizing$Inner;"
        )
        c["caller"]["method"] = "aMethodWithAFairlyLongDescriptiveName"
        sites.append(c)
    s["call_sites"] = sites
    proto = s["data_safety"]["rows"][-1]
    rows = []
    for r in range(50):
        x = copy.deepcopy(proto)
        x["data_type"] = f"category{r}.type{r}"
        ev = []
        for e in range(16):
            item = copy.deepcopy(proto["evidence"][2])
            item["call_site_ids"] = [
                f"cs-{(r * 13 + e * 7 + k) % 600 + 1:04d}" for k in range(3)
            ]
            ev.append(item)
        x["evidence"] = ev
        rows.append(x)
    s["data_safety"]["rows"] = rows
    s["sdks"] = [copy.deepcopy(s["sdks"][0]) | {"id": f"sdk{i}"} for i in range(60)]
    s["findings"] = [copy.deepcopy(s["findings"][1]) for _ in range(30)]
    s["manifest_flags"] = [copy.deepcopy(s["manifest_flags"][0]) for _ in range(60)]
    return s


def _meta_bytes(summary: dict) -> int:
    doc = {"insight": {"summary": {"privacy_analysis": summary}}}
    return len(json.dumps(doc, indent=2, ensure_ascii=False).encode())


def test_worst_case_stays_under_the_size_limit_and_says_truncated() -> None:
    summary = sp.privacy_summary(_worst_case())
    assert summary["truncated"] is True
    assert _meta_bytes(summary) <= sp.SIZE_LIMIT
    assert len(summary["rows"]) == sp.CAPS["rows"]
    assert len(summary["call_sites"]) == sp.CAPS["call_sites"]
    assert len(summary["sdks"]) == sp.CAPS["sdks"]
    assert len(summary["findings"]) == sp.CAPS["findings"]
    # Counts are over the uncapped lists.
    assert summary["counts"]["rows"] == 50
    assert summary["counts"]["call_sites"] == 600
    # A row never points at a site that was capped away.
    kept = {c["id"] for c in summary["call_sites"]}
    assert all(set(r["call_site_ids"]) <= kept for r in summary["rows"])
    assert not _summary()["truncated"]


def test_scrub_paths_leaves_the_summary_unchanged() -> None:
    summary = _summary()
    assert ais.scrub_paths(summary) == summary


# ---------------------------------------------------------------------------
# meta.json record
# ---------------------------------------------------------------------------


@pytest.fixture
def cache_root(monkeypatch, tmp_path):
    root = tmp_path / "apk_cache"
    monkeypatch.setattr(ais, "default_apk_cache_root", lambda: root)
    sp.reset_privacy_layer_cache()
    yield root
    sp.reset_privacy_layer_cache()


INSIGHT = {
    "apk_overview": {"general_info": {"package_name": PKG}},
    "tracker_analysis": {
        "detected_trackers": [{"name": "Adjust", "category": "attribution"}]
    },
}


def _without_layer(monkeypatch) -> None:
    """Act as if the installed Insight had no privacy layer (2.1.1 and
    older); the test venv has 2.2.0 or newer.
    """
    monkeypatch.setattr(sp, "_LAYER_CACHE", False)


def test_record_keeps_the_summary_and_the_layer_flag(cache_root, monkeypatch) -> None:
    key = ais.record_insight_result([H1], {**INSIGHT, "privacy_analysis": _section()})
    meta = ais.ApkCache().read_meta(key)
    assert meta["insight"]["summary"]["privacy_analysis"] == _summary()
    # The test venv has Insight 2.2.0 or newer: the layer is there.
    assert meta["insight"]["privacy_layer"] is True
    _without_layer(monkeypatch)
    key = ais.record_insight_result([H1], {**INSIGHT, "privacy_analysis": _section()})
    assert ais.ApkCache().read_meta(key)["insight"]["privacy_layer"] is False
    static = StaticOverview(package=PKG, meta=meta)
    static.set_insight(ais.load_insight_results(meta))
    assert sp.summary_of(static) == _summary()
    assert sp.privacy_state(static) == ("analysed", "")


def test_record_without_a_section_stores_none(cache_root) -> None:
    key = ais.record_insight_result([H1], INSIGHT)
    summary = ais.ApkCache().read_meta(key)["insight"]["summary"]
    assert "privacy_analysis" in summary
    assert summary["privacy_analysis"] is None


def test_a_crash_in_privacy_summary_keeps_the_tracker_summary(
    cache_root, monkeypatch
) -> None:
    def boom(_results):
        raise RuntimeError("bug in the summary")

    monkeypatch.setattr(sp, "privacy_summary", boom)
    key = ais.record_insight_result([H1], {**INSIGHT, "privacy_analysis": _section()})
    assert key == H1
    meta = ais.ApkCache().read_meta(key)
    summary = meta["insight"]["summary"]
    # The section was there: "could not be read", never "not analysed".
    assert summary["privacy_analysis"]["status"] == "unreadable"
    assert summary["tracker_analysis"]["detected_trackers"][0]["name"] == "Adjust"


def test_a_malformed_section_never_reads_switched_off(cache_root) -> None:
    broken = {**_section(), "call_sites": "not a list"}
    key = ais.record_insight_result([H1], {**INSIGHT, "privacy_analysis": broken})
    meta = ais.ApkCache().read_meta(key)
    meta["insight"]["privacy_layer"] = True  # an Insight with the layer
    static = StaticOverview(package=PKG, meta=meta)
    static.set_insight(ais.load_insight_results(meta))
    state, words = sp.privacy_state(static)
    assert state == "unreadable"
    assert words == sp.UNREADABLE_WORDS
    assert "switched off" not in words
    # A null section is still "not analysed" (the module did not run).
    assert sp.unreadable_stub({"privacy_analysis": None}) is None
    assert sp.unreadable_stub({}) is None


# ---------------------------------------------------------------------------
# states (design §4.4)
# ---------------------------------------------------------------------------


def _static(summary, *, privacy_layer=None) -> StaticOverview:
    insight = {"privacy_analysis": summary} if summary is not ... else None
    info = {"summary": insight}
    if privacy_layer is not None:
        info["privacy_layer"] = privacy_layer
    static = StaticOverview(package=PKG, meta={"insight": info})
    static.set_insight(insight)
    return static


def test_states_and_their_words(monkeypatch) -> None:
    sp.reset_privacy_layer_cache()
    try:
        assert sp.privacy_state(None)[0] == "no_insight"
        assert sp.privacy_state(_static(...)) == ("no_insight", sp.NO_INSIGHT_WORDS)
        _without_layer(monkeypatch)
        state, words = sp.privacy_state(_static(None))
        assert state == "not_analysed"
        assert words.endswith("(the installed one has none)")
        assert "0" not in words
        _state, words = sp.privacy_state(_static(None, privacy_layer=True))
        assert words.endswith("; it was switched off in that run")
        failed = {"schema_version": 1, "status": "failure", "errors": ["boom"]}
        assert sp.privacy_state(_static(failed)) == (
            "failed",
            "privacy analysis failed: boom; press a to retry",
        )
        newer = {"schema_version": 2, "status": "success", "errors": []}
        state, words = sp.privacy_state(_static(newer))
        assert state == "unsupported"
        assert "(format 2)" in words
        partial = {**_summary(), "status": "partial", "errors": ["sdk step"]}
        assert sp.privacy_state(_static(partial)) == ("analysed", "partial: sdk step")
        for odd in ("1", True, 0, None):
            garbled = {**_summary(), "schema_version": odd}
            assert sp.privacy_state(_static(garbled)) == (
                "unsupported",
                "privacy section in an unknown format",
            )
        newer_sandroid = {**_summary(), "summary_version": 2}
        _state, words = sp.privacy_state(_static(newer_sandroid))
        assert words.startswith("privacy summary from a newer Sandroid (summary 2)")
    finally:
        sp.reset_privacy_layer_cache()


def test_layer_detection_is_cached_and_reset(monkeypatch, tmp_path) -> None:
    sp.reset_privacy_layer_cache()
    try:
        # The installed Insight (2.2.0 or newer, the pinned minimum) has it.
        assert sp.insight_has_privacy_layer() is True
        sp.reset_privacy_layer_cache()
        pkg_dir = tmp_path / "dexray_insight"
        (pkg_dir / "modules").mkdir(parents=True)  # an Insight 2.1.1
        spec = SimpleNamespace(submodule_search_locations=[str(pkg_dir)])
        monkeypatch.setattr(sp.importlib.util, "find_spec", lambda _name: spec)
        assert sp.insight_has_privacy_layer() is False
        (pkg_dir / "modules" / "privacy_analysis").mkdir()
        assert sp.insight_has_privacy_layer() is False  # cached
        sp.reset_privacy_layer_cache()
        assert sp.insight_has_privacy_layer() is True
        state, words = sp.privacy_state(_static(None))
        assert words.endswith("; press a to analyse again")
    finally:
        sp.reset_privacy_layer_cache()


# ---------------------------------------------------------------------------
# the may/does join (design §4.6)
# ---------------------------------------------------------------------------


def _flow(marker_id, **kw):
    from privacy_fakes import flow_hit

    kw.setdefault("app", PKG)
    return flow_hit(f"f-{marker_id}", marker_id=marker_id, **kw)


def _file(marker_id, package=PKG):
    from privacy_fakes import file_hit

    hit = file_hit(f"/data/data/{PKG}/shared_prefs/x.xml", label=marker_id)
    return dataclasses.replace(hit, source={**hit.source, "package": package})


def test_kind_order_world_then_lists_then_profile_values() -> None:
    kinds = {"contacts": "gaid", "world": "gaid", "my_ad": "gaid"}
    assert sp.kind_of_marker("world.sms_body.0123abcd", kinds) == "world:sms_body"
    assert sp.kind_of_marker("contacts.0.phone", kinds) == "contacts"
    assert sp.kind_of_marker("calls.2.number", kinds) == "calls"
    assert sp.kind_of_marker("sms.1.body", kinds) == "sms"
    assert sp.kind_of_marker("my_ad", kinds) == "gaid"
    assert sp.kind_of_marker("android_id@com.x", {}) == "android_id"
    assert sp.kind_of_marker("gps.latitude", {}) == "gps"
    assert sp.types_of_kind("gps") == ("location.precise_location",)
    assert sp.types_of_kind("gps", approx=True) == ("location.approx_location",)
    assert sp.types_of_kind("world:geo") == (
        "photo_video.photos",
        "location.precise_location",
    )
    assert sp.types_of_kind("build_model") == ()


def test_join_every_state() -> None:
    summary = _summary()
    hits = [
        _flow("gaid", recipient="Adjust", host="app.adjust.com"),  # sent, 3rd
        dataclasses.replace(_flow("gps.latitude", party="first"), approx=True),
        _flow("phone_number", direction="received"),  # never counts
        _flow("contacts.0.phone", app="org.other.app"),  # another app's
        _file("contacts.0.name"),  # stored, with source.package added
        _file("calls.0.number", package="org.other.app"),
    ]
    observable = sp.observable_types(["gaid", "gps.latitude", "contacts.0.name"])
    seen = sp.join(summary, hits, PKG, observable, True, {})
    ids = seen["identifiers.other"]
    assert ids.state == "sent"
    assert ids.recipients == (("Adjust", "third"),)
    assert ids.sdk_match == ("adjust",)  # recipient label == Adjust's label
    assert ids.marker_ids == ("gaid",)
    approx = seen["location.approx_location"]
    assert approx.state == "sent"
    assert sp.seen_words(approx) == ("sent, first party", "accent")
    assert sp.seen_words(ids) == ("sent to Adjust", "warn")
    assert seen["contacts.contacts"].state == "stored"
    assert sp.seen_words(seen["contacts.contacts"]) == ("stored on device", "accent")
    # precise location is seeded but nothing was seen
    assert seen["location.precise_location"].state == "not_seen"
    # no value of the type in the profile
    assert seen["app_performance.crash_logs"].state == "no_profile_value"
    # received / another app's hits are not "does"
    assert "personal.phone_number" not in seen
    # without the scan: profile off (stored and sent hits still win)
    off = sp.join(summary, hits, PKG, observable, False, {})
    assert off["location.precise_location"].state == "profile_off"
    assert off["identifiers.other"].state == "sent"
    assert sp.seen_words(off["location.precise_location"]) == ("profile off", "dim")


def test_sdk_match_by_name_when_no_label_matches() -> None:
    summary = _summary()
    hit = _flow("gaid", recipient="braze", host="sdk.iad-01.braze.com")
    seen = sp.join(summary, [hit], PKG, set(), True, {})
    assert seen["identifiers.other"].sdk_match == ("braze",)


def test_a_type_without_a_static_row_is_synthetic() -> None:
    summary = _summary()
    seen = sp.join(summary, [_flow("phone_number")], PKG, set(), True, {})
    assert seen["personal.phone_number"].state == "sent"
    assert sp.synthetic_types(summary, seen) == ["personal.phone_number"]
    rows = sp.report_rows(summary, seen)
    extra = rows[-1]
    assert extra["data_type"] == "personal.phone_number"
    assert extra["static"] == "not found"
    assert extra["label"] == "Phone number"
    assert extra["seen"] == "sent to Meta"


def test_from_package_matches_identity_lens_from_app() -> None:
    from sandroid.tui.widgets.identity_lens import from_app

    shared = _flow("gaid", app=f"org.a,{PKG}")
    cases = [
        (_flow("gaid"), PKG),
        (_flow("gaid"), "org.other"),
        (shared, PKG),
        (_file("email"), PKG),
        (_flow("gaid", app=""), PKG),
        (_flow("gaid"), None),
    ]
    for hit, package in cases:
        assert sp.from_package(hit, package) == from_app(hit, package)
    assert sp.from_package(shared, PKG) is True


def test_row_sdks_and_report_rows() -> None:
    summary = _summary()
    ids_row = next(r for r in summary["rows"] if r["data_type"] == "identifiers.other")
    assert sp.row_sdks(ids_row) == [
        "firebase_analytics",
        "firebase_crashlytics",
        "google_mobile_ads",
        "adjust",
        "braze",
    ]
    rows = sp.report_rows(summary, {}, max_sites=2)
    assert len(rows) == 12
    ids = next(r for r in rows if r["data_type"] == "identifiers.other")
    assert ids["static"] == "SDK documents it"
    assert ids["via"] == (
        "Adjust, Braze, unattributed · 4 call sites · AD_ID · documented by "
        "Google Analytics for Firebase, Firebase Crashlytics, Google Mobile Ads "
        "(AdMob)"
    )
    assert len(ids["call_sites"]) == 2
    assert ids["seen"] == "not checked"
    via, documented = sp.via_text(summary, summary["rows"][-2])  # diagnostics
    assert documented is True
    assert via.endswith("(SDK documents collection)")
    texts = [str(v) for r in rows for k, v in r.items() if k != "seen"]
    assert not [p for t in texts for p in claims(t)]


def test_runtime_snapshot_filters_package_and_profile(monkeypatch) -> None:
    from privacy_fakes import install

    from sandroid.core.privacy_markers import Marker
    from sandroid.services import identity, privacy_scan

    mine = _flow("my_ad")
    other_fp = dataclasses.replace(_flow("my_ad"), fp="fpOld")
    other_app = _flow("my_ad", app="org.other.app")
    install(monkeypatch, [mine, other_fp, other_app])

    class FakeIdentity:
        def active_markers(self, *, load=True):
            assert load is False
            return "fp1", [Marker("my_ad", "x" * 8, "uuid")]

        def active_profile(self):
            vs = SimpleNamespace(kind="gaid", enabled=True)
            return SimpleNamespace(values={"my_ad": vs})

    monkeypatch.setattr(identity, "get_identity_service", lambda: FakeIdentity())
    snap = sp.runtime_snapshot(PKG)
    assert snap.hits == [mine]
    assert snap.scan_active is True
    assert snap.vid_kinds == {"my_ad": "gaid"}
    assert snap.observable == frozenset({"identifiers.other"})
    assert privacy_scan.get_privacy_scan_service().is_active

    # Nothing available: an empty snapshot, never an exception.
    def broken():
        raise RuntimeError("no service")

    monkeypatch.setattr(privacy_scan, "get_privacy_scan_service", broken)
    monkeypatch.setattr(identity, "get_identity_service", broken)
    empty = sp.runtime_snapshot(PKG)
    assert (empty.hits, empty.scan_active, empty.observable) == ([], False, set())


def test_java_name() -> None:
    assert sp.java_name("Lcom/a/B;") == "com.a.B"
    assert sp.java_name("Lcom/a/B$C;->m") == "com.a.B$C.m"
    assert sp.java_name("plain") == "plain"


def test_service_imports_no_ui_and_no_insight() -> None:
    imports = [
        line.strip()
        for line in Path(sp.__file__).read_text().splitlines()
        if line.strip().startswith(("import ", "from "))
    ]
    assert imports
    assert not [i for i in imports if "sandroid.tui" in i or "sandroid.ai" in i]
    assert not [i for i in imports if "dexray_insight" in i]


def test_report_words_drop_the_key_hint() -> None:
    assert sp.report_words("privacy analysis failed: oom; press a to retry") == (
        "privacy analysis failed: oom"
    )
    assert sp.report_words(
        "privacy not analysed in the last static analysis; press a to analyse again"
    ) == ("privacy not analysed in the last static analysis")
    assert sp.report_words("partial: x") == "partial: x"


def _blown(mutate) -> dict:
    section = _section()
    mutate(section)
    summary = sp.privacy_summary(section)
    assert summary is not None
    return summary


@pytest.mark.parametrize(
    "mutate",
    [
        lambda s: s["coverage"].__setitem__(
            "secondary_code", [f"assets/x{i:05d}.dex" for i in range(20_000)]
        ),
        lambda s: s.__setitem__("errors", ["e" * 200_000] * 3),
        lambda s: s["consent"].__setitem__(
            "controls", [copy.deepcopy(s["consent"]["controls"][0])] * 5_000
        ),
        lambda s: s["sdks"][0].__setitem__(
            "collects", [copy.deepcopy(s["sdks"][0]["collects"][0])] * 500
        ),
        lambda s: s["compliance_refs"].update(
            {f"X-{i}": {"framework": "x", "display": "x" * 400} for i in range(3_000)}
        ),
        lambda s: s["findings"].__setitem__(
            0, {**s["findings"][0], "summary": "y" * 100_000}
        ),
    ],
    ids=["secondary_code", "errors", "controls", "collects", "refs", "string"],
)
def test_uncapped_inputs_stay_under_the_size_limit(mutate, request) -> None:
    summary = _blown(mutate)
    assert _meta_bytes(summary) <= sp.SIZE_LIMIT
    # Unreferenced compliance refs are dropped, not truncated.
    assert summary["truncated"] is ("refs" not in request.node.callspec.id)
    assert summary["status"] == "success"
    # Only references the kept rows and findings name are kept.
    named = {i for r in summary["rows"] for i in r["compliance"]} | {
        i for f in summary["findings"] for i in f["compliance"]
    }
    assert set(summary["compliance_refs"]) <= named


def test_the_final_guard_drops_parts_and_then_gives_a_stub() -> None:
    summary = sp.privacy_summary(_section())
    summary["call_sites"] = [{"x": "y" * 400}] * 2_000  # 800 KB
    fitted = sp._fit(copy.deepcopy(summary))
    assert fitted["call_sites"] == []
    assert fitted["truncated"] is True
    assert all(r["call_site_ids"] == [] for r in fitted["rows"])
    assert _meta_bytes(fitted) <= sp.SIZE_LIMIT
    summary["call_sites"] = []
    summary["rows"] = [{"origins": [], "evidence": [], "x": "z" * 400}] * 2_000
    stub = sp._fit(summary)
    assert stub["status"] == "failure"
    assert stub["errors"] == ["the privacy summary is over the size limit"]
    assert sp.privacy_state(_static(stub))[0] == "failed"
    huge = {"schema_version": 1, "status": "failure", "errors": ["e" * 2_000_000]}
    assert _meta_bytes(sp.privacy_summary(huge)) < 2_000


def test_twenty_thousand_call_sites_are_fast() -> None:
    import time

    section = _section()
    base = section["call_sites"][5]
    sites = []
    for i in range(20_000):
        c = copy.deepcopy(base)
        c["id"] = f"cs-{i + 1:05d}"
        sites.append(c)
    section["call_sites"] = sites
    ids = [c["id"] for c in sites]
    for row in section["data_safety"]["rows"]:
        row["evidence"] = [{**row["evidence"][0], "call_site_ids": ids}]
    start = time.perf_counter()
    summary = sp.privacy_summary(section)
    elapsed = time.perf_counter() - start
    assert summary["counts"]["call_sites"] == 20_000
    assert len(summary["call_sites"]) == sp.CAPS["row_call_site_ids"]
    assert elapsed < 1.0, f"{elapsed:.2f} s"


# ---------------------------------------------------------------------------
# Insight 2.2.0 contract additions (schema_version 1, additive)
# ---------------------------------------------------------------------------


def _v22(**kw) -> dict:
    from privacy_fakes import contract_v22

    return contract_v22(_section(), **kw)


def test_an_old_format_section_gives_no_new_keys() -> None:
    summary = sp.privacy_summary(_section())
    assert summary == _summary()  # the contract summary, unchanged
    assert "code_analysed" not in summary["coverage"]
    assert "reduced_by" not in summary["coverage"]
    assert all("coverage_caveat" not in r for r in summary["rows"])
    for site in summary["call_sites"]:
        assert not {"origin_rule", "origin_evidence", "bridge"} & set(site)
        assert sp.origin_reason(site) is None
        assert sp.bridge_line(site) is None
    assert all("detected_by" not in s for s in summary["sdks"])
    assert sp.detection_text(summary["sdks"][0]) is None
    assert sp.code_analysed(summary) is None
    assert sp.coverage_caveats(summary) == []
    assert sp.coverage_short(summary) is None
    for helper in (sp.code_analysed, sp.coverage_short, sp.reductions):
        assert helper(None) in (None, [])
    assert sp.coverage_caveats(None) == []


def test_the_summary_carries_the_additions() -> None:
    from privacy_fakes import OBF_CAVEAT, RN_CAVEAT

    summary = sp.privacy_summary(_v22())
    assert summary["truncated"] is False
    assert summary["coverage"]["code_analysed"] is True
    assert summary["coverage"]["reduced_by"] == ["heavy_obfuscation", "react_native"]
    assert summary["coverage"]["own_data_reads_skipped"] == 17
    rows = {r["data_type"]: r for r in summary["rows"]}
    assert rows["contacts.contacts"]["coverage_caveat"] == RN_CAVEAT
    assert rows["identifiers.other"]["coverage_caveat"].endswith(OBF_CAVEAT)
    sites = sp.sites_by_id(summary)
    assert sites["cs-0002"]["origin_rule"] == "source_file"
    assert sites["cs-0002"]["origin_evidence"] == ["source_file:Reflection.java"]
    assert sites["cs-0006"]["bridge"] == {
        "kind": "react_native",
        "entry": "com.example.scooter.ride.LocationRepo.current",
        "name_in_bundle": True,
    }
    assert sites["cs-0002"]["bridge"] is None
    assert sites["cs-0009"]["evidence_kind"] == "user_mediated_intent"
    assert "cs-0009" in rows["photo_video.photos"]["call_site_ids"]
    adjust = next(s for s in summary["sdks"] if s["id"] == "adjust")
    assert adjust["detected_by"][-1] == "source_file"
    assert adjust["source_files"] == ["Reflection.java"]
    assert summary["consent"]["verdict"] == "consent_controls_only"
    assert ais.scrub_paths(summary) == summary
    assert _meta_bytes(summary) <= sp.SIZE_LIMIT


def test_the_additions_in_words() -> None:
    summary = sp.privacy_summary(_v22())
    sites = sp.sites_by_id(summary)
    assert sp.origin_reason(sites["cs-0002"]) == (
        "named from the class's source-file name: source file Reflection.java"
    )
    assert sp.origin_reason(sites["cs-0007"]) == (
        "renamed class that refers to the app's own classes or resources: refers "
        "to com.example.scooter.invite.Invite; uses the app's resources "
        "com.example.scooter.R$string"
    )
    assert sp.origin_reason(sites["cs-0003"]) == (
        "renamed class named by the SDK's Firebase registrar: registrar "
        "com.braze.BrazeRegistrar"
    )
    assert sp.origin_reason(sites["cs-0004"]) == (
        "renamed code that no rule could attribute"
    )
    assert sp.reach_text(sites["cs-0006"]) == "callable from React Native (JavaScript)"
    assert "· callable from React Native (JavaScript) ·" in sp.call_site_line(
        sites["cs-0006"]
    )
    assert sp.bridge_line(sites["cs-0006"]) == (
        "com.example.scooter.ride.LocationRepo.current · callable from React "
        "Native (JavaScript) · the method name is in the app's JavaScript bundle"
    )
    assert sp.bridge_line(sites["cs-0009"]) == (
        "com.imagepicker.ImagePickerModule.launchCamera · callable from Flutter "
        "(Dart) · the method name was not found in the app's Dart code (libapp.so)"
    )
    adjust = next(s for s in summary["sdks"] if s["id"] == "adjust")
    assert sp.detection_text(adjust).endswith(
        "source-file names of renamed classes (Reflection.java)"
    )
    assert sp.consent_text(summary) == "consent controls in the code, no consent SDK"
    assert sp.coverage_short(summary) == (
        "coverage reduced: heavy obfuscation, React Native (JavaScript) code"
    )
    assert sp.coverage_caveats(summary) == [
        sp.REDUCTION_DETAIL["heavy_obfuscation"],
        "React Native (JavaScript) code was not analysed; evidence in it can be "
        "missing.",
        "17 calls that can only read the app's own data (its own accounts, "
        "intents to itself) were left out.",
    ]
    rows = {r["data_type"]: r for r in sp.report_rows(summary, {})}
    photos = rows["photo_video.photos"]
    assert photos["coverage_caveat"].startswith("Not analysed: React Native")
    (site,) = photos["call_sites"]
    assert site["evidence"] == sp.EVIDENCE_WORDS["user_mediated_intent"]
    assert site["reachability_words"] == "callable from Flutter (Dart)"
    assert site["origin_reason"].startswith("named by its package")
    assert site["bridge"].startswith("com.imagepicker.ImagePickerModule.launchCamera")
    evidence = summary["rows"][3]["evidence"]
    assert evidence[0]["kind"] == "user_mediated_intent"


def test_the_new_words_pass_the_vocabulary_rule() -> None:
    summary = sp.privacy_summary(_v22())
    texts = [
        *sp.ORIGIN_RULE_WORDS.values(),
        *sp.BRIDGE_WORDS.values(),
        *sp.DETECTION_WORDS.values(),
        *sp.REDUCTION_WORDS.values(),
        *sp.REDUCTION_DETAIL.values(),
        *sp.CONSENT_DETAIL.values(),
        sp.NO_CODE_WORDS,
        *sp.coverage_caveats(summary),
        *(sp.origin_reason(c) or "" for c in summary["call_sites"]),
        *(sp.bridge_line(c) or "" for c in summary["call_sites"]),
        *(sp.detection_text(s) or "" for s in summary["sdks"]),
        *(r["coverage_caveat"] for r in summary["rows"]),
    ]
    problems = [p for t in texts for p in claims(t)]
    assert not problems, problems


def test_unknown_new_values_are_shown_as_other() -> None:
    summary = sp.privacy_summary(_v22())
    site = dict(sp.sites_by_id(summary)["cs-0006"])
    site["bridge"] = {**site["bridge"], "kind": "kotlin_multiplatform"}
    assert sp.reach_text(site) == "callable from JavaScript or Dart code (other bridge)"
    assert "(other bridge)" in sp.bridge_line(site)
    site["origin_rule"] = "telepathy"
    site["origin_evidence"] = ["hunch:strong"]
    assert sp.origin_reason(site) == "other: hunch:strong"
    sdk = {"detected_by": ["vibes", "class_prefix"]}
    assert sp.detection_text(sdk) == "other, its package prefix"
    summary["coverage"]["reduced_by"] = ["react_native", "quantum"]
    assert sp.reductions(summary) == ["React Native (JavaScript) code", "other"]
    assert "Coverage is reduced (other: quantum)." in sp.coverage_caveats(summary)
    summary["consent"]["verdict"] = "consent_by_carrier_pigeon"
    assert sp.consent_text(summary) == "other"
    site["evidence_kind"] = "osmosis"
    assert sp.word_of(sp.EVIDENCE_WORDS, site["evidence_kind"]) == "other"


def test_a_code_less_apk_is_partial_and_never_zero() -> None:
    summary = sp.privacy_summary(_v22(no_dex=True))
    assert summary["status"] == "partial"
    assert summary["coverage"]["code_analysed"] is False
    assert sp.privacy_state(_static(summary)) == ("analysed", sp.NO_CODE_WORDS)
    assert sp.coverage_short(summary) == "no code analysed"
    assert sp.coverage_caveats(summary) == [sp.REDUCTION_DETAIL["no_dex"]]
    empty = sp.privacy_summary(_v22(no_dex=True, rows=False))
    state, words = sp.privacy_state(_static(empty))
    assert (state, words) == ("analysed", sp.NO_CODE_WORDS)
    assert "0" not in words
    # Without reduced_by the flag alone still says so.
    empty["coverage"].pop("reduced_by")
    assert sp.coverage_caveats(empty) == [sp.REDUCTION_DETAIL["no_dex"]]


def test_the_size_guard_drops_the_origin_evidence_first() -> None:
    summary = sp.privacy_summary(_v22())
    summary["call_sites"] = [
        {**summary["call_sites"][0], "origin_evidence": ["e" * 450] * 6}
    ] * 120
    summary["sdks"] = [{**summary["sdks"][3], "source_files": ["f" * 400] * 4}] * 40
    assert _meta_bytes(summary) > sp.SIZE_LIMIT
    fitted = sp._fit(copy.deepcopy(summary))
    assert _meta_bytes(fitted) <= sp.SIZE_LIMIT
    assert fitted["truncated"] is True
    assert len(fitted["call_sites"]) == 120  # the sites themselves stay
    assert all(c["origin_evidence"] == [] for c in fitted["call_sites"])
    assert all(s["source_files"] == [] for s in fitted["sdks"])


def test_a_new_format_worst_case_stays_under_the_size_limit() -> None:
    from privacy_fakes import contract_v22

    section = contract_v22(_section())
    worst = _worst_case()
    for c in worst["call_sites"]:
        c["origin"]["evidence"] = [f"references:L{'x' * 200};"] * 12
        c["bridge"] = {"kind": "react_native", "entry": "L" + "y" * 400 + ";->m"}
    for r in worst["data_safety"]["rows"]:
        r["coverage_caveat"] = "c" * 2_000
    for s in worst["sdks"]:
        s["detection"] = [{"kind": "source_file", "value": "z" * 300}] * 50
    worst["coverage"] = section["coverage"]
    summary = sp.privacy_summary(worst)
    assert summary["truncated"] is True
    assert _meta_bytes(summary) <= sp.SIZE_LIMIT
    assert summary["status"] == "success"
