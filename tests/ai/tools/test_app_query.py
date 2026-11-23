"""Unit tests for sandroid.ai.tools.app_query.

``Adb`` is imported at module level in ``app_query.py``
(``from sandroid.core.adb import Adb``), so tests monkeypatch its
classmethods directly on ``sandroid.core.adb.Adb`` -- wrapped in
``staticmethod(...)``, matching the existing convention in
``tests/analysis/test_spawn_retry.py``'s ``force_stop_spy`` fixture, so the
patched attribute stays callable the same way the real classmethod is
(class-level access to a plain function would otherwise leave a stray
``cls``/``self`` slot unfilled).

``resolve_package_name``'s spotlight-app fallback does its
``from sandroid.services import get_spotlight_service`` lazily inside the
function body (see ``_shared.py``'s own docstring), so tests exercising that
fallback monkeypatch ``sandroid.services.get_spotlight_service`` instead --
the same convention ``tests/ai/test_context.py`` uses for sibling accessors.
"""

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from sandroid import services
from sandroid.ai.errors import ToolExecutionError
from sandroid.ai.tools import app_query
from sandroid.ai.tools._shared import parse_pm_path_output
from sandroid.core.adb import Adb
from sandroid.services import app_info_service as ais
from sandroid.services import static_privacy as sp

# -- get_foreground_app -------------------------------------------------------


def test_get_foreground_app_shapes_tuple_as_dict(monkeypatch):
    monkeypatch.setattr(
        Adb,
        "get_focused_app",
        staticmethod(lambda: ("com.example.app", ".MainActivity")),
    )

    assert app_query.get_foreground_app() == {
        "package": "com.example.app",
        "activity": ".MainActivity",
    }


def test_get_foreground_app_handles_none_none(monkeypatch):
    monkeypatch.setattr(Adb, "get_focused_app", staticmethod(lambda: (None, None)))

    assert app_query.get_foreground_app() == {"package": None, "activity": None}


# -- is_package_installed ------------------------------------------------------


def test_is_package_installed_wraps_bool(monkeypatch):
    monkeypatch.setattr(
        Adb, "_is_package_installed", staticmethod(lambda package_name: True)
    )

    assert app_query.is_package_installed("com.example.app") == {"installed": True}


# -- list_installed_packages ----------------------------------------------------


def test_list_installed_packages_defaults_to_user_only(monkeypatch):
    captured = {}

    def fake_get_installed_packages(user_only=False):
        captured["user_only"] = user_only
        return [
            {
                "package_name": "com.example.app",
                "install_date": None,
                "is_user_app": True,
            }
        ]

    monkeypatch.setattr(
        Adb, "get_installed_packages", staticmethod(fake_get_installed_packages)
    )

    result = app_query.list_installed_packages()

    assert captured["user_only"] is True
    assert result == {
        "packages": [
            {
                "package_name": "com.example.app",
                "install_date": None,
                "is_user_app": True,
            }
        ],
        "count": 1,
    }


def test_list_installed_packages_include_system_flips_user_only(monkeypatch):
    captured = {}

    def fake_get_installed_packages(user_only=False):
        captured["user_only"] = user_only
        return []

    monkeypatch.setattr(
        Adb, "get_installed_packages", staticmethod(fake_get_installed_packages)
    )

    app_query.list_installed_packages(include_system=True)

    assert captured["user_only"] is False


def test_list_installed_packages_include_system_marks_third_party_apps(monkeypatch):
    """Regression: with include_system every package came back with
    is_user_app=false (it echoed the user_only flag); third-party packages
    must be true, from ``pm list packages -3``.
    """
    commands = []

    def fake_send(command):
        commands.append(command)
        if command == "shell pm list packages":
            return (
                "package:com.android.settings\r\npackage:com.example.one\n"
                "package:android\npackage:org.example.two\n",
                "",
            )
        if command == "shell pm list packages -3":
            return "package:com.example.one\npackage:org.example.two\n", ""
        return "firstInstallTime=2026-11-19 10:00:00\n", ""

    monkeypatch.setattr(Adb, "send_adb_command", staticmethod(fake_send))

    result = app_query.list_installed_packages(include_system=True)

    flags = {p["package_name"]: p["is_user_app"] for p in result["packages"]}
    assert flags == {
        "com.android.settings": False,
        "com.example.one": True,
        "android": False,
        "org.example.two": True,
    }
    assert result["count"] == 4
    user_only = app_query.list_installed_packages()
    assert all(p["is_user_app"] for p in user_only["packages"])
    assert [p["package_name"] for p in user_only["packages"]] == [
        "com.example.one",
        "org.example.two",
    ]


def test_list_installed_packages_coerces_stringified_booleans(monkeypatch):
    """A model that emits a JSON string instead of a real JSON boolean for
    this ``"type": "boolean"`` parameter is a real, observed failure mode
    (arguments pass through `json.loads` with no schema validation -- see
    `ToolRegistry.dispatch`). Without coercion, `not "false"` is `False` in
    Python (any non-empty string is truthy), silently including system
    packages when the caller asked to exclude them.
    """
    captured = {}

    def fake_get_installed_packages(user_only=False):
        captured["user_only"] = user_only
        return []

    monkeypatch.setattr(
        Adb, "get_installed_packages", staticmethod(fake_get_installed_packages)
    )

    app_query.list_installed_packages(include_system="false")
    assert captured["user_only"] is True

    app_query.list_installed_packages(include_system="true")
    assert captured["user_only"] is False


# -- get_package_pid ------------------------------------------------------------


def test_get_package_pid_forces_use_frida_fallback_false(monkeypatch):
    captured = {}

    def fake_get_pid(package_name, use_frida_fallback=True, quiet=False):
        captured["use_frida_fallback"] = use_frida_fallback
        return 1234

    monkeypatch.setattr(Adb, "get_pid_for_package_name", staticmethod(fake_get_pid))

    result = app_query.get_package_pid("com.example.app")

    assert captured["use_frida_fallback"] is False
    assert result == {"package_name": "com.example.app", "pid": 1234}


def test_get_package_pid_defaults_to_spotlight_package_when_omitted(monkeypatch):
    monkeypatch.setattr(
        services,
        "get_spotlight_service",
        lambda: SimpleNamespace(get_effective_package=lambda: "com.spotlight.app"),
    )
    monkeypatch.setattr(
        Adb,
        "get_pid_for_package_name",
        staticmethod(lambda package_name, use_frida_fallback=True, quiet=False: 42),
    )

    assert app_query.get_package_pid() == {
        "package_name": "com.spotlight.app",
        "pid": 42,
    }


def test_get_package_pid_raises_when_omitted_and_no_spotlight(monkeypatch):
    monkeypatch.setattr(
        services,
        "get_spotlight_service",
        lambda: SimpleNamespace(get_effective_package=lambda: None),
    )

    with pytest.raises(ToolExecutionError):
        app_query.get_package_pid()


# -- get_package_details --------------------------------------------------------

_PACKAGE_DETAILS_FIXTURE = """
Packages:
  Package [com.example.app] (abc123):
    userId=10123
    versionCode=42 minSdk=24 targetSdk=34
    versionName=1.2.3
    dataDir=/data/user/0/com.example.app
    firstInstallTime=2026-01-01 00:00:00
    signatures=PackageSignatures{deadbeef version:2}
    installerPackageName=com.android.vending
    requested permissions:
      android.permission.INTERNET
"""


def test_get_package_details_merges_parser_output_with_package_name(monkeypatch):
    monkeypatch.setattr(
        Adb,
        "send_adb_command",
        staticmethod(lambda command: (_PACKAGE_DETAILS_FIXTURE, "")),
    )

    result = app_query.get_package_details("com.example.app")

    assert result["package_name"] == "com.example.app"
    assert result["uid"] == 10123
    assert result["version_name"] == "1.2.3"
    assert result["install_source"] == "com.android.vending"
    assert result["requested_permissions"] == ["android.permission.INTERNET"]


def test_get_package_details_raises_clear_error_when_no_package_and_no_spotlight(
    monkeypatch,
):
    monkeypatch.setattr(
        services,
        "get_spotlight_service",
        lambda: SimpleNamespace(get_effective_package=lambda: None),
    )

    with pytest.raises(ToolExecutionError):
        app_query.get_package_details()


# -- list_exported_components ----------------------------------------------------
#
# Bug-fix context: this tool used to feed raw `dumpsys package <pkg>` text
# (via `Adb.send_adb_command`) straight into `parse_component_info`. Three
# independent verification passes confirmed real `dumpsys package` output
# has no exported/permission/intent-filter data at all -- so the tool now
# pulls the app's real APK(s) (`pm path` + `pull`) and decodes the manifest
# via `androguard` instead (see `_pull_and_parse_manifests`). These tests
# monkeypatch `_pull_and_parse_manifests` directly -- the real ADB+androguard
# round trip is exercised empirically against a live emulator instead (not
# practical to run in a unit test); `parse_component_info`'s own manifest
# parsing is covered against real captured manifest fixtures in
# `tests/services/test_component_info_parser.py`.


def _component_info(
    *,
    activities=(),
    services=(),
    receivers=(),
    providers=(),
):
    return {
        "components": {
            "activities": list(activities),
            "services": list(services),
            "receivers": list(receivers),
            "providers": list(providers),
        }
    }


def test_list_exported_components_shapes_and_counts_merged_output(monkeypatch):
    manifest_info = _component_info(
        activities=[
            {
                "name": "com.example.app.MainActivity",
                "exported": True,
                "permission": None,
                "intent_filters": [],
            }
        ],
        services=[
            {
                "name": "com.example.app.BackgroundService",
                "exported": False,
                "permission": "com.example.app.permission.BIND",
                "intent_filters": [],
            }
        ],
        receivers=[
            {
                "name": "com.example.app.BootReceiver",
                "exported": True,
                "permission": None,
                "intent_filters": [],
            }
        ],
        providers=[
            {
                "name": "com.example.app.PublicProvider",
                "exported": True,
                "read_permission": None,
                "write_permission": None,
                "authorities": ["com.example.app.provider"],
            }
        ],
    )
    monkeypatch.setattr(
        app_query, "_pull_and_parse_manifests", lambda pkg: [manifest_info]
    )

    result = app_query.list_exported_components("com.example.app")

    assert result["package_name"] == "com.example.app"
    components = result["components"]
    assert components["activities"] == manifest_info["components"]["activities"]
    assert components["services"][0]["exported"] is False
    assert components["services"][0]["permission"] == (
        "com.example.app.permission.BIND"
    )
    assert components["receivers"][0]["exported"] is True
    assert components["providers"] == manifest_info["components"]["providers"]
    # Unguarded + exported: MainActivity (no permission), BootReceiver (no
    # permission), PublicProvider (no read/write permission). Not counted:
    # BackgroundService is guarded by a permission *and* not exported either
    # way.
    assert result["exported_without_permission_count"] == 3


def test_list_exported_components_merges_multiple_splits(monkeypatch):
    base = _component_info(
        activities=[
            {
                "name": "com.example.app.MainActivity",
                "exported": True,
                "permission": None,
                "intent_filters": [],
            }
        ]
    )
    split = _component_info(
        activities=[
            {
                "name": "com.example.app.feature.FeatureActivity",
                "exported": True,
                "permission": None,
                "intent_filters": [],
            }
        ]
    )
    monkeypatch.setattr(
        app_query, "_pull_and_parse_manifests", lambda pkg: [base, split]
    )

    result = app_query.list_exported_components("com.example.app")

    names = {a["name"] for a in result["components"]["activities"]}
    assert names == {
        "com.example.app.MainActivity",
        "com.example.app.feature.FeatureActivity",
    }


def test_list_exported_components_defaults_to_spotlight_package_when_omitted(
    monkeypatch,
):
    monkeypatch.setattr(
        services,
        "get_spotlight_service",
        lambda: SimpleNamespace(get_effective_package=lambda: "com.spotlight.app"),
    )
    monkeypatch.setattr(app_query, "_pull_and_parse_manifests", lambda pkg: [])

    result = app_query.list_exported_components()

    assert result["package_name"] == "com.spotlight.app"
    assert result["exported_without_permission_count"] == 0


def test_list_exported_components_empty_when_package_not_installed(monkeypatch):
    monkeypatch.setattr(
        Adb, "send_adb_command", staticmethod(lambda command: ("", "not installed"))
    )

    result = app_query.list_exported_components("com.missing.app")

    assert result["components"] == {
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }
    assert result["exported_without_permission_count"] == 0


def test_list_exported_components_raises_when_androguard_unavailable(monkeypatch):
    monkeypatch.setattr(app_query, "APK", None)
    monkeypatch.setattr(
        Adb,
        "send_adb_command",
        staticmethod(
            lambda command: ("package:/data/app/com.example.app/base.apk", "")
        ),
    )

    with pytest.raises(ToolExecutionError):
        app_query.list_exported_components("com.example.app")


# -- parse_pm_path_output -----------------------------------------------------


def test_parse_pm_path_output_single_apk():
    stdout = "package:/data/app/~~abc==/com.example.app-xyz==/base.apk\n"

    assert parse_pm_path_output(stdout) == [
        "/data/app/~~abc==/com.example.app-xyz==/base.apk"
    ]


def test_parse_pm_path_output_multiple_splits():
    # Real shape verified on a live emulator (Microsoft Edge): base.apk plus
    # several split_*.apk lines.
    stdout = (
        "package:/data/app/~~abc==/com.example.app-xyz==/base.apk\n"
        "package:/data/app/~~abc==/com.example.app-xyz==/split_config.arm64_v8a.apk\n"
        "package:/data/app/~~abc==/com.example.app-xyz==/split_config.en.apk\n"
    )

    assert parse_pm_path_output(stdout) == [
        "/data/app/~~abc==/com.example.app-xyz==/base.apk",
        "/data/app/~~abc==/com.example.app-xyz==/split_config.arm64_v8a.apk",
        "/data/app/~~abc==/com.example.app-xyz==/split_config.en.apk",
    ]


def test_parse_pm_path_output_empty_when_not_installed():
    assert parse_pm_path_output("") == []


# -- get_static_privacy ---------------------------------------------------------

_PKG = "com.example.scooter"
_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "insight"
_BANNED = re.compile(
    r"\b(collects|collected|shares|shared|sends|sent|reads|are read|passes)\b",
    re.IGNORECASE,
)
_HEDGES = ("can", "may", "code that", "documents", "documentation", "declared")


def _claims(text: str) -> list[str]:
    out = []
    for match in _BANNED.finditer(text or ""):
        window = " ".join(text[: match.start()].lower().split()[-3:])
        if not any(re.search(rf"\b{re.escape(w)}\b", window) for w in _HEDGES):
            out.append(f"{match.group(0)!r} in {text!r}")
    return out


def _strings(value, skip=("seen", "recipients", "sdk_match", "compliance_refs")):
    if isinstance(value, dict):
        for k, v in value.items():
            if k not in skip:
                yield from _strings(v, skip)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v, skip)
    elif isinstance(value, str):
        yield value


@pytest.fixture
def static_cache(monkeypatch, tmp_path):
    """An APK cache with the fixture section recorded for ``_PKG``; no device
    (the hash lookup fails), an empty runtime snapshot.
    """
    monkeypatch.setattr(ais, "default_apk_cache_root", lambda: tmp_path / "cache")
    monkeypatch.setattr(ais, "device_split_hashes", lambda package, serial=None: [])
    monkeypatch.setattr(
        sp, "runtime_snapshot", lambda package: sp.RuntimeSnapshot(scan_active=True)
    )
    sp.reset_privacy_layer_cache()
    yield
    sp.reset_privacy_layer_cache()


def _record(section) -> str:
    results = {"apk_overview": {"general_info": {"package_name": _PKG}}}
    if section is not None:
        results["privacy_analysis"] = section
    return ais.record_insight_result(["7" * 64], results)


def _fixture_section() -> dict:
    data = json.loads((_FIXTURES / "privacy_section.json").read_text())
    return data["privacy_analysis"]


def test_static_privacy_is_read_only_and_not_core():
    from sandroid.ai.tools.registry import RiskTier, get_tool_registry
    from sandroid.ai.tools.toolsets import TOOLSET_TABLE

    tool = get_tool_registry().get_spec("get_static_privacy")
    assert tool is not None
    assert tool.risk == RiskTier.READ_ONLY
    assert tool.category == "app_query"
    assert TOOLSET_TABLE["get_static_privacy"].core is False
    assert not _claims(tool.description)


def test_static_privacy_by_apk_hash(static_cache, monkeypatch):
    key = _record(_fixture_section())

    def overview(self, package, *, allow_pull=True):
        assert allow_pull is False
        static = ais.StaticOverview(package=package, key=key)
        meta = ais.ApkCache().read_meta(key)
        static.meta = meta
        static.set_insight(ais.load_insight_results(meta))
        return static

    monkeypatch.setattr(ais.AppInfoService, "static_overview", overview)
    out = app_query.get_static_privacy(_PKG)
    assert out["analysed"] is True
    assert out["matched_by"] == "apk_hash"
    assert out["package"] == _PKG
    assert out["catalogue_version"] == "2026.11.0"
    assert len(out["rows"]) == 12
    assert all(len(r["call_sites"]) <= 5 for r in out["rows"])
    ids = next(r for r in out["rows"] if r["data_type"] == "identifiers.other")
    assert ids["static"] == "SDK documents it"
    assert ids["seen"] == "no profile value"
    assert out["consent"]["verdict_words"] == "TCF keys read only"
    assert [f["id"] for f in out["findings"]][0] == "no_consent_mechanism"
    assert out["disclaimer"] == sp.DISCLAIMER
    problems = [p for t in _strings(out) for p in _claims(t)]
    assert not problems, problems
    json.dumps(out)  # serialisable


def _v22_section(**kw) -> dict:
    import sys

    tui_tests = str(Path(__file__).resolve().parents[2] / "tui")
    if tui_tests not in sys.path:
        sys.path.append(tui_tests)
    from privacy_fakes import contract_v22

    return contract_v22(_fixture_section(), **kw)


def test_static_privacy_old_format_has_no_caveats(static_cache):
    _record(_fixture_section())
    out = app_query.get_static_privacy(_PKG)
    assert out["code_analysed"] is None
    assert out["coverage_caveats"] == []
    assert "verdict_detail" not in out["consent"]
    site = next(r for r in out["rows"] if r["call_sites"])["call_sites"][0]
    assert "origin_reason" not in site
    assert "bridge" not in site


def test_static_privacy_with_the_insight_22_additions(static_cache):
    _record(_v22_section())
    out = app_query.get_static_privacy(_PKG)
    assert out["code_analysed"] is True
    assert out["coverage_caveats"][1] == (
        "React Native (JavaScript) code was not analysed; evidence in it can be "
        "missing."
    )
    assert out["consent"]["verdict_words"] == (
        "consent controls in the code, no consent SDK"
    )
    assert (
        out["consent"]["verdict_detail"] == sp.CONSENT_DETAIL["consent_controls_only"]
    )
    rows = {r["data_type"]: r for r in out["rows"]}
    assert rows["contacts.contacts"]["coverage_caveat"].startswith("Not analysed")
    (site,) = rows["photo_video.photos"]["call_sites"]
    assert site["reachability_words"] == "callable from Flutter (Dart)"
    assert site["bridge"].endswith("not found in the app's Dart code (libapp.so)")
    assert site["evidence"] == sp.EVIDENCE_WORDS["user_mediated_intent"]
    sites = [c for r in out["rows"] for c in r["call_sites"]]
    assert any(
        c.get("origin_reason", "").startswith("named from the class's source-file")
        for c in sites
    )
    adjust = next(s for s in out["sdks"] if s["id"] == "adjust")
    assert adjust["source_files"] == ["Reflection.java"]
    problems = [p for t in _strings(out) for p in _claims(t)]
    assert not problems, problems
    json.dumps(out)


def test_static_privacy_of_a_code_less_apk(static_cache):
    _record(_v22_section(no_dex=True))
    out = app_query.get_static_privacy(_PKG)
    assert out["analysed"] is True
    assert out["code_analysed"] is False
    assert out["partial"] is None
    assert out["coverage_caveats"] == [sp.REDUCTION_DETAIL["no_dex"]]


def test_static_privacy_falls_back_to_the_package_without_a_device(static_cache):
    _record(_fixture_section())
    # No device: hashing fails, the newest cache entry of the package is used.
    out = app_query.get_static_privacy(_PKG)
    assert out["analysed"] is True
    assert out["matched_by"] == "package_name"


def test_static_privacy_not_analysed_with_insight_2_1_1(static_cache, monkeypatch):
    monkeypatch.setattr(sp, "_LAYER_CACHE", False)  # the venv has 2.2.0+
    _record(None)
    out = app_query.get_static_privacy(_PKG)
    assert out == {
        "analysed": False,
        "state": "not_analysed",
        "reason": "privacy not analysed in the last static analysis; it needs a "
        "Dexray Insight with the privacy layer (the installed one has none)",
    }


def test_static_privacy_without_any_insight_result(static_cache):
    out = app_query.get_static_privacy(_PKG)
    assert out["analysed"] is False
    assert out["state"] == "no_insight"
    assert "static analysis" in out["reason"]


def test_static_privacy_reason_has_no_tui_key_hint(static_cache):
    _record({"schema_version": 1, "status": "failure", "errors": ["oom"]})
    out = app_query.get_static_privacy(_PKG)
    assert out == {
        "analysed": False,
        "state": "failed",
        "reason": "privacy analysis failed: oom",
    }
