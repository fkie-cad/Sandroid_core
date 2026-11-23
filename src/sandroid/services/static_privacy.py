"""Static privacy layer: Dexray Insight's ``privacy_analysis`` in Sandroid.

UI-free and ``ai``-free (the App lens, the report and the AI tool use it).
Dexray Insight is never imported at module level: an Insight without the
privacy layer (< the static privacy release) must leave every caller working
and every view saying "privacy not analysed", never "0 found".

What is here:

* :func:`privacy_summary` -- the capped summary Sandroid keeps in an APK
  cache entry's ``meta.json`` (``insight.summary.privacy_analysis``). It is
  the reference derivation of the shared contract (``summary_version`` 1).
* :func:`privacy_state` -- which of the five states a cached entry is in.
* The may/does join: :func:`runtime_snapshot` reads the privacy scan's hits
  and the identity profile's markers (worker thread), :func:`join` turns them
  into one :class:`Seen` per Data safety type.
* Shared wording (:data:`STATUS_WORDS`, :func:`via_text`,
  :func:`seen_words`, ...) and :func:`report_rows` for the report and the AI
  tool.

Wording rule: a static text never says that an action happens. It says
"code can access", "SDK documents it", "may collect", "possible". Runtime
words ("sent to X", "stored on device") are used only for observed hits.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import re
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

#: Top-level key of the section in Insight's main result.
SECTION_KEY = "privacy_analysis"
#: The only ``schema_version`` this Sandroid reads.
SUPPORTED_SCHEMA = 1
#: Version of Sandroid's own summary derivation (:func:`privacy_summary`).
SUMMARY_VERSION = 1

#: Caps of the summary kept in meta.json (shared contract, design §1.6).
CAPS: dict[str, int] = {
    "errors": 10,
    "rows": 40,
    "row_evidence": 8,
    "row_origins": 4,
    "row_call_site_ids": 20,
    "call_sites": 120,
    "sdks": 40,
    "flags": 40,
    "findings": 20,
    "keys": 40,
    "notes": 10,
    # Sandroid's own caps beyond the shared reference (summary_version 1):
    # short lists inside rows, SDKs, findings, consent and coverage.
    "row_lists": 20,
    "cmps": 10,
    "string": 500,
    # Insight 2.2.0 additions: per call site the attribution evidence, per
    # SDK the source-file names it was found by (a sample, never "truncated").
    "origin_evidence": 6,
    "source_files": 4,
}
#: The summary written into meta.json (indent 2, nested under
#: ``insight.summary``) stays at or below this many bytes.
SIZE_LIMIT = 320 * 1024

#: Row status -> the words shown for it (never a claim of an action).
STATUS_WORDS: dict[str, str] = {
    "likely_collected": "SDK documents it",
    "may_be_collected": "code can access",
    "possible": "possible",
    "switched_off_in_manifest": "off in manifest",
}
#: Words of a data type found only at runtime (no static row).
NOT_FOUND_WORDS = "not found"
#: An unknown enum value (a newer Insight) is shown as this word.
OTHER = "other"

#: Fixed reason per sharing hint (the summary drops Insight's own text).
SHARING_REASONS: dict[str, str] = {
    "possible_sharing": (
        "An advertising or attribution SDK can handle this type. Google does "
        "not treat SDKs that build profiles across customers as service "
        "providers, so this may count as sharing."
    ),
    "service_provider_likely": (
        "Only analytics, crash or engagement SDKs can handle this type. They "
        "usually act as service providers, which Google exempts from sharing."
    ),
}

#: Reachability of a call site in plain words.
REACHABILITY_WORDS: dict[str, str] = {
    "app_code": "reached from app code",
    "sdk_entry": "reached from SDK start-up",
    "bridge_entry": "callable from JavaScript or Dart code",
    "callback": "framework callback",
    "unknown": "caller not found within the search budget",
    "no_caller_found": "no caller found in the code index (it may still run)",
    "not_checked": "not checked",
}

#: An SDK's documented ``collects`` status in plain words.
COLLECTS_STATUS_WORDS: dict[str, str] = {
    "active": "on by default (SDK documentation)",
    "configured_off": (
        "switched off in the manifest (the app can switch it on at runtime)"
    ),
    "runtime_controlled": "controlled at runtime by the app",
}

#: Consent verdict in plain words.
CONSENT_WORDS: dict[str, str] = {
    "cmp_detected": "consent SDK found",
    "tcf_writer_without_known_cmp": "TCF keys written, no known consent SDK",
    "tcf_reader_only": "TCF keys read only",
    "none_detected": "no consent mechanism found",
    "not_applicable": "no ads, attribution or analytics SDK",
    "consent_controls_only": "consent controls in the code, no consent SDK",
}
#: The longer explanation of a verdict (Inspector, report, AI tool).
CONSENT_DETAIL: dict[str, str] = {
    "consent_controls_only": (
        "No consent SDK and no IAB TCF keys were found, but the code can call "
        "SDK consent controls (listed below), so the app may switch SDK "
        "collection on or off at runtime. A custom or server-driven consent "
        "screen is possible; whether consent is asked before the SDKs start "
        "needs a runtime check."
    ),
}

#: Evidence kinds in plain words (Inspector).
EVIDENCE_WORDS: dict[str, str] = {
    "sdk_auto_collects": "SDK documents automatic collection",
    "content_uri": "code that can query a content provider",
    "api_call_site": "code that can call the API",
    "sdk_sink_call": "code that can pass data to an SDK",
    "reflective_reference": "code that can reach the API through reflection",
    "pii_literal": "personal data in the code",
    "api_call_site_no_caller": "code with no caller found in the code index",
    "api_ineffective": "API without effect at the app's minSdk",
    "sdk_configured_off": "switched off in the manifest",
    "sdk_present": "SDK present (no documented automatic collection)",
    "permission_declared": "permission declared",
    "user_mediated_intent": (
        "code that can open the camera or a picker; the app can receive what "
        "the user captures or picks"
    ),
}

#: ``call_sites[].origin.rule``: why the code got its origin, in plain words.
ORIGIN_RULE_WORDS: dict[str, str] = {
    "sdk_prefix": "named by the SDK's package prefix",
    "app_namespace": "in the app's own package",
    "app_reference": (
        "renamed class that refers to the app's own classes or resources"
    ),
    "third_party_package": "named by its package (not a known SDK)",
    "transparent_library": "a pass-through helper, counted for its callers",
    "called_only_by_sdk": "renamed code that only the SDK's own code calls",
    "string_anchor": "renamed code that holds the SDK's own strings",
    "manifest_anchor": "renamed code in the package of the SDK's manifest entry",
    "source_file": "named from the class's source-file name",
    "component_registrar": "renamed class named by the SDK's Firebase registrar",
    "obfuscated": "renamed code that no rule could attribute",
}

#: ``call_sites[].bridge.kind``: where JavaScript or Dart code can call from.
BRIDGE_WORDS: dict[str, str] = {
    "react_native": "React Native (JavaScript)",
    "javascript_interface": "a WebView's JavaScript",
    "capacitor": "Capacitor (JavaScript)",
    "cordova": "Cordova (JavaScript)",
    "flutter": "Flutter (Dart)",
}

#: ``sdks[].detection[].kind``: how an SDK was found, in plain words.
DETECTION_WORDS: dict[str, str] = {
    "class_prefix": "its package prefix",
    "class_anchor": "one of its classes",
    "manifest_component": "a manifest component",
    "manifest_meta_data": "manifest meta-data",
    "string_anchor": "its own strings",
    "tracker_analysis": "the tracker database",
    "source_file": "source-file names of renamed classes",
}

#: ``coverage.reduced_by``: what the analysis did not cover, short words.
REDUCTION_WORDS: dict[str, str] = {
    "no_dex": "no DEX code",
    "split_apk": "other parts of a split install",
    "heavy_obfuscation": "heavy obfuscation",
    "flutter": "Flutter (Dart) code",
    "react_native": "React Native (JavaScript) code",
    "xamarin": "Xamarin (.NET) code",
    "cordova": "Cordova or Ionic (JavaScript) code",
    "unity": "Unity code",
    "secondary_code": "code in assets",
}

#: ``coverage.reduced_by``: one plain sentence per reduction.
REDUCTION_DETAIL: dict[str, str] = {
    "no_dex": (
        "The APK has no DEX code (for example a configuration split); only "
        "its manifest was analysed."
    ),
    "split_apk": (
        "This APK is one part of a split install; code in the other parts "
        "was not analysed."
    ),
    "heavy_obfuscation": (
        "Most classes are renamed; code that no rule could attribute is shown "
        "as unattributed."
    ),
    "secondary_code": (
        "Code in the APK's assets was not analysed; evidence in it can be missing."
    ),
}

#: The state words of a summary whose APK had no code to analyse.
NO_CODE_WORDS = (
    "no code analysed: the APK has no DEX code, only its manifest was analysed"
)

#: Always shown with static results (the summary carries no disclaimer).
DISCLAIMER = (
    "Draft from static analysis. It shows what the code can access and what "
    "bundled SDKs document that they collect. It does not show that data "
    "leaves the device; that needs runtime evidence."
)

#: Seen states (:class:`Seen`) and the report-only "not checked".
SEEN_STATES = ("sent", "stored", "profile_off", "no_profile_value", "not_seen")

#: Play category order (category ids of the Android app-metadata schema).
CATEGORY_ORDER: tuple[str, ...] = (
    "location",
    "personal",
    "financial",
    "health_fitness",
    "email_text_message",
    "photo_video",
    "audio",
    "storage",
    "calendar",
    "contacts",
    "actions_in_app",
    "search_and_browsing",
    "app_performance",
    "identifiers",
)

#: Fallback ``(label, category_label)`` of the types the runtime join can
#: name, for "seen at runtime, not found statically" rows only. Analysed rows
#: always use Insight's own labels.
LABELS: dict[str, tuple[str, str]] = {
    "location.approx_location": ("Approximate location", "Location"),
    "location.precise_location": ("Precise location", "Location"),
    "personal.phone_number": ("Phone number", "Personal info"),
    "personal.email_address": ("Email address", "Personal info"),
    "email_text_message.text_messages": ("SMS or MMS", "Messages"),
    "photo_video.photos": ("Photos", "Photos and videos"),
    "storage.files_docs": ("Files and docs", "Files and docs"),
    "calendar.calendar": ("Calendar events", "Calendar"),
    "contacts.contacts": ("Contacts", "Contacts"),
    "actions_in_app.user_generated_content": (
        "Other user-generated content",
        "App activity",
    ),
    "identifiers.other": ("Device or other IDs", "Device or other IDs"),
}

_PRECISE = "location.precise_location"
_APPROX = "location.approx_location"

#: Identity / world value kind -> Data safety type(s). ``gps`` is precise
#: location, or approximate for a rounded hit (:func:`types_of_kind`).
DATA_TYPE_OF_KIND: dict[str, tuple[str, ...]] = {
    "android_id": ("identifiers.other",),
    "gaid": ("identifiers.other",),
    "app_set_id": ("identifiers.other",),
    "imei": ("identifiers.other",),
    "imsi": ("identifiers.other",),
    "iccid": ("identifiers.other",),
    "serial": ("identifiers.other",),
    "device_name": ("identifiers.other",),
    "phone_number": ("personal.phone_number",),
    "account": ("personal.email_address",),
    "gps": (_PRECISE,),
    "contacts": ("contacts.contacts",),
    "calls": ("contacts.contacts",),
    "world:phone": ("contacts.contacts",),
    "world:email": ("contacts.contacts",),
    "world:name": ("contacts.contacts",),
    "sms": ("email_text_message.text_messages",),
    "world:sms_body": ("email_text_message.text_messages",),
    "world:calendar_title": ("calendar.calendar",),
    "world:geo": ("photo_video.photos", _PRECISE),
    "world:file_name": ("storage.files_docs",),
    "world:note": ("actions_in_app.user_generated_content",),
    "clipboard": ("actions_in_app.user_generated_content",),
    "build_model": (),
    "sim_operator": (),
    "timezone": (),
    "locale": (),
    "sim_mccmnc": (),
}

#: Identity list markers (``contacts.<i>.<field>`` ...): the list is the kind.
_LIST_PREFIXES = ("contacts", "calls", "sms")

_TYPE_ORDER = {"app": 0, "sdk": 1, "library": 2, "unattributed": 3}


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def _d(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def java_name(descriptor: str) -> str:
    """``Lcom/a/B;`` -> ``com.a.B``; ``Lcom/a/B;->m`` -> ``com.a.B.m``.

    Anything that is not a JVM class descriptor comes back unchanged.
    """
    text = str(descriptor or "")
    cls, sep, member = text.partition("->")
    if cls.startswith("L") and cls.endswith(";"):
        cls = cls[1:-1].replace("/", ".")
    return f"{cls}.{member}" if sep and member else cls


def word_of(table: dict[str, str], value: Any) -> str:
    """``table[value]``, or "other" for a value this Sandroid does not know."""
    return table.get(str(value), OTHER) if value is not None else OTHER


def origin_display(word: Any) -> str:
    """A call site's origin word for display ("unattributed" is never the
    app: it reads "unattributed (obfuscated)").
    """
    text = str(word or "unattributed")
    return "unattributed (obfuscated)" if text == "unattributed" else text


def short_permission(name: str) -> str:
    """``android.permission.READ_CONTACTS`` -> ``READ_CONTACTS``."""
    return str(name or "").rsplit(".", 1)[-1]


# ---------------------------------------------------------------------------
# the summary kept in meta.json
# ---------------------------------------------------------------------------


def _dotted(cls: Any, method: Any) -> str:
    c = str(cls or "")
    if c.startswith("L") and c.endswith(";"):
        c = c[1:-1].replace("/", ".")
    return f"{c}.{method}" if method else c


def _origin_word(origin: Any) -> str:
    """SDK display name, library package, or the type word."""
    o = _d(origin)
    return str(o.get("name") or o.get("type") or "unattributed")


_EVIDENCE_KEEP = (
    "kind",
    "confidence",
    "source",
    "sdk_id",
    "permission",
    "flag",
    "item",
    "collects_status",
    "count",
)
_ROW_KEEP = (
    "data_type",
    "category",
    "label",
    "category_label",
    "status",
    "confidence",
    "hidden_by_default",
    "permissions",
    "sdks_collecting",
    "purpose_hints",
    "compliance",
    "call_site_count",
)
_SDK_KEEP = (
    "id",
    "name",
    "role",
    "confidence",
    "recipient_labels",
    "collects",
    "flags",
    "call_site_count",
    "sharing_hint",
)
_COVERAGE_KEEP = (
    "obfuscation_level",
    "classes_total",
    "classes_obfuscated",
    "secondary_code",
    "code_outside_dex",
    "provider_reads_unresolved",
)
#: Insight 2.2.0 additions, kept only when the section has them (a section
#: without them gives the same summary as before).
_COVERAGE_NEW = ("code_analysed", "own_data_reads_skipped")


def _section_of(results: Any) -> Any:
    """The section inside Insight's results (``None``: the key is absent).

    Accepts the whole result dict or the section itself (it has
    ``schema_version`` and no ``privacy_analysis`` key).
    """
    if not isinstance(results, dict):
        return None
    if SECTION_KEY in results:
        return results[SECTION_KEY]
    if "schema_version" in results and "status" in results:
        return results
    return None


def privacy_summary(results: Any) -> dict[str, Any] | None:
    """The capped static privacy summary of Insight *results* (design §1.6).

    Args:
        results: Insight's main result dict (or the section itself).

    Returns:
        ``None`` when the section is absent, not a dict or malformed; a stub
        ``{summary_version, schema_version, status, errors}`` for a failed
        section or another schema version; else the full summary. Never
        raises (callers still wrap it: a crash here must not cost the rest of
        the Insight record).
    """
    try:
        section = _section_of(results)
        if not isinstance(section, dict):
            return None
        return _summarize(section)
    except Exception:
        logger.debug("static privacy: malformed section", exc_info=True)
        return None


def _summarize(section: dict[str, Any]) -> dict[str, Any] | None:
    truncated = False

    def cap(items: Any, n: int) -> list[Any]:
        nonlocal truncated
        items = list(items) if isinstance(items, (list, tuple)) else []
        if len(items) > n:
            truncated = True
        return items[:n]

    errors = [str(e) for e in _l(section.get("errors"))]
    schema = section.get("schema_version")
    if not _is_supported(schema) or section.get("status") == "failure":
        stub = {
            "summary_version": SUMMARY_VERSION,
            "schema_version": schema if type(schema) is int else None,
            "status": section.get("status"),
            "errors": errors[: CAPS["errors"]],
        }
        return _clip_strings(stub)[0]
    rows_all = section.get("data_safety", {}).get("rows")
    all_sites = section.get("call_sites")
    parts = (
        section.get("generator"),
        section.get("app"),
        section.get("consent"),
        section.get("coverage"),
        section.get("compliance_refs"),
    )
    lists = (rows_all, all_sites, section.get("sdks"), section.get("findings"))
    if not all(isinstance(p, dict) for p in parts) or not all(
        isinstance(x, list) for x in lists
    ):
        return None
    if not all(isinstance(r, dict) for r in rows_all) or not all(
        isinstance(c, dict) for c in all_sites
    ):
        return None
    by_id = {c.get("id"): c for c in all_sites}
    small = CAPS["row_lists"]
    # Insight 2.2.0 (the contract additions): its coverage has ``reduced_by``.
    new_format = "reduced_by" in section["coverage"]
    out_rows: list[dict[str, Any]] = []
    # Order-preserving lists with a set beside each: linear, not quadratic.
    wanted: list[str] = []
    wanted_set: set[str] = set()
    for r in cap(rows_all, CAPS["rows"]):
        ids: list[str] = []
        ids_set: set[str] = set()
        for e in _l(r.get("evidence")):
            for i in _l(_d(e).get("call_site_ids")):
                if i in by_id and i not in ids_set:
                    ids_set.add(i)
                    ids.append(i)
        kept = cap(ids, CAPS["row_call_site_ids"])
        for i in kept:
            if i not in wanted_set:
                wanted_set.add(i)
                wanted.append(i)
        hint = r.get("sharing_hint")
        row = {k: r.get(k) for k in _ROW_KEEP}
        if "coverage_caveat" in r:
            row["coverage_caveat"] = r.get("coverage_caveat")
        for key in ("permissions", "sdks_collecting", "purpose_hints", "compliance"):
            if isinstance(row[key], list):
                row[key] = cap(row[key], small)
        out_rows.append(
            {
                **row,
                "origins": cap(r.get("origins"), CAPS["row_origins"]),
                "sharing_hint": (
                    {
                        "value": hint.get("value"),
                        "confidence": hint.get("confidence"),
                        "sdk_ids": cap(hint.get("sdk_ids"), small),
                    }
                    if isinstance(hint, dict)
                    else None
                ),
                "evidence": [
                    _compact_evidence(e)
                    for e in cap(r.get("evidence"), CAPS["row_evidence"])
                    if isinstance(e, dict)
                ],
                "call_site_ids": kept,
            }
        )
    order = {c.get("id"): n for n, c in enumerate(all_sites)}
    wanted.sort(key=lambda i: order.get(i, len(order)))
    kept_sites = set(cap(wanted, CAPS["call_sites"]))
    for row in out_rows:  # a row never points at a site that was capped away
        row["call_site_ids"] = [i for i in row["call_site_ids"] if i in kept_sites]

    statuses = [r.get("status") for r in rows_all]
    consent = section["consent"]

    def io(channel: Any) -> dict[str, Any]:
        ch = _d(channel)
        return {
            "keys": cap(ch.get("keys"), CAPS["keys"]),
            "reads": ch.get("reads"),
            "writes": ch.get("writes"),
        }

    def sdk(s: dict[str, Any]) -> dict[str, Any]:
        out_sdk = {k: s.get(k) for k in _SDK_KEEP}
        out_sdk["recipient_labels"] = cap(s.get("recipient_labels"), small)
        out_sdk["flags"] = cap(s.get("flags"), small)
        out_sdk["collects"] = [
            {k: c.get(k) for k in ("data_type", "item", "mode", "status", "source")}
            for c in cap(s.get("collects"), small)
            if isinstance(c, dict)
        ]
        if new_format:  # Insight 2.2.0: how the SDK was found
            detection = [d for d in _l(s.get("detection")) if isinstance(d, dict)]
            kinds: list[str] = []
            for d in detection:
                if str(d.get("kind")) not in kinds:
                    kinds.append(str(d.get("kind")))
            files = [
                str(d.get("value"))
                for d in detection
                if d.get("kind") == "source_file" and d.get("value")
            ]
            out_sdk["detected_by"] = kinds[:small]
            out_sdk["source_files"] = files[: CAPS["source_files"]]
            out_sdk["source_file_count"] = len(files)
        return out_sdk

    def finding(f: Any) -> dict[str, Any]:
        f = _d(f)
        ev = _d(f.get("evidence"))
        return {
            "id": f.get("id"),
            "title": f.get("title"),
            "severity": f.get("severity"),
            "confidence": f.get("confidence"),
            "summary": f.get("summary"),
            "data_types": cap(ev.get("data_types"), small),
            "sdk_ids": cap(ev.get("sdk_ids"), small),
            "call_site_count": len(_l(ev.get("call_site_ids"))),
            "compliance": cap(f.get("compliance"), small),
        }

    findings = [finding(f) for f in cap(section["findings"], CAPS["findings"])]
    # Only the references the kept rows and findings name.
    referenced = {
        str(i) for item in [*out_rows, *findings] for i in _l(item.get("compliance"))
    }
    refs = {
        str(k): {kk: _d(v).get(kk) for kk in ("framework", "display", "title", "url")}
        for k, v in section["compliance_refs"].items()
        if str(k) in referenced
    }
    if len(refs) < sum(1 for k in section["compliance_refs"] if str(k) in referenced):
        truncated = True
    generator = section["generator"]
    app = section["app"]
    coverage = section["coverage"]
    coverage_new = {k: coverage.get(k) for k in _COVERAGE_NEW if k in coverage}
    if "reduced_by" in coverage:
        coverage_new["reduced_by"] = cap(coverage.get("reduced_by"), small)
    out: dict[str, Any] = {
        "summary_version": SUMMARY_VERSION,
        "schema_version": section["schema_version"],
        "status": section.get("status"),
        "errors": cap(errors, CAPS["errors"]),
        "insight_version": generator.get("insight_version"),
        "catalogue_version": generator.get("catalogue_version"),
        "catalogue_digest": generator.get("catalogue_digest"),
        "app": {k: app.get(k) for k in ("package", "min_sdk", "target_sdk")},
        "counts": {
            "rows": len(rows_all),
            "rows_hidden": sum(bool(r.get("hidden_by_default")) for r in rows_all),
            "likely_collected": statuses.count("likely_collected"),
            "may_be_collected": statuses.count("may_be_collected"),
            "possible": statuses.count("possible"),
            "switched_off_in_manifest": statuses.count("switched_off_in_manifest"),
            "call_sites": len(all_sites),
            "call_sites_unattributed": sum(
                _d(c.get("origin")).get("type") == "unattributed" for c in all_sites
            ),
            "sdks": len(section["sdks"]),
            "findings": len(section["findings"]),
        },
        "rows": out_rows,
        "call_sites": [_compact_site(by_id[i], cap) for i in wanted if i in kept_sites],
        "sdks": [
            sdk(s) for s in cap(section["sdks"], CAPS["sdks"]) if isinstance(s, dict)
        ],
        "consent": {
            "verdict": consent.get("verdict"),
            "cmps": [
                {k: _d(c).get(k) for k in ("id", "name", "confidence")}
                for c in cap(consent.get("cmps"), CAPS["cmps"])
            ],
            "tcf": io(consent.get("tcf")),
            "gpp": io(consent.get("gpp")),
            "us_privacy": io(consent.get("us_privacy")),
            "google_additional_consent": consent.get("google_additional_consent"),
            "controls": [
                {
                    "api_id": _d(c).get("api_id"),
                    "label": _d(c).get("label"),
                    "origin": _d(c).get("origin"),
                    "call_site_count": len(_l(_d(c).get("call_site_ids"))),
                }
                for c in cap(consent.get("controls"), small)
            ],
        },
        "manifest_flags": [
            {k: _d(f).get(k) for k in ("key", "sdk_id", "value", "state", "effect")}
            for f in cap(section.get("manifest_flags"), CAPS["flags"])
        ],
        "findings": findings,
        "compliance_refs": refs,
        "coverage": {
            **{k: coverage.get(k) for k in _COVERAGE_KEEP},
            "secondary_code": cap(coverage.get("secondary_code"), small),
            "code_outside_dex": cap(coverage.get("code_outside_dex"), small),
            "notes": cap(coverage.get("notes"), CAPS["notes"]),
            **coverage_new,
        },
    }
    out, clipped = _clip_strings(out)
    out["truncated"] = truncated or clipped
    return _fit(out)


def _is_supported(schema: Any) -> bool:
    """``schema_version`` is exactly the int 1 (not ``True``, not ``"1"``)."""
    return type(schema) is int and schema == SUPPORTED_SCHEMA


def meta_bytes(summary: Any) -> int:
    """Bytes of ``summary`` as written in meta.json (indent 2, nested)."""
    doc = {"insight": {"summary": {SECTION_KEY: summary}}}
    return len(json.dumps(doc, indent=2, ensure_ascii=False).encode())


def _clip_strings(value: Any) -> tuple[Any, bool]:
    """Every string cut to ``CAPS["string"]`` characters; ``(value, cut)``."""
    limit = CAPS["string"]
    if isinstance(value, str):
        if len(value) > limit:
            return value[: limit - 1] + "…", True
        return value, False
    if isinstance(value, dict):
        out, cut = {}, False
        for k, v in value.items():
            out[k], c = _clip_strings(v)
            cut = cut or c
        return out, cut
    if isinstance(value, list):
        items, cut = [], False
        for v in value:
            item, c = _clip_strings(v)
            items.append(item)
            cut = cut or c
        return items, cut
    return value, False


def _fit(out: dict[str, Any]) -> dict[str, Any]:
    """Enforce :data:`SIZE_LIMIT`: drop the call sites' origin evidence and
    the SDKs' source-file names, then the call sites, then the rows'
    evidence, then their origins; as a last resort a stub that says so.
    """
    if meta_bytes(out) <= SIZE_LIMIT:
        return out
    out["truncated"] = True
    for site in out["call_sites"]:
        if "origin_evidence" in site:
            site["origin_evidence"] = []
    for sdk in out["sdks"]:
        if "source_files" in sdk:
            sdk["source_files"] = []
    if meta_bytes(out) <= SIZE_LIMIT:
        return out
    out["call_sites"] = []
    for row in out["rows"]:
        row["call_site_ids"] = []
    if meta_bytes(out) <= SIZE_LIMIT:
        return out
    for row in out["rows"]:
        row["evidence"] = []
    if meta_bytes(out) <= SIZE_LIMIT:
        return out
    for row in out["rows"]:
        row["origins"] = []
    if meta_bytes(out) <= SIZE_LIMIT:
        return out
    return {
        "summary_version": SUMMARY_VERSION,
        "schema_version": out.get("schema_version"),
        "status": "failure",
        "errors": ["the privacy summary is over the size limit"],
    }


def _compact_evidence(e: dict[str, Any]) -> dict[str, Any]:
    out = {k: e[k] for k in _EVIDENCE_KEEP if k in e}
    if "origin" in e:
        out["origin"] = _origin_word(e["origin"])
    return out


def _compact_site(c: dict[str, Any], cap: Any) -> dict[str, Any]:
    o = _d(c.get("origin"))
    caller = _d(c.get("caller"))
    out = {
        "id": c.get("id"),
        "api_id": c.get("api_id"),
        "api_label": c.get("api_label"),
        "match": c.get("match"),
        "caller": _dotted(caller.get("class"), caller.get("method")),
        "origin": _origin_word(o),
        "origin_sdk_id": o.get("sdk_id"),
        "origin_confidence": o.get("confidence"),
        "reachability": c.get("reachability"),
        "uri": _d(c.get("uri_evidence")).get("value"),
        "permission_satisfied": _d(c.get("permission")).get("satisfied"),
        "effective_for_app": _d(c.get("api_level")).get("effective_for_app"),
        "confidence": c.get("confidence"),
        "evidence_kind": c.get("evidence_kind"),
    }
    # Insight 2.2.0 additions, only when the section has them.
    if "evidence" in o:
        out["origin_rule"] = o.get("rule")
        out["origin_evidence"] = [
            str(e) for e in cap(o.get("evidence"), CAPS["origin_evidence"])
        ]
    if "bridge" in c:
        bridge = c.get("bridge")
        out["bridge"] = (
            {
                "kind": bridge.get("kind"),
                "entry": java_name(str(bridge.get("entry") or "")),
                "name_in_bundle": bridge.get("name_in_bundle"),
            }
            if isinstance(bridge, dict)
            else None
        )
    return out


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------

#: Words of the ``no_insight`` state (the same hint as TRACKERS & SDKs).
NO_INSIGHT_WORDS = "press a to run static analysis (cached per APK)"
NOT_ANALYSED_WORDS = "privacy not analysed in the last static analysis"
#: Status of the stub kept for a section Sandroid could not read.
UNREADABLE = "unreadable"
UNREADABLE_WORDS = "the privacy section of the last static analysis could not be read"

_LAYER_LOCK = threading.Lock()
_LAYER_CACHE: bool | None = None


def insight_has_privacy_layer() -> bool:
    """The installed Dexray Insight has the privacy layer (cached).

    Looks for ``dexray_insight/modules/privacy_analysis`` next to the package
    without importing Insight (importing it loads androguard).
    """
    global _LAYER_CACHE
    with _LAYER_LOCK:
        if _LAYER_CACHE is not None:
            return _LAYER_CACHE
        found = False
        try:
            spec = importlib.util.find_spec("dexray_insight")
            locations = list(spec.submodule_search_locations or []) if spec else []
            found = any(
                (Path(loc) / "modules" / "privacy_analysis").is_dir()
                for loc in locations
            )
        except Exception:
            logger.debug("static privacy: Insight lookup failed", exc_info=True)
        _LAYER_CACHE = found
        return found


def reset_privacy_layer_cache() -> None:
    """Forget :func:`insight_has_privacy_layer`'s answer (tests)."""
    global _LAYER_CACHE
    with _LAYER_LOCK:
        _LAYER_CACHE = None


def summary_of(static: Any) -> dict[str, Any] | None:
    """The cached summary of a :class:`StaticOverview` (or None)."""
    insight = getattr(static, "insight", None) if static is not None else None
    section = insight.get(SECTION_KEY) if isinstance(insight, dict) else None
    return section if isinstance(section, dict) else None


def privacy_state(static: Any) -> tuple[str, str]:
    """``(state, words)`` of a :class:`StaticOverview` (design §4.4).

    States: ``no_insight``, ``not_analysed``, ``unreadable``, ``failed``,
    ``unsupported``,
    ``analysed``. The words are the sentence a view shows for that state
    (for ``analysed``: ``""``, or "partial: <errors>").
    """
    insight = getattr(static, "insight", None) if static is not None else None
    if not isinstance(insight, dict):
        return "no_insight", NO_INSIGHT_WORDS
    summary = insight.get(SECTION_KEY)
    if not isinstance(summary, dict):
        meta = getattr(static, "meta", None)
        info = _d(_d(meta).get("insight"))
        if info.get("privacy_layer") is True:
            why = "; it was switched off in that run"
        elif insight_has_privacy_layer():
            why = "; press a to analyse again"
        else:
            why = (
                "; it needs a Dexray Insight with the privacy layer "
                "(the installed one has none)"
            )
        return "not_analysed", NOT_ANALYSED_WORDS + why
    return state_of_summary(summary)


def state_of_summary(summary: dict[str, Any]) -> tuple[str, str]:
    """``(state, words)`` of a summary dict (never ``no_insight``)."""
    errors = [str(e) for e in _l(summary.get("errors")) if e]
    if summary.get("status") == UNREADABLE:
        return "unreadable", UNREADABLE_WORDS
    if summary.get("status") == "failure":
        first = errors[0] if errors else "no reason given"
        return "failed", f"privacy analysis failed: {first}; press a to retry"
    schema = summary.get("schema_version")
    version = summary.get("summary_version")
    if type(version) is int and version > SUMMARY_VERSION:
        return (
            "unsupported",
            f"privacy summary from a newer Sandroid (summary {version}); "
            "update Sandroid",
        )
    if not _is_supported(schema):
        if type(schema) is int and schema > SUPPORTED_SCHEMA:
            words = f"privacy section from a newer Dexray Insight (format {schema})"
            return "unsupported", words + "; update Sandroid"
        return "unsupported", "privacy section in an unknown format"
    if code_analysed(summary) is False:  # never "0 found": nothing was looked at
        return "analysed", NO_CODE_WORDS
    if summary.get("status") == "partial":
        return "analysed", "partial: " + ("; ".join(errors[:3]) or "some steps failed")
    return "analysed", ""


def unreadable_stub(results: Any) -> dict[str, Any] | None:
    """What meta.json keeps when Insight wrote a privacy section that
    :func:`privacy_summary` could not read (``None`` when there is none:
    the key is absent or null).
    """
    section = _section_of(results)
    if section is None:
        return None
    schema = section.get("schema_version") if isinstance(section, dict) else None
    return {
        "summary_version": SUMMARY_VERSION,
        "schema_version": schema if type(schema) is int else None,
        "status": UNREADABLE,
        "errors": ["Sandroid could not read the privacy section"],
    }


def report_words(words: str) -> str:
    """State words without the TUI's key hint (``; press a ...``), for the
    report and the AI tool.
    """
    return re.sub(r";\s*press a\b.*$", "", str(words or "")).strip()


# ---------------------------------------------------------------------------
# shared wording
# ---------------------------------------------------------------------------


def sdk_names(summary: dict[str, Any]) -> dict[str, str]:
    """``{sdk id: display name}`` of a summary's SDKs."""
    return {
        str(s.get("id")): str(s.get("name") or s.get("id"))
        for s in _l(summary.get("sdks"))
        if isinstance(s, dict) and s.get("id")
    }


def sites_by_id(summary: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """``{call site id: compact site}`` of a summary."""
    return {
        str(c.get("id")): c
        for c in _l(summary.get("call_sites"))
        if isinstance(c, dict) and c.get("id")
    }


def via_text(summary: dict[str, Any], row: dict[str, Any]) -> tuple[str, bool]:
    """The "via" words of a row and whether it is SDK documentation only.

    ``Adjust, Braze, unattributed · 4 call sites · AD_ID``; a row known only
    from SDK documentation reads ``Google Mobile Ads (AdMob) (SDK documents
    collection)``.
    """
    names = sdk_names(summary)
    origins = [o for o in _l(row.get("origins")) if isinstance(o, dict)]
    words: list[str] = []
    for o in origins:
        if o.get("type") == "app":
            word = "app"
        elif o.get("type") == "sdk":
            word = str(o.get("name") or names.get(str(o.get("sdk_id"))) or "SDK")
        elif o.get("type") == "library":
            word = str(o.get("name") or "library")
        else:
            word = "unattributed"
        if word not in words:
            words.append(word)
    documented = False
    collecting = [names.get(str(s), str(s)) for s in _l(row.get("sdks_collecting"))]
    if not words and collecting:
        words = [", ".join(collecting) + " (SDK documents collection)"]
        documented = True
    parts = [", ".join(words)] if words else []
    n = row.get("call_site_count")
    if isinstance(n, int) and n > 0:
        parts.append(f"{n} call site" + "s" * (n != 1))
    perms = [short_permission(p) for p in _l(row.get("permissions"))]
    if perms:
        parts.append(
            ", ".join(perms[:2]) + (f" +{len(perms) - 2}" if len(perms) > 2 else "")
        )
    if not documented and collecting and row.get("status") == "likely_collected":
        # The row is SDK-documented: name the SDKs, not only the code origins.
        parts.append("documented by " + ", ".join(collecting))
    return " · ".join(parts) or "—", documented


def call_site_line(site: dict[str, Any]) -> str:
    """``Adjust · com.adjust.sdk.Reflection.getAdvertisingId ·
    AdvertisingIdClient.getAdvertisingIdInfo · reached from app code · medium``.
    """
    return " · ".join(
        [
            origin_display(site.get("origin")),
            str(site.get("caller") or "?"),
            str(site.get("api_label") or site.get("api_id") or "?"),
            reach_text(site),
            str(site.get("confidence") or "?"),
        ]
    )


def reach_text(site: dict[str, Any]) -> str:
    """A call site's reachability in words; a bridge entry names its bridge
    (``callable from React Native (JavaScript)``).
    """
    bridge = site.get("bridge")
    if site.get("reachability") == "bridge_entry" and isinstance(bridge, dict):
        kind = bridge.get("kind")
        if str(kind) in BRIDGE_WORDS:
            return f"callable from {BRIDGE_WORDS[str(kind)]}"
        return f"{REACHABILITY_WORDS['bridge_entry']} ({OTHER} bridge)"
    return word_of(REACHABILITY_WORDS, site.get("reachability"))


def bridge_line(site: dict[str, Any]) -> str | None:
    """``co.a.RNModule.getUniqueId · callable from React Native (JavaScript)
    · the method name is in the app's JavaScript bundle`` (``None`` without
    a bridge).
    """
    bridge = site.get("bridge")
    if not isinstance(bridge, dict):
        return None
    parts = [str(bridge.get("entry") or site.get("caller") or "?")]
    kind = str(bridge.get("kind"))
    where = BRIDGE_WORDS.get(kind)
    parts.append(
        f"callable from {where}"
        if where
        else f"{REACHABILITY_WORDS['bridge_entry']} ({OTHER} bridge)"
    )
    bundle = "Dart code (libapp.so)" if kind == "flutter" else "JavaScript bundle"
    found = bridge.get("name_in_bundle")
    if found is True:
        parts.append(f"the method name is in the app's {bundle}")
    elif found is False:
        parts.append(f"the method name was not found in the app's {bundle}")
    return " · ".join(parts)


_ORIGIN_EVIDENCE_WORDS: dict[str, str] = {
    "prefix": "package prefix {}",
    "namespace": "app package {}",
    "references": "refers to {}",
    "resources": "uses the app's resources {}",
    "source_file": "source file {}",
    "registrar": "registrar {}",
    "component_package": "manifest entry package {}",
    "package": "package {}",
}


def origin_evidence_words(item: Any) -> str:
    """One ``origin.evidence`` string in words (free text stays as it is):
    ``references:Lio/a/App;`` -> ``refers to io.a.App``.
    """
    text = str(item or "")
    key, sep, value = text.partition(":")
    if text == "wrapper":
        return "pass-through helper"
    if text == "callers:only_sdk":
        return "only the SDK's code calls it"
    if key == "string_anchors" and sep:
        where, _s, n = value.partition(":")
        count = int(n) if n.isdigit() else None
        noun = "string" + "s" * (count != 1)
        place = "class" if where == "class" else "package"
        return f"{count if count is not None else 'some'} SDK {noun} in the {place}"
    if sep and key in _ORIGIN_EVIDENCE_WORDS:
        return _ORIGIN_EVIDENCE_WORDS[key].format(java_name(value))
    return text


def origin_reason(site: dict[str, Any]) -> str | None:
    """Why a call site has its origin: ``named from the class's source-file
    name: source file OneSignal.java``. ``None`` for a summary without the
    rule (Insight before 2.2.0).
    """
    if "origin_rule" not in site:
        return None
    words = word_of(ORIGIN_RULE_WORDS, site.get("origin_rule"))
    ev = [origin_evidence_words(e) for e in _l(site.get("origin_evidence")) if e]
    return f"{words}: {'; '.join(ev)}" if ev else words


def detection_text(sdk: dict[str, Any]) -> str | None:
    """How an SDK was found: ``its package prefix, its own strings,
    source-file names of renamed classes (Branch.java +3)``. ``None`` for a
    summary without detection (Insight before 2.2.0).
    """
    kinds: list[str] = []
    for kind in _l(sdk.get("detected_by")):
        word = DETECTION_WORDS.get(str(kind), OTHER)
        if word not in kinds:
            kinds.append(word)
    if not kinds:
        return None
    text = ", ".join(kinds)
    files = [str(f) for f in _l(sdk.get("source_files")) if f]
    n = sdk.get("source_file_count")
    n = n if type(n) is int and n >= len(files) else len(files)
    if files:
        more = f" +{n - 1}" if n > 1 else ""
        text += f" ({files[0]}{more})"
    return text


def code_analysed(summary: dict[str, Any] | None) -> bool | None:
    """``coverage.code_analysed`` (``None`` when the summary does not say)."""
    value = _d(_d(summary).get("coverage")).get("code_analysed")
    return value if isinstance(value, bool) else None


def reductions(summary: dict[str, Any] | None) -> list[str]:
    """``coverage.reduced_by`` in short words (unknown values: "other")."""
    out: list[str] = []
    for r in _l(_d(_d(summary).get("coverage")).get("reduced_by")):
        word = word_of(REDUCTION_WORDS, r)
        if word not in out:
            out.append(word)
    return out


def coverage_short(summary: dict[str, Any] | None) -> str | None:
    """The coverage warning for a section band (``None``: nothing to say):
    ``coverage reduced: React Native (JavaScript) code``.
    """
    words = [w for w in reductions(summary) if w != REDUCTION_WORDS["no_dex"]]
    if code_analysed(summary) is False:
        return "no code analysed" + (f", also {', '.join(words)}" if words else "")
    return f"coverage reduced: {', '.join(words)}" if words else None


def coverage_caveats(summary: dict[str, Any] | None) -> list[str]:
    """The section-wide coverage caveats as plain sentences: the reductions
    and the left-out reads of the app's own data (``[]``: none).
    """
    coverage = _d(_d(summary).get("coverage"))
    out: list[str] = []
    if code_analysed(summary) is False and "no_dex" not in _l(
        coverage.get("reduced_by")
    ):
        out.append(REDUCTION_DETAIL["no_dex"])
    for r in _l(coverage.get("reduced_by")):
        key = str(r)
        if key in REDUCTION_DETAIL:
            sentence = REDUCTION_DETAIL[key]
        elif key in REDUCTION_WORDS:
            sentence = (
                f"{REDUCTION_WORDS[key]} was not analysed; evidence in it can "
                "be missing."
            )
            sentence = sentence[0].upper() + sentence[1:]
        else:
            sentence = f"Coverage is reduced ({OTHER}: {key})."
        if sentence not in out:
            out.append(sentence)
    n = coverage.get("own_data_reads_skipped")
    if type(n) is int and n > 0:
        out.append(
            f"{n} call{'s' * (n != 1)} that can only read the app's own data "
            "(its own accounts, intents to itself) "
            f"{'were' if n != 1 else 'was'} left out."
        )
    return out


def consent_text(summary: dict[str, Any]) -> str:
    """The consent verdict in words (``consent SDK found (OneTrust)``)."""
    consent = _d(summary.get("consent"))
    verdict = consent.get("verdict")
    words = word_of(CONSENT_WORDS, verdict)
    cmps = [str(_d(c).get("name") or _d(c).get("id")) for c in _l(consent.get("cmps"))]
    if verdict == "cmp_detected" and cmps:
        words += f" ({', '.join(cmps)})"
    return words


# ---------------------------------------------------------------------------
# the may/does join
# ---------------------------------------------------------------------------


def from_package(hit: Any, package: str | None) -> bool | None:
    """The hit came from ``package`` (True), another app (False) or an app
    that is not known (None; also without a package).

    A deliberate copy of ``sandroid.tui.widgets.identity_lens.from_app`` (a
    service must not import a widget module); keep the two in sync.
    """
    src = getattr(hit, "source", None) or {}
    if src.get("type") == "file":
        sender = str(src.get("package") or "")
    else:
        sender = str(src.get("app") or "")
    if not package or not sender:
        return None
    return package in sender.split(",")


def kind_of_marker(marker_id: str, vid_kinds: dict[str, str] | None = None) -> str:
    """The value kind of a marker id.

    ``world.<kind>.<sha>`` -> ``world:<kind>``; ``contacts.<i>.<field>`` (and
    ``calls.`` / ``sms.``) -> the list; else the profile value id
    (``android_id@pkg`` -> ``android_id``, ``gps.latitude`` -> ``gps``)
    resolved through ``vid_kinds``, with the id itself as the fallback.
    """
    mid = str(marker_id or "")
    if mid.startswith("world."):
        parts = mid.split(".")
        if len(parts) >= 2 and parts[1]:
            return f"world:{parts[1]}"
    for prefix in _LIST_PREFIXES:
        if mid.startswith(prefix + "."):
            return prefix
    vid = mid.split("@", 1)[0].split(".", 1)[0]
    return (vid_kinds or {}).get(vid) or vid


def kind_of_hit(hit: Any, vid_kinds: dict[str, str] | None = None) -> str | None:
    """The value kind of a privacy-scan hit (see :func:`kind_of_marker`)."""
    mid = getattr(hit, "marker_id", None)
    return kind_of_marker(mid, vid_kinds) if mid else None


def types_of_kind(kind: str | None, approx: bool = False) -> tuple[str, ...]:
    """Data safety types of a value kind (``()`` for none)."""
    if kind is None:
        return ()
    if kind == "gps":
        return (_APPROX,) if approx else (_PRECISE,)
    return DATA_TYPE_OF_KIND.get(kind, ())


def observable_types(
    marker_ids: Any, vid_kinds: dict[str, str] | None = None
) -> frozenset[str]:
    """Data safety types a seeded profile can show at runtime."""
    out: set[str] = set()
    for mid in marker_ids or ():
        kind = kind_of_marker(str(mid), vid_kinds)
        out.update(types_of_kind(kind))
        if kind == "gps":
            out.add(_APPROX)  # a rounded coordinate counts too
    return frozenset(out)


@dataclass(frozen=True)
class Seen:
    """What the privacy scan saw for one Data safety type.

    Attributes:
        state: ``sent``, ``stored``, ``profile_off``, ``no_profile_value``,
            ``not_seen`` (the report adds ``not_checked``).
        recipients: ``(label or host, party)`` of the sent hits, in time order.
        sdk_match: Row SDK ids whose recipient labels (or names) match a
            recipient.
        hit_count: Hit records of the app for this type.
        first_at: The first hit's time (epoch s).
        marker_ids: Marker ids of the hits (ids only, never values).
    """

    state: str
    recipients: tuple[tuple[str, str], ...] = ()
    sdk_match: tuple[str, ...] = ()
    hit_count: int = 0
    first_at: float | None = None
    marker_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["recipients"] = [list(r) for r in self.recipients]
        data["sdk_match"] = list(self.sdk_match)
        data["marker_ids"] = list(self.marker_ids)
        return data


@dataclass
class RuntimeSnapshot:
    """The runtime side of the join, read off the UI thread.

    Attributes:
        hits: Privacy-scan hits of the package (the active profile's).
        observable: Data safety types the active profile can show.
        scan_active: The privacy scan runs (a profile is active).
        vid_kinds: ``{profile value id: value kind}``.
    """

    hits: list[Any] = field(default_factory=list)
    observable: frozenset[str] = frozenset()
    scan_active: bool = False
    vid_kinds: dict[str, str] = field(default_factory=dict)


def runtime_snapshot(package: str | None) -> RuntimeSnapshot:
    """Hits, observable types, scan state and value kinds (never raises).

    Worker thread: the active profile may be read from disk.
    """
    snap = RuntimeSnapshot()
    hits: list[Any] = []
    try:
        from sandroid.services.privacy_scan import get_privacy_scan_service

        privacy = get_privacy_scan_service()
        hits = list(privacy.hits())
        snap.scan_active = bool(privacy.is_active)
    except Exception:
        logger.debug("static privacy: no privacy scan service", exc_info=True)
    fp: str | None = None
    marker_ids: list[str] = []
    try:
        from sandroid.services.identity import get_identity_service

        ident = get_identity_service()
        active = ident.active_markers(load=False)
        if active:
            fp = active[0] or None
            marker_ids = [str(m.id) for m in active[1]]
        try:
            profile = ident.active_profile()
        except Exception:
            profile = None
        values = getattr(profile, "values", None)
        if isinstance(values, dict):
            snap.vid_kinds = {
                str(vid): str(getattr(vs, "kind", "") or vid)
                for vid, vs in values.items()
                if getattr(vs, "enabled", True)
            }
    except Exception:
        logger.debug("static privacy: no identity service", exc_info=True)
    if fp:
        hits = [h for h in hits if getattr(h, "fp", "") in ("", fp)]
    snap.hits = [h for h in hits if from_package(h, package) is True]
    snap.observable = observable_types(marker_ids, snap.vid_kinds)
    return snap


def row_sdks(row: dict[str, Any] | None) -> list[str]:
    """SDK ids a row names: ``sdks_collecting``, SDK origins and the sharing
    hint's SDKs (first appearance order).
    """
    row = _d(row)
    out: list[str] = []
    ids = [
        *_l(row.get("sdks_collecting")),
        *(
            _d(o).get("sdk_id")
            for o in _l(row.get("origins"))
            if _d(o).get("type") == "sdk"
        ),
        *_l(_d(row.get("sharing_hint")).get("sdk_ids")),
    ]
    for sid in ids:
        if sid and str(sid) not in out:
            out.append(str(sid))
    return out


def _rows(summary: dict[str, Any] | None) -> list[dict[str, Any]]:
    return [r for r in _l(_d(summary).get("rows")) if isinstance(r, dict)]


def join(
    summary: dict[str, Any] | None,
    hits: Any,
    package: str | None,
    observable: Any,
    scan_active: bool,
    vid_kinds: dict[str, str] | None = None,
) -> dict[str, Seen]:
    """One :class:`Seen` per data type of the summary rows and of the hits.

    Only ``sent`` and ``stored`` hits from ``package`` count (``received``
    never does). The first matching state wins: sent, stored, profile off
    (no scan), no profile value (the type is not observable), not seen.
    """
    observable = frozenset(observable or ())
    rows = {str(r.get("data_type")): r for r in _rows(summary)}
    sdks = {
        str(s.get("id")): s
        for s in _l(_d(summary).get("sdks"))
        if isinstance(s, dict) and s.get("id")
    }
    buckets: dict[str, list[Any]] = {}
    for hit in hits or ():
        if getattr(hit, "direction", None) not in ("sent", "stored"):
            continue
        if from_package(hit, package) is not True:
            continue
        kind = kind_of_hit(hit, vid_kinds)
        for dt in types_of_kind(kind, bool(getattr(hit, "approx", False))):
            buckets.setdefault(dt, []).append(hit)
    out: dict[str, Seen] = {}
    for dt in [*rows, *(t for t in buckets if t not in rows)]:
        found = sorted(buckets.get(dt, ()), key=lambda h: getattr(h, "t", None) or 0.0)
        sent = [h for h in found if h.direction == "sent"]
        stored = [h for h in found if h.direction == "stored"]
        first = min((h.t for h in found if h.t is not None), default=None)
        markers = tuple(sorted({str(h.marker_id) for h in found}))
        if sent:
            recipients: list[tuple[str, str]] = []
            for h in sent:
                rcpt = getattr(h, "recipient", None) or {}
                src = getattr(h, "source", None) or {}
                label = str(
                    rcpt.get("label")
                    or rcpt.get("host")
                    or src.get("host")
                    or "unknown"
                )
                pair = (label, str(rcpt.get("party") or "unknown"))
                if pair not in recipients:
                    recipients.append(pair)
            matched: list[str] = []
            for sid in row_sdks(rows.get(dt)):
                sdk = _d(sdks.get(sid))
                labels = {str(x) for x in _l(sdk.get("recipient_labels"))}
                name = str(sdk.get("name") or "").lower()
                for label, _party in recipients:
                    if label in labels or (name and label.lower() == name):
                        if sid not in matched:
                            matched.append(sid)
            out[dt] = Seen(
                "sent", tuple(recipients), tuple(matched), len(found), first, markers
            )
        elif stored:
            out[dt] = Seen("stored", (), (), len(found), first, markers)
        elif not scan_active:
            out[dt] = Seen("profile_off")
        elif dt not in observable:
            out[dt] = Seen("no_profile_value")
        else:
            out[dt] = Seen("not_seen")
    return out


def seen_words(seen: Seen | None) -> tuple[str, str]:
    """``(words, tone)`` of the seen cell; tone ``warn``, ``accent`` or ``dim``.

    Runtime words describe observed hits ("sent to Adjust").
    """
    if seen is None:
        return "not checked", "dim"
    if seen.state == "sent":
        third = [label for label, party in seen.recipients if party == "third"]
        if third:
            return "sent to " + ", ".join(third), "warn"
        if seen.recipients and all(p == "first" for _l_, p in seen.recipients):
            return "sent, first party", "accent"
        labels = [label for label, _p in seen.recipients]
        return "sent to " + ", ".join(labels or ["unknown"]), "accent"
    if seen.state == "stored":
        return "stored on device", "accent"
    return {
        "profile_off": "profile off",
        "no_profile_value": "no profile value",
        "not_seen": "not seen",
        "not_checked": "not checked",
    }.get(seen.state, seen.state), "dim"


def synthetic_types(summary: dict[str, Any] | None, seen: dict[str, Seen]) -> list[str]:
    """Types seen leaving or stored at runtime without a static row."""
    rows = {str(r.get("data_type")) for r in _rows(summary)}
    return [
        dt for dt, s in seen.items() if dt not in rows and s.state in ("sent", "stored")
    ]


def category_index(category: Any) -> int:
    """Position of a category id in :data:`CATEGORY_ORDER` (unknown: last)."""
    try:
        return CATEGORY_ORDER.index(str(category))
    except ValueError:
        return len(CATEGORY_ORDER)


def _report_site(site: dict[str, Any]) -> dict[str, Any]:
    """A call site for the report and the AI tool (plain words added)."""
    out = {
        k: site.get(k)
        for k in ("id", "api_label", "caller", "origin", "reachability", "confidence")
    }
    out["reachability_words"] = reach_text(site)
    reason = origin_reason(site)
    if reason is not None:
        out["origin_reason"] = reason
    bridge = bridge_line(site)
    if bridge is not None:
        out["bridge"] = bridge
    if site.get("evidence_kind") == "user_mediated_intent":
        out["evidence"] = EVIDENCE_WORDS["user_mediated_intent"]
    return out


def report_rows(
    summary: dict[str, Any] | None,
    seen: dict[str, Seen] | None,
    *,
    max_sites: int | None = None,
) -> list[dict[str, Any]]:
    """The rows as plain dicts for the report and the AI tool.

    Static rows in summary order, then a "not found" row for each type seen
    at runtime only (in category order). ``max_sites`` caps the call sites
    listed per row (``None``: all the summary has).
    """
    seen = seen or {}
    summary = _d(summary)
    names = sdk_names(summary)
    sites = sites_by_id(summary)
    out: list[dict[str, Any]] = []
    for row in _rows(summary):
        dt = str(row.get("data_type"))
        via, _documented = via_text(summary, row)
        words, _tone = seen_words(seen.get(dt))
        ids = [i for i in _l(row.get("call_site_ids")) if i in sites]
        if max_sites is not None:
            ids = ids[:max_sites]
        hint = _d(row.get("sharing_hint"))
        s = seen.get(dt)
        caveat = row.get("coverage_caveat")
        out.append(
            {
                "data_type": dt,
                "label": row.get("label") or LABELS.get(dt, (dt, ""))[0],
                "category_label": row.get("category_label")
                or LABELS.get(dt, ("", OTHER))[1],
                "static": word_of(STATUS_WORDS, row.get("status")),
                "status": row.get("status"),
                "confidence": row.get("confidence"),
                "hidden_by_default": bool(row.get("hidden_by_default")),
                "via": via,
                "sdks": [names.get(i, i) for i in row_sdks(row)],
                "permissions": list(_l(row.get("permissions"))),
                "call_site_count": row.get("call_site_count") or 0,
                "call_sites": [_report_site(sites[i]) for i in ids],
                "coverage_caveat": str(caveat) if caveat else None,
                "sharing": hint.get("value") if hint else None,
                "seen": words,
                "seen_state": s.state if s is not None else "not_checked",
                "recipients": [r[0] for r in s.recipients] if s is not None else [],
                "sdk_match": [names.get(i, i) for i in s.sdk_match] if s else [],
            }
        )
    extra = synthetic_types(summary, seen)
    extra.sort(key=lambda dt: (category_index(dt.split(".", 1)[0]), dt))
    for dt in extra:
        s = seen[dt]
        label, category_label = LABELS.get(dt, (dt, OTHER))
        out.append(
            {
                "data_type": dt,
                "label": label,
                "category_label": category_label,
                "static": NOT_FOUND_WORDS,
                "status": None,
                "confidence": None,
                "hidden_by_default": False,
                "via": "—",
                "sdks": [],
                "permissions": [],
                "call_site_count": 0,
                "call_sites": [],
                "coverage_caveat": None,
                "sharing": None,
                "seen": seen_words(s)[0],
                "seen_state": s.state,
                "recipients": [r[0] for r in s.recipients],
                "sdk_match": [],
            }
        )
    return out


__all__ = [
    "BRIDGE_WORDS",
    "CAPS",
    "CATEGORY_ORDER",
    "COLLECTS_STATUS_WORDS",
    "CONSENT_DETAIL",
    "CONSENT_WORDS",
    "DATA_TYPE_OF_KIND",
    "DETECTION_WORDS",
    "DISCLAIMER",
    "EVIDENCE_WORDS",
    "LABELS",
    "NOT_FOUND_WORDS",
    "NO_CODE_WORDS",
    "ORIGIN_RULE_WORDS",
    "REACHABILITY_WORDS",
    "REDUCTION_DETAIL",
    "REDUCTION_WORDS",
    "SECTION_KEY",
    "SHARING_REASONS",
    "SIZE_LIMIT",
    "STATUS_WORDS",
    "SUMMARY_VERSION",
    "SUPPORTED_SCHEMA",
    "RuntimeSnapshot",
    "Seen",
    "bridge_line",
    "call_site_line",
    "code_analysed",
    "consent_text",
    "coverage_caveats",
    "coverage_short",
    "detection_text",
    "from_package",
    "insight_has_privacy_layer",
    "java_name",
    "join",
    "kind_of_hit",
    "kind_of_marker",
    "observable_types",
    "origin_evidence_words",
    "origin_reason",
    "privacy_state",
    "privacy_summary",
    "reach_text",
    "reductions",
    "report_rows",
    "reset_privacy_layer_cache",
    "row_sdks",
    "runtime_snapshot",
    "seen_words",
    "state_of_summary",
    "summary_of",
    "synthetic_types",
    "types_of_kind",
    "via_text",
]
