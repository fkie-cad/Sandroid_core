"""An in-memory stand-in for the privacy scan service (lens tests).

``FakePrivacy`` has the query API the lenses use (``hits*``, ``has_hits``,
``has_flow_hits`` / ``has_file_hits``, ``pending_files``, ``rescan``,
``tags_for_*``, ``add_listener``/``remove_listener``, ``is_active``,
``folder``, ``revision``) over a list of real
:class:`~sandroid.services.privacy_scan.HitRecord` s; ``add(hit)`` delivers a
hit to the listeners from a worker thread, like the scan worker does.
``install(monkeypatch, hits)`` patches ``get_privacy_scan_service`` and
registers the fake's row-annotation provider in a fresh registry.

``contract_v22(section)`` turns the shared contract section (Insight's
``privacy_analysis`` before 2.2.0) into one with the 2.2.0 additions
(coverage reductions, row caveats, origin rules and evidence, bridge
entries, a user-mediated intent, the ``consent_controls_only`` verdict, a
``source_file`` detection); ``no_dex=True`` gives a code-less APK.
"""

from __future__ import annotations

import copy
import threading
import time

from sandroid.services import privacy_scan
from sandroid.services.privacy_scan import HitRecord

#: Glyphs the new privacy UI must never draw.
GLYPHS = "■▲◆●✓✗⚑⌁"


class FakePrivacy:
    def __init__(self, hits=(), *, active: bool = True, folder=None) -> None:
        self._hits = list(hits)
        self.is_active = active
        self.listeners: list = []
        self.folder = folder
        self.revision = 0
        #: tags_for_flow calls (tests check rows look up once).
        self.tag_calls = 0
        #: Device paths with kept versions (``has_versions``).
        self.version_paths: set[str] = set()
        #: Files waiting for the privacy pull worker (``pending_files``).
        self.pending = 0
        #: ``rescan`` calls: (serial, package).
        self.rescans: list = []

    def has_versions(self, device_path) -> bool:
        from sandroid.core.adb_utils import canonical_device_path

        return canonical_device_path(device_path) in self.version_paths

    def has_hits(self) -> bool:
        return bool(self._hits)

    def has_flow_hits(self) -> bool:
        return any(h.flow_id for h in self._hits)

    def has_file_hits(self) -> bool:
        return any(h.device_path for h in self._hits)

    def pending_files(self) -> int:
        return self.pending

    def rescan(self, serial=None, package=None) -> bool:
        self.rescans.append((serial, package))
        return True

    def hits(self, *, marker_id=None):
        return [h for h in self._hits if marker_id in (None, h.marker_id)]

    def hits_for_flow(self, flow_id):
        return [h for h in self._hits if h.flow_id == flow_id]

    def hits_for_file(self, device_path):
        return [h for h in self._hits if h.device_path == device_path]

    def hits_between(self, t0, t1):
        return [h for h in self._hits if h.t is not None and t0 <= h.t <= t1]

    def hits_for_run(self, scope):
        return privacy_scan.run_hits(self._hits, scope)

    def tags_for_flow(self, flow_id):
        self.tag_calls += 1
        return privacy_scan._tags(self.hits_for_flow(flow_id))

    def tags_for_file(self, device_path):
        return privacy_scan._tags(self.hits_for_file(device_path))

    def add_listener(self, cb) -> None:
        if cb not in self.listeners:
            self.listeners.append(cb)

    def remove_listener(self, cb) -> None:
        if cb in self.listeners:
            self.listeners.remove(cb)

    def add(self, hit) -> None:
        """Record ``hit`` and call the listeners on a worker thread."""
        self._hits.append(hit)
        self.revision += 1
        self._notify(hit)

    def reset(self, hits=(), *, folder=None) -> None:
        """A session switch: replace the records, listeners get ``None``."""
        self._hits = list(hits)
        self.folder = folder
        self.revision += 1
        self._notify(None)

    def _notify(self, hit) -> None:
        listeners = list(self.listeners)

        def run() -> None:
            for cb in listeners:
                cb(hit)

        worker = threading.Thread(target=run, name="privacy-scan-fake")
        worker.start()
        worker.join()


def install(monkeypatch, hits=(), *, active: bool = True, folder=None) -> FakePrivacy:
    """Patch the service getter and register ``fake`` as the ``privacy``
    row-annotation provider in a fresh registry (as ``start_privacy_scan``).
    """
    from sandroid.tui import row_annotations

    fake = FakePrivacy(hits, active=active, folder=folder)
    monkeypatch.setattr(privacy_scan, "get_privacy_scan_service", lambda: fake)
    monkeypatch.setattr(
        row_annotations, "_REGISTRY", row_annotations.RowAnnotationRegistry()
    )
    privacy_scan.register_annotations(fake)
    return fake


def flow_hit(
    flow_id: str,
    label: str = "Advertising ID",
    tag: str = "Ad ID",
    *,
    marker_id: str | None = None,
    party: str = "third",
    recipient: str = "Meta",
    host: str = "graph.facebook.com",
    path: str = "/v19.0/218934/activities",
    part: str = "req.body",
    transform: str = "sha256(lower(value))",
    confidence: str = "high",
    snippet=("event=INSTALL&advertiser_id=", "3b9f0c1d", "&os=android"),
    t: float | None = None,
    tl_seq: int | None = None,
    net_seq: int | None = None,
    direction: str = "sent",
    offsets=(28,),
    app: str = "de.fittrack.pro",
) -> HitRecord:
    return HitRecord(
        v=1,
        at=time.time(),
        t=t if t is not None else time.time(),
        fp="fp1",
        engine=1,
        marker_id=marker_id or label.lower().replace(" ", "_"),
        label=label,
        tag=tag,
        kind="uuid",
        transform=transform,
        confidence=confidence,
        part=part,
        direction=direction,
        count=1,
        offsets=tuple(offsets),
        snippet=tuple(snippet),
        source={
            "type": "flow",
            "flow_id": flow_id,
            "flow_seq": None,
            "net_seq": net_seq,
            "host": host,
            "method": "POST",
            "path": path,
            "app": app,
        },
        recipient={"label": recipient, "party": party, "host": host},
        tl_seq=tl_seq,
        encoded=transform != "value",
    )


def file_hit(
    device_path: str,
    label: str = "Email",
    tag: str = "Email",
    *,
    version: str = "v001_x",
    snippet=('<string name="mail">', "jane.canary@example.org", "</string>"),
    transform: str = "value",
    t: float | None = None,
    tl_seq: int | None = None,
    pull_seq: int | None = None,
    run_id: str | None = None,
) -> HitRecord:
    source = {
        "type": "file",
        "device_path": device_path,
        "version": version,
        "member": device_path.rsplit("/", 1)[-1],
        "pull_seq": pull_seq,
    }
    if run_id:
        source["run_id"] = run_id  # an end-of-run sweep's record
    return HitRecord(
        v=1,
        at=time.time(),
        t=t if t is not None else time.time(),
        fp="fp1",
        engine=1,
        marker_id=label.lower().replace(" ", "_"),
        label=label,
        tag=tag,
        kind="email",
        transform=transform,
        confidence="high",
        part="file:" + device_path.rsplit("/", 1)[-1],
        direction="stored",
        count=1,
        offsets=(10,),
        snippet=tuple(snippet),
        source=source,
        recipient=None,
        tl_seq=tl_seq,
    )


#: Insight's error for an APK without DEX code (2.2.0).
NO_CODE_ERROR = (
    "code: the APK contains no DEX code (for example a configuration split); "
    "only the manifest was analysed"
)
RN_CAVEAT = (
    "Not analysed: React Native (JavaScript) code; evidence for this type can "
    "be missing."
)
OBF_CAVEAT = "1 of 4 call sites are in obfuscated code that no rule could attribute."


def contract_v22(section: dict, *, no_dex: bool = False, rows: bool = True) -> dict:
    """A copy of *section* (old format) with the Insight 2.2.0 additions.

    ``no_dex``: an APK without code (status ``partial``, only the
    permission-only rows, or none with ``rows=False``).
    """
    s = copy.deepcopy(section)
    if no_dex:
        s["status"] = "partial"
        s["errors"] = [NO_CODE_ERROR]
        s["coverage"].update(
            code_analysed=False, reduced_by=["no_dex"], own_data_reads_skipped=0
        )
        caveat = "No DEX code was analysed; only the manifest contributes to this row."
        kept = [r for r in s["data_safety"]["rows"] if r["hidden_by_default"]]
        for r in kept:
            r["coverage_caveat"] = caveat
        s["data_safety"]["rows"] = kept if rows else []
        s["call_sites"] = []
        s["sdks"] = []
        s["findings"] = []
        s["manifest_flags"] = []
        s["consent"].update(verdict="not_applicable", controls=[], cmps=[])
        return s
    s["coverage"].update(
        code_analysed=True,
        reduced_by=["heavy_obfuscation", "react_native"],
        own_data_reads_skipped=17,
    )
    for r in s["data_safety"]["rows"]:
        r["coverage_caveat"] = RN_CAVEAT
        if r["data_type"] == "identifiers.other":
            r["coverage_caveat"] = f"{RN_CAVEAT} {OBF_CAVEAT}"
    origins = {
        "cs-0002": ("source_file", "low", ["source_file:Reflection.java"]),
        "cs-0003": (
            "component_registrar",
            "medium",
            ["registrar:com.braze.BrazeRegistrar"],
        ),
        "cs-0005": ("sdk_prefix", "high", ["prefix:com.adjust.sdk."]),
        "cs-0007": (
            "app_reference",
            "medium",
            [
                "references:Lcom/example/scooter/invite/Invite;",
                "resources:Lcom/example/scooter/R$string;",
            ],
        ),
    }
    for c in s["call_sites"]:
        c["bridge"] = None
        c["origin"]["evidence"] = []
        if c["id"] in origins:
            rule, conf, evidence = origins[c["id"]]
            c["origin"].update(rule=rule, confidence=conf, evidence=evidence)
        elif c["origin"]["rule"] == "app_namespace":
            c["origin"]["evidence"] = ["namespace:com.example.scooter"]
        if c["id"] == "cs-0006":
            c["reachability"] = "bridge_entry"
            c["bridge"] = {
                "kind": "react_native",
                "entry": "Lcom/example/scooter/ride/LocationRepo;->current",
                "name_in_bundle": True,
            }
    s["call_sites"].append(
        {
            **copy.deepcopy(s["call_sites"][5]),
            "id": "cs-0009",
            "api_id": "intent.photo_capture",
            "api_label": "Intent ACTION_IMAGE_CAPTURE (the camera app takes a "
            "photo for the app)",
            "data_types": ["photo_video.photos"],
            "caller": {
                "class": "Lcom/imagepicker/ImagePickerModule;",
                "method": "launchCamera",
                "descriptor": "()V",
                "offset": 12,
            },
            "origin": {
                "type": "library",
                "sdk_id": None,
                "name": "com.imagepicker",
                "confidence": "medium",
                "rule": "third_party_package",
                "via": [],
                "evidence": ["package:com.imagepicker"],
            },
            "reachability": "bridge_entry",
            "bridge": {
                "kind": "flutter",
                "entry": "Lcom/imagepicker/ImagePickerModule;->launchCamera",
                "name_in_bundle": False,
            },
            "evidence_kind": "user_mediated_intent",
            "confidence": "low",
        }
    )
    photos = next(
        r for r in s["data_safety"]["rows"] if r["data_type"] == "photo_video.photos"
    )
    photos["hidden_by_default"] = False
    photos["call_site_count"] = 1
    photos["evidence"].insert(
        0,
        {
            "kind": "user_mediated_intent",
            "confidence": "low",
            "source": "catalogue:intent.photo_capture",
            "api_id": "intent.photo_capture",
            "origin": {"type": "library", "sdk_id": None, "name": "com.imagepicker"},
            "count": 1,
            "call_site_ids": ["cs-0009"],
        },
    )
    adjust = next(x for x in s["sdks"] if x["id"] == "adjust")
    adjust["detection"].append(
        {"kind": "source_file", "value": "Reflection.java", "count": 3}
    )
    s["consent"]["verdict"] = "consent_controls_only"
    return s
