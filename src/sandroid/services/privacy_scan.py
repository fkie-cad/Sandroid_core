"""Privacy scan: find identity-profile marker values in flows and pulled files.

An identity profile seeds distinctive canary values on the device
(:mod:`sandroid.core.privacy_markers` turns them into byte patterns). This
service looks for them wherever captured data lands:

* **Network**: every logged mitmproxy flow, live (a sink on
  :class:`~sandroid.services.tracking_service.NetFlowSource`): the URL, each
  request/response header and both bodies (base64-stored bodies are decoded,
  app-level gzip/zlib/zstd is unpacked up to 1 MiB).
* **Files**: every pulled version of a watched file (main file plus its
  ``-wal``/``-journal``), and an end-of-run sweep of the app's data folders.
* **Monitor writes**: a file the file monitor sees being written, and the
  Files lens shows, is handed to :func:`queue_file`. One serial daemon
  worker (``privacy-pull``) probes the queue: after a quiet period, at most
  once every :data:`FILE_SCAN_MIN_INTERVAL_S` per file and at most
  :data:`FILE_SCAN_RATE` probes a second, it reads the device facts (stat +
  sha256 of the file and its ``-wal``/``-journal``), skips content already
  scanned (coverage key ``look:<path>@<set digest>``) and sets over
  :data:`FILE_CAP`, and copies the rest into a private folder below
  ``privacy/look/`` (:func:`sandroid.core.watch_pull.pull_privacy_probe`).
  Without a hit the copy is deleted (a ledger line only); with a hit the
  records are kept (``version: "quicklook:<sha12>"``) and the copy becomes
  the file's quick-look copy, so the Content tab shows where the values
  are. Never a version.
* **Quick looks**: every quick look (``v``, the AI's) is scanned too, from
  its own hard-linked copy below ``privacy/look/`` (never the shared one the
  next look replaces), also in manual mode.
* **Retro**: when the markers change, the session's existing flows and kept
  versions not yet scanned for that profile are scanned once. Under the same
  profile fingerprint a grown marker set (e.g. the per-app Android IDs an
  apply records) rescans the items already scanned, with the new or changed
  markers only (a delta pass); removed markers just stop being scanned.

``identity.scan`` (:func:`scan_mode`) picks ``auto`` (the above, live) or
``manual``: then no flow or monitor write is scanned live and markers or a
session switch queue no retro pass; :meth:`PrivacyScanService.rescan` (the
Identity lens's Scan now) runs the retro pass and an app-data sweep.
``identity.scan_files`` turns the monitor-write scan off on its own.

One daemon worker (``privacy-scan``) does every scan; callers only enqueue
(``put_nowait``) and never wait. Results go to ``<timeline folder>/privacy/``:
``hits.jsonl`` (one record per item x marker x transform x part) and
``coverage.jsonl`` (one line per scanned item, which keeps retro scans
idempotent). A coverage line names the marker set it scanned for (``set``,
a digest defined once per folder by a ``skip: "markers"`` line listing the
digests of its markers); a line without ``set`` (older records) covers the
item for every marker. A finding that is new for its recipient (network) or file
(storage) also writes one ``privacy/sent`` or ``privacy/stored`` line to the
session timeline; it names the marker, never the value.

The records shown are those of the session timeline's folder: the timeline's
``bound`` doorbell (a session started, resumed or switched) makes the
service drop the old session's records at once and read the new folder's on
the worker, with or without an active profile (:meth:`switch_folder`).
"""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import io
import itertools
import json
import logging
import os
import queue
import re
import sys
import threading
import time
import weakref
import zlib
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from sandroid.core.privacy_markers import (
    CONFIDENCES,
    Marker,
    MarkerHit,
    NeedleSet,
    build_needles,
    snippet,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

logger = logging.getLogger(__name__)

#: Version of the scan engine (marker engine + this scanner). A change makes
#: a retro scan redo every item. 2: coarse coordinate pairs
#: (``coarse(value, n)``, see privacy_markers.COARSE_RADIUS_M).
ENGINE_VERSION = 2
#: Version of the ``hits.jsonl`` / ``coverage.jsonl`` records.
RECORD_VERSION = 1
#: Folder below the timeline folder, and its files.
FOLDER_NAME = "privacy"
HITS_FILE = "hits.jsonl"
COVERAGE_FILE = "coverage.jsonl"

#: Queued items at most; more are dropped (``queue-full`` in the ledger).
QUEUE_MAX = 5_000
#: Haystacks are scanned in chunks of this size, yielding the GIL between.
CHUNK = 256 * 1024
#: Bytes of one file scanned at most (the record says ``truncated``).
FILE_CAP = 32 * 1024 * 1024
#: App-level compressed bodies are unpacked to at most this many bytes.
DECOMPRESS_CAP = 1024 * 1024
#: A live flow's details file is retried this long (the addon writes it
#: after the flows.jsonl line, non-atomically).
DETAIL_RETRY_S = 2.0
#: Only items younger than this get the detail retry.
DETAIL_FRESH_S = 5.0
#: Offsets kept per record.
MAX_OFFSETS = 8
#: Snippet context per side and the longest match shown (chars).
SNIPPET_WIDTH = 28
SNIPPET_MATCH_MAX = 64
#: Minimum seconds between two privacy probes of one file.
FILE_SCAN_MIN_INTERVAL_S = 10.0
#: Quiet seconds after a file's last write before it is probed.
FILE_SCAN_QUIET_S = 1.5
#: Privacy probes per second at most (all files together).
FILE_SCAN_RATE = 2.0
#: Folder below ``privacy/`` of the scan's own file copies.
LOOK_DIR = "look"
#: The ``version`` of a hit found in a quick-look-style copy.
QUICKLOOK_PREFIX = "quicklook:"
#: How long a Play waits for its end-of-run sweep before it seals the run
#: report (the sweep goes on after a timeout).
SWEEP_WAIT_S = 30.0

#: Queue priorities (lower first). A session switch goes before any scan.
PRIO_STOP = -2
PRIO_LOAD = -1
PRIO_NET = 0
PRIO_FILE = 1
PRIO_SWEEP = 2
PRIO_RETRO = 3

#: The per-file probe interval clock (tests replace it).
_clock: Callable[[], float] = time.monotonic

_COMPANIONS = ("-wal", "-journal")
_VERSION_DIR_RE = re.compile(r"^v\d+_")
_PLACES_RE = re.compile(r"(?:round|truncate)\(value, (\d+)\)")
_ENCODED_TOKENS = (
    "md5(",
    "sha1(",
    "sha256(",
    "base64",
    "hex(",
    "utf16(",
    "bytes(",
    "e7(",
    "double_",
)
_GENERIC_TOKENS = frozenset(
    {
        "com",
        "org",
        "net",
        "app",
        "apps",
        "android",
        "mobile",
        "www",
        "the",
        "free",
        "pro",
        "lite",
        "beta",
        "debug",
        "release",
        "client",
        "main",
    }
)
_TWO_PART_TLDS = ("co.uk", "com.au", "co.jp", "com.br", "co.in", "co.kr")
_DIRECTION_RANK = {"sent": 0, "stored": 1, "received": 2}


# ---------------------------------------------------------------------------
# public records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HitRecord:
    """One ``hits.jsonl`` record: a marker found in one part of one item.

    Attributes:
        v: Record version (:data:`RECORD_VERSION`).
        at: When the scan ran (epoch s).
        t: When the item happened (flow start / pull time, epoch s).
        fp: Fingerprint of the identity profile scanned for.
        engine: :data:`ENGINE_VERSION`.
        marker_id: The marker's id.
        label: The marker's label, e.g. ``"Advertising ID"``.
        tag: The marker's short display tag.
        kind: The marker's kind.
        transform: How the value was encoded, e.g. ``"sha256(lower(value))"``.
        confidence: Best confidence of the occurrences.
        part: ``url``, ``req.header:<name>``, ``req.body``,
            ``resp.header:<name>``, ``resp.body`` or ``file:<member>``.
        direction: ``sent``, ``received`` or ``stored``.
        count: Occurrences in this part.
        offsets: Byte offsets of the first :data:`MAX_OFFSETS` occurrences.
        snippet: ``(before, match, after)`` of the first occurrence.
        source: ``{"type": "flow", "flow_id", "flow_seq", "net_seq", "host",
            "method", "path", "app"}`` or ``{"type": "file", "device_path",
            "version", "member", "sha256", "pull_seq", "package"}``.
        recipient: ``{"label", "party", "host", "domain"}`` (flows; None for
            files).
        tl_seq: Seq of the ``privacy/*`` timeline line this record caused.
        new: First time for this (marker, transform, direction, domain) in
            the session (flows) / not in the file's previous version (files).
        echo: A response hit whose marker also appeared in the request.
        truncated: The scanned bytes were capped.
        retro: Found by a retro scan.
        encoded: Hashed or encoded (not a plain spelling of the value).
        approx: A coordinate rounded/truncated below its seeded precision.
        decoded: App-level compression unpacked first (``gzip``...), or None.
        value_key: Digest of the marker's value (not its id, see
            ``_marker_digest``); None in older records.
    """

    v: int
    at: float
    t: float | None
    fp: str
    engine: int
    marker_id: str
    label: str
    tag: str
    kind: str
    transform: str
    confidence: str
    part: str
    direction: str
    count: int
    offsets: tuple[int, ...]
    snippet: tuple[str, str, str]
    source: dict = field(hash=False, compare=False)
    recipient: dict | None = field(default=None, hash=False, compare=False)
    tl_seq: int | None = None
    new: bool = False
    echo: bool = False
    truncated: bool = False
    retro: bool = False
    encoded: bool = False
    approx: bool = False
    decoded: str | None = None
    value_key: str | None = None

    @property
    def flow_id(self) -> str | None:
        """The flow id of a network record (None for files)."""
        return self.source.get("flow_id") if self.source.get("type") == "flow" else None

    @property
    def device_path(self) -> str | None:
        """The device path of a file record (None for flows)."""
        if self.source.get("type") == "file":
            return self.source.get("device_path")
        return None

    def to_json(self) -> dict:
        """The record as written to ``hits.jsonl``."""
        return {
            "v": self.v,
            "at": self.at,
            "t": self.t,
            "fp": self.fp,
            "engine": self.engine,
            "marker_id": self.marker_id,
            "label": self.label,
            "tag": self.tag,
            "kind": self.kind,
            "transform": self.transform,
            "confidence": self.confidence,
            "part": self.part,
            "direction": self.direction,
            "count": self.count,
            "offsets": list(self.offsets),
            "snippet": list(self.snippet),
            "source": self.source,
            "recipient": self.recipient,
            "tl_seq": self.tl_seq,
            "new": self.new,
            "echo": self.echo,
            "truncated": self.truncated,
            "retro": self.retro,
            "encoded": self.encoded,
            "approx": self.approx,
            "decoded": self.decoded,
        } | ({"value_key": self.value_key} if self.value_key else {})

    @classmethod
    def from_json(cls, data: dict) -> HitRecord | None:
        """Parse one ``hits.jsonl`` record (None when malformed)."""
        try:
            snip = list(data.get("snippet") or ("", "", ""))[:3]
            snip += [""] * (3 - len(snip))
            return cls(
                v=int(data.get("v") or RECORD_VERSION),
                at=float(data.get("at") or 0.0),
                t=float(data["t"]) if data.get("t") is not None else None,
                fp=str(data.get("fp") or ""),
                engine=int(data.get("engine") or 0),
                marker_id=str(data["marker_id"]),
                label=str(data.get("label") or data["marker_id"]),
                tag=str(data.get("tag") or data.get("label") or ""),
                kind=str(data.get("kind") or "text"),
                transform=str(data.get("transform") or "value"),
                confidence=str(data.get("confidence") or "low"),
                part=str(data.get("part") or ""),
                direction=str(data.get("direction") or ""),
                count=int(data.get("count") or 1),
                offsets=tuple(int(o) for o in data.get("offsets") or ()),
                snippet=(str(snip[0]), str(snip[1]), str(snip[2])),
                source=dict(data.get("source") or {}),
                recipient=data.get("recipient"),
                tl_seq=data.get("tl_seq"),
                new=bool(data.get("new")),
                echo=bool(data.get("echo")),
                truncated=bool(data.get("truncated")),
                retro=bool(data.get("retro")),
                encoded=bool(data.get("encoded")),
                approx=bool(data.get("approx")),
                decoded=data.get("decoded"),
                value_key=data.get("value_key") or None,
            )
        except (KeyError, TypeError, ValueError):
            return None


@dataclass(frozen=True)
class TagInfo:
    """One marker found in a flow or file, for a row badge.

    Attributes:
        tag: The marker's plain display tag, e.g. ``"Ad ID"``.
        label: The marker's label.
        marker_id: The marker's id.
        party: ``third``, ``first``, ``unknown`` (flows) or ``stored``.
        direction: Strongest direction seen: ``sent``, ``stored``,
            ``received``.
        encoded: Only hashed/encoded forms were found (no plain spelling).
        approx: Only rounded coordinates were found (no exact one).
        confidence: Best confidence.
    """

    tag: str
    label: str
    marker_id: str
    party: str
    direction: str
    encoded: bool
    approx: bool
    confidence: str


@dataclass(frozen=True)
class PrivacySummary:
    """A cheap snapshot for the header indicator.

    Attributes:
        active: Markers are set and the worker runs.
        fingerprint: The active profile's fingerprint.
        values_total: Distinct seeded values (a marker group, e.g. GPS
            latitude + longitude or one contact's fields, counts once).
        values_found: Distinct values with at least one hit (any direction).
        hits_total: Hit records for the active profile.
        last_hit_at: When the newest hit record was made (epoch s).
    """

    active: bool
    fingerprint: str | None
    values_total: int
    values_found: int
    hits_total: int
    last_hit_at: float | None


# ---------------------------------------------------------------------------
# queue items
# ---------------------------------------------------------------------------


@dataclass
class _Item:
    needles: NeedleSet
    fp: str
    submitted: float
    retro: bool = False
    #: The folder generation a retro item was listed for (-1: live item).
    gen: int = -1
    #: Digest of the marker set ``needles`` were built from (see _set_digest).
    mset: str = ""
    #: A delta pass: an item already scanned for ``fp``, rescanned for the
    #: markers it was not scanned for.
    delta: bool = False

    def key(self) -> str:  # pragma: no cover - overridden
        raise NotImplementedError


@dataclass(frozen=True)
class _RetroRequest:
    """A retro scan of the session for the active markers."""

    needles: NeedleSet
    fp: str
    markers: tuple[Marker, ...]
    mset: str


@dataclass
class _FlowItem(_Item):
    rec: dict = field(default_factory=dict)
    flow_dir: Path = Path()
    seq: int | None = None

    def key(self) -> str:
        return f"flow:{self.rec.get('id')}"


@dataclass
class _VersionItem(_Item):
    device_path: str = ""
    version_dir: Path = Path()
    pull_seq: int | None = None
    package: str | None = None

    def key(self) -> str:
        return f"file:{self.device_path}@{self.version_dir.name}"


@dataclass
class _SweepItem(_Item):
    device_path: str = ""
    member: str = ""
    local: Path = Path()
    sweep_id: str = ""
    package: str | None = None
    run_id: str | None = None

    def key(self) -> str:
        return f"sweep:{self.sweep_id}:{self.device_path}:{self.member}"


@dataclass
class _SweepDone(_Item):
    root: Path = Path()

    def key(self) -> str:
        return f"sweep-done:{self.root.name}"


@dataclass
class _LookItem(_Item):
    """A quick-look-style copy of a device file: a privacy probe of a
    monitor write (``promote``: a hit makes it the file's quick-look copy)
    or a user / AI quick look (its own hard-linked copy).
    """

    device_path: str = ""
    #: The private folder holding the copy (below ``privacy/look/``).
    local_dir: Path = Path()
    #: The copy's files, main file first.
    members: list[Path] = field(default_factory=list)
    #: Combined sha256 of the copied set (``watchlist_store.set_sha256``).
    digest: str = ""
    #: When the item happened (first write seen / the look's pull time).
    t: float | None = None
    #: The copy's ``acquisition.json`` record.
    record: dict = field(default_factory=dict)
    promote: bool = False
    serial: str | None = None
    package: str | None = None
    #: The probe epoch it was queued in (a session switch drops older ones).
    epoch: int = 0
    #: Only a ledger line (``too-big``): nothing was copied.
    skip: str | None = None
    size: int | None = None

    def key(self) -> str:
        return f"look:{self.device_path}@{self.digest}"


@dataclass
class _Probe:
    """A file waiting for its privacy probe."""

    first: datetime
    last: float
    serial: str | None
    epoch: int
    not_before: float = 0.0


@dataclass
class _LoadItem(_Item):
    """Switch to the session timeline's folder (``folder`` when the timeline
    cannot say) and read its records.
    """

    folder: Path | None = None

    def key(self) -> str:
        return f"load:{self.folder}"


@dataclass
class _Agg:
    """The occurrences of one (marker, transform) in one part."""

    hit: MarkerHit
    snippet: tuple[str, str, str]
    count: int = 0
    offsets: list[int] = field(default_factory=list)
    confidence: str = "low"

    def add(self, hit: MarkerHit, offset: int) -> None:
        self.count += 1
        if len(self.offsets) < MAX_OFFSETS:
            self.offsets.append(offset)
        if CONFIDENCES.index(hit.confidence) < CONFIDENCES.index(self.confidence):
            self.confidence = hit.confidence


# ---------------------------------------------------------------------------
# scanning helpers (pure)
# ---------------------------------------------------------------------------


def _trim_snippet(parts: tuple[str, str, str]) -> tuple[str, str, str]:
    before, match, after = parts
    if len(match) > SNIPPET_MATCH_MAX:
        match = match[: SNIPPET_MATCH_MAX - 3] + "..."
    return before[-SNIPPET_WIDTH:], match, after[:SNIPPET_WIDTH]


def scan_stream(
    needles: NeedleSet, stream: BinaryIO, *, cap: int = FILE_CAP
) -> tuple[dict[tuple[str, str], _Agg], str, int, bool]:
    """Scan ``stream`` in :data:`CHUNK` pieces overlapping by the longest needle.

    Yields the GIL between chunks. A hit is reported once even when it
    straddles a chunk boundary, and a weaker form inside a stronger hit
    counted in the previous chunk stays suppressed (the scan's
    ``_drop_contained`` only sees one buffer).

    Returns:
        ``(aggregates by (marker_id, transform), sha256 of the bytes read,
        bytes read, truncated)``.
    """
    overlap = max(needles.max_needle_len - 1, 0)
    digest = hashlib.sha256()
    aggs: dict[tuple[str, str], _Agg] = {}
    buf = b""
    base = 0
    total = 0
    truncated = False
    eof = False
    # (marker_id, start, end) in stream offsets of counted hits that reach
    # past the last chunk's limit: they contain hits found in the next one.
    carry: list[tuple[str, int, int]] = []
    while not eof:
        want = min(CHUNK, cap - total)
        if want <= 0:
            truncated = bool(stream.read(1))
            eof = True
            chunk = b""
        else:
            chunk = stream.read(want)
            if not chunk:
                eof = True
        if chunk:
            digest.update(chunk)
            total += len(chunk)
            buf += chunk
        if not buf:
            break
        limit = len(buf) if eof else len(buf) - overlap
        if limit <= 0:
            continue
        next_carry: list[tuple[str, int, int]] = []
        for hit in needles.scan(buf):
            if hit.offset >= limit:
                continue
            start, end = base + hit.offset, base + hit.end
            if any(m == hit.marker_id and s <= start and end <= e for m, s, e in carry):
                continue  # inside a stronger hit of the previous chunk
            if hit.end > limit:
                next_carry.append((hit.marker_id, start, end))
            key = (hit.marker_id, hit.transform)
            agg = aggs.get(key)
            if agg is None:
                agg = aggs[key] = _Agg(
                    hit,
                    _trim_snippet(snippet(buf, hit, SNIPPET_WIDTH)),
                    confidence=hit.confidence,
                )
            agg.add(hit, base + hit.offset)
        carry = [c for c in (*carry, *next_carry) if c[2] > base + limit]
        buf = buf[limit:]
        base += limit
        time.sleep(0)  # let the UI thread run between chunks
    return aggs, digest.hexdigest(), total, truncated


def scan_bytes(
    needles: NeedleSet, data: bytes, *, cap: int = FILE_CAP
) -> tuple[dict[tuple[str, str], _Agg], bool]:
    """:func:`scan_stream` over in-memory bytes: ``(aggregates, truncated)``."""
    aggs, _sha, _n, truncated = scan_stream(needles, io.BytesIO(data), cap=cap)
    return aggs, truncated


def _zstd_decompress(raw: bytes, cap: int) -> bytes | None:
    try:  # Python 3.14+
        from compression import zstd  # type: ignore[import-not-found]

        return zstd.ZstdDecompressor().decompress(raw, max_length=cap)
    except ImportError:
        pass
    try:
        import zstandard  # type: ignore[import-not-found]
    except ImportError:
        return None
    reader = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(raw))
    return reader.read(cap)


def unwrap_compressed(
    raw: bytes, cap: int = DECOMPRESS_CAP
) -> tuple[bytes, str | None]:
    """Unpack app-level gzip/zlib/zstd (sniffed by magic) up to ``cap`` bytes.

    Returns:
        ``(bytes to scan, "gzip" | "zlib" | "zstd" | None)``: the input
        unchanged when it is not compressed or does not unpack.
    """
    try:
        if raw[:2] == b"\x1f\x8b":
            out = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, cap)
            return (out, "gzip") if out else (raw, None)
        if len(raw) >= 2 and raw[0] == 0x78 and (raw[0] * 256 + raw[1]) % 31 == 0:
            out = zlib.decompressobj().decompress(raw, cap)
            return (out, "zlib") if out else (raw, None)
        if raw[:4] == b"\x28\xb5\x2f\xfd":
            out = _zstd_decompress(raw, cap)
            return (out, "zstd") if out else (raw, None)
    except Exception:
        logger.debug("privacy scan: body did not unpack", exc_info=True)
    return raw, None


def body_bytes(body: Any) -> tuple[bytes, bool, str | None]:
    """The bytes of a details-file body record: ``(data, truncated, decoded)``.

    Base64-stored bodies are decoded; app-level compression is unpacked.
    """
    if not isinstance(body, dict):
        return b"", False, None
    content = body.get("content") or ""
    truncated = bool(body.get("truncated"))
    if body.get("encoding") == "base64":
        try:
            raw = base64.b64decode(content, validate=False)
        except (ValueError, TypeError):
            raw = str(content).encode("utf-8", "surrogatepass")
    else:
        raw = str(content).encode("utf-8", "surrogatepass")
    data, decoded = unwrap_compressed(raw)
    if decoded is not None and len(data) >= DECOMPRESS_CAP:
        truncated = True
    return data, truncated, decoded


def is_encoded(transform: str) -> bool:
    """The transform hashes or encodes the value (not a plain spelling)."""
    return any(token in transform for token in _ENCODED_TOKENS)


def is_approx(marker: Marker | None, transform: str) -> bool:
    """A coordinate rounded/truncated to fewer places than it was seeded with
    (a coarse position, ``coarse(value, n)``, always is).
    """
    if transform.startswith("coarse("):
        return True
    match = _PLACES_RE.search(transform)
    if match is None:
        return False
    places = int(match.group(1))
    value = marker.value.strip() if marker is not None else ""
    decimals = len(value.split(".", 1)[1]) if "." in value else 99
    return places < decimals


def short_transform(transform: str) -> str:
    """``sha256(lower(value))`` -> ``sha256(lower)``; ``value`` -> ``plain``."""
    if transform == "value":
        return "plain"
    return transform.replace("(value)", "").replace("value, ", "")


def part_label(part: str) -> str:
    """``req.body`` -> ``req body``; ``req.header:Cookie`` -> ``req header Cookie``."""
    if part == "url":
        return "URL"
    head, _, name = part.partition(":")
    text = head.replace(".", " ")
    return f"{text} {name}" if name else text


# ---------------------------------------------------------------------------
# recipient / party
# ---------------------------------------------------------------------------


def registrable_domain(host: str) -> str:
    """``api.fittrack.de`` -> ``fittrack.de`` (the Network lens's rule)."""
    try:
        from sandroid.tui.widgets.network_panel import (
            registrable_domain as lens_domain,
        )

        return lens_domain(host)
    except Exception:
        pass
    host = (host or "").lower().rstrip(".")
    parts = host.split(".")
    if len(parts) <= 2 or host.replace(".", "").isdigit():
        return host
    keep = 3 if ".".join(parts[-2:]) in _TWO_PART_TLDS else 2
    return ".".join(parts[-keep:])


_RECIPIENT_FN: Any = None


def _recipient_lookup(host: str) -> tuple[str, bool]:
    """``(label, known)`` for ``host``: the Network lens's ``recipient_of``,
    else Dexray Insight's ``label_for_domain``, else the bare domain.
    """
    global _RECIPIENT_FN
    if _RECIPIENT_FN is None:
        try:
            from sandroid.tui.widgets.network_panel import recipient_of

            _RECIPIENT_FN = recipient_of
        except Exception:
            _RECIPIENT_FN = False
    if _RECIPIENT_FN:
        try:
            label, known = _RECIPIENT_FN(host)
            return str(label), bool(known)
        except Exception:
            pass
    for mod in (
        "dexray_insight.modules.tracker_analysis.databases.tracker_database",
        "dexray_insight.modules.tracker_analysis",
    ):
        try:
            import importlib

            match = importlib.import_module(mod).label_for_domain(host)
        except Exception:
            continue
        if match:
            return str(match[0] if isinstance(match, (tuple, list)) else match), True
        break
    return registrable_domain(host) or "?", False


def _first_party(host: str, package: str | None) -> bool:
    """The host's registrable domain is named after the app's package.

    Whole labels only: the domain's name label (``fittrack`` of
    ``api.fittrack.de``) must equal a non-generic package token
    (``com.fittrack.app``). A substring is not enough: ``com.google.*`` and
    ``google-analytics.com`` or ``com.amazon.*`` and ``amazon-adsystem.com``
    are different recipients.
    """
    if not package:
        return False
    domain = registrable_domain(host)
    name = domain.split(".", 1)[0] if domain else ""
    if len(name) < 3:
        return False
    tokens = {
        t
        for t in package.lower().split(".")
        if len(t) >= 3 and t not in _GENERIC_TOKENS
    }
    return name in tokens


def classify_party(host: str, package: str | None) -> tuple[str, str]:
    """``(recipient label, party)`` of a flow's host.

    ``third`` when Dexray Insight (or the Network lens's table) knows the
    host as a tracker, ad network or vendor (this wins: an app of the same
    vendor still sends to its tracking domain), else ``first`` when the
    registrable domain's name equals a token of the package name
    (``com.fittrack.app`` -> ``fittrack.*``), else ``unknown``.
    """
    label, known = _recipient_lookup(host or "")
    if known:
        return label, "third"
    if _first_party(host or "", package):
        return label, "first"
    return label, "unknown"


# ---------------------------------------------------------------------------
# the service
# ---------------------------------------------------------------------------


class PrivacyScanService:
    """Scans flows and pulled files for identity-profile markers (see module)."""

    def __init__(
        self,
        *,
        folder_fn: Callable[[], Path | None] | None = None,
        flow_dir_fn: Callable[[], Path | None] | None = None,
        queue_max: int = QUEUE_MAX,
        probe_access: Callable[[str], Any] | None = None,
    ) -> None:
        """Create the service (the worker starts with the first markers).

        Args:
            folder_fn: The timeline folder records go below (default: the
                session timeline's folder).
            flow_dir_fn: The mitmproxy flow folder a retro scan reads
                (default: the last one a flow came from, else the session's).
            queue_max: Queued items at most.
            probe_access: ``serial -> PullAccess`` of a privacy probe
                (default: :func:`sandroid.core.watch_pull.default_access`
                inside ``Adb.targeting(serial)``).
        """
        self._folder_fn = folder_fn
        self._flow_dir_fn = flow_dir_fn
        self._probe_access = probe_access
        self._lock = threading.RLock()
        self._queue: queue.PriorityQueue = queue.PriorityQueue(maxsize=queue_max)
        self._counter = itertools.count()
        self._thread: threading.Thread | None = None
        self._closed = False
        self._idle = threading.Condition()
        self._pending = 0
        self._busy = False
        # markers
        self._fp: str | None = None
        self._markers: dict[str, Marker] = {}
        self._needles: NeedleSet | None = None
        #: Value key (see _marker_digest) -> the seeded value it counts as
        #: (its group, else itself), for the active markers.
        self._value_key: dict[str, str] = {}
        #: Marker id -> value key, for the active markers.
        self._digest_of: dict[str, str] = {}
        #: (legacy marker id, label) -> the active value key it became, or
        #: None (see _legacy_vkey); cleared with the markers.
        self._aliases: dict[tuple[str, str], str | None] = {}
        #: The active markers as given and the digest of their set.
        self._marker_list: tuple[Marker, ...] = ()
        self._mset: str | None = None
        #: Marker set digest -> its marker digests (content-addressed: never
        #: cleared; filled by set_markers, delta passes and loaded ledgers).
        self._marker_sets: dict[str, frozenset[str]] = {}
        self._retro_request: _RetroRequest | None = None
        self._retro_iter: Iterator[_Item] | None = None
        # records
        self._folder: Path | None = None
        #: The in-memory records were dropped (a session switch); the next
        #: load reads the folder again even when it did not change.
        self._stale = False
        #: Bumped on every folder load: retro items of an older one are
        #: dropped.
        self._gen = 0
        #: Bumped whenever the loaded records change (cheap cache key for
        #: the lenses).
        self.revision = 0
        self._hits: list[HitRecord] = []
        self._by_flow: dict[str, list[HitRecord]] = {}
        self._by_file: dict[str, list[HitRecord]] = {}
        self._covered: set[tuple[str, str, int]] = set()
        #: The marker set digests (shared strings, resolved through
        #: _marker_sets) a covered item was scanned for. Absent for a covered
        #: item: an older ledger line covers it for every marker. Sweep items
        #: are never looked up: not tracked.
        self._covered_markers: dict[tuple[str, str, int], tuple[str, ...]] = {}
        #: Marker set digests defined in the loaded folder's ledger.
        self._sets_written: set[str] = set()
        #: Canonical device paths with kept versions in this session (pulls
        #: submitted here, and the coverage ledger of a loaded session).
        self._version_paths: set[str] = set()
        self._seen: set[tuple] = set()
        self._emitted: set[tuple] = set()
        self._version_sets: dict[tuple[str, str, str, str], frozenset] = {}
        self._file_last: dict[str, tuple[str, frozenset, frozenset]] = {}
        self._dropped: deque[str] = deque(maxlen=1_000)
        self.dropped = 0
        self._listeners: list[Callable[[HitRecord], None]] = []
        self._flow_dir: Path | None = None
        # privacy probes (guarded by _probe_cond, never taken under _lock)
        self._probe_cond = threading.Condition()
        self._probes: dict[str, _Probe] = {}
        self._probe_thread: threading.Thread | None = None
        #: Bumped by a session switch: older probes and look items are dropped.
        self._probe_epoch = 0
        #: Probes taken from ``_probes`` whose scan has not finished, plus
        #: queued quick-look scans.
        self._looks_open = 0
        self._probe_next_at = 0.0
        self._auto_pulls: dict[str, float] = {}
        self._too_big: set[tuple[str, str | None]] = set()
        self._look_ids = itertools.count(1)
        # summary counters (read without the lock)
        self._values_total = 0
        self._found_values: set[str] = set()
        self._hits_total = 0
        self._last_hit_at: float | None = None
        self._identity: Any = None

    # -- markers -------------------------------------------------------------

    def set_markers(self, fp: str | None, markers: list[Marker]) -> None:
        """Scan for ``markers`` from now on (``fp`` None / no markers: off).

        A new fingerprint, or a changed marker set under the same one, queues
        a retro scan of the session's flows and kept versions: items not yet
        scanned for ``fp`` get every marker, items scanned for it get only
        the markers they were not scanned for (a delta pass). The same
        markers again queue nothing, and neither does manual scan mode
        (:func:`scan_mode`; :meth:`rescan` does it then).
        """
        markers = list(markers or ())
        needles = build_needles(markers) if fp and markers else None
        if needles is not None and not len(needles):
            needles = None
        digests = frozenset(_marker_digest(m) for m in markers) if needles else None
        mset = _set_digest(digests) if digests is not None else None
        auto = _auto_scan()
        with self._lock:
            changed = fp != self._fp or mset != self._mset
            self._fp = fp if needles is not None else None
            self._markers = {m.id: m for m in markers} if needles else {}
            self._marker_list = tuple(markers) if needles else ()
            self._mset = mset
            if mset is not None and digests is not None:
                self._marker_sets[mset] = digests
            self._needles = needles
            digest_of, value_key = value_keys(self._markers.values())
            remap = digest_of != self._digest_of
            self._digest_of = digest_of
            self._aliases = {}
            self._value_key = value_key
            self._values_total = len(set(self._value_key.values()))
            if remap:
                # Older records (no value key) resolve through the active
                # markers: their novelty keys may resolve differently now.
                self._rebuild_novelty()
            self._recount()
            if needles is not None and fp and mset and changed and auto:
                self._retro_request = _RetroRequest(
                    needles, fp, self._marker_list, mset
                )
                self._retro_iter = None
            elif needles is None:
                self._retro_request = None
                self._retro_iter = None
        if needles is not None:
            self._ensure_worker()
            self._kick()

    def _recount(self) -> None:
        """Lock held: summary counters for the active profile."""
        fp = self._fp
        # Hits of the active markers only (older records mapped through
        # _legacy_vkey): every counter counts the same hits.
        mine = [
            (h, key)
            for h in self._hits
            if fp and h.fp == fp and (key := self._hit_vkey(h)) in self._value_key
        ]
        self._found_values = {self._value_key[key] for _h, key in mine}
        self._hits_total = len(mine)
        self._last_hit_at = max((h.at for h, _key in mine), default=None)

    def attach_identity(self) -> bool:
        """Follow the identity service's active markers (if it exists)."""
        try:
            from sandroid.services.identity import (  # type: ignore[import-not-found]
                get_identity_service,
            )
        except Exception:
            logger.debug("privacy scan: no identity service", exc_info=True)
            return False
        try:
            service = get_identity_service()
            if self._identity is not service:
                service.add_markers_listener(self._on_identity_markers)
                self._identity = service
            active = service.active_markers(load=False)
        except Exception:
            logger.debug("privacy scan: identity service failed", exc_info=True)
            return False
        if active:
            self.set_markers(active[0], active[1])
            return True
        self.set_markers(None, [])
        # The first read (the session's apply record, else the profile) is
        # file I/O and this runs on the UI thread at startup: read it on a
        # thread; the service notifies its listeners (this one) when it
        # finds markers.
        threading.Thread(
            target=self._load_identity,
            args=(service,),
            name="privacy-identity",
            daemon=True,
        ).start()
        return True

    @staticmethod
    def _load_identity(service: Any) -> None:
        try:
            service.active_markers()
        except Exception:
            logger.debug("privacy scan: identity markers failed", exc_info=True)

    def _on_identity_markers(self, fp: str | None, markers: list[Marker]) -> None:
        try:
            self.set_markers(fp, markers)
        except Exception:
            logger.debug("privacy scan: set_markers failed", exc_info=True)

    @property
    def is_active(self) -> bool:
        """Markers are set (scans happen)."""
        return self._needles is not None and not self._closed

    @property
    def fingerprint(self) -> str | None:
        return self._fp

    def summary(self) -> PrivacySummary:
        """Cheap header snapshot (no I/O, no lock)."""
        thread = self._thread
        return PrivacySummary(
            active=self._needles is not None
            and thread is not None
            and thread.is_alive(),
            fingerprint=self._fp,
            values_total=self._values_total,
            values_found=len(self._found_values),
            hits_total=self._hits_total,
            last_hit_at=self._last_hit_at,
        )

    # -- submit (any thread, never blocks) -----------------------------------

    def _put(self, prio: int, item: _Item) -> bool:
        with self._idle:
            self._pending += 1
        try:
            self._queue.put_nowait((prio, next(self._counter), item))
        except queue.Full:
            with self._idle:
                self._pending -= 1
                self._idle.notify_all()
            self._dropped.append(item.key())
            self.dropped += 1
            return False
        # After the put: an idle worker that just ended (no profile) cannot
        # strand the item.
        self._ensure_worker()
        return True

    def _snapshot(self) -> tuple[NeedleSet, str, str] | None:
        with self._lock:  # one consistent triple (set_markers writes all)
            needles, fp, mset = self._needles, self._fp, self._mset
        if needles is None or fp is None or mset is None or self._closed:
            return None
        return needles, fp, mset

    def submit_flow(self, rec: dict, flow_dir: Path, seq: int | None) -> None:
        """Queue a logged flow (the ``NetFlowSource`` sink; not in manual
        scan mode, where only the flow folder is remembered).
        """
        if not isinstance(rec, dict) or rec.get("kind") == "tls" or not rec.get("id"):
            return
        # Kept in manual mode too: a later retro pass (rescan) reads it.
        self._flow_dir = Path(flow_dir)
        snap = self._snapshot()
        if snap is None or not _auto_scan():
            return
        self._ensure_worker()
        self._put(
            PRIO_NET,
            _FlowItem(
                snap[0],
                snap[1],
                time.monotonic(),
                mset=snap[2],
                rec=dict(rec),
                flow_dir=Path(flow_dir),
                seq=seq,
            ),
        )

    def submit_version(
        self,
        device_path: str,
        version_dir: Path,
        pull_seq: int | None,
        *,
        package: str | None = None,
    ) -> None:
        """Queue a kept version (main file + ``-wal``/``-journal``)."""
        with self._lock:
            self._version_paths.add(_canonical(device_path))
        snap = self._snapshot()
        if snap is None:
            return
        if package is None:
            package = _package_of(device_path)
        self._ensure_worker()
        self._put(
            PRIO_FILE,
            _VersionItem(
                snap[0],
                snap[1],
                time.monotonic(),
                mset=snap[2],
                device_path=device_path,
                version_dir=Path(version_dir),
                pull_seq=pull_seq,
                package=package,
            ),
        )

    def sweep_app_data(
        self, serial: str | None, package: str, *, run_id: str | None = None
    ) -> threading.Thread | None:
        """Pull every file of ``package``'s data folders and scan them.

        Pulls on its own thread (``privacy-sweep``); the scans run on the
        worker, and only files with hits are kept (under
        ``privacy/sweep/``). No-op while no profile is active. ``run_id``:
        the Play the sweep ends; its records carry it (``source.run_id``),
        so the run's views include them although they are found after the
        run's end.
        """
        snap = self._snapshot()
        if snap is None or not package:
            return None
        self._ensure_worker()
        thread = threading.Thread(
            target=self._sweep,
            args=(serial, package, snap, run_id),
            name="privacy-sweep",
            daemon=True,
        )
        thread.start()
        return thread

    def _sweep(
        self, serial: str | None, package: str, snap: tuple, run_id: str | None = None
    ) -> None:
        folder = self._privacy_dir()
        if folder is None:
            return
        sweep_id = f"{package}_{time.strftime('%Y-%m-%d_%H-%M-%S')}"
        out = folder / "sweep" / sweep_id
        try:
            from sandroid.core.adb import Adb
            from sandroid.services import get_file_extraction_service

            with Adb.targeting(serial):
                results = get_file_extraction_service().pull_all_for_package(
                    package, output_dir=str(out)
                )
        except Exception:
            logger.warning("privacy scan: app-data sweep failed", exc_info=True)
            return
        from sandroid.core.adb_utils import canonical_device_path

        now = time.monotonic()
        # The app-data roots include aliases of one folder (/data/data/<pkg>
        # and /data/user/0/<pkg>): scan each file once, under its canonical path.
        seen: set[str] = set()
        for result in results:
            if not getattr(result, "success", False):
                continue
            remote = canonical_device_path(str(result.source_path))
            if remote in seen:
                with contextlib.suppress(OSError):
                    Path(result.local_path).unlink()
                continue
            seen.add(remote)
            main = remote
            for suffix in (*_COMPANIONS, "-shm"):
                if remote.endswith(suffix):
                    main = remote[: -len(suffix)]
                    break
            self._put(
                PRIO_SWEEP,
                _SweepItem(
                    snap[0],
                    snap[1],
                    now,
                    mset=snap[2],
                    device_path=main,
                    member=os.path.basename(remote),
                    local=Path(result.local_path),
                    sweep_id=sweep_id,
                    package=package,
                    run_id=run_id,
                ),
            )
        self._put(PRIO_SWEEP, _SweepDone(snap[0], snap[1], now, root=out))

    # -- monitor writes and quick looks (quick-look-style copies) -------------

    def queue_file(
        self,
        path: str,
        first_write: datetime | None = None,
        *,
        serial: str | None = None,
    ) -> None:
        """Queue a privacy probe of device file ``path`` (any thread, never
        blocks; the module's :func:`queue_file` checks the settings first).

        Pending paths are deduplicated: a further write re-arms the quiet
        period (:data:`FILE_SCAN_QUIET_S`) and keeps the earliest
        ``first_write`` (the hit records' ``t``). A ``-wal`` / ``-journal``
        write counts for its database; ``-shm`` never counts. ``serial``: the
        device to pull from (default: the adb target now).
        """
        if self._closed or not self.is_active or not path:
            return
        path = _main_path(_canonical(str(path)))
        if path is None:
            return
        if serial is None:
            try:
                from sandroid.core.adb import Adb

                serial = Adb.get_target_device()
            except Exception:
                serial = None
        if not serial:
            return  # no device: nothing to pull from
        when = first_write or datetime.now()
        now = time.monotonic()
        with self._probe_cond:
            probe = self._probes.get(path)
            if probe is None or probe.epoch != self._probe_epoch:
                self._probes[path] = _Probe(when, now, serial, self._probe_epoch)
            else:
                probe.last = now
                probe.serial = serial
                if _naive(when) < _naive(probe.first):
                    probe.first = when
            self._probe_cond.notify_all()
        self._ensure_probe_worker()

    def file_scan_delay(self, path: str) -> float:
        """Seconds until ``path`` may be probed again; 0 claims the probe
        (at most one every :data:`FILE_SCAN_MIN_INTERVAL_S`).
        """
        now = _clock()
        with self._probe_cond:
            last = self._auto_pulls.get(path)
            if last is not None and now - last < FILE_SCAN_MIN_INTERVAL_S:
                return FILE_SCAN_MIN_INTERVAL_S - (now - last)
            self._auto_pulls[path] = now
        return 0.0

    def pending_files(self) -> int:
        """Files queued for a privacy probe or whose copy is being scanned
        (cheap: no I/O).
        """
        with self._probe_cond:
            return len(self._probes) + self._looks_open

    def submit_look(self, path: str, copy_dir: Path, record: dict | None) -> None:
        """Scan a just-taken quick look (``v``, the AI's) from its own copy.

        The copy's files are hard-linked (else copied) into a private folder
        below ``privacy/look/`` on the calling thread, so the scan never
        reads the shared copy the next look replaces. Scanned in manual mode
        too (the file is on the host already); content already scanned for
        the active markers is not scanned again. Never raises.
        """
        try:
            self._submit_look(path, Path(copy_dir), dict(record or {}))
        except Exception:
            logger.debug("privacy scan: quick look not queued", exc_info=True)

    def _submit_look(self, path: str, copy_dir: Path, record: dict) -> None:
        from sandroid.core import watchlist_store as store

        snap = self._snapshot()
        if snap is None:
            return
        path = _canonical(path)
        main = store.version_file(copy_dir, path)
        files = [main, *(Path(f"{main}{c}") for c in _COMPANIONS)]
        files = [f for f in files if f.is_file()]
        if not files:
            return
        digest = (record.get("set") or {}).get("local_sha256") or _set_digest_of(files)
        if not digest or self._look_done(path, digest, snap[1], snap[2]):
            return
        dest = self._look_folder(path)
        if dest is None:
            return
        members = []
        for file in files:
            target = dest / file.name
            try:
                os.link(file, target)
            except OSError:
                import shutil

                shutil.copy2(file, target)
            members.append(target)
        stamp = record.get("pulled_at")
        self._queue_look(
            _LookItem(
                snap[0],
                snap[1],
                time.monotonic(),
                mset=snap[2],
                device_path=path,
                local_dir=dest,
                members=members,
                digest=str(digest),
                t=_epoch(stamp) or time.time(),
                record=record,
                promote=False,
                serial=record.get("serial"),
                package=_package_of(path),
                epoch=self._probe_epoch,
            )
        )

    def rescan(self, serial: str | None = None, package: str | None = None) -> bool:
        """Scan now (the Identity lens's ``N``, for manual mode): the retro
        pass over the session's flows and kept versions not yet scanned for
        the active markers, plus an app-data sweep of ``package`` (default:
        the Spotlight app) on ``serial`` (default: the adb target).

        Any thread, never blocks (the sweep pulls on its own thread), never
        raises. Returns whether anything was started (False: no profile).
        """
        try:
            started = self._request_retro()
            if not started:
                return False
            if package is None:
                try:
                    from sandroid.services import get_spotlight_service

                    package = get_spotlight_service().get_package_name()
                except Exception:
                    package = None
            if package:
                if serial is None:
                    from sandroid.core.adb import Adb

                    serial = Adb.get_target_device()
                self.sweep_app_data(serial, package)
            return True
        except Exception:
            logger.debug("privacy scan: rescan failed", exc_info=True)
            return False

    def _request_retro(self) -> bool:
        """A retro pass for the active markers (idempotent per item)."""
        with self._lock:
            needles, fp, mset = self._needles, self._fp, self._mset
            if needles is None or fp is None or mset is None or self._closed:
                return False
            self._retro_request = _RetroRequest(needles, fp, self._marker_list, mset)
            self._retro_iter = None
        self._ensure_worker()
        self._kick()
        return True

    def _look_done(self, path: str, digest: str, fp: str, mset: str) -> bool:
        """The content ``digest`` of ``path`` was scanned for every marker
        of ``mset`` (coverage key ``look:<path>@<digest>``).
        """
        with self._lock:
            want = self._marker_sets.get(mset, frozenset())
        missing = self._missing(f"look:{path}@{digest}", fp, want)
        return missing is not None and not missing

    def _look_folder(self, path: str) -> Path | None:
        """A new, empty private folder below ``privacy/look/``."""
        privacy = self._privacy_dir()
        if privacy is None:
            return None
        name = os.path.basename(path.rstrip("/")) or "file"
        stamp = f"{time.strftime('%H%M%S')}-{next(self._look_ids)}"
        dest = privacy / LOOK_DIR / f"{stamp}_{name}"[:120]
        dest.mkdir(parents=True, exist_ok=True)
        return dest

    def _queue_look(self, item: _LookItem) -> None:
        with self._probe_cond:
            self._looks_open += 1
        self._ensure_worker()
        if not self._put(PRIO_FILE, item):
            _remove_tree(item.local_dir)
            self._look_finished()

    def _look_finished(self) -> None:
        with self._probe_cond:
            self._looks_open = max(0, self._looks_open - 1)
            self._probe_cond.notify_all()

    def _drop_probes(self) -> None:
        """A session switch: pending probes (and copies in flight) of the
        old session are dropped. Never call with ``_lock`` held.
        """
        with self._probe_cond:
            self._probe_epoch += 1
            self._probes = {}
            self._auto_pulls = {}
            self._too_big = set()
            self._probe_cond.notify_all()

    # -- the probe worker (``privacy-pull``) ----------------------------------

    def _ensure_probe_worker(self) -> None:
        with self._probe_cond:
            if self._closed:
                return
            thread = self._probe_thread
            if thread is not None and thread.is_alive():
                return
            thread = threading.Thread(
                target=self._probe_run, name="privacy-pull", daemon=True
            )
            thread.start()
            self._probe_thread = thread

    def _probe_run(self) -> None:
        while True:
            with self._probe_cond:
                if self._closed:
                    return
                job, wait = self._next_probe()
                if job is None:
                    self._probe_cond.wait(min(wait, 1.0))
                    continue
                self._looks_open += 1
            try:
                handed_on = self._run_probe(*job)
            except Exception:
                logger.debug("privacy scan: probe failed", exc_info=True)
                handed_on = False
            if not handed_on:
                self._look_finished()

    def _next_probe(self) -> tuple[tuple[str, _Probe] | None, float]:
        """``_probe_cond`` held: the next due probe (oldest write first), or
        ``(None, seconds to wait)``.
        """
        now = time.monotonic()
        if not self._probes:
            return None, 1.0
        if now < self._probe_next_at:
            return None, self._probe_next_at - now
        wait = 1.0
        for path, probe in sorted(self._probes.items(), key=lambda kv: kv[1].last):
            due = max(probe.last + FILE_SCAN_QUIET_S, probe.not_before)
            if due > now:
                wait = min(wait, due - now)
                continue
            delay = self.file_scan_delay(path)
            if delay > 0:
                probe.not_before = now + delay
                wait = min(wait, delay)
                continue
            del self._probes[path]
            self._probe_next_at = now + 1.0 / max(FILE_SCAN_RATE, 0.01)
            return (path, probe), 0.0
        return None, max(wait, 0.01)

    def _run_probe(self, path: str, probe: _Probe) -> bool:
        """Probe one file (worker). True: a look item took over the count."""
        if probe.epoch != self._probe_epoch:
            return False
        snap = self._snapshot()
        if snap is None:
            return False
        dest = self._look_folder(path)
        if dest is None:
            return False
        from sandroid.core import watch_pull
        from sandroid.core.adb import Adb

        def seen(digest: str) -> bool:
            return self._look_done(path, digest, snap[1], snap[2])

        with Adb.targeting(probe.serial):
            access = (
                self._probe_access(probe.serial)
                if self._probe_access is not None
                else watch_pull.default_access()
            )
            result = watch_pull.pull_privacy_probe(
                path, dest, access, seen=seen, cap=FILE_CAP, event_time=probe.first
            )
        item = _LookItem(
            snap[0],
            snap[1],
            time.monotonic(),
            mset=snap[2],
            device_path=path,
            local_dir=dest,
            members=list(result.members),
            digest=result.digest or "",
            t=probe.first.timestamp(),
            record=result.record or {},
            promote=True,
            serial=probe.serial,
            package=_package_of(path),
            epoch=probe.epoch,
            size=result.size,
        )
        if result.kind == watch_pull.PROBE_TOO_BIG:
            _remove_tree(dest)
            item.members, item.local_dir, item.skip = [], Path(), "too-big"
            with self._probe_cond:
                if (path, result.digest) in self._too_big:
                    return False  # said once for this content
                self._too_big.add((path, result.digest))
        elif result.kind != watch_pull.PROBE_PULLED or not result.digest:
            # Unchanged, gone (quiet) or failed: nothing to scan.
            _remove_tree(dest)
            return False
        self._ensure_worker()
        if not self._put(PRIO_FILE, item):
            _remove_tree(dest)
            return False
        return True

    # -- queries (any thread; snapshots) -------------------------------------

    def hits(self, *, marker_id: str | None = None) -> list[HitRecord]:
        """Every hit record of the loaded session (optionally one marker's)."""
        with self._lock:
            if marker_id is None:
                return list(self._hits)
            return [h for h in self._hits if h.marker_id == marker_id]

    def flow_dir_now(self) -> Path | None:
        """The mitmproxy flow folder of the loaded records' flows (the one
        given, else the last one a flow came from, else the session's).
        """
        if self._flow_dir_fn is not None:
            return self._flow_dir_fn()
        return self._flow_dir or _default_flow_dir()

    def hits_for_flow(self, flow_id: str) -> list[HitRecord]:
        with self._lock:
            return list(self._by_flow.get(flow_id, ()))

    def hits_for_file(self, device_path: str) -> list[HitRecord]:
        with self._lock:
            return list(self._by_file.get(device_path, ()))

    def hits_between(self, t0: float, t1: float) -> list[HitRecord]:
        """Hits whose item happened in ``[t0, t1]`` (per-run views)."""
        with self._lock:
            return [h for h in self._hits if h.t is not None and t0 <= h.t <= t1]

    def hits_for_run(self, scope: RunScope) -> list[HitRecord]:
        """The loaded session's hits of one run (see :class:`RunScope`)."""
        with self._lock:
            return run_hits(self._hits, scope)

    def has_versions(self, device_path: str) -> bool:
        """``device_path`` (any alias) has kept versions in the loaded
        session (a pull this session, or one in its coverage ledger); no I/O.
        """
        with self._lock:
            return _canonical(device_path) in self._version_paths

    def has_hits(self) -> bool:
        """The loaded session has any hit record (cheap: no copy, no lock)."""
        return bool(self._hits)

    def has_flow_hits(self) -> bool:
        """The loaded session has a hit in a flow (cheap: no copy, no lock)."""
        return bool(self._by_flow)

    def has_file_hits(self) -> bool:
        """The loaded session has a hit in a file (cheap: no copy, no lock)."""
        return bool(self._by_file)

    @property
    def folder(self) -> Path | None:
        """The timeline folder whose records are loaded (None: none yet)."""
        return self._folder

    def tags_for_flow(self, flow_id: str) -> list[TagInfo]:
        """One :class:`TagInfo` per marker found in the flow, strongest first."""
        return _tags(self.hits_for_flow(flow_id))

    def tags_for_file(self, device_path: str) -> list[TagInfo]:
        """One :class:`TagInfo` per marker found in the file, strongest first."""
        return _tags(self.hits_for_file(device_path))

    def add_listener(self, cb: Callable[[HitRecord | None], None]) -> None:
        """``cb(record)`` for every new record, on the worker thread.

        ``cb(None)``: the loaded records changed as a whole (a session
        switch dropped or loaded them); redraw everything.
        """
        with self._lock:
            if cb not in self._listeners:
                self._listeners.append(cb)

    def remove_listener(self, cb: Callable[[HitRecord], None]) -> None:
        with self._lock:
            if cb in self._listeners:
                self._listeners.remove(cb)

    def load_session(self, folder: Path) -> None:
        """Read the records of ``folder`` (a session's timeline folder) now,
        on the calling thread (file I/O: not for the UI thread; the TUI
        uses :meth:`switch_folder`).

        Live scans keep writing to the live session's folder and switch the
        view back on their next item.
        """
        self._load(Path(folder))
        self._notify_reset()

    def switch_folder(self, folder: Path | str | None = None) -> None:
        """The session timeline's folder changed (session start, resume, new
        session, device switch) or is first known: show its records.

        Any thread, never blocks, works without an active profile (stored
        findings are shown read-only). A different ``folder`` drops the old
        session's records, summary and flow folder from memory at once; the
        worker then reads the new folder's ``hits.jsonl`` / ``coverage.jsonl``
        (the timeline's active folder; ``folder`` when it cannot say) and
        calls the listeners with ``None``. With a profile active, the new
        session's flows and kept versions are retro-scanned once.

        Args:
            folder: The new timeline folder (the ``bound`` doorbell's
                ``folder``), or None to ask the timeline on the worker.
        """
        if self._closed:
            return
        target = Path(folder) if folder is not None else None
        with self._lock:
            if target is not None and target == self._folder and not self._stale:
                return
            switched = target is not None and self._folder is not None
            if switched:
                self._clear_views()
        if switched:
            self._drop_probes()  # the old session's files (not under _lock)
            self._notify_reset()
        self._put(PRIO_LOAD, _LoadItem(None, "", time.monotonic(), folder=target))  # type: ignore[arg-type]

    def _clear_views(self) -> None:
        """Lock held: drop the loaded session's records (its files stay)."""
        self._stale = True
        self._hits = []
        self._by_flow = {}
        self._by_file = {}
        self._covered = set()
        self._covered_markers = {}
        self._sets_written = set()
        self._version_paths = set()
        self._seen = set()
        self._emitted = set()
        self._version_sets = {}
        self._file_last = {}
        self._flow_dir = None
        self._retro_iter = None
        self._recount()
        self.revision += 1

    def _notify_reset(self) -> None:
        """Every listener gets ``None``: the loaded records changed as a whole."""
        with self._lock:
            listeners = list(self._listeners)
        for cb in listeners:
            try:
                cb(None)
            except Exception:
                logger.debug("privacy scan: listener failed", exc_info=True)

    # -- worker ---------------------------------------------------------------

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._closed:
                return
            if self._thread is not None and self._thread.is_alive():
                return
            # Published only once started (under the lock): close() on another
            # thread never sees, and joins, a thread that has not started.
            thread = threading.Thread(
                target=self._run, name="privacy-scan", daemon=True
            )
            thread.start()
            self._thread = thread

    def _kick(self) -> None:
        """Wake the worker (a retro request needs no queued item)."""
        with self._idle:
            self._pending += 1
        try:
            self._queue.put_nowait((PRIO_RETRO + 1, next(self._counter), None))
        except queue.Full:
            with self._idle:
                self._pending -= 1

    def close(self, timeout: float = 2.0) -> None:
        """Stop the scan worker and the probe worker (tests, quit)."""
        with self._lock:  # no worker starts after this; see _ensure_worker
            self._closed = True
            thread = self._thread
        with self._probe_cond:
            probe_thread = self._probe_thread
            self._probes = {}
            self._probe_cond.notify_all()
        with contextlib.suppress(queue.Full):
            self._queue.put_nowait((PRIO_STOP, next(self._counter), None))
        for worker in (thread, probe_thread):
            if worker is not None and worker is not threading.current_thread():
                worker.join(timeout)

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until every queued item (and a retro scan) is done."""
        deadline = time.monotonic() + timeout
        with self._idle:
            while self._pending > 0 or self._busy or self._retro_pending():
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self._idle.wait(min(left, 0.05))
        return True

    def _retro_pending(self) -> bool:
        return self._retro_request is not None or self._retro_iter is not None

    def _run(self) -> None:
        while not self._closed:
            item = self._next_item()
            if item is None:
                if self._idle_exit():
                    return
                continue
            try:
                self._process(item)
            except Exception:
                logger.debug("privacy scan: item failed", exc_info=True)
            finally:
                with self._idle:
                    self._busy = False
                    self._idle.notify_all()

    def _idle_exit(self) -> bool:
        """No profile and nothing to do: end the worker (``_ensure_worker``
        starts a new one; submitters put first and ensure after).
        """
        with self._lock:
            if (
                self._needles is not None
                or not self._queue.empty()
                or self._retro_pending()
                or self._thread is not threading.current_thread()
            ):
                return False
            self._thread = None
        with self._idle:
            self._idle.notify_all()
        return True

    def _next_item(self) -> _Item | None:
        with self._lock:
            request = self._retro_request
        if request is not None:
            # Load the session first: the listing reads its coverage.
            self._ensure_folder()
            with self._lock:
                if self._retro_request is request:
                    self._retro_request = None
                    self._retro_iter = self._retro_items(request)
        retro = self._retro_iter
        try:
            entry = (
                self._queue.get(timeout=0.5)
                if retro is None
                else (self._queue.get_nowait())
            )
        except queue.Empty:
            entry = None
        if entry is not None:
            with self._idle:
                self._pending -= 1
                self._busy = entry[2] is not None
                self._idle.notify_all()
            return entry[2]
        if retro is None:
            return None
        with self._idle:
            self._busy = True
        try:
            return next(retro)
        except StopIteration:
            with self._lock:
                if self._retro_iter is retro:
                    self._retro_iter = None
        except Exception:
            logger.debug("privacy scan: retro listing failed", exc_info=True)
            with self._lock:
                self._retro_iter = None
        with self._idle:
            self._busy = False
            self._idle.notify_all()
        return None

    def _process(self, item: _Item) -> None:
        if isinstance(item, _LoadItem):
            self._switch(item)
            return
        if isinstance(item, _LookItem):
            try:
                self._ensure_folder()  # a switch here drops the item too
                if item.epoch == self._probe_epoch:
                    self._flush_dropped(item)
                    self._scan_look(item)
            finally:
                _remove_tree(item.local_dir)
                self._look_finished()
            return
        if item.retro and item.gen != self._gen:
            return  # listed for a session that is no longer loaded
        self._ensure_folder()
        self._flush_dropped(item)
        if isinstance(item, _FlowItem):
            self._scan_flow(item)
        elif isinstance(item, _VersionItem):
            self._scan_version(item)
        elif isinstance(item, _SweepItem):
            self._scan_sweep(item)
        elif isinstance(item, _SweepDone):
            _prune_empty_dirs(item.root)

    # -- folder / ledger -------------------------------------------------------

    def _folder_now(self) -> Path | None:
        if self._folder_fn is not None:
            return self._folder_fn()
        return current_timeline_folder()

    def _privacy_dir(self) -> Path | None:
        folder = self._folder_now()
        return folder / FOLDER_NAME if folder is not None else None

    def _ensure_folder(self) -> None:
        """Worker: follow the session timeline's folder (lazy backstop of
        :meth:`switch_folder`).
        """
        folder = self._folder_now()
        if folder is not None and (folder != self._folder or self._stale):
            self._switch_to(folder)

    def _switch(self, item: _LoadItem) -> None:
        """Worker: load the session timeline's folder (see switch_folder)."""
        folder = self._folder_now() or item.folder
        if folder is not None and (folder != self._folder or self._stale):
            self._switch_to(folder)

    def _switch_to(self, folder: Path) -> None:
        """Worker: load ``folder``; after a real switch with a profile active
        (and auto scan mode), retro-scan the new session; tell the listeners.
        """
        previous = self._folder
        self._load(folder)
        auto = _auto_scan()
        with self._lock:
            needles, fp, mset = self._needles, self._fp, self._mset
            if (
                auto
                and needles is not None
                and fp is not None
                and mset is not None
                and previous is not None
                and previous != folder
            ):
                # The new session's flows and versions not yet scanned for
                # the active markers (idempotent per item: coverage).
                self._retro_request = _RetroRequest(
                    needles, fp, self._marker_list, mset
                )
        self._notify_reset()

    def _load(self, folder: Path) -> None:
        privacy = folder / FOLDER_NAME
        hits = [
            rec
            for line in _read_jsonl(privacy / HITS_FILE)
            if (rec := HitRecord.from_json(line)) is not None
        ]
        lines = _read_jsonl(privacy / COVERAGE_FILE)
        # Marker set definitions first: a coverage line refers to one.
        sets = {
            str(line["set"]): frozenset(str(d) for d in line.get("markers") or ())
            for line in lines
            if line.get("skip") == "markers" and line.get("set")
        }
        covered: set[tuple[str, str, int]] = set()
        covered_markers: dict[tuple[str, str, int], tuple[str, ...]] = {}
        version_paths = set()
        for line in lines:
            key = str(line.get("key") or "")
            if key.startswith("file:") and "@" in key:
                version_paths.add(_canonical(key[5:].rpartition("@")[0]))
            if line.get("skip") in (None, "unscannable") and key:
                entry = (key, str(line.get("fp")), line.get("engine"))
                # An undefined set (a lost line) resolves to no marker: the
                # item is scanned again rather than missed.
                # Sweep items are never looked up: no marker sets for them.
                mset = None if key.startswith("sweep:") else line.get("set")
                _note_cover(covered, covered_markers, entry, mset)
        with self._lock:
            switched = self._folder is not None and folder != self._folder
            if switched:
                self._flow_dir = None  # the old session's mitmproxy folder
                self._retro_iter = None
            self._folder = folder
            self._stale = False
            self._gen += 1
            self.revision += 1
            self._hits = []
            self._by_flow = {}
            self._by_file = {}
            self._seen = set()
            self._emitted = set()
            self._version_sets = {}
            self._file_last = {}
            self._covered = covered
            self._covered_markers = covered_markers
            self._sets_written = set(sets)
            self._marker_sets.update(sets)
            self._version_paths |= version_paths
            for rec in hits:
                self._index(rec)
            self._rebuild_novelty()
            self._recount()
        if switched:
            self._drop_probes()

    def _index(self, rec: HitRecord) -> None:
        """Lock held: add ``rec`` to the in-memory views."""
        self._hits.append(rec)
        if rec.flow_id:
            self._by_flow.setdefault(rec.flow_id, []).append(rec)
        if rec.device_path:
            self._by_file.setdefault(rec.device_path, []).append(rec)

    def _missing(
        self, key: str, fp: str, want: frozenset[str]
    ) -> frozenset[str] | None:
        """The marker digests of ``want`` that item ``key`` was not scanned
        for under ``fp`` (None: the item was not scanned for ``fp`` at all).
        """
        entry = (key, fp, ENGINE_VERSION)
        with self._lock:
            if entry not in self._covered:
                return None
            names = self._covered_markers.get(entry)
            if names is None:  # an older ledger line: every marker
                return frozenset()
            missing = want
            for name in names:
                missing = missing - self._marker_sets.get(name, frozenset())
                if not missing:
                    break
        return missing

    def _hit_vkey(self, rec: HitRecord) -> str:
        """The value key of a record (older records: by the active marker
        they map to, see _legacy_vkey, else ``id:<marker id>``).
        """
        return (
            rec.value_key
            or self._legacy_vkey(rec.marker_id, rec.label)
            or f"id:{rec.marker_id}"
        )

    def _legacy_vkey(self, marker_id: str, label: str) -> str | None:
        """The active marker an older record (no value key) belongs to
        (:func:`legacy_value_key`, cached per active marker set).
        """
        key = (marker_id, label)
        if key in self._aliases:
            return self._aliases[key]
        found = legacy_value_key(marker_id, label, self._digest_of, self._markers)
        if marker_id not in self._digest_of:
            self._aliases[key] = found
        return found

    def _known_keys(self, rec: HitRecord) -> tuple[str, ...]:
        """The value keys a recorded hit stands for in the "already
        recorded" checks (older records: their id and the marker they map to).
        """
        if rec.value_key:
            return (rec.value_key,)
        legacy = self._legacy_vkey(rec.marker_id, rec.label)
        own = f"id:{rec.marker_id}"
        return (own, legacy) if legacy else (own,)

    def _rebuild_novelty(self) -> None:
        """Lock held: the novelty keys of the loaded records (``_seen``,
        and ``_emitted`` for those that made a timeline line). An older
        record counts under its id as well as under the marker it maps to.
        """
        self._seen = set()
        self._emitted = set()
        for rec in self._hits:
            for vkey in self._known_keys(rec):
                key = _novelty_key(rec, vkey)
                self._seen.add(key)
                if rec.new:
                    self._emitted.add(key)

    def _is_done(self, item: _Item) -> bool:
        """``item`` was already scanned for every marker it carries."""
        with self._lock:
            want = self._marker_sets.get(item.mset, frozenset())
        missing = self._missing(item.key(), item.fp, want)
        return missing is not None and not missing

    def _ledger(
        self,
        item: _Item,
        *,
        sha256: str | None = None,
        size: int | None = None,
        truncated: bool = False,
        started: float | None = None,
        n_hits: int = 0,
        skip: str | None = None,
        extra: dict | None = None,
    ) -> None:
        key = item.key()
        line = {
            "v": RECORD_VERSION,
            "at": time.time(),
            "key": key,
            "fp": item.fp,
            "engine": ENGINE_VERSION,
            "sha256": sha256,
            "bytes": size,
            "truncated": truncated,
            "ms": round((time.monotonic() - started) * 1000, 1) if started else None,
            "n_hits": n_hits,
            "skip": skip,
            "retro": item.retro,
        }
        if extra:
            line.update(extra)
        lines = [line]
        if item.mset:
            line["set"] = item.mset
            if item.delta:
                line["delta"] = True
            with self._lock:
                markers = self._marker_sets.get(item.mset, frozenset())
                define = item.mset not in self._sets_written
                if define:
                    self._sets_written.add(item.mset)
            if define:
                lines.insert(
                    0,
                    {
                        "v": RECORD_VERSION,
                        "at": time.time(),
                        "key": f"markers:{item.mset}",
                        "fp": item.fp,
                        "engine": ENGINE_VERSION,
                        "skip": "markers",
                        "set": item.mset,
                        "markers": sorted(markers),
                    },
                )
        self._append(COVERAGE_FILE, lines)
        if skip in (None, "unscannable"):
            entry = (key, item.fp, ENGINE_VERSION)
            mset = item.mset if not isinstance(item, _SweepItem) else None
            with self._lock:
                _note_cover(self._covered, self._covered_markers, entry, mset)

    def _flush_dropped(self, item: _Item) -> None:
        if not self._dropped:
            return
        lines = []
        while self._dropped:
            try:
                key = self._dropped.popleft()
            except IndexError:
                break
            lines.append(
                {
                    "v": RECORD_VERSION,
                    "at": time.time(),
                    "key": key,
                    "fp": item.fp,
                    "engine": ENGINE_VERSION,
                    "skip": "queue-full",
                }
            )
        self._append(COVERAGE_FILE, lines)

    def _append(self, name: str, lines: list[dict]) -> None:
        if not lines or self._folder is None:
            return
        target = self._folder / FOLDER_NAME / name
        text = "".join(
            json.dumps(x, ensure_ascii=False, default=str) + "\n" for x in lines
        )
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "a", encoding="utf-8") as handle:
                handle.write(text)
        except OSError:
            logger.warning(f"privacy scan: cannot write {target}", exc_info=True)

    # -- network ---------------------------------------------------------------

    def _read_detail(self, item: _FlowItem) -> dict | None:
        from sandroid.services.mitmproxy_flow_log import read_flow_detail

        flow_id = str(item.rec.get("id"))
        fresh = not item.retro and time.monotonic() - item.submitted < DETAIL_FRESH_S
        deadline = time.monotonic() + (DETAIL_RETRY_S if fresh else 0.0)
        while True:
            detail = read_flow_detail(item.flow_dir, flow_id)
            if detail is not None:
                return detail
            if time.monotonic() >= deadline or self._closed:
                return None
            time.sleep(0.1)

    def _flow_parts(self, rec: dict, detail: dict | None) -> list[tuple]:
        """``(part, data, direction, truncated, decoded)`` per scanned part.

        Without a details file only what the ``flows.jsonl`` line has: the
        URL (host, path, query) and its content-type headers.
        """
        url = f"{rec.get('host') or ''}{rec.get('path') or ''}"
        parts: list[tuple] = [
            ("url", url.encode("utf-8", "surrogatepass"), "sent", False, None)
        ]
        if detail is None:
            for key, prefix, direction in (
                ("request_content_type", "req", "sent"),
                ("response_content_type", "resp", "received"),
            ):
                value = rec.get(key)
                if value:
                    data = str(value).encode("utf-8", "surrogatepass")
                    part = f"{prefix}.header:Content-Type"
                    parts.append((part, data, direction, False, None))
            return parts
        for side, direction in (("request", "sent"), ("response", "received")):
            prefix = "req" if side == "request" else "resp"
            for pair in detail.get(f"{side}_headers") or ():
                try:
                    name, value = pair[0], pair[1]
                except (IndexError, TypeError, KeyError):
                    continue
                data = str(value).encode("utf-8", "surrogatepass")
                parts.append((f"{prefix}.header:{name}", data, direction, False, None))
            data, truncated, decoded = body_bytes(detail.get(f"{side}_body"))
            if data:
                parts.append((f"{prefix}.body", data, direction, truncated, decoded))
        return parts

    def _scan_flow(self, item: _FlowItem) -> None:
        if self._is_done(item):
            return
        started = time.monotonic()
        rec = item.rec
        # No details file (dropped by retention, never written): scan what
        # the flows.jsonl line has and mark the flow "partial", so a later
        # retro scan with the details completes it.
        detail = self._read_detail(item)
        host = str(rec.get("host") or "")
        app = rec.get("app") or None
        label, party = classify_party(host, app)
        domain = registrable_domain(host)
        recipient = {"label": label, "party": party, "host": host, "domain": domain}
        source = {
            "type": "flow",
            "flow_id": rec.get("id"),
            "flow_seq": rec.get("seq"),
            "net_seq": item.seq,
            "host": host,
            "method": rec.get("method"),
            "path": rec.get("path"),
            "app": app,
        }
        found: list[tuple] = []
        total_bytes = 0
        any_truncated = False
        for part, data, direction, truncated, decoded in self._flow_parts(rec, detail):
            total_bytes += len(data)
            aggs, capped = scan_bytes(item.needles, data, cap=DECOMPRESS_CAP * 2)
            truncated = truncated or capped
            any_truncated = any_truncated or truncated
            for agg in aggs.values():
                found.append((part, direction, truncated, decoded, agg))
        sent_markers = {
            agg.hit.marker_id for _p, d, _t, _c, agg in found if d == "sent"
        }
        # Parts already recorded for this flow and profile (an earlier
        # partial scan, a delta pass) are not recorded again.
        # Keyed by value, not marker id: a renamed marker is not recorded
        # again, a changed value under the same id is not suppressed (older
        # records, without a value key, by their marker id).
        vkeys = _vkeys(item.needles)
        with self._lock:
            known = {
                (h.part, vkey, h.transform)
                for h in self._by_flow.get(str(rec.get("id")), ())
                if h.fp == item.fp
                for vkey in self._known_keys(h)
            }
        records = []
        t = rec.get("ts_start")
        for part, direction, truncated, decoded, agg in found:
            mid, transform = agg.hit.marker_id, agg.hit.transform
            mine = {(part, vkeys.get(mid), transform), (part, f"id:{mid}", transform)}
            if mine & known:
                continue
            records.append(
                self._record(
                    item,
                    agg,
                    part=part,
                    direction=direction,
                    t=t,
                    source=source,
                    recipient=recipient,
                    novelty=(direction, domain),
                    echo=direction == "received" and agg.hit.marker_id in sent_markers,
                    truncated=truncated,
                    decoded=decoded,
                )
            )
        records = self._emit_lines(
            item, records, lens="network", of=item.seq, ref_id=rec.get("id"), pkg=app
        )
        self._commit(records)
        self._ledger(
            item,
            size=total_bytes,
            truncated=any_truncated,
            started=started,
            n_hits=len(records),
            skip="partial" if detail is None else None,
            extra={"flow_id": rec.get("id")},
        )

    # -- files -----------------------------------------------------------------

    def _scan_members(
        self, needles: NeedleSet, files: list[Path]
    ) -> tuple[list[tuple[str, dict, str, bool]], int, bool, str | None]:
        """Scan each file: ``([(member, aggs, sha, truncated)], bytes, any
        truncated, sha256 of the main file)``.
        """
        out = []
        size = 0
        any_truncated = False
        main_sha = None
        for path in files:
            try:
                with open(path, "rb") as handle:
                    aggs, sha, n, truncated = scan_stream(needles, handle)
            except OSError:
                continue
            if main_sha is None:
                main_sha = sha
            size += n
            any_truncated = any_truncated or truncated
            out.append((path.name, aggs, sha, truncated))
        return out, size, any_truncated, main_sha

    def _version_set(
        self,
        needles: NeedleSet,
        fp: str,
        mset: str,
        device_path: str,
        version_dir: Path,
    ) -> frozenset:
        """(marker, transform) pairs in a kept version for the markers of
        ``mset`` (cached, scanned once).
        """
        key = (device_path, version_dir.name, fp, mset)
        with self._lock:
            cached = self._version_sets.get(key)
        if cached is not None:
            return cached
        scanned, _n, _t, _sha = self._scan_members(
            needles, _version_members(device_path, version_dir)
        )
        found = frozenset(k for _m, aggs, _s, _t2 in scanned for k in aggs)
        with self._lock:
            self._version_sets[key] = found
        return found

    def _scan_version(self, item: _VersionItem) -> None:
        if self._is_done(item):
            return
        started = time.monotonic()
        files = _version_members(item.device_path, item.version_dir)
        if not files:
            self._ledger(item, started=started, skip="unscannable")
            return
        scanned, size, any_truncated, main_sha = self._scan_members(item.needles, files)
        current = frozenset(k for _m, aggs, _s, _t in scanned for k in aggs)
        previous = self._previous_version(item)
        before = (
            self._version_set(
                item.needles, item.fp, item.mset, item.device_path, previous
            )
            if previous is not None
            else self._last_file_set(item.device_path, item.version_dir.name)
        )
        name = item.version_dir.name
        with self._lock:
            self._version_sets[(item.device_path, name, item.fp, item.mset)] = current
            # Hits already recorded for this version and profile (a delta
            # pass, a rescan) are not recorded again.
            known = {
                (h.source.get("version"), h.part, vkey, h.transform)
                for h in self._by_file.get(item.device_path, ())
                if h.fp == item.fp
                for vkey in self._known_keys(h)
            }
        vkeys = _vkeys(item.needles)
        if not item.delta:  # a delta pass sees only some markers
            self._note_file_set(item.device_path, name, current)
        t = _version_time(item.version_dir)
        records = []
        for member, aggs, sha, truncated in scanned:
            source = {
                "type": "file",
                "device_path": item.device_path,
                "version": item.version_dir.name,
                "member": member,
                "sha256": sha,
                "pull_seq": item.pull_seq,
                "package": item.package,
            }
            for key, agg in aggs.items():
                part = f"file:{member}"
                mid, transform = key
                mine = {
                    (name, part, vkeys.get(mid), transform),
                    (name, part, f"id:{mid}", transform),
                }
                if mine & known:
                    continue
                records.append(
                    self._record(
                        item,
                        agg,
                        part=f"file:{member}",
                        direction="stored",
                        t=t,
                        source=source,
                        recipient=None,
                        novelty=("stored", item.device_path),
                        new=key not in before,
                        truncated=truncated,
                    )
                )
        records = self._emit_lines(
            item, records, lens="files", of=item.pull_seq, ref_id=None, pkg=item.package
        )
        self._commit(records)
        self._ledger(
            item,
            sha256=main_sha,
            size=size,
            truncated=any_truncated,
            started=started,
            n_hits=len(records),
            extra={"device_path": item.device_path, "version": item.version_dir.name},
        )

    @staticmethod
    def _previous_version(item: _VersionItem) -> Path | None:
        """The kept version just before ``item``'s (its sibling folder)."""
        parent = item.version_dir.parent
        number = _version_number(item.version_dir)
        if not parent.is_dir() or number < 0:
            return None
        older = [
            d
            for d in parent.iterdir()
            if d.is_dir() and 0 <= _version_number(d) < number
        ]
        return max(older, key=_version_number) if older else None

    def _last_file_set(self, device_path: str, scan_id: str) -> frozenset:
        with self._lock:
            entry = self._file_last.get(device_path)
        if entry is None:
            return frozenset()
        sid, before, current = entry
        return before if sid == scan_id else current

    def _note_file_set(self, device_path: str, scan_id: str, found: frozenset) -> None:
        with self._lock:
            entry = self._file_last.get(device_path)
            if entry is not None and entry[0] == scan_id:
                self._file_last[device_path] = (scan_id, entry[1], entry[2] | found)
            else:
                before = entry[2] if entry is not None else frozenset()
                self._file_last[device_path] = (scan_id, before, found)

    def _scan_sweep(self, item: _SweepItem) -> None:
        started = time.monotonic()
        scanned, size, truncated, sha = self._scan_members(item.needles, [item.local])
        aggs = scanned[0][1] if scanned else {}
        if not aggs:
            with contextlib.suppress(OSError):
                item.local.unlink()
            self._ledger(
                item,
                sha256=sha,
                size=size,
                truncated=truncated,
                started=started,
                skip=None if scanned else "unscannable",
            )
            return
        before = self._last_file_set(item.device_path, item.sweep_id)
        self._note_file_set(item.device_path, item.sweep_id, frozenset(aggs))
        source = {
            "type": "file",
            "device_path": item.device_path,
            "version": f"sweep:{item.sweep_id}",
            "member": item.member,
            "sha256": sha,
            "pull_seq": None,
            "package": item.package,
            "local": str(item.local),
        }
        if item.run_id:
            source["run_id"] = item.run_id
        records = [
            self._record(
                item,
                agg,
                part=f"file:{item.member}",
                direction="stored",
                t=time.time(),
                source=source,
                recipient=None,
                novelty=("stored", item.device_path),
                new=key not in before,
                truncated=truncated,
            )
            for key, agg in aggs.items()
        ]
        records = self._emit_lines(
            item, records, lens="files", of=None, ref_id=None, pkg=item.package
        )
        self._commit(records)
        self._ledger(
            item,
            sha256=sha,
            size=size,
            truncated=truncated,
            started=started,
            n_hits=len(records),
        )

    def _scan_look(self, item: _LookItem) -> None:
        """Worker: scan a quick-look-style copy (see :class:`_LookItem`).

        Hits already recorded for the file and profile (any version, any
        earlier copy) are not recorded again: a preference file rewritten
        every few seconds with the same values adds nothing. With new
        records, a probe's copy becomes the file's quick-look copy first (so
        the marks resolve against it) and the pull signal is fired after.
        The private copy is always deleted (``_process``).
        """
        if item.skip:
            self._ledger(
                item,
                size=item.size,
                skip=item.skip,
                extra={"device_path": item.device_path, "digest": item.digest},
            )
            return
        if self._is_done(item):
            return
        started = time.monotonic()
        scanned, size, any_truncated, main_sha = self._scan_members(
            item.needles, item.members
        )
        version = QUICKLOOK_PREFIX + item.digest[:12]
        extra = {"device_path": item.device_path, "version": version}
        if not scanned:
            self._ledger(item, started=started, skip="unscannable", extra=extra)
            return
        path = item.device_path
        scan_id = item.key()
        current = frozenset(k for _m, aggs, _s, _t in scanned for k in aggs)
        before = self._last_file_set(path, scan_id)
        if not item.delta:
            self._note_file_set(path, scan_id, current)
        vkeys = _vkeys(item.needles)
        with self._lock:
            known = {
                (h.part, vkey, h.transform)
                for h in self._by_file.get(path, ())
                if h.fp == item.fp
                for vkey in self._known_keys(h)
            }
        found = []
        for member, aggs, sha, truncated in scanned:
            part = f"file:{member}"
            for key, agg in aggs.items():
                mid, transform = key
                mine = {
                    (part, vkeys.get(mid), transform),
                    (part, f"id:{mid}", transform),
                }
                if not mine & known:
                    found.append((member, sha, truncated, key, agg))
        kept: Path | None = None
        record = item.record
        if found and item.promote:
            kept = self._promote(item)
        pulled_at = record.get("pulled_at")
        records = []
        for member, sha, truncated, key, agg in found:
            source = {
                "type": "file",
                "device_path": path,
                "version": version,
                "member": member,
                "sha256": sha,
                "pull_seq": None,
                "package": item.package,
                "pulled_at": pulled_at,
            }
            records.append(
                self._record(
                    item,
                    agg,
                    part=f"file:{member}",
                    direction="stored",
                    t=item.t,
                    source=source,
                    recipient=None,
                    novelty=("stored", path),
                    new=key not in before,
                    truncated=truncated,
                )
            )
        records = self._emit_lines(
            item, records, lens="files", of=None, ref_id=None, pkg=item.package
        )
        self._commit(records)
        self._ledger(
            item,
            sha256=main_sha,
            size=size,
            truncated=any_truncated,
            started=started,
            n_hits=len(records),
            extra={**extra, "promoted": kept is not None} if item.promote else extra,
        )
        if kept is not None:
            _notify_look(path, kept, record, item.serial)

    def _promote(self, item: _LookItem) -> Path | None:
        """Make a probe's copy ``item.device_path``'s quick-look copy (under
        ``pull_lock("quicklook:<path>")``, like a quick look). Not when the
        current quick-look copy is newer (an analyst's look after the
        probe's pull). Returns the copy's folder (None: not promoted).
        """
        import shutil

        from sandroid.core import watchlist_store as store

        path = item.device_path
        try:
            with store.pull_lock(f"quicklook:{path}"):
                ours = _epoch(item.record.get("pulled_at"))
                theirs = _epoch((store.quicklook_record(path) or {}).get("pulled_at"))
                if ours is not None and theirs is not None and theirs > ours:
                    return None
                incoming = store.quicklook_staging(path)
                try:
                    for member in item.members:
                        shutil.move(str(member), str(incoming / member.name))
                    return store.keep_quicklook(path, incoming, item.record)
                except Exception:
                    store.discard_quicklook_staging(path)
                    raise
        except Exception:
            logger.debug(f"privacy scan: {path} not promoted", exc_info=True)
            return None

    # -- records / timeline --------------------------------------------------

    def _record(
        self,
        item: _Item,
        agg: _Agg,
        *,
        part: str,
        direction: str,
        t: Any,
        source: dict,
        recipient: dict | None,
        novelty: tuple,
        new: bool | None = None,
        echo: bool = False,
        truncated: bool = False,
        decoded: str | None = None,
    ) -> HitRecord:
        hit = agg.hit
        vkey = _vkeys(item.needles).get(hit.marker_id)
        key = (vkey or f"id:{hit.marker_id}", hit.transform, *novelty)
        # Older records also count under their marker id.
        by_id = (f"id:{hit.marker_id}", hit.transform, *novelty)
        with self._lock:
            if new is None:
                new = key not in self._seen and by_id not in self._seen
            self._seen.add(key)
            marker = self._markers.get(hit.marker_id)
        when = float(t) if isinstance(t, (int, float)) else None
        return HitRecord(
            v=RECORD_VERSION,
            at=time.time(),
            t=when,
            fp=item.fp,
            engine=ENGINE_VERSION,
            marker_id=hit.marker_id,
            label=hit.label,
            tag=hit.tag,
            kind=hit.kind,
            transform=hit.transform,
            confidence=agg.confidence,
            part=part,
            direction=direction,
            count=agg.count,
            offsets=tuple(agg.offsets),
            snippet=agg.snippet,
            source=source,
            recipient=recipient,
            new=bool(new),
            echo=echo,
            truncated=truncated,
            retro=item.retro,
            encoded=is_encoded(hit.transform),
            approx=is_approx(marker, hit.transform),
            decoded=decoded,
            value_key=vkey,
        )

    def _emit_lines(
        self,
        item: _Item,
        records: list[HitRecord],
        *,
        lens: str,
        of: int | None,
        ref_id: Any,
        pkg: str | None,
    ) -> list[HitRecord]:
        """One ``privacy/sent|stored`` line per new finding (not yet emitted)."""
        out = []
        for rec in records:
            if not rec.new or rec.direction == "received":
                out.append(rec)
                continue
            with self._lock:
                key = _novelty_key(rec, self._hit_vkey(rec))
                by_id = _novelty_key(rec, f"id:{rec.marker_id}")
                if key in self._emitted or by_id in self._emitted:
                    out.append(rec)
                    continue
                self._emitted.add(key)
            seq = self._emit_line(rec, lens=lens, of=of, ref_id=ref_id, pkg=pkg)
            out.append(_replace_seq(rec, seq) if seq is not None else rec)
        return out

    def _emit_line(
        self, rec: HitRecord, *, lens: str, of: int | None, ref_id: Any, pkg: str | None
    ) -> int | None:
        ref: dict[str, Any] = {"path": f"{FOLDER_NAME}/{HITS_FILE}", "lens": lens}
        if of is not None:
            ref["of"] = of
        if ref_id is not None:
            ref["id"] = ref_id
        data: dict[str, Any] = {
            "marker_id": rec.marker_id,
            "label": rec.label,
            "tag": rec.tag,
            "transform": rec.transform,
            "confidence": rec.confidence,
            "part": rec.part,
            "direction": rec.direction,
            "count": rec.count,
            "fp": rec.fp,
            "engine": rec.engine,
            "retro": rec.retro,
        }
        if rec.source.get("run_id"):
            data["run_id"] = rec.source["run_id"]
        transform = _transform_words(rec.transform)
        if rec.direction == "sent":
            src = rec.source
            recipient = rec.recipient or {}
            data.update(
                host=src.get("host"),
                method=src.get("method"),
                path=src.get("path"),
                flow_seq=src.get("flow_seq"),
                party=recipient.get("party"),
                recipient=recipient.get("label"),
            )
            summary = (
                f"{rec.label} sent to {src.get('host') or 'an unknown host'}, "
                f"{_part_words(rec.part)}, {transform}"
            )
            kind = "sent"
        else:
            src = rec.source
            data.update(
                path=src.get("device_path"),
                version=src.get("version"),
                member=src.get("member"),
            )
            try:
                from sandroid.core.watchlist_store import owner_and_relative

                where = owner_and_relative(str(src.get("device_path")))[1]
            except Exception:
                where = str(src.get("device_path"))
            summary = f"{rec.label} stored in {where}, {transform}"
            kind = "stored"
        try:
            from sandroid.core.timeline import get_timeline

            return get_timeline().emit(
                "privacy",
                kind,
                summary=summary,
                actor="app",
                level="info",
                t=rec.t,
                data=data,
                ref=ref,
                pkg=pkg,
            )
        except Exception:
            logger.debug("privacy scan: timeline line failed", exc_info=True)
            return None

    def _commit(self, records: list[HitRecord]) -> None:
        if not records:
            return
        self._append(HITS_FILE, [r.to_json() for r in records])
        with self._lock:
            self.revision += 1
            for rec in records:
                self._index(rec)
                key = self._hit_vkey(rec)
                if rec.fp == self._fp and key in self._value_key:
                    self._found_values.add(self._value_key[key])
                    self._hits_total += 1
                    self._last_hit_at = rec.at
            listeners = list(self._listeners)
        for rec in records:
            for cb in listeners:
                try:
                    cb(rec)
                except Exception:
                    logger.debug("privacy scan: listener failed", exc_info=True)

    # -- retro -------------------------------------------------------------------

    def _retro_items(self, request: _RetroRequest) -> Iterator[_Item]:
        """Items of the session to scan for ``request`` (lazily, oldest first).

        An item not yet scanned for the fingerprint gets every marker; one
        scanned for it, but not for some of the markers (they were added or
        changed since), gets only those (a delta pass, needles built from
        just them); one scanned for all of them is skipped.

        Each item carries the folder generation it was listed for; after a
        session switch the rest is dropped (``_process``).
        """
        gen = self._gen
        now = time.monotonic()
        fp = request.fp
        # Markers with the same value (and kind, forms, group) share a
        # digest; each keeps its id, so each gets its own hits.
        by_digest: dict[str, list[Marker]] = {}
        groups: dict[str, set[str]] = {}
        for marker in request.markers:
            digest = _marker_digest(marker)
            by_digest.setdefault(digest, []).append(marker)
            if marker.group:
                groups.setdefault(marker.group, set()).add(digest)
        with self._lock:
            want = self._marker_sets.get(request.mset, frozenset(by_digest))
        deltas: dict[frozenset[str], tuple[NeedleSet, str] | None] = {}

        def aim(item: _Item) -> bool:
            """Point ``item`` at the markers it still needs (False: none)."""
            missing = self._missing(item.key(), fp, want)
            if missing is None:
                return True
            if not missing:
                return False
            if missing not in deltas:
                # Whole groups: a group's proximity boost needs every member
                # (their hits already recorded are not recorded again).
                wide = set(missing)
                for digest in missing:
                    for marker in by_digest.get(digest, ()):
                        if marker.group:
                            wide |= groups[marker.group]
                scan = frozenset(wide)
                needles = build_needles(
                    m for d, ms in by_digest.items() if d in scan for m in ms
                )
                mset = _set_digest(scan)
                with self._lock:
                    self._marker_sets[mset] = scan
                deltas[missing] = (needles, mset) if len(needles) else None
            delta = deltas[missing]
            if delta is None:
                return False
            item.needles, item.mset, item.delta = delta[0], delta[1], True
            return True

        flow_dir = self.flow_dir_now()
        if flow_dir is not None:
            from sandroid.services.mitmproxy_flow_log import _read_records

            records, _offset = _read_records(flow_dir / "flows.jsonl", 0)
            for rec in records:
                if rec.get("kind") == "tls" or not rec.get("id"):
                    continue
                item = _FlowItem(
                    request.needles,
                    fp,
                    now,
                    retro=True,
                    gen=gen,
                    mset=request.mset,
                    rec=rec,
                    flow_dir=flow_dir,
                    seq=None,
                )
                if aim(item):
                    yield item
        for version_dir, device_path in _kept_versions():
            item = _VersionItem(
                request.needles,
                fp,
                now,
                retro=True,
                gen=gen,
                mset=request.mset,
                device_path=device_path,
                version_dir=version_dir,
                pull_seq=None,
                package=_package_of(device_path),
            )
            if aim(item):
                yield item


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _transform_words(transform: str) -> str:
    """``sha256(lower(value))`` -> ``sha256 of the lower-case value``."""
    try:
        from sandroid.core.report_engine import transform_words

        return transform_words(transform)
    except Exception:
        return short_transform(transform)


def _part_words(part: str) -> str:
    """``req.body`` -> ``request body``, ``url`` -> ``URL``."""
    try:
        from sandroid.core.report_engine import part_words

        return part_words(part)
    except Exception:
        return part_label(part)


@dataclass(frozen=True)
class RunScope:
    """Which findings belong to one run (the run report and the Sessions
    lens Privacy tab both use this one definition).

    A run is the recording it replays plus its Play: a finding belongs to
    the run when its item happened in the recording window (``record-start``
    to ``record-stop``) or in the Play window (Play start to the run's
    completion), or when it carries the run's id (the end-of-run sweep,
    found after the run's end). Overlapping windows are merged.

    Attributes:
        run_id: The run's id (sweep records carry it), or None.
        windows: ``(t0, t1)`` epoch windows, sorted, not overlapping.
    """

    run_id: str | None
    windows: tuple[tuple[float, float], ...] = ()

    def covers(self, rec: HitRecord) -> bool:
        """``rec`` belongs to the run."""
        if self.run_id and rec.source.get("run_id") == self.run_id:
            return True
        t = rec.t
        return t is not None and any(a <= t <= b for a, b in self.windows)


def run_scope(
    run_id: str | None,
    play: tuple[float | None, float | None] | None,
    record: Any = None,
) -> RunScope:
    """The :class:`RunScope` of a run from its Play window and the window of
    the recording it replays (either may be missing or partial).
    """
    windows: list[tuple[float, float]] = []
    for window in (record, play):
        if not isinstance(window, (list, tuple)) or len(window) != 2:
            continue
        a, b = window
        if not isinstance(a, (int, float)):
            continue
        b = b if isinstance(b, (int, float)) else a
        windows.append((float(a), float(max(a, b))))
    windows.sort()
    merged: list[tuple[float, float]] = []
    for a, b in windows:
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return RunScope(run_id or None, tuple(merged))


def run_scope_of(summary: Any) -> RunScope | None:
    """The :class:`RunScope` of a run summary / :class:`RunRecord` (its
    ``recorded_at`` / ``completed_at`` Play window and ``record_window``),
    or None without a Play start.
    """

    def get(name: str) -> Any:
        if isinstance(summary, dict):
            return summary.get(name)
        return getattr(summary, name, None)

    def epoch(value: Any) -> float | None:
        if not value:
            return None
        try:
            from datetime import datetime

            dt = datetime.fromisoformat(str(value))
        except (TypeError, ValueError):
            return None
        return (dt if dt.tzinfo else dt.astimezone()).timestamp()

    start = epoch(get("recorded_at"))
    if start is None:
        return None
    end = epoch(get("completed_at"))
    return run_scope(get("run_id"), (start, end), get("record_window"))


def run_hits(records: list[HitRecord], scope: RunScope) -> list[HitRecord]:
    """The records of one run (see :class:`RunScope`)."""
    return [h for h in records if scope.covers(h)]


def read_hits(folder: Path | str) -> tuple[list[HitRecord], bool]:
    """Read a session's stored findings (read-only; file I/O, not on the UI
    thread).

    Args:
        folder: The session's timeline folder.

    Returns:
        ``(records, scanned)``: ``scanned`` means the privacy scan ran in
        that session (its ``coverage.jsonl`` or ``hits.jsonl`` exists).
    """
    privacy = Path(folder) / FOLDER_NAME
    records = [
        rec
        for line in _read_jsonl(privacy / HITS_FILE)
        if (rec := HitRecord.from_json(line)) is not None
    ]
    scanned = bool(records) or (privacy / COVERAGE_FILE).is_file()
    return records, scanned


def current_timeline_folder() -> Path | None:
    """The live session timeline's folder (what the scan writes below)."""
    from sandroid.core import timeline

    try:
        status = timeline.get_timeline().status()
        if status.folder:
            return Path(status.folder)
    except Exception:
        pass
    try:
        return timeline.timeline_folder()
    except Exception:
        return None


@functools.lru_cache(maxsize=4096)
def _marker_digest(marker: Marker) -> str:
    """Short digest of what a marker's needles look for: its value, kind,
    forms and group, not its id, label or tag. A changed value is a new
    marker for coverage; a renamed one with the same value is not. It is
    also a record's ``value_key``.
    """
    raw = json.dumps(
        [marker.value, marker.kind, sorted(marker.forms), marker.group],
        ensure_ascii=False,
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


#: _vkeys per needle set; weak, so a dropped set (and its automata, ~100 MB
#: at a full profile) is freed instead of lingering in a cache.
_VKEYS: weakref.WeakKeyDictionary[NeedleSet, dict[str, str]] = (
    weakref.WeakKeyDictionary()
)


def _vkeys(needles: NeedleSet) -> dict[str, str]:
    """Marker id -> value key for the markers of ``needles`` (cached per
    needle set; callers do not change the dict).
    """
    vkeys = _VKEYS.get(needles)
    if vkeys is None:
        vkeys = _VKEYS[needles] = {m.id: _marker_digest(m) for m in needles.markers}
    return vkeys


_LABEL_PACKAGE_RE = re.compile(r"\(([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)\)\s*$")


def value_keys(markers: Iterable[Marker]) -> tuple[dict[str, str], dict[str, str]]:
    """``(marker id -> value key, value key -> seeded value)`` of ``markers``.

    The value key is the marker's digest (:func:`_marker_digest`); a seeded
    value is its group, else the key itself (GPS latitude + longitude, or
    one contact's fields, count once).
    """
    markers = list(markers)
    digest_of = {m.id: _marker_digest(m) for m in markers}
    by_id = {m.id: m for m in markers}
    value_of = {d: (by_id[mid].group or d) for mid, d in digest_of.items()}
    return digest_of, value_of


def legacy_value_key(
    marker_id: str,
    label: str,
    digest_of: dict[str, str],
    markers: dict[str, Marker],
) -> str | None:
    """The value key of the marker an older record (no value key) belongs to.

    Its id when that is still a marker; else, for an id that became per-app
    (``android_id`` -> ``android_id@<pkg>``), the marker of the package its
    label names (``"Android ID (<pkg>)"``; none when that package has no
    marker); for a label without a package, the one with the same label,
    else the only one of that id.
    """
    digest = digest_of.get(marker_id)
    if digest is not None:
        return digest
    prefix = f"{marker_id}@"
    ids = [mid for mid in digest_of if mid.startswith(prefix)]
    pkg = _label_package(label)
    pick = None
    if pkg:
        # The label names its app: that app's marker or none (never another
        # app's Android ID).
        if prefix + pkg in digest_of:
            pick = prefix + pkg
    else:
        same = [mid for mid in ids if markers[mid].label == label]
        if len(same) == 1:
            pick = same[0]
        elif len(ids) == 1:
            pick = ids[0]
    return digest_of[pick] if pick is not None else None


def count_values(
    markers: Iterable[Marker], hits: Iterable[Any], fp: str | None = None
) -> tuple[int, int]:
    """``(values found, values total)``: what the header's PRIVACY piece shows.

    Distinct seeded values of ``markers`` (see :func:`value_keys`) with at
    least one of ``hits`` (any direction; older records mapped through
    :func:`legacy_value_key`), and all of them. With ``fp``, only hits of
    that profile fingerprint count. The service's summary counts the same.
    """
    markers = list(markers)
    by_id = {m.id: m for m in markers}
    digest_of, value_of = value_keys(markers)
    found: set[str] = set()
    for hit in hits:
        if fp is not None and getattr(hit, "fp", None) != fp:
            continue
        marker_id = str(getattr(hit, "marker_id", "") or "")
        key = (
            getattr(hit, "value_key", None)
            or legacy_value_key(
                marker_id, str(getattr(hit, "label", "") or ""), digest_of, by_id
            )
            or f"id:{marker_id}"
        )
        if key in value_of:
            found.add(value_of[key])
    return len(found), len(set(value_of.values()))


def _label_package(label: str) -> str | None:
    """``"Android ID (com.example.app)"`` -> ``com.example.app``."""
    match = _LABEL_PACKAGE_RE.search(label or "")
    return match.group(1) if match else None


def _note_cover(
    covered: set[tuple[str, str, int]],
    covered_markers: dict[tuple[str, str, int], tuple[str, ...]],
    entry: tuple[str, str, int],
    mset: str | None,
) -> None:
    """Record that ``entry`` was scanned for marker set ``mset`` (None: an
    older line, every marker). Once covered for every marker, it stays so.
    The set digests are interned: items share one string per set.
    """
    known = entry in covered
    covered.add(entry)
    names = covered_markers.get(entry)
    if not mset:
        covered_markers.pop(entry, None)
        return
    if known and names is None:
        return  # covered for every marker (an older line, a sweep)
    name = sys.intern(str(mset))
    if names is None:
        covered_markers[entry] = (name,)
    elif name not in names:
        covered_markers[entry] = (*names, name)


def _set_digest(digests: Iterable[str]) -> str:
    """Short digest of a set of marker digests (a coverage line's ``set``)."""
    joined = "\n".join(sorted(set(digests)))
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def _canonical(device_path: str) -> str:
    try:
        from sandroid.core.adb_utils import canonical_device_path

        return canonical_device_path(device_path)
    except Exception:
        return device_path


def _novelty_key(rec: HitRecord, vkey: str) -> tuple:
    """(value, transform, direction, where): one timeline line each."""
    if rec.direction == "stored":
        where = rec.source.get("device_path")
    else:
        where = (rec.recipient or {}).get("domain") or registrable_domain(
            str(rec.source.get("host") or "")
        )
    return (vkey, rec.transform, rec.direction, where)


def _replace_seq(rec: HitRecord, seq: int) -> HitRecord:
    from dataclasses import replace

    return replace(rec, tl_seq=seq)


def _tags(records: list[HitRecord]) -> list[TagInfo]:
    by_marker: dict[str, list[HitRecord]] = {}
    for rec in records:
        by_marker.setdefault(rec.marker_id, []).append(rec)
    tags = []
    for marker_id, recs in by_marker.items():
        best = min(recs, key=lambda r: CONFIDENCES.index(r.confidence))
        direction = min(
            (r.direction for r in recs), key=lambda d: _DIRECTION_RANK.get(d, 9)
        )
        if direction == "stored":
            party = "stored"
        else:
            party = (recs[0].recipient or {}).get("party") or "unknown"
        tags.append(
            TagInfo(
                tag=best.tag,
                label=best.label,
                marker_id=marker_id,
                party=party,
                direction=direction,
                encoded=all(r.encoded for r in recs),
                approx=all(r.approx for r in recs),
                confidence=best.confidence,
            )
        )
    tags.sort(
        key=lambda g: (
            CONFIDENCES.index(g.confidence),
            _DIRECTION_RANK.get(g.direction, 9),
            g.label.lower(),
        )
    )
    return tags


def _read_jsonl(path: Path) -> list[dict]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    out = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _package_of(device_path: str) -> str | None:
    try:
        from sandroid.core.watchlist_store import package_of

        return package_of(device_path)
    except Exception:
        return None


def _version_number(version: Path) -> int:
    match = re.match(r"^v(\d+)_", version.name)
    return int(match.group(1)) if match else -1


def _version_members(device_path: str, version_dir: Path) -> list[Path]:
    """The kept copy of a version: main file, then ``-wal``/``-journal``."""
    from sandroid.core import watchlist_store

    main = watchlist_store.version_file(version_dir, device_path)
    files = [main, *(Path(f"{main}{s}") for s in _COMPANIONS)]
    return [f for f in files if f.is_file()]


def _version_time(version_dir: Path) -> float | None:
    try:
        from sandroid.core.watchlist_store import version_time

        when = version_time(version_dir)
        return when.timestamp() if when is not None else None
    except Exception:
        return None


def _device_path_of(root: Path, row: Path) -> str | None:
    """Undo ``watchlist_store.row_dir`` for a version without a record."""
    try:
        parts = row.relative_to(root).parts
    except ValueError:
        return None
    if not parts:
        return None
    owner, rest = parts[0], "/".join(parts[1:])
    if owner == "_device":
        return "/" + rest
    if rest.startswith("@de/"):
        return f"/data/user_de/0/{owner}/{rest[4:]}"
    if rest.startswith("@ext/"):
        return f"/sdcard/Android/data/{owner}/{rest[5:]}"
    return f"/data/data/{owner}/{rest}"


def _kept_versions() -> Iterator[tuple[Path, str]]:
    """``(version dir, device path)`` of every kept version of the session.

    The device path comes from ``acquisition.json``; versions kept without
    one (the AI pull path) get it from their folder.
    """
    try:
        from sandroid.core import watchlist_store

        root = watchlist_store.files_root()
    except Exception:
        return
    if not root.is_dir():
        return
    found = []
    for current, dirs, _files in os.walk(root):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for name in dirs:
            if _VERSION_DIR_RE.match(name):
                found.append(Path(current) / name)
    for version_dir in sorted(found, key=lambda d: (str(d.parent), _version_number(d))):
        record = watchlist_store.version_record(version_dir) or {}
        device_path = record.get("device_path")
        if not (isinstance(device_path, str) and device_path):
            device_path = _device_path_of(root, version_dir.parent)
        if device_path:
            yield version_dir, device_path


def _default_flow_dir() -> Path | None:
    try:
        from sandroid.services.mitmproxy_flow_log import resolve_flow_dir

        flow_dir = resolve_flow_dir()
    except Exception:
        return None
    return flow_dir if flow_dir.is_dir() else None


def _prune_empty_dirs(root: Path) -> None:
    """Remove the empty folders a sweep left (files without hits are gone)."""
    if not root.is_dir():
        return
    for directory in sorted(
        (p for p in root.rglob("*") if p.is_dir()), key=lambda p: -len(p.parts)
    ):
        with contextlib.suppress(OSError):
            directory.rmdir()
    with contextlib.suppress(OSError):
        root.rmdir()


def _remove_tree(folder: Path | None) -> None:
    """Delete one of the scan's private copy folders (``privacy/look/x``)."""
    if folder is None or folder == Path() or not folder.name:
        return
    import shutil

    shutil.rmtree(folder, ignore_errors=True)


def _main_path(path: str) -> str | None:
    """The file a write to ``path`` counts for: a ``-wal`` / ``-journal``
    for its database; None for ``-shm`` (it changes on every read) and for
    anything that is not an absolute path.
    """
    if not path.startswith("/") or path.endswith("-shm"):
        return None
    for suffix in _COMPANIONS:
        if path.endswith(suffix) and len(path) > len(suffix):
            return path[: -len(suffix)]
    return path


def _naive(when: datetime) -> datetime:
    """``when`` as naive host-local time (compares with any other)."""
    return when.astimezone().replace(tzinfo=None) if when.tzinfo else when


def _epoch(stamp: Any) -> float | None:
    """An ISO time (``acquisition.json`` ``pulled_at``) as epoch seconds."""
    if not isinstance(stamp, str) or not stamp:
        return None
    try:
        when = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    return (when if when.tzinfo else when.astimezone()).timestamp()


def _set_digest_of(files: list[Path]) -> str | None:
    """``watchlist_store.set_sha256`` of local files (by file name)."""
    from sandroid.core import watchlist_store as store

    members = {f.name: sha for f in files if (sha := store.sha256_file(f))}
    return store.set_sha256(members) if members else None


def _notify_look(path: str, kept: Path, record: dict, serial: str | None) -> None:
    """The pull signal for a promoted copy: the Files lens refreshes the
    row as for any quick look (``trigger: "quicklook"``, actor
    ``sandroid``; no timeline line: the ``privacy/stored`` line says it).
    """
    try:
        from sandroid.core import file_inspect, watch_pull, watchlist_store

        file_set = record.get("set") or {}
        outcome = watch_pull.PullOutcome(
            path,
            watch_pull.KIND_QUICKLOOK,
            "quicklook",
            "sandroid",
            version_dir=kept,
            facts=(file_set.get("size"), file_set.get("local_sha256")),
            clock=record.get("device_clock"),
            file_type=file_inspect.FileType.from_dict(record.get("type")),
            record=record,
            serial=serial,
        )
        watchlist_store.notify_pull(path, outcome)
    except Exception:
        logger.debug("privacy scan: pull signal failed", exc_info=True)


def _auto_scan() -> bool:
    """``identity.scan`` is ``auto`` (the default)."""
    return scan_mode() == "auto"


# ---------------------------------------------------------------------------
# row annotations (the lens tables, through the shared registry)
# ---------------------------------------------------------------------------

#: The provider's source name in :func:`sandroid.tui.row_annotations.registry`.
ANNOTATION_SOURCE = "privacy"

_PARTY_WORDS = {
    "third": "third party",
    "first": "first party",
    "stored": "stored on the device",
}


def party_words(party: str | None) -> str:
    """``third`` -> ``third party`` (``unknown party`` when not known)."""
    return _PARTY_WORDS.get(party or "", "unknown party")


def party_role(party: str | None) -> str:
    """Theme role of a party: third = warn, first / stored = accent."""
    if party == "third":
        return "warn"
    if party in ("first", "stored"):
        return "accent"
    return "text"


def _hit_strength(rec: HitRecord) -> tuple:
    conf = CONFIDENCES.index(rec.confidence) if rec.confidence in CONFIDENCES else 9
    return (_DIRECTION_RANK.get(rec.direction, 9), conf)


def _hit_reason(rec: HitRecord, party: str) -> str:
    """``sent to Meta, third party, sha256 of the lower-case value``."""
    how = _transform_words(rec.transform)
    if rec.direction == "stored":
        return f"stored on the device, {how}"
    if rec.direction == "received":
        return f"came back in the response, {how}"
    recipient = rec.recipient or {}
    to = recipient.get("label") or rec.source.get("host") or "unknown"
    return f"sent to {to}, {party_words(party)}, {how}"


# ---------------------------------------------------------------------------
# content marks: where inside a flow or a file a hit is
# ---------------------------------------------------------------------------
#
# A hit names its part and the *byte* offsets of its first occurrences in the
# bytes the scan read (a body's UTF-8, a file's raw bytes). The Inspector
# draws characters, so every offset is turned into a character position of
# the same text first (:func:`char_offset`), then into a place of the content
# marks grammar (:mod:`sandroid.services.content_marks`): a query parameter,
# a header, a JSON field, a form field, a preference key, or the found text
# itself where no structure applies. Database pages (a ``-wal``, the
# database file) hold cells in an order of their own: text only there.

#: Content marks of one row at most.
MARKS_MAX = 40
#: A kept copy larger than this is not read to place a hit (text marks).
MARK_READ_CAP = 1024 * 1024
#: Placed hits remembered (hits never change; the copies they were made on
#: neither, so a hit's places are worked out once).
_PLACES_MAX = 4096
_PLACES: dict[tuple, tuple[dict, ...]] = {}
_PLACES_LOCK = threading.Lock()
#: A details file / kept copy up to this size is placed on the calling
#: (UI) thread; a larger one's first placing runs on a worker, and the row's
#: marks follow with a ``registry().notify``.
PLACE_INLINE_BYTES = 64 * 1024
#: How long a missing / unreadable flow details file is remembered as
#: missing (redraws do not read it again; it may still be written).
DETAIL_MISS_S = 2.0


class _Memo:
    """A small thread-safe LRU (newest last)."""

    def __init__(self, size: int) -> None:
        self.size = size
        self._items: OrderedDict[tuple, Any] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: tuple) -> Any:
        with self._lock:
            if key not in self._items:
                return None
            self._items.move_to_end(key)
            return self._items[key]

    def put(self, key: tuple, value: Any) -> None:
        with self._lock:
            self._items[key] = value
            self._items.move_to_end(key)
            while len(self._items) > self.size:
                self._items.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


#: ``(files root, device path, version) -> _FileText``: a kept version's
#: main file read and scanned once for all its hits (versions never change;
#: a quick-look copy's ``version`` names its content's sha256, so it is keyed
#: by content too).
_FILE_TEXTS = _Memo(8)
#: ``(flow folder, flow id) -> (_FlowText, expires)``: a flow's details read
#: once for all its hits (``expires``: monotonic time a miss is forgotten,
#: ``None`` for a details file read; those never change).
_FLOW_TEXTS = _Memo(32)


def clear_place_caches() -> None:
    """Forget every placed hit and every read copy / details file (tests)."""
    with _PLACES_LOCK:
        _PLACES.clear()
    _FILE_TEXTS.clear()
    _FLOW_TEXTS.clear()


def _place_known(key: tuple) -> bool:
    with _PLACES_LOCK:
        return key in _PLACES


_PREF_ELEMENT_RE = re.compile(
    r"<([A-Za-z_][\w.\-]*)\b[^<>]*?\bname\s*=\s*(?:\"([^\"]*)\"|'([^']*)')"
)
_VERSION_LABEL_RE = re.compile(r"^v0*(\d+)_(\d\d)-(\d\d)-(\d\d)")


def char_offset(data: bytes, offset: int, errors: str = "surrogatepass") -> int:
    """The character position of byte *offset* of UTF-8 *data*.

    An offset inside a multi-byte character counts as that character's
    start. *errors* is how the shown text was decoded (``surrogatepass`` for
    a flow body stored as text, ``replace`` for a file read as text).
    """
    offset = max(0, min(int(offset), len(data)))
    back = 0
    while 0 < offset < len(data) and back < 3 and 0x80 <= data[offset] <= 0xBF:
        offset -= 1
        back += 1
    head = data[:offset]
    try:
        return len(head.decode("utf-8", errors))
    except UnicodeDecodeError:
        return len(head.decode("utf-8", "replace"))


def hit_text(rec: HitRecord) -> str | None:
    """The found text of a hit as the Inspector shows it (``None``: not
    text: undecodable bytes, or shorter / longer than a text mark takes).

    A match cut for the snippet keeps its start.
    """
    from sandroid.core.privacy_markers import NONPRINT
    from sandroid.services import content_marks as cm

    match = str((rec.snippet or ("", "", ""))[1] or "")
    if NONPRINT in match:
        return None
    if len(match) == SNIPPET_MATCH_MAX and match.endswith("..."):
        match = match[:-3]
    if not cm.TEXT_MIN <= len(match) <= cm.TEXT_MAX or not match.isprintable():
        return None
    return match


def url_place(url: str, offset: int) -> dict:
    """The place of a URL hit: the query parameter whose value holds byte
    *offset* of ``host + path``, else the URL.
    """
    from sandroid.services import content_marks as cm

    pos = char_offset(url.encode("utf-8", "surrogatepass"), offset)
    spans = cm.query_spans(url)
    names = [s[0] for s in spans]
    seen: dict[str, int] = {}
    for name, _value, _start, value_start, end in spans:
        nth = seen.get(name, 0)
        seen[name] = nth + 1
        if value_start <= pos < end:
            place: dict[str, Any] = {"part": "query", "name": name}
            if names.count(name) > 1:
                place["index"] = nth
            try:
                return cm.canonical_network_anchor(place)
            except cm.MarkError:
                break
    return {"part": "url"}


def header_place(part: str) -> dict | None:
    """``req.header:Cookie`` -> the request header ``cookie``."""
    from sandroid.services import content_marks as cm

    head, _, name = part.partition(":")
    side = {"req.header": "request", "resp.header": "response"}.get(head)
    if side is None:
        return None
    try:
        return cm.canonical_network_anchor(
            {"part": "header", "side": side, "name": name}
        )
    except cm.MarkError:
        return None


class _BodyText:
    """One side's captured body as the Inspector shows it (text, JSON nodes,
    form fields), read once for every hit in it.
    """

    def __init__(self, side: str, detail: dict) -> None:
        from sandroid.services import content_marks as cm

        self.side = side
        body = cm.body_of(detail, side)
        self.ok = cm.body_problem(body) is None
        self.text = ""
        self.data = b""
        self.ctype = ""
        self._nodes: list | None = None
        if not self.ok:
            return
        data, _truncated, decoded = body_bytes(body)
        if decoded is not None:
            # App-level compression: the offsets count unpacked bytes the
            # Inspector does not show as text.
            self.ok = False
            return
        self.data = data
        self.text = str(body.get("content") or "")[: cm.BODY_SCAN_CAP]
        self.ctype = cm.content_type(detail, side).lower()

    @property
    def nodes(self) -> list:
        from sandroid.services import content_marks as cm

        if self._nodes is None:
            looks = self.text.lstrip().startswith(("{", "["))
            self._nodes = (
                cm.scan_json(self.text) if "json" in self.ctype or looks else []
            )
        return self._nodes

    def place(self, offset: int, found: str | None) -> dict | None:
        """The place of byte *offset*: a JSON field, a form field, else the
        found text (``None``: none of them).
        """
        from sandroid.services import content_marks as cm

        if not self.ok:
            return None
        base = {"part": "body", "side": self.side}
        pos = char_offset(self.data, offset)
        if pos < len(self.text):
            node = cm.json_node_at(self.nodes, pos) if self.nodes else None
            if node is not None and node.path:
                try:
                    return cm.canonical_network_anchor(
                        {**base, "json": cm.format_json_path(node.path)}
                    )
                except cm.MarkError:
                    pass
            if "x-www-form-urlencoded" in self.ctype:
                name = _form_field_at(self.text, pos)
                if name:
                    try:
                        return cm.canonical_network_anchor({**base, "form": name})
                    except cm.MarkError:
                        pass
        if found:
            return cm.canonical_network_anchor({**base, "text": found})
        return None


class _FlowText:
    """One flow's details (``None``: not stored) and its bodies, read once
    for every hit of the flow (:data:`_FLOW_TEXTS`).
    """

    def __init__(self, detail: dict | None) -> None:
        self.detail = detail
        self._bodies: dict[str, _BodyText] = {}

    def body(self, side: str) -> _BodyText | None:
        if self.detail is None:
            return None
        got = self._bodies.get(side)
        if got is None:
            got = self._bodies[side] = _BodyText(side, self.detail)
        return got


def _detail_file(flow_dir: Path, flow_id: str) -> Path | None:
    """The details file of *flow_id* (``None``: not a bare file name)."""
    if not flow_id or Path(flow_id).name != flow_id:
        return None
    from sandroid.services.mitmproxy_flow_log import _details_dir

    return _details_dir(Path(flow_dir)) / f"{flow_id}.json"


def _flow_text_cached(flow_dir: Path, flow_id: str) -> _FlowText | None:
    """The remembered :class:`_FlowText` (a miss only while it is fresh)."""
    got = _FLOW_TEXTS.get((str(flow_dir), flow_id))
    if got is None:
        return None
    text, expires = got
    if expires is not None and time.monotonic() >= expires:
        return None
    return text


def flow_text(flow_dir: Path, flow_id: str) -> _FlowText:
    """The flow's details read once (a missing file: for a short while)."""
    text = _flow_text_cached(flow_dir, flow_id)
    if text is not None:
        return text
    detail = None
    try:
        from sandroid.services.mitmproxy_flow_log import read_flow_detail

        detail = read_flow_detail(Path(flow_dir), flow_id)
    except Exception:
        logger.debug("privacy marks: flow details unreadable", exc_info=True)
    text = _FlowText(detail)
    expires = None if detail is not None else time.monotonic() + DETAIL_MISS_S
    _FLOW_TEXTS.put((str(flow_dir), flow_id), (text, expires))
    return text


def _form_field_at(text: str, pos: int) -> str | None:
    """The form field (``name=value``) of a form body holding *pos*."""
    from sandroid.services import content_marks as cm

    for name, _value, start, _vstart, end in cm.query_spans("?" + text):
        if start <= pos + 1 < end:
            return name or None
    return None


_BODY_PARTS = ("req.body", "resp.body")


def flow_places(
    rec: HitRecord, body: Callable[[str], _BodyText | None]
) -> tuple[dict, ...]:
    """The places of a flow hit (one per offset, the same ones once).

    Args:
        rec: The hit.
        body: ``side -> _BodyText`` (``None``: the flow's details are not
            stored; body hits then get no place).
    """
    part = rec.part
    out: list[dict] = []
    if part == "url":
        src = rec.source or {}
        url = f"{src.get('host') or ''}{src.get('path') or ''}"
        out = [url_place(url, off) for off in rec.offsets or (0,)]
    elif part.startswith(("req.header:", "resp.header:")):
        place = header_place(part)
        out = [place] if place else []
    elif part in ("req.body", "resp.body"):
        side = "request" if part == "req.body" else "response"
        text = body(side)
        if text is not None:
            found = hit_text(rec)
            out = [p for off in rec.offsets if (p := text.place(off, found))]
    return _distinct(out)


def _distinct(places: list[dict]) -> tuple[dict, ...]:
    from sandroid.services import content_marks as cm

    seen: dict[str, dict] = {}
    for place in places:
        seen.setdefault(cm.anchor_id(place), place)
    return tuple(seen.values())


def version_label(name: str) -> str:
    """``v003_10-42-07`` -> ``v3 10:42:07``; ``quicklook:<sha12>`` -> ``quick
    look`` (the name itself otherwise).
    """
    if (name or "").startswith(QUICKLOOK_PREFIX):
        return "quick look"
    m = _VERSION_LABEL_RE.match(name or "")
    if m is None:
        return name or ""
    return f"v{int(m.group(1))} {m.group(2)}:{m.group(3)}:{m.group(4)}"


def _version_copy_file(device_path: str, version: str) -> Path | None:
    """The main file of kept version *version* of *device_path*; for a
    ``quicklook:<sha12>`` one, the quick-look copy while it holds that
    content (its set's sha256 starts with ``sha12``).
    """
    from sandroid.core import watchlist_store as store

    if version.startswith(QUICKLOOK_PREFIX):
        sha = version[len(QUICKLOOK_PREFIX) :]
        try:
            record = store.quicklook_record(device_path) or {}
            local = str((record.get("set") or {}).get("local_sha256") or "")
            if not sha or not local.startswith(sha):
                return None
            return store.quicklook_file(device_path)
        except Exception:
            return None
    try:
        dirs = store.version_dirs(device_path)
    except Exception:
        return None
    for d in dirs:
        if d.name == version:
            return store.version_file(d, device_path)
    return None


def _look_label(stamp: Any) -> str:
    """``quick look 10:42:07`` (as ``content_marks`` labels the copy)."""
    when = _epoch(stamp)
    if when is None:
        return "quick look"
    dt = datetime.fromtimestamp(when)
    clock = (
        dt.strftime("%H:%M:%S")
        if dt.date() == datetime.now().date()
        else dt.strftime("%m-%d %H:%M")
    )
    return f"quick look {clock}"


class _FileText:
    """The main file of one kept version, read and scanned once for every
    hit in it (:data:`_FILE_TEXTS`): its JSON nodes or preference keys.
    """

    def __init__(self, main: Path | None) -> None:
        from sandroid.core import file_inspect as fi
        from sandroid.services import content_marks as cm

        #: The main file's name (``None``: the version is not kept).
        self.member = main.name if main is not None else None
        self.data = b""
        self.nodes: list = []
        self.keys: list[tuple[int, int, str]] | None = None
        if main is None:
            return
        try:
            kind = fi.detect_kind(main)
            if kind not in ("json", "xml") or main.stat().st_size > MARK_READ_CAP:
                return
            data = main.read_bytes()
        except OSError:
            return
        self.data = data
        text = data.decode("utf-8", "replace")
        if kind == "json":
            self.nodes = cm.scan_json(text)
        else:
            self.keys = _pref_keys(main, text)

    def place(self, offset: int) -> dict | None:
        """The JSON field / preference holding byte *offset* (else None)."""
        from sandroid.services import content_marks as cm

        if not self.nodes and not self.keys:
            return None
        pos = char_offset(self.data, offset, "replace")
        if self.nodes:
            node = cm.json_node_at(self.nodes, pos)
            if node is not None and node.path:
                return {"json": cm.format_json_path(node.path)}
        elif self.keys:
            key = _pref_key_at(self.keys, pos)
            if key is not None:
                return {"key": key}
        return None


def _file_text_key(device_path: str, version: str) -> tuple:
    from sandroid.core import watchlist_store as store

    try:
        root = str(store.files_root())
    except Exception:
        root = ""
    return (root, device_path, version)


def file_text(device_path: str, version: str) -> _FileText:
    """Kept version *version* of *device_path* read once (memoised)."""
    key = _file_text_key(device_path, version)
    text = _FILE_TEXTS.get(key)
    if text is None:
        text = _FileText(_version_copy_file(device_path, version))
        _FILE_TEXTS.put(key, text)
    return text


def file_places(rec: HitRecord) -> tuple[dict, ...]:
    """The places of a file hit in the kept version it was found in.

    The main file of a JSON / preferences / text copy: the JSON field or the
    preference holding each offset; everything else (a database, its
    ``-wal`` / ``-journal``, binary XML, a copy over :data:`MARK_READ_CAP`):
    the found text. ``()``: no place (an end-of-run sweep's copy, a match
    that is not text). The copy is read once for all its hits
    (:func:`file_text`).
    """
    from sandroid.services import content_marks as cm

    src = rec.source or {}
    version = str(src.get("version") or "")
    device_path = str(src.get("device_path") or "")
    if not version or version.startswith("sweep:") or not device_path:
        return ()
    found = hit_text(rec)
    fallback = (cm.canonical_files_anchor({"text": found}),) if found else ()
    text = file_text(device_path, version)
    if text.member is None or src.get("member") != text.member:
        return fallback  # a companion (-wal / -journal): database pages
    out: list[dict] = []
    for off in rec.offsets:
        place = text.place(off)
        try:
            out.append(cm.canonical_files_anchor(place) if place else fallback[0])
        except (cm.MarkError, IndexError):
            if fallback:
                out.append(fallback[0])
    return _distinct(out)


def _file_needs_worker(device_path: str, version: str) -> bool:
    """Whether placing hits of this kept version first reads a large copy
    (not read yet, between :data:`PLACE_INLINE_BYTES` and the read cap).
    """
    if _FILE_TEXTS.get(_file_text_key(device_path, version)) is not None:
        return False
    main = _version_copy_file(device_path, version)
    if main is None:
        return False
    try:
        size = main.stat().st_size
    except OSError:
        return False
    return PLACE_INLINE_BYTES < size <= MARK_READ_CAP


def _pref_keys(file: Path, text: str) -> list[tuple[int, int, str]] | None:
    """``[(start, end, key)]`` of the preferences of a ``<map>`` file, keyed
    as the Content tab keys them (a repeated name gains ``'``); ``None``:
    not a preferences file.
    """
    import html

    from sandroid.core import file_inspect as fi

    try:
        known = fi.flatten_xml(fi._xml_root_from_file(file, "xml"))
    except Exception:
        return None
    out: list[tuple[int, int, str]] = []
    seen: set[str] = set()
    for m in _PREF_ELEMENT_RE.finditer(text):
        tag = m.group(1)
        raw = m.group(2) if m.group(2) is not None else m.group(3)
        key = html.unescape(raw or "")
        while key in seen:
            key += "'"
        seen.add(key)
        close = text.find(">", m.end())
        if close < 0:
            break
        if text[close - 1] == "/":
            end = close + 1
        else:
            stop = text.find(f"</{tag}", close)
            end = len(text) if stop < 0 else text.find(">", stop) + 1 or len(text)
        out.append((m.start(), end, key))
    if not out or not all(k in known for _s, _e, k in out):
        return None
    return out


def _pref_key_at(keys: list[tuple[int, int, str]], pos: int) -> str | None:
    for start, end, key in keys:
        if start <= pos < end:
            return key
    return None


def _remembered(key: tuple, compute: Callable[[], tuple[dict, ...] | None]):
    """A hit's places, worked out once (``None`` from *compute*: not now,
    and not remembered).
    """
    with _PLACES_LOCK:
        if key in _PLACES:
            return _PLACES[key]
    value = compute()
    if value is None:
        return ()
    with _PLACES_LOCK:
        if len(_PLACES) >= _PLACES_MAX:
            _PLACES.pop(next(iter(_PLACES)))
        _PLACES[key] = value
    return value


def _placed(
    rec: HitRecord,
    places: tuple[dict, ...],
    copy: dict | None = None,
) -> list:
    from sandroid.services.content_marks import PlacedMark

    label = str(rec.label or rec.tag or rec.marker_id)
    return [
        PlacedMark(
            anchor=place,
            reason=f"profile value: {label}",
            slot=0,
            role="warn",
            source=ANNOTATION_SOURCE,
            group=rec.marker_id,
            label=label,
            found=max(1, rec.count),
            copy=copy,
            copy_only=copy is not None,
        )
        for place in places
    ]


def _cap_marks(marks: list) -> list:
    """One mark per (place, value, copy), at most :data:`MARKS_MAX` per copy."""
    from sandroid.services.content_marks import anchor_id

    out: list = []
    seen: set[tuple] = set()
    per_copy: dict[Any, int] = {}
    for m in marks:
        copy = (m.copy or {}).get("version") or (m.copy or {}).get("pulled_at")
        key = (anchor_id(m.anchor), m.group, copy)
        if key in seen or per_copy.get(copy, 0) >= MARKS_MAX:
            continue
        seen.add(key)
        per_copy[copy] = per_copy.get(copy, 0) + 1
        out.append(m)
    return out


class PrivacyAnnotations:
    """The privacy scan as a row-annotation provider (``source="privacy"``).

    Network rows are keyed by mitmproxy flow id, Files rows by canonical
    device path. One annotation per marker found in the row: the tag word,
    coloured by party, with a reason in words and the warn row tint.
    Lookups are cached per service revision and shared with the lenses'
    Identity column, ``!`` filter and ``/`` (:meth:`flow_tags`,
    :meth:`file_tags`). New records reach ``registry().notify`` through
    :meth:`on_record` (a service listener, on the scan worker).
    """

    source = ANNOTATION_SOURCE

    def __init__(self, service: Any) -> None:
        from sandroid.tui import row_annotations

        self.service = service
        self._ra = row_annotations
        self._lock = threading.Lock()
        self._rev: Any = object()
        self._cache: dict[tuple[str, str], list] = {}
        #: ``(kind, key)`` being worked out on a worker.
        self._pending: set[tuple[str, str]] = set()

    @property
    def revision(self) -> int:
        return getattr(self.service, "revision", 0)

    def _cached(
        self,
        kind: str,
        key: str,
        compute: Callable[[str], list],
        heavy: tuple[str, Callable[[str], bool]] | None = None,
    ) -> list:
        """*compute(key)* once per service revision. *heavy*: ``(lens,
        key -> whether the first computation reads a large file)``; such a
        one runs on a worker (``[]`` meanwhile) and the row is notified.
        """
        rev = self.revision
        with self._lock:
            if rev != self._rev:
                self._rev, self._cache = rev, {}
            found = self._cache.get((kind, key))
        if found is not None:
            return found
        if heavy is not None:
            lens, needs_worker = heavy
            try:
                slow = needs_worker(key)
            except Exception:
                slow = False
            if slow:
                self._in_background(kind, key, compute, lens, rev)
                return []
        value = compute(key)
        with self._lock:
            if rev == self._rev:
                self._cache[(kind, key)] = value
        return value

    def _in_background(
        self,
        kind: str,
        key: str,
        compute: Callable[[str], list],
        lens: str,
        rev: Any,
    ) -> None:
        """Work *compute(key)* out on a worker; then notify the row."""
        job = (kind, key)
        with self._lock:
            if job in self._pending:
                return
            self._pending.add(job)

        def work() -> None:
            value = None
            try:
                value = compute(key)
            except Exception:
                logger.debug("privacy marks: placing failed", exc_info=True)
            with self._lock:
                self._pending.discard(job)
                if value is not None and rev == self._rev == self.revision:
                    self._cache[job] = value
            # A newer revision computes again, from the copies read here.
            with contextlib.suppress(Exception):
                self._ra.registry().notify(lens, (key,))

        threading.Thread(target=work, name="privacy-marks", daemon=True).start()

    # -- tags (the Identity column) -----------------------------------------

    def flow_tags(self, flow_id: str | None) -> list[TagInfo]:
        """The flow's :class:`TagInfo` s, strongest first (cached)."""
        if not flow_id:
            return []
        return self._cached("flow", flow_id, self._lookup_flow_tags)

    def file_tags(self, device_path: str | None) -> list[TagInfo]:
        """The file's (any alias) :class:`TagInfo` s, strongest first (cached)."""
        if not device_path:
            return []
        return self._cached("file", _canonical(device_path), self._lookup_file_tags)

    def _lookup_flow_tags(self, flow_id: str) -> list[TagInfo]:
        try:
            return list(self.service.tags_for_flow(flow_id))
        except Exception:
            return []

    def _lookup_file_tags(self, path: str) -> list[TagInfo]:
        try:
            for alias in _aliases(path):
                tags = self.service.tags_for_file(alias)
                if tags:
                    return list(tags)
        except Exception:
            pass
        return []

    # -- RowAnnotationProvider -----------------------------------------------

    def annotations_for(self, lens: str, key: str) -> list:
        if not key:
            return []
        if lens == self._ra.LENS_NETWORK:
            return self._cached("flow-notes", key, self._flow_notes)
        if lens == self._ra.LENS_FILES:
            return self._cached("file-notes", _canonical(key), self._file_notes)
        return []

    def filter_predicate(self, lens: str) -> Callable[[str], bool] | None:
        """No source filter: ``!`` stays inside the Network lens."""
        return None

    # -- content marks (registry().marks_for looks this up) ---------------------

    def marks_for(self, lens: str, key: str) -> tuple:
        """Where in the row the profile values are, as content marks
        (:class:`~sandroid.services.content_marks.PlacedMark`, the warn
        colour, ``source="privacy"``); cached per service revision.

        The same hits as :meth:`annotations_for`. Network: one mark per
        place of a flow (query parameter, header, JSON or form field, the
        found text). Files: per kept version (``copy``, ``copy_only``), so
        the Content tab draws only the marks of the version it shows. A hit
        with no place (binary, an end-of-run sweep's copy) gets none.
        """
        if not key:
            return ()
        if lens == self._ra.LENS_NETWORK:
            return tuple(
                self._cached(
                    "flow-marks",
                    key,
                    self._flow_marks,
                    (lens, self._flow_needs_worker),
                )
            )
        if lens == self._ra.LENS_FILES:
            return tuple(
                self._cached(
                    "file-marks",
                    _canonical(key),
                    self._file_marks,
                    (lens, self._file_needs_worker),
                )
            )
        return ()

    def _flow_marks(self, flow_id: str) -> list:
        try:
            hits = list(self.service.hits_for_flow(flow_id))
        except Exception:
            return []
        if not hits:
            return []
        flow: list[_FlowText] = []

        def body(side: str) -> _BodyText | None:
            if not flow:
                flow.append(self._flow_text(flow_id))
            return flow[0].body(side)

        out: list = []
        for rec in sorted(hits, key=_hit_strength):
            is_body = rec.part in _BODY_PARTS

            def compute(rec: HitRecord = rec, is_body: bool = is_body):
                places = flow_places(rec, body)
                # No details file (yet): try again on a later lookup.
                missing = is_body and flow and flow[0].detail is None
                return None if missing else places

            places = _remembered(("flow", flow_id, rec), compute)
            out += _placed(rec, places)
        return _cap_marks(out)

    def _flow_dir(self) -> Path | None:
        try:
            fn = getattr(self.service, "flow_dir_now", None)
            flow_dir = fn() if fn is not None else _default_flow_dir()
        except Exception:
            return None
        return Path(flow_dir) if flow_dir is not None else None

    def _flow_text(self, flow_id: str) -> _FlowText:
        """The flow's details (headers, bodies) read once (:func:`flow_text`)."""
        flow_dir = self._flow_dir()
        if flow_dir is None:
            return _FlowText(None)
        return flow_text(flow_dir, flow_id)

    def _flow_needs_worker(self, flow_id: str) -> bool:
        """Whether this flow's marks first read a large details file."""
        try:
            hits = self.service.hits_for_flow(flow_id)
        except Exception:
            return False
        if not any(
            rec.part in _BODY_PARTS and not _place_known(("flow", flow_id, rec))
            for rec in hits
        ):
            return False
        flow_dir = self._flow_dir()
        if flow_dir is None or _flow_text_cached(flow_dir, flow_id) is not None:
            return False
        file = _detail_file(flow_dir, flow_id)
        try:
            return file is not None and file.stat().st_size > PLACE_INLINE_BYTES
        except OSError:
            return False

    def _file_needs_worker(self, path: str) -> bool:
        """Whether this file's marks first read a large kept copy."""
        try:
            hits = [
                h for alias in _aliases(path) for h in self.service.hits_for_file(alias)
            ]
        except Exception:
            return False
        seen: set[tuple[str, str]] = set()
        for rec in hits:
            src = rec.source or {}
            device_path = str(src.get("device_path") or "")
            version = str(src.get("version") or "")
            if not version or version.startswith("sweep:") or not device_path:
                continue
            if _place_known(("file", src.get("device_path"), version, rec)):
                continue
            if (device_path, version) in seen:
                continue
            seen.add((device_path, version))
            if _file_needs_worker(device_path, version):
                return True
        return False

    def _file_marks(self, path: str) -> list:
        hits: list[HitRecord] = []
        try:
            for alias in _aliases(path):
                hits += self.service.hits_for_file(alias)
        except Exception:
            return []
        out: list = []
        for rec in sorted(hits, key=_hit_strength):
            src = rec.source or {}
            version = str(src.get("version") or "")
            places = _remembered(
                ("file", src.get("device_path"), version, rec),
                lambda rec=rec: file_places(rec),
            )
            if version.startswith(QUICKLOOK_PREFIX):
                # The quick-look copy it was found in: content_marks.on_copy
                # tells a later copy ("copy since replaced") by its pull time.
                copy = {"source": "quicklook"}
                if src.get("pulled_at"):
                    copy["pulled_at"] = str(src["pulled_at"])
                copy["label"] = _look_label(src.get("pulled_at"))
            else:
                copy = {"source": "version", "version": version}
                copy["label"] = version_label(version)
            out += _placed(rec, places, copy)
        return _cap_marks(out)

    def _flow_notes(self, flow_id: str) -> list:
        tags = self.flow_tags(flow_id)
        if not tags:
            return []
        try:
            hits = list(self.service.hits_for_flow(flow_id))
        except Exception:
            hits = []
        return self._notes(tags, hits)

    def _file_notes(self, path: str) -> list:
        tags = self.file_tags(path)
        if not tags:
            return []
        hits: list[HitRecord] = []
        try:
            for alias in _aliases(path):
                hits += self.service.hits_for_file(alias)
        except Exception:
            pass
        return self._notes(tags, hits)

    def _notes(self, tags: list[TagInfo], hits: list[HitRecord]) -> list:
        ra = self._ra
        out = []
        for tag in tags:
            recs = [h for h in hits if h.marker_id == tag.marker_id]
            reason = (
                _hit_reason(min(recs, key=_hit_strength), tag.party)
                if recs
                else party_words(tag.party)
            )
            out.append(
                ra.Annotation(
                    source=self.source,
                    label=str(tag.tag or tag.label),
                    colour_role=party_role(tag.party),
                    reason=reason,
                    tint_role="warn",
                    priority=ra.PRIORITY_PRIVACY,
                    group=tag.marker_id,
                )
            )
        return out

    # -- change signal -------------------------------------------------------

    def on_record(self, rec: HitRecord | None) -> None:
        """Service listener (scan worker): the rows of ``rec`` changed."""
        reg = self._ra.registry()
        if rec is None:  # a session switch: every row of every lens
            reg.notify(None, None)
            return
        if rec.flow_id:
            reg.notify(self._ra.LENS_NETWORK, (rec.flow_id,))
        if rec.device_path:
            reg.notify(self._ra.LENS_FILES, (_canonical(rec.device_path),))

    def attach(self) -> None:
        self.service.add_listener(self.on_record)

    def detach(self) -> None:
        with contextlib.suppress(Exception):
            self.service.remove_listener(self.on_record)


def register_annotations(service: Any) -> PrivacyAnnotations | None:
    """Register ``service`` as the ``privacy`` row-annotation provider.

    Idempotent per service; a provider of another service is replaced (its
    listener detached). Never raises.
    """
    try:
        from sandroid.tui.row_annotations import registry

        reg = registry()
        old = reg.provider(ANNOTATION_SOURCE)
        if isinstance(old, PrivacyAnnotations):
            if old.service is service:
                return old
            old.detach()
        provider = PrivacyAnnotations(service)
        provider.attach()
        reg.register(provider)
        return provider
    except Exception:
        logger.debug("privacy scan: row annotations not registered", exc_info=True)
        return None


def unregister_annotations() -> None:
    """Undo :func:`register_annotations` (never raises)."""
    try:
        from sandroid.tui.row_annotations import registry

        reg = registry()
        old = reg.provider(ANNOTATION_SOURCE)
        if isinstance(old, PrivacyAnnotations):
            old.detach()
            reg.unregister(ANNOTATION_SOURCE)
    except Exception:
        logger.debug("privacy scan: row annotations not unregistered", exc_info=True)


def annotations_provider() -> PrivacyAnnotations | None:
    """The registered ``privacy`` provider (None: the scan is not started)."""
    try:
        from sandroid.tui.row_annotations import registry

        provider = registry().provider(ANNOTATION_SOURCE)
    except Exception:
        return None
    return provider if isinstance(provider, PrivacyAnnotations) else None


def _aliases(device_path: str) -> list[str]:
    try:
        from sandroid.core.adb_utils import device_path_aliases

        return list(dict.fromkeys([device_path, *device_path_aliases(device_path)]))
    except Exception:
        return [device_path]


# ---------------------------------------------------------------------------
# singleton + wiring
# ---------------------------------------------------------------------------


def get_privacy_scan_service() -> PrivacyScanService:
    """The process's privacy scan service (``reset_services`` drops it)."""
    from sandroid.services import _get_or_create

    return _get_or_create(PrivacyScanService)


def _net_sink(rec: dict, flow_dir: Path, seq: int | None) -> None:
    """The ``NetFlowSource`` sink: enqueue only."""
    get_privacy_scan_service().submit_flow(rec, flow_dir, seq)


def _on_timeline_event(event: Any) -> None:
    """The timeline doorbell: a ``bound`` (new active timeline folder: a
    session started, resumed or switched, or another device) switches the
    scan's records to that folder. Enqueue only, never blocks.
    """
    payload = getattr(event, "data", event) or {}
    if not isinstance(payload, dict) or payload.get("op") != "bound":
        return
    if payload.get("active") is False:
        return
    try:
        service = _existing_service()
        if service is not None:
            service.switch_folder(payload.get("folder") or None)
    except Exception:
        logger.debug("privacy scan: session switch failed", exc_info=True)


def _existing_service() -> PrivacyScanService | None:
    """The singleton when it exists (the doorbell never creates one)."""
    try:
        from sandroid.services import _service_instances

        return _service_instances.get(PrivacyScanService)
    except Exception:
        return None


def _subscribe_timeline(on: bool) -> None:
    try:
        from sandroid.core.events import EventBus, EventType

        bus = EventBus.get()
        bus.unsubscribe(EventType.TIMELINE_EVENT, _on_timeline_event)
        if on:
            bus.subscribe(EventType.TIMELINE_EVENT, _on_timeline_event)
    except Exception:
        logger.debug("privacy scan: no timeline doorbell", exc_info=True)


def start_privacy_scan() -> PrivacyScanService:
    """TUI startup: scan logged flows, follow the identity profile and the
    session timeline's folder (its stored findings load even with no
    profile active).
    """
    from sandroid.services.tracking_service import NetFlowSource

    service = get_privacy_scan_service()
    register_annotations(service)  # the lens row tint / Identity column
    NetFlowSource.add_sink(_net_sink)
    _subscribe_timeline(True)
    service.attach_identity()
    service.switch_folder()  # the session the TUI started in (worker reads)
    return service


def stop_privacy_scan() -> None:
    """Undo :func:`start_privacy_scan` and stop the worker."""
    with contextlib.suppress(Exception):
        from sandroid.services.tracking_service import NetFlowSource

        NetFlowSource.remove_sink(_net_sink)
    _subscribe_timeline(False)
    unregister_annotations()
    get_privacy_scan_service().close()


def submit_pulled_version(
    device_path: str, version_dir: Path, pull_seq: int | None
) -> None:
    """Pull paths: scan a just-kept version (never raises, never blocks)."""
    try:
        service = get_privacy_scan_service()
        if service.is_active:
            service.submit_version(device_path, version_dir, pull_seq)
    except Exception:
        logger.debug("privacy scan: submit_version failed", exc_info=True)


def scan_mode() -> str:
    """``identity.scan`` from the live config: ``auto`` or ``manual``
    (``auto`` when it cannot be read). Cheap, any thread.
    """
    try:
        from sandroid.config import get_config

        mode = get_config().identity.scan
    except Exception:
        return "auto"
    return "manual" if mode == "manual" else "auto"


def set_scan_mode(mode: str) -> None:
    """Switch the privacy scan to ``auto`` or ``manual`` and save it as
    ``identity.scan`` (the config writer the Files lens saves its rules
    with). Back to ``auto``, a retro pass scans what was missed while
    manual. Any thread (writes the config file), never raises; when the
    file cannot be written, the live setting still changes.
    """
    if mode not in ("auto", "manual"):
        logger.debug(f"privacy scan: unknown scan mode {mode!r}")
        return
    before = scan_mode()
    try:
        from sandroid.config import update_config

        try:
            update_config({"identity.scan": mode})
        except Exception as exc:
            logger.warning(f"Could not save the privacy scan mode: {exc}")
            update_config({"identity.scan": mode}, persist=False)
    except Exception:
        logger.debug("privacy scan: scan mode not changed", exc_info=True)
        return
    if mode == "auto" and before != "auto":
        service = _existing_service()
        if service is not None:
            service._request_retro()


def wants_file_scan() -> bool:
    """Monitor writes are scanned now: a profile is active, ``identity.scan``
    is ``auto`` and ``identity.scan_files`` is on. Cheap (no I/O), any
    thread; never creates the service.
    """
    try:
        service = _existing_service()
        if service is None or not service.is_active or not _auto_scan():
            return False
        from sandroid.config import get_config

        return bool(get_config().identity.scan_files)
    except Exception:
        return False


def queue_file(
    path: str, first_write: datetime | None = None, *, serial: str | None = None
) -> None:
    """The file monitor saw ``path`` written and the Files lens shows it:
    queue its privacy probe (:meth:`PrivacyScanService.queue_file`).

    No-op unless :func:`wants_file_scan`. Any thread, never blocks, never
    raises. ``first_write``: when the write was seen (default now; the
    earliest one is kept and becomes the hit records' ``t``). ``serial``:
    the device to pull from (default: the adb target now).
    """
    try:
        if not wants_file_scan():
            return
        service = _existing_service()
        if service is not None:
            service.queue_file(path, first_write, serial=serial)
    except Exception:
        logger.debug("privacy scan: queue_file failed", exc_info=True)


def submit_quicklook(path: str, copy_dir: Path, record: dict | None) -> None:
    """Pull paths: scan a just-taken quick look from its own copy (also in
    manual mode; never raises, never blocks on the scan).
    """
    try:
        service = get_privacy_scan_service()
        if service.is_active:
            service.submit_look(path, copy_dir, record)
    except Exception:
        logger.debug("privacy scan: submit_quicklook failed", exc_info=True)


def sweep_after_run(
    package: str | None = None,
    serial: str | None = None,
    *,
    run_id: str | None = None,
    wait: float = 0.0,
) -> bool:
    """A Play finished: sweep the app's data folders when a profile is active.

    ``package`` defaults to the Spotlight app, ``serial`` to the adb target.
    ``run_id``: the finished run; the sweep's records carry it, so the run's
    Privacy tab includes them although they are found after its end.
    ``wait``: seconds to wait for the sweep's pulls and scans (0: return at
    once). The Play waits before it seals the run report, so the report
    lists what the sweep found; on a timeout the sweep goes on and the
    run's Privacy tab still shows its findings later.
    Returns whether a sweep was started (never raises; blocks only for
    ``wait``).
    """
    try:
        service = get_privacy_scan_service()
        if not service.is_active:
            return False
        if package is None:
            from sandroid.services import get_spotlight_service

            package = get_spotlight_service().get_package_name()
        if not package:
            return False
        if serial is None:
            from sandroid.core.adb import Adb

            serial = Adb.get_target_device()
        thread = service.sweep_app_data(serial, package, run_id=run_id)
        if wait > 0 and thread is not None:
            deadline = time.monotonic() + wait
            thread.join(wait)
            if not thread.is_alive():
                service.flush(max(0.0, deadline - time.monotonic()))
        return thread is not None
    except Exception:
        logger.debug("privacy scan: sweep after run failed", exc_info=True)
        return False


__all__ = [
    "ENGINE_VERSION",
    "FILE_SCAN_MIN_INTERVAL_S",
    "FILE_SCAN_QUIET_S",
    "FILE_SCAN_RATE",
    "QUICKLOOK_PREFIX",
    "SWEEP_WAIT_S",
    "HitRecord",
    "PrivacyAnnotations",
    "PrivacyScanService",
    "PrivacySummary",
    "TagInfo",
    "annotations_provider",
    "body_bytes",
    "char_offset",
    "classify_party",
    "count_values",
    "current_timeline_folder",
    "file_places",
    "flow_places",
    "get_privacy_scan_service",
    "header_place",
    "hit_text",
    "is_approx",
    "is_encoded",
    "legacy_value_key",
    "party_role",
    "party_words",
    "queue_file",
    "read_hits",
    "register_annotations",
    "registrable_domain",
    "run_hits",
    "scan_bytes",
    "scan_mode",
    "scan_stream",
    "set_scan_mode",
    "start_privacy_scan",
    "stop_privacy_scan",
    "submit_pulled_version",
    "submit_quicklook",
    "sweep_after_run",
    "unregister_annotations",
    "unwrap_compressed",
    "url_place",
    "value_keys",
    "version_label",
    "wants_file_scan",
]
