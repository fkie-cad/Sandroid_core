"""App lens sections: what the spotlight app is, may do, exposes and resists.

The App lens (:class:`~sandroid.tui.widgets.spotlight_panel.SpotlightPanel`)
keeps its live state, bypass row and lifecycle actions on top; below them
:class:`AppLensSections` holds eight sections, each one
:class:`LensSection` (a ``DataTable`` under a tinted header band -- its
``panel`` top border -- that carries the title and a one-line summary):

IDENTITY · PERMISSIONS · EXPOSURE · MANIFEST & NETWORK · TRACKERS & SDKs ·
PRIVACY (static) · DATA · SUSPECTED DEFENCES (static)

PRIVACY (static) is Dexray Insight's draft Data safety label (what the code
can access, what bundled SDKs document) next to what the privacy scan saw
leave the device or land in storage (:mod:`sandroid.services.static_privacy`).

Layout: a blank line between sections; the key/value sections share one
right-aligned label gutter (:data:`LABEL_WIDTH`) with the status rows above;
long tables carry group sub-header rows (``Row.group``: dangerous / custom &
unknown / signature / normal permissions, component kinds) and zebra stripes
that restart per group; only the section that has (or last had) focus shows
its row cursor.

Every row is inspectable (Enter → Inspector with Evidence / Raw tabs); the
sections take part in the normal focus order (Tab / Shift+Tab), ``z`` folds
the focused one, ``/`` filters the rows of all sections and ``u`` refreshes
the runtime facts. The keys are bound on the panel and delegate here.

Data
----
:class:`AppFacts` holds what is known about the spotlight app; the pure
``build_*`` functions turn it into :class:`SectionData` (rows + summary),
so they are testable without Textual. Everything comes from
:class:`sandroid.services.app_info_service.AppInfoService` (never raises).

Threading
---------
* Every device / androguard call runs in a thread worker
  (``run_worker(thread=True)``); results come back through a
  :class:`UiDispatcher` (non-blocking ``call_soon_threadsafe`` in the UI
  context) and are applied on the UI thread only.
* The device serial is captured on the UI thread when the app is tracked
  and passed to ``AppInfoService(serial)``.
* Requests are tagged with ``(package, generation)``; the generation bumps
  whenever the spotlighted package or the device changes, so a late result
  for a previous app is dropped. Each fact kind also carries a request id
  and an older request never overwrites a newer one.
* First paint: package details, the static overview from the cache only
  (``allow_pull=False``) and the runtime facts. Without a cache entry the
  APK is pulled and decoded afterwards in the same worker, shown as
  "analysing manifest…".
* Runtime facts (grants, AppOps, services; the footprint -- ``du``, can
  take a minute -- in its own worker, on load and ``u`` only)
  refresh on ``STATE_CHANGED`` (throttled to one fetch per
  :data:`RUNTIME_MIN_INTERVAL` seconds, trailing), on lens activation when
  stale, and AppOps alone is polled every :data:`RUNTIME_MIN_INTERVAL`
  seconds while the lens is visible. Nothing polls while it is hidden.
"""

from __future__ import annotations

import functools
import json
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from rich.markup import escape
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text
from textual.containers import Vertical
from textual.message import Message
from textual.widgets import DataTable

from sandroid.tui.themes import LensPalette, lens_palette
from sandroid.tui.utils.ui_thread import UiDispatcher
from sandroid.tui.widgets.lens_shell import InspectorContent, is_shown

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from textual.app import ComposeResult

logger = logging.getLogger(__name__)

#: Lens id in ``LENSES`` (Inspector keys and captions).
LENS_ID = "app"
#: Prefix of every Inspector key this lens opens.
KEY_PREFIX = "app:"
#: Minimum seconds between two runtime fetches (and the AppOps poll period).
RUNTIME_MIN_INTERVAL = 10.0
#: An AppOps access within this many seconds counts as "used recently".
RECENT_SECONDS = 24 * 3600
#: Runtime fact kinds (``u`` refreshes all of them).
RUNTIME_KINDS = ("permissions", "appops", "services", "footprint", "details")
#: Runtime kinds refreshed on STATE_CHANGED / lens activation (cheap ones).
EVENT_KINDS = ("permissions", "appops", "services")

#: Below this width (the lens next to an open Inspector at 100x30) sections
#: with ``compact_columns`` switch to them.
COMPACT_WIDTH = 80

#: Keys of the "+N more" / "hide" toggle rows (``SectionData.hidden_rows``).
MORE_KEY = "_more"
LESS_KEY = "_less"
#: Key prefix of the group sub-header rows (``Row.group``; not selectable).
GROUP_PREFIX = "_grp:"

#: Width of the label column of the key/value sections (identity, manifest,
#: data) and of the status rows above them: one shared, right-aligned gutter.
LABEL_WIDTH = 14
#: Longest permission / component name shown before a middle cut.
NAME_WIDTH = 48

#: (section id, title) in display order.
SECTIONS: tuple[tuple[str, str], ...] = (
    ("identity", "IDENTITY"),
    ("permissions", "PERMISSIONS"),
    ("exposure", "EXPOSURE"),
    ("manifest", "MANIFEST & NETWORK"),
    ("trackers", "TRACKERS & SDKs"),
    ("privacy", "PRIVACY (static)"),
    ("data", "DATA"),
    ("defences", "SUSPECTED DEFENCES (static — not observed)"),
)
SECTION_TITLES = dict(SECTIONS)


def _c() -> LensPalette:
    """The current theme's lens colors (``themes.LensPalette``), read per
    render so a theme change re-colors the rows (see ``_repaint_for_theme``).
    """
    return lens_palette()


_ROUTE_LABELS = {
    "h": "h friTap",
    "b1": "b1 ssl",
    "b2": "b2 root",
    "b3": "b3 frida",
    "b4": "b4 debug",
    "b5": "b5 integrity",
    "b6": "b6 emulator",
}


def make_service(serial: str | None) -> Any:
    """The data facade for ``serial`` (tests replace this function)."""
    from sandroid.services.app_info_service import AppInfoService

    return AppInfoService(serial)


class LensClosedError(RuntimeError):
    """A device call was refused: the App lens closed (unmount / quit)."""


class _GuardedService:
    """Wraps the data facade: every call first checks that the lens is open.

    A worker in the middle of a full load (details, permissions, AppOps,
    services, then maybe a minute-long APK pull) stops at its next call
    once the lens closed instead of starting more adb commands.
    """

    def __init__(self, service: Any, closed: Callable[[], bool]) -> None:
        self._service = service
        self._closed = closed

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._service, name)
        if not callable(attr):
            return attr

        def call(*args: Any, **kwargs: Any) -> Any:
            if self._closed():
                raise LensClosedError(name)
            return attr(*args, **kwargs)

        return call


#: Command-line fingerprints of App-lens adb commands: the footprint
#: script's chunk separator and the APK pull's temp dir. Other reads are
#: recognised by the package name plus the command.
_LENS_ADB_MARKERS = ("@@SANDROID_SEP@@", "sandroid_app_lens_")
_LENS_ADB_COMMANDS = ("dumpsys", "appops", "sha256sum", "pm path", "du ", "pull")


def kill_app_lens_adb(package: str | None) -> int:
    """Kill this process's adb children that run App-lens commands.

    Never touches the adb server or other tools' adb commands. Returns the
    number of processes killed (0 without psutil).
    """
    try:
        import psutil
    except ImportError:
        return 0
    try:
        from sandroid.services import app_info_service as ais

        markers = (getattr(ais, "_FOOTPRINT_SEP", _LENS_ADB_MARKERS[0]),)
        markers += _LENS_ADB_MARKERS[1:]
    except Exception:
        markers = _LENS_ADB_MARKERS
    killed = 0
    try:
        from sandroid.core.background_tracker import child_processes

        children = child_processes()
    except Exception:
        return 0
    for child in children:
        try:
            name = child.name().lower()
            cmd = " ".join(child.cmdline())
        except Exception:
            continue
        if "adb" not in name:
            continue
        lcmd = cmd.lower()
        if "fork-server" in lcmd or " server" in lcmd:
            continue  # the shared adb server
        ours = any(m in cmd for m in markers) or bool(
            package and package in cmd and any(c in lcmd for c in _LENS_ADB_COMMANDS)
        )
        if not ours:
            continue
        try:
            child.kill()
            killed += 1
        except Exception:
            continue
    return killed


def active_serial() -> str | None:
    """Serial of the active device (UI thread; reads state, no adb call)."""
    try:
        from sandroid.core.device_manager import DeviceManager

        device = DeviceManager.get().active_device
        serial = getattr(device, "serial", None) if device else None
        if serial:
            return str(serial)
    except Exception:
        pass
    try:
        from sandroid.core.adb import Adb

        return Adb.get_target_device()
    except Exception:
        return None


# ---------------------------------------------------------------------------
# facts + rows (pure)
# ---------------------------------------------------------------------------


@dataclass
class AppFacts:
    """Everything the sections know about one app (UI-thread owned).

    ``static_state``: ``"checking"`` (cache lookup running), ``"analysing"``
    (APK pull + decode running), ``"ready"`` or ``"missing"`` (see
    ``static.reason``).
    """

    package: str
    pid: int | None = None
    details: Any = None
    permissions: Any = None
    appops: Any = None
    footprint: Any = None
    services: Any = None
    static: Any = None
    defences: list[Any] = field(default_factory=list)
    static_state: str = "checking"
    appops_at: float = 0.0
    #: The privacy scan's hits of this app (``static_privacy.runtime_snapshot``).
    privacy_hits: list[Any] = field(default_factory=list)
    #: Data safety types the active identity profile can show at runtime.
    privacy_observable: frozenset[str] = frozenset()
    #: The privacy scan runs (an identity profile is active).
    privacy_active: bool = False
    #: ``{profile value id: value kind}`` of the active profile.
    privacy_vid_kinds: dict[str, str] = field(default_factory=dict)


@dataclass
class Row:
    """One table row plus what the Inspector shows for it."""

    key: str
    cells: tuple[Any, ...]
    title: str = ""
    subtitle: str | None = None
    evidence: list[tuple[str, Any]] = field(default_factory=list)
    raw: Any = None
    inspectable: bool = True
    #: Cells for ``SectionData.compact_columns`` (narrow lens), if any.
    compact: tuple[Any, ...] | None = None
    #: Group of consecutive rows: a sub-header row precedes each group
    #: (``LensSection``); also matched by the filter.
    group: str | None = None

    @property
    def text(self) -> str:
        """Plain text of all cells and the group (filter + change detection)."""
        cells = " ".join(c.plain if isinstance(c, Text) else str(c) for c in self.cells)
        return f"{cells} {self.group or ''}".strip()


@dataclass
class SectionData:
    """A section's columns, rows and one-line summary."""

    columns: tuple[str, ...]
    rows: list[Row]
    summary: str = ""
    show_header: bool = True
    #: Rows shown only on request (z / Enter on the "+N" row) or while filtering.
    hidden_rows: list[Row] = field(default_factory=list)
    hidden_label: str = "more"
    hidden_short: str = "more"
    #: A narrower column set used below :data:`COMPACT_WIDTH` (rows provide
    #: ``Row.compact``); the Inspector keeps the full details.
    compact_columns: tuple[str, ...] | None = None
    #: Fixed content widths of ``columns`` (``None`` = fit the content).
    widths: tuple[int | None, ...] | None = None
    #: Zebra-stripe the rows (restarting in every group).
    zebra: bool = False


def _plain(cells: tuple[Any, ...]) -> str:
    return " ".join(c.plain if isinstance(c, Text) else str(c) for c in cells)


def _t(text: Any, style: str = "") -> Text:
    return Text(str(text) if text is not None else "", style=style)


def _cut(text: str, width: int) -> str:
    text = str(text or "")
    return text if len(text) <= width else text[: max(1, width - 1)] + "…"


def _cut_mid(text: str, width: int = NAME_WIDTH) -> str:
    """Cut a dotted name in the middle, keeping its telling last part.

    ``com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE``
    -> ``com.google.and…BIND_GET_INSTALL_REFERRER_SERVICE``.
    """
    text = str(text or "")
    if len(text) <= width:
        return text
    last = text.rsplit(".", 1)[-1]
    head = width - len(last) - 1
    if head < 6:
        return _cut(text, width)
    return text[:head] + "…" + last


def ago(seconds: float | None) -> str:
    """``42s ago`` / ``5m ago`` / ``3h ago`` / ``2d ago`` (``""`` if None)."""
    if seconds is None:
        return ""
    s = max(0, int(seconds))
    if s < 60:
        return f"{s}s ago"
    if s < 3600:
        return f"{s // 60}m ago"
    if s < 86400:
        return f"{s // 3600}h ago"
    return f"{s // 86400}d ago"


def human_kb(kb: int | None) -> str:
    if kb is None:
        return "?"
    size = float(kb)
    for unit in ("KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "KB" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{kb} KB"


def human_bytes(n: int | None) -> str:
    return "?" if n is None else human_kb(int(n) // 1024)


def _to_dict(obj: Any) -> Any:
    if obj is None:
        return None
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        try:
            return to_dict()
        except Exception:
            pass
    return obj


def _grid(pairs: Iterable[tuple[str, Any]]) -> Table:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style=_c().label, no_wrap=True)
    grid.add_column(overflow="fold")
    for key, value in pairs:
        grid.add_row(key, value if isinstance(value, Text) else _t(value))
    return grid


#: Column widths of the key/value sections.
_KV_WIDTHS = (LABEL_WIDTH, None)


def _kv(key: str, label: str, value: Any, *, style: str = "", **extra: Any) -> Row:
    """A two-column key/value row (identity, manifest, data)."""
    value_text = value if isinstance(value, Text) else _t(value, style)
    return Row(
        key=key,
        cells=(Text(label, style=_c().label, justify="right"), value_text),
        title=label,
        evidence=extra.pop("evidence", None) or [("", _grid([(label, value_text)]))],
        raw=extra.pop("raw", None),
        **extra,
    )


def _placeholder(key: str, text: str, width: int, style: str | None = None) -> Row:
    cells = (_t(text, _c().dim if style is None else style),) + tuple(
        _t("") for _ in range(width - 1)
    )
    return Row(key=f"_{key}", cells=cells, inspectable=False)


def _overview(f: AppFacts) -> dict[str, Any]:
    static = f.static
    overview = getattr(static, "overview", None) if static is not None else None
    return overview if isinstance(overview, dict) else {}


def _details(f: AppFacts) -> dict[str, Any]:
    fact = f.details
    value = getattr(fact, "value", None) if fact is not None else None
    return value if isinstance(value, dict) else {}


def static_note(f: AppFacts) -> str | None:
    """Why the static facts are missing (``None`` once they are there)."""
    if _overview(f):
        return None
    if f.static_state == "checking":
        return "checking the APK cache…"
    if f.static_state == "analysing":
        return "analysing manifest… (APK pull + decode, cached per APK)"
    reason = getattr(f.static, "reason", None) if f.static is not None else None
    return f"no static facts: {reason or 'unknown'}"


# -- IDENTITY --------------------------------------------------------------


def _security_text(meta: dict) -> str | None:
    """``44 security findings (5 high, ...)`` of the last Insight run."""
    from sandroid.services.app_info_service import security_findings_text

    info = meta.get("insight")
    if not isinstance(info, dict):
        return None
    return security_findings_text(info.get("security_findings"))


def _split_names(names: list[str], room: int = 48) -> str:
    """Whole split names (never cut mid-name, N6-V2), ``+N more`` past room."""
    shown: list[str] = []
    for i, name in enumerate(names):
        name = name.removesuffix(".apk")
        rest = len(names) - i - 1
        tail = f", +{rest} more" if rest else ""
        if shown and len(", ".join([*shown, name]) + tail) > room:
            shown.append(f"+{len(names) - i} more")
            break
        shown.append(name)
    return ", ".join(shown)


def build_identity(f: AppFacts) -> SectionData:
    d = _details(f)
    ov = _overview(f)
    static = f.static
    meta = getattr(static, "meta", None) if static is not None else None
    meta = meta if isinstance(meta, dict) else {}
    rows: list[Row] = []
    raw_details = d or _to_dict(f.details)

    version = d.get("version_name") or ov.get("version_name")
    code = d.get("version_code") or ov.get("version_code")
    rows.append(
        _kv(
            "version",
            "version",
            f"{version or '?'}" + (f" ({code})" if code else ""),
            raw=raw_details,
        )
    )
    target = d.get("target_sdk") or ov.get("target_sdk")
    min_sdk = d.get("min_sdk") or ov.get("min_sdk")
    rows.append(
        _kv("sdk", "SDK", f"target {target or '?'} · min {min_sdk or '?'}", raw=d)
    )
    installer = d.get("install_source")
    if d:
        # A preinstalled app has no installer either: not "sideloaded".
        installer_text = installer or (
            "system app" if d.get("system_app") else "none (sideloaded / adb install)"
        )
    else:
        installer_text = "?"
    rows.append(_kv("installer", "installer", installer_text, raw=d))
    rows.append(_kv("uid", "uid", d.get("uid") or "?", raw=d))

    signer = ov.get("signer") if isinstance(ov.get("signer"), dict) else {}
    certs = [c for c in signer.get("certificates") or [] if isinstance(c, dict)]
    if certs:
        digest = str(certs[0].get("sha256") or "?")
        schemes = ",".join(signer.get("schemes") or []) or "?"
        more = f" (+{len(certs) - 1})" if len(certs) > 1 else ""
        value = f"sha256 {digest[:16]}…{more} · {schemes}"
        evidence = [
            (
                f"certificate {i + 1}",
                _grid(
                    (k, str(c.get(k) or "?"))
                    for k in ("subject", "issuer", "sha256", "sha1", "not_after")
                ),
            )
            for i, c in enumerate(certs)
        ]
        evidence.insert(0, ("", _grid([("schemes", schemes)])))
        rows.append(_kv("signer", "signer", value, evidence=evidence, raw=signer))
    else:
        rows.append(
            _kv(
                "signer",
                "signer",
                static_note(f) or "no certificate",
                style=_c().dim,
                raw=d.get("signing_info"),
            )
        )
    installed = d.get("install_date") or "?"
    updated = d.get("last_update")
    rows.append(
        _kv(
            "installed",
            "installed",
            f"first {installed}" + (f" · updated {updated}" if updated else ""),
            raw=d,
        )
    )
    splits = [s for s in meta.get("splits") or [] if isinstance(s, dict)]
    if splits:
        total = sum(int(s.get("size") or 0) for s in splits)
        names = [str(s.get("name") or "?") for s in splits]
        value = f"{human_bytes(total)} · {len(splits)} file" + (
            "s" if len(splits) != 1 else ""
        )
        if len(splits) > 1:
            value += f" ({_split_names([n for n in names if n != 'base.apk'])})"
        evidence = [
            (
                "splits",
                _grid(
                    (
                        str(s.get("name") or "?"),
                        f"{human_bytes(s.get('size'))}"
                        + (" · config" if s.get("config") else "")
                        + f"\nsha256 {s.get('sha256') or '?'}",
                    )
                    for s in splits
                ),
            )
        ]
        rows.append(_kv("apk", "APK", value, evidence=evidence, raw=splits))
    else:
        rows.append(
            _kv(
                "apk", "APK", static_note(f) or d.get("apk_path") or "?", style=_c().dim
            )
        )
    key = getattr(static, "key", None) if static is not None else None
    if ov:
        insight = getattr(static, "insight", None)
        cache = "cached" if getattr(static, "from_cache", False) else "analysed now"
        cache += f" · key {str(key)[:12]}…" if key else ""
        cache += (
            " · Insight done" if insight else " · Insight not run (a = static analysis)"
        )
        found = _security_text(meta)
        if insight and found:
            cache += f" · {found}"
        style = ""
    else:
        cache = static_note(f) or "?"
        style = _c().warn if f.static_state == "analysing" else _c().dim
    rows.append(
        _kv(
            "cache",
            "static cache",
            cache,
            style=style,
            raw={"key": key, "meta": meta, "reason": getattr(static, "reason", None)},
        )
    )
    services = f.services
    svc_list = list(getattr(services, "services", None) or [])
    fg = [s for s in svc_list if getattr(s, "foreground", False)]
    proc = f"PID {f.pid}" if f.pid else "not running"
    if services is not None and not getattr(services, "ok", True):
        svc_text = f"services: {getattr(services, 'reason', '?')}"
    else:
        svc_text = f"{len(svc_list)} service" + ("s" if len(svc_list) != 1 else "")
        if fg:
            types = sorted({t for s in fg for t in (getattr(s, "types", None) or [])})
            svc_text += f" ({len(fg)} foreground" + (
                f": {', '.join(types)})" if types else ")"
            )
    rows.append(
        _kv(
            "process",
            "process",
            f"{proc} · {svc_text}",
            evidence=[
                (
                    getattr(s, "component", "?"),
                    _grid(
                        [
                            ("foreground", "yes" if s.foreground else "no"),
                            ("types", ", ".join(s.types) or "—"),
                            ("process", f"{s.process or '?'} (pid {s.pid or '?'})"),
                            ("created", s.created or "?"),
                        ]
                    ),
                )
                for s in svc_list
            ]
            or [("", _t("no running services", _c().dim))],
            raw=_to_dict(services),
        )
    )
    reason = getattr(f.details, "reason", None) if f.details is not None else None
    summary = f"{f.package}"
    if version:
        summary += f" {version}"
    if f.details is None:
        summary += " · loading…"
    elif reason:
        summary += f" · {reason}"
    return SectionData(
        ("field", "value"), rows, summary, show_header=False, widths=_KV_WIDTHS
    )


# -- PERMISSIONS -----------------------------------------------------------

_PERM_PREFIX = "android.permission."
_LOOSE = ("allow", "foreground")


def _short_perm(name: str) -> str:
    return name[len(_PERM_PREFIX) :] if name.startswith(_PERM_PREFIX) else name


def _manifest_perm_line(name: str, requests: dict[str, list[Any]] | None = None) -> str:
    """The manifest request(s) of *name*, with their tag and maxSdkVersion.

    *requests* maps names to overview ``requested_permissions`` entries
    (``None``: not known, the plain ``<uses-permission>`` is shown).
    """
    if requests is None:
        return f'<uses-permission android:name="{name}" />'
    entries = requests.get(name)
    if not entries:
        return "not in this app's manifest"
    lines = []
    for entry in entries:
        tag = str(entry.get("tag") or "uses-permission")
        max_sdk = entry.get("max_sdk_version")
        limit = f' android:maxSdkVersion="{max_sdk}"' if max_sdk else ""
        lines.append(f'<{tag} android:name="{name}"{limit} />')
    return "\n".join(lines)


def _op_cell(ops: list[Any]) -> Text:
    """``allow · 5m ago, rejected 2h`` -- mode, last access, last reject."""
    if not ops:
        return _t("—", _c().dim)

    def age(o: Any) -> float:
        return o.last_access_ago_s if o.last_access_ago_s is not None else 1e12

    op = min(ops, key=age)  # the most recent access
    mode = op.mode or "?"
    style = (
        _c().ok if mode in _LOOSE else (_c().bad if mode in ("deny", "ignore") else "")
    )
    text = Text(mode, style=style)
    if any(o.running for o in ops):
        text.append(" now", style=f"bold {_c().warn}")
    elif op.last_access_ago_s is not None:
        text.append(f" · {ago(op.last_access_ago_s)}")
    elif op.last_access:
        text.append(f" · {_cut(op.last_access, 12)}")
    rejects = [o.last_reject_ago_s for o in ops if o.last_reject_ago_s is not None]
    if rejects:
        text.append(
            f", rejected {ago(min(rejects)).replace(' ago', '')}", style=_c().bad
        )
    elif any(o.last_reject for o in ops):
        text.append(", rejected", style=_c().bad)
    return text


def _op_evidence(op: Any) -> Table:
    proxy = ", ".join(op.proxy_packages) or "—"
    return _grid(
        [
            (
                "mode",
                f"{op.mode or '?'} (uid {op.uid_mode or '—'}, package "
                f"{op.package_mode or '—'})",
            ),
            (
                "last access",
                f"{op.last_access or '—'}"
                + (
                    f"  ({ago(op.last_access_ago_s)})"
                    if op.last_access_ago_s is not None
                    else ""
                )
                + (
                    f"  states {', '.join(op.access_states)}"
                    if op.access_states
                    else ""
                ),
            ),
            (
                "last reject",
                f"{op.last_reject or '—'}"
                + (
                    f"  ({ago(op.last_reject_ago_s)})"
                    if op.last_reject_ago_s is not None
                    else ""
                ),
            ),
            ("duration", op.duration or "—"),
            ("running", "yes" if op.running else "no"),
            ("fg / bg", f"{op.foreground} / {op.background}"),
            ("proxied by", proxy),
        ]
    )


def _grant_cell(g: Any, ops: list[Any]) -> Text:
    """``granted`` / ``denied`` / ``revoked`` / ``unknown`` (words, no glyphs)."""
    if g.granted is None:
        return _t("unknown", _c().dim)
    if g.granted and getattr(g, "revoked", False):
        return _t("revoked", _c().bad)
    if not g.granted:
        text = Text("denied", style=_c().dim)
    else:
        text = Text("granted", style=_c().ok)
        if any(o.mode == "foreground" for o in ops):
            text.append(" while-in-use", style=_c().warn)
        elif "ONE_TIME" in (g.flags or []):
            text.append(" once", style=_c().warn)
        elif g.kind == "install":
            text.append(" install", style=_c().dim)
    return text


def _perm_note(g: Any, ops: list[Any]) -> tuple[str, str]:
    """``(note, style)`` for a permission row."""
    notes = []
    style = _c().dim
    used = [o for o in ops if o.last_access_ago_s is not None]
    if any(o.running for o in ops):
        notes.append("in use now")
        style = _c().warn
    elif used and min(o.last_access_ago_s for o in used) <= RECENT_SECONDS:
        notes.append("used recently")
        style = _c().warn
    elif (
        g.granted
        and g.protection == "dangerous"
        and ops
        and not any(o.last_access for o in ops)
    ):
        notes.append("no recorded use")
    flags = set(g.flags or [])
    if "USER_FIXED" in flags:
        notes.append("user-fixed")
    elif "POLICY_FIXED" in flags or "SYSTEM_FIXED" in flags:
        notes.append("fixed")
    if g.restricted:
        notes.append("restricted")
    if getattr(g, "revoked", False):
        notes.append(f"granted but revoked ({g.revoked_reason})")
    if any(o.last_reject for o in ops):
        notes.append("rejected")
    return ", ".join(notes), style


def _grant_word(g: Any) -> Text:
    """Compact grant column: ``yes`` / ``no`` / ``revoked`` / ``?``."""
    if g.granted is None:
        return _t("?", _c().dim)
    if g.granted and getattr(g, "revoked", False):
        return _t("revoked", _c().bad)
    return _t("yes", _c().ok) if g.granted else _t("no", _c().dim)


def _use_word(ops: list[Any]) -> Text:
    """`` recent`` used recently / now, `` used`` before, `` unused`` never."""
    if not ops:
        return _t("")
    ages = [o.last_access_ago_s for o in ops if o.last_access_ago_s is not None]
    if any(o.running for o in ops) or (ages and min(ages) <= RECENT_SECONDS):
        return _t(" recent", _c().warn)
    if any(o.last_access for o in ops):
        return _t(" used", _c().dim)
    return _t(" unused", _c().dim)


def _last_use(ops: list[Any]) -> Text:
    if any(o.running for o in ops):
        return _t("now", f"bold {_c().warn}")
    ages = [o.last_access_ago_s for o in ops if o.last_access_ago_s is not None]
    if ages:
        return _t(ago(min(ages)))
    raw = next((o.last_access for o in ops if o.last_access), None)
    return _t(_cut(raw, 12)) if raw else _t("—", _c().dim)


def _compact_perm(name: str, grant: Text, ops: list[Any]) -> tuple[Any, ...]:
    cell = grant.copy()
    cell.append_text(_use_word(ops))
    return (_t(_cut(name, 22)), cell, _last_use(ops))


def _manifest_gap(
    requested: int | None, in_manifest: int, state: Any, overview: Any
) -> str:
    """Why the device's request count differs from the manifest's (N6-V2).

    Fewer: requests whose ``maxSdkVersion`` is below the device's API level
    are dropped. More: Android adds permissions on its own (split
    permissions for an older targetSdk).
    """
    if requested is None:
        return ""
    if requested > in_manifest:
        return f" ({requested - in_manifest} added by Android)"
    from sandroid.services.app_info_service import effective_permission_names

    api_level = getattr(state, "api_level", None)
    if isinstance(api_level, int) and api_level > 0:
        dropped = in_manifest - len(effective_permission_names(overview, api_level))
        if dropped == in_manifest - requested:
            return f" ({dropped} capped by maxSdkVersion)"
    return f" ({in_manifest - requested} not kept on this device)"


def build_permissions(f: AppFacts) -> SectionData:
    cols = ("permission", "protection", "grant", "AppOps", "note")
    state = f.permissions
    if state is None:
        return SectionData(cols, [_placeholder("loading", "loading…", 5)], "loading…")
    appops = f.appops
    ops = list(getattr(appops, "ops", None) or [])
    by_perm: dict[str, list[Any]] = {}
    for op in ops:
        if op.permission:
            by_perm.setdefault(op.permission, []).append(op)
    if appops is not None and hasattr(state, "permissions"):
        from sandroid.services.app_info_service import apply_appops_revocations

        apply_appops_revocations(state, appops)
    grants = list(getattr(state, "permissions", None) or [])
    names = {g.name for g in grants}
    requests: dict[str, list[Any]] | None = None
    if "requested_permissions" in _overview(f):
        requests = {}
        for entry in _overview(f).get("requested_permissions") or []:
            if isinstance(entry, dict) and entry.get("name"):
                requests.setdefault(str(entry["name"]), []).append(entry)
    order = {"dangerous": 0, "signature": 2, "normal": 3}
    groups = {0: "dangerous", 1: "custom & unknown", 2: "signature", 3: "normal"}

    def sort_key(g: Any) -> tuple:
        return (order.get(g.protection or "", 1), not g.granted, g.name)

    rows: list[Row] = []
    dangerous = granted_dangerous = recent = unused = 0
    for g in sorted(grants, key=sort_key):
        g_ops = by_perm.get(g.name, [])
        note, note_style = _perm_note(g, g_ops)
        prot = g.protection or "unknown"  # a word, muted (N6-V2)
        if prot == "dangerous":
            dangerous += 1
            if g.granted and not getattr(g, "revoked", False):
                granted_dangerous += 1
        if "used recently" in note or "in use now" in note:
            recent += 1
        if "no recorded use" in note and g.requested:
            # Counted over the requested set only (op-only rows are on the
            # "+N other ops" line), so it never exceeds "N requested".
            unused += 1
        prot_style = (
            _c().warn
            if prot == "dangerous"
            else (_c().dim if prot in ("normal", "unknown") else "")
        )
        evidence: list[tuple[str, Any]] = [
            ("Manifest", _t(_manifest_perm_line(g.name, requests))),
            (
                "Grant",
                _grid(
                    [
                        ("requested", "yes" if g.requested else "no"),
                        ("kind", g.kind),
                        (
                            "granted",
                            {True: "yes", False: "no", None: "unknown"}[g.granted],
                        ),
                        ("flags", ", ".join(g.flags or []) or "—"),
                        ("restricted", "yes" if g.restricted else "no"),
                        (
                            "revoked",
                            g.revoked_reason if getattr(g, "revoked", False) else "no",
                        ),
                        (
                            "protection",
                            f"{prot} (from {g.protection_source or '?'})",
                        ),
                    ]
                ),
            ),
        ]
        for op in g_ops:
            evidence.append((f"AppOps {op.op}", _op_evidence(op)))
        if not g_ops:
            evidence.append(
                ("AppOps", _t("no AppOps op for this permission", _c().dim))
            )
        rows.append(
            Row(
                key=f"perm:{g.name}",
                group=groups[order.get(g.protection or "", 1)],
                cells=(
                    _t(_cut_mid(_short_perm(g.name))),
                    _t(prot, prot_style),
                    _grant_cell(g, g_ops),
                    _op_cell(g_ops),
                    _t(_cut(note, 22), note_style),
                ),
                title=_short_perm(g.name),
                subtitle=escape(g.name),
                compact=_compact_perm(_short_perm(g.name), _grant_word(g), g_ops),
                evidence=evidence,
                raw={
                    "grant": _to_dict(g),
                    "appops": [_to_dict(o) for o in g_ops],
                },
            )
        )
    # Ops without a (requested) permission: READ_CLIPBOARD, *_AUDIO_FOCUS...
    # Most are the platform's own uid-level bookkeeping ("ignore" for every
    # runtime-permission op the app did not get): only notable ones get a
    # row, the rest collapse into one "+N other ops" row (z / Enter / filter).
    extra = [o for o in ops if not o.permission or o.permission not in names]
    hidden: list[Row] = []
    for op in sorted(
        extra,
        key=lambda o: (o.last_access_ago_s is None, o.last_access_ago_s or 0, o.op),
    ):
        used = op.running or (
            op.last_access_ago_s is not None and op.last_access_ago_s <= RECENT_SECONDS
        )
        if used:
            recent += 1
        never = not op.running and not op.last_access
        # The protection column already says "op".
        parts = ["used recently"] if used else []
        parts += ["no recorded use"] if never else []
        parts += ["rejected"] if op.last_reject else []
        note = ", ".join(parts) or "op only"
        (rows if op_is_notable(op) else hidden).append(
            Row(
                key=f"op:{op.op}",
                group="AppOps only",
                cells=(
                    _t(_cut_mid(op.op)),
                    _t("op", _c().dim),
                    _t("—", _c().dim),
                    _op_cell([op]),
                    _t(_cut(note, 22), _c().warn if used else _c().dim),
                ),
                title=op.op,
                subtitle="AppOps op without a requested permission",
                compact=_compact_perm(op.op, _t("op", _c().dim), [op]),
                evidence=[(f"AppOps {op.op}", _op_evidence(op))],
                raw={"appops": [_to_dict(op)]},
            )
        )
    if not getattr(state, "ok", True):
        rows.insert(
            0,
            _placeholder(
                "perm-reason",
                f"grants unreadable: {state.reason or 'unavailable'}",
                5,
                _c().bad,
            ),
        )
    if appops is not None and not getattr(appops, "ok", True):
        rows.append(
            _placeholder(
                "appops-reason",
                f"AppOps: {appops.reason or 'unavailable'}",
                5,
                _c().dim,
            )
        )
    if rows and not any(_plain(r.cells[4:5]).strip() for r in [*rows, *hidden]):
        # No row has a note: drop the empty column.
        cols = cols[:4]
        for row in [*rows, *hidden]:
            row.cells = row.cells[:4]
    from sandroid.services.app_info_service import permission_counts

    requested, in_manifest = permission_counts(state, _overview(f))
    # "N requested" is what the device keeps; the manifest count beside it
    # when it differs (maxSdkVersion below the device's API level), or alone
    # when the device's requests could not be read.
    parts = []
    if requested is not None or in_manifest is None:
        parts.append(f"{requested or 0} requested")
    if in_manifest is not None and in_manifest != requested:
        parts.append(
            f"{in_manifest} in the manifest"
            + _manifest_gap(requested, in_manifest, state, _overview(f))
        )
    parts += [
        f"{dangerous} dangerous ({granted_dangerous} granted)",
        f"{recent} used recently",
        f"{unused} no recorded use",
    ]
    summary = ", ".join(parts)
    return SectionData(
        cols,
        rows,
        summary,
        hidden_rows=hidden,
        hidden_label="other ops (no recorded use)",
        hidden_short="other ops",
        compact_columns=("permission", "grant, use", "last use"),
        zebra=True,
    )


def op_is_notable(op: Any) -> bool:
    """An op-only AppOps entry worth its own row.

    Recorded access or rejection, running, or a mode the platform does not
    set on its own: ``deny`` / ``foreground`` / ``errored`` or an explicit
    package-level mode. A bare uid-level ``ignore`` (every runtime-permission
    op the app was not granted) or ``default`` is bookkeeping.
    """
    if op.running or op.last_access or op.last_reject:
        return True
    if op.mode in ("deny", "foreground", "errored"):
        return True
    return op.package_mode not in (None, "default", op.uid_mode)


# -- EXPOSURE --------------------------------------------------------------

_KIND_SINGULAR = {
    "activities": "activity",
    "services": "service",
    "receivers": "receiver",
    "providers": "provider",
}


def _short_component(name: str, package: str) -> str:
    if package and name.startswith(package + "."):
        return name[len(package) :]
    return name


def _component_xml(kind: str, comp: dict[str, Any]) -> str:
    tag = _KIND_SINGULAR.get(kind, kind)
    attrs = [f'android:name="{comp.get("name")}"']
    attrs.append(f'android:exported="{str(bool(comp.get("exported"))).lower()}"')
    for key, attr in (
        ("permission", "permission"),
        ("read_permission", "readPermission"),
        ("write_permission", "writePermission"),
    ):
        if comp.get(key):
            attrs.append(f'android:{attr}="{comp[key]}"')
    if comp.get("authorities"):
        attrs.append(f'android:authorities="{";".join(comp["authorities"])}"')
    lines = [f"<{tag} " + " ".join(attrs) + ">"]
    for filt in comp.get("intent_filters") or []:
        lines.append("  <intent-filter>")
        for action in filt.get("actions") or []:
            lines.append(f'    <action android:name="{action}" />')
        for cat in filt.get("categories") or []:
            lines.append(f'    <category android:name="{cat}" />')
        for data in filt.get("data") or []:
            inner = " ".join(f'android:{k}="{v}"' for k, v in data.items() if v)
            lines.append(f"    <data {inner} />")
        lines.append("  </intent-filter>")
    lines.append(f"</{tag}>")
    return "\n".join(lines)


def build_exposure(f: AppFacts) -> SectionData:
    # The kind is the rows' group (a sub-header per kind), not a column.
    cols = ("component / link", "guard", "filters")
    ov = _overview(f)
    note = static_note(f)
    if note:
        style = _c().warn if f.static_state == "analysing" else _c().dim
        return SectionData(
            cols, [_placeholder("static", note, 3, style)], note, show_header=False
        )
    comps = ov.get("components") if isinstance(ov.get("components"), dict) else {}
    rows: list[Row] = []
    exported = unguarded = 0
    for kind in ("activities", "services", "receivers", "providers"):
        for comp in comps.get(kind) or []:
            if not isinstance(comp, dict) or not comp.get("exported"):
                continue
            exported += 1
            name = str(comp.get("name") or "?")
            if kind == "providers":
                perms = [
                    p
                    for p in (comp.get("read_permission"), comp.get("write_permission"))
                    if p
                ]
            else:
                perms = [comp["permission"]] if comp.get("permission") else []
            if perms:
                guard = _t(_cut_mid(_short_perm(perms[0]), 34))
            else:
                unguarded += 1
                guard = _t("no permission", _c().warn)
            filters = comp.get("intent_filters") or []
            actions = [a for flt in filters for a in flt.get("actions") or []]
            if kind == "providers":
                filt_text = ", ".join(comp.get("authorities") or []) or "—"
            else:
                filt_text = (
                    f"{len(filters)} filter" + ("s" if len(filters) != 1 else "")
                    if filters
                    else "—"
                )
                if actions:
                    filt_text += f" · {_short_action(actions[0])}"
            rows.append(
                Row(
                    key=f"comp:{kind}:{name}",
                    group=kind,
                    cells=(
                        _t(_cut_mid(_short_component(name, f.package))),
                        guard,
                        _t(_cut(filt_text, 40), _c().dim),
                    ),
                    title=_short_component(name, f.package),
                    subtitle=escape(name),
                    evidence=[
                        (
                            "Manifest (reconstructed from the parsed manifest)",
                            Syntax(
                                _component_xml(kind, comp),
                                "xml",
                                theme="ansi_dark",
                                word_wrap=True,
                                background_color="default",
                            ),
                        ),
                        (
                            "Guard",
                            _t(
                                ", ".join(perms)
                                if perms
                                else "exported without a permission: any app can "
                                "start / bind / query it"
                            ),
                        ),
                    ],
                    raw=comp,
                )
            )
    links = [lk for lk in ov.get("deep_links") or [] if isinstance(lk, dict)]
    schemes: set[str] = set()
    for i, link in enumerate(links):
        scheme = str(link.get("scheme") or "")
        host = str(link.get("host") or "")
        path = str(
            link.get("path") or link.get("pathPrefix") or link.get("pathPattern") or ""
        )
        if scheme:
            schemes.add(scheme)
        url = f"{scheme or '*'}://{host or '*'}{path}"
        comp = str(link.get("component") or "?")
        rows.append(
            Row(
                key=f"link:{i}:{url}",
                group="deep links",
                cells=(
                    _t(_cut(url, NAME_WIDTH)),
                    _t(
                        "exported" if link.get("exported") else "not exported",
                        "" if link.get("exported") else _c().dim,
                    ),
                    _t(_cut_mid(_short_component(comp, f.package), 40), _c().dim),
                ),
                title=url,
                subtitle=escape(comp),
                evidence=[("", _grid((k, str(v)) for k, v in link.items() if v))],
                raw=link,
            )
        )
    if not rows:
        rows.append(_placeholder("none", "nothing exported", 3))
    hosts = {str(lk.get("host")) for lk in links if lk.get("host")}
    summary = (
        f"{exported} exported ({unguarded} without permission) · "
        f"{len(schemes)} deep-link scheme" + ("s" if len(schemes) != 1 else "")
    )
    if schemes:
        summary += f" ({', '.join(sorted(schemes))[:30]})"
    if hosts:
        summary += f" · {len(hosts)} host" + ("s" if len(hosts) != 1 else "")
    return SectionData(cols, rows, summary, zebra=True)


def _short_action(action: str) -> str:
    for prefix in ("android.intent.action.", "android.intent."):
        if action.startswith(prefix):
            return action[len(prefix) :]
    return action


# -- MANIFEST & NETWORK ----------------------------------------------------


def _yes_no(value: Any, *, bad_when: bool | None = None) -> Text:
    if value is None:
        return _t("?", _c().dim)
    style = _c().bad if bad_when is not None and bool(value) == bad_when else ""
    return _t("yes" if value else "no", style)


def build_manifest(f: AppFacts) -> SectionData:
    cols = ("fact", "value")
    ov = _overview(f)
    note = static_note(f)
    if note:
        style = _c().warn if f.static_state == "analysing" else _c().dim
        return SectionData(
            cols,
            [_placeholder("static", note, 2, style)],
            note,
            show_header=False,
            widths=_KV_WIDTHS,
        )
    nsc = ov.get("nsc") if isinstance(ov.get("nsc"), dict) else {}
    rows: list[Row] = []
    rows.append(
        _kv(
            "debuggable",
            "debuggable",
            _yes_no(ov.get("debuggable"), bad_when=True),
            evidence=[
                (
                    "Manifest",
                    _t(
                        '<application android:debuggable="'
                        f'{str(bool(ov.get("debuggable"))).lower()}" … />'
                    ),
                )
            ],
            raw={"debuggable": ov.get("debuggable")},
        )
    )
    rows.append(
        _kv(
            "allow_backup",
            "allowBackup",
            _yes_no(ov.get("allow_backup"), bad_when=True),
            evidence=[
                (
                    "Manifest",
                    _t(
                        '<application android:allowBackup="'
                        f'{str(bool(ov.get("allow_backup"))).lower()}" … />'
                        "  (absent = true)"
                    ),
                )
            ],
            raw={"allow_backup": ov.get("allow_backup")},
        )
    )
    clear = nsc.get("cleartext_effective")
    clear_text = _yes_no(clear, bad_when=True)
    domains = list(nsc.get("cleartext_domains") or [])
    if domains:
        clear_text.append(f" + {len(domains)} domain(s)", style=_c().warn)
    clear_text.append(f"  {nsc.get('cleartext_source') or ''}", style=_c().dim)
    rows.append(
        _kv(
            "cleartext",
            "cleartext",
            clear_text,
            evidence=[
                (
                    "",
                    _grid(
                        [
                            ("effective", str(clear)),
                            ("source", str(nsc.get("cleartext_source") or "?")),
                            (
                                "usesCleartextTraffic",
                                str(nsc.get("uses_cleartext_traffic")),
                            ),
                            ("NSC base-config", str(nsc.get("cleartext_base"))),
                            ("cleartext domains", ", ".join(domains) or "—"),
                            ("NSC file", str(nsc.get("path") or "none")),
                        ]
                    ),
                )
            ],
            raw=nsc,
        )
    )
    user_ca = nsc.get("trust_user_ca")
    ca_domains = list(nsc.get("trust_user_ca_domains") or [])
    ca_text = _t("yes" if user_ca else "no", _c().ok if user_ca else "")
    if ca_domains:
        ca_text.append(f" · scoped: {_cut(', '.join(ca_domains), 40)}", style=_c().ok)
    elif nsc.get("trust_user_ca_debug_only"):
        ca_text.append(" · debug-overrides only (app not debuggable)", style=_c().dim)
    if nsc.get("trust_user_ca_source"):
        ca_text.append(f"  {nsc.get('trust_user_ca_source')}", style=_c().dim)
    rows.append(
        _kv(
            "user_ca",
            "user-CA trust",
            ca_text,
            evidence=[
                (
                    "",
                    _grid(
                        [
                            ("trusted app-wide", str(user_ca)),
                            ("source", str(nsc.get("trust_user_ca_source") or "—")),
                            ("scoped domains", ", ".join(ca_domains) or "—"),
                            (
                                "debug-overrides only",
                                str(nsc.get("trust_user_ca_debug_only")),
                            ),
                            ("bundled CA", str(nsc.get("bundled_ca"))),
                        ]
                    ),
                )
            ],
            raw=nsc,
        )
    )
    pins = [p for p in nsc.get("pin_sets") or [] if isinstance(p, dict)]
    if pins:
        pin_domains = sorted({d for p in pins for d in p.get("domains") or []})
        pin_text = _t(
            f"{len(pins)} pin-set(s): {_cut(', '.join(pin_domains), 50)}", _c().warn
        )
    else:
        pin_text = _t("none in the NSC", _c().dim)
    if nsc.get("override_pins"):
        pin_text.append(" · overridePins", style=_c().ok)
    rows.append(
        _kv(
            "pins",
            "pin-sets",
            pin_text,
            evidence=[
                (
                    ", ".join(p.get("domains") or []) or "pin-set",
                    _grid(
                        [
                            ("pins", str(p.get("pins"))),
                            ("expiration", str(p.get("expiration") or "—")),
                        ]
                    ),
                )
                for p in pins
            ]
            or [("", _t("no <pin-set> in the network security config", _c().dim))],
            raw=pins,
        )
    )
    tls = [d for d in f.defences if getattr(d, "category", "") == "tls_stack"]
    if tls:
        tls_text = _t(", ".join(d.title for d in tls), _c().warn)
    else:
        tls_text = _t("no bundled native TLS lib found", _c().dim)
    libs = list(ov.get("native_libs") or [])
    rows.append(
        _kv(
            "tls",
            "TLS stacks",
            tls_text,
            evidence=[
                (d.title, _t("\n".join(d.evidence) + (f"\n{d.hint}" if d.hint else "")))
                for d in tls
            ]
            + [("native libs", _t(", ".join(libs) or "none", _c().dim))],
            raw={"tls_stacks": [_to_dict(d) for d in tls], "native_libs": libs},
        )
    )
    flags = []
    if ov.get("debuggable"):
        flags.append("debuggable")
    if clear:
        flags.append("cleartext")
    if user_ca or ca_domains:
        flags.append("user CA")
    if pins:
        flags.append(f"{len(pins)} pin-set(s)")
    if tls:
        flags.append(f"{len(tls)} TLS lib(s)")
    summary = " · ".join(flags) if flags else "nothing notable"
    return SectionData(cols, rows, summary, show_header=False, widths=_KV_WIDTHS)


# -- TRACKERS & SDKs -------------------------------------------------------

ANALYSIS_HINT = "press a to run static analysis (cached per APK)"


def tracker_status(static: Any) -> tuple[bool, bool]:
    """``(analysed, from_previous_run)`` of the recorded Insight trackers.

    A run with trackers off records ``summary.tracker_analysis`` as ``None``
    and ``insight.options.trackers`` false: its trackers were not analysed
    (never "no trackers"). It may carry the previous run's tracker summary
    instead (``insight.trackers_from_previous_run``).
    """
    meta = getattr(static, "meta", None)
    info = meta.get("insight") if isinstance(meta, dict) else None
    info = info if isinstance(info, dict) else {}
    previous = info.get("trackers_from_previous_run") is True
    summary = getattr(static, "insight", None)  # meta's insight.summary
    summary = summary if isinstance(summary, dict) else {}
    options = info.get("options")
    trackers_off = isinstance(options, dict) and options.get("trackers") is False
    if summary.get("tracker_analysis") is None and (
        trackers_off or "tracker_analysis" in summary
    ):
        return False, False
    if trackers_off and not previous:
        return False, False
    return True, previous


def _tracker_vendor(trk: dict) -> str:
    """The vendor column: Insight's vendor, else its website's host.

    Never ``network_signature``: that is the detection regex (N6-B4); it
    stays in the row's evidence.
    """
    vendor = str(trk.get("vendor") or "").strip()
    if vendor:
        return vendor
    site = str(trk.get("website") or "").strip()
    if not site:
        return "—"
    from urllib.parse import urlsplit

    host = urlsplit(site if "//" in site else f"//{site}").hostname or site
    return host.removeprefix("www.")


def build_trackers(f: AppFacts) -> SectionData:
    cols = ("SDK", "category", "version", "vendor")
    insight = getattr(f.static, "insight", None) if f.static is not None else None
    if not isinstance(insight, dict):
        note = static_note(f) if f.static_state in ("checking", "analysing") else None
        text = note or ANALYSIS_HINT
        return SectionData(
            cols,
            [_placeholder("hint", text, 4, _c().warn if note else _c().dim)],
            note or "no Insight result",
            show_header=False,
        )
    libs_block = insight.get("library_detection")
    libs = libs_block.get("detected_libraries") if isinstance(libs_block, dict) else []
    libs = [lib for lib in libs or [] if isinstance(lib, dict)]
    rows: list[Row] = []
    cats: dict[str, int] = {}
    analysed, previous = tracker_status(f.static)
    trackers = getattr(f.static, "trackers", None)
    if not trackers:
        from sandroid.services.app_info_service import insight_trackers

        trackers = insight_trackers(insight)
    if not analysed:
        trackers = []
    for i, trk in enumerate(
        sorted(trackers, key=lambda x: (str(x.get("category")), str(x.get("name"))))
    ):
        name = str(trk.get("name") or "?")
        rows.append(
            Row(
                key=f"trk:{i}:{name}",
                cells=(
                    _t(_cut(name, 30), _c().warn),
                    _t(_cut(str(trk.get("category") or "tracker"), 18), _c().dim),
                    _t(_cut(str(trk.get("version") or "—"), 12), _c().dim),
                    _t(_cut(_tracker_vendor(trk), 20), _c().dim),
                ),
                title=name,
                subtitle="tracker (Insight)",
                evidence=[("", _grid((k, str(v)) for k, v in trk.items() if v))],
                raw=trk,
            )
        )
    for i, lib in enumerate(
        sorted(libs, key=lambda x: (str(x.get("category")), str(x.get("name"))))
    ):
        name = str(lib.get("name") or lib.get("package_name") or "?")
        cat = str(lib.get("category") or "?")
        cats[cat] = cats.get(cat, 0) + 1
        tracker = any(k in cat.lower() for k in ("analytic", "advert", "track"))
        rows.append(
            Row(
                key=f"sdk:{i}:{name}",
                cells=(
                    _t(_cut(name, 30), _c().warn if tracker else ""),
                    _t(_cut(cat, 18), _c().dim),
                    _t(_cut(str(lib.get("version") or "—"), 12), _c().dim),
                    _t(_cut(str(lib.get("vendor") or "—"), 20), _c().dim),
                ),
                title=name,
                subtitle=escape(str(lib.get("package_name") or "")),
                evidence=[("", _grid((k, str(v)) for k, v in lib.items() if v))],
                raw=lib,
            )
        )
    overview = insight.get("apk_overview")
    framework = (
        overview.get("cross_platform_framework") if isinstance(overview, dict) else None
    )
    if framework:
        rows.insert(
            0,
            Row(
                key="sdk:framework",
                cells=(_t(str(framework)), _t("framework", _c().dim), _t(""), _t("")),
                title=str(framework),
                evidence=[("", _t("cross-platform framework (Insight)"))],
                raw={"cross_platform_framework": framework},
            ),
        )
    if not rows:
        rows.append(_placeholder("none", "no SDKs detected by Insight", 4))
    if not analysed:
        rows.insert(
            0,
            _placeholder(
                "no-trackers",
                "trackers not analysed in the last static analysis",
                4,
            ),
        )
    if not analysed:
        summary = "trackers not analysed"
    elif trackers:
        summary = f"{len(trackers)} tracker" + "s" * (len(trackers) != 1)
    else:
        summary = "no trackers"
    if analysed and previous:
        summary += " (from the previous run)"
    summary += f", {len(libs)} SDK" + "s" * (len(libs) != 1)
    if cats:
        top = sorted(cats.items(), key=lambda kv: -kv[1])[:3]
        summary += ", " + ", ".join(f"{n} {c}" for c, n in top)
    return SectionData(cols, rows, summary + " (Insight, cached)", zebra=True)


# -- PRIVACY (static) ------------------------------------------------------

#: Columns of the PRIVACY section (full / narrow lens).
#: "seen" (the runtime side) comes before "via", so a narrowed lens (the
#: Inspector open) cuts "via", never the join.
PRIVACY_COLUMNS = ("data type", "static", "seen", "conf.", "via")
#: Width of the via cell (the Inspector has the full text).
VIA_WIDTH = 34
PRIVACY_COMPACT = ("data type", "static", "seen")
#: The consent verdict in the narrow *static* cell (the band, the subtitle and
#: the Inspector keep the full words): no wider than the data rows' words, so
#: *conf.* stays visible next to the Inspector.
CONSENT_CELL: dict[str, str] = {
    "cmp_detected": "consent SDK found",
    "tcf_writer_without_known_cmp": "TCF keys written",
    "tcf_reader_only": "TCF keys read only",
    "none_detected": "no consent mechanism",
    "not_applicable": "no ads or analytics SDK",
    "consent_controls_only": "consent controls only",
}
#: Call sites listed per data type in the Inspector.
PRIVACY_SITES_SHOWN = 20


def _tone(name: str) -> str:
    """A lens palette colour by token name (``warn``, ``accent``, ``dim``,
    ``muted``, ``text``).
    """
    return getattr(_c(), name, "") or ""


def _status_tone(status: Any) -> str:
    if status == "likely_collected":
        return _tone("warn")
    if status == "may_be_collected":
        return _tone("text")
    return _tone("dim")


def _conf_word(value: Any) -> str:
    """``high`` / ``medium`` / ``low``; an unknown value (a newer Insight)
    reads "other".
    """
    from sandroid.services.static_privacy import OTHER

    return str(value) if value in ("high", "medium", "low") else OTHER


def _conf_tone(conf: Any) -> str:
    return {"high": _tone("warn"), "medium": _tone("text")}.get(str(conf), _tone("dim"))


def _lines(lines: Iterable[str], style: str = "") -> Text:
    return _t("\n".join(lines) or "—", style)


def _privacy_placeholder(
    text: str, summary: str, style: str | None = None
) -> SectionData:
    return SectionData(
        PRIVACY_COLUMNS,
        [_placeholder("privacy", text, len(PRIVACY_COLUMNS), style)],
        summary,
        show_header=False,
        compact_columns=PRIVACY_COMPACT,
    )


def _privacy_refs(summary: dict[str, Any], ids: Iterable[Any]) -> Text:
    refs = summary.get("compliance_refs")
    refs = refs if isinstance(refs, dict) else {}
    lines = []
    for ref_id in ids or ():
        ref = refs.get(ref_id)
        if isinstance(ref, dict):
            line = f"{ref.get('display') or ref_id}: {ref.get('title') or ''}".rstrip(
                ": "
            )
            if ref.get("url"):
                line += f"\n  {ref['url']}"
            lines.append(line)
        else:
            lines.append(str(ref_id))
    return _lines(lines, _tone("dim"))


def _seen_block(seen: Any, names: dict[str, str]) -> Text:
    """The "Seen at runtime (privacy scan)" block: observed hits only."""
    from sandroid.services.static_privacy import seen_words

    words, _tone_name = seen_words(seen)
    lines = [words]
    if seen is not None and seen.state in ("sent", "stored"):
        lines.append(
            f"{seen.hit_count} hit record"
            + "s" * (seen.hit_count != 1)
            + (
                f", the first at {time.strftime('%H:%M:%S', time.localtime(seen.first_at))}"
                if seen.first_at
                else ""
            )
        )
        if seen.recipients:
            lines.append(
                "Recipients: "
                + ", ".join(
                    f"{label} ({party} party)" for label, party in seen.recipients
                )
            )
        if seen.sdk_match:
            lines.append(
                "A recipient matches an SDK of this row: "
                + ", ".join(names.get(s, s) for s in seen.sdk_match)
            )
        if seen.marker_ids:
            lines.append("Markers: " + ", ".join(seen.marker_ids))
    elif seen is not None and seen.state == "profile_off":
        lines.append(
            "The privacy scan runs while an identity profile is active "
            "(Identity lens 6; M switches the mode)."
        )
    elif seen is not None and seen.state == "no_profile_value":
        lines.append("The identity profile seeds no value of this type.")
    elif seen is not None and seen.state == "not_seen":
        lines.append("The profile seeds a value of this type; no hit so far.")
    return _t("\n".join(lines))


def _privacy_row(
    summary: dict[str, Any], row: dict[str, Any], seen: Any, catalogue: str
) -> Row:
    from sandroid.services.static_privacy import (
        COLLECTS_STATUS_WORDS,
        DISCLAIMER,
        EVIDENCE_WORDS,
        SHARING_REASONS,
        STATUS_WORDS,
        bridge_line,
        call_site_line,
        detection_text,
        origin_display,
        origin_reason,
        row_sdks,
        sdk_names,
        seen_words,
        sites_by_id,
        via_text,
        word_of,
    )

    dt = str(row.get("data_type") or "?")
    label = str(row.get("label") or dt)
    status = row.get("status")
    words = word_of(STATUS_WORDS, status)
    via, documented = via_text(summary, row)
    conf = _conf_word(row.get("confidence"))
    seen_text, seen_tone = seen_words(seen)
    names = sdk_names(summary)
    sites = sites_by_id(summary)
    ids = [i for i in row.get("call_site_ids") or [] if i in sites]
    site_lines = [call_site_line(sites[i]) for i in ids[:PRIVACY_SITES_SHOWN]]
    total = row.get("call_site_count")
    total = total if isinstance(total, int) else len(ids)
    if total > len(site_lines):
        site_lines.append(f"+{total - len(site_lines)} more in the Insight result file")
    perms = list(row.get("permissions") or [])
    # Why each origin (Insight 2.2.0): one line per origin and reason.
    reasons: list[str] = []
    for i in ids:
        reason = origin_reason(sites[i])
        if reason is None:
            continue
        line = f"{origin_display(sites[i].get('origin'))}: {reason}"
        if line not in reasons:
            reasons.append(line)
    # One line per bridge method (several call sites can share one).
    bridges = list(dict.fromkeys(b for b in map(bridge_line, map(sites.get, ids)) if b))
    sdks_by_id = {
        str(s.get("id")): s for s in summary.get("sdks") or [] if isinstance(s, dict)
    }
    found_lines = []
    for sid in row_sdks(row):
        how = detection_text(sdks_by_id.get(sid) or {})
        if how:
            found_lines.append(f"{names.get(sid, sid)}: found by {how}")
    sdk_lines = []
    for sid in row.get("sdks_collecting") or []:
        sdk = next(
            (
                s
                for s in summary.get("sdks") or []
                if isinstance(s, dict) and s.get("id") == sid
            ),
            {},
        )
        for c in sdk.get("collects") or []:
            if not isinstance(c, dict) or c.get("data_type") != dt:
                continue
            item = f" ({c['item']})" if c.get("item") else ""
            sdk_lines.append(
                f"{names.get(sid, sid)}{item}: "
                f"{word_of(COLLECTS_STATUS_WORDS, c.get('status'))}"
            )
    evidence_lines = []
    for e in row.get("evidence") or []:
        if not isinstance(e, dict):
            continue
        bits = [word_of(EVIDENCE_WORDS, e.get("kind")), str(e.get("confidence") or "?")]
        who = e.get("origin") or names.get(str(e.get("sdk_id")), e.get("sdk_id"))
        if who:
            bits.append(origin_display(who))
        for key in ("permission", "flag", "item"):
            if e.get(key):
                bits.append(str(e[key]))
        if e.get("count"):
            bits.append(f"{e['count']} site" + "s" * (e["count"] != 1))
        evidence_lines.append(" · ".join(bits))
    hint = (
        row.get("sharing_hint") if isinstance(row.get("sharing_hint"), dict) else None
    )
    blocks: list[tuple[str, Any]] = [
        (
            "Status",
            _t(
                f"{words}. Confidence {conf} (confidence that the code or SDK can "
                f"access this type).\n{DISCLAIMER}\n{catalogue}"
            ),
        ),
        ("Call sites (static)", _lines(site_lines or ["no call site for this type"])),
    ]
    caveat = row.get("coverage_caveat")
    if caveat:
        blocks.insert(1, ("Coverage caveat", _t(str(caveat), _tone("warn"))))
    if reasons:
        blocks.append(("Why these origins (static)", _lines(reasons[:12])))
    if bridges:
        blocks.append(("Bridge entry points (static)", _lines(bridges[:12])))
    blocks += [
        ("Evidence (static)", _lines(evidence_lines)),
        (
            "Permissions",
            _lines(perms or ["no declared permission maps to this type"]),
        ),
        (
            "SDKs that document collecting it",
            _lines(sdk_lines or ["none of the detected SDKs documents this type"]),
        ),
    ]
    if found_lines:
        blocks.append(("How the SDKs were found (static)", _lines(found_lines)))
    blocks.append(("Seen at runtime (privacy scan)", _seen_block(seen, names)))
    if hint:
        reason = SHARING_REASONS.get(str(hint.get("value")), "")
        who = ", ".join(names.get(s, s) for s in hint.get("sdk_ids") or [])
        blocks.append(
            (
                "Possible sharing",
                _t(
                    f"{reason}\nSDKs: {who or '—'} · confidence "
                    f"{hint.get('confidence') or '?'}"
                ),
            )
        )
    blocks.append(("References", _privacy_refs(summary, row.get("compliance") or [])))
    label_cell = _t(_cut(label, 28))
    static_cell = _t(words, _status_tone(status))
    seen_cell = _t(_cut(seen_text, 32), _tone(seen_tone))
    return Row(
        key=f"ds:{dt}",
        cells=(
            label_cell,
            static_cell,
            seen_cell,
            _t(conf, _conf_tone(conf)),
            _t(_cut(via, VIA_WIDTH), _tone("dim") if documented else ""),
        ),
        compact=(label_cell, static_cell, seen_cell),
        title=label,
        subtitle=f"{row.get('category_label') or ''} · {words} (static)",
        evidence=blocks,
        raw={
            "row": row,
            "call_sites": [sites[i] for i in ids],
            "seen": seen.to_dict() if seen is not None else None,
        },
        group=str(row.get("category_label") or "other"),
    )


def _synthetic_privacy_row(dt: str, seen: Any) -> Row:
    """A data type seen at runtime that static analysis did not find."""
    from sandroid.services.static_privacy import LABELS, NOT_FOUND_WORDS, seen_words

    label, category_label = LABELS.get(dt, (dt, "other"))
    seen_text, seen_tone = seen_words(seen)
    label_cell = _t(_cut(label, 28))
    static_cell = _t(NOT_FOUND_WORDS, _tone("dim"))
    seen_cell = _t(_cut(seen_text, 32), _tone(seen_tone))
    return Row(
        key=f"ds:{dt}",
        cells=(label_cell, static_cell, seen_cell, _t(""), _t("—", _tone("dim"))),
        compact=(label_cell, static_cell, seen_cell),
        title=label,
        subtitle=f"{category_label} · seen at runtime, not found statically",
        evidence=[
            (
                "Status",
                _t(
                    "Static analysis found no code or SDK for this type; the "
                    "privacy scan saw it at runtime. Code loaded at runtime, "
                    "native code and obfuscated SDKs are not analysed statically."
                ),
            ),
            ("Seen at runtime (privacy scan)", _seen_block(seen, {})),
        ],
        raw={"data_type": dt, "seen": seen.to_dict() if seen is not None else None},
        group=category_label,
    )


def _coverage_row(summary: dict[str, Any]) -> Row | None:
    """The coverage caveats of the whole analysis as one row (``None`` when
    there is none: full coverage, or a summary from before Insight 2.2.0).
    """
    from sandroid.services.static_privacy import (
        code_analysed,
        coverage_caveats,
        coverage_short,
        reductions,
    )

    caveats = coverage_caveats(summary)
    if not caveats:
        return None
    short = coverage_short(summary)
    coverage = summary.get("coverage")
    coverage = coverage if isinstance(coverage, dict) else {}
    own = coverage.get("own_data_reads_skipped")
    if code_analysed(summary) is False:
        state = "no code analysed"
    elif reductions(summary):
        state = "reduced"
    else:
        state = "own data left out"
    via = ", ".join(reductions(summary))
    if type(own) is int and own > 0:
        via = ", ".join(
            x for x in (via, f"{own} own-data read" + "s" * (own != 1)) if x
        )
    tone = _tone("warn") if short else _tone("dim")
    notes = [str(n) for n in coverage.get("notes") or [] if n]
    blocks: list[tuple[str, Any]] = [
        ("Coverage (static)", _lines(caveats)),
    ]
    level = coverage.get("obfuscation_level")
    facts = []
    if level:
        facts.append(f"Obfuscation: {level}")
    total = coverage.get("classes_total")
    if isinstance(total, int) and total:
        facts.append(
            f"{coverage.get('classes_obfuscated') or 0} of {total} classes renamed"
        )
    if facts:
        blocks.append(("Code", _lines(facts)))
    if notes:
        blocks.append(("Notes from the analysis", _lines(notes)))
    label = _t("coverage")
    cell = _t(state, tone)
    return Row(
        key="coverage",
        cells=(label, cell, _t(""), _t(""), _t(_cut(via or "—", VIA_WIDTH), tone)),
        compact=(label, cell, _t("")),
        title="Coverage of the static analysis",
        subtitle=short or "the app's own data reads were left out",
        evidence=blocks,
        raw=coverage,
        group="Coverage",
    )


def _consent_rows(summary: dict[str, Any]) -> list[Row]:
    from sandroid.services.static_privacy import (
        CONSENT_DETAIL,
        CONSENT_WORDS,
        OTHER,
        consent_text,
        origin_display,
        word_of,
    )

    consent = summary.get("consent")
    consent = consent if isinstance(consent, dict) else {}
    verdict = str(consent.get("verdict") or "other")
    words = consent_text(summary)
    cell = CONSENT_CELL.get(verdict, OTHER)
    keys = []
    lines = [word_of(CONSENT_WORDS, consent.get("verdict"))]
    if verdict in CONSENT_DETAIL:
        lines.append(CONSENT_DETAIL[verdict])
    for name, label in (
        ("tcf", "IAB TCF"),
        ("gpp", "IAB GPP"),
        ("us_privacy", "US privacy"),
    ):
        ch = consent.get(name) if isinstance(consent.get(name), dict) else {}
        if ch.get("keys"):
            keys += list(ch["keys"])
            how = " and ".join(
                w
                for w, on in (
                    ("code that reads them", ch.get("reads")),
                    ("code that writes them", ch.get("writes")),
                )
                if on
            )
            lines.append(
                f"{label}: {', '.join(ch['keys'])}" + (f" ({how})" if how else "")
            )
    if consent.get("google_additional_consent"):
        lines.append("Google Additional Consent: code that can read it")
    controls = []
    for c in consent.get("controls") or []:
        if not isinstance(c, dict):
            continue
        origin = c.get("origin") if isinstance(c.get("origin"), dict) else {}
        who = origin.get("name") or origin.get("type") or "unattributed"
        n = c.get("call_site_count") or 0
        controls.append(
            f"{c.get('label') or c.get('api_id')} · {origin_display(who)} · "
            f"{n} call site" + "s" * (n != 1)
        )
    via = ", ".join(keys[:3]) + (f" +{len(keys) - 3}" if len(keys) > 3 else "")
    rows = [
        Row(
            key=f"consent:{verdict}",
            cells=(
                _t("consent"),
                _t(cell, _tone("warn") if verdict == "none_detected" else ""),
                _t(""),
                _t(""),
                _t(_cut(via or "—", VIA_WIDTH), _tone("dim")),
            ),
            compact=(_t("consent"), _t(cell), _t("")),
            title="Consent",
            subtitle=words,
            evidence=[
                ("Consent (static)", _lines(lines)),
                ("Consent controls in the code", _lines(controls or ["none found"])),
            ],
            raw=consent,
            group="Consent",
        )
    ]
    for cmp in consent.get("cmps") or []:
        if not isinstance(cmp, dict):
            continue
        name = str(cmp.get("name") or cmp.get("id") or "?")
        conf = _conf_word(cmp.get("confidence"))
        rows.append(
            Row(
                key=f"consent:{cmp.get('id') or name}",
                cells=(
                    _t(_cut(name, 28)),
                    _t("consent SDK"),
                    _t(""),
                    _t(conf, _conf_tone(conf)),
                    _t(""),
                ),
                compact=(_t(_cut(name, 28)), _t("consent SDK"), _t("")),
                title=name,
                subtitle="consent SDK (static)",
                evidence=[
                    ("Consent SDK", _t(f"{name}, detected with {conf} confidence."))
                ],
                raw=cmp,
                group="Consent",
            )
        )
    return rows


def _finding_rows(summary: dict[str, Any]) -> list[Row]:
    from sandroid.services.static_privacy import sdk_names

    names = sdk_names(summary)
    labels = {
        str(r.get("data_type")): str(r.get("label") or r.get("data_type"))
        for r in summary.get("rows") or []
        if isinstance(r, dict)
    }
    rows = []
    for f in summary.get("findings") or []:
        if not isinstance(f, dict):
            continue
        fid = str(f.get("id") or "?")
        title = str(f.get("title") or fid)
        severity = _conf_word(f.get("severity"))
        conf = _conf_word(f.get("confidence"))
        sdks = [names.get(s, s) for s in f.get("sdk_ids") or []]
        types = [labels.get(t, t) for t in f.get("data_types") or []]
        n = f.get("call_site_count") or 0
        sev_style = _tone("warn") if severity in ("medium", "high") else _tone("dim")
        detail = [
            f"Severity {severity}, confidence {conf}.",
            f"SDKs: {', '.join(sdks) or '—'}",
            f"Data types: {', '.join(types) or '—'}",
            f"{n} call site" + "s" * (n != 1),
        ]
        rows.append(
            Row(
                key=f"finding:{fid}",
                cells=(
                    _t(_cut(title, 28)),
                    _t(severity, sev_style),
                    _t(""),
                    _t(conf, _conf_tone(conf)),
                    _t(_cut(", ".join(sdks) or "—", VIA_WIDTH), _tone("dim")),
                ),
                compact=(_t(_cut(title, 28)), _t(severity, sev_style), _t("")),
                title=title,
                subtitle=f"finding (static) · {severity}",
                evidence=[
                    ("Finding (static)", _t(str(f.get("summary") or ""))),
                    ("Details", _lines(detail)),
                    ("References", _privacy_refs(summary, f.get("compliance") or [])),
                ],
                raw=f,
                group="Findings",
            )
        )
    return rows


def build_privacy(f: AppFacts) -> SectionData:
    """PRIVACY (static): Insight's draft Data safety label joined with the
    privacy scan's runtime hits ("may" next to "does").
    """
    from sandroid.services.static_privacy import (
        NO_CODE_WORDS,
        category_index,
        code_analysed,
        consent_text,
        coverage_short,
        join,
        privacy_state,
        synthetic_types,
    )

    state, words = privacy_state(f.static)
    if state == "no_insight":
        note = static_note(f) if f.static_state in ("checking", "analysing") else None
        return _privacy_placeholder(
            note or ANALYSIS_HINT,
            note or "no Insight result",
            _tone("warn") if note else None,
        )
    if state != "analysed":
        short = {
            "not_analysed": "privacy not analysed",
            "unreadable": "privacy section could not be read",
            "failed": "privacy analysis failed",
            "unsupported": "privacy section in an unsupported format",
        }.get(state, state)
        style = _tone("warn") if state in ("failed", "unreadable") else None
        return _privacy_placeholder(words, short, style)
    summary = f.static.insight["privacy_analysis"]
    seen = join(
        summary,
        f.privacy_hits,
        f.package,
        f.privacy_observable,
        f.privacy_active,
        f.privacy_vid_kinds,
    )
    catalogue = (
        f"Catalogue {summary.get('catalogue_version') or '?'}, Dexray Insight "
        f"{summary.get('insight_version') or '?'}."
    )
    entries: list[tuple[int, int, Row, bool]] = []
    for n, row in enumerate(summary.get("rows") or []):
        if not isinstance(row, dict):
            continue
        entries.append(
            (
                category_index(row.get("category")),
                n,
                _privacy_row(
                    summary, row, seen.get(str(row.get("data_type"))), catalogue
                ),
                bool(row.get("hidden_by_default")),
            )
        )
    extra = synthetic_types(summary, seen)
    for n, dt in enumerate(extra):
        entries.append(
            (
                category_index(dt.split(".", 1)[0]),
                10_000 + n,
                _synthetic_privacy_row(dt, seen[dt]),
                False,
            )
        )
    entries.sort(key=lambda e: (e[0], e[1]))
    # An observed leak is never folded away with the permission-only types.
    observed = {f"ds:{dt}" for dt, s in seen.items() if s.state in ("sent", "stored")}
    rows = [r for _c_, _n, r, hidden in entries if not hidden or r.key in observed]
    hidden_rows = [
        r for _c_, _n, r, hidden in entries if hidden and r.key not in observed
    ]
    counts = summary.get("counts") if isinstance(summary.get("counts"), dict) else {}
    total = counts.get("rows")
    if not isinstance(total, int):
        total = len(summary.get("rows") or [])
    no_code = code_analysed(summary) is False
    if total == 0:
        rows.insert(
            0,
            _placeholder(
                "no-rows",
                (
                    "no code analysed: the APK has no DEX code, and its "
                    "manifest names no data type"
                    if no_code
                    else "no data types found by static analysis"
                ),
                len(PRIVACY_COLUMNS),
                _tone("warn") if no_code else None,
            ),
        )
    coverage_row = _coverage_row(summary)
    if coverage_row is not None:  # a caveat on every row: it comes first
        rows.insert(0, coverage_row)
    rows += _consent_rows(summary) + _finding_rows(summary)
    leaving = sum(1 for s in seen.values() if s.state == "sent")
    if no_code:
        parts = [
            "no code analysed, "
            + (
                f"{total} data type" + "s" * (total != 1) + " from the manifest only"
                if total
                else "none from the manifest"
            )
        ]
    elif total:
        parts = [f"{total} data type" + "s" * (total != 1)]
        likely = counts.get("likely_collected") or 0
        may = counts.get("may_be_collected") or 0
        if likely:
            parts.append(f"{likely} SDK-documented")
        if may:
            parts.append(f"{may} code can access")
    else:
        parts = ["no data types found by static analysis"]
    short = coverage_short(summary)
    if short and not no_code:
        parts.append(short)
    if leaving or f.privacy_active:
        parts.append(f"{leaving} seen leaving")
    parts.append(f"consent: {consent_text(summary)} (Insight, cached)")
    unattributed = counts.get("call_sites_unattributed") or 0
    if unattributed:
        parts.append(
            f"{unattributed} unattributed call site" + "s" * (unattributed != 1)
        )
    if words and words != NO_CODE_WORDS:  # partial
        parts.append(words)
    return SectionData(
        PRIVACY_COLUMNS,
        rows,
        " · ".join(parts),
        hidden_rows=hidden_rows,
        hidden_label="permission-only data types",
        hidden_short="permission-only types",
        compact_columns=PRIVACY_COMPACT,
        zebra=True,
    )


# -- DATA ------------------------------------------------------------------


def build_data(f: AppFacts) -> SectionData:
    cols = ("field", "value")
    fp = f.footprint
    if fp is None:
        return SectionData(
            cols,
            [_placeholder("loading", "measuring…", 2)],
            "measuring…",
            False,
            widths=_KV_WIDTHS,
        )
    raw = _to_dict(fp)

    def size(kb: int | None, reason: str | None) -> Text:
        text = _t(_size_text(kb, reason))
        if reason:
            text.append(f"  {reason}", style=_c().dim)
        return text

    data_dir = getattr(fp, "data_dir", None)
    rows = [
        _kv(
            "private",
            "private (CE)",
            size(fp.private_kb, fp.private_reason),
            evidence=[
                (
                    "",
                    _grid(
                        [("path", fp.private_dir or "?"), ("dataDir", data_dir or "?")]
                    ),
                ),
            ],
            raw=raw,
        ),
        _kv(
            "private_de",
            "private (DE)",
            size(getattr(fp, "de_kb", None), getattr(fp, "de_reason", None)),
            evidence=[("", _grid([("path", getattr(fp, "de_dir", "") or "?")]))],
            raw=raw,
        ),
        _kv(
            "external",
            "external",
            size(fp.external_kb, fp.external_reason),
            evidence=[("", _grid([("path", fp.external_dir or "?")]))],
            raw=raw,
        ),
    ]
    if fp.shared_prefs_count is None and fp.databases_count is None:
        why = fp.private_reason or fp.reason or "needs root"
        rows.append(_kv("files", "prefs / dbs", f"? ({why})", style=_c().dim, raw=raw))
    else:
        rows.append(
            _kv(
                "files",
                "prefs / dbs",
                f"{fp.shared_prefs_count if fp.shared_prefs_count is not None else '?'}"
                " shared_prefs · "
                f"{fp.databases_count if fp.databases_count is not None else '?'}"
                " databases",
                raw=raw,
            )
        )
    rows.append(
        _kv(
            "root",
            "read as",
            fp.root_method or "shell (no root)",
            style=_c().dim,
            raw=raw,
        )
    )
    rows.append(
        _kv(
            "files_lens",
            "files",
            "3 → Files lens (watch, pull, diff)",
            style=_c().dim,
            evidence=[
                (
                    "",
                    _t(
                        "The Files lens (3) watches the app's files live, pulls "
                        "them and diffs versions."
                    ),
                )
            ],
        )
    )
    summary = f"private {_size_text(fp.private_kb, fp.private_reason)} · "
    de_kb = getattr(fp, "de_kb", None)
    if de_kb is not None:  # device-encrypted storage counts too (N6-V2)
        summary += f"DE {human_kb(de_kb)} · "
    summary += f"external {_size_text(fp.external_kb, fp.external_reason)}"
    if fp.reason:
        summary += f" · {fp.reason}"
    return SectionData(cols, rows, summary, show_header=False, widths=_KV_WIDTHS)


def _size_text(kb: int | None, reason: str | None) -> str:
    """``12.7 MB``; ``—`` for a directory that does not exist; ``?`` unknown."""
    if kb is not None:
        return human_kb(kb)
    return "—" if reason == "absent" else "?"


# -- SUSPECTED DEFENCES ----------------------------------------------------

_CONF = {"high": "high", "medium": "medium", "low": "low"}


def _chord_digits() -> set[str]:
    try:
        from sandroid.tui.modals.objection_modal import BYPASS_KEYS

        return {key for key, _cat, _label in BYPASS_KEYS}
    except Exception:
        return set()


def route_text(routes: Iterable[str]) -> str:
    """``h friTap · b2 root`` (``v`` verify is not offered yet).

    A ``bN`` the bypass chord does not have is marked "n/a" instead of
    pointing at a dead key.
    """
    digits = _chord_digits()
    parts = []
    for route in routes:
        if route == "v":
            continue
        label = _ROUTE_LABELS.get(route, route)
        if route.startswith("b") and route[1:] not in digits:
            label += " (n/a)"
        parts.append(label)
    return " · ".join(parts)


def build_defences(f: AppFacts) -> SectionData:
    cols = ("conf.", "suspected defence", "evidence", "route")
    note = static_note(f)
    if note:
        style = _c().warn if f.static_state == "analysing" else _c().dim
        return SectionData(
            cols, [_placeholder("static", note, 4, style)], note, show_header=False
        )
    rows: list[Row] = []
    defences = [d for d in f.defences if getattr(d, "category", "") != "tls_stack"]
    weak = 0
    for d in defences:
        evidence = list(d.evidence or [])
        first = evidence[0] if evidence else "—"
        more = f" +{len(evidence) - 1}" if len(evidence) > 1 else ""
        title = d.title + (" (eases analysis)" if d.weakness else "")
        if d.weakness:
            weak += 1
        conf_style = {"high": _c().bad, "medium": _c().warn}.get(d.confidence, _c().dim)
        rows.append(
            Row(
                key=f"def:{d.id}",
                cells=(
                    _t(
                        _CONF.get(d.confidence, "?"),
                        _c().ok if d.weakness else conf_style,
                    ),
                    _t(_cut(title, NAME_WIDTH), _c().ok if d.weakness else ""),
                    _t(_cut(first, 44) + more, _c().dim),
                    _t(_cut(route_text(d.routes), 24)),
                ),
                title=d.title,
                subtitle=f"{d.category} · {d.status} · source {d.source or '?'}",
                evidence=[
                    ("Evidence (static)", _t("\n".join(f"• {e}" for e in evidence))),
                    (
                        "Suggested route",
                        _t((route_text(d.routes) or "—") + "\n" + (d.hint or "")),
                    ),
                    (
                        "Status",
                        _t(
                            "Suspected from static facts only; not observed at "
                            f"runtime. Confidence: {d.confidence}.",
                            _c().dim,
                        ),
                    ),
                ],
                raw=_to_dict(d),
            )
        )
    if not rows:
        rows.append(_placeholder("none", "none suspected from static facts", 4))
    n = len(defences) - weak
    summary = f"{n} suspected" + (f" · {weak} weakness(es)" if weak else "")
    insight = getattr(f.static, "insight", None) if f.static is not None else None
    if not insight:
        summary += " · manifest + native libs only (a = deeper)"
    return SectionData(cols, rows, summary)


BUILDERS: dict[str, Callable[[AppFacts], SectionData]] = {
    "identity": build_identity,
    "permissions": build_permissions,
    "exposure": build_exposure,
    "manifest": build_manifest,
    "trackers": build_trackers,
    "privacy": build_privacy,
    "data": build_data,
    "defences": build_defences,
}


def row_content(section: str, row: Row) -> InspectorContent:
    """The Inspector page of one row: Evidence and Raw tabs."""
    try:
        raw = json.dumps(row.raw, indent=2, default=str, sort_keys=True)
    except Exception:
        raw = str(row.raw)
    raw_body: Any = (
        Syntax(
            raw, "json", theme="ansi_dark", word_wrap=True, background_color="default"
        )
        if row.raw is not None
        else _t("no raw data for this row", _c().dim)
    )
    return InspectorContent(
        title=f"{SECTION_TITLES.get(section, section).split(' (')[0]} · {row.title}",
        subtitle=row.subtitle,
        tabs=(
            ("Evidence", row.evidence or [("", _t("—", _c().dim))]),
            ("Raw", [("", raw_body)]),
        ),
        footer="u refresh",
        key=f"{KEY_PREFIX}{section}:{row.key}",
    )


# ---------------------------------------------------------------------------
# widgets
# ---------------------------------------------------------------------------


def _band_title(
    title: str,
    summary: str,
    *,
    folded: bool,
    focused: bool,
    c: LensPalette,
    width: int = 0,
) -> Text:
    """A section's header band: ``TITLE  12 requested, 3 dangerous``.

    The band is the ``panel`` top border; the title paints its own
    background so the text sits on the band. Focus is the band colour, a
    folded section says "folded" (no marker glyphs). Numbers in the summary
    are emphasised, the rest muted, so the counts scan like chips.
    """
    band = c.band_focus if focused else c.band
    text = Text(style=f"on {band}")
    text.append(" ", style=f"on {band}")
    text.append(title, style=f"bold {c.title} on {band}")
    if folded:
        text.append(" folded", style=f"{c.dim} on {band}")
    if summary:
        text.append("   ", style=f"on {band}")
        start = len(text)
        text.append(summary, style=f"{c.muted} on {band}")
        for match in re.finditer(r"(?<![\w.])\d[\d.,]*(?: ?[KMG]B)?", summary):
            text.stylize(
                f"bold {c.text} on {band}", start + match.start(), start + match.end()
            )
        for match in re.finditer(" · ", summary):
            text.stylize(
                f"{c.dim} on {band}", start + match.start(), start + match.end()
            )
    text.append(" ", style=f"on {band}")
    if len(text) < width:
        # Spaces to the end: a solid band (the border's block glyphs show
        # seams in some renderers).
        text.append(" " * (width - len(text)), style=f"on {band}")
    return text


class LensSection(DataTable):
    """One foldable section: a row-cursor table under a tinted header band.

    Only the section that has (or last had) focus shows its row cursor;
    group sub-header rows (``Row.group``) are skipped by the cursor keys.
    """

    COMPONENT_CLASSES = DataTable.COMPONENT_CLASSES | {"lens--group"}

    DEFAULT_CSS = """
    LensSection {
        height: auto;
        max-height: 60vh;
        margin: 1 0 0 0;
        border: none;
        border-top: panel $lens-band;
        background: $lens-bg;
        color: $lens-text;
        scrollbar-size-vertical: 1;
    }
    LensSection:focus {
        border-top: panel $lens-band-focus;
    }
    LensSection.-folded {
        height: 1;
        max-height: 1;
        overflow-y: hidden;
    }
    LensSection > .datatable--header {
        background: $lens-bg;
        color: $lens-header;
        text-style: none;
    }
    LensSection > .datatable--odd-row {
        background: $lens-bg;
    }
    LensSection > .datatable--even-row {
        background: $lens-stripe;
    }
    LensSection > .lens--group {
        background: $lens-bg;
    }
    LensSection > .datatable--cursor {
        background: $lens-cursor;
        text-style: none;
    }
    LensSection:focus > .datatable--cursor {
        background: $lens-cursor-focus;
    }
    """

    def __init__(self, section_id: str) -> None:
        super().__init__(
            id=f"app-sec-{section_id}",
            cursor_type="row",
            zebra_stripes=False,
            show_cursor=False,  # shown while this section owns the cursor
            classes="app-section",
        )
        self.section_id = section_id
        self.folded = False
        self.data: SectionData | None = None
        self.rows_shown: list[Row] = []
        self._signature: tuple | None = None
        self._shape: tuple | None = None
        self._column_keys: list[Any] = []
        self._summary = ""
        self._filter_text = ""
        #: The section's hidden rows (``SectionData.hidden_rows``) are shown.
        self.expanded = False
        #: Narrow column set (``SectionData.compact_columns``) in use.
        self.compact = False
        self._shown_cells: list[tuple[Any, ...]] = []
        #: Per shown row: its index within its group (zebra), -1 = no stripe.
        self._stripe_index: list[int] = []
        #: Natural column widths of the shown rows and the fitted last
        #: column width (``_last_column_width``; ``None`` = not cut).
        self._natural: list[int] = []
        self._fit_last: int | None = None
        self.cell_padding = 1

    # -- cursor ownership + group rows -------------------------------------

    def on_focus(self) -> None:
        """Take the cursor: siblings hide theirs, so one row looks selected."""
        parent = self.parent
        for sibling in parent.query(LensSection) if parent is not None else ():
            if sibling is not self and sibling.show_cursor:
                sibling.show_cursor = False
                sibling._update_title()
        self.show_cursor = True
        self._skip_group_row(1)
        self._update_title()

    def on_blur(self) -> None:
        self._update_title()

    def _skip_group_row(self, step: int) -> None:
        """Move the cursor off a group sub-header row (``step`` = direction)."""
        rows = self.rows_shown
        index = self.cursor_row
        if not (0 <= index < len(rows)) or not rows[index].key.startswith(GROUP_PREFIX):
            return
        for target in (index + step, index - step):
            if 0 <= target < len(rows) and not rows[target].key.startswith(
                GROUP_PREFIX
            ):
                self.move_cursor(row=target, animate=False)
                return

    def action_cursor_down(self) -> None:
        super().action_cursor_down()
        self._skip_group_row(1)

    def action_cursor_up(self) -> None:
        super().action_cursor_up()
        self._skip_group_row(-1)

    def _get_row_style(self, row_index: int, base_style: Any) -> Any:
        """Zebra stripes restart in every group; group rows are never striped."""
        stripes = self._stripe_index
        if row_index < 0 or row_index >= len(stripes):
            return super()._get_row_style(row_index, base_style)
        index = stripes[row_index]
        if index < 0:
            return self.get_component_styles("lens--group").rich_style
        if not self.zebra_stripes:
            return base_style
        name = "datatable--even-row" if index % 2 else "datatable--odd-row"
        return self.get_component_styles(name).rich_style

    async def _on_click(self, event: Any) -> None:
        """A click on the header band (the top border row) folds / unfolds
        the section; clicks on rows keep DataTable's behaviour.
        """
        if event.y == 0:
            event.stop()
            event.prevent_default()
            self.focus()
            owner = self.parent
            if isinstance(owner, AppLensSections):
                owner.fold_section(self)
            else:
                self.set_folded(not self.folded)
            return
        await super()._on_click(event)

    def toggle_expanded(self) -> None:
        """Show / hide the section's hidden rows (the "+N" row).

        The cursor goes to the first revealed row, or back to the "+N" row.
        """
        data = self.data
        self.expanded = not self.expanded
        if data is None:
            return
        self.show(data, self._filter_text)
        target = (
            data.hidden_rows[0].key if self.expanded and data.hidden_rows else MORE_KEY
        )
        for index, row in enumerate(self.rows_shown):
            if row.key == target:
                self.move_cursor(row=index, animate=False)
                break

    def get_content_height(self, container: Any, viewport: Any, width: int) -> int:
        """The row height, already cut to the ``max-height`` (60vh).

        Textual drops a non-cell ``max-height`` when an auto-height parent
        measures its children (container height 0), so ``AppLensSections``
        counted a capped section at its full row count and the lens scrolled
        on into empty rows after the last section (seen once others folded).
        """
        height = super().get_content_height(container, viewport, width)
        max_height = self.styles.max_height
        if max_height is None or max_height.is_cells:
            return height  # cells (folded: 1) are applied by Textual anyway
        cap = max_height.resolve(container, viewport) - self.styles.gutter.height
        if self.show_horizontal_scrollbar:
            cap -= self.styles.scrollbar_size_horizontal
        return max(0, min(height, int(cap)))

    def set_folded(self, folded: bool) -> None:
        self.folded = folded
        self.set_class(folded, "-folded")
        self._update_title()

    def _update_title(self) -> None:
        title = SECTION_TITLES.get(self.section_id, self.section_id)
        self.border_title = _band_title(
            title,
            self._summary,
            folded=self.folded,
            focused=self.has_focus,
            c=_c(),
            width=self.outer_size.width - 2,  # Textual keeps 2 cells free
        )

    def _visible_rows(self, data: SectionData, filter_text: str) -> list[Row]:
        """Rows to show: matching ones while filtering (hidden rows too),
        else the rows plus a "+N" (or "hide") row for the hidden ones.
        """
        needle = filter_text.lower()
        hidden = data.hidden_rows
        if needle:
            rows = [
                r
                for r in [*data.rows, *hidden]
                if r.inspectable and needle in r.text.lower()
            ] or [
                _placeholder(
                    "nomatch", f"no rows match “{filter_text}”", len(data.columns)
                )
            ]
            total = sum(1 for r in [*data.rows, *hidden] if r.inspectable)
            shown = sum(1 for r in rows if r.inspectable)
            self._summary = f"{shown} of {total} · {data.summary}"
            return rows
        self._summary = data.summary
        rows = list(data.rows)
        if hidden:
            toggle = self._toggle_row(data)
            rows += [*hidden, toggle] if self.expanded else [toggle]
        return _with_group_rows(rows)

    def _toggle_row(self, data: SectionData) -> Row:
        """The "+N" / "hide" row. Its label stays as short as a name (the
        first column is sized by it); the key hint sits in the last column.
        """
        hidden = len(data.hidden_rows)
        width = len(self._columns_for(data))
        key = LESS_KEY if self.expanded else MORE_KEY
        if self.compact:
            text = (
                f"hide {hidden} (Enter)"
                if self.expanded
                else (f"+{hidden} {data.hidden_short} (Enter)")
            )
            return _placeholder(key[1:], text, width)
        if self.expanded:
            text, hint = f"hide the {hidden} {data.hidden_short}", "Enter hides them"
        else:
            text = f"+{hidden} {data.hidden_label}"
            hint = "Enter shows them, / filters"
        row = _placeholder(key[1:], text, width)
        if width > 1:
            row.cells = (*row.cells[:-1], _t(hint, _c().dim))
        return row

    def _columns_for(self, data: SectionData) -> tuple[str, ...]:
        if self.compact and data.compact_columns:
            return data.compact_columns
        return data.columns

    def _cells_for(self, row: Row, columns: tuple[str, ...]) -> tuple[Any, ...]:
        """The row's cells for ``columns`` (compact cells when in use)."""
        data = self.data
        if (
            row.compact is not None
            and data is not None
            and columns is data.compact_columns
        ):
            return row.compact
        cells = tuple(row.cells[: len(columns)])
        return cells + tuple(_t("") for _ in range(len(columns) - len(cells)))

    def show(self, data: SectionData, filter_text: str = "") -> None:
        """Render ``data`` (rows matching ``filter_text``); keeps the cursor."""
        self.data = data
        self._filter_text = filter_text
        # The theme decides whether a cell keeps its own color under the
        # row cursor ("renderable") or takes the cursor text color ("css").
        priority = "renderable" if _c().cursor_keeps_colors else "css"
        if priority != self.cursor_foreground_priority:
            self.cursor_foreground_priority = priority
            self._clear_caches()
            self.refresh()
        rows = self._visible_rows(data, filter_text)
        self._update_title()
        columns = self._columns_for(data)
        cells = [self._cells_for(r, columns) for r in rows]
        self.zebra_stripes = data.zebra and not self.compact
        self._stripe_index = _stripe_indexes(rows)
        widths = list(data.widths if columns is data.columns and data.widths else ())
        widths += [None] * (len(columns) - len(widths))
        self._natural = _natural_widths(columns, cells, widths)
        last = self._fit_last = self._last_column_width(self.size.width)
        if last is not None:
            widths[-1] = last
            cells = [(*c[:-1], _crop(c[-1], last)) for c in cells]
        signature = (
            columns,
            tuple(widths),
            data.show_header,
            tuple((r.key, _plain(c)) for r, c in zip(rows, cells, strict=True)),
        )
        if signature == self._signature:
            # Same text; refresh the renderables (styles) only via rows_shown.
            self.rows_shown = rows
            return
        shape = (columns, tuple(widths), data.show_header, tuple(r.key for r in rows))
        old_cells = self._shown_cells
        self._signature = signature
        if shape == self._shape and len(old_cells) == len(rows):
            # Same columns and rows (e.g. "5m ago" -> "5m ago" + 10 s): update
            # the changed cells in place; cursor and scroll stay put.
            self._update_cells(rows, old_cells, cells)
            self.rows_shown, self._shown_cells = rows, cells
            return
        self._shape = shape
        cursor_key = self.cursor_key()
        scroll_x, scroll_y = self.scroll_x, self.scroll_y
        self.show_header = data.show_header
        self.clear(columns=True)
        self._column_keys = [
            self.add_column(label, width=width)
            for label, width in zip(columns, widths, strict=True)
        ]
        for row, row_cells in zip(rows, cells, strict=True):
            self.add_row(*row_cells, key=row.key)
        self.rows_shown, self._shown_cells = rows, cells
        if cursor_key is not None:
            for index, row in enumerate(rows):
                if row.key == cursor_key:
                    self.move_cursor(row=index, animate=False, scroll=False)
                    break
        if scroll_x or scroll_y:
            # clear() scrolled home; put the view back once the new virtual
            # size is known (rows added or removed: clamped to the new end).
            self.call_after_refresh(self._restore_scroll, scroll_x, scroll_y)

    def _last_column_width(self, avail: int) -> int | None:
        """A width for the last column that keeps the table inside ``avail``
        cells (no horizontal scrollbar), or ``None`` when it fits anyway.

        The last column holds the least important detail (filters, note,
        vendor...); it is cut with "…" instead (the Inspector has it all).
        Not in the compact layout (next to the Inspector), which keeps its
        horizontal scroll.
        """
        natural = self._natural
        if avail <= 0 or len(natural) < 2 or self.compact:
            return None
        pad = 2 * self.cell_padding
        if sum(natural) + pad * len(natural) <= avail:
            return None
        last = avail - sum(natural[:-1]) - pad * len(natural)
        return last if last >= 8 else None

    def on_resize(self, event: Any) -> None:
        self._update_title()  # the band is padded to the width
        width = getattr(getattr(event, "size", None), "width", self.size.width)
        if self.data is not None and self._last_column_width(width) != (self._fit_last):
            self.show(self.data, self._filter_text)  # refit the last column

    def forget_render(self) -> None:
        """Make the next :meth:`show` rebuild every cell.

        ``show`` skips or patches rows whose plain text is unchanged; after a
        theme change only the styles differ, so the cache must go.
        """
        self._signature = None
        self._shape = None

    def set_compact(self, compact: bool) -> None:
        """Use the section's narrow column set (if it has one)."""
        if compact == self.compact:
            return
        self.compact = compact
        data = self.data
        if data is not None and (data.compact_columns or data.hidden_rows):
            self.show(data, self._filter_text)

    def _restore_scroll(self, x: float, y: float) -> None:
        self.scroll_to(x=x, y=y, animate=False)

    def _update_cells(
        self,
        rows: list[Row],
        old_cells: list[tuple[Any, ...]],
        new_cells: list[tuple[Any, ...]],
    ) -> None:
        for row, old, new in zip(rows, old_cells, new_cells, strict=True):
            if old == new:
                continue
            for column, (before, after) in enumerate(zip(old, new, strict=True)):
                if before == after or column >= len(self._column_keys):
                    continue
                try:
                    self.update_cell(
                        row.key, self._column_keys[column], after, update_width=True
                    )
                except Exception:
                    logger.debug("update_cell failed", exc_info=True)

    def cursor_key(self) -> str | None:
        rows = self.rows_shown
        if not rows:
            return None
        index = self.cursor_row
        if 0 <= index < len(rows):
            return rows[index].key
        return None

    def cursor_item(self) -> Row | None:
        key = self.cursor_key()
        return next((r for r in self.rows_shown if r.key == key), None)

    def row_by_key(self, key: str) -> Row | None:
        data = self.data
        if data is None:
            return None
        return next((r for r in [*data.rows, *data.hidden_rows] if r.key == key), None)


def _natural_widths(
    columns: tuple[str, ...], cells: list[tuple[Any, ...]], widths: list[int | None]
) -> list[int]:
    """Each column's content width: its fixed width, else its widest cell."""
    return [
        (
            fixed
            if fixed is not None
            else max(
                [len(label), *(_cell_len(c[index]) for c in cells if len(c) > index)]
            )
        )
        for index, (label, fixed) in enumerate(zip(columns, widths, strict=True))
    ]


def _cell_len(cell: Any) -> int:
    return cell.cell_len if isinstance(cell, Text) else len(str(cell))


def _crop(cell: Any, width: int) -> Any:
    """``cell`` cut to ``width`` cells with "…" (a copy; styles kept)."""
    if _cell_len(cell) <= width:
        return cell
    text = cell.copy() if isinstance(cell, Text) else Text(str(cell))
    text.truncate(width, overflow="ellipsis")
    return text


def _with_group_rows(rows: list[Row]) -> list[Row]:
    """``rows`` with a sub-header row before each group (``Row.group``)."""
    counts: dict[str, int] = {}
    for row in rows:
        if row.group and row.inspectable:
            counts[row.group] = counts.get(row.group, 0) + 1
    if not counts:
        return rows
    c = _c()
    out: list[Row] = []
    current: str | None = None
    for row in rows:
        if row.group and row.group != current:
            label = Text(row.group.upper(), style=f"bold {c.muted}")
            if row.group == "dangerous":
                label.stylize(f"bold {c.warn}")
            label.append(f"  {counts.get(row.group, 0)}", style=c.dim)
            width = len(row.cells)
            out.append(
                Row(
                    key=f"{GROUP_PREFIX}{row.group}",
                    cells=(label, *(_t("") for _ in range(width - 1))),
                    compact=(label, *(_t("") for _ in range(2))),
                    inspectable=False,
                )
            )
        current = row.group or current
        out.append(row)
    return out


def _stripe_indexes(rows: list[Row]) -> list[int]:
    """Each row's index within its group (zebra parity); -1 for group rows."""
    out: list[int] = []
    index = 0
    for row in rows:
        if row.key.startswith(GROUP_PREFIX):
            out.append(-1)
            index = 0
        else:
            out.append(index)
            index += 1
    return out


def _not_installed(facts: Any) -> bool:
    """The last AppOps read said the package is not installed."""
    from sandroid.services.app_info_service import NOT_INSTALLED_REASON

    appops = getattr(facts, "appops", None)
    return (
        appops is not None
        and getattr(appops, "ok", True) is False
        and getattr(appops, "reason", None) == NOT_INSTALLED_REASON
    )


class AppLensSections(Vertical):
    """The App lens's eight sections and the off-thread data behind them."""

    class RefreshDone(Message):
        """An announced (``u``) refresh ended.

        ``problems``: the facts that could not be read (``"AppOps: <why>"``),
        empty when all were; ``None`` when the refresh was abandoned (another
        app or device was selected meanwhile).
        """

        def __init__(self, problems: list[str] | None) -> None:
            super().__init__()
            self.problems = problems

    DEFAULT_CSS = """
    AppLensSections {
        height: auto;
        padding: 0 0 1 0;
    }
    AppLensSections.-hidden {
        display: none;
    }
    """

    def __init__(self, **kwargs: Any) -> None:
        kwargs["classes"] = (kwargs.get("classes", "") + " -hidden").strip()
        super().__init__(**kwargs)
        self._ui = UiDispatcher()
        self.facts: AppFacts | None = None
        self._gen = 0
        self._serial: str | None = None
        self._rid = 0
        self._applied: dict[str, int] = {}
        self._runtime_rid: int | None = None
        self._pending: set[str] = set()
        self._explicit: set[str] = set()
        #: The announced (``u``) refresh: its request id once it runs, and
        #: whether it waits for the fetch in flight (see :attr:`refreshing`).
        self._announce_rid: int | None = None
        self._announce_waiting = False
        self._last_runtime = 0.0
        self._trail_timer: Any = None
        self._stale = False
        self._filter = ""
        self._last_section: str | None = None
        self._poll_timer: Any = None
        self._folded: set[str] = set()
        self._footprint_inflight: tuple[tuple[str | None, int], int] | None = None
        self._compact = False
        # Lifecycle: no device work after unmount / quit (see shutdown()).
        self._lens_closed = False  # not _closed: MessagePump uses that
        self._workers: set[Any] = set()
        self._inflight_lock = threading.Lock()
        self._inflight_workers = 0
        # PRIVACY (static): the privacy scan / identity listeners (worker
        # threads) post one coalesced refresh of the runtime snapshot.
        self._privacy_listening: list[tuple[Any, Any]] = []
        self._privacy_post = threading.Event()
        self._privacy_inflight = False
        self._privacy_again = False
        self._privacy_stale = False

    # -- compose ---------------------------------------------------------

    def compose(self) -> ComposeResult:
        for section_id, _title in SECTIONS:
            yield LensSection(section_id)

    def on_mount(self) -> None:
        if not self._ui.bound:
            self._ui = UiDispatcher.capture()
        try:
            from sandroid.tui.controllers.quit_controller import (
                register_shutdown_hook,
            )

            register_shutdown_hook("App lens device work", self.shutdown)
        except Exception:
            logger.debug("App lens: no quit hook", exc_info=True)
        try:
            self._poll_timer = self.set_interval(RUNTIME_MIN_INTERVAL, self._poll_tick)
        except Exception:
            self._poll_timer = None
        try:
            self.app.theme_changed_signal.subscribe(self, self._repaint_for_theme)
        except Exception:
            logger.debug("App lens: no theme signal", exc_info=True)
        self._attach_privacy_listeners()

    def _repaint_for_theme(self, _theme: Any = None) -> None:
        """Re-render the rows: their Rich colors come from the theme's tokens."""
        for section in self.sections():
            section.forget_render()
        self._render_sections()

    def on_unmount(self) -> None:
        self.shutdown()
        self._detach_privacy_listeners()
        try:
            from sandroid.tui.controllers.quit_controller import (
                unregister_shutdown_hook,
            )

            unregister_shutdown_hook(self.shutdown)
        except Exception:
            pass
        for worker in self._workers:
            try:
                worker.cancel()  # a thread worker cannot be interrupted
            except Exception:
                pass
        self._workers = set()
        for timer in (self._poll_timer, self._trail_timer):
            if timer is not None:
                try:
                    timer.stop()
                except Exception:
                    pass
        self._poll_timer = self._trail_timer = None

    # -- accessors ---------------------------------------------------------

    def sections(self) -> list[LensSection]:
        return list(self.query(LensSection))

    def section(self, section_id: str) -> LensSection | None:
        try:
            return self.query_one(f"#app-sec-{section_id}", LensSection)
        except Exception:
            return None

    @property
    def package(self) -> str | None:
        return self.facts.package if self.facts is not None else None

    def _token(self) -> tuple[str | None, int]:
        return (self.package, self._gen)

    def current_section(self) -> LensSection | None:
        """The focused section, else the last one that had focus."""
        try:
            focused = self.screen.focused
        except Exception:
            focused = None
        if isinstance(focused, LensSection) and focused.parent is self:
            return focused
        if self._last_section:
            return self.section(self._last_section)
        return None

    def on_resize(self, event: Any) -> None:
        """Narrow lens (e.g. next to the Inspector): compact column sets."""
        compact = event.size.width < COMPACT_WIDTH
        if compact != self._compact:
            self._compact = compact
            for section in self.sections():
                section.set_compact(compact)

    def on_descendant_focus(self, event: Any) -> None:
        widget = getattr(event, "widget", None)
        if isinstance(widget, LensSection):
            self._last_section = widget.section_id

    # -- tracking ----------------------------------------------------------

    def track(self, package: str | None, pid: int | None = None) -> None:
        """Show ``package`` (UI thread). A new app or device reloads all."""
        serial = active_serial() if package else None
        if package == self.package and serial == self._serial:
            if self.facts is not None and pid != self.facts.pid:
                self.facts.pid = pid
                self.note_state_changed()  # restarted / died: grants may change
                self._render_sections(("identity",))
            return
        self._gen += 1
        self._serial = serial
        self._applied = {}
        self._pending = set()
        self._explicit = set()
        self._runtime_rid = None
        if self.refreshing:  # the announced refresh was for the old app
            self._announce_rid = None
            self._announce_waiting = False
            self.post_message(self.RefreshDone(None))
        self._footprint_inflight = None
        self._stale = False
        if not package:
            self.facts = None
            self.set_class(True, "-hidden")
            return
        self.facts = AppFacts(package=package, pid=pid)
        self.set_class(False, "-hidden")
        self._render_sections()
        self._start_full_load()

    def _next_rid(self) -> int:
        self._rid += 1
        return self._rid

    @property
    def _runtime_inflight(self) -> bool:
        """A runtime fetch (full load or refresh) of this generation runs."""
        return self._runtime_rid is not None

    def _start_full_load(self) -> None:
        token = self._token()
        package, serial = token[0], self._serial
        if package is None:
            return
        rid = self._next_rid()
        self._runtime_rid = rid
        self._last_runtime = time.monotonic()

        def work() -> None:
            post = self._ui.post
            svc = self._service(serial)
            details = svc.details(package)
            post(self._apply, token, rid, {"details": details})
            # The footprint (own worker, can take a minute) reuses the
            # dataDir dumpsys just printed: one adb call less.
            post(self._start_footprint_for, token, _data_dir_of(details))
            static = svc.static_overview(package, allow_pull=False)
            cached = getattr(static, "overview", None) is not None
            # Only a plain cache miss is worth a pull (not a failed hash).
            pull = not cached and getattr(static, "reason", None) == "not cached yet"
            state = "ready" if cached else ("analysing" if pull else "missing")
            post(
                self._apply,
                token,
                rid,
                {
                    "static": static,
                    "defences": svc.defences(static) if cached else [],
                    "static_state": state,
                },
            )
            post(self._apply, token, rid, _privacy_updates(package))
            overview = getattr(static, "overview", None)
            post(
                self._apply,
                token,
                rid,
                {"permissions": svc.permissions(package, overview)},
            )
            post(self._apply, token, rid, {"appops": svc.appops(package)})
            post(self._apply, token, rid, {"services": svc.services(package)})
            post(self._runtime_done, token, rid)
            if not pull:
                return
            pulled = svc.static_overview(package, allow_pull=True)
            ok = getattr(pulled, "overview", None) is not None
            post(
                self._apply,
                token,
                rid,
                {
                    "static": pulled,
                    "defences": svc.defences(pulled) if ok else [],
                    "static_state": "ready" if ok else "missing",
                },
            )

        self._run(
            work, "app-lens-load", functools.partial(self._runtime_done, token, rid)
        )

    def _start_footprint_for(
        self, token: tuple[str | None, int], data_dir: str | None
    ) -> None:
        if token == self._token():
            self._start_footprint(data_dir)

    def _start_footprint(self, data_dir: str | None = None) -> None:
        """``du`` of the data dirs: own worker (it can take a minute)."""
        token = self._token()
        package, serial = token[0], self._serial
        if package is None:
            return
        if self._footprint_inflight is not None and (
            self._footprint_inflight[0] == token
        ):
            return
        if data_dir is None and self.facts is not None:
            data_dir = _data_dir_of(self.facts.details)
        rid = self._next_rid()
        self._footprint_inflight = (token, rid)

        def work() -> None:
            footprint = self._service(serial).footprint(package, data_dir=data_dir)
            self._ui.post(self._apply, token, rid, {"footprint": footprint})
            self._ui.post(self._footprint_done, token, rid)

        self._run(
            work,
            "app-lens-footprint",
            functools.partial(self._footprint_done, token, rid),
        )

    def _footprint_done(self, token: tuple[str | None, int], rid: int) -> None:
        if self._footprint_inflight == (token, rid):
            self._footprint_inflight = None

    def _run(
        self, work: Callable[[], None], name: str, on_fail: Callable[[], None]
    ) -> None:
        """Run ``work`` in a thread worker; ``on_fail`` (UI thread) if it raises.

        ``on_fail`` carries the worker's own token / request id, so a failed
        worker only clears its own in-flight flag, never a newer one's.
        """
        if self._lens_closed:
            on_fail()  # unmounted / quitting: no new device work
            return
        if not self._ui.bound:
            self._ui = UiDispatcher.capture()  # UI thread: bind before posting

        def guarded() -> None:
            try:
                work()
            except LensClosedError:
                logger.debug("%s abandoned: the App lens closed", name)
                self._ui.post(on_fail)  # clear its in-flight flag all the same
            except Exception:
                logger.debug("%s worker failed", name, exc_info=True)
                self._ui.post(on_fail)
            finally:
                with self._inflight_lock:
                    self._inflight_workers -= 1

        with self._inflight_lock:
            self._inflight_workers += 1
        try:
            worker = self.run_worker(guarded, name=name, thread=True, exclusive=False)
        except Exception:
            with self._inflight_lock:
                self._inflight_workers -= 1
            logger.debug("could not start %s", name, exc_info=True)
            on_fail()
            return
        self._workers = {w for w in self._workers if not w.is_finished}
        self._workers.add(worker)

    def _service(self, serial: str | None) -> _GuardedService:
        """The data facade, refusing new calls once the lens closed."""
        return _GuardedService(make_service(serial), lambda: self._lens_closed)

    def shutdown(self) -> None:
        """Stop App-lens device work (quit hook + unmount; any thread).

        No new device call starts after this; adb commands of this lens
        still running (a minute-long ``du``, an APK pull) are killed, so
        the quit's untracked-work check finds none of them.
        """
        self._lens_closed = True
        self._detach_privacy_listeners()
        with self._inflight_lock:
            busy = self._inflight_workers > 0
        if busy:
            killed = kill_app_lens_adb(self.package)
            if killed:
                logger.debug("App lens: stopped %d adb command(s)", killed)

    # -- runtime refresh ---------------------------------------------------

    def refresh_runtime(
        self,
        kinds: Iterable[str] = RUNTIME_KINDS,
        *,
        throttle: bool = False,
        static: bool = False,
        explicit: bool = False,
        announce: bool = False,
    ) -> bool:
        """Re-fetch runtime facts off-thread. Returns False if nothing ran now.

        ``throttle``: at most one fetch per :data:`RUNTIME_MIN_INTERVAL`
        seconds; a request inside that window runs once at its end.
        ``static``: also re-read the static cache (Insight may have run).
        ``explicit``: the user asked (``u``) -- never throttled; while a
        fetch is in flight it runs right after that one, not 10 s later.
        ``announce``: the user pressed ``u`` (implies ``explicit``):
        :attr:`refreshing` is True until it ended, then a :class:`RefreshDone`
        says how it went.
        """
        if self.facts is None:
            return False
        if announce:
            explicit = True
            throttle = False
        wanted = set(kinds) | ({"static_cache"} if static else set())
        now = time.monotonic()
        if throttle:
            wait = self._last_runtime + RUNTIME_MIN_INTERVAL - now
            if wait > 0:
                self._pending |= wanted
                if self._trail_timer is None:
                    try:
                        self._trail_timer = self.set_timer(wait, self._fire_trailing)
                    except Exception:
                        self._trail_timer = None
                return False
        if self._runtime_inflight:
            if explicit:
                self._explicit |= wanted
                if announce:
                    self._announce_waiting = True
            else:
                self._pending |= wanted
            return False
        rid = self._start_runtime(wanted)
        if announce and rid is not None:
            if self._runtime_rid == rid:
                self._announce_rid = rid
            else:
                # It ended before we could watch it (the worker did not
                # start): say so instead of "refreshing" forever.
                self._announce_end(failed=True)
        return True

    @property
    def refreshing(self) -> bool:
        """An announced (``u``) refresh runs or waits for the running fetch."""
        return self._announce_rid is not None or self._announce_waiting

    def _announce_end(self, failed: bool) -> None:
        """The announced refresh ended: post what could not be read."""
        problems = ["the refresh failed (see the log)"] if failed else []
        facts = self.facts
        for kind, label in (
            ("details", "package details"),
            ("permissions", "grants"),
            ("appops", "AppOps"),
            ("services", "services"),
        ):
            value = getattr(facts, kind, None) if facts is not None else None
            if value is not None and getattr(value, "ok", True) is False:
                why = getattr(value, "reason", None) or "unavailable"
                problems.append(f"{label}: {why}")
        self.post_message(self.RefreshDone(problems))

    def _fire_trailing(self) -> None:
        self._trail_timer = None
        kinds, self._pending = self._pending, set()
        if not kinds or self.facts is None:
            return
        if not is_shown(self):
            self._stale = True
            return
        if self._runtime_inflight:
            self._pending |= kinds
            return
        self._start_runtime(kinds)

    def _start_runtime(self, kinds: set[str]) -> int | None:
        """Start a runtime fetch; returns its request id (None: no app)."""
        token = self._token()
        package, serial = token[0], self._serial
        if package is None:
            return None
        if "footprint" in kinds:
            kinds = kinds - {"footprint"}
            self._start_footprint()
        rid = self._next_rid()
        self._runtime_rid = rid
        self._last_runtime = time.monotonic()
        overview = _overview(self.facts) if self.facts else {}

        def work() -> None:
            post = self._ui.post
            svc = self._service(serial)
            if "static_cache" in kinds:
                static = svc.static_overview(package, allow_pull=False)
                if getattr(static, "overview", None) is not None:
                    post(
                        self._apply,
                        token,
                        rid,
                        {
                            "static": static,
                            "defences": svc.defences(static),
                            "static_state": "ready",
                        },
                    )
            fetch = {
                "details": lambda: svc.details(package),
                "permissions": lambda: svc.permissions(package, overview or None),
                "appops": lambda: svc.appops(package),
                "services": lambda: svc.services(package),
            }
            for kind in RUNTIME_KINDS:
                if kind in kinds and kind in fetch:
                    post(self._apply, token, rid, {kind: fetch[kind]()})
            post(self._runtime_done, token, rid)

        self._run(
            work,
            "app-lens-refresh",
            functools.partial(self._runtime_done, token, rid, failed=True),
        )
        return rid

    def _runtime_done(
        self, token: tuple[str | None, int], rid: int, failed: bool = False
    ) -> None:
        """A runtime fetch ended (or failed): clear only its own flag."""
        if token != self._token() or self._runtime_rid != rid:
            return
        self._runtime_rid = None
        if rid == self._announce_rid:
            self._announce_rid = None
            self._announce_end(failed)
        if self._explicit:
            kinds, self._explicit = self._explicit | self._pending, set()
            self._pending = set()
            waiting, self._announce_waiting = self._announce_waiting, False
            self.refresh_runtime(kinds, throttle=False)
            if waiting:
                if self._runtime_rid is not None:
                    self._announce_rid = self._runtime_rid
                else:
                    self.post_message(self.RefreshDone(None))
        elif self._pending:
            kinds, self._pending = self._pending, set()
            self.refresh_runtime(kinds, throttle=True)

    def static_analysis_finished(self) -> None:
        """Static analysis (``a``) recorded Insight results: re-read the cache."""
        if self.facts is None:
            return
        if not is_shown(self):
            self._stale = True  # on_lens_activated re-reads (no insight yet)
            return
        self.refresh_runtime((), static=True, explicit=True)

    def note_state_changed(self) -> None:
        """STATE_CHANGED (or a new PID): refresh grants/AppOps/services."""
        if self.facts is None:
            return
        if not is_shown(self):
            self._stale = True
            return
        self.refresh_runtime(EVENT_KINDS, throttle=True)

    def on_lens_activated(self) -> None:
        """The App lens became visible: catch up if stale."""
        if self.facts is None:
            return
        if self._privacy_stale:
            self._privacy_stale = False
            self._start_privacy()
        age = time.monotonic() - self._last_runtime
        # Static analysis may have finished elsewhere: no Insight yet means
        # the TRACKERS section still says "press a" -- re-read the cache.
        static = self._insight_missing()
        if self._stale or age >= RUNTIME_MIN_INTERVAL:
            self._stale = False
            self.refresh_runtime(EVENT_KINDS, static=static, explicit=static)
        elif static:
            self.refresh_runtime((), static=True, explicit=True)

    def _insight_missing(self) -> bool:
        facts = self.facts
        if facts is None or facts.static_state in ("checking", "analysing"):
            return False
        return not getattr(facts.static, "insight", None)

    def _poll_tick(self) -> None:
        """AppOps poll: only while visible, at most every 10 s."""
        facts = self.facts
        if facts is None or self._runtime_inflight or not is_shown(self):
            return
        if time.monotonic() - max(facts.appops_at, self._last_runtime) < (
            RUNTIME_MIN_INTERVAL - 0.5
        ):
            return
        kinds = {"appops"}
        if _not_installed(facts):
            # Uninstalled (a snapshot load, adb uninstall): re-read the rest
            # too, so the rows say so and a reinstall shows its new facts.
            kinds |= {*EVENT_KINDS, "details"}
        self._start_runtime(kinds)

    # -- PRIVACY (static): runtime side ------------------------------------

    def _attach_privacy_listeners(self) -> None:
        """Hits, identity apply/verify (status) and profile or mode switches
        (markers) refresh the PRIVACY section: a switch alters "profile off"
        / "no profile value" without any hit.
        """
        registered: list[tuple[Any, Any]] = []

        def add(service: Any, name: str, cb: Any) -> None:
            # Each listener on its own: one missing method never leaves an
            # added one behind (it would outlive the lens).
            try:
                getattr(service, f"add_{name}")(cb)
            except Exception:
                logger.debug("App lens: no %s", name, exc_info=True)
                return
            registered.append((getattr(service, f"remove_{name}", None), cb))

        try:
            from sandroid.services.privacy_scan import get_privacy_scan_service

            add(get_privacy_scan_service(), "listener", self._on_privacy_hit)
        except Exception:
            logger.debug("App lens: no privacy scan service", exc_info=True)
        try:
            from sandroid.services.identity import get_identity_service

            ident = get_identity_service()
            add(ident, "status_listener", self._on_identity_status)
            add(ident, "markers_listener", self._on_identity_markers)
        except Exception:
            logger.debug("App lens: no identity service", exc_info=True)
        self._privacy_listening = registered

    def _detach_privacy_listeners(self) -> None:
        registered, self._privacy_listening = self._privacy_listening, []
        for remove, cb in registered:
            try:
                if remove is not None:
                    remove(cb)
            except Exception:
                pass

    def _on_privacy_hit(self, _record: Any) -> None:
        self._post_privacy()  # worker thread

    def _on_identity_status(self, _statuses: Any) -> None:
        self._post_privacy()  # worker thread

    def _on_identity_markers(self, _fp: Any, _markers: Any) -> None:
        self._post_privacy()  # any thread: a profile or mode switch

    def _post_privacy(self) -> None:
        """One UI-thread refresh for a burst of hits (any thread)."""
        if self._privacy_post.is_set() or self._lens_closed:
            return
        self._privacy_post.set()
        if not self._ui.post(self._privacy_changed):
            self._privacy_post.clear()

    def _privacy_changed(self) -> None:
        self._privacy_post.clear()
        if self.facts is None:
            return
        if not is_shown(self):
            self._privacy_stale = True  # on_lens_activated catches up
            return
        self._start_privacy()

    def _start_privacy(self) -> None:
        """Re-read the runtime snapshot off-thread (one at a time)."""
        if self.facts is None:
            return
        if self._privacy_inflight:
            self._privacy_again = True
            return
        token = self._token()
        package = token[0]
        rid = self._next_rid()
        self._privacy_inflight = True

        def work() -> None:
            self._ui.post(self._apply, token, rid, _privacy_updates(package))
            self._ui.post(self._privacy_done)

        self._run(work, "app-lens-privacy", self._privacy_done)

    def _privacy_done(self) -> None:
        self._privacy_inflight = False
        if self._privacy_again:
            self._privacy_again = False
            self._start_privacy()

    # -- applying results (UI thread) --------------------------------------

    def _apply(
        self, token: tuple[str | None, int], rid: int, updates: dict[str, Any]
    ) -> None:
        if token != self._token() or self.facts is None:
            return  # a result for a previous app / device
        facts = self.facts
        had_overview = bool(_overview(facts))
        changed: set[str] = set()
        for kind, value in updates.items():
            if rid < self._applied.get(kind, -1):
                continue  # an older request; a newer one already landed
            self._applied[kind] = rid
            setattr(facts, kind, value)
            changed.add(kind)
            if kind == "appops":
                facts.appops_at = time.monotonic()
        if changed:
            self._render_sections(_affected(changed))
        if "static" in changed and not had_overview and _overview(facts):
            # The APK was just decoded: re-read grants with the manifest's
            # protection levels (dumpsys lacks them for app-defined ones).
            self.refresh_runtime(("permissions",))

    # -- rendering ---------------------------------------------------------

    def set_filter(self, text: str) -> None:
        self._filter = (text or "").strip()
        self._render_sections()

    @property
    def filter_text(self) -> str:
        return self._filter

    def _render_sections(self, section_ids: Iterable[str] | None = None) -> None:
        facts = self.facts
        if facts is None:
            return
        wanted = set(section_ids) if section_ids is not None else set(BUILDERS)
        for section_id, builder in BUILDERS.items():
            if section_id not in wanted:
                continue
            widget = self.section(section_id)
            if widget is None:
                continue
            try:
                data = builder(facts)
            except Exception as exc:
                logger.debug("App lens section %s failed", section_id, exc_info=True)
                data = SectionData(
                    ("",),
                    [_placeholder("error", f"could not render: {exc}", 1, _c().bad)],
                    "error",
                )
            widget.show(data, self._filter)
            if section_id in self._folded and not widget.folded:
                widget.set_folded(True)
        self._refresh_open_inspector()

    def _refresh_open_inspector(self) -> None:
        """Keep an open Inspector page of one of our rows current."""
        try:
            screen = self.screen
            content = screen.inspector_content
            if not screen.inspector_is_open or content is None:
                return
        except Exception:
            return
        key = content.key
        if content.lens != LENS_ID or not isinstance(key, str):
            return
        if not key.startswith(KEY_PREFIX):
            return
        section_id, _, row_key = key[len(KEY_PREFIX) :].partition(":")
        widget = self.section(section_id)
        row = widget.row_by_key(row_key) if widget is not None else None
        if row is None or not row.inspectable:
            return
        new = row_content(section_id, row)
        try:
            screen.update_inspector(new)
        except Exception:
            pass

    # -- keys (called by the panel) ----------------------------------------

    def toggle_fold(self) -> LensSection | None:
        widget = self.current_section()
        if widget is None:
            sections = self.sections()
            widget = sections[0] if sections else None
        if widget is None:
            return None
        self.fold_section(widget)
        return widget

    def fold_section(self, widget: LensSection) -> None:
        """Fold / unfold ``widget`` (``z`` and a click on its header band).

        Always folds, also on the "+N other ops" row: that row opens with
        Enter, so ``z`` closes a section from any row.
        """
        widget.set_folded(not widget.folded)
        if widget.folded:
            self._folded.add(widget.section_id)
        else:
            self._folded.discard(widget.section_id)

    def inspect_selected(self) -> InspectorContent | None:
        widget = self.current_section()
        if widget is None:
            return None
        row = widget.cursor_item()
        if row is not None and row.key in (MORE_KEY, LESS_KEY):
            widget.toggle_expanded()  # Enter on "+N other ops" shows them
            return None
        if row is None or not row.inspectable:
            return None
        return row_content(widget.section_id, row)

    def focus_first(self) -> bool:
        """Focus the last-used (or first) section. False if none is shown."""
        if self.facts is None or not is_shown(self):
            return False
        widget = self.current_section() or (self.sections() or [None])[0]
        if widget is None:
            return False
        widget.focus()
        return True


def _data_dir_of(details: Any) -> str | None:
    """``dataDir`` from a ``details`` Fact (``None`` when unknown)."""
    value = getattr(details, "value", None) if details is not None else None
    data_dir = value.get("data_dir") if isinstance(value, dict) else None
    return str(data_dir) if data_dir else None


def _privacy_updates(package: str | None) -> dict[str, Any]:
    """The PRIVACY section's runtime facts (worker thread; never raises)."""
    from sandroid.services.static_privacy import (
        insight_has_privacy_layer,
        runtime_snapshot,
    )

    insight_has_privacy_layer()  # warm its cache here, not on the UI thread
    snap = runtime_snapshot(package)
    return {
        "privacy_hits": snap.hits,
        "privacy_observable": snap.observable,
        "privacy_active": snap.scan_active,
        "privacy_vid_kinds": snap.vid_kinds,
    }


def _affected(kinds: set[str]) -> set[str]:
    """Sections that show the given fact kinds."""
    out: set[str] = set()
    for kind in kinds:
        out |= {
            "details": {"identity"},
            "permissions": {"permissions"},
            "appops": {"permissions"},
            "services": {"identity"},
            "footprint": {"data"},
            "static": set(BUILDERS),
            "defences": {"defences", "manifest"},
            "static_state": set(BUILDERS),
            "pid": {"identity"},
            "privacy_hits": {"privacy"},
            "privacy_observable": {"privacy"},
            "privacy_active": {"privacy"},
            "privacy_vid_kinds": {"privacy"},
        }.get(kind, set(BUILDERS))
    return out


__all__ = [
    "ANALYSIS_HINT",
    "AppFacts",
    "AppLensSections",
    "LensSection",
    "Row",
    "SectionData",
    "build_data",
    "build_defences",
    "build_exposure",
    "build_identity",
    "build_manifest",
    "build_permissions",
    "build_privacy",
    "build_trackers",
    "row_content",
]
