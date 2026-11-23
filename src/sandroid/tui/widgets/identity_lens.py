"""Identity lens (lens 6): the identity profile and where its values went.

The lens shows the active identity profile (:mod:`sandroid.services.identity`)
as one table, grouped into Identifiers / Telephony / Place & language /
Personal data. Each row is one seeded value::

    Value           Status    Found         Profile value  Device now  Via ...
    Advertising ID  verified  3 recipients  3b9f...        3b9f...     native

**Found** comes from the privacy scan
(:mod:`sandroid.services.privacy_scan`): plain words (``3 recipients``,
``stored on device``, ``sent and stored``) or a dim ``not seen``. Every hit
counts, whichever app sent it: when other apps than the spotlight app sent
the value (Google Play services, ...), the words say so (``other apps, 2
recipients``; ``1 recipient, other apps 2``). A value that was found gets a
subtle warn tint on its row.

**Inspector** (Enter): a *Found* tab (the default when there are hits) lists
the value's hits grouped by recipient and sending app (flows) or file
(pulled files), the spotlight app's first, each in words: time, recipient
and party, which app sent it, where, how it was encoded, confidence and the
snippet with the matched part highlighted. ``{`` / ``}`` move the selected
hit, ``J`` jumps to its source (Network, Files or Timeline lens); the
Network lens lifts any filter that hides the flow and says so.
The *Value* tab holds the profile value, markers, apply mechanism, the
permission an app needs, the status and the value before the apply.

Keys (lens-local): ``space`` apply, ``e`` edit value, ``v`` verify,
``R`` regenerate, ``P`` profiles, ``I`` import, ``X`` export, ``M`` mode
on/off, ``J`` jump, ``/`` filter, ``W`` build the persona (a device without
phone contents) or refresh it (only what changed against the host ledger;
:mod:`sandroid.world.persona`), in the background with its progress in the
caption. ``A`` turns the automatic privacy scan on / off (``identity.scan``;
off: the header says ``PRIVACY paused`` and nothing is scanned live) and
``N`` scans now (the session's flows and kept files, plus the spotlight
app's data). Not ``C`` (the global "Pick an app") nor ``S`` (Snapshots).

A hit in the privacy scan's own copy of a file (the version name
``quicklook:<sha>``, never a kept version) reads ``quick look``.

Threading: every device call (plan / apply / verify) and the profile read
on activation run in a thread worker; results come back through a
:class:`UiDispatcher`. The services'
listeners (identity status, privacy hits) fire on worker threads: they only
mark the lens dirty and post one refresh, which runs at most once per
second. Rows keep their order and the cursor stays on its value when data
changes.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.markup import escape
from rich.table import Table
from rich.text import Text
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Label, OptionList, Static
from textual.widgets.option_list import Option

from sandroid.tui.key_display import format_key
from sandroid.tui.modals.base import ForensicModal, KeyHintFooter
from sandroid.tui.modals.input_modal import InputModal
from sandroid.tui.themes import lens_palette
from sandroid.tui.utils.ui_thread import UiDispatcher
from sandroid.tui.widgets.lens_shell import InspectorContent, is_shown

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from textual.app import ComposeResult

logger = logging.getLogger(__name__)

LENS_ID = "identity"
#: Prefix of every Inspector key this lens opens.
KEY_PREFIX = "identity:"
#: Minimum seconds between two table refreshes caused by live updates.
REFRESH_MIN_S = 1.0
#: Seconds before the lens's own device read is tried again after a device
#: that did not answer (offline, still booting) or a failed read.
AUTO_READ_RETRY_S = 30.0


def _retry_clock() -> float:
    """Clock of the auto-read retry backoff (tests replace it)."""
    return time.monotonic()


#: Row key prefix of the section header rows.
SECTION_PREFIX = "_sec:"
#: Longest profile / device value shown in a cell.
CELL_WIDTH = 30

SECTIONS: tuple[str, ...] = (
    "Identifiers",
    "Telephony",
    "Place & language",
    "Personal data",
)
_SECTION_OF: dict[str, str] = {
    **dict.fromkeys(
        ("android_id", "gaid", "app_set_id", "device_name", "build_model", "serial"),
        "Identifiers",
    ),
    **dict.fromkeys(
        ("phone_number", "sim_operator", "sim_mccmnc", "imei", "imsi", "iccid"),
        "Telephony",
    ),
    **dict.fromkeys(("gps", "timezone", "locale"), "Place & language"),
    **dict.fromkeys(
        ("account", "clipboard", "contacts", "sms", "calls"), "Personal data"
    ),
}
LIST_IDS = ("contacts", "sms", "calls")

STATUS_WORDS = {
    "verified": "verified",
    "applied": "applied",
    "pending": "pending",
    "failed": "failed",
    "hook-only": "hook only",
    "skipped": "skipped",
}
RESTART_WORDS = {"none": "none", "gms": "Play services", "framework": "framework"}

#: Status and Found come right after the label: with the Inspector open the
#: lens is ~90 columns wide and the columns after them scroll off.
COLUMNS: tuple[tuple[str, str], ...] = (
    ("value", "Value"),
    ("status", "Status"),
    ("found", "Found"),
    ("profile", "Profile value"),
    ("device", "Device now"),
    ("via", "Via"),
    ("restart", "Restart"),
)


# ---------------------------------------------------------------------------
# services (looked up per call, so tests can patch the getters)
# ---------------------------------------------------------------------------


def identity_service() -> Any | None:
    """The identity service, or None when it cannot be built."""
    try:
        from sandroid.services import identity as mod

        return mod.get_identity_service()
    except Exception:
        logger.debug("identity lens: no identity service", exc_info=True)
        return None


def privacy_service() -> Any | None:
    """The privacy scan service, or None when it cannot be built."""
    try:
        from sandroid.services import privacy_scan as mod

        return mod.get_privacy_scan_service()
    except Exception:
        logger.debug("identity lens: no privacy scan service", exc_info=True)
        return None


def _spotlight() -> Any | None:
    try:
        from sandroid.services import get_spotlight_service

        return get_spotlight_service()
    except Exception:
        return None


def _spotlight_package() -> str:
    """The spotlight app's package (``""``: none). Memory only, any thread."""
    spot = _spotlight()
    if spot is None:
        return ""
    try:
        return str(spot.get_effective_package() or "")
    except Exception:
        return ""


def _launch_persona() -> str:
    """The persona the target device holds (``""``: none): the one its
    identity record names, else its launch's. From memory, any thread.
    """
    ident = identity_service()
    if ident is None:
        return ""
    try:
        return str(ident.persona_of(_target_serial()) or "")
    except Exception:
        return ""


def _device_profile_id(ident: Any) -> str:
    """The profile the lens shows: the target device's persona, else the
    active profile (also with identity mode off).
    """
    try:
        return _launch_persona() or str(ident.config().profile or "")
    except Exception:
        return ""


def _is_launch_persona(profile_id: str) -> bool:
    """``profile_id`` is the persona the target device was launched as."""
    return bool(profile_id) and _launch_persona() == profile_id


def _target_serial() -> str | None:
    try:
        from sandroid.core.adb import Adb

        return Adb.get_target_device()
    except Exception:
        return None


# ---------------------------------------------------------------------------
# apply state (the header's "PRIVACY applying")
# ---------------------------------------------------------------------------

_applying_lock = threading.Lock()
_applying = 0


def _set_applying(on: bool) -> None:
    global _applying
    with _applying_lock:
        _applying = max(0, _applying + (1 if on else -1))


def apply_in_progress() -> bool:
    """True while an apply started from the Identity lens runs (O(1))."""
    return _applying > 0


def privacy_indicator() -> tuple[str | None, str]:
    """``(text, kind)`` for the header's privacy piece (no I/O).

    ``kind`` is ``"applying"``, ``"found"`` or ``""``; ``text`` None hides the
    piece (no profile applied / scan inactive).
    """
    if apply_in_progress():
        return "PRIVACY applying", "applying"
    service = privacy_service()
    if service is None:
        return None, ""
    try:
        summary = service.summary()
    except Exception:
        return None, ""
    if not getattr(summary, "active", False):
        return None, ""
    if _scan_paused():
        return "PRIVACY paused", ""
    found = int(getattr(summary, "values_found", 0) or 0)
    total = int(getattr(summary, "values_total", 0) or 0)
    ident = identity_service()
    profile_id = _device_profile_id(ident) if ident is not None else ""
    waiting = _pending_note(ident, profile_id)
    if found > 0:
        return f"PRIVACY {found}/{total} found{waiting}", "found"
    return (f"PRIVACY {profile_id}" if profile_id else "PRIVACY on") + waiting, ""


def _scan_paused() -> bool:
    """``identity.scan = "manual"``: nothing is scanned live (no I/O)."""
    try:
        from sandroid.services import privacy_scan as mod

        return mod.scan_mode() == "manual"
    except Exception:
        return False


def _pending_note(ident: Any, profile_id: str) -> str:
    """``, 4 pending until emulator restart`` from the service's last
    statuses of ``profile_id`` (memory only), or ``""``.
    """
    if ident is None:
        return ""
    try:
        infos = [
            i
            for i in ident.statuses()
            if not getattr(i, "profile_id", "") or i.profile_id == profile_id
        ]
        words = pending_words(infos, short=True)
    except Exception:
        return ""
    return f", {words}" if words else ""


# ---------------------------------------------------------------------------
# pure helpers (words)
# ---------------------------------------------------------------------------


def row_id_for_marker(marker_id: str) -> str:
    """The lens row of a marker: ``android_id@pkg`` -> ``android_id``,
    ``gps.latitude`` -> ``gps``, ``contacts.0.name`` -> ``contacts``.
    """
    return marker_id.split("@", 1)[0].split(".", 1)[0]


def section_of(kind: str) -> str:
    return _SECTION_OF.get(kind, "Identifiers")


def _clip(text: str, width: int = CELL_WIDTH) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= width else text[: width - 1] + "…"


def _split_call(transform: str) -> tuple[str, list[str]] | None:
    """``sha256(lower(value))`` -> ``("sha256", ["lower(value)"])``."""
    transform = transform.strip()
    if not transform.endswith(")") or "(" not in transform:
        return None
    name, _, rest = transform.partition("(")
    inner = rest[:-1]
    args: list[str] = []
    depth = 0
    current = ""
    for ch in inner:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            args.append(current.strip())
            current = ""
            continue
        current += ch
    args.append(current.strip())
    return name.strip(), args


_ENCODINGS = {
    "utf16": "UTF-16 of",
    "hex": "hex of",
    "url": "URL-encoded",
    "base64": "base64 of",
    "base64url": "base64url of",
}
_SUFFIXES = {
    "strip_dashes": " without dashes",
    "strip_separators": " without separators",
    "dashes": " with dashes",
    "colons": " with colons",
    "intl_00": " with a 00 prefix",
}


def _phrase(transform: str) -> str:
    """A noun phrase for ``transform``: ``the lower-case value``."""
    if transform == "value":
        return "the value"
    call = _split_call(transform)
    if call is None:
        return transform
    name, args = call
    inner = _phrase(args[0]) if args else "the value"
    if name in ("lower", "upper"):
        case = "lower-case" if name == "lower" else "upper-case"
        return inner.replace("the ", f"the {case} ", 1)
    if name in _SUFFIXES:
        return inner + _SUFFIXES[name]
    if name == "digits":
        return f"the digits of {inner}"
    if name == "bytes":
        return f"the raw bytes of {inner}"
    if name in ("round", "truncate"):
        places = args[1] if len(args) > 1 else "?"
        verb = "rounded" if name == "round" else "cut"
        return f"{inner} {verb} to {places} decimals"
    if name == "coarse":
        places = args[1] if len(args) > 1 else "?"
        return f"a coarse position near {inner}, {places} decimals"
    if name == "e7":
        return f"{inner} times 10 million"
    if name in ("double_le", "double_be"):
        size = "float" if name.startswith("float") else "double"
        return f"{inner} as a binary {size}"
    if name == "url":
        return inner.replace("the ", "the URL-encoded ", 1)
    if name in _ENCODINGS:
        return f"{_ENCODINGS[name]} {inner}"
    return f"{name} of {inner}"


def describe_transform(transform: str) -> str:
    """How a value was encoded, in words.

    ``value`` -> ``as is``; ``sha256(lower(value))`` -> ``sha256 of the
    lower-case value``; ``round(value, 4)`` -> ``rounded to 4 decimals``.
    """
    transform = (transform or "value").strip()
    if transform == "value":
        return "as is"
    phrase = _phrase(transform)
    if phrase.startswith("the value "):
        return phrase[len("the value ") :]
    return phrase


def part_words(part: str) -> str:
    """``req.body`` -> ``request body``; ``url`` -> ``in the URL``."""
    if part == "url":
        return "in the URL"
    head, _, name = part.partition(":")
    if head == "file":
        return f"in {name}" if name else "in the file"
    side = {"req": "request", "resp": "response"}.get(head.split(".")[0], head)
    what = head.split(".", 1)[1] if "." in head else ""
    text = f"{side} {what}".strip()
    return f"{text} {name}" if name else text


def party_word(hit: Any) -> tuple[str, str]:
    """``(word, palette token)`` for the hit's recipient."""
    if getattr(hit, "direction", "") == "stored":
        return "on device", "muted"
    party = ((getattr(hit, "recipient", None) or {}).get("party")) or "unknown"
    if party == "third":
        return "third party", "warn"
    if party == "first":
        return "first party", "accent"
    return "unknown party", "dim"


def recipient_name(hit: Any) -> str:
    rec = getattr(hit, "recipient", None) or {}
    src = getattr(hit, "source", None) or {}
    return str(rec.get("label") or rec.get("domain") or src.get("host") or "unknown")


#: Plain names of the system apps that send most of the OS's own traffic.
KNOWN_SENDERS = {
    "com.google.android.gms": "Google Play services",
    "com.google.android.gsf": "Google Services Framework",
    "com.android.vending": "Google Play Store",
}


def sender_of(hit: Any) -> str:
    """The package(s) that sent a flow hit (``"a.b,c.d"`` for apps sharing
    one UID) or whose data holds a file hit; ``""`` when unknown.
    """
    src = getattr(hit, "source", None) or {}
    if src.get("type") == "file":
        return str(src.get("package") or "")
    return str(src.get("app") or "")


def from_app(hit: Any, package: str | None) -> bool | None:
    """The hit came from ``package`` (True), another app (False) or an app
    that is not known (None; also without a spotlight app).
    """
    sender = sender_of(hit)
    if not package or not sender:
        return None
    return package in sender.split(",")


def sender_words(sender: str) -> str:
    """``com.google.android.gms,com.google.android.gsf`` ->
    ``Google Play services (com.google.android.gms, com.google.android.gsf)``.
    """
    packages = [p for p in (sender or "").split(",") if p]
    if not packages:
        return "an app Sandroid could not name"
    name = next((KNOWN_SENDERS[p] for p in packages if p in KNOWN_SENDERS), "")
    listed = ", ".join(packages)
    return f"{name} ({listed})" if name else listed


def _n_recipients(n: int) -> str:
    return f"{n} recipient{'s' if n != 1 else ''}"


@dataclass
class Found:
    """The privacy scan's hits for one lens row.

    ``app``: the spotlight app's package; with one, the words tell what it
    sent from what other apps (Google Play services, ...) sent.
    """

    hits: list[Any] = field(default_factory=list)
    app: str = ""

    @property
    def recipients(self) -> set[str]:
        return {recipient_name(h) for h in self.hits if h.direction == "sent"}

    def _recipients_by(self, came_from: bool | None) -> set[str]:
        """Recipients of the hits :func:`from_app` says ``came_from``."""
        return {
            recipient_name(h)
            for h in self.hits
            if h.direction == "sent" and from_app(h, self.app) is came_from
        }

    @property
    def app_recipients(self) -> set[str]:
        """Recipients the spotlight app sent the value to."""
        return self._recipients_by(True)

    @property
    def other_recipients(self) -> set[str]:
        """Recipients other (named) apps sent the value to."""
        return self._recipients_by(False)

    @property
    def stored(self) -> bool:
        return any(h.direction == "stored" for h in self.hits)

    @property
    def received(self) -> bool:
        return any(h.direction == "received" for h in self.hits)

    def words(self) -> str:
        """``3 recipients`` / ``other apps, 2 recipients`` / ``1 recipient,
        other apps 2`` / ``stored on device`` / ``sent and stored`` /
        ``received`` / ``not seen``.
        """
        n = len(self.recipients)
        if n and self.stored:
            return "sent and stored"
        if n:
            other = self.other_recipients
            if not self.app or not other:
                return _n_recipients(n)
            # The spotlight app's and unattributed flows' recipients.
            rest = self.app_recipients | self._recipients_by(None)
            if not rest:
                return f"other apps, {_n_recipients(len(other))}"
            return f"{_n_recipients(len(rest))}, other apps {len(other)}"
        if self.stored:
            return "stored on device"
        if self.received:
            return "received"
        return "not seen"

    def sentence(self) -> str:
        """The Inspector's long form: who sent the value to how many.

        ``com.weather.Weather sent it to 1 recipient, other apps to 2``,
        ``not sent by com.weather.Weather, other apps sent it to 2
        recipients``; without a spotlight app :meth:`words`.
        """
        own = len(self.app_recipients)
        other = len(self.other_recipients)
        unnamed = len(self._recipients_by(None))
        if not self.app or not (own or other):
            return self.words()
        parts = [] if own else [f"not sent by {self.app}"]
        if own:
            parts.append(f"{self.app} sent it to {_n_recipients(own)}")
        if other:
            parts.append(
                f"other apps to {other}"
                if own
                else f"other apps sent it to {_n_recipients(other)}"
            )
        if unnamed:
            parts.append(f"apps Sandroid could not name to {unnamed}")
        text = ", ".join(parts)
        return text + (", and stored on device" if self.stored else "")


def group_hits(hits: Iterable[Any]) -> dict[str, list[Any]]:
    """Hits by lens row id (see :func:`row_id_for_marker`)."""
    out: dict[str, list[Any]] = {}
    for hit in hits:
        out.setdefault(row_id_for_marker(hit.marker_id), []).append(hit)
    return out


def _hit_time(hit: Any) -> float:
    t = getattr(hit, "t", None)
    return float(t if t is not None else getattr(hit, "at", 0.0) or 0.0)


def _group_key(hit: Any) -> tuple[str, str, str]:
    src = hit.source or {}
    if src.get("type") == "file":
        return "file", str(src.get("device_path") or "file"), ""
    return "flow", recipient_name(hit), sender_of(hit)


def ordered_hits(
    hits: Iterable[Any], app: str = ""
) -> list[tuple[tuple[str, str, str], list[Any]]]:
    """Hits grouped by recipient and sending app / file; groups and entries
    by time, the spotlight app's (``app``) groups first.
    """
    groups: dict[tuple[str, str, str], list[Any]] = {}
    for hit in sorted(hits, key=_hit_time):
        groups.setdefault(_group_key(hit), []).append(hit)
    items = list(groups.items())
    if app:
        items.sort(key=lambda item: not from_app(item[1][0], app))
    return items


def flat_hits(hits: Iterable[Any], app: str = "") -> list[Any]:
    """The hits in Inspector order (the ``{`` / ``}`` selection order)."""
    return [h for _key, group in ordered_hits(hits, app) for h in group]


def where_words(hit: Any) -> str:
    """``POST t.appsflyer.com/api/v1/…, request body`` or the file."""
    src = hit.source or {}
    if src.get("type") == "file":
        path = str(src.get("device_path") or "")
        member = str(src.get("member") or "")
        bits = [member or path.rsplit("/", 1)[-1]]
        version = str(src.get("version") or "")
        if version.startswith("quicklook:"):
            bits.append("quick look")  # the privacy scan's copy, no version
        elif version:
            bits.append(f"version {version}")
        return ", ".join(b for b in bits if b)
    target = f"{src.get('host') or ''}{src.get('path') or ''}"
    method = str(src.get("method") or "").upper()
    head = _clip(f"{method} {target}".strip(), 56)
    return f"{head}, {part_words(hit.part)}"


# ---------------------------------------------------------------------------
# apply levels (space): which restart sets which values, compared with the
# device as the plan read it
# ---------------------------------------------------------------------------

LEVEL_EMULATOR = "emulator"
LEVEL_ANDROID = "android"
LEVEL_LIVE = "live"
#: Changes listed per option at most; the rest is "and N more".
LEVEL_LIST_MAX = 6
#: Longest device / profile value in a change line.
CHANGE_VALUE_WIDTH = 26


def _reasons() -> tuple[str, str, str]:
    """``(NEEDS_EMULATOR_START, NEEDS_RESTART, NOT_RESTARTED)`` of the service."""
    from sandroid.services import identity as mod

    return mod.NEEDS_EMULATOR_START, mod.NEEDS_RESTART, mod.NOT_RESTARTED


def waits_for_emulator(info: Any) -> bool:
    """The value is set when the emulator starts (its SIM card)."""
    emulator, _restart, _not = _reasons()
    return info.status == "pending" and info.reason == emulator


def waits_for_android(info: Any) -> bool:
    """The value waits for an Android (framework) restart."""
    _emulator, restart, not_restarted = _reasons()
    reason = str(info.reason or "")
    return info.status == "pending" and (
        reason == restart or reason.startswith(not_restarted)
    )


def change_words(info: Any) -> str:
    """One value an apply would change, compared with the device now:
    ``Phone number +15551234567 to +4915206727018``.
    """
    label = info.label
    if info.kind == "android_id" and not info.rendered:
        apps = [
            pkg
            for pkg, entry in (info.per_app or {}).items()
            if entry.get("status") != "verified"
        ]
        return f"{label} for {', '.join(apps)}" if apps else label
    if info.id in LIST_IDS:
        now = f", {info.current} now" if info.current else ""
        return f"{label} {info.rendered}{now}".rstrip()
    new = _clip(info.rendered, CHANGE_VALUE_WIDTH)
    if info.current and info.current != info.rendered:
        return f"{label} {_clip(info.current, CHANGE_VALUE_WIDTH)} to {new}"
    return f"{label} to {new}" if new else label


@dataclass
class ApplyLevel:
    """One way to apply: what it sets beyond the common changes, what stays
    pending, what it costs.
    """

    key: str
    title: str
    cost: str
    adds: list[str] = field(default_factory=list)
    pending: list[str] = field(default_factory=list)
    note: str = ""

    @property
    def complete(self) -> bool:
        """Nothing stays pending after this level."""
        return not self.pending


@dataclass
class ApplyChoice:
    """The levels a plan offers (most thorough first) and the default."""

    levels: list[ApplyLevel] = field(default_factory=list)
    default: int = 0
    #: Values the device already has (verified).
    already_set: int = 0
    #: Changes every level makes (no restart needed).
    common: list[str] = field(default_factory=list)

    def level(self, key: str) -> ApplyLevel | None:
        return next((lv for lv in self.levels if lv.key == key), None)


def apply_levels(
    plan: Any, *, can_restart_emulator: bool, emulator_note: str = ""
) -> ApplyChoice:
    """The apply levels ``plan`` offers, compared with the device it read.

    A level is offered only when it sets something the cheaper ones do not:
    "Restart the emulator" when SIM values wait for an emulator start (and
    Sandroid can restart it), "Restart Android" when values need a framework
    restart, "Apply without restart" only next to one of those and only when
    there is something to set without a restart. No level: apply directly.
    The default is the cheapest level after which nothing is pending.

    Args:
        plan: An :class:`~sandroid.services.identity.IdentityPlan`.
        can_restart_emulator: The target is an emulator Sandroid can relaunch.
        emulator_note: What an emulator restart costs (shown with the level).
    """
    infos = plan.infos
    steps = [s for s in plan.steps if s.value_id in infos]
    framework = [s for s in steps if s.restart == "framework"]
    live = [s for s in steps if s.restart != "framework"]
    emulator = [i for i in infos.values() if waits_for_emulator(i)]
    common = [change_words(infos[s.value_id]) for s in live]
    fw_words = [change_words(infos[s.value_id]) for s in framework]
    fw_labels = [infos[s.value_id].label for s in framework]
    if getattr(plan, "recovery", False) and not framework:
        fw_words = ["finishes an interrupted Android restart"]
        fw_labels = ["an interrupted Android restart"]
    emu_words = [change_words(i) for i in emulator]
    emu_labels = [i.label for i in emulator]
    choice = ApplyChoice(
        already_set=sum(1 for i in infos.values() if i.status == "verified"),
        common=common,
    )
    if emu_words and can_restart_emulator:
        choice.levels.append(
            ApplyLevel(
                LEVEL_EMULATOR,
                "Restart the emulator and apply",
                "a few minutes",
                adds=emu_words + fw_words,
                note=emulator_note,
            )
        )
    if fw_words:
        choice.levels.append(
            ApplyLevel(
                LEVEL_ANDROID,
                "Restart Android and apply",
                "one to three minutes",
                adds=fw_words,
                pending=emu_labels,
                note="Every app stops while Android restarts.",
            )
        )
    if choice.levels and common:
        choice.levels.append(
            ApplyLevel(
                LEVEL_LIVE,
                "Apply without restart",
                "seconds",
                pending=fw_labels + emu_labels,
            )
        )
    choice.default = next((n for n, lv in enumerate(choice.levels) if lv.complete), 0)
    return choice


def _listed(items: list[str], limit: int = LEVEL_LIST_MAX) -> list[str]:
    if len(items) <= limit:
        return list(items)
    return [*items[: limit - 1], f"and {len(items) - limit + 1} more"]


def level_text(level: ApplyLevel) -> Text:
    """An option of the apply dialog: title and cost, then what it sets,
    what stays pending and what it costs, in plain words.
    """
    text = Text()
    text.append(level.title, style="bold")
    text.append(f"   {level.cost}", style="dim")
    for n, words in enumerate(_listed(level.adds)):
        text.append("\n  also sets " if n == 0 else "\n            ")
        text.append(words)
    if level.pending:
        text.append("\n  still pending: ", style="dim")
        text.append(", ".join(level.pending), style="dim")
    elif level.adds:
        text.append("\n  nothing stays pending", style="dim")
    if level.note:
        text.append(f"\n  {level.note}", style="dim")
    return text


def choice_message(choice: ApplyChoice) -> str:
    """The text above the options: what is set already and what every
    option sets.
    """
    n = choice.already_set
    lines = [f"{n} value{'s' if n != 1 else ''} already set on the device."]
    if choice.common:
        lines.append("Every option sets: " + "; ".join(_listed(choice.common)) + ".")
    return "\n".join(lines)


def pending_words(infos: Iterable[Any], *, short: bool = False) -> str:
    """What is still pending and why: ``4 pending until the emulator
    restarts, 2 pending until Android restarts`` (``""``: nothing waits for
    a restart). ``short`` is the header's form.
    """
    infos = list(infos)
    emulator = sum(1 for i in infos if waits_for_emulator(i))
    android = sum(1 for i in infos if waits_for_android(i))
    if short:
        if emulator and android:
            return f"{emulator + android} pending until restarts"
        if emulator:
            return f"{emulator} pending until emulator restart"
        if android:
            return f"{android} pending until Android restart"
        return ""
    parts = []
    if emulator:
        parts.append(f"{emulator} pending until the emulator restarts")
    if android:
        parts.append(f"{android} pending until Android restarts")
    return ", ".join(parts)


#: What "Restart the emulator and apply" costs (shown with the option).
COLD_RESTART_NOTE = (
    "A full start from the emulator's current disk, no snapshot is loaded: "
    "installed apps and their data stay, running apps stop."
)


def _relaunch_info(serial: str | None) -> tuple[bool, str, Any]:
    """``(Sandroid can restart this emulator, what the restart costs, the
    launch options of the restart)``.

    The restart is a cold boot (``-no-snapshot-load``) with the emulator's
    other options: a normal boot would load the AVD's quick-boot snapshot
    and throw away everything since it was saved (app installs, the data
    an apply wrote). Worker thread only (an adb read and a host process
    read for an emulator this process did not launch).
    """
    if not serial:
        return False, "", None
    try:
        from dataclasses import replace

        from sandroid.core import emulator

        if emulator.serial_port(serial) is None:
            return False, "", None
        launch = emulator.get_launch(serial)
        if launch is not None:
            options = launch.options
        else:
            avd = emulator.avd_name_of(serial)
            if not avd:
                return False, "", None
            options = emulator.running_options(serial, avd)
            if options is None:
                options = emulator.remembered_options(avd)
        options = replace(options, boot="cold", snapshot=None, wipe_once=False)
    except Exception:
        logger.debug("identity lens: relaunch check failed", exc_info=True)
        return False, "", None
    return True, COLD_RESTART_NOTE, options


#: Seconds before the guest ``sync``: Android's settings provider writes
#: its files up to 2 s after a change.
FLUSH_SETTLE_S = 3.0


def _flush_guest(serial: str, settle_s: float = FLUSH_SETTLE_S) -> None:
    """Worker: ``sync`` in the guest, so its writes reach the disk before
    the emulator is stopped (``emu kill`` does not shut Android down).
    Waits ``settle_s`` first for writes the framework delays.
    """
    from sandroid.core.adb import Adb

    time.sleep(max(0.0, settle_s))
    _out, err = Adb.send_adb_command("shell sync", serial=serial, timeout=60)
    if err and "error" in err.lower():
        raise RuntimeError(f"sync on {serial} failed: {err.strip()}")


#: Seconds an emulator-restart apply waits for the device preparation of the
#: new boot (its identity stage alone may take four minutes).
PREPARE_WAIT_S = 420.0


def _wait_prepared_after(
    serial: str,
    before: Any,
    timeout: float = PREPARE_WAIT_S,
    poll: float = 1.0,
) -> bool:
    """Worker: wait until the device preparation after a restart finished.

    ``before`` is the preparation result from before the restart; a new
    result with nothing running means the new boot was prepared (adb root,
    SELinux, the identity stage). Without device preparation: at once.

    Returns:
        False on a timeout (the apply goes on anyway).
    """
    from sandroid.core import device_prep

    if not device_prep.is_enabled():
        return True
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if device_prep.last_result(serial) is not before and not (
            device_prep.is_preparing(serial)
        ):
            return True
        time.sleep(poll)
    logger.warning(
        f"identity: {serial} was not prepared {timeout:g} s after its restart; "
        "applying anyway"
    )
    return False


# ---------------------------------------------------------------------------
# the value edit modal (InputModal with inline validation)
# ---------------------------------------------------------------------------


class ValueEditModal(InputModal):
    """An :class:`InputModal` that validates before it closes.

    ``validate(text) -> error | None``; an error is shown under the input and
    the dialog stays open.
    """

    DEFAULT_CSS = """
    ValueEditModal #edit-error {
        color: $error;
        height: auto;
        padding-top: 1;
    }
    """

    def __init__(
        self,
        title: str,
        message: str,
        default: str,
        validate: Callable[[str], str | None],
    ) -> None:
        super().__init__(title=title, message=message, default=default)
        self._validate = validate

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-container"):
            yield Label(self.title_text, classes="modal-title")
            if self.message_text:
                yield Label(self.message_text, classes="modal-message")
            yield Input(
                value=self.default,
                placeholder=self.placeholder,
                id="input-field",
                classes="no-compact",
            )
            yield Label("", id="edit-error")
            with Horizontal(classes="button-row"):
                yield Button("Save", id="submit", classes="-primary")
                yield Button("Cancel", id="cancel", classes="-secondary")
            yield KeyHintFooter()

    def _submit(self) -> None:
        value = self.query_one("#input-field", Input).value
        try:
            error = self._validate(value)
        except Exception as exc:
            error = str(exc)
        if error:
            self.query_one("#edit-error", Label).update(Text(error))
            return
        self._dismiss_with_refresh(value)


class ApplyLevelModal(ForensicModal[str]):
    """``space``: choose how far an apply goes (see :func:`apply_levels`).

    Dismisses with the level key or ``None`` (Cancel, Esc). The default
    level is highlighted.
    """

    DEFAULT_CSS = """
    ApplyLevelModal .modal-container {
        width: 88;
        max-width: 95%;
        max-height: 90%;
    }
    ApplyLevelModal .modal-message {
        width: 100%;
        padding-bottom: 1;
    }
    ApplyLevelModal #apply-levels {
        height: auto;
        max-height: 30;
        background: $surface;
        border: solid $panel;
    }
    ApplyLevelModal #apply-levels:focus {
        border: solid $primary;
    }
    ApplyLevelModal #apply-levels > .option-list--option {
        padding: 0 0 1 0;
    }
    """

    BINDINGS = [Binding("enter", "select", "Select", priority=True)]

    AUTO_FOCUS = "#apply-levels"

    def __init__(self, title: str, choice: ApplyChoice) -> None:
        super().__init__()
        self.title_text = title
        self.choice = choice

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-container"):
            yield Label(self.title_text, classes="modal-title")
            yield Label(Text(choice_message(self.choice)), classes="modal-message")
            yield OptionList(
                *[Option(level_text(lv), id=lv.key) for lv in self.choice.levels],
                Option(Text("Cancel"), id="cancel"),
                id="apply-levels",
            )
            yield KeyHintFooter()

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one("#apply-levels", OptionList).highlighted = self.choice.default

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        self._choose(event.option.id)

    def action_select(self) -> None:
        options = self.query_one("#apply-levels", OptionList)
        index = options.highlighted
        if index is not None:
            self._choose(options.get_option_at_index(index).id)

    def action_cancel(self) -> None:
        self._dismiss_with_refresh(None)

    def _choose(self, key: str | None) -> None:
        self._dismiss_with_refresh(None if key in (None, "cancel") else key)


# ---------------------------------------------------------------------------
# table
# ---------------------------------------------------------------------------


class IdentityTable(DataTable):
    """The value table: section rows, a warn tint on values that were found."""

    COMPONENT_CLASSES = DataTable.COMPONENT_CLASSES | {
        "identity--found",
        "identity--section",
    }

    DEFAULT_CSS = """
    IdentityTable {
        height: 1fr;
        background: $lens-bg;
        color: $lens-text;
        scrollbar-size-vertical: 1;
    }
    IdentityTable > .datatable--header {
        background: $lens-bg;
        color: $lens-header;
        text-style: none;
    }
    IdentityTable > .identity--found {
        background: $lens-warn 12%;
    }
    IdentityTable > .identity--section {
        background: $lens-panel;
        color: $lens-muted;
        text-style: bold;
    }
    IdentityTable > .datatable--cursor {
        background: $lens-cursor;
        text-style: none;
    }
    IdentityTable:focus > .datatable--cursor {
        background: $lens-cursor-focus;
    }
    """

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(cursor_type="row", zebra_stripes=False, **kwargs)
        self.found_keys: set[str] = set()
        self._last_row = 0

    def _get_row_style(self, row_index: int, base_style: Any) -> Any:
        if 0 <= row_index < self.row_count:
            try:
                key = self.ordered_rows[row_index].key.value
            except Exception:
                key = None
            if isinstance(key, str):
                if key.startswith(SECTION_PREFIX):
                    return self.get_component_styles("identity--section").rich_style
                if key in self.found_keys:
                    return self.get_component_styles("identity--found").rich_style
        return super()._get_row_style(row_index, base_style)

    def current_key(self) -> str | None:
        if not self.row_count:
            return None
        try:
            key = self.coordinate_to_cell_key(self.cursor_coordinate).row_key.value
        except Exception:
            return None
        return key if isinstance(key, str) else None

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Section rows are not selectable: step over them."""
        row = event.cursor_row
        key = event.row_key.value if event.row_key is not None else None
        if isinstance(key, str) and key.startswith(SECTION_PREFIX):
            step = 1 if row >= self._last_row else -1
            target = row + step
            if not 0 <= target < self.row_count:
                target = row - step
            if 0 <= target < self.row_count and target != row:
                self._last_row = row
                self.move_cursor(row=target, animate=False)
                return
        self._last_row = row


# ---------------------------------------------------------------------------
# the lens
# ---------------------------------------------------------------------------


@dataclass
class LensRow:
    """One value row of the table."""

    id: str
    section: str
    info: Any
    found: Found


class IdentityLens(Vertical):
    """The Identity lens (id ``identity-panel``); see the module docstring."""

    can_focus = True

    BINDINGS = [
        Binding("space", "apply", "Apply"),
        Binding("e", "edit", "Edit value"),
        Binding("v", "verify", "Verify"),
        Binding("P", "profiles", "Profiles"),
        Binding("R", "regenerate", "Regenerate values…", show=False),
        Binding("I", "import_profile", "Import a profile…", show=False),
        Binding("X", "export_profile", "Export the profile…", show=False),
        Binding("M", "toggle_mode", "Identity mode on/off", show=False),
        Binding("J", "jump", "Jump to the selected hit's source", show=False),
        Binding("slash", "filter", "Filter rows", show=False),
        # The privacy scan: automatic or by hand. Not C (the global "Pick an
        # app") nor S (Snapshots): a focused lens's key would shadow them.
        Binding("A", "toggle_scan", "Auto scan on/off", show=False),
        Binding("N", "scan_now", "Scan now", show=False),
        # Build on a device without a persona, else refresh (the caption
        # names which one W does now).
        Binding("W", "persona", "Build / refresh persona"),
    ]

    DEFAULT_CSS = """
    IdentityLens {
        height: 1fr;
        background: $lens-bg;
    }
    IdentityLens > #identity-notice {
        display: none;
        height: auto;
        padding: 0 1;
        color: $lens-warn;
        text-style: bold;
    }
    IdentityLens > #identity-notice.-shown {
        display: block;
    }
    IdentityLens > #identity-empty {
        display: none;
        height: auto;
        padding: 1 2;
        color: $lens-text;
    }
    IdentityLens.-empty > #identity-empty {
        display: block;
    }
    IdentityLens.-empty > IdentityTable {
        display: none;
    }
    IdentityLens > #identity-filter {
        display: none;
        height: 1;
        border: none;
        padding: 0 1;
        background: $lens-input-bg;
        color: $lens-input-text;
    }
    IdentityLens > #identity-filter:focus {
        background: $lens-input-focus-bg;
    }
    IdentityLens > #identity-filter.-shown {
        display: block;
    }
    """

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._ui = UiDispatcher()
        self.profile: Any | None = None
        self.profile_error = ""
        self.library_count = 0
        self.rows: list[LensRow] = []
        self._statuses: dict[str, Any] = {}
        self._hits_by_row: dict[str, list[Any]] = {}
        self._hit_sel: dict[str, int] = {}
        self._filter = ""
        self._row_keys: list[str] = []
        self._cells: dict[str, tuple] = {}
        self._last_refresh = 0.0
        self._refresh_timer: Any = None
        self._post_pending = threading.Event()
        self._status_lock = threading.Lock()
        self._incoming_statuses: list[Any] | None = None
        self._listening: tuple[Any, Any] = (None, None)
        self._busy = False
        #: A profile read is running in a worker; only the newest one counts.
        self._loading = False
        self._reload_seq = 0
        #: Profile id the lens last reloaded for on a device change.
        self._followed = ""
        #: (package, pid) of the spotlight app that ran during the last apply.
        self._stale_app: tuple[str, int] | None = None
        self._inspector_sig: tuple | None = None
        #: (serial, profile id) the lens read the device for on its own (a
        #: TUI restart starts without statuses; see _auto_read).
        self._auto_read_done: set[tuple[str, str]] = set()
        #: (serial, profile id) -> monotonic time of the next try after a
        #: failed read; a read in flight.
        self._auto_read_retry: dict[tuple[str, str], float] = {}
        self._auto_read_busy = False
        #: A persona build / refresh runs: what it does now (caption).
        self._persona_work = ""
        #: The target device's persona the footer was last drawn for.
        self._shown_persona = ""
        #: The spotlight package the rows were built for (Found words).
        self._shown_app = ""

    # -- compose / mount ---------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Static("", id="identity-notice")
        yield Static("", id="identity-empty")
        yield Input(
            id="identity-filter",
            placeholder="filter values   enter keep   esc clear",
        )
        yield IdentityTable(id="identity-table")

    def on_mount(self) -> None:
        self._ui = UiDispatcher.capture()
        table = self.table
        for key, label in COLUMNS:
            table.add_column(label, key=key)
        self._attach_listeners()
        self.set_interval(1.0, self._tick, name="identity tick")
        try:
            self.app.theme_changed_signal.subscribe(self, self._repaint_for_theme)
        except Exception:
            pass
        ident = identity_service()
        if ident is not None:
            try:
                self._statuses = {s.id: s for s in ident.statuses()}
            except Exception:
                self._statuses = {}
        self.reload()

    def on_unmount(self) -> None:
        ident, privacy = self._listening
        if ident is not None:
            try:
                ident.remove_status_listener(self._on_status)
            except Exception:
                pass
        if privacy is not None:
            try:
                privacy.remove_listener(self._on_hit)
            except Exception:
                pass
        self._listening = (None, None)

    def _attach_listeners(self) -> None:
        ident = identity_service()
        privacy = privacy_service()
        if ident is not None:
            try:
                ident.add_status_listener(self._on_status)
            except Exception:
                ident = None
        if privacy is not None:
            try:
                privacy.add_listener(self._on_hit)
            except Exception:
                privacy = None
        self._listening = (ident, privacy)

    @property
    def table(self) -> IdentityTable:
        return self.query_one("#identity-table", IdentityTable)

    def focus(self, scroll_visible: bool = True):
        try:
            if self.has_class("-empty"):
                return super().focus(scroll_visible)
            self.table.focus(scroll_visible)
            return self
        except Exception:
            return super().focus(scroll_visible)

    def _main_screen(self):
        screen = getattr(self, "screen", None)
        return screen if hasattr(screen, "set_lens_caption") else None

    def on_lens_activated(self) -> None:
        self.reload()

    def _repaint_for_theme(self, _theme: Any = None) -> None:
        self._cells.clear()
        self._render_rows(force=True)

    # -- listeners (worker threads) -----------------------------------------

    def _on_status(self, statuses: list[Any]) -> None:
        with self._status_lock:
            self._incoming_statuses = list(statuses)
        self._post_refresh()

    def _on_hit(self, _record: Any) -> None:
        self._post_refresh()

    def _post_refresh(self) -> None:
        if self._post_pending.is_set():
            return
        self._post_pending.set()
        if not self._ui.post(self._refresh_from_post):
            self._post_pending.clear()

    def _refresh_from_post(self) -> None:
        self._post_pending.clear()
        self.request_refresh()

    def request_refresh(self) -> None:
        """Refresh now, or once when :data:`REFRESH_MIN_S` has passed."""
        wait = REFRESH_MIN_S - (time.monotonic() - self._last_refresh)
        if wait <= 0:
            self.refresh_data()
            return
        if self._refresh_timer is None:
            self._refresh_timer = self.set_timer(wait, self._timer_refresh)

    def _timer_refresh(self) -> None:
        self._refresh_timer = None
        self.refresh_data()

    def _tick(self) -> None:
        if self.rows and _spotlight_package() != self._shown_app:
            # Found says what the spotlight app sent: another app now.
            self.request_refresh()
        self._update_notice()
        self._follow_device()
        self._auto_read()
        persona = _launch_persona()
        if persona != self._shown_persona:
            # The caption says whether W builds or refreshes.
            self._shown_persona = persona
            self._update_caption()

    def _follow_device(self) -> None:
        """Reload once when the target device runs another profile than the
        one shown (another target, a persona launch, a TUI restart's record).
        """
        if self._loading or self.profile is None:
            return
        ident = identity_service()
        if ident is None:
            return
        wanted = _device_profile_id(ident)
        if wanted == self.profile.id:
            self._followed = ""  # in step again: the next change reloads
            return
        if not wanted or wanted == self._followed:
            return
        self._followed = wanted  # one reload per change (a missing profile)
        self._switched_to(wanted)
        self.reload()

    def _switched_to(self, profile_id: str) -> None:
        """Another profile is shown: drop the statuses of the old one and
        read the device again for the new one (N5-B3: the statuses no
        longer stay "pending" until ``v`` when a profile is picked again).
        """
        self._statuses.clear()
        for key in [k for k in self._auto_read_done if k[1] == profile_id]:
            self._auto_read_done.discard(key)
        for key in [k for k in self._auto_read_retry if k[1] == profile_id]:
            self._auto_read_retry.pop(key, None)

    # -- data -----------------------------------------------------------------

    def reload(self) -> None:
        """Re-read the profile (library file) in a worker, then refresh.

        The library listing, the profile file and the session's frozen
        apply record are file reads: they never run on the UI thread. The
        lens keeps showing what it has until the newest read is back.
        """
        self._reload_seq += 1
        seq = self._reload_seq
        ident = identity_service()
        if ident is None:
            self._loaded(seq, (0, None, ""))
            return
        self._loading = True
        if self.profile is None:
            self._update_empty()
        self._run_bg(
            lambda: _read_library(ident),
            lambda result: self._loaded(seq, result),
            group="identity-load",
        )

    def _loaded(self, seq: int, result: Any) -> None:
        """Apply a finished profile read (UI thread)."""
        if seq != self._reload_seq:
            return  # a newer read is on its way
        self._loading = False
        if isinstance(result, Exception):
            count, profile, error = 0, None, str(result)
        else:
            count, profile, error = result
        self.library_count, self.profile, self.profile_error = count, profile, error
        self.refresh_data()
        self._auto_read()

    def _auto_read(self) -> None:
        """Read the device once in the background when there are no statuses.

        After a TUI restart the service has no statuses yet and every value
        would show "pending" until ``v``. While the lens is shown with
        identity mode on, a device targeted and no apply running, it plans
        (one read, no writes) in a thread worker; the statuses arrive through
        the status listener. A device that does not answer publishes nothing
        and is tried again after :data:`AUTO_READ_RETRY_S` (from the lens
        tick, never a tight loop). Once per device and profile after a
        successful read, never on the UI thread.
        """
        if self._auto_read_busy or self._statuses or self.profile is None:
            return
        if not is_shown(self):
            return
        ident = identity_service()
        if ident is None:
            return
        try:
            if ident.config().mode != "profile":
                return
            running = getattr(ident, "apply_running", None)
            if running is not None and running():
                return  # the apply publishes its own statuses
        except Exception:
            return
        serial = _target_serial()
        if not serial:
            return
        key = (serial, self.profile.id)
        if key in self._auto_read_done:
            return
        if _retry_clock() < self._auto_read_retry.get(key, 0.0):
            return
        self._auto_read_busy = True

        def done(result: Any) -> None:
            self._auto_read_busy = False
            if isinstance(result, Exception):
                logger.info(f"identity lens: reading the device failed: {result}")
                self._auto_read_retry[key] = _retry_clock() + AUTO_READ_RETRY_S
                return
            self._auto_read_done.add(key)
            self._auto_read_retry.pop(key, None)
            if self.profile is None or self.profile.id != key[1]:
                return  # another profile is shown by now
            if not self._statuses:
                self._statuses = {i.id: i for i in result.infos.values()}
                self.refresh_data()

        self._run_bg(
            lambda: ident.plan(serial, require_answer=True),
            done,
            group="identity-auto-read",
        )

    def refresh_data(self) -> None:
        """Rebuild rows from the profile, statuses and hits (UI thread)."""
        self._last_refresh = time.monotonic()
        with self._status_lock:
            incoming, self._incoming_statuses = self._incoming_statuses, None
        if incoming is not None:
            self._statuses = {s.id: s for s in incoming}
        self._hits_by_row = group_hits(self._current_hits())
        self.rows = self._build_rows()
        self._render_rows()
        self._update_empty()
        self._update_notice()
        self._update_caption()
        self._update_badge()
        self._follow_inspector()

    def _current_hits(self) -> list[Any]:
        service = privacy_service()
        if service is None:
            return []
        try:
            fp = service.summary().fingerprint
            hits = service.hits()
        except Exception:
            return []
        if fp:
            hits = [h for h in hits if getattr(h, "fp", fp) == fp]
        return list(hits)

    def _infos(self) -> list[Any]:
        profile = self.profile
        ident = identity_service()
        if profile is None or ident is None:
            return []
        try:
            infos = list(ident.describe(profile))
        except Exception:
            logger.debug("identity lens: describe failed", exc_info=True)
            return []
        out = []
        for info in infos:
            status = self._statuses.get(info.id)
            owner = getattr(status, "profile_id", "") if status is not None else ""
            if owner and owner != profile.id:
                status = None  # read for another profile: stale here
            out.append(status if status is not None else info)
        return out

    def _build_rows(self) -> list[LensRow]:
        by_section: dict[str, list[LensRow]] = {name: [] for name in SECTIONS}
        self._shown_app = app = _spotlight_package()
        for info in self._infos():
            section = section_of(info.kind)
            by_section.setdefault(section, []).append(
                LensRow(
                    info.id,
                    section,
                    info,
                    Found(list(self._hits_by_row.get(info.id, ())), app),
                )
            )
        rows: list[LensRow] = []
        for name, items in by_section.items():
            rows.extend(items)
        return rows

    def _matches(self, row: LensRow) -> bool:
        if not self._filter:
            return True
        needle = self._filter.lower()
        info = row.info
        hay = " ".join(
            str(x)
            for x in (
                info.label,
                info.id,
                info.kind,
                info.rendered,
                info.current,
                STATUS_WORDS.get(info.status, info.status),
                row.found.words(),
                row.section,
            )
        ).lower()
        return needle in hay

    # -- rendering -------------------------------------------------------------

    def _cells_for(self, row: LensRow) -> tuple:
        c = lens_palette()
        info = row.info
        if info.rendered:
            profile_value = Text(_clip(info.rendered))
        elif info.per_app:
            profile_value = Text(f"per app ({len(info.per_app)})", style=c.dim)
        else:
            profile_value = Text("per app", style=c.dim)
        current = Text(_clip(info.current)) if info.current else Text("", style=c.dim)
        status = info.status
        word = STATUS_WORDS.get(status, status)
        status_style = {
            "verified": c.ok,
            "failed": f"bold {c.bad}",
            "pending": c.dim,
            "hook-only": c.dim,
            "skipped": c.dim,
        }.get(status, c.text)
        found_words = row.found.words()
        found = Text(
            found_words,
            style=c.dim if found_words == "not seen" else f"bold {c.warn}",
        )
        return (
            Text(info.label),
            Text(word, style=status_style),
            found,
            profile_value,
            current,
            Text(info.provider, style=c.dim if info.provider == "hook" else ""),
            Text(RESTART_WORDS.get(info.restart, info.restart)),
        )

    def _section_cells(self, name: str) -> tuple:
        c = lens_palette()
        return (Text(name.upper(), style=f"bold {c.muted}"),) + tuple(
            Text("") for _ in COLUMNS[1:]
        )

    def _render_rows(self, force: bool = False) -> None:
        try:
            table = self.table
        except Exception:
            return
        shown = [r for r in self.rows if self._matches(r)]
        keys: list[str] = []
        cells: dict[str, tuple] = {}
        section = None
        for row in shown:
            if row.section != section:
                section = row.section
                skey = SECTION_PREFIX + section
                keys.append(skey)
                cells[skey] = self._section_cells(section)
            keys.append(row.id)
            cells[row.id] = self._cells_for(row)
        table.found_keys = {r.id for r in shown if r.found.hits}
        if keys != self._row_keys or force:
            current = table.current_key()
            table.clear()
            for key in keys:
                table.add_row(*cells[key], key=key)
            self._row_keys = keys
            self._cells = dict(cells)
            target = None
            if current in keys:
                target = keys.index(current)
            else:
                target = next(
                    (i for i, k in enumerate(keys) if not k.startswith(SECTION_PREFIX)),
                    None,
                )
            if target is not None:
                table._last_row = target
                table.move_cursor(row=target, animate=False)
            return
        changed = False
        for key in keys:
            new = cells[key]
            old = self._cells.get(key)
            for index, (col_key, _label) in enumerate(COLUMNS):
                if old is not None and _text_sig(old[index]) == _text_sig(new[index]):
                    continue
                try:
                    # Grow the column: it was sized for the first words
                    # ("not seen", an empty "Device now").
                    table.update_cell(key, col_key, new[index], update_width=True)
                except Exception:
                    logger.debug("identity lens: update_cell failed", exc_info=True)
                changed = True
            self._cells[key] = new
        if changed:
            table.refresh()

    def _update_empty(self) -> None:
        empty = self.profile is None
        self.set_class(empty, "-empty")
        if not empty:
            return
        c = lens_palette()
        text = Text()
        if self._loading and not self.profile_error:
            text.append("Reading the identity profile.", c.dim)
        elif self.profile_error:
            text.append("The active identity profile could not be read.\n", "bold")
            text.append(self.profile_error + "\n\n", c.bad)
            text.append("P", f"bold {c.accent}")
            text.append(" to choose or create another profile.")
        elif self.library_count:
            # Profiles exist, none is active (the active one was deleted).
            text.append("No active identity profile.\n\n", "bold")
            n = self.library_count
            text.append("P", f"bold {c.accent}")
            text.append(
                f" to pick one of the {n} profiles in the library"
                if n > 1
                else " to pick the profile in the library"
            )
            text.append(" or create a new one.")
        else:
            text.append("No identity profile yet.\n\n", "bold")
            text.append(
                "An identity profile seeds distinctive fake values on the "
                "emulator: Android ID, advertising ID, device name, phone "
                "number, GPS position, contacts, SMS and more. The privacy "
                "scan then shows where each of them ends up: which "
                "recipients got it, and whether the app stored it.\n\n"
            )
            text.append("P", f"bold {c.accent}")
            text.append(" to create a profile, ")
            text.append("I", f"bold {c.accent}")
            text.append(" to import one.")
        try:
            self.query_one("#identity-empty", Static).update(text)
        except Exception:
            pass

    def notice_text(self) -> str | None:
        """The notices for this profile, one per line, or None: the "restart
        the app" notice, a changed ``extends`` parent and a problem in the
        world section (which never blocks an apply).
        """
        lines = [t for t in (self._stale_notice(), *self._profile_notes()) if t]
        return "\n".join(lines) or None

    def _profile_notes(self) -> list[str]:
        profile = self.profile
        if profile is None:
            return []
        out = []
        if getattr(profile, "parent_changed", False):
            out.append(
                f"The profile it extends ({profile.extends}) changed since the "
                "last save; values may differ."
            )
        ident = identity_service()
        check = getattr(ident, "world_warnings", None)
        if check is not None:
            try:
                issues = check(profile)
            except Exception:
                issues = []
            if issues:
                out.append(
                    f"World section: {plain_world_message(issues[0].message)} "
                    "(the identity values are not affected)."
                )
        return out

    def _stale_notice(self) -> str | None:
        """The "restart the app" notice, or None."""
        stale = self._stale_app
        if stale is None:
            return None
        spot = _spotlight()
        if spot is None:
            return None
        try:
            package = spot.get_effective_package()
            pid = spot.get_pid()
        except Exception:
            return None
        if package != stale[0] or pid != stale[1] or not pid:
            self._stale_app = None
            return None
        return (
            f"{package} was started before this identity was applied: "
            "restart the app with Shift+R to use this identity."
        )

    def _update_notice(self) -> None:
        text = self.notice_text()
        try:
            notice = self.query_one("#identity-notice", Static)
        except Exception:
            return
        notice.update(Text(text or ""))
        notice.set_class(bool(text), "-shown")

    def _update_caption(self) -> None:
        ms = self._main_screen()
        if ms is None:
            return
        profile = self.profile
        if profile is None:
            ms.set_lens_caption(LENS_ID, title="no profile", info=None)
            return
        mode = "off"
        ident = identity_service()
        if ident is not None:
            try:
                mode = "on" if ident.config().mode == "profile" else "off"
            except Exception:
                mode = "off"
        name = profile.name or profile.id
        pal = lens_palette()
        dot = f"[{pal.ok}]● on[/]" if mode == "on" else f"[{pal.dim}]○ off[/]"
        title = f"{name} rev {profile.revision}, mode {dot}"
        if _is_launch_persona(profile.id):
            title += ", persona of this device"
        applied_at, verified_at = self._apply_times(ident, profile)
        bits = []
        if self._persona_work:
            bits.append(self._persona_work)
        elif _launch_persona():
            bits.append(f"{format_key('W')} refresh persona")
        elif getattr(profile, "world", None):
            bits.append(f"{format_key('W')} build persona")
        if applied_at:
            bits.append(f"applied {datetime.fromtimestamp(applied_at):%H:%M:%S}")
        if verified_at:
            bits.append(f"verified {datetime.fromtimestamp(verified_at):%H:%M:%S}")
        if not bits:
            bits.append("not applied yet")
        bits.append(f"{format_key('enter')} inspects")
        ms.set_lens_caption(LENS_ID, title=title, info=", ".join(bits))

    @staticmethod
    def _apply_times(ident: Any, profile: Any) -> tuple[float, float]:
        """``(applied_at, verified_at)`` of this profile on the target device,
        from the service: every apply and verify, whoever ran it (this lens,
        an app start, an earlier TUI process through the device record).
        ``0.0`` when not known.
        """
        serial = _target_serial()
        last = getattr(ident, "last_apply", None)
        if not serial or last is None:
            return 0.0, 0.0
        try:
            from sandroid.services.identity import fingerprint

            times = last(serial, fingerprint(profile))
        except Exception:
            times = None
        if not times:
            return 0.0, 0.0
        return times[0] or 0.0, times[1] or 0.0

    def failed_count(self) -> int:
        return sum(1 for r in self.rows if r.info.status == "failed")

    def _update_badge(self) -> None:
        ms = self._main_screen()
        if ms is None:
            return
        n = self.failed_count()
        ms.set_lens_badge(LENS_ID, str(n) if n else None)

    # -- selection -----------------------------------------------------------

    def selected_row(self) -> LensRow | None:
        try:
            key = self.table.current_key()
        except Exception:
            return None
        return next((r for r in self.rows if r.id == key), None)

    def select_value(self, value_id: str) -> bool:
        """Put the cursor on ``value_id`` (tests, other lenses)."""
        if value_id not in self._row_keys:
            return False
        index = self._row_keys.index(value_id)
        self.table._last_row = index
        self.table.move_cursor(row=index, animate=False)
        return True

    def _hits_of(self, row: LensRow) -> list[Any]:
        return flat_hits(row.found.hits, row.found.app)

    def selected_hit(self, row: LensRow | None = None) -> Any | None:
        row = row or self.selected_row()
        if row is None:
            return None
        hits = self._hits_of(row)
        if not hits:
            return None
        index = min(self._hit_sel.get(row.id, 0), len(hits) - 1)
        return hits[index]

    def move_hit(self, delta: int, row_id: str | None = None) -> None:
        row = next((r for r in self.rows if r.id == row_id), None) or (
            self.selected_row()
        )
        if row is None:
            return
        hits = self._hits_of(row)
        if not hits:
            return
        index = self._hit_sel.get(row.id, 0)
        self._hit_sel[row.id] = max(0, min(len(hits) - 1, index + delta))
        ms = self._main_screen()
        if ms is not None:
            ms.update_inspector(self.content_for(row))

    # -- inspector -------------------------------------------------------------

    def inspect_selected(self) -> InspectorContent | None:
        row = self.selected_row()
        if row is None:
            return None
        return self.content_for(row)

    def _signature(self, row: LensRow) -> tuple:
        info = row.info
        return (
            row.id,
            info.status,
            info.current,
            info.rendered,
            len(row.found.hits),
            row.found.app,
            self._hit_sel.get(row.id, 0),
        )

    def _follow_inspector(self) -> None:
        ms = self._main_screen()
        if ms is None or not getattr(ms, "inspector_is_open", False):
            return
        content = getattr(ms, "inspector_content", None)
        key = getattr(content, "key", None)
        if not (isinstance(key, str) and key.startswith(KEY_PREFIX)):
            return
        row = next((r for r in self.rows if KEY_PREFIX + r.id == key), None)
        if row is None:
            return
        sig = self._signature(row)
        if sig == self._inspector_sig:
            return
        ms.update_inspector(self.content_for(row))

    def content_for(self, row: LensRow) -> InspectorContent:
        c = lens_palette()
        info = row.info
        self._inspector_sig = self._signature(row)
        hits = self._hits_of(row)
        found_tab = ("Found", self._found_sections(row, hits))
        value_tab = ("Value", self._value_sections(row))
        tabs = [found_tab, value_tab] if hits else [value_tab, found_tab]
        word = STATUS_WORDS.get(info.status, info.status)
        found_words = row.found.sentence()
        subtitle = f"{escape(word)}, " + (
            f"[{c.dim}]not seen[/]"
            if found_words == "not seen"
            else f"[bold {c.warn}]{escape(found_words)}[/]"
        )
        footer = "{ } hit   J jump" if hits else "e edit"
        return InspectorContent(
            title=info.label,
            subtitle=subtitle,
            tabs=tabs,
            footer=footer,
            key=KEY_PREFIX + row.id,
            keys={
                "left_curly_bracket": lambda _tab, rid=row.id: self.move_hit(-1, rid),
                "right_curly_bracket": lambda _tab, rid=row.id: self.move_hit(1, rid),
            },
        )

    def _found_sections(self, row: LensRow, hits: list[Any]) -> list[tuple[str, Any]]:
        c = lens_palette()
        if not hits:
            service = privacy_service()
            active = False
            if service is not None:
                try:
                    active = bool(service.summary().active)
                except Exception:
                    active = False
            msg = (
                "Not seen in traffic or files yet."
                if active
                else "The privacy scan is not running: apply the profile "
                "(space) to start it."
            )
            return [("", Text(msg, style=c.dim))]
        selected = self.selected_hit(row)
        sections: list[tuple[str, Any]] = []
        app = row.found.app
        for (kind, name, sender), group in ordered_hits(row.found.hits, app):
            text = Text()
            text.append(name, "bold")
            word, token = party_word(group[0])
            text.append("   ")
            text.append(word, f"bold {getattr(c, token)}")
            if kind == "flow":
                mine = from_app(group[0], app)
                text.append("\n  sent by ")
                text.append(sender_words(sender), c.accent if mine else c.text)
                if mine:
                    text.append(", the spotlight app", c.accent)
                elif app and sender:
                    text.append(f", not {app}", c.muted)
            for hit in group:
                text.append("\n")
                self._hit_lines(text, hit, hit is selected)
            sections.append(("", text))
        return sections

    def _hit_lines(self, text: Text, hit: Any, selected: bool) -> None:
        c = lens_palette()
        when = datetime.fromtimestamp(_hit_time(hit)).strftime("%H:%M:%S")
        line = f"{when}  {where_words(hit)}"
        style = f"reverse bold {c.accent}" if selected else c.text
        text.append("  ")
        text.append(line, style)
        how = describe_transform(hit.transform)
        conf = f"{hit.confidence} confidence"
        text.append("\n    ")
        text.append(how, c.text)
        text.append(", ")
        text.append(conf, c.dim if hit.confidence == "low" else c.muted)
        extras = []
        if getattr(hit, "count", 1) and hit.count > 1:
            extras.append(f"{hit.count} times")
        if getattr(hit, "echo", False):
            extras.append("echoed back by the server")
        if getattr(hit, "direction", "") == "received":
            extras.append("received")
        if extras:
            text.append(", " + ", ".join(extras), c.muted)
        from .network_panel import append_snippet

        text.append("\n    ")
        append_snippet(
            text,
            hit.snippet,
            context=c.dim,
            match=f"bold {c.accent_text} on {c.warn}",
            unreadable=f"dim {c.dim}",
        )

    def _value_sections(self, row: LensRow) -> list[tuple[str, Any]]:
        c = lens_palette()
        info = row.info
        profile = self.profile

        def grid(pairs: list[tuple[str, Any]]) -> Table:
            table = Table.grid(padding=(0, 2))
            table.add_column(style=c.label, no_wrap=True)
            table.add_column()
            for label, value in pairs:
                if isinstance(value, Text):
                    table.add_row(label, value)
                else:
                    table.add_row(label, Text(str(value)))
            return table

        source = ""
        vs = getattr(profile, "values", {}).get(row.id) if profile else None
        if vs is not None:
            if vs.value is not None:
                source = "fixed value"
            elif vs.template is not None:
                source = f"template {vs.template}"
            elif vs.derive:
                source = f"derived ({vs.derive})"
        elif row.id in LIST_IDS and profile is not None:
            source = f"{len(getattr(profile, row.id, []) or [])} items"
        pairs: list[tuple[str, Any]] = [
            ("Profile value", info.rendered or Text("per app", style=c.dim)),
        ]
        if source:
            pairs.append(("Source", source))
        pairs.append(("Device now", info.current or Text("not read yet", style=c.dim)))
        pairs.append(("Before", info.before or Text("not recorded", style=c.dim)))
        for pkg, data in sorted((info.per_app or {}).items()):
            value = data.get("value") or data.get("desired") or ""
            status = data.get("status") or ""
            pairs.append((f"  {pkg}", f"{value} {status}".strip()))
        word = STATUS_WORDS.get(info.status, info.status)
        status = Text(word, style={"verified": c.ok, "failed": c.bad}.get(info.status))
        if info.reason:
            status.append(f", {info.reason}", c.muted)
        apply_pairs: list[tuple[str, Any]] = [
            ("Status", status),
            ("Via", info.provider),
            ("Mechanism", info.mechanism or "none"),
            ("Restart", RESTART_WORDS.get(info.restart, info.restart)),
            (
                "Apps need",
                info.permission or Text("no permission", style=c.dim),
            ),
        ]
        if info.volatile:
            apply_pairs.append(("Note", "the device forgets it on reboot"))
        markers = self._markers_of(row.id)
        marker_text = Text()
        for i, (mid, value) in enumerate(markers):
            if i:
                marker_text.append("\n")
            marker_text.append(mid, c.label)
            marker_text.append("  ")
            marker_text.append(value)
        if not markers:
            marker_text.append("not searched for (no marker)", c.dim)
        return [
            ("Value", grid(pairs)),
            ("Apply", grid(apply_pairs)),
            ("Markers", marker_text),
        ]

    def _markers_of(self, row_id: str) -> list[tuple[str, str]]:
        markers: list[Any] = []
        ident = identity_service()
        if ident is not None:
            try:
                active = ident.active_markers(load=False)
            except Exception:
                active = None
            if active:
                markers = list(active[1])
        if not markers and self.profile is not None:
            try:
                from sandroid.services.identity import markers_for

                markers = markers_for(self.profile, {})
            except Exception:
                markers = []
        return [(m.id, m.value) for m in markers if row_id_for_marker(m.id) == row_id]

    # -- jump ------------------------------------------------------------------

    def action_jump(self) -> None:
        """``J``: the selected hit's source in its own lens."""
        hit = self.selected_hit()
        if hit is None:
            self.app.notify("No hit selected (Enter shows a value's hits).", timeout=3)
            return
        ok = self.jump_to(hit)
        if ok is None:
            self.app.notify("This hit has no source to jump to.", timeout=3)
        elif ok is False:
            self.app.notify("Its source is not available any more.", timeout=3)

    def jump_to(self, hit: Any) -> bool | None:
        """Show ``hit``'s source: True done, False missing, None no target."""
        ms = self._main_screen()
        if ms is None:
            return None
        src = hit.source or {}
        if src.get("type") == "flow" and src.get("flow_id"):
            ms.switch_lens("network")
            panel = ms.lens_widget("network")
            reveal = getattr(panel, "reveal_flow", None)
            from .network_panel import flow_record_of

            # The record opens a flow the (hidden) lens has not loaded yet.
            record = flow_record_of(hit)
            if reveal is not None and reveal(str(src["flow_id"]), record=record):
                return True
            if hit.tl_seq is None:
                return False
        elif src.get("type") == "file" and src.get("device_path"):
            ms.switch_lens("files")
            panel = ms.lens_widget("files")
            reveal = getattr(panel, "reveal", None)
            if reveal is not None and reveal(
                str(src["device_path"]), version=src.get("version")
            ):
                return True
            if hit.tl_seq is None:
                return False
        if hit.tl_seq is None:
            return None
        ms.switch_lens("timeline")
        self._select_timeline(int(hit.tl_seq), tries=6)
        return True

    def _select_timeline(self, seq: int, tries: int) -> None:
        """Select timeline line ``seq``; the lens may still be loading."""
        ms = self._main_screen()
        panel = ms.lens_widget("timeline") if ms is not None else None
        select = getattr(panel, "select_seq", None) or getattr(
            panel, "_select_seq", None
        )
        if select is not None:
            try:
                if select(seq):
                    return
            except Exception:
                logger.debug("identity lens: timeline select failed", exc_info=True)
        if tries > 0:
            self.set_timer(0.5, lambda: self._select_timeline(seq, tries - 1))
        else:
            self.app.notify("That timeline line is not loaded.", timeout=3)

    # -- filter ------------------------------------------------------------------

    def action_filter(self) -> None:
        field = self.query_one("#identity-filter", Input)
        field.value = self._filter
        field.set_class(True, "-shown")
        field.focus()
        field.cursor_position = len(field.value)

    def set_filter(self, text: str) -> None:
        self._filter = text.strip()
        self._render_rows()

    def close_filter(self, clear: bool = False) -> None:
        field = self.query_one("#identity-filter", Input)
        if clear:
            self.set_filter("")
        field.set_class(False, "-shown")
        self.table.focus()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "identity-filter" and event.input.has_class("-shown"):
            event.stop()
            self.set_filter(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "identity-filter":
            event.stop()
            self.set_filter(event.value)
            self.close_filter()

    def handle_escape(self) -> bool:
        """Esc (MainScreen): close the filter input, else clear the filter."""
        try:
            field = self.query_one("#identity-filter", Input)
        except Exception:
            return False
        if field.has_class("-shown"):
            self.close_filter(clear=True)
            return True
        if self._filter:
            self.set_filter("")
            return True
        return False

    # -- device actions (workers) ----------------------------------------------

    def _run_bg(
        self,
        fn: Callable[[], Any],
        done: Callable[[Any], None],
        group: str = "identity-device",
    ) -> None:
        """Run ``fn`` in a thread worker; ``done(result | exception)`` on the UI."""

        def work() -> None:
            try:
                result = fn()
            except Exception as exc:
                result = exc
            if not self._ui.post(done, result):
                logger.debug("identity lens: result dropped (not mounted)")

        self.run_worker(work, thread=True, exclusive=False, group=group)

    def _refresh_header(self) -> None:
        ms = self._main_screen()
        refresh = getattr(ms, "refresh_privacy_indicator", None)
        if refresh is not None:
            try:
                refresh()
            except Exception:
                pass

    def _require_profile(self) -> bool:
        if self.profile is None:
            self.app.notify("No identity profile yet: P creates one.", timeout=4)
            return False
        return True

    def action_apply(self) -> None:
        """``space``: plan on the device, ask before a framework restart, apply."""
        if not self._require_profile():
            return
        if self._busy:
            self.app.notify("The identity profile is being applied.", timeout=3)
            return
        ident = identity_service()
        if ident is None:
            return
        try:
            errors = [i for i in ident.validate(self.profile) if i.severity == "error"]
        except Exception:
            errors = []
        if errors:
            self.app.notify(
                f"The profile has errors: {errors[0].path}: {errors[0].message}",
                severity="error",
                timeout=6,
                markup=False,  # paths like values[0] are not markup tags
            )
            return
        serial = _target_serial()
        if not serial:
            self.app.notify("No device connected (D selects one).", timeout=4)
            return
        package = None
        spot = _spotlight()
        if spot is not None:
            try:
                package = spot.get_effective_package()
            except Exception:
                package = None
        try:
            cfg = ident.config()
            mode_off = cfg.mode != "profile"
            policy = cfg.restart
        except Exception:
            mode_off, policy = False, "ask"
        self._busy = True
        _set_applying(True)
        self._refresh_header()

        def plan() -> Any:
            if mode_off:
                ident.set_active(mode="profile")
            result = ident.plan(serial, package)
            # Only a plan with SIM values waiting needs to know whether
            # Sandroid can restart the emulator (adb and host reads).
            waiting = any(waits_for_emulator(i) for i in result.infos.values())
            relaunch = _relaunch_info(serial) if waiting else (False, "", None)
            return result, relaunch

        def planned(outcome: Any) -> None:
            _set_applying(False)
            if isinstance(outcome, Exception):
                self._busy = False
                self._refresh_header()
                self._failed("Planning the identity apply failed", outcome)
                return
            result, (can_restart, note, options) = outcome
            if mode_off:
                self.app.notify("Identity mode is on now.", timeout=3)
            self._statuses = {i.id: i for i in result.infos.values()}
            self.refresh_data()
            choice = apply_levels(
                result,
                can_restart_emulator=can_restart and policy != "never",
                emulator_note=note,
            )
            if not choice.levels:
                self._start_apply(serial, package, None)
                return
            if policy == "never":
                self._start_apply(serial, package, False)
                return
            if policy == "always" and choice.level(LEVEL_EMULATOR) is None:
                self._start_apply(serial, package, None)
                return
            self._ask_level(choice, serial, package, options)

        self._run_bg(plan, planned)

    def _ask_level(
        self,
        choice: ApplyChoice,
        serial: str,
        package: str | None,
        options: Any = None,
    ) -> None:
        """Ask how far the apply goes (restart the emulator / Android / none)."""
        name = self.profile.id if self.profile is not None else "the profile"

        def chosen(key: str | None) -> None:
            if key == LEVEL_EMULATOR:
                self._restart_emulator_and_apply(serial, package, options)
            elif key == LEVEL_ANDROID:
                self._start_apply(serial, package, True)
            elif key == LEVEL_LIVE:
                self._start_apply(serial, package, False)
            else:
                self._busy = False
                self._refresh_header()
                self.app.notify("Apply cancelled.", timeout=3)

        self.app.push_screen(
            ApplyLevelModal(f"Apply identity profile {name} on {serial}", choice),
            chosen,
        )

    def _start_apply(
        self, serial: str, package: str | None, allow_restart: bool | None
    ) -> None:
        ident = identity_service()
        if ident is None:
            self._busy = False
            return
        self._busy = True
        _set_applying(True)
        self._refresh_header()

        def apply() -> Any:
            return ident.apply(serial, package, allow_restart=allow_restart)

        self._run_bg(apply, lambda result: self._applied(package, result))

    def _applied(self, package: str | None, result: Any) -> None:
        """UI thread: an apply finished (``result`` is the plan or the error)."""
        _set_applying(False)
        self._busy = False
        self._refresh_header()
        if isinstance(result, Exception):
            self._failed("Applying the identity profile failed", result)
            self.refresh_data()
            return
        self._statuses = {i.id: i for i in result.infos.values()}
        self._note_running_app(package)
        counts: dict[str, int] = {}
        for info in result.infos.values():
            word = STATUS_WORDS.get(info.status, info.status)
            counts[word] = counts.get(word, 0) + 1
        summary = ", ".join(f"{n} {w}" for w, n in sorted(counts.items()))
        waiting = pending_words(result.infos.values())
        failed = counts.get("failed", 0)
        self.app.notify(
            f"Identity profile applied: {summary}."
            + (f" {waiting[0].upper()}{waiting[1:]}." if waiting else ""),
            severity="warning" if failed else "information",
            timeout=8 if waiting else 5,
        )
        self.refresh_data()

    def _restart_emulator_and_apply(
        self, serial: str, package: str | None, options: Any = None
    ) -> None:
        """Restart the emulator through the Devices screen's controller (its
        SIM is set at the launch; a persona stays the persona), wait for the
        boot and the device preparation, then apply with the Android restart
        allowed.

        ``options`` are the cold-boot launch options from
        :func:`_relaunch_info`: the emulator comes back with its current disk
        (apps and data stay), never from the quick-boot snapshot. They are
        not remembered as the AVD's options. The guest's writes are flushed
        (``sync``) before the emulator is stopped.
        """
        controller = getattr(self.app, "_device_controller", None)
        restart = getattr(controller, "restart_emulator", None)
        ident = identity_service()
        if restart is None or ident is None or options is None:
            self._busy = False
            self._refresh_header()
            self.app.notify("Emulator restarts are not available here.", timeout=5)
            return
        from sandroid.core import device_prep

        before = device_prep.last_result(serial)
        failure: list[str] = []
        self._busy = True
        _set_applying(True)
        self._refresh_header()

        def launched(ok: bool, message: str) -> None:
            if not ok:
                failure.append(message)

        def ready(ok: bool) -> None:
            if not self.is_mounted:
                _set_applying(False)
                return
            if not ok:
                self._applied(
                    package,
                    RuntimeError(
                        failure[0] if failure else "the emulator did not finish booting"
                    ),
                )
                return

            def apply() -> Any:
                _wait_prepared_after(serial, before)
                return ident.apply(serial, package, allow_restart=True)

            self._run_bg(apply, lambda result: self._applied(package, result))

        def synced(result: Any) -> None:
            if isinstance(result, Exception):
                self._applied(package, result)
                return
            try:
                restart(
                    serial,
                    options,
                    on_done=launched,
                    on_ready=ready,
                    remember=False,
                )
            except Exception as exc:
                self._applied(package, exc)

        self.app.notify(
            f"Restarting {serial} from its current disk, then applying the "
            "identity profile…",
            timeout=5,
        )
        self._run_bg(lambda: _flush_guest(serial), synced)

    def _note_running_app(self, package: str | None) -> None:
        """Remember the spotlight app if it ran during the apply (notice)."""
        spot = _spotlight()
        if spot is None or not package:
            self._stale_app = None
            return
        try:
            pid = spot.get_pid()
            current = spot.get_effective_package()
        except Exception:
            pid, current = None, None
        self._stale_app = (package, pid) if pid and current == package else None

    def action_verify(self) -> None:
        """``v``: read the device back and refresh the statuses."""
        if not self._require_profile():
            return
        ident = identity_service()
        serial = _target_serial()
        if ident is None:
            return
        if not serial:
            self.app.notify("No device connected (D selects one).", timeout=4)
            return

        def done(result: Any) -> None:
            if isinstance(result, Exception):
                self._failed("Verify failed", result)
                return
            # The service's statuses: a verify that read while an apply ran
            # is not published, and must not replace the apply's result here.
            current = ident.statuses()
            infos = current or list(result.infos.values())
            self._statuses = {i.id: i for i in infos}
            self.app.notify("Identity values read back from the device.", timeout=3)
            self.refresh_data()

        self.app.notify("Reading the identity values from the device…", timeout=2)
        self._run_bg(lambda: ident.verify(serial), done)

    def _failed(self, what: str, exc: Exception) -> None:
        logger.info(f"identity lens: {what}: {exc}")
        self.app.notify(f"{what}: {exc}", severity="error", timeout=6, markup=False)

    # -- persona (build / refresh, workers) -----------------------------------

    def action_persona(self) -> None:
        """``W``: build the persona on a device without one, else refresh it."""
        if _launch_persona():
            self.action_refresh_persona()
        else:
            self.action_build_persona()

    def _persona_target(self) -> str | None:
        """The emulator a persona action runs on (notifies why not)."""
        if self._persona_work:
            self.app.notify(f"Busy: {self._persona_work}.", timeout=3)
            return None
        serial = _target_serial()
        if not serial:
            self.app.notify("No device connected (D selects one).", timeout=4)
            return None
        if not serial.startswith("emulator-"):
            self.app.notify("Personas live on emulators only.", timeout=4)
            return None
        return serial

    def action_build_persona(self) -> None:
        """``W`` (no persona on the device): build the profile's persona here."""
        if not self._require_profile():
            return
        profile = self.profile
        if not getattr(profile, "world", None):
            self.app.notify(
                "This profile has no world section (phone contents): add one "
                "to build a persona.",
                severity="warning",
                timeout=6,
            )
            return
        serial = self._persona_target()
        if serial is None:
            return
        pid = profile.id
        from sandroid.tui.modals.confirm_modal import ConfirmModal

        def confirmed(yes: bool | None) -> None:
            if yes:
                self._run_persona(serial, pid, build=True)

        self.app.push_screen(
            ConfirmModal(
                title=f"Build persona {pid} on {serial}?",
                message="Seeds the phone contents (contacts, SMS, calls, "
                "calendar, photos, files; offline for about a minute), applies "
                "the identity (Android restarts) and saves a persona snapshot "
                "(about 3 GB). The device should run a clean base such as "
                "clean_8g.",
                yes_label="Build persona",
                no_label="Cancel",
            ),
            confirmed,
        )

    def action_refresh_persona(self) -> None:
        """``W`` (a persona on the device): bring it up to its profile."""
        serial = self._persona_target()
        if serial is None:
            return
        pid = _launch_persona()
        if not pid:
            return
        self._run_persona(serial, pid, build=False)

    def _run_persona(self, serial: str, pid: str, *, build: bool) -> None:
        verb = "Building" if build else "Refreshing"
        self._persona_work = f"{verb.lower()} persona {pid}"
        self._update_caption()

        def progress(step: str, done: int, total: int) -> None:
            text = f"{verb.lower()} persona {pid}: {step} {done} of {total}"
            self._ui.post(self._persona_progress, text)

        def work() -> Any:
            from sandroid.world import persona

            if build:
                return persona.build_persona(
                    serial, pid, progress=progress, rebuild=True
                )
            return persona.refresh_persona(serial, pid, progress=progress)

        def done(result: Any) -> None:
            self._persona_work = ""
            if isinstance(result, Exception):
                self._failed(f"{verb} persona {pid} failed", result)
            elif build:
                save = getattr(result, "save", None)
                where = save.name if save is not None else result.snapshot
                self.app.notify(
                    f"Persona {pid} built and saved as {where}.",
                    timeout=6,
                    markup=False,
                )
            else:
                self.app.notify(result.words() + ".", timeout=6)
            self.refresh_data()

        self.app.notify(f"{verb} persona {pid} in the background…", timeout=3)
        self._run_bg(work, done, group="identity-persona")

    def _persona_progress(self, text: str) -> None:
        if self._persona_work:
            self._persona_work = text
            self._update_caption()

    # -- library actions (local files, UI thread) ---------------------------

    def action_edit(self) -> None:
        """``e``: edit the selected value (a plain value or a template)."""
        if not self._require_profile():
            return
        row = self.selected_row()
        if row is None:
            return
        if row.id in LIST_IDS:
            self.app.notify(
                "Contacts, SMS and calls are edited in the profile file "
                "(X exports it, I imports it back).",
                timeout=5,
            )
            return
        profile = self.profile
        vs = profile.values.get(row.id)
        if vs is None:
            return
        if vs.value is not None:
            default = vs.value
        elif vs.template is not None:
            default = vs.template
        else:
            default = ""
        derived = vs.derive is not None and vs.value is None and vs.template is None
        message = (
            "A plain value, or a template with {token}, {digits:N}, {hex:N}, "
            "{luhn}, {uuid} or an owner field: {owner.first}, {owner.last}, "
            "{owner.phone}, {owner.email}."
        )
        if derived:
            message += " Empty keeps it derived per app."
        ident = identity_service()

        def apply_text(target: Any, text: str) -> None:
            spec = target.values[row.id]
            if not text.strip():
                if not derived:
                    raise ValueError("a value is needed")
                return
            if "{" in text or "}" in text:
                spec.template, spec.value = text, None
            else:
                spec.value, spec.template = text, None
            spec.derive = None

        def validate(text: str) -> str | None:
            if not text.strip() and not derived:
                return "A value is needed."
            try:
                draft = profile.copy()
            except Exception:
                draft = None
            if draft is None or ident is None:
                return None
            try:
                apply_text(draft, text)
            except Exception as exc:
                return str(exc)
            for issue in ident.validate(draft):
                if issue.severity != "error":
                    continue
                if issue.path == f"values.{row.id}" or (
                    issue.path.startswith("values.") and row.id in issue.message
                ):
                    return issue.message
            return None

        def done(text: Any) -> None:
            if text is None or ident is None:
                return
            if not text.strip() and derived:
                return
            try:
                apply_text(profile, text)
                saved = ident.save(profile)
            except Exception as exc:
                self._failed("Saving the profile failed", exc)
                return
            self._statuses.pop(row.id, None)
            self.profile = saved
            self.app.notify(
                f"Saved {row.info.label} (revision {saved.revision}); "
                "space applies it.",
                timeout=4,
            )
            self.refresh_data()

        self.app.push_screen(
            ValueEditModal(
                title=f"Edit {row.info.label}",
                message=message,
                default=default,
                validate=validate,
            ),
            done,
        )

    def action_regenerate(self) -> None:
        """``R``: fresh token and seed for every value (asks first)."""
        if not self._require_profile():
            return
        from sandroid.tui.modals.confirm_modal import ConfirmModal

        profile = self.profile
        ident = identity_service()

        def done(ok: Any) -> None:
            if not ok or ident is None:
                return
            try:
                ident.regenerate(profile.id)
            except Exception as exc:
                self._failed("Regenerating failed", exc)
                return
            self._statuses.clear()
            self.app.notify(
                "New values generated; space applies them (the old ones are "
                "removed from the device).",
                timeout=5,
            )
            self.reload()

        self.app.push_screen(
            ConfirmModal(
                title="Regenerate identity values",
                message=(
                    f"Give every value of '{profile.name or profile.id}' a new "
                    "token and seed? The old values are removed from the "
                    "device at the next apply."
                ),
                yes_label="Regenerate",
                no_label="Cancel",
                guard_typing=True,
            ),
            done,
        )

    def action_toggle_mode(self) -> None:
        """``M``: identity mode on / off."""
        ident = identity_service()
        if ident is None:
            return
        try:
            on = ident.config().mode == "profile"
            ident.set_active(mode="off" if on else "profile")
        except Exception as exc:
            self._failed("Changing the identity mode failed", exc)
            return
        self.app.notify(
            "Identity mode off: apps start with the device's own values."
            if on
            else "Identity mode on: space applies the profile.",
            timeout=4,
        )
        self.reload()
        self._refresh_header()

    def action_toggle_scan(self) -> None:
        """``A``: the privacy scan automatic (live flows and files) or by
        hand only (``N``); persists ``identity.scan``.
        """
        try:
            from sandroid.services import privacy_scan as mod

            manual = mod.scan_mode() == "manual"
            mod.set_scan_mode("auto" if manual else "manual")
        except Exception as exc:
            self._failed("Changing the scan mode failed", exc)
            return
        self.app.notify(
            "Auto scan on: flows and the files the monitor sees are scanned."
            if manual
            else "Auto scan off: nothing is scanned until N scans now.",
            timeout=4,
        )
        self._refresh_header()

    def action_scan_now(self) -> None:
        """``N``: scan the session's flows and kept files again, plus the
        spotlight app's data (``rescan``; in the background).
        """
        service = privacy_service()
        if service is None or not getattr(service, "is_active", False):
            self.app.notify(
                "No identity profile is active: nothing to scan.", timeout=4
            )
            return
        try:
            started = bool(
                service.rescan(
                    serial=_target_serial(), package=_spotlight_package() or None
                )
            )
        except Exception as exc:
            self._failed("Scanning failed", exc)
            return
        self.app.notify(
            "Scanning the session's flows and files in the background…"
            if started
            else "Nothing to scan yet.",
            timeout=4,
        )

    def action_profiles(self) -> None:
        """``P``: switch / create / duplicate / rename / delete profiles."""
        from sandroid.tui.modals.selection_modal import SelectionModal

        ident = identity_service()
        if ident is None:
            return
        try:
            infos = ident.list_profiles()
        except Exception:
            infos = []
        try:
            active = str(ident.config().profile or "")
        except Exception:
            active = ""
        options: list[tuple[str, str, str]] = []
        for info in infos:
            if info.error:
                continue
            tag = "   (active)" if info.id == active else ""
            if getattr(info, "notice", ""):
                tag += "   (older format, read as it is)"
            options.append(
                ("use", info.id, f"Use {info.name or info.id}  [{info.id}]{tag}")
            )
        try:
            presets = ident.builtins()
        except Exception:
            presets = []
        if not presets:
            try:
                from sandroid.services.device_settings_service import (
                    COUNTRY_PRESETS,
                )

                presets = [(k, v.name) for k, v in COUNTRY_PRESETS.items()]
            except Exception:
                presets = [("de", "Germany")]
        for key, name in presets:
            options.append(("new", key, f"New profile from preset: {name}"))
        if active:
            options += [
                ("duplicate", active, f"Duplicate '{active}'"),
                ("rename", active, f"Rename '{active}'…"),
                ("delete", active, f"Delete '{active}'…"),
            ]

        def chosen(choice: Any) -> None:
            if not choice:
                return
            self._profile_choice(choice[0], choice[1])

        self.app.push_screen(
            SelectionModal(
                title="Identity profiles",
                options=options,
                message="Type to filter; enter picks.",
                display_func=lambda o: o[2],
                markup=False,  # ids like [mara-de] are not markup tags
            ),
            chosen,
        )

    def _notify_active(self, text: str, active: str) -> None:
        """Toast a new active profile; on a persona emulator, say that the
        emulator keeps its persona (space applies the persona there).
        """
        persona = _launch_persona()
        if persona and persona != active:
            first = text.removesuffix("; space applies it.").rstrip(".")
            self.app.notify(
                f"{first}. This emulator keeps {persona}, the persona it "
                "holds; other devices use the new profile.",
                timeout=5,
            )
        else:
            self.app.notify(text, timeout=4)

    def _profile_choice(self, action: str, arg: str) -> None:
        from sandroid.tui.modals.confirm_modal import ConfirmModal

        ident = identity_service()
        if ident is None:
            return
        try:
            if action == "use":
                ident.set_active(profile_id=arg)
                self._switched_to(arg)
                self._notify_active(f"Active identity profile: {arg}.", arg)
            elif action == "new":
                profile = ident.create(arg)
                ident.set_active(profile_id=profile.id)
                self._switched_to(profile.id)
                self._notify_active(
                    f"Created profile '{profile.id}'; space applies it.", profile.id
                )
            elif action == "duplicate":
                profile = ident.duplicate(arg)
                ident.set_active(profile_id=profile.id)
                self._switched_to(profile.id)
                self._notify_active(f"Duplicated as '{profile.id}'.", profile.id)
            elif action == "rename":

                def renamed(name: Any) -> None:
                    if not name or not str(name).strip():
                        return
                    try:
                        ident.rename(arg, str(name).strip())
                    except Exception as exc:
                        self._failed("Renaming failed", exc)
                        return
                    self.reload()

                current = self.profile.name if self.profile is not None else arg
                self.app.push_screen(
                    InputModal(
                        title="Rename identity profile",
                        message="The display name (the id stays).",
                        default=current,
                        select_all=True,
                    ),
                    renamed,
                )
                return
            elif action == "delete":

                def deleted(ok: Any) -> None:
                    if not ok:
                        return
                    try:
                        was_active = ident.config().profile == arg
                        ident.delete(arg)
                        fallback = _fallback_profile(ident, arg) if was_active else ""
                        if was_active:
                            ident.set_active(profile_id=fallback)
                    except Exception as exc:
                        self._failed("Deleting failed", exc)
                        return
                    # N5-B2: the lens follows another profile instead of
                    # the first-run "no profile yet" text.
                    self._switched_to(fallback)
                    if fallback:
                        self._notify_active(
                            f"Deleted '{arg}'. Active identity profile: {fallback}.",
                            fallback,
                        )
                    elif was_active:
                        self.app.notify(
                            f"Deleted '{arg}'. No active identity profile now.",
                            timeout=4,
                        )
                    self.reload()
                    self._refresh_header()

                self.app.push_screen(
                    ConfirmModal(
                        title="Delete identity profile",
                        message=f"Delete the profile file '{arg}'? Session "
                        "records of earlier applies stay.",
                        yes_label="Delete",
                        no_label="Cancel",
                        guard_typing=True,
                    ),
                    deleted,
                )
                return
        except Exception as exc:
            self._failed("Profile action failed", exc)
            return
        self.reload()
        self._refresh_header()

    def action_import_profile(self) -> None:
        """``I``: import a profile file into the library."""
        ident = identity_service()
        if ident is None:
            return

        def done(path: Any) -> None:
            if not path or not str(path).strip():
                return
            try:
                pid, outcome = ident.import_profile(
                    Path(str(path).strip()).expanduser()
                )
            except Exception as exc:
                self._failed("Import failed", exc)
                return
            words = {
                "imported": f"Imported '{pid}'.",
                "renamed": f"Imported as '{pid}' (another profile had that id).",
                "identical": f"Already in the library as '{pid}'.",
            }.get(outcome, f"Imported '{pid}'.")
            self.app.notify(words + " P switches to it.", timeout=5)
            self.reload()

        self.app.push_screen(
            InputModal(
                title="Import identity profile",
                message="Path of a profile file (.yaml, or an older .toml).",
                default=str(Path.cwd()) + "/",
            ),
            done,
        )

    def action_export_profile(self) -> None:
        """``X``: copy the profile file to a folder or file."""
        if not self._require_profile():
            return
        ident = identity_service()
        profile = self.profile
        if ident is None:
            return

        def done(path: Any) -> None:
            if not path or not str(path).strip():
                return
            try:
                target = ident.export_profile(
                    profile.id, Path(str(path).strip()).expanduser()
                )
            except Exception as exc:
                self._failed("Export failed", exc)
                return
            self.app.notify(f"Exported to {target}.", timeout=5, markup=False)

        self.app.push_screen(
            InputModal(
                title="Export identity profile",
                message="A folder or a file name.",
                default=str(Path.cwd()) + "/",
            ),
            done,
        )


def _fallback_profile(ident: Any, deleted: str) -> str:
    """The profile to make active after ``deleted`` (the active one) was
    deleted: the persona the target device holds when it is in the library,
    else the first readable profile; ``""`` when none is left.
    """
    try:
        ids = [
            info.id
            for info in ident.list_profiles()
            if not info.error and info.id != deleted
        ]
    except Exception:
        return ""
    persona = _launch_persona()
    if persona in ids:
        return persona
    return ids[0] if ids else ""


def _read_library(ident: Any) -> tuple[int, Any, str]:
    """``(profiles in the library, the target device's profile, error)``
    (worker thread). The device's profile is the persona Sandroid launched
    it as, else the active profile (also with identity mode off: the lens
    still shows and edits it).
    """
    try:
        count = len(ident.list_profiles())
    except Exception:
        count = 0
    profile_id = _device_profile_id(ident)
    profile, error = None, ""
    if profile_id:
        try:
            profile = ident.load(profile_id)
        except Exception as exc:
            error = f"{profile_id}: {exc}"
    try:
        ident.active_markers()  # reads the session's frozen record once
    except Exception:
        logger.debug("identity lens: active markers failed", exc_info=True)
    return count, profile, error


def _text_sig(text: Text) -> tuple:
    return (text.plain, str(text.style), tuple(text.spans))


#: Symbols the TUI must not show (plain words only).
_SYMBOLS_RE = re.compile(r"[<>=|{}\[\]*]")
_WORDS = (
    (re.compile(r"\s*>=\s*0\b"), " 0 or more"),
    (re.compile(r"\s*>\s*0\b"), " above 0"),
    (re.compile(r"\s*<=\s*"), " at most "),
    (re.compile(r"\s*>=\s*"), " at least "),
)


def plain_world_message(message: str) -> str:
    """A world module message in plain words for the lens: comparison
    symbols become words, a tuple of choices becomes "a, b or c". When a
    symbol is left, it says which key has a problem instead.
    """
    text = _oneline(message).strip()
    for pattern, words in _WORDS:
        text = pattern.sub(words, text)

    def choices(match: re.Match[str]) -> str:
        items = re.findall(r"'([^']*)'", match.group(0))
        return (
            ", ".join(items[:-1]) + " or " + items[-1]
            if len(items) > 1
            else (items[0] if items else "")
        )

    text = re.sub(r"\(\s*'[^()]*'\s*,?\s*\)", choices, text)
    text = re.sub(r"'([^'<>]*)'", r"\1", text)
    if _SYMBOLS_RE.search(text):
        key = re.search(r"\bworld (?:spec )?(\w+)", text)
        what = key.group(1) if key else "its settings"
        return f"the world module reports a problem with {what}"
    return text


def _oneline(text: str) -> str:
    return str(text).replace("\r", " ").replace("\n", " ").replace("\t", " ")


__all__ = [
    "LENS_ID",
    "Found",
    "IdentityLens",
    "IdentityTable",
    "ValueEditModal",
    "apply_in_progress",
    "describe_transform",
    "flat_hits",
    "from_app",
    "group_hits",
    "ordered_hits",
    "part_words",
    "plain_world_message",
    "privacy_indicator",
    "row_id_for_marker",
    "sender_of",
    "sender_words",
]
