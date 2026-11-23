"""One pull core for watched files and quick looks (no UI).

Every pull of a device file into the session's evidence goes through here:
the Files lens watch pulls (``u``/``U``, auto-pull on change, first version,
session start), Rewind's role pulls, the quick look (``v``), the AI tools
(``get_file_diff``, ``read_device_files``) and the privacy scan's probes of
files the monitor saw being written (:func:`pull_privacy_probe`).

:func:`pull_version` keeps a new version of a watched file
(``files/<package>/<path>/vNNN_HH-MM-SS/`` with ``acquisition.json``,
``diff.json`` and ``diff.txt``, see :mod:`sandroid.core.watchlist_store`), or
one ``checks.jsonl`` line when the on-device hashes (or the pulled bytes)
equal the newest version's. :func:`pull_quicklook` replaces the file's one
quick-look copy. Both write a ``files/pull`` (or ``files/check``)
session-timeline line, identify the file type (``file_inspect.identify``)
and fire the pull signal (:func:`watchlist_store.notify_pull`) so the Files
lens updates its row, whoever pulled. Every successful quick look is also
handed to the privacy scan (``privacy_scan.submit_quicklook``), which scans
its own hard-linked copy, never the shared one the next look replaces.

:func:`pull_privacy_probe` is the privacy scan's lightweight pull: device
facts first (unchanged content and oversized files are not pulled), then a
copy into a private folder the caller owns; no version, no quick-look copy,
no timeline line, no pull signal (the scan promotes a copy with profile
values to the quick-look copy itself).

The device is reached through a :class:`PullAccess` (pull one file, stat +
sha256sum, folder test, clock sample, serial): the Files lens builds one
whose members look its static helpers up at call time (tests patch them),
the AI tools use :func:`default_access` inside ``Adb.targeting(serial)``.
Nothing here imports the TUI.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import shlex
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sandroid.core import file_inspect, watchlist_store

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

#: SQLite files that belong to a database: pulled with it (a WAL-mode write
#: only touches ``-wal`` until a checkpoint). ``-shm`` is left out on
#: purpose: it changes on every read.
SQLITE_COMPANIONS = watchlist_store.SQLITE_COMPANIONS

#: Outcome kinds of :func:`pull_version` / :func:`pull_quicklook`.
KIND_VERSION = "version"  #: a new version was kept
KIND_CHECK = "check"  #: no change: one checks.jsonl line, no copy
#: The file is not on the device: a Rewind role, or an automatic pull
#: (:data:`AUTOMATIC_TRIGGERS`) of a file gone again before the pull.
KIND_ABSENT = "absent"
KIND_QUICKLOOK = "quicklook"  #: the quick-look copy was replaced
KIND_ERROR = "error"  #: the pull failed (nothing kept)

#: Outcome kinds of :func:`pull_privacy_probe` (besides ``absent`` / ``error``).
PROBE_PULLED = "pulled"  #: copied into the caller's folder
PROBE_UNCHANGED = "unchanged"  #: the device content was already scanned
PROBE_TOO_BIG = "too-big"  #: the file (+ -wal/-journal) is over the cap

#: Pulls Sandroid starts on its own (auto-pull on change, the privacy
#: scan, session-start baseline). A file such a pull no longer finds
#: (an atomic write's ``.bak`` / ``.tmp``, a file deleted or renamed away
#: within the quiet period) is a fact, not a failure: a ``KIND_ABSENT``
#: outcome and no timeline line. A pull someone asked for (``manual``,
#: ``watch``, ``ai``, the quick look) still reports it, in plain words.
AUTOMATIC_TRIGGERS = frozenset({"auto", "privacy", "session-start"})

#: The error / row text of a pull that found no file on the device.
NOT_ON_DEVICE = "not on the device (deleted or moved away); nothing pulled"

#: The row text of a kept version whose content did not change.
BYTES_ONLY_DETAIL = "Bytes changed (kept as a version), but no change in the content."


# ---------------------------------------------------------------------------
# device access
# ---------------------------------------------------------------------------


def _adb():
    from sandroid.core.adb import Adb

    return Adb


def _pull_serial() -> str | None:
    """The device a pull on this thread talks to (the adb target, pinned
    per thread by ``Adb.targeting``): the ``dev`` of its timeline line.
    """
    try:
        return _adb().get_target_device()
    except Exception:
        return None


def device_facts(paths: list[str], adb: Any = None) -> dict[str, dict]:
    """mtime, size and sha256 of ``paths`` ON THE DEVICE (one adb call).

    Runs ``stat`` + ``sha256sum`` in one device shell (as root: adbd runs
    as root on the analysis AVDs, the same requirement as pulling
    ``/data/data``). Every path is quoted for the device shell and the
    whole command once more for the host shell. A missing companion just
    has no entry; any failure returns ``{}`` (the record says so).

    Args:
        paths: Device paths.
        adb: The ``Adb`` class to use (default: :class:`sandroid.core.adb.Adb`).
    """
    from sandroid.core.adb_utils import device_shell_command, quiet_adb_warnings

    quoted = " ".join(shlex.quote(p) for p in paths)
    script = f"stat -c '%Y %s %n' {quoted} 2>/dev/null; sha256sum {quoted} 2>/dev/null"
    try:
        with quiet_adb_warnings():
            stdout, _stderr = (adb or _adb()).send_adb_command(
                device_shell_command(script)
            )
    except Exception:
        logger.debug("Watch pull: device stat/sha256sum failed", exc_info=True)
        return {}
    return parse_device_facts(stdout if isinstance(stdout, str) else "")


def device_is_dir(path: str, adb: Any = None) -> bool:
    """``path`` is a folder on the device (one adb call; ``False`` when it
    cannot be told).
    """
    from sandroid.core.adb_utils import device_shell_command, quiet_adb_warnings

    script = f"[ -d {shlex.quote(path)} ] && echo SDROID_IS_DIR"
    try:
        with quiet_adb_warnings():
            stdout, _stderr = (adb or _adb()).send_adb_command(
                device_shell_command(script)
            )
    except Exception:
        return False
    return "SDROID_IS_DIR" in (stdout if isinstance(stdout, str) else "")


def device_stat(paths: list[str], adb: Any = None) -> dict[str, dict] | None:
    """Size and type of ``paths`` on the device, without reading them (one
    adb call): ``{path: {"size": int, "type": "regular file" | ...}}``; a
    missing path has no entry. ``None`` when the device did not answer.

    Symlinks are followed (``stat -L``, as the pull follows them): a link
    to a regular file is a regular file, a link to a folder a directory,
    a dangling link missing.
    """
    from sandroid.core.adb_utils import device_shell_command, quiet_adb_warnings

    quoted = " ".join(shlex.quote(p) for p in paths)
    script = f"stat -L -c '%s|%F|%n' {quoted} 2>/dev/null; echo SDROID_STAT_DONE"
    try:
        with quiet_adb_warnings():
            stdout, _stderr = (adb or _adb()).send_adb_command(
                device_shell_command(script)
            )
    except Exception:
        logger.debug("Watch pull: device stat failed", exc_info=True)
        return None
    text = stdout if isinstance(stdout, str) else ""
    if "SDROID_STAT_DONE" not in text:
        return None
    out: dict[str, dict] = {}
    for raw in text.splitlines():
        parts = raw.strip().split("|", 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[2] in paths:
            out[parts[2]] = {"size": int(parts[0]), "type": parts[1]}
    return out


def device_clock_sample() -> dict | None:
    """The device clock sample recorded with a pull (``device_clock``:
    ``off_wall``, ``off_mono``, ``rtt_ms``, ...; a sample younger than
    10 s is reused, see :func:`sandroid.core.device_clock.current`).
    """
    try:
        from sandroid.core import device_clock

        return device_clock.current()
    except Exception:
        logger.debug("Watch pull: device clock sample failed", exc_info=True)
        return None


def _default_pull(remote: str, local: str) -> Any:
    from sandroid.services import get_file_extraction_service

    return get_file_extraction_service().pull_file(remote, local)


@dataclass(frozen=True)
class PullAccess:
    """How a pull reaches the device.

    Attributes:
        pull_file: ``(device path, local path) -> result`` with ``.success``
            and ``.error`` (``FileExtractionService.pull_file``).
        facts: ``[device paths] -> {path: {mtime, size, sha256}}``
            (:func:`device_facts`).
        is_dir: ``device path -> bool`` (:func:`device_is_dir`).
        clock: ``() -> device_clock sample or None``.
        serial: ``() -> serial`` of the device pulled from (timeline ``dev``,
            the record's ``serial``).
        should_stop: ``() -> reason or None``, checked between the steps
            (the AI tools: Ctrl+X, the tool deadline, a WORLD lease); a
            reason stops the pull with nothing kept.
    """

    pull_file: Callable[[str, str], Any] = _default_pull
    facts: Callable[[list[str]], dict[str, dict]] = device_facts
    is_dir: Callable[[str], bool] = device_is_dir
    clock: Callable[[], dict | None] = device_clock_sample
    serial: Callable[[], str | None] = _pull_serial
    should_stop: Callable[[], str | None] | None = None


def default_access(
    should_stop: Callable[[], str | None] | None = None,
) -> PullAccess:
    """The normal device access (``FileExtractionService.pull_file``, the
    adb target). Run inside ``Adb.targeting(serial)`` to pin every step
    (pull, stat + sha256sum, clock, timeline ``dev``) to one device.
    """
    # Looked up at call time (tests patch the module functions).
    return PullAccess(
        pull_file=lambda remote, local: _default_pull(remote, local),
        facts=lambda paths: device_facts(paths),
        is_dir=lambda path: device_is_dir(path),
        clock=lambda: device_clock_sample(),
        serial=lambda: _pull_serial(),
        should_stop=should_stop,
    )


def _stopped(access: PullAccess) -> str | None:
    if access.should_stop is None:
        return None
    try:
        return access.should_stop()
    except Exception:
        logger.debug("Watch pull: should_stop failed", exc_info=True)
        return None


# ---------------------------------------------------------------------------
# facts, records, timeline lines (moved from tui/widgets/watchlist_view.py)
# ---------------------------------------------------------------------------


def parse_device_facts(stdout: str) -> dict[str, dict]:
    """Parse ``stat -c '%Y %s %n'`` + ``sha256sum`` output per path.

    Returns ``{path: {"mtime": int, "size": int, "sha256": str}}`` with the
    keys that were found (a missing companion simply has no entry).
    """
    facts: dict[str, dict] = {}
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        head, _sep, rest = line.partition(" ")
        if len(head) == 64 and all(c in "0123456789abcdef" for c in head.lower()):
            name = rest.lstrip(" *")
            if name:
                facts.setdefault(name, {})["sha256"] = head.lower()
            continue
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            entry = facts.setdefault(parts[2], {})
            entry["mtime"] = int(parts[0])
            entry["size"] = int(parts[1])
    return facts


def device_set_of(
    path: str, basename: str, device: dict[str, dict]
) -> dict[str, str] | None:
    """``{file name: sha256}`` of the file and the companions present on the
    device, from :func:`device_facts`; ``None`` when a hash is missing (no
    comparison with the newest version is possible then).
    """
    out: dict[str, str] = {}
    for suffix in ("", *SQLITE_COMPANIONS):
        entry = device.get(path + suffix)
        if entry is None:
            if not suffix:
                return None  # the file itself must be there
            continue
        sha = entry.get("sha256")
        if not sha:
            return None
        out[basename + suffix] = sha
    return out


def _set_summary(
    path: str,
    basename: str,
    device: dict[str, dict],
    main_local: dict,
    companions: list[dict],
) -> dict:
    """The ``set`` block of an acquisition record (file + -wal/-journal)."""
    local = {
        e["file"]: e["sha256"]
        for e in [main_local, *(c["local"] for c in companions)]
        if e.get("sha256")
    }
    device_members = device_set_of(path, basename, device)
    mismatched = sorted(
        name
        for name, sha in local.items()
        if device_members and device_members.get(name) not in (None, sha)
    )
    missing = sorted(set(device_members or {}) - set(local))
    newest_member, newest = None, None
    for suffix in ("", *SQLITE_COMPANIONS):
        mtime = (device.get(path + suffix) or {}).get("mtime")
        if isinstance(mtime, int) and (newest is None or mtime > newest):
            newest_member, newest = basename + suffix, mtime
    sizes = [main_local.get("size"), *(c["local"].get("size") for c in companions)]
    return {
        "hash": "sha256 over the sorted '<file name> <sha256>' lines of the members",
        "members": sorted(local),
        "device": device_members or {},
        "local": local,
        "device_sha256": (
            watchlist_store.set_sha256(device_members) if device_members else None
        ),
        "local_sha256": watchlist_store.set_sha256(local) if local else None,
        "match": None if not device_members else not (mismatched or missing),
        "mismatched": mismatched,
        "missing_locally": missing,
        "size": sum(s for s in sizes if isinstance(s, int)),
        "newest_member": newest_member,
        "newest_mtime": newest,
        "newest_mtime_iso": watchlist_store.iso_tz(newest) if newest else None,
    }


def _file_facts(path: Path) -> tuple[int | None, str | None]:
    """``(size, sha256)`` of a pulled file, ``(None, None)`` if unreadable."""
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 16), b""):
                digest.update(chunk)
        return path.stat().st_size, digest.hexdigest()
    except OSError:
        return None, None


def _says_missing(error: str) -> bool:
    """An adb pull error that means the file is not there."""
    text = (error or "").lower()
    # "File not found on device" is detect_adb_pull_error's word for adb's
    # "failed to stat remote object"; "device 'x' not found" is not a file.
    return any(w in text for w in ("no such file", "does not exist", "file not found"))


def _not_on_device(error: str, path: str, device: dict[str, dict]) -> bool:
    """A failed pull of ``path`` found no file: adb says so, or the device
    facts taken before the pull have other members (a companion) but not
    the file itself. Empty facts alone prove nothing: they are also what a
    failed stat (device gone, adb hiccup) returns.
    """
    return _says_missing(error) or bool(device and path not in device)


def acquisition_record(
    path: str,
    current: Path,
    basename: str,
    device: dict[str, dict],
    companions: list[str],
    pulled_at: datetime,
    trigger: str,
    event_time: datetime | None,
    mark: dict | None = None,
    clock: dict | None = None,
    serial: str | None = None,
    actor: str | None = None,
) -> dict:
    """The ``acquisition.json`` of one pull (see ``watchlist_store``).

    Per member (the file, and its pulled ``-wal``/``-journal``): the
    device's mtime/size/sha256 and the local copy's size/sha256. ``set``
    sums them up: the members' hashes on each side, one combined hash per
    side (:func:`watchlist_store.set_sha256`), which members differ, the
    total size and the newest device mtime -- the WAL is often the only
    member that changed. ``sha256_match`` is the verdict for the whole
    set. ``type`` is the main file's type (``file_inspect.identify``).
    ``device_clock`` is the device clock sample of the pull (host - device
    offsets, see :mod:`sandroid.core.device_clock`): device times here
    (``mtime``) are on the device clock. ``serial``: the device pulled from.
    ``actor``: who asked (``"ai"`` for the AI tools), when the caller named
    one -- the record itself then says an AI quick look / pull was the AI's,
    not only the timeline; left out when None.
    """

    def _device_entry(device_path: str) -> dict:
        entry = device.get(device_path) or {}
        mtime = entry.get("mtime")
        return {
            "mtime": mtime,
            "mtime_iso": (
                watchlist_store.iso_tz(mtime) if isinstance(mtime, int) else None
            ),
            "size": entry.get("size"),
            "sha256": entry.get("sha256"),
        }

    def _local_entry(name: str) -> dict:
        size, sha = _file_facts(current / name)
        return {"file": name, "size": size, "sha256": sha}

    def _match(dev: dict, loc: dict) -> bool | None:
        return (dev["sha256"] == loc["sha256"]) if dev["sha256"] else None

    main_device = _device_entry(path)
    main_local = _local_entry(basename)
    companion_entries = []
    for companion in companions:
        dev = _device_entry(companion)
        loc = _local_entry(basename + companion[len(path) :])
        companion_entries.append(
            {
                "device_path": companion,
                "device": dev,
                "local": loc,
                "sha256_match": _match(dev, loc),
            }
        )
    file_set = _set_summary(path, basename, device, main_local, companion_entries)
    file_type = file_inspect.identify(current / basename, name=basename)
    record = {
        "schema_version": 2,
        "device_path": path,
        "package": watchlist_store.package_of(path),
        "serial": serial,
        "device": main_device,
        "local": main_local,
        "sha256_match": file_set["match"],
        "companions": companion_entries,
        "set": file_set,
        "type": file_type.as_dict() if file_type is not None else None,
        "pulled_at": watchlist_store.iso_tz(pulled_at),
        "trigger": trigger,
        "trigger_event_at": (
            watchlist_store.iso_tz(event_time) if event_time else None
        ),
        "mark": mark,
        "device_clock": clock,
        "note": (
            None
            if main_device["sha256"]
            else "no on-device sha256 (sha256sum failed: no root or no device)"
        ),
    }
    if actor is not None:
        record["actor"] = actor
    return record


def baseline_message(version: Path) -> str:
    """The row text of a first version: how many files and bytes."""
    files = [
        f
        for f in version.iterdir()
        if f.is_file() and f.name not in watchlist_store.META_FILES
    ]
    total_bytes = sum(f.stat().st_size for f in files)
    plural = "s" if len(files) != 1 else ""
    return f"First version — {len(files)} file{plural}, {total_bytes} bytes."


def _timeline_rel(target: Path) -> str:
    """``target`` relative to the session timeline's folder."""
    from sandroid.core.timeline import timeline_folder

    try:
        return os.path.relpath(target, timeline_folder())
    except ValueError:  # another drive (Windows)
        return str(target)


def _actor(trigger: str, actor: str | None, user_triggers: tuple[str, ...]) -> str:
    if actor:
        return actor
    return "user" if trigger in user_triggers else "sandroid"


def timeline_pull(
    path: str,
    trigger: str,
    *,
    ok: bool,
    version: Path | None = None,
    file_set: dict | None = None,
    changed: bool | None = None,
    error: str | None = None,
    actor: str | None = None,
    dev: str | None = None,
    absent: bool = False,
) -> int | None:
    """A ``files/pull`` session-timeline line (never raises).

    ``ref`` points to the version's ``diff.json`` (``acquisition.json`` for
    the first version) with its sha256; the diff itself is never copied.
    ``actor``: who asked (``"ai"`` for the AI tools; default ``"user"`` for
    a manual pull or quick look, else ``"sandroid"``). ``dev``: the device
    (default: this thread's adb target). ``absent``: the file is not on the
    device (``not on the device · <rel>`` instead of ``pull failed``).
    """
    try:
        from sandroid.core.timeline import get_timeline

        _owner, rel = watchlist_store.owner_and_relative(path)
        basename = os.path.basename(path.rstrip("/")) or "pulled_file"
        file_set = file_set or {}
        look = trigger == "quicklook"
        data: dict = {
            "path": path,
            "version": version.name if version is not None and not look else None,
            "size": file_set.get("size"),
            "sha256": (file_set.get("local") or {}).get(basename),
            "set_sha256": file_set.get("local_sha256"),
            "changed": changed,
            "trigger": trigger,
            "ok": ok,
        }
        ref = None
        # A quick-look copy is replaced by the next look: no ref (its sha256
        # would read as a mismatch later); ``data`` keeps the hashes.
        if version is not None and not look:
            doc = version / "diff.json"
            if not doc.is_file():
                doc = version / "acquisition.json"
            ref = {"path": _timeline_rel(doc), "lens": "files"}
            sha = watchlist_store.sha256_file(doc) if doc.is_file() else None
            if sha:
                ref["sha256"] = sha
        if ok and look:
            summary = f"quick look {rel} (one copy, not a version)"
        elif ok and version is not None:
            short = version.name.split("_", 1)[0]
            if changed is None:
                state = "first version"
            else:
                state = "changed" if changed else "no content change"
            summary = f"pulled {short} {rel} ({state})"
        elif absent:
            data["error"] = (error or "not on the device")[:500]
            data["absent"] = True
            summary = f"not on the device · {rel}"
        else:
            data["error"] = (error or "pull failed")[:500]
            summary = f"pull failed · {rel}"
        return get_timeline().emit(
            "files",
            "pull",
            summary=summary,
            actor=_actor(trigger, actor, ("manual", "quicklook")),
            data=data,
            ref=ref,
            pkg=watchlist_store.package_of(path),
            level="info" if ok else "warn",
            dev=dev or _pull_serial(),
        )
    except Exception:
        logger.debug("timeline: files/pull line failed", exc_info=True)
        return None


def timeline_check(
    path: str,
    trigger: str,
    same_as: str,
    note: str,
    *,
    actor: str | None = None,
    dev: str | None = None,
) -> int | None:
    """A ``files/check`` session-timeline line: a pull found no change."""
    try:
        from sandroid.core.timeline import get_timeline

        _owner, rel = watchlist_store.owner_and_relative(path)
        checks = watchlist_store.row_dir(path) / "checks.jsonl"
        return get_timeline().emit(
            "files",
            "check",
            summary=f"{rel} unchanged (same as {same_as})",
            actor=_actor(trigger, actor, ("manual",)),
            data={"path": path, "same_as": same_as, "trigger": trigger, "note": note},
            ref={"path": _timeline_rel(checks), "lens": "files"},
            pkg=watchlist_store.package_of(path),
            dev=dev or _pull_serial(),
        )
    except Exception:
        logger.debug("timeline: files/check line failed", exc_info=True)
        return None


# ---------------------------------------------------------------------------
# marks
# ---------------------------------------------------------------------------


def mark_of(active: Any) -> dict | None:
    """A label (``lens_shell.Mark`` / ``timeline.LabelEvent``) as written
    into acquisition records (:func:`watchlist_store.mark_entry`).
    """
    if active is None:
        return None
    return watchlist_store.mark_entry(
        active.number,
        getattr(active, "name", ""),
        active.when,
        kind=getattr(active, "kind", None) or "point",
        seq=getattr(active, "seq", None),
    )


def session_mark_at(when: datetime) -> dict | None:
    """The session label ``when`` falls in, from the session timeline's
    labels (the same list the Files lens shows): the innermost open label,
    else the latest point label before it.
    """
    try:
        from sandroid.core.timeline import active_label, get_timeline

        return mark_of(active_label(get_timeline().labels.boundaries(), when))
    except Exception:
        logger.debug("Watch pull: session labels unavailable", exc_info=True)
        return None


def _resolve_mark(active_mark: Any, when: datetime) -> dict | None:
    if active_mark is None:
        return session_mark_at(when)
    if callable(active_mark):
        return active_mark(when)
    return active_mark if isinstance(active_mark, dict) else None


# ---------------------------------------------------------------------------
# outcomes
# ---------------------------------------------------------------------------


@dataclass
class PullOutcome:
    """What one pull did (see the ``KIND_*`` constants).

    Attributes:
        path: The device path.
        kind: ``version`` / ``check`` / ``absent`` / ``quicklook`` / ``error``.
        trigger: The record's trigger (``manual``, ``auto``, ``ai``,
            ``rewind-after``, ``quicklook`` ...).
        actor: Who asked (``None``: derived from the trigger).
        version: Folder name of the new version (``version``), or of the
            newest one that holds the same content (``check``).
        version_dir: That folder (``version`` / ``check``), or the
            quick-look folder (``quicklook``).
        baseline: The kept version is the file's first (nothing to diff).
        changed: The content changed against the version before (``None``
            for a first version and anything but ``version``).
        diff_text: The plain diff text when ``changed``.
        detail: One line for the row (error text, first-version summary,
            "bytes only").
        facts: ``(set size, combined local sha256)`` of the kept copy.
        clock: The ``device_clock`` sample of the pull.
        file_type: Type of the kept main file.
        check: The ``checks.jsonl`` entry (``check``).
        record: The ``acquisition.json`` written (``version`` / ``quicklook``).
        serial: The device pulled from.
        timeline_seq: Seq of the ``files/pull`` line, when written.
    """

    path: str
    kind: str
    trigger: str
    actor: str | None = None
    version: str | None = None
    version_dir: Path | None = None
    baseline: bool = False
    changed: bool | None = None
    diff_text: str | None = None
    detail: str | None = None
    facts: tuple[int | None, str | None] | None = None
    clock: dict | None = None
    file_type: file_inspect.FileType | None = None
    check: dict | None = None
    record: dict | None = field(default=None, repr=False)
    serial: str | None = None
    timeline_seq: int | None = None

    @property
    def ok(self) -> bool:
        return self.kind != KIND_ERROR

    @property
    def error(self) -> str | None:
        """The error text (``error`` outcomes only)."""
        return (self.detail or "Pull failed") if self.kind == KIND_ERROR else None

    @property
    def quicklook(self) -> bool:
        return self.trigger == "quicklook"

    @property
    def role_result(self) -> tuple[str | None, str | None]:
        """``(version name, error)`` as ``WatchlistView.pull_role`` returns:
        ``"absent"`` when the file is not on the device.
        """
        if self.kind == KIND_ABSENT:
            return "absent", None
        if self.kind == KIND_ERROR:
            return None, self.error
        return self.version, None


def _emit(outcome: PullOutcome) -> PullOutcome:
    watchlist_store.notify_pull(outcome.path, outcome)
    return outcome


# ---------------------------------------------------------------------------
# pulls
# ---------------------------------------------------------------------------


def pull_version(
    path: str,
    *,
    access: PullAccess | None = None,
    trigger: str = "manual",
    event_time: datetime | None = None,
    rewind: dict | None = None,
    active_mark: Any = None,
    actor: str | None = None,
) -> PullOutcome:
    """Pull a watched file into a new version, or record "no change".

    Holds :func:`watchlist_store.pull_lock` for ``path``. Device facts
    (stat + sha256sum of the file and its ``-wal`` / ``-journal``) first.
    When they equal the newest version's, nothing is pulled: one line goes
    to ``checks.jsonl`` (version numbers count only real changes).
    Otherwise the pull (+ SQLite companions) into the staging folder, and
    -- unless the copy is byte-identical to the newest version -- the new
    version folder with ``acquisition.json``, ``diff.json`` and
    ``diff.txt`` (:func:`watchlist_store.keep_version`), a ``files/pull``
    timeline line and the privacy scan of the new version. Every outcome is
    also sent to the pull signal (:func:`watchlist_store.notify_pull`).
    Never raises.

    Args:
        path: Device path (canonical, as the watchlist keys it).
        access: How to reach the device (default: :func:`default_access`).
        trigger: The record's trigger (``manual``, ``auto``, ``watch``,
            ``session-start``, ``privacy``, ``ai``, ``rewind-<role>`` ...).
        event_time: When the change was seen (auto-pulls): the record's
            ``trigger_event_at`` and the time the active mark is taken at.
        rewind: ``{role, rec_id, run}`` of a Rewind role pull; a missing
            file is then an ``absent`` outcome, not an error (as for an
            automatic trigger, :data:`AUTOMATIC_TRIGGERS`, which writes no
            timeline line for it).
        active_mark: The label to record: a ``mark_entry`` dict, a callable
            ``when -> dict | None``, or ``None`` for the session timeline's
            labels (:func:`session_mark_at`).
        actor: Who asked (timeline lines); ``"ai"`` for the AI tools.

    Returns:
        The :class:`PullOutcome`.
    """
    access = access or default_access()
    t0 = time.time()
    try:
        with watchlist_store.pull_lock(path):
            outcome = _pull_version_locked(
                path, access, trigger, event_time, rewind, active_mark, actor
            )
    except Exception as exc:
        logger.warning(f"Watchlist pull failed for {path}: {exc}")
        with contextlib.suppress(Exception):
            watchlist_store.discard_current(path)
        timeline_pull(
            path, trigger, ok=False, error=str(exc), actor=actor, dev=_serial(access)
        )
        outcome = PullOutcome(path, KIND_ERROR, trigger, actor, detail=str(exc))
    finally:
        _note_own_reads(path, _serial(access), t0)
    return _emit(outcome)


def _note_own_reads(path: str, serial: str | None, t0: float) -> None:
    """Mark *path* and its SQLite companions as read by Sandroid itself
    between *t0* and now (the stat / sha256sum / pull of a pull or check),
    so the Files monitor does not count those reads as app activity.

    The read-window registry lives in :mod:`sandroid.ai.device_files`
    (shared with the AI tools' reads); imported lazily so the core never
    imports the AI layer at load time.
    """
    try:
        from sandroid.ai.device_files import note_tool_read
    except Exception:  # pragma: no cover - the AI layer is optional here
        return
    t1 = time.time()
    for member in (path, *(f"{path}{s}" for s in SQLITE_COMPANIONS)):
        with contextlib.suppress(Exception):
            note_tool_read(member, serial, t0, t1)


def _serial(access: PullAccess) -> str | None:
    try:
        return access.serial()
    except Exception:
        return None


def _pull_version_locked(
    path: str,
    access: PullAccess,
    trigger: str,
    event_time: datetime | None,
    rewind: dict | None,
    active_mark: Any,
    actor: str | None,
) -> PullOutcome:
    serial = _serial(access)
    basename = os.path.basename(path.rstrip("/")) or "pulled_file"
    companions = [f"{path}{s}" for s in SQLITE_COMPANIONS]

    def failed(error: str) -> PullOutcome:
        watchlist_store.discard_current(path)  # no empty .current/ left
        timeline_pull(path, trigger, ok=False, error=error, actor=actor, dev=serial)
        return PullOutcome(
            path, KIND_ERROR, trigger, actor, detail=error, serial=serial
        )

    device = access.facts([path, *companions])
    clock = access.clock()
    mark = _resolve_mark(active_mark, event_time or datetime.now())
    dirs = watchlist_store.version_dirs(path)
    latest = dirs[-1] if dirs else None
    device_set = device_set_of(path, basename, device)
    if latest is not None and device_set is not None:
        known = watchlist_store.record_set(
            watchlist_store.version_record(latest), "device"
        )
        if known == device_set:
            return _record_check(
                path, latest, trigger, event_time, device_set, mark, "no change",
                clock, rewind, actor, serial,
            )  # fmt: skip
    stop = _stopped(access)
    if stop:
        return failed(f"stopped before the pull ({stop})")

    current = watchlist_store.reset_current(path)
    current_main = current / basename
    automatic = rewind is None and trigger in AUTOMATIC_TRIGGERS
    if rewind is not None or automatic:
        from sandroid.core.adb_utils import quiet_adb_warnings

        # A Rewind role may find no file (a file new in the recording has no
        # Before, a deleted one no After), an automatic pull a file gone
        # again (an atomic write's .bak): expected, so adb's "failed to
        # stat" is no WARNING. Real failures are logged below.
        with quiet_adb_warnings():
            result = access.pull_file(path, str(current_main))
    else:
        result = access.pull_file(path, str(current_main))
    if not result.success:
        error = result.error or "Pull failed"
        missing = _not_on_device(error, path, device)
        if rewind is not None and missing:
            # Not on the device (a new file at the start point, a deleted
            # one after): a fact of the role, not an error.
            logger.info(
                f"Rewind: {path} is not on the device for "
                f"{rewind.get('role')} (new or deleted in the recording)"
            )
            watchlist_store.discard_current(path)
            timeline_pull(
                path, trigger, ok=True, error="not on the device", actor=actor,
                dev=serial, absent=True,
            )  # fmt: skip
            return PullOutcome(path, KIND_ABSENT, trigger, actor, serial=serial)
        if automatic and missing:
            # Written, then deleted or renamed away before the pull: nothing
            # to keep, and no timeline line (the monitor's own lines show
            # the create and the delete).
            logger.debug(f"Watch pull ({trigger}): {path} gone before the pull")
            watchlist_store.discard_current(path)
            return PullOutcome(
                path, KIND_ABSENT, trigger, actor, detail=NOT_ON_DEVICE,
                serial=serial,
            )  # fmt: skip
        if rewind is not None:
            logger.warning(
                f"Rewind: pulling {path} for {rewind.get('role')} failed: {error}"
            )
        elif automatic and "not found" in error.lower():
            # quiet_adb_warnings made the service log this one at debug
            # ("error: device 'x' not found"): a real failure, warn here.
            logger.warning(f"Watch pull ({trigger}) of {path} failed: {error}")
        watchlist_store.discard_current(path)
        timeline_pull(
            path, trigger, ok=False, error=result.error, actor=actor, dev=serial,
            absent=missing,
        )  # fmt: skip
        if missing:
            # Asked for (manual, watch, ai): the answer, in plain words.
            error = NOT_ON_DEVICE
        return PullOutcome(
            path, KIND_ERROR, trigger, actor, detail=error, serial=serial
        )

    pulled_companions = _pull_companions(access, path, current_main, device)
    stop = _stopped(access)
    if stop:
        return failed(f"stopped after the pull ({stop}); nothing kept")

    pulled_at = datetime.now()
    record = acquisition_record(
        path, current, basename, device, pulled_companions, pulled_at,
        trigger, event_time, mark, clock, serial, actor=actor,
    )  # fmt: skip
    if rewind is not None:
        record["rewind"] = rewind
    file_set = record["set"]
    facts = (file_set["size"], file_set["local_sha256"])
    if latest is not None:
        known_local = watchlist_store.record_set(
            watchlist_store.version_record(latest), "local"
        )
        if known_local is not None and known_local == file_set["local"]:
            # No device hash to compare first (no root?): the copy says it.
            watchlist_store.discard_current(path)
            return _record_check(
                path, latest, trigger, event_time, device_set or {}, mark,
                "no change (the pulled copy is identical)", clock, rewind,
                actor, serial,
            )  # fmt: skip

    kept = watchlist_store.keep_version(path, record, pulled_at)
    file_type = file_inspect.FileType.from_dict(record.get("type"))
    baseline = latest is None
    changed = None if baseline else bool(kept.changed)
    pull_seq = timeline_pull(
        path, trigger, ok=True, version=kept.dir, file_set=file_set,
        changed=changed, actor=actor, dev=serial,
    )  # fmt: skip
    from sandroid.services.privacy_scan import submit_pulled_version

    submit_pulled_version(path, kept.dir, pull_seq)
    if baseline:
        detail = baseline_message(kept.dir)
    else:
        detail = None if changed else BYTES_ONLY_DETAIL
    return PullOutcome(
        path,
        KIND_VERSION,
        trigger,
        actor,
        version=kept.dir.name,
        version_dir=kept.dir,
        baseline=baseline,
        changed=changed,
        diff_text=kept.text if changed else None,
        detail=detail,
        facts=facts,
        clock=clock,
        file_type=file_type,
        record=record,
        serial=serial,
        timeline_seq=pull_seq,
    )


def _pull_companions(
    access: PullAccess, path: str, main: Path, device: dict[str, dict]
) -> list[str]:
    """Pull the SQLite ``-wal``/``-journal`` next to ``main`` when it is a
    database (or the device has them). Returns the pulled device paths.
    """
    from sandroid.core.adb_utils import quiet_adb_warnings
    from sandroid.services.file_extraction_service import is_sqlite_file

    companions = [f"{path}{s}" for s in SQLITE_COMPANIONS]
    pulled: list[str] = []
    if is_sqlite_file(str(main)) or any(c in device for c in companions):
        # Not a warning when one is missing (WAL mode has no -journal).
        with quiet_adb_warnings():
            for companion in companions:
                local = f"{main}{companion[len(path) :]}"
                if access.pull_file(companion, local).success:
                    pulled.append(companion)
    return pulled


def _record_check(
    path: str,
    latest: Path,
    trigger: str,
    event_time: datetime | None,
    device_set: dict[str, str],
    mark: dict | None,
    note: str,
    clock: dict | None,
    rewind: dict | None,
    actor: str | None,
    serial: str | None,
) -> PullOutcome:
    """A pull found no change: one ``checks.jsonl`` line, no version."""
    same_as = latest.name.split("_", 1)[0]
    check = {
        "at": watchlist_store.iso_tz(),
        "trigger": trigger,
        "event_at": watchlist_store.iso_tz(event_time) if event_time else None,
        "device_sha256": device_set,
        "same_as": same_as,
        "note": note,
        "mark": mark,
        "device_clock": clock,
    }
    if rewind is not None:
        check["rewind"] = {**rewind, "version": latest.name}
    entry = watchlist_store.append_check(path, check)
    timeline_check(path, trigger, same_as, note, actor=actor, dev=serial)
    return PullOutcome(
        path,
        KIND_CHECK,
        trigger,
        actor,
        version=latest.name,
        version_dir=latest,
        clock=clock,
        check=entry,
        serial=serial,
    )


def pull_quicklook(
    path: str,
    *,
    access: PullAccess | None = None,
    active_mark: Any = None,
    actor: str | None = None,
) -> PullOutcome:
    """Pull ``path`` (+ ``-wal``/``-journal``) into its one quick-look copy.

    The copy replaces the previous one (``watchlist_store.quicklook_dir``);
    it is never a version and nothing is watched. A failed pull keeps the
    previous copy. Holds ``pull_lock("quicklook:<path>")``; writes the
    ``acquisition.json`` (``trigger: "quicklook"``, the file type, the
    serial) and a ``files/pull`` timeline line, and fires the pull signal.
    Never raises.

    Args:
        path: Device path.
        access: How to reach the device (default: :func:`default_access`).
        active_mark: As :func:`pull_version`.
        actor: Who asked (default ``"user"``; ``"ai"`` for the AI tools).

    Returns:
        A :class:`PullOutcome` of kind ``quicklook`` (``version_dir`` = the
        copy's folder) or ``error``.
    """
    access = access or default_access()
    trigger = "quicklook"
    t0 = time.time()
    try:
        with watchlist_store.pull_lock(f"quicklook:{path}"):
            outcome = _pull_quicklook_locked(path, access, active_mark, actor)
    except Exception as exc:
        logger.warning(f"Quick look failed for {path}: {exc}")
        with contextlib.suppress(Exception):
            watchlist_store.discard_quicklook_staging(path)
        timeline_pull(
            path, trigger, ok=False, error=str(exc), actor=actor, dev=_serial(access)
        )
        outcome = PullOutcome(path, KIND_ERROR, trigger, actor, detail=str(exc))
    finally:
        _note_own_reads(path, _serial(access), t0)
    return _emit(outcome)


def _pull_quicklook_locked(
    path: str, access: PullAccess, active_mark: Any, actor: str | None
) -> PullOutcome:
    trigger = "quicklook"
    serial = _serial(access)
    basename = os.path.basename(path.rstrip("/")) or "pulled_file"

    def failed(error: str, absent_error: str | None = None) -> PullOutcome:
        """``absent_error``: adb's words for a file not on the device (the
        timeline line keeps them; the outcome says :data:`NOT_ON_DEVICE`).
        """
        watchlist_store.discard_quicklook_staging(path)
        timeline_pull(
            path, trigger, ok=False, error=absent_error or error, actor=actor,
            dev=serial, absent=absent_error is not None,
        )  # fmt: skip
        return PullOutcome(
            path, KIND_ERROR, trigger, actor, detail=error, serial=serial
        )

    if access.is_dir(path):
        # adb pull would copy the whole tree (V /sdcard) and replace the
        # quick-look copies of every file inside it.
        return failed("a folder, not a file")
    companions = [f"{path}{s}" for s in SQLITE_COMPANIONS]
    device = access.facts([path, *companions])
    clock = access.clock()
    stop = _stopped(access)
    if stop:
        return failed(f"stopped before the pull ({stop})")
    staging = watchlist_store.quicklook_staging(path)
    main = staging / basename
    result = access.pull_file(path, str(main))
    if not result.success:
        error = result.error or "Pull failed"
        if _not_on_device(error, path, device):
            return failed(NOT_ON_DEVICE, absent_error=error)
        return failed(error)
    pulled = _pull_companions(access, path, main, device)
    stop = _stopped(access)
    if stop:
        return failed(f"stopped after the pull ({stop}); the old copy stays")
    now = datetime.now()
    record = acquisition_record(
        path, staging, basename, device, pulled, now, trigger, None,
        _resolve_mark(active_mark, now), clock, serial, actor=actor,
    )  # fmt: skip
    kept = watchlist_store.keep_quicklook(path, staging, record)
    # Under the quick-look lock: the scan links the copy before the next
    # look can replace it (never raises, never blocks on the scan).
    from sandroid.services.privacy_scan import submit_quicklook

    submit_quicklook(path, kept, record)
    seq = timeline_pull(
        path, trigger, ok=True, version=kept, file_set=record["set"], actor=actor,
        dev=serial,
    )  # fmt: skip
    file_set = record["set"]
    return PullOutcome(
        path,
        KIND_QUICKLOOK,
        trigger,
        actor,
        version_dir=kept,
        facts=(file_set["size"], file_set["local_sha256"]),
        clock=clock,
        file_type=file_inspect.FileType.from_dict(record.get("type")),
        record=record,
        serial=serial,
        timeline_seq=seq,
    )


# ---------------------------------------------------------------------------
# privacy probe (the privacy scan's pull of a file the monitor saw written)
# ---------------------------------------------------------------------------


@dataclass
class ProbeResult:
    """What one :func:`pull_privacy_probe` did.

    Attributes:
        path: The device path.
        kind: ``pulled`` / ``unchanged`` / ``too-big`` (see the ``PROBE_*``
            constants), ``absent`` (gone from the device) or ``error``.
        digest: Combined sha256 of the file set (``watchlist_store.set_sha256``
            over the file and its ``-wal`` / ``-journal``): of the local copy
            when pulled, else of the device's members (``None``: unknown).
        size: Bytes of the set (the device's sizes before a pull, the copy's
            after).
        members: The pulled local files, main file first (``pulled``).
        record: The ``acquisition.json`` record of the copy (``pulled``;
            ``trigger: "privacy"``, ``actor: "sandroid"``), not written.
        serial: The device pulled from.
        detail: Plain words for a skip or a failure.
    """

    path: str
    kind: str
    digest: str | None = None
    size: int | None = None
    members: list[Path] = field(default_factory=list)
    record: dict | None = field(default=None, repr=False)
    serial: str | None = None
    detail: str | None = None


def pull_privacy_probe(
    path: str,
    dest: Path,
    access: PullAccess | None = None,
    *,
    seen: Callable[[str], bool] | None = None,
    cap: int | None = None,
    event_time: datetime | None = None,
) -> ProbeResult:
    """Copy ``path`` (+ ``-wal``/``-journal``) into ``dest`` for the privacy
    scan, unless its content was already scanned or it is too big.

    Device facts (stat + sha256sum of the file and its companions, one adb
    call) come first: when the device's set digest is one ``seen`` knows,
    nothing is pulled (``unchanged``; a ``-wal``-only write changes the
    digest, so it is pulled); when the set is bigger than ``cap`` bytes,
    neither (``too-big``). A file gone from the device (an atomic write's
    ``.tmp``) is ``absent`` and quiet: no warning, no timeline line. The
    reads count as Sandroid's own (``_note_own_reads``), so the monitor
    does not report them as app activity.

    Nothing here keeps anything: no version, no quick-look copy, no
    timeline line, no pull signal. ``dest`` belongs to the caller (created;
    on any outcome but ``pulled`` it is left empty). Never raises.

    Args:
        path: Device path (canonical).
        dest: The private folder to copy into.
        access: How to reach the device (default: :func:`default_access`;
            run inside ``Adb.targeting(serial)`` to pin the device).
        seen: ``set digest -> bool``: that content was already scanned.
        cap: Most bytes of the set to pull (``None``: no cap).
        event_time: When the write was seen (the record's
            ``trigger_event_at``).
    """
    access = access or default_access()
    t0 = time.time()
    serial = _serial(access)
    try:
        return _probe(path, Path(dest), access, serial, seen, cap, event_time)
    except Exception as exc:
        logger.debug(f"Privacy probe of {path} failed", exc_info=True)
        return ProbeResult(path, KIND_ERROR, serial=serial, detail=str(exc))
    finally:
        _note_own_reads(path, serial, t0)


def _probe(
    path: str,
    dest: Path,
    access: PullAccess,
    serial: str | None,
    seen: Callable[[str], bool] | None,
    cap: int | None,
    event_time: datetime | None,
) -> ProbeResult:
    from sandroid.core.adb_utils import quiet_adb_warnings

    basename = os.path.basename(path.rstrip("/")) or "pulled_file"
    companions = [f"{path}{s}" for s in SQLITE_COMPANIONS]
    device = access.facts([path, *companions])
    if device and path not in device:
        return ProbeResult(path, KIND_ABSENT, serial=serial, detail=NOT_ON_DEVICE)
    device_set = device_set_of(path, basename, device)
    digest = watchlist_store.set_sha256(device_set) if device_set else None
    sizes = [
        entry.get("size")
        for p in (path, *companions)
        if isinstance(entry := device.get(p), dict)
    ]
    size = sum(s for s in sizes if isinstance(s, int)) if sizes else None
    if digest is not None and seen is not None and seen(digest):
        return ProbeResult(path, PROBE_UNCHANGED, digest, size, serial=serial)
    if cap is not None and size is not None and size > cap:
        return ProbeResult(
            path, PROBE_TOO_BIG, digest, size, serial=serial,
            detail=f"{size} bytes, over the {cap} byte cap; not pulled",
        )  # fmt: skip
    stop = _stopped(access)
    if stop:
        return ProbeResult(path, KIND_ERROR, serial=serial, detail=stop)
    dest.mkdir(parents=True, exist_ok=True)
    main = dest / basename
    clock = access.clock()
    with quiet_adb_warnings():  # a file gone again is expected here
        result = access.pull_file(path, str(main))
    if not result.success:
        error = result.error or "Pull failed"
        _clear_dir(dest)
        if _not_on_device(error, path, device):
            return ProbeResult(path, KIND_ABSENT, serial=serial, detail=NOT_ON_DEVICE)
        logger.debug(f"Privacy probe: pulling {path} failed: {error}")
        return ProbeResult(path, KIND_ERROR, serial=serial, detail=error)
    if not main.is_file():  # a folder (adb pull copies the tree): not a file
        _clear_dir(dest)
        return ProbeResult(
            path, KIND_ERROR, serial=serial, detail="a folder, not a file"
        )
    pulled = _pull_companions(access, path, main, device)
    now = datetime.now()
    record = acquisition_record(
        path, dest, basename, device, pulled, now, "privacy", event_time,
        _resolve_mark(None, event_time or now), clock, serial, actor="sandroid",
    )  # fmt: skip
    file_set = record["set"]
    members = [main, *(Path(f"{main}{c[len(path) :]}") for c in pulled)]
    return ProbeResult(
        path,
        PROBE_PULLED,
        file_set.get("local_sha256") or digest,
        file_set.get("size"),
        members=[m for m in members if m.is_file()],
        record=record,
        serial=serial,
    )


def _clear_dir(directory: Path) -> None:
    """Empty ``directory`` (a failed probe leaves nothing behind)."""
    import shutil

    if directory.is_dir():
        for child in directory.iterdir():
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child, ignore_errors=True)
            else:
                with contextlib.suppress(OSError):
                    child.unlink()


__all__ = [
    "AUTOMATIC_TRIGGERS",
    "BYTES_ONLY_DETAIL",
    "KIND_ABSENT",
    "KIND_CHECK",
    "KIND_ERROR",
    "KIND_QUICKLOOK",
    "KIND_VERSION",
    "NOT_ON_DEVICE",
    "PROBE_PULLED",
    "PROBE_TOO_BIG",
    "PROBE_UNCHANGED",
    "SQLITE_COMPANIONS",
    "ProbeResult",
    "PullAccess",
    "PullOutcome",
    "acquisition_record",
    "baseline_message",
    "default_access",
    "device_clock_sample",
    "device_facts",
    "device_is_dir",
    "device_set_of",
    "device_stat",
    "mark_of",
    "parse_device_facts",
    "pull_privacy_probe",
    "pull_quicklook",
    "pull_version",
    "session_mark_at",
    "timeline_check",
    "timeline_pull",
]
