"""Recording Controller for the TUI: Record, Review, Rewind (+ Replay).

The user-approved Rewind flow (``docs/REWIND_PLAN.md``, data model and
device steps in :mod:`sandroid.core.rewind`):

* ``r`` saves a **start point** (an emulator snapshot) and starts recording
  (Tracking's input lines through the shared getevent lease, a file list
  of the whole device). No app is needed, and the file monitor is not
  started: when it runs, it only marks which process wrote a file;
* ``r`` again stops, saves the recording as a Sessions row and opens
  **Review** (``tui/modals/review_modal.py``): the files that changed and
  the requests seen;
* selecting a file watches it (★) and pulls it at once: its **After**;
* **Rewind** loads the start point and pulls **Before**; **Rewind +
  Replay** then repeats the steps and pulls **After (replay)**.

Each recording is one run (``core/run_history``) in the Sessions lens: saved
at Stop, updated after the late writes and after each Rewind.
The old batch Play (replay count, dry run, noise filter) is gone from the
TUI; the command line and headless runs keep it (``analysis/engine.py``).

Every device call runs on a worker thread; UI callbacks are marshalled with
``call_from_thread`` (:meth:`RecordingController._ui`).
"""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from datetime import datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)


def drop_stale_frida_device() -> bool:
    """Drop the job manager's frida device handle if it can no longer work.

    For device (re)connects: after an emulator restart the serial is the
    same, so nothing else refreshes ``JobManager.device`` and every spawn
    fails with "device is gone". The handle is dropped when frida reports
    it lost, or when no process session uses it; the job manager re-creates
    it on the next spawn. Never raises.

    Returns:
        True if a handle was dropped.
    """
    try:
        from sandroid import services

        jm = getattr(services.get_frida_session_service(), "_job_manager", None)
        device = getattr(jm, "device", None)
        if device is None:
            return False
        lost = bool(getattr(device, "is_lost", False))
        if lost or getattr(jm, "process_session", None) is None:
            jm.device = None
            return True
    except Exception:
        logger.debug("Could not check the frida device handle", exc_info=True)
    return False


def recording_seconds(path: str) -> float | None:
    """Length of a raw recording (first to last input event), or None.

    Both formats: raw ``getevent -t`` lines (``recording.getevent.txt``) and
    legacy ``<epoch ms> <device> <type> <code> <value>`` lines.
    """
    from sandroid.features.player import parse_store_line

    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            stamps = [
                parsed[0]
                for parsed in (parse_store_line(line) for line in f)
                if parsed is not None
            ]
    except OSError:
        return None
    if len(stamps) < 2:
        return None
    return max(0.0, (stamps[-1] - stamps[0]) / 1000.0)


class RecordingController:
    """Record / Review / Rewind (+ Replay), decoupled from widgets.

    Args:
        log_info: Activity-log callbacks (UI thread).
        log_warning: As above.
        log_error: As above.
        log_success: As above.
        push_modal: ``push_screen(modal, callback)``.
        run_worker: ``run_worker(fn, name=..., thread=True)``.
        call_from_thread: Marshal a call onto the UI thread.
        force_ui_refresh: Repaint after a state change.
        toolbox: Optional Toolbox reference (tests).
        on_run_saved: Called (UI thread) with a saved run id.
        on_monitor_stopped_for_playback: Called (UI thread) when Rewind
            stopped the file monitor before the snapshot load.
        on_monitor_resume_available: Called (UI thread) with the monitor's
            config when it could not be restarted after a Rewind.
        set_recording_indicator: ``(bool)``: recording on/off.
        set_replay_indicator: ``(bool)``: a Rewind runs.
        suppress_disconnect_guard: ``(bool)`` around snapshot save/load.
        set_replay_phase: ``(text | None)``: the plain status line.
        notify: ``(message, severity)`` toast (UI thread).
        watchlist: Returns the Files lens's ``WatchlistView`` (UI thread).
        resume_monitor: ``(config) -> bool`` restarts the monitor (UI thread).
        custom_paths: ``() -> list[str]``: the monitor dialog's paths (Review's
            "Custom paths"); copied into the recording at its start.
    """

    def __init__(
        self,
        log_info: Callable[[str], None] | None = None,
        log_warning: Callable[[str], None] | None = None,
        log_error: Callable[[str], None] | None = None,
        log_success: Callable[[str], None] | None = None,
        push_modal: Callable[[Any, Callable], None] | None = None,
        run_worker: Callable[..., None] | None = None,
        call_from_thread: Callable[..., None] | None = None,
        force_ui_refresh: Callable[[], None] | None = None,
        toolbox: Any | None = None,
        on_run_saved: Callable[[str], None] | None = None,
        on_monitor_stopped_for_playback: Callable[[], None] | None = None,
        on_monitor_resume_available: Callable[[Any], None] | None = None,
        set_recording_indicator: Callable[[bool], None] | None = None,
        set_replay_indicator: Callable[[bool], None] | None = None,
        suppress_disconnect_guard: Callable[[bool], None] | None = None,
        set_replay_phase: Callable[[str | None], None] | None = None,
        notify: Callable[[str, str], None] | None = None,
        watchlist: Callable[[], Any] | None = None,
        resume_monitor: Callable[[Any], bool] | None = None,
        custom_paths: Callable[[], list[str]] | None = None,
    ) -> None:
        self._log_info = log_info or self._default_log
        self._log_warning = log_warning or self._default_log
        self._log_error = log_error or self._default_log
        self._log_success = log_success or self._default_log
        self._push_modal = push_modal
        self._run_worker = run_worker
        self._call_from_thread = call_from_thread or (lambda fn, *args: fn(*args))
        self._force_ui_refresh = force_ui_refresh
        self._toolbox = toolbox
        self._on_run_saved = on_run_saved
        self._on_monitor_stopped_for_playback = on_monitor_stopped_for_playback
        self._on_monitor_resume_available = on_monitor_resume_available
        self._set_recording_indicator = set_recording_indicator
        self._set_replay_indicator = set_replay_indicator
        self._suppress_disconnect_guard = suppress_disconnect_guard
        self._set_replay_phase = set_replay_phase
        self._notify = notify
        self._watchlist = watchlist
        self._resume_monitor = resume_monitor
        self._custom_paths = custom_paths
        #: idle | saving | recording | stopping | running
        self._state = "idle"
        self._state_lock = threading.Lock()
        self._rec: Any = None  # core.rewind.Recording
        self._wrapper: Any = None
        self._cancel = threading.Event()
        #: The running run replays the steps (Rewind + Replay), not only Rewind.
        self._run_replays = False
        #: Why the running run was stopped (what it records).
        self._stop_reason = "stopped"
        #: Set when no Rewind worker runs (quit waits for it to save).
        self._run_done = threading.Event()
        self._run_done.set()
        self._review: Any = None  # the open ReviewModal
        self._tick_stop = threading.Event()
        self._last_run_id: str | None = None
        #: AI resource-arbiter owner whose WORLD lease a Rewind holds.
        self._replay_owner_id: str | None = None
        #: rec_id -> the first file list (None: it failed).
        self._start_facts: dict[str, dict | None] = {}
        #: After pulls still running (a Rewind waits for them).
        self._pending_after: set[str] = set()
        #: Files Review put on the watchlist (not watched before): a deselect
        #: in Review unwatches them again.
        self._review_watched: set[str] = set()
        #: Serialises the late file list with a Rewind's snapshot load, and
        #: every save of the recording's Sessions row (re-entrant: the late
        #: list saves the row while it holds it).
        self._list_lock = threading.RLock()
        #: Review's name field renames the Sessions row (newest name wins).
        self._label_lock = threading.Lock()
        self._label_pending: tuple[str, str] | None = None
        self._label_busy = False
        #: The end-of-recording privacy file sweep pulls (a Rewind waits).
        self._sweeping = threading.Event()
        #: Sandroid quits: no privacy sweep after the recording stops.
        self._quitting = False

    # -- plumbing -------------------------------------------------------------

    def _default_log(self, message: str) -> None:
        logger.info(message)

    def _ui(self, fn: Callable[..., Any] | None, *args: Any) -> None:
        """Run a UI callback on the main thread; never raise."""
        if fn is None:
            return
        if threading.current_thread() is threading.main_thread():
            self._guarded(fn, *args)
            return
        try:
            self._call_from_thread(fn, *args)
        except Exception:
            logger.debug("UI update %r failed (ignored)", fn, exc_info=True)

    @staticmethod
    def _guarded(fn: Callable[..., Any] | None, *args: Any) -> None:
        if fn is None:
            return
        try:
            fn(*args)
        except Exception:
            logger.debug("Callback %r failed (ignored)", fn, exc_info=True)

    def _spawn(self, fn: Callable[[], None], name: str) -> None:
        """``fn`` on a worker thread (a Textual thread worker when wired)."""
        if self._run_worker is not None:
            try:
                self._run_worker(fn, name=name, exclusive=False, thread=True)
                return
            except Exception:
                logger.debug("run_worker failed; plain thread", exc_info=True)
        threading.Thread(target=fn, name=name, daemon=True).start()

    def _status(self, text: str | None) -> None:
        self._ui(self._set_replay_phase, text)
        review = self._review
        if review is not None and hasattr(review, "set_progress"):
            self._ui(review.set_progress, text or "")

    def _toast(self, message: str, severity: str = "information") -> None:
        self._ui(self._notify, message, severity)

    def _get_toolbox(self) -> Any:
        if self._toolbox:
            return self._toolbox
        from sandroid.core.toolbox import Toolbox

        return Toolbox

    def _get_task_service(self) -> Any:
        from sandroid.services import get_task_service

        return get_task_service()

    @staticmethod
    def _active_device() -> Any:
        try:
            from sandroid.core.device_manager import DeviceManager

            return DeviceManager.get().active_device
        except Exception:
            return None

    @staticmethod
    def _active_device_name() -> str | None:
        """Name of the active device (AVD name for emulators), or None."""
        try:
            from sandroid.core.device_manager import (
                DeviceManager,
                resolve_device_name,
            )

            dm = DeviceManager.get()
            device = dm.active_device
            if device is None:
                return None
            if device.is_emulator:
                dm.get_avd_name_for_device(device)
            return resolve_device_name(device) or None
        except Exception:
            logger.debug("Could not resolve the active device name", exc_info=True)
            return None

    @staticmethod
    def _shell(serial: str | None, timeout: int = 60) -> Callable[[str], str]:
        """A device shell runner for ``serial`` (raises when it is gone)."""
        from sandroid.core.adb import Adb
        from sandroid.core.adb_utils import device_shell_command

        def run(command: str) -> str:
            stdout, stderr = Adb.send_adb_command(
                device_shell_command(command), serial=serial, timeout=timeout
            )
            err = str(stderr or "").strip()
            low = err.lower()
            # adb's own failures (not the device command's stderr): the
            # device is gone, or the call hung.
            if (
                low.startswith("error:")
                and any(
                    w in low
                    for w in ("not found", "offline", "no devices", "unauthorized")
                )
            ) or low.startswith(("command timed out", "oserror")):
                raise RuntimeError(err or "the device did not answer")
            return stdout if isinstance(stdout, str) else str(stdout or "")

        return run

    def _set_state(self, state: str) -> None:
        with self._state_lock:
            self._state = state

    # -- state ----------------------------------------------------------------

    def is_recording(self) -> bool:
        """A recording is running (or its start point is being saved)."""
        return self._state in ("saving", "recording", "stopping")

    @property
    def is_replaying(self) -> bool:
        """A Rewind (or Rewind + Replay) is running."""
        return self._state == "running"

    @property
    def state(self) -> str:
        return self._state

    @property
    def run_kind(self) -> str | None:
        """``"Replay"`` (Rewind + Replay) or ``"Rewind"`` while one runs."""
        if self._state != "running":
            return None
        return "Replay" if self._run_replays else "Rewind"

    @property
    def recording(self) -> Any:
        """The current recording (:class:`sandroid.core.rewind.Recording`)."""
        return self._rec

    @property
    def current_recording_label(self) -> str | None:
        return self._rec.name if self._rec is not None else None

    def has_recording(self) -> bool:
        """A stopped recording exists that Review can show."""
        return self._rec is not None and self._rec.stopped is not None

    def get_recording_path(self) -> str:
        """The current recording's raw getevent slice (may not exist)."""
        from sandroid.core import rewind

        if self._rec is None:
            return ""
        try:
            return str(
                rewind.recording_dir(self._rec.rec_id) / "recording.getevent.txt"
            )
        except Exception:
            return ""

    recording_seconds = staticmethod(recording_seconds)

    # -- record -----------------------------------------------------------------

    def toggle_recording(self) -> bool:
        """``r``: start a recording, or stop the running one."""
        if self._state == "recording":
            return self.stop_recording()
        return self.start_recording()

    def _start_problem(self) -> tuple[str | None, Any, str | None]:
        """``(problem, device, package)`` for a new recording (the package
        may be None: a recording lists the whole device either way).
        """
        if self._state != "idle":
            if self._state == "running":
                return "A rewind is still running. Wait for it to finish.", None, None
            return "Already recording. Press r to stop.", None, None
        device = self._active_device()
        if device is None:
            return "No device connected.", None, None
        try:
            from sandroid.services import get_spotlight_service

            pkg = get_spotlight_service().get_effective_package()
        except Exception:
            pkg = None
        return None, device, pkg or None

    def start_recording(self, name: str | None = None) -> bool:
        """``r``: save a start point, then start recording (UI thread).

        Returns:
            True when the recording is being started.
        """
        from sandroid.core import rewind

        problem, device, pkg = self._start_problem()
        if problem:
            self._log_warning(problem)
            self._toast(problem, "warning")
            return False
        now = datetime.now()
        rec = rewind.Recording(
            rec_id=rewind.new_rec_id(now),
            name=name or rewind.default_name(now),
            pkg=pkg,
            serial=getattr(device, "serial", None),
            emulator=bool(getattr(device, "is_emulator", False)),
        )
        self._set_state("saving")
        self._status(
            "Saving start point (about 5 s)"
            if rec.emulator
            else "Starting the recording (no start point on a physical device)"
        )
        self._spawn(lambda: self._start_worker(rec), "rewind_record_start")
        return True

    def _start_worker(self, rec: Any) -> dict[str, Any]:
        """Worker: start point, first file list, getevent lease, timeline."""
        from sandroid.core import rewind

        error = None
        try:
            error = self._save_start_point(rec)
            if error is None:
                error = self._begin_capture(rec)
        except Exception as exc:  # never leave the state stuck
            logger.exception("Starting the recording failed")
            error = f"Could not start the recording: {exc}"
        if error is not None:
            # A start point saved for a recording that never started is
            # used by nothing: delete it (never the previous one).
            self._delete_start_point(rec)
            wrapper, self._wrapper = self._wrapper, None
            if wrapper is not None:  # capture failed after the lease
                with contextlib.suppress(Exception):
                    wrapper.stop()
                with contextlib.suppress(Exception):
                    self._get_task_service().unregister("recording")
            self._set_state("idle")
            self._status(None)
            self._ui(self._log_error, error)
            self._toast(error, "error")
            return {"success": False, "message": error}
        previous, self._rec = self._rec, rec
        self._set_state("recording")
        # A Review still open shows the previous recording; its buttons
        # and selections would act on this one.
        self._ui(self._close_review)
        self._ui(self._set_recording_indicator, True)
        self._replace_start_point(previous, rec)
        with contextlib.suppress(Exception):
            rewind.save_recording(rec)
        if rec.start_point_name:
            self._start_cleanup(rec, previous)
        self._ui(self._log_info, f"Recording '{rec.name}' started")
        self._start_ticker(rec)
        return {
            "success": True,
            "rec_id": rec.rec_id,
            "name": rec.name,
            "start_point": rec.start_point_name,
        }

    def _save_start_point(self, rec: Any) -> str | None:
        """Save the snapshot (emulators); a plain error sentence or None."""
        from sandroid.core import rewind

        if not rec.emulator:
            rec.start_point = {"name": None, "saved_ok": False, "pinned": False}
            return None
        avd = self._active_device_name()
        rec.avd = avd
        folder = None
        if avd:
            with contextlib.suppress(Exception):
                from sandroid.core.emulator import avd_dir

                folder = avd_dir(avd)
        problem = rewind.disk_problem(folder)
        if problem:
            return problem
        name = rewind.start_point_name()
        self._guarded(self._suppress_disconnect_guard, True)
        try:
            from sandroid.core.snapshot_policy import acting_as
            from sandroid.services import get_emulator_service

            with acting_as("rewind"):  # start points are Rewind's own names
                ok = bool(get_emulator_service().create_snapshot(name, rec.serial))
        except Exception as exc:
            logger.debug("create_snapshot raised", exc_info=True)
            ok, why = False, str(exc)
        else:
            why = "the emulator did not confirm the save (it may be slow)"
        finally:
            self._guarded(self._suppress_disconnect_guard, False)
        if not ok:
            # A save the console gave up on can still finish in the
            # emulator: delete it once it shows up (only this name).
            threading.Thread(
                target=self._reap_start_point,
                args=(name, rec.serial),
                name="rewind-reap",
                daemon=True,
            ).start()
            return f"Could not save the start point: {why}. Nothing was recorded."
        rec.start_point = {"name": name, "saved_ok": True, "pinned": False}
        return None

    @staticmethod
    def _reap_start_point(
        name: str, serial: str | None, wait_s: float = 180.0, every_s: float = 10.0
    ) -> bool:
        """Delete ``name`` (a ``sandroid_rec_*`` start point whose save timed
        out) once the emulator lists it; give up after ``wait_s``.
        """
        from sandroid.core import rewind

        if not rewind.is_start_point_name(name):
            return False
        try:
            from sandroid.services import get_emulator_service

            service = get_emulator_service()
        except Exception:
            return False
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            try:
                names = {s.name for s in service.list_snapshots()}
            except Exception:
                names = set()
            if name in names:
                from sandroid.core.snapshot_policy import acting_as

                with acting_as("rewind"):
                    return bool(service.delete_snapshot(name, serial))
            time.sleep(every_s)
        return False

    def _begin_capture(self, rec: Any) -> str | None:
        """First file list, the getevent lease, the record-start line."""
        from sandroid.core import rewind
        from sandroid.tui.utils.recording_wrapper import RecordingWrapper

        folder = rewind.recording_dir(rec.rec_id)
        folder.mkdir(parents=True, exist_ok=True)
        rec.custom_paths = self._read_custom_paths()
        rec.monitor_on = self._monitor_running()
        start = self._file_list(rec, "files_start.tsv")
        rec.file_lists["start"] = "files_start.tsv" if start is not None else ""
        # Per recording: the late-writes refresh of the previous recording
        # may still run while this one starts. Older lists are dropped (a
        # whole device list is tens of thousands of files). None: it failed.
        current = self._rec.rec_id if self._rec is not None else None
        self._start_facts = {k: v for k, v in self._start_facts.items() if k == current}
        self._start_facts[rec.rec_id] = start
        wrapper = RecordingWrapper(
            output_file=str(folder / "recording.getevent.txt"), serial=rec.serial
        )
        if not wrapper.start():
            return "Could not start the recording: the input stream did not start."
        self._wrapper = wrapper
        self._wait_tracking(rec.serial)
        self._get_task_service().register(
            name="recording",
            display_name="Recording",
            instance=wrapper,
            stop_callback=wrapper.stop,
        )
        # ISO times without a zone in the app's files are in this timezone.
        rec.device_tz = rewind.device_timezone(self._shell(rec.serial))
        rec.timeline_offset = rewind.timeline_size()
        rec.started = time.time()
        rec.seq["start"] = self._emit_phase(
            "record",
            None,
            kind="record-start",
            summary=f"recording started · {rec.name}",
            data={
                "label": rec.name,
                "rec_id": rec.rec_id,
                "start_point": rec.start_point_name,
                "pkg": rec.pkg,
                "via": "rewind",
            },
        )
        return None

    @staticmethod
    def _wait_tracking(serial: str | None, timeout: float = 5.0) -> bool:
        """Wait until Tracking's getevent stream is live (after a save the
        adb transport blinks; a tap before the stream is back is lost).
        """
        try:
            from sandroid.services.tracking_service import get_tracking

            stream = get_tracking().getevent(serial) if serial else None
        except Exception:
            return False
        if stream is None:
            return False
        try:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if stream.alive:
                    return True
                time.sleep(0.1)
            return bool(stream.alive)
        finally:
            with contextlib.suppress(Exception):
                stream.release()

    def _read_custom_paths(self) -> list[str]:
        """The monitor dialog's paths now (Review's "Custom paths")."""
        if self._custom_paths is None:
            return []
        try:
            return [str(p) for p in (self._custom_paths() or []) if p]
        except Exception:
            logger.debug("custom paths unavailable", exc_info=True)
            return []

    def _monitor_running(self) -> bool | None:
        """The file monitor runs (None: unknown)."""
        try:
            return bool(self._get_task_service().is_running("monitor"))
        except Exception:
            return None

    #: Separates the file list from packages.list in one shell call.
    _OWNERS_MARK = "--sandroid-owners--"

    def _file_list(self, rec: Any, name: str, replay: bool = False) -> dict | None:
        """List the whole device's files, keep the list as TSV, and read who
        owns each app id (``packages.list``) in the same shell call.

        ``replay``: a Rewind + Replay's list (no owners, no warning; see
        :meth:`_replay_list`).
        """
        from sandroid.core import rewind

        command = rewind.file_list_command()
        if not replay:
            command += f"; echo {self._OWNERS_MARK}; {rewind.PACKAGES_LIST_COMMAND}"
        try:
            text = self._shell(rec.serial, timeout=180)(command)
        except Exception:
            logger.debug("file list failed", exc_info=True)
            return None
        listing, _mark, packages = text.partition(self._OWNERS_MARK)
        facts = rewind.parse_file_list(listing)
        owners = rewind.parse_packages_list(packages)
        if owners:
            rec.owners = {str(k): v for k, v in owners.items()}
        if len(facts) < rewind.LIST_FEW_LINES:
            few = len(facts)
            added = self._app_dirs_list(rec, facts)
            if not replay:
                self._ui(
                    self._log_warning,
                    f"The file list has only {few} files: adb may not run as "
                    "root, so most of the device is missing from Review."
                    + (
                        " The app's own folders were listed as well."
                        if added is not None
                        else ""
                    ),
                )
        with contextlib.suppress(Exception):
            rewind.write_file_list(rewind.recording_dir(rec.rec_id) / name, facts)
        return facts

    def _app_dirs_list(self, rec: Any, facts: dict) -> int | None:
        """A short whole device list (no adb root): add the app's own
        folders (``rewind.app_dirs``; shared storage is readable without
        root) to ``facts``. Every list of a recording falls back the same
        way, and with root the app's folders are in the list already.
        Returns how many files were added (None: no app, or it failed).
        """
        from sandroid.core import rewind

        if not rec.pkg:
            return None
        try:
            command = rewind.app_dirs_list_command(rec.pkg)
            text = self._shell(rec.serial, timeout=120)(command)
        except Exception:
            logger.debug("app folders list failed", exc_info=True)
            return None
        extra = rewind.parse_file_list(text)
        added = 0
        for path, fact in extra.items():
            if path not in facts:
                facts[path] = fact
                added += 1
        return added

    def _replay_list(self, rec: Any, stage: str, run: int) -> dict | None:
        """A Rewind + Replay's file list: ``start`` right after the load,
        ``end`` after the replay (``files_run<n>_start.tsv`` /
        ``files_run<n>.tsv``). A recording whose first list has the app's
        folders only (made before whole device lists) gets the app's
        folders only here too, so the two runs count the same files.
        """
        from sandroid.core import rewind

        name = f"files_run{run}.tsv" if stage == "end" else f"files_run{run}_start.tsv"
        facts = self._file_list(rec, name, replay=True)
        if facts is None:
            return None
        if rec.file_lists.get("start"):
            first = rewind.recording_dir(rec.rec_id) / rec.file_lists["start"]
            if rewind.list_version(first) == 1:
                facts = rewind.only_app_dirs(facts, rec.pkg)
        return facts

    def _delete_start_point(self, rec: Any) -> None:
        """Delete ``rec``'s own start point (``sandroid_rec_*`` only)."""
        from sandroid.core import rewind

        name = rec.start_point_name
        if not rewind.is_start_point_name(name):
            return
        try:
            from sandroid.core.snapshot_policy import acting_as
            from sandroid.services import get_emulator_service

            with acting_as("rewind"):
                ok = bool(get_emulator_service().delete_snapshot(name, rec.serial))
        except Exception:
            logger.debug("deleting the unused start point failed", exc_info=True)
            ok = False
        rec.start_point["deleted"] = ok
        if ok:
            rec.start_point["saved_ok"] = False

    def _close_review(self) -> None:
        """Close the open Review (UI thread); a new recording started."""
        review, self._review = self._review, None
        if review is not None and hasattr(review, "close_for_new_recording"):
            self._guarded(review.close_for_new_recording)

    def _replace_start_point(self, previous: Any, rec: Any) -> None:
        """Delete the previous start point unless it is pinned (only
        ``sandroid_rec_*`` names, only after the new one saved).
        """
        from sandroid.core import rewind

        if previous is None or previous.pinned or not rec.start_point_name:
            return
        name = previous.start_point_name
        if not rewind.is_start_point_name(name) or name == rec.start_point_name:
            return
        try:
            from sandroid.core.snapshot_policy import acting_as
            from sandroid.services import get_emulator_service

            with acting_as("rewind"):
                ok = get_emulator_service().delete_snapshot(name, previous.serial)
        except Exception:
            logger.debug("deleting the old start point failed", exc_info=True)
            ok = False
        previous.start_point["deleted"] = bool(ok)
        if ok:
            previous.start_point["saved_ok"] = False
        with contextlib.suppress(Exception):
            rewind.save_recording(previous)

    def _start_cleanup(self, rec: Any, previous: Any) -> None:
        """Remove old start points on a thread of its own: console deletes
        take seconds and must never hold up the recording.
        """
        threading.Thread(
            target=self._remove_old_start_points,
            args=(rec, previous),
            name="rewind-cleanup",
            daemon=True,
        ).start()

    def _remove_old_start_points(self, rec: Any, previous: Any = None) -> int:
        """After a new start point saved: delete every unpinned start point
        left on this AVD by earlier recordings (the AVD's ``snapshots``
        folder). Kept: pinned and imported ones (a pinned recording in any
        session keeps its start point), the new one, the previous one (see
        :meth:`_replace_start_point`), and any name that is not Sandroid's.
        One by one through the emulator console; a failure is one plain log
        line. Returns how many were deleted.
        """
        from sandroid.core import rewind

        if not rec.start_point_name or not rec.avd or not rec.emulator:
            return 0
        if not rec.serial:
            return 0  # never the console of whatever device is current
        try:
            from sandroid.core.emulator import avd_dir
            from sandroid.core.timeline import session_folder

            folder = avd_dir(rec.avd)
            session = session_folder()
            root = session.parent if session else None
            own = rewind.recording_dir(rec.rec_id) / "recording.json"

            def pinned() -> set[str] | None:
                return rewind.pinned_start_points(root, must_see=own)

            keep = pinned()
        except Exception:
            logger.debug("old start points: lookup failed", exc_info=True)
            return 0
        if keep is None:
            # Which start points are pinned is unknown: delete nothing.
            logger.info("Old start points kept: the recordings could not be read")
            return 0
        keep.add(rec.start_point_name)
        if previous is not None and previous.start_point.get("name"):
            keep.add(str(previous.start_point["name"]))
        old = rewind.old_start_points(folder, keep)
        if not old:
            return 0
        try:
            from sandroid.services import get_emulator_service

            service = get_emulator_service()
        except Exception:
            logger.debug("old start points: no emulator service", exc_info=True)
            return 0
        removed, freed, failed = 0, 0, []
        for name, size in old:
            if not rewind.is_start_point_name(name):
                continue
            again = pinned()  # an import may have pinned one meanwhile
            if again is None or name in again:
                continue
            try:
                from sandroid.core.snapshot_policy import acting_as

                with acting_as("rewind"):  # start points are Rewind's own names
                    ok = bool(service.delete_snapshot(name, rec.serial))
            except Exception:
                logger.debug("deleting old start point %s failed", name, exc_info=True)
                ok = False
            if ok:
                removed += 1
                freed += size
            else:
                failed.append(name)
        if removed:
            words = "start point" if removed == 1 else "start points"
            self._ui(
                self._log_info,
                f"Removed {removed} old {words} ({rewind.size_words(freed)})",
            )
        if failed:
            self._ui(
                self._log_warning,
                f"Could not remove {len(failed)} old start point"
                f"{'s' if len(failed) != 1 else ''} ({', '.join(failed[:3])}"
                f"{', ...' if len(failed) > 3 else ''}): the emulator did not "
                "confirm. They stay on the device; recording goes on.",
            )
        return removed

    def _start_ticker(self, rec: Any) -> None:
        self._tick_stop.clear()

        def tick() -> None:
            while not self._tick_stop.wait(1.0):
                if self._state != "recording" or self._rec is not rec:
                    return
                secs = int(time.time() - (rec.started or time.time()))
                tail = "press r to stop"
                if not rec.emulator:
                    tail = "no start point on a physical device"
                self._ui(
                    self._set_replay_phase,
                    f"● Recording '{rec.name}' · {secs // 60}:{secs % 60:02d} · {tail}",
                )

        threading.Thread(target=tick, name="rewind-ticker", daemon=True).start()

    @staticmethod
    def _emit_phase(*args: Any, **kw: Any) -> int | None:
        try:
            from sandroid.core.timeline import get_timeline

            return get_timeline().set_phase(*args, **kw)
        except Exception:
            logger.debug("timeline line failed", exc_info=True)
            return None

    def stop_recording(self, *, open_review: bool = True) -> bool:
        """``r`` while recording: stop, list the changes, open Review."""
        if self._state != "recording":
            self._log_warning("Nothing is recording.")
            return False
        self._set_state("stopping")
        self._tick_stop.set()
        self._status("Stopping recording")
        rec = self._rec
        self._spawn(lambda: self._stop_worker(rec, open_review), "rewind_record_stop")
        return True

    def _stop_worker(self, rec: Any, open_review: bool = True) -> None:
        """Worker: release the lease, second file list, the Review list."""
        from sandroid.core import rewind

        try:
            wrapper, self._wrapper = self._wrapper, None
            if wrapper is not None:
                wrapper.stop()
            with contextlib.suppress(Exception):
                self._get_task_service().unregister("recording")
            rec.stopped = time.time()
            rec.monitor_on_stop = self._monitor_running()
            rec.seq["stop"] = self._emit_phase(
                "live",
                None,
                kind="record-stop",
                summary="recording stopped",
                data={"rec_id": rec.rec_id},
                ref={"of": rec.seq.get("start")} if rec.seq.get("start") else None,
            )
            self._collect_changes(rec, "files_stop.tsv")
            self._emit_result(rec)
            rewind.save_recording(rec)
            self._save_row(rec)
        except Exception as exc:
            logger.exception("Stopping the recording failed")
            self._ui(self._log_error, f"Stopping the recording failed: {exc}")
        finally:
            self._set_state("idle")
            self._ui(self._set_recording_indicator, False)
            self._status(None)
        self._ui(
            self._log_success,
            f"Recording '{rec.name}' stopped: {len(rec.changed)} files changed, "
            f"{len(rec.requests)} requests",
        )
        if open_review:
            self._ui(self.open_review)
        threading.Thread(
            target=self._late_writes, args=(rec,), name="rewind-late", daemon=True
        ).start()
        if not self._quitting:
            self._sweeping.set()
            threading.Thread(
                target=self._privacy_sweep,
                args=(rec,),
                kwargs={"after_stop": True},
                name="rewind-privacy-sweep",
                daemon=True,
            ).start()

    def _privacy_sweep(
        self, rec: Any, run_id: str | None = None, *, after_stop: bool = False
    ) -> bool:
        """Sweep the recorded app's data folders for identity-profile values
        (an active profile only; worker thread, bounded by ``SWEEP_WAIT_S``).
        The records carry the recording's Sessions row id, so its Privacy
        tab and report list what the app stored.

        After a recording stops (``after_stop``): on its own thread,
        holding the list lock, so a Rewind's snapshot load waits for the
        pulls; the row saved at Stop (``rec.run_id``). After a Rewind +
        Replay (``run_id``: the id the row is about to be saved with, see
        :meth:`_row_id`): before the row is saved.
        """
        from sandroid.services.privacy_scan import SWEEP_WAIT_S, sweep_after_run

        try:
            if not after_stop:
                return sweep_after_run(
                    rec.pkg, rec.serial, run_id=run_id, wait=SWEEP_WAIT_S
                )
            with self._list_lock:
                if self._rec is not rec or self._state != "idle":
                    return False  # a new recording started meanwhile
                return sweep_after_run(
                    rec.pkg, rec.serial, run_id=rec.run_id or None, wait=SWEEP_WAIT_S
                )
        except Exception:
            logger.debug("privacy sweep after the recording failed", exc_info=True)
            return False
        finally:
            if after_stop:
                self._sweeping.clear()

    def _collect_changes(self, rec: Any, list_name: str) -> None:
        """File-list diff + monitor paths + requests of the record window."""
        from sandroid.core import rewind

        stop = self._file_list(rec, list_name)
        if stop is not None:
            rec.file_lists["stop"] = list_name
        start = self._start_facts.get(rec.rec_id)
        if start is None and rec.file_lists.get("start"):
            kept = rewind.recording_dir(rec.rec_id) / "files_start.tsv"
            start = rewind.read_file_list(kept)
            if stop is not None and rewind.list_version(kept) == 1:
                # Started before whole device lists: its first list has the
                # app's folders only (anything else would read as new).
                stop = rewind.only_app_dirs(stop, rec.pkg)
        listed = (
            rewind.diff_file_lists(start or {}, stop)
            if stop is not None and start is not None
            else []
        )
        lines = rewind.lines_between(
            rec.seq.get("start"), None, offset=rec.timeline_offset
        )
        # Requests by their own time: the mitmproxy log is read a moment
        # after the request, so its line can come after record-stop.
        in_window = rewind.in_time(
            lines, rec.started, (rec.stopped or 0) + rewind.REQUEST_SLACK_S
        )
        # Rows come from the lists only; a running monitor marks which
        # process wrote a listed file.
        rec.changed = rewind.annotate_changes(listed, rewind.monitor_writers(lines))
        rec.requests = rewind.requests_in(in_window)
        if rec.emulator and not rec.start_point_name:
            rec.note = "The start point is gone. Record again to rewind."

    def _emit_result(self, rec: Any) -> None:
        try:
            from sandroid.core.timeline import get_timeline

            get_timeline().emit(
                "run",
                "record-result",
                summary=f"recording · {len(rec.changed)} files changed",
                data={
                    "rec_id": rec.rec_id,
                    "changed": len(rec.changed),
                    "selected": len(rec.selected),
                    "requests": len(rec.requests),
                    "completed": True,
                    "cancelled": False,
                },
                ref={"of": rec.seq.get("stop")} if rec.seq.get("stop") else None,
            )
        except Exception:
            logger.debug("record-result line failed", exc_info=True)

    def _late_writes(self, rec: Any, wait: float | None = None) -> None:
        """The Review list keeps filling for a few seconds after Stop."""
        from sandroid.core import rewind

        self._ui(self._review_refresh, rec, True)
        time.sleep(rewind.LATE_WRITES_S if wait is None else wait)
        # Not while a Rewind runs (the list would read the start point and
        # empty the Review) or a new recording is starting. The lock keeps a
        # Rewind's snapshot load from starting in the middle of the list.
        with self._list_lock:
            if self._rec is rec and not _rewound(rec) and self._state == "idle":
                with contextlib.suppress(Exception):
                    self._collect_changes(rec, "files_late.tsv")
                    rewind.save_recording(rec)
                    self._save_row(rec)
        self._ui(self._review_refresh, rec, False)

    def _review_refresh(self, rec: Any, filling: bool) -> None:
        review = self._review
        if review is not None and getattr(review, "rec", None) is rec:
            with contextlib.suppress(Exception):
                review.refresh_lists(filling=filling)

    # -- review and selection -------------------------------------------------

    def open_review(self) -> bool:
        """``p`` (or Stop): open Review for the current recording."""
        if self._rec is None or self._rec.stopped is None:
            self._toast("Nothing recorded yet. Press r to record.", "warning")
            return False
        if self._review is not None and getattr(self._review, "rec", None) is not (
            self._rec
        ):
            self._close_review()  # it shows an older recording
        if self._review is not None or self._push_modal is None:
            return self._review is not None
        from sandroid.tui.modals.review_modal import ReviewModal

        modal = ReviewModal(self._rec, self)
        self._review = modal

        def closed(_result: Any = None) -> None:
            if self._review is modal:
                self._review = None

        self._push_modal(modal, closed)
        return True

    def review_closed(self, modal: Any) -> None:
        if self._review is modal:
            self._review = None

    def rename(self, name: str) -> None:
        from sandroid.core import rewind

        rec = self._rec
        if rec is None or not name.strip():
            return
        rec.name = name.strip()[:80]
        # recording.json (large for a whole device recording) and the
        # Sessions row's label (outside its bundle, which may be sealed) are
        # written off the UI thread. The name field calls this on every
        # key: one worker writes, always ending with the newest name.
        with self._label_lock:
            self._label_pending = (rec, rec.run_id or "", rec.name)
            if self._label_busy:
                return
            self._label_busy = True
        self._spawn(self._label_worker, "rewind_rename")

    def _label_worker(self) -> None:
        from sandroid.core import rewind, run_history

        while True:
            with self._label_lock:
                item, self._label_pending = self._label_pending, None
                if item is None:
                    self._label_busy = False
                    return
            rec, run_id, name = item
            try:
                rewind.save_recording(rec)
            except Exception:
                logger.debug("saving the renamed recording failed", exc_info=True)
            if not run_id:
                continue
            try:
                run_history.update_label(run_id, name)
            except Exception:
                logger.debug("renaming the Sessions row failed", exc_info=True)

    def set_pinned(self, pinned: bool, rec: Any = None) -> None:
        """Keep (``pinned``) a recording's start point or not: ``rec`` (the
        Review's recording), else the current one. Saved at once: quit and
        the next recording read it.
        """
        from sandroid.core import rewind

        rec = rec if rec is not None else self._rec
        if rec is None or not rec.start_point_name:
            return
        rec.start_point["pinned"] = bool(pinned)
        with contextlib.suppress(Exception):
            rewind.save_recording(rec)

    def rewind_problem(self, rec: Any = None) -> str | None:
        """Why Rewind cannot run now (plain words), or None."""
        rec = rec or self._rec
        # The state first: while recording, the current recording has not
        # stopped yet, which is not "nothing recorded".
        if self._state == "running":
            return "A rewind is already running."
        if self._state != "idle":
            return "Stop the recording first (press r)."
        if rec is None or rec.stopped is None:
            return "Nothing recorded yet."
        if self._pending_after:
            n = len(self._pending_after)
            return f"Saving After of {n} file{'s' if n != 1 else ''}. Wait a moment."
        if not rec.emulator:
            return "Rewind needs an emulator: physical devices have no snapshots."
        if not rec.start_point_name:
            return "The start point is gone. Record again to rewind."
        device = self._active_device()
        if device is None:
            return "No device connected."
        if getattr(device, "serial", None) != rec.serial:
            return (
                f"The recording was made on {rec.serial}; the device now is "
                f"{getattr(device, 'serial', '?')}."
            )
        return None

    def select_file(self, path: str, selected: bool) -> None:
        """Select (watch ★ + pull After) or unselect a Review file.

        A SQLite ``-wal`` / ``-journal`` / ``-shm`` file stands for its
        database: the database is watched and copied (its pulls carry the
        companions), so the result is a table diff, not a byte comparison.
        """
        from sandroid.core import rewind

        path = rewind.main_database(path)
        rec = self._rec
        if rec is None:
            return
        if self._state != "idle":
            # A Rewind (or a recording) runs: the device is not after the
            # action, so no After now, and the selection stays as it is.
            self._toast("Wait until the rewind has finished.", "warning")
            return
        if not selected:
            if path in rec.selected:
                rec.selected.remove(path)
            with contextlib.suppress(Exception):
                rewind.save_recording(rec)
            if path in self._review_watched:
                self._review_watched.discard(path)
                view = self._watchlist() if self._watchlist else None
                if view is not None:
                    with contextlib.suppress(Exception):
                        view.unwatch(path)
            return
        if path in rec.selected:
            return
        rec.selected.append(path)
        with contextlib.suppress(Exception):
            rewind.save_recording(rec)
        view = self._watchlist() if self._watchlist else None
        if view is not None:
            was_watched = True  # unknown: never unwatch it on a deselect
            with contextlib.suppress(Exception):
                was_watched = bool(view.is_watched(path))
            with contextlib.suppress(Exception):
                if view.add_path(path, pull_first=False) and not was_watched:
                    self._review_watched.add(path)
        if _rewound(rec):
            # The device is no longer after the action: no After any more.
            if path not in rec.late_selected and not rec.role_version(path, "after"):
                rec.late_selected.append(path)
                with contextlib.suppress(Exception):
                    rewind.save_recording(rec)
            self._review_file_state(
                path,
                "no After from your run: selected after a Rewind"
                if not rec.role_version(path, "after")
                else "After kept from before the Rewind",
            )
            return
        if view is None:
            self._review_file_state(path, "could not watch: the Files lens is missing")
            return
        self._review_file_state(path, "saving After")
        self._pending_after.add(path)
        self._review_buttons()
        self._spawn(lambda: self._pull_after(rec, view, path), "rewind_after")

    def _pull_after(self, rec: Any, view: Any, path: str) -> None:
        from sandroid.core import rewind

        try:
            version, error = view.pull_role(path, "after", rec.rec_id, 1)
        finally:
            self._pending_after.discard(path)
            self._review_buttons()
        if version is not None or error is None:
            rec.set_role(path, "after", version)
            rec.after_at[path] = time.time()
            with contextlib.suppress(Exception):
                rewind.save_recording(rec)
        if error:
            text = f"Could not copy {path}: {error}."
            self._ui(self._log_warning, text)
            self._review_file_state(path, "After failed")
        elif version == rewind.ABSENT:
            self._review_file_state(path, "After saved (not on the device)")
        else:
            self._review_file_state(path, "After saved")

    def _review_buttons(self) -> None:
        review = self._review
        if review is not None and hasattr(review, "refresh_buttons"):
            self._ui(review.refresh_buttons)

    def _review_file_state(self, path: str, text: str) -> None:
        review = self._review
        if review is not None and hasattr(review, "set_file_state"):
            self._ui(review.set_file_state, path, text)

    def select_flow(self, row: dict[str, Any], selected: bool) -> None:
        """Select a request for the comparison after Rewind + Replay."""
        from sandroid.core import rewind

        rec = self._rec
        if rec is None or self._state != "idle":
            return
        key = (row.get("seq"), row.get("flow_id"))
        rec.selected_flows = [
            r for r in rec.selected_flows if (r.get("seq"), r.get("flow_id")) != key
        ]
        if selected:
            rec.selected_flows.append(dict(row))
        with contextlib.suppress(Exception):
            rewind.save_recording(rec)

    # -- rewind -----------------------------------------------------------------

    def start_rewind(self, replay: bool, *, owner_id: str | None = None) -> bool:
        """Rewind (``replay=False``) or Rewind + Replay, on a worker."""
        problem = self.rewind_problem()
        if problem:
            self._log_warning(problem)
            self._toast(problem, "warning")
            return False
        rec = self._rec
        view = self._watchlist() if self._watchlist else None
        self._run_replays = bool(replay)
        self._set_state("running")
        self._replay_owner_id = owner_id
        self._stop_reason = "stopped"
        self._cancel.clear()
        self._run_done.clear()
        self._ui(self._set_replay_indicator, True)
        self._spawn(lambda: self._rewind_worker(rec, replay, view), "rewind_run")
        return True

    def stop_rewind(self, reason: str = "stopped") -> bool:
        """Ask the running Rewind / Replay to stop (Stop in Review, quit).

        ``reason`` is what the run records (``stopped``, ``stopped by quit``).
        """
        if self._state != "running":
            return False
        if not self._cancel.is_set():
            self._stop_reason = reason
        self._cancel.set()
        self._status(
            "Stopping the replay" if self._run_replays else "Stopping the rewind"
        )
        return True

    def stop_playback(self, reason: str = "stopped by quit") -> bool:
        """Stop a running Rewind / Replay because Sandroid quits."""
        return self.stop_rewind(reason)

    def _deps(self, rec: Any, view: Any, replay: bool) -> Any:
        from sandroid.core import rewind

        shell = self._shell(rec.serial)

        def network_sleep(seconds: float) -> None:
            if self._cancel.wait(seconds):
                raise rewind.RewindStoppedError(
                    f"{'Replay' if replay else 'Rewind'} {self._stop_reason}."
                )

        def load(name: str, serial: str | None) -> bool:
            from sandroid.services import emulator_service, get_emulator_service

            self._guarded(self._suppress_disconnect_guard, True)
            try:
                service = get_emulator_service()
                ok = bool(service.load_snapshot(name, serial, reset_network=False))
            finally:
                self._guarded(self._suppress_disconnect_guard, False)
            if not ok and not _device_ready(serial):
                # The console gave up (timeout) while the emulator went on:
                # whether the start point was loaded is unknown. The service
                # prepares the device again once it answers.
                raise rewind.RewindStoppedError(
                    "Could not go back to the start point: the emulator did not "
                    "answer in time. The device state is unknown (it may still "
                    "be loading the start point); Sandroid prepares the device "
                    "again (clock, SELinux, Frida, network) as soon as it "
                    "answers. Check the emulator before going on."
                )
            if ok:
                # Dead connections restored from the snapshot: reset the
                # network and wait until it is back before step 1.
                self._status("Resetting the device network")
                emulator_service.reset_network_after_load(serial, sleep=network_sleep)
            return ok

        def pull(path: str, role: str, rec_id: str, run: int) -> Any:
            if view is None:
                return rewind.PullOutcome(None, "the Files lens is missing")
            version, error = view.pull_role(path, role, rec_id, run)
            return rewind.PullOutcome(version, error)

        return rewind.RewindDeps(
            load_snapshot=load,
            shell=shell,  # nosec B604 - our keyword, not subprocess
            pull=pull,
            # EmulatorService.load_snapshot already drops the frida handles
            # and the Spotlight PID and runs the post-load steps.
            stop_monitor=self._stop_monitor_before_revert,
            progress=self._status,
            cancelled=self._cancel.is_set,
            replay=self._replay if replay else None,
            stop_reason=lambda: self._stop_reason,
            list_files=lambda stage, run: self._replay_list(rec, stage, run),
        )

    def _rewind_worker(self, rec: Any, replay: bool, view: Any) -> dict[str, Any]:
        from sandroid.core import rewind

        outcome = None
        run_id = None
        try:
            if self._sweeping.is_set():
                self._status("Waiting for the privacy file sweep")
            with self._list_lock:
                pass  # a late file list or privacy sweep finishes first
            runner = rewind.RewindRunner(rec, self._deps(rec, view, replay))
            outcome = runner.run(replay=replay)
            if outcome.monitor_config is not None:
                self._ui(self._resume_after, outcome.monitor_config)
            self._keep_request_keys(rec)
            # The id the save below uses (the replay sweep's records carry it).
            run_id = self._row_id(rec)
            if replay and not self._cancel.is_set():
                # The replayed app's stored data, before the run is saved.
                self._status("Sweeping the app's data for profile values")
                self._privacy_sweep(rec, run_id=run_id)
            run_id = self._save_row(rec, notify=False, run_id=run_id)
        except Exception as exc:
            logger.exception("Rewind failed")
            self._ui(self._log_error, f"Rewind failed: {exc}")
        finally:
            self._set_state("idle")
            self._release_replay_world_lease()
            self._ui(self._set_replay_indicator, False)
            self._status(None)
            self._run_done.set()  # the run is saved (a quit waits for it)
        if outcome is not None:
            if outcome.error:
                self._ui(self._log_warning, outcome.error)
                self._toast(outcome.error, "warning")
            elif outcome.result == rewind.DIVERGED:
                # Never a success: the steps did not reach what your run did.
                words = rewind.diverged_words(outcome)
                self._ui(self._log_warning, words)
                self._toast(words, "warning")
            elif outcome.result == rewind.UNCHECKED:
                # Not a success either: some steps were not confirmed.
                words = rewind.unchecked_words(outcome)
                self._ui(self._log_warning, words)
                self._toast(words, "warning")
            elif outcome.result in ("replayed", "rewound"):
                done = (
                    "Done. The device shows the replayed result."
                    if outcome.result == "replayed"
                    else "Done. The device is at the start point."
                )
                self._ui(self._log_success, done)
                self._toast(done)
        if run_id and self._on_run_saved:
            self._ui(self._on_run_saved, run_id)
        review = self._review
        if review is not None and hasattr(review, "refresh_lists"):
            self._ui(review.refresh_lists)
        return {
            "success": outcome is not None
            and not outcome.error
            and outcome.result in ("replayed", "rewound"),
            "run_id": run_id,
            "error": None if outcome is None else outcome.error,
            "result": None if outcome is None else outcome.result,
            "diverged_at_step": None if outcome is None else outcome.diverged_at_step,
            "unchecked_steps": [] if outcome is None else list(outcome.unchecked_steps),
        }

    def _keep_request_keys(self, rec: Any) -> None:
        """Keep the requests the latest replay sent (method + host + path,
        ``run["request_keys"]``) for "seen in N of M runs" (the same lines
        as the Sessions row's requests per run; the run ends after its
        copies and file list, so the request log has caught up).
        """
        from sandroid.core import rewind

        last = rec.runs[-1] if rec.runs else None
        if not last or last.get("kind") != "rewind-replay":
            return
        try:
            reqs = rewind.requests_in(self._replay_lines(rec, last))
        except Exception:
            logger.debug("replay requests unavailable", exc_info=True)
            return
        last["request_keys"] = sorted({rewind.request_key(r) for r in reqs})

    def _resume_after(self, config: Any) -> None:
        """Restart the monitor after a Rewind (offer it if that fails)."""
        ok = False
        if self._resume_monitor is not None:
            try:
                ok = bool(self._resume_monitor(config))
            except Exception:
                logger.debug("monitor resume failed", exc_info=True)
        if not ok:
            self._guarded(self._on_monitor_resume_available, config)

    def _replay(self, rec: Any, runner: Any) -> dict[str, Any]:
        """Rewind + Replay's steps (the device is at the start point)."""
        from sandroid.core import rewind
        from sandroid.features.player import StepReplayer, extract_steps

        # Tracking writes an input line up to a moment after the finger is
        # up, so the last tap can come after record-stop: lines are taken
        # by time (the steps' own actor filter drops replayed lines).
        lines = rewind.in_time(
            rewind.lines_between(
                rec.seq.get("start"),
                getattr(runner, "start_seq", None),
                offset=rec.timeline_offset,
            ),
            None,
            rec.stopped,
        )
        steps = extract_steps(lines)
        if not steps:
            return {
                "steps": [],
                "stopped_at_step": None,
                "error": "No steps were recorded (Tracking saw no input); nothing "
                "was replayed. The device is at the start point.",
            }
        tracking = None
        own_gen = None
        try:
            from sandroid.services.tracking_service import get_tracking

            tracking = get_tracking()
            if not tracking.is_active(rec.serial):
                own_gen = tracking.start_session(rec.serial, reason="replay")
        except Exception:
            logger.debug("Tracking for the replay failed", exc_info=True)

        def helper() -> Any:
            return tracking.live_helper() if tracking is not None else None

        # The helper restarts after the load: give it a moment before step 1.
        deadline = time.monotonic() + 15.0
        while helper() is None and time.monotonic() < deadline:
            if self._cancel.wait(0.25):
                break

        def emit(*args: Any, **kw: Any) -> int | None:
            from sandroid.core.timeline import get_timeline

            return get_timeline().emit(*args, **kw)

        last_t = max((t for t in (_step_time(st) for st in steps) if t), default=None)
        # Wait as long after the last step as your run did: its recorded
        # tail, last input to Stop (never the time until a file was selected
        # in Review, which can be minutes later).
        until = rec.stopped or 0.0
        tail = (until - last_t) if (until and last_t) else None
        first_t = min((t for t in (_step_time(st) for st in steps) if t), default=None)
        try:
            report = StepReplayer(
                tail_s=tail,
                shell=runner.deps.shell,  # nosec B604 - our keyword, not subprocess
                helper=helper,
                cancelled=self._cancel.is_set,
                stop_reason=lambda: self._stop_reason,
                progress=self._status,
                emit=emit,
                raw_lines=_raw_reader(),
            ).run(steps)
            # When your run did step 1: the verdict's rule 2 measures from it.
            return {**report, "recorded_first_step_at": first_t}
        finally:
            if own_gen is not None and tracking is not None:
                with contextlib.suppress(Exception):
                    tracking.stop(reason="replay", only_gen=own_gen)

    def _stop_monitor_before_revert(self) -> Any | None:
        """Stop the file monitor before a snapshot load (its adb shell does
        not survive it); returns its config so it can be restarted.
        """
        try:
            task_service = self._get_task_service()
            if not task_service.is_running("monitor"):
                return None
            task = task_service.get_task("monitor")
            config = getattr(getattr(task, "instance", None), "config", None)
            task_service.stop("monitor")
            self._ui(
                self._log_info,
                "File monitor paused for the rewind; it restarts afterwards.",
            )
            self._ui(self._on_monitor_stopped_for_playback)
            return config
        except Exception as e:
            logger.debug(f"monitor auto-stop failed: {e}", exc_info=True)
            return None

    def _release_replay_world_lease(self) -> None:
        """Release an AI-held ``ResourceId.WORLD`` lease, if any."""
        owner = self._replay_owner_id
        self._replay_owner_id = None
        if not owner:
            return
        try:
            from sandroid.ai.arbiter import ResourceId, get_arbiter

            get_arbiter().release_resources(owner, frozenset({ResourceId.WORLD}))
        except Exception:
            logger.debug("Failed to release replay WORLD lease", exc_info=True)

    # -- results ----------------------------------------------------------------

    def results(self, rec: Any = None, reader: str = "ui") -> dict[str, Any]:
        """Per-file and per-request results of the recording's latest run.

        ``reader`` picks the masking setting (``ui``: ``timeline.
        mask_sensitive``, ``ai``: ``ai.mask_sensitive``): while it is on,
        text typed into sensitive fields is hidden in every shown value.
        """
        from sandroid.core import rewind

        rec = rec or self._rec
        if rec is None:
            return {"files": [], "flows": []}
        last_kind = rec.runs[-1].get("kind") if rec.runs else None
        with_replay = last_kind in (None, "rewind-replay")
        secrets = rewind.hidden_texts(rec, reader)
        files = [
            rewind.file_result(rec, p, with_replay=with_replay, secrets=secrets)
            for p in rec.selected
        ]
        flows = []
        last = rec.runs[-1] if rec.runs else None
        if last and last.get("kind") == "rewind-replay" and rec.selected_flows:
            replay_lines = self._replay_lines(rec, last)
            replay_reqs = rewind.requests_in(replay_lines)
            read = rewind.flow_detail_reader()
            flows = [
                rewind.compare_flow(f, replay_reqs, read) for f in rec.selected_flows
            ]
        return {"files": files, "flows": flows}

    def run_requests(self, rec: Any = None) -> dict[str, list[dict[str, Any]]]:
        """Requests per run: ``{"Your run": [...], "Replay": [...]}``."""
        from sandroid.core import rewind

        rec = rec or self._rec
        out = {"Your run": list(rec.requests) if rec else []}
        last = rec.runs[-1] if rec and rec.runs else None
        if last and last.get("kind") == "rewind-replay":
            out["Replay"] = rewind.requests_in(self._replay_lines(rec, last))
        return out

    @staticmethod
    def _replay_lines(rec: Any, run: dict[str, Any]) -> list[dict]:
        """The replay's lines by time: from its replay phase to its end (plus
        the request log's delay), so a late request still counts.
        """
        from sandroid.core import rewind

        seq = run.get("seq") or {}
        lines = rewind.lines_between(
            seq.get("replay") or seq.get("start"), None, offset=rec.timeline_offset
        )
        t0 = run.get("replay_started") or run.get("started")
        if not isinstance(t0, (int, float)):
            return lines
        end = run.get("ended")
        t1 = end + rewind.REQUEST_SLACK_S if isinstance(end, (int, float)) else None
        return rewind.in_time(lines, t0, t1)

    #: Per-run keys kept in the Sessions row (``rewind["runs"]``).
    _RUN_KEYS = (
        "n",
        "kind",
        "result",
        "error",
        "started",
        "replay_started",
        "ended",
        "stopped_at_step",
        "diverged_at_step",
        "diverged",
        "unchecked_steps",
        "loaded",
        "replay_copied",
        "verdicts",
    )

    @staticmethod
    def _row_id(rec: Any) -> str | None:
        """The run id the next save of ``rec``'s Sessions row uses: its own,
        or a new one when it has none yet or its bundle was sealed (a report
        was written for it). None: the user deleted the row (it stays
        deleted, nothing is saved).
        """
        from sandroid.core import run_history

        run_id = rec.run_id
        if run_id and run_history.was_deleted(run_id):
            return None
        if not run_id or run_history.is_sealed(run_id):
            run_id = run_history.new_run_id()
        return run_id

    def _save_row(
        self, rec: Any, *, notify: bool = True, run_id: str | None = None
    ) -> str | None:
        """Save the recording as its one Sessions row; returns its run id.

        Idempotent: the whole row is built from ``rec`` each time (the
        recording, what changed, its requests, and every Rewind in
        ``rewind["runs"]`` with the latest one's results on top). Called at
        Stop, after the late writes and after each Rewind, always holding
        ``_list_lock`` so two saves never interleave. A row whose bundle
        was sealed (a report was written for it) is never rewritten: the
        recording moves to a new row, and the sealed one stays as that
        report's evidence. ``run_id``: the id :meth:`_row_id` decided before
        (a Rewind + Replay's privacy sweep ran with it); else decided here.
        """
        from sandroid.core import rewind, run_history

        with self._list_lock:
            try:
                if rec.run_id and run_history.was_deleted(rec.run_id):
                    # The user deleted its Sessions row: it stays deleted.
                    rewind.save_recording(rec)
                    return None
                run_id = run_id or self._row_id(rec)
                if run_id is None:
                    return None
                record, _verdicts = self._row_record(rec, run_id)
                run_history.save_run(record)
                rec.run_id = run_id
                rewind.save_recording(rec)
                self._last_run_id = run_id
            except Exception as exc:
                logger.exception("Saving the recording's Sessions row failed")
                self._ui(self._log_error, f"Could not save the recording: {exc}")
                return None
        if notify:
            self._ui(self._on_run_saved, run_id)
        return run_id

    def _row_record(self, rec: Any, run_id: str) -> tuple[Any, dict[str, str]]:
        """The Sessions row of ``rec`` and the latest run's verdicts."""
        from sandroid.core import rewind, run_history
        from sandroid.core.timeline import timeline_folder

        last = rec.runs[-1] if rec.runs else None
        # run.json is read by the Sessions lens and the AI: masked when
        # either reader masks.
        res = self.results(rec, reader="any") if last else {"files": [], "flows": []}
        compared: dict[str, list[str]] = {}
        verdicts: dict[str, str] = {}
        volatile: dict[str, Any] = {}
        for fr in res["files"]:
            compared[fr.path] = rewind.result_lines(fr)
            verdicts[fr.path] = fr.verdict
            if fr.volatile:
                volatile[fr.path] = fr.volatile
        if last is not None:
            # Before the row is built: its rewind["runs"] carries them.
            last["run_id"] = run_id
            last["verdicts"] = verdicts
        # Compared files carry their result lines; the rest are bare paths.
        changed: list[Any] = [{p: lines} for p, lines in compared.items()]
        new: list[str] = []
        deleted: list[str] = []
        counts = {"changed": 0, "new": 0, "deleted": 0}
        for entry in rec.changed:
            path = str(entry.get("path") or "")
            state = entry.get("state")
            state = state if state in counts else "changed"
            counts[state] += 1
            if path in compared:
                continue
            {"new": new, "deleted": deleted}.get(state, changed).append(path)
        requests = {
            k: [rewind.request_text(r) for r in v]
            for k, v in self.run_requests(rec).items()
        }
        ends = [rec.stopped or 0.0] + [
            r["ended"] for r in rec.runs if isinstance(r.get("ended"), (int, float))
        ]
        started = rec.started or time.time()
        unchecked = list((last or {}).get("unchecked_steps") or [])
        record = run_history.RunRecord(
            schema_version=run_history.SCHEMA_VERSION,
            run_id=run_id,
            label=rec.name,
            # The recording's window: the scope the lenses and the privacy
            # findings read; each Rewind's own window is in rewind["runs"].
            recorded_at=datetime.fromtimestamp(started).isoformat(),
            completed_at=datetime.fromtimestamp(max(ends) or started).isoformat(),
            device_name=rec.avd or self._active_device_name() or "unknown",
            recording_path=str(
                rewind.recording_dir(rec.rec_id) / "recording.getevent.txt"
            ),
            duration=int((rec.stopped or 0) - (rec.started or 0)),
            error=(last or {}).get("error"),
            changed_files=changed,
            new_files=new,
            deleted_files=deleted,
            counts={
                **counts,
                # The Review list (changed in your run) and how many of its
                # files were selected for comparison.
                "recorded": len(rec.changed),
                "compared": len(compared),
            },
            timeline_folder=str(timeline_folder()),
            record_window=[rec.started or 0.0, rec.stopped or 0.0],
            mode=(last.get("kind") or "rewind") if last else "record",
            rec_id=rec.rec_id,
            result=(last.get("result") or "stopped") if last else "recorded",
            unchecked_count=len(unchecked),
            verdicts=verdicts,
            rewind={
                # The latest Rewind (the Sessions lens and reports read these).
                "steps": (last or {}).get("steps") or [],
                "stopped_at_step": (last or {}).get("stopped_at_step"),
                "diverged_at_step": (last or {}).get("diverged_at_step"),
                "diverged": (last or {}).get("diverged"),
                "unchecked_steps": unchecked,
                "result_words": rewind.result_words(last) if last else "recorded",
                "note": rewind.diverged_note(last),
                "flows": [rewind.flow_result_lines(f) for f in res["flows"]],
                "requests": requests,
                "run": (last or {}).get("n", 1),
                # Per file: the fields a rule explains (both values).
                "volatile": volatile,
                # Every Rewind of the recording, oldest first.
                "runs": [
                    {
                        **{k: r.get(k) for k in self._RUN_KEYS},
                        "result_words": rewind.result_words(r),
                    }
                    for r in rec.runs
                ],
                # The recording itself.
                "package": rec.pkg,
                "emulator": bool(rec.emulator),
                "start_point_gone": bool(rec.emulator and not rec.start_point_name),
                "monitor_on": rec.monitor_on,
                "monitor_on_stop": rec.monitor_on_stop,
                # "changed in N of M runs" (your run + counted replays).
                "counts": rewind.run_counts(rec).to_dict(),
            },
        )
        return record, verdicts

    # -- quit ---------------------------------------------------------------------

    def quit_note(self) -> str | None:
        """What quitting stops, for the quit dialog (a recording is named by
        its task already).
        """
        if self._state == "running":
            return "stops the replay" if self._run_replays else "stops the rewind"
        return None

    def finish_for_quit(self, budget: float = 6.0) -> None:
        """Sandroid quits (quit thread, before Tracking stops): a running
        Rewind stops ("stopped by quit") and its run is saved; a running
        recording is stopped and finalised (stopped time, the changed files)
        without opening Review. Bounded by ``budget`` seconds.
        """
        deadline = time.monotonic() + budget
        self._quitting = True
        if self._state == "running":
            self.stop_rewind("stopped by quit")
            self._run_done.wait(max(0.0, deadline - time.monotonic()))
        if self._state == "recording" and self._rec is not None:
            self._set_state("stopping")
            self._tick_stop.set()
            self._stop_worker(self._rec, open_review=False)

    def delete_session_start_point(self) -> bool:
        """Quit: delete this session's start point unless it is kept.

        Review (and so Rewind) is per session: after a restart nothing can
        use it, and each one is 70+ MB. Only a ``sandroid_rec_*`` name this
        session saved (``saved_ok``), never a pinned or imported one, and
        never while a recording or Rewind still runs. Returns whether it was
        deleted.
        """
        from sandroid.core import rewind

        rec = self._rec
        if rec is None or self._state not in ("idle",):
            return False
        sp = rec.start_point or {}
        if rec.pinned or sp.get("imported") or not rec.emulator:
            return False
        if not rewind.is_start_point_name(rec.start_point_name):
            return False
        self._delete_start_point(rec)
        with contextlib.suppress(Exception):
            rewind.save_recording(rec)
        return bool(rec.start_point.get("deleted"))

    # -- AI chat (tool-dispatch thread, never the UI thread) --------------------

    def start_recording_chat(self, label: str | None = None) -> dict[str, Any]:
        """Start a recording from the AI chat (blocking; worker thread)."""
        from sandroid.core import rewind

        problem, device, pkg = self._start_problem()
        if problem:
            return {"success": False, "message": problem}
        now = datetime.now()
        rec = rewind.Recording(
            rec_id=rewind.new_rec_id(now),
            name=(label or "").strip() or rewind.default_name(now),
            pkg=pkg,
            serial=getattr(device, "serial", None),
            emulator=bool(getattr(device, "is_emulator", False)),
        )
        self._set_state("saving")
        self._status(
            "Saving start point (about 5 s)"
            if rec.emulator
            else "Starting the recording (no start point on a physical device)"
        )
        return self._start_worker(rec)

    def stop_recording_chat(self, scope: str | None = None) -> dict[str, Any]:
        """Stop the recording from the AI chat; returns the Review list
        (``scope``: see :meth:`review_dict`).
        """
        if self._state != "recording":
            return {"success": False, "message": "No recording in progress"}
        self._set_state("stopping")
        self._tick_stop.set()
        rec = self._rec
        self._stop_worker(rec, open_review=False)
        # Computed once, here, with the caller's scope.
        return {"success": True, **self.review_dict(rec, scope=scope)}

    def start_rewind_chat(
        self,
        paths: list[str] | None = None,
        replay: bool = True,
        owner_id: str | None = None,
    ) -> dict[str, Any]:
        """Select ``paths`` (watch + After) and start Rewind (+ Replay)."""
        rec = self._rec
        problem = self.rewind_problem()
        if problem:
            return {"success": False, "message": problem}
        known = {e.get("path") for e in rec.changed}
        unknown = [p for p in paths or [] if p not in known and p not in rec.selected]
        if unknown:
            return {
                "success": False,
                "message": "Not in the Review list: " + ", ".join(unknown[:5]),
            }
        view = None
        if self._watchlist is not None:
            box: list[Any] = []
            done = threading.Event()

            def get() -> None:
                try:
                    box.append(self._watchlist())
                finally:
                    done.set()

            self._ui(get)
            done.wait(5.0)
            view = box[0] if box else None
        for path in paths or []:
            if path in rec.selected:
                continue
            rec.selected.append(path)
            if view is not None:
                self._ui(lambda p=path: view.add_path(p, pull_first=False))
                if not _rewound(rec):
                    self._pull_after(rec, view, path)
        started = self._call_from_thread(
            lambda: self.start_rewind(replay, owner_id=owner_id)
        )
        if started is False:
            return {"success": False, "message": self.rewind_problem() or "not started"}
        return {
            "success": True,
            "selected": list(rec.selected),
            "mode": "rewind-replay" if replay else "rewind",
        }

    #: Review rows the AI tools get at most (the counts cover every row).
    AI_ROWS = 200

    def review_dict(self, rec: Any = None, scope: str | None = None) -> dict[str, Any]:
        """The Review list and the latest results, for the AI tools.

        ``scope`` is Review's "Show:" choice: ``app`` (the app's folders,
        the default with an app), ``custom`` (the monitor dialog's paths at
        the start) or ``device`` (the whole device, the default without an
        app). At most :attr:`AI_ROWS` rows; ``groups`` counts the scope's
        rows by owner, and ``hidden_by_scope`` the rows the scope leaves out.
        """
        rec = rec or self._rec
        if rec is None:
            return {"recording": None}
        res = self.results(rec, reader="ai")
        from sandroid.core import rewind

        if scope not in rewind.SCOPE_WORDS:
            scope = rewind.default_scope(rec.pkg)
        shown = rewind.scope_filter(rec.changed, scope, rec.pkg, rec.custom_paths)
        groups = rewind.group_changes(shown, rec.pkg, rec.owners)
        counts = rewind.run_counts(rec)
        many = counts.total > 1
        rows = [
            {**e, "owner": rewind.owner_words(e.get("uid"), rec.owners, rec.pkg,
                                              e.get("path")),
             **({"changed_in_runs": counts.files.get(e.get("path"), 1)}
                if many else {})}
            for e in shown[: self.AI_ROWS]
        ]  # fmt: skip
        hidden = len(rec.changed) - len(shown)
        notes = []
        if len(shown) > len(rows):
            notes.append(f"Only the first {len(rows)} of {len(shown)} rows are listed.")
        if hidden:
            notes.append(
                f"{hidden} more changed files are outside this scope "
                "(scope='device' shows the whole device)."
            )
        monitor = rewind.monitor_words(rec.monitor_on, rec.monitor_on_stop)
        if monitor:
            notes.append(monitor)
        requests = [
            (
                {**r, "seen_in_runs": counts.requests.get(rewind.request_key(r), 1)}
                if many
                else r
            )
            for r in rec.requests[: self.AI_ROWS]
        ]
        if len(rec.requests) > len(requests):
            notes.append(
                f"Only the first {len(requests)} of {len(rec.requests)} "
                "requests are listed."
            )
        runs = [self._ai_run(r) for r in rec.runs]
        if any(r.get("verdicts_total") for r in runs):
            notes.append(
                f"Each run lists at most {self.AI_ROWS} file verdicts "
                "(verdicts_total and verdict_counts cover them all)."
            )
        return {
            "rec_id": rec.rec_id,
            "name": rec.name,
            "package": rec.pkg,
            "start_point": rec.start_point_name,
            "pinned": rec.pinned,
            "rewind_possible": self.rewind_problem(rec) is None,
            "rewind_problem": self.rewind_problem(rec),
            "scope": scope,
            "custom_paths": list(rec.custom_paths),
            "changed_files": rows,
            "changed_files_in_scope": len(shown),
            "changed_files_total": len(rec.changed),
            "hidden_by_scope": hidden,
            "groups": [
                {"group": title, "files": len(items)} for title, items in groups
            ],
            "notes": notes,
            "run_id": rec.run_id or None,
            "selected": list(rec.selected),
            # Your run + each Rewind + Replay that went through (N of M).
            "run_counts": {
                "runs": counts.total,
                "left_out": rewind.left_out_lines(counts.left_out),
            },
            "requests": requests,
            "requests_total": len(rec.requests),
            "selected_requests": rec.selected_flows,
            "runs": runs,
            "results": [
                {
                    "path": fr.path,
                    "verdict": fr.verdict,
                    "compared": fr.compared or None,
                    "volatile_fields": fr.volatile or None,
                    "only_in_your_run": fr.only_run or None,
                    "only_in_the_replay": fr.only_replay or None,
                    "note": fr.note or None,
                    "what_your_action_changed": fr.action_text,
                    "what_the_replay_changed": fr.replay_text or None,
                }
                for fr in res["files"]
            ],
            "request_results": [
                {
                    "request": rewind.request_text(f.original),
                    "found": f.found,
                    "request_body": f.body or None,
                    "response_status": f.status or None,
                }
                for f in res["flows"]
            ],
        }

    _AI_RUN_KEYS = (
        "n",
        "kind",
        "result",
        "error",
        "diverged_at_step",
        "diverged",
        "unchecked_steps",
        "run_id",
    )

    def _ai_run(self, run: dict[str, Any]) -> dict[str, Any]:
        """One Rewind for the AI: its verdicts capped at :attr:`AI_ROWS`
        (``verdicts_total`` and ``verdict_counts`` when capped).
        """
        out: dict[str, Any] = {k: run.get(k) for k in self._AI_RUN_KEYS}
        verdicts = run.get("verdicts")
        if not isinstance(verdicts, dict) or len(verdicts) <= self.AI_ROWS:
            out["verdicts"] = verdicts
            return out
        out["verdicts"] = dict(list(verdicts.items())[: self.AI_ROWS])
        out["verdicts_total"] = len(verdicts)
        counted: dict[str, int] = {}
        for word in verdicts.values():
            counted[str(word)] = counted.get(str(word), 0) + 1
        out["verdict_counts"] = counted
        return out

    # -- export / import --------------------------------------------------------

    def adopt_recording(self, rec: Any) -> bool:
        """Make an imported recording the current one (UI thread).

        Only while nothing records or rewinds; ``p`` then reviews it.

        Args:
            rec: The imported :class:`sandroid.core.rewind.Recording`.

        Returns:
            True when it is the current recording now.
        """
        if self._state != "idle" or rec is None:
            return False
        self._close_review()
        self._rec = rec
        return True

    def show_export_modal(self) -> bool:
        """``x``: export the current (else the newest) stopped recording."""
        from sandroid.tui.modals import ExportModal, ExportResult

        if not self._push_modal:
            self._log_error("Cannot show export modal - push_modal not configured")
            return False

        def on_export_result(result: ExportResult) -> None:
            if result is None or result.cancelled:
                self._log_info("Export cancelled")
                return
            if result.success:
                self._log_success(f"Exported to: {result.export_path}")
            elif result.error:
                self._log_error(f"Export failed: {result.error}")

        self._push_modal(ExportModal(self._rec), on_export_result)
        return True


def _device_ready(serial: str | None) -> bool:
    """``adb get-state`` says ``device`` (a short, bounded check)."""
    try:
        from sandroid.core.adb import Adb

        stdout, _stderr = Adb.send_adb_command("get-state", serial=serial, timeout=10)
    except Exception:
        return False
    return str(stdout or "").strip() == "device"


def _step_time(step: Any) -> float | None:
    from sandroid.features.player import _epoch

    return _epoch(getattr(step, "t", None))


def _rewound(rec: Any) -> bool:
    """A run of ``rec`` reached its start point (the device left the
    after-the-action state). A failed load or an Esc before it did not.
    """
    return any(run.get("loaded", True) for run in rec.runs)


def _raw_reader() -> Callable[[str, int, int], list[str]]:
    """``(file, first, last) -> lines`` of Tracking's raw getevent log."""

    def read(rel: str, first: int, last: int) -> list[str]:
        from sandroid.core.timeline import timeline_folder

        path = timeline_folder() / rel
        out = []
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                for no, line in enumerate(handle, 1):
                    if no > last:
                        break
                    if no >= first:
                        out.append(line)
        except OSError:
            return []
        return out

    return read


__all__ = ["RecordingController", "recording_seconds"]
