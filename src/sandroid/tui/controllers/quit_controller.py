"""Quit Controller for TUI.

This controller manages quit/exit orchestration, extracted from the
monolithic app.py to follow Single Responsibility Principle.

Responsibilities:
- Handle quit requests (Ctrl+C, 'q' key)
- Handle ESC key (maybe_quit logic)
- Manage exit cleanup

Usage:
    from sandroid.tui.controllers import QuitController

    controller = QuitController(
        log_info=activity_log.log_info,
        log_warning=activity_log.log_warning,
        push_modal=app.push_screen,
        get_running_tasks=task_service.get_running_tasks,
        stop_task=task_service.stop,
        is_main_screen=lambda: isinstance(app.screen, MainScreen),
        get_screen_stack=lambda: app.screen_stack,
        get_current_screen=lambda: app.screen,
        pop_screen=app.pop_screen,
        exit_app=app.exit,
    )

    # Handle quit request
    controller.request_quit()
"""

import logging
import os
import sys
import threading
import time
import traceback
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Bounded cleanup + exit watchdog (shared by every quit path)
# ---------------------------------------------------------------------------
#
# Quitting used to hang after a friTap stop whose agent could not unload: the
# dialog's exit skipped the cleanup, a non-daemon Frida thread blocked the
# interpreter, no key worked any more and mitmweb plus the device proxy were
# left behind. Now every quit path (dialog, Ctrl+C, Ctrl+Q, SIGTERM/SIGHUP)
# goes through SandroidTUI.exit -> QuitController.force_exit, every cleanup
# step is time-boxed, and a watchdog makes the process exit even when the
# Textual loop itself is stuck -- after tearing down mitmweb and the device
# proxy. The watchdog only hard-exits when the launcher enabled it (never in
# tests or embedders).

#: Seconds a quit may take (cleanup + Textual shutdown) before the watchdog
#: tears down mitmweb / the device proxy and exits the process.
EXIT_DEADLINE = 20.0
#: Seconds the post-TUI part (exit summary, thread joins) may take.
POST_RUN_DEADLINE = 30.0
#: Seconds a quit waits for a recording / replay to finish and save.
RECORDING_QUIT_S = 6.0

_hard_exit = {"enabled": False, "armed": False, "code": 0}
_app_returned = threading.Event()
_watchdog_lock = threading.Lock()


def run_bounded(name: str, fn: Callable[[], Any], timeout: float) -> bool:
    """Run ``fn`` on a daemon thread; give up waiting after ``timeout`` s.

    Returns True when ``fn`` finished (successfully or with an exception,
    which is logged) in time. A step that hangs is left behind on its daemon
    thread, which cannot block the interpreter's exit.
    """
    done = threading.Event()

    def _run() -> None:
        try:
            fn()
        except Exception as exc:
            logger.debug("Quit step %r failed: %s", name, exc, exc_info=True)
        finally:
            done.set()

    started = time.monotonic()
    threading.Thread(target=_run, name=f"quit-{name}", daemon=True).start()
    if done.wait(timeout):
        _log_slow_step(name, started)
        return True
    logger.warning("Quit: %s did not finish within %.0fs; going on", name, timeout)
    return False


#: A quit step that takes longer is logged with its time (finding a slow quit).
SLOW_STEP_S = 1.0


def _log_slow_step(name: str, started: float) -> None:
    took = time.monotonic() - started
    if took >= SLOW_STEP_S:
        logger.info("Quit: %s took %.1fs", name, took)


#: Set once the quit's untracked-work check (and its force cleanup) finished:
#: the exit after the TUI then skips its own, identical check and the
#: leftover-capture scan (each was another 2.7-3.7 s on a busy host, N5-B4).
_untracked_checked = threading.Event()


def untracked_check_done() -> bool:
    """Whether this process's quit already ran the untracked-work check."""
    return _untracked_checked.is_set()


def blocking_threads_report() -> str:
    """The threads that can hold the process exit up, with where they are:
    non-daemon threads and executor threads (Textual's thread workers run
    in asyncio's default executor, which is joined at the end of
    ``asyncio.run`` and again at interpreter exit). ``""`` when none.
    """
    frames = sys._current_frames()
    lines: list[str] = []
    for thread in threading.enumerate():
        if thread is threading.main_thread() or not thread.is_alive():
            continue
        name = thread.name or ""
        pooled = name.startswith(("ThreadPoolExecutor", "asyncio_"))
        if thread.daemon and not pooled:
            continue
        frame = frames.get(thread.ident or -1)
        where = "".join(traceback.format_stack(frame, limit=6)) if frame else ""
        lines.append(f"thread {name!r} (daemon={thread.daemon}):\n{where}")
    return "\n".join(lines)


#: (name, callable) run early in every quit (``force_exit``), each
#: time-boxed: widgets whose device work is not a TaskService task (the App
#: lens's adb reads) stop it here, before the untracked-work check.
_SHUTDOWN_HOOKS: list[tuple[str, Callable[[], Any]]] = []
_hooks_lock = threading.Lock()


def register_shutdown_hook(name: str, fn: Callable[[], Any]) -> None:
    """Run ``fn`` (any thread, must not block long) when the app quits."""
    with _hooks_lock:
        _SHUTDOWN_HOOKS.append((name, fn))


def unregister_shutdown_hook(fn: Callable[[], Any]) -> None:
    """Forget a hook added with :func:`register_shutdown_hook`."""
    with _hooks_lock:
        _SHUTDOWN_HOOKS[:] = [(n, f) for n, f in _SHUTDOWN_HOOKS if f != fn]


def run_shutdown_hooks(timeout: float = 3.0) -> None:
    """Run every registered shutdown hook, each time-boxed."""
    with _hooks_lock:
        hooks = list(_SHUTDOWN_HOOKS)
    for name, fn in hooks:
        run_bounded(name, fn, timeout)


def shutdown_network(timeout: float = 4.0) -> None:
    """Clear the device proxy we set and stop mitmweb (time-boxed).

    Touches only an mitmproxy service that exists already (no new one is
    created on the way out).
    """
    # First the Network method: an apply in flight must not re-install the
    # proxy, relay or chains behind the teardown (it stops between steps).
    run_bounded("network method", lambda: _close_network_method(timeout - 0.5), timeout)
    run_bounded("kill switch", _teardown_device_guard, timeout)
    try:
        from sandroid.services import mitmproxy_service as ms
    except Exception:
        return
    svc = ms._INSTANCE
    if svc is None:
        return
    run_bounded("mitmproxy", lambda: svc.shutdown(timeout=min(2.0, timeout)), timeout)


def _close_network_method(timeout: float) -> None:
    """Stop the Network method service; wait (bounded) for an apply."""
    from sandroid.services.network_method import peek_network_method_service

    service = peek_network_method_service()
    if service is not None:
        service.close(timeout=max(0.5, timeout))


def _teardown_device_guard() -> None:
    """Remove the Kill switch and the app naming before the device proxy goes
    (the other order leaves apps with no network). Only an existing guard.
    """
    from sandroid.core.device_guard import peek_device_guard

    guard = peek_device_guard()
    if guard is None:
        return
    guard.begin_shutdown()  # nothing is installed any more from here on
    for serial in guard.serials_with_state():
        # Never past the step's own bound waiting for a busy guard; the
        # teardown itself does its adb work without the guard lock.
        guard.teardown(serial, lock_timeout=3.0)


def _flush_timeline(timeout: float) -> None:
    from sandroid.core.timeline import flush_timeline

    flush_timeline(timeout)


def _close_timeline(reason: str, timeout: float) -> None:
    from sandroid.core.timeline import close_timeline

    close_timeline(reason, timeout)


#: Seconds the quit waits for Tracking's stop (helper, getevent).
TRACKING_STOP_S = 6.0


def _stop_tracking(reason: str, timeout: float) -> None:
    """Tracking off (``tracking/stop`` + the intervention-off line), its
    helper and getevent stopped, no restart from now on. Only a Tracking
    service that exists already.
    """
    from sandroid.services.tracking_service import shutdown_tracking

    shutdown_tracking(reason, timeout)


def emergency_cleanup() -> None:
    """Last-resort teardown before a forced exit (any thread, time-boxed)."""
    try:
        from sandroid.core.ui_request_bus import UIRequestBus

        UIRequestBus.get().shutdown()
    except Exception:
        pass
    run_bounded("tracking", lambda: _stop_tracking("forced-exit", 2.0), 2.5)
    shutdown_network(timeout=5.0)
    # The session timeline: the close line, fsync and unlock (bounded).
    run_bounded("timeline close", lambda: _close_timeline("forced-exit", 1.0), 1.5)


def enable_hard_exit(enabled: bool = True) -> None:
    """Let the exit watchdog end the process (the TUI launcher calls this)."""
    _hard_exit["enabled"] = enabled
    _hard_exit["armed"] = False
    _app_returned.clear()


def mark_app_returned() -> None:
    """``App.run()`` returned: the watchdog moves on to its post-run deadline."""
    _app_returned.set()


def _force_process_exit(code: int, why: str) -> None:
    logger.warning("%s; forcing exit", why)
    try:
        report = blocking_threads_report()
        if report:
            logger.warning("Threads still running at the forced exit:\n%s", report)
    except Exception:
        logger.debug("thread report failed", exc_info=True)
    emergency_cleanup()
    try:
        from sandroid.tui.terminal_reset import reset_terminal_hard

        reset_terminal_hard()
    except Exception:
        pass
    try:
        sys.stderr.write(f"\n[Sandroid] {why}; exited after cleanup.\n")
        sys.stdout.flush()
        sys.stderr.flush()
        logging.shutdown()
    finally:
        os._exit(code)


def arm_exit_watchdog(exit_code: int = 0) -> bool:
    """Start the exit watchdog (idempotent; no-op unless enabled).

    If ``App.run()`` has not returned ``EXIT_DEADLINE`` seconds after the quit
    began -- a stuck UI loop, a cleanup step that blocks the loop -- mitmweb
    and the device proxy are torn down and the process exits. Once the app
    returned, the rest (exit summary, joining helper threads) gets
    ``POST_RUN_DEADLINE`` seconds.

    Returns True when a watchdog is (now) running.
    """
    with _watchdog_lock:
        if not _hard_exit["enabled"]:
            return False
        _hard_exit["code"] = exit_code
        if _hard_exit["armed"]:
            return True
        _hard_exit["armed"] = True

    def _watch() -> None:
        if not _app_returned.wait(EXIT_DEADLINE):
            _force_process_exit(
                int(_hard_exit["code"] or 0),
                f"Quit did not finish within {EXIT_DEADLINE:.0f}s",
            )
            return
        threading.Event().wait(POST_RUN_DEADLINE)
        _force_process_exit(
            int(_hard_exit["code"] or 0),
            f"Shutdown did not finish within {POST_RUN_DEADLINE:.0f}s after the UI closed",
        )

    threading.Thread(target=_watch, name="sandroid-exit-watchdog", daemon=True).start()
    return True


class QuitController:
    """Controller for quit/exit orchestration.

    This controller handles all quit-related operations, decoupled from
    the TUI layer through callback injection. This enables:
    - Independent unit testing without TUI dependencies
    - Clear separation of quit logic from UI rendering
    - Reusable quit management across different UI modes

    Example:
        controller = QuitController(
            log_info=print,
            log_warning=lambda msg: print(f"WARN: {msg}"),
            push_modal=lambda modal, cb: cb(True),
            get_running_tasks=lambda: [],
            stop_task=lambda name: None,
            is_main_screen=lambda: True,
            get_screen_stack=lambda: [],
            get_current_screen=lambda: None,
            pop_screen=lambda: None,
            exit_app=lambda: None,
        )

        # Handle quit request
        controller.request_quit()
    """

    def __init__(
        self,
        log_info: Callable[[str], None] | None = None,
        log_warning: Callable[[str], None] | None = None,
        log_task_stopped: Callable[[str], None] | None = None,
        push_modal: Callable[[Any, Callable], None] | None = None,
        get_running_tasks: Callable[[], list[str]] | None = None,
        get_task: Callable[[str], Any] | None = None,
        stop_task: Callable[[str], None] | None = None,
        is_main_screen: Callable[[], bool] | None = None,
        get_screen_stack: Callable[[], list[Any]] | None = None,
        get_current_screen: Callable[[], Any] | None = None,
        pop_screen: Callable[[], None] | None = None,
        exit_app: Callable[[], None] | None = None,
        force_ui_refresh: Callable[[], None] | None = None,
        before_exit: Callable[[], Any] | None = None,
        extra_notes: Callable[[], list[str]] | None = None,
    ):
        """Initialize QuitController with UI callbacks.

        Args:
            log_info: Callback for info-level logging to UI
            log_warning: Callback for warning-level logging to UI
            log_task_stopped: Callback for logging task stopped
            push_modal: Callback to push a modal screen with result callback
            get_running_tasks: Callback to get list of running task names
            get_task: Callback to get task by name
            stop_task: Callback to stop a task by name
            is_main_screen: Callback to check if current screen is MainScreen
            get_screen_stack: Callback to get the screen stack
            get_current_screen: Callback to get current screen
            pop_screen: Callback to pop current screen
            exit_app: Callback to exit the application
            force_ui_refresh: Callback to force UI refresh
            before_exit: Runs first in :meth:`force_exit` (time-boxed, before
                Tracking stops): finishes a running recording or replay.
            extra_notes: More lines for the quit dialog (a running replay).
        """
        self._before_exit = before_exit
        self._extra_notes = extra_notes
        self._log_info = log_info or self._default_log
        self._log_warning = log_warning or self._default_log
        self._log_task_stopped = log_task_stopped
        self._push_modal = push_modal
        self._get_running_tasks = get_running_tasks or (list)
        self._get_task = get_task
        self._stop_task = stop_task
        self._is_main_screen = is_main_screen or (lambda: True)
        self._get_screen_stack = get_screen_stack or (list)
        self._get_current_screen = get_current_screen
        self._pop_screen = pop_screen
        self._exit_app = exit_app
        self._force_ui_refresh = force_ui_refresh

    def _default_log(self, message: str) -> None:
        """Default logging when no callback provided."""
        logger.info(message)

    def request_quit(self) -> None:
        """Show the quit confirmation (``q``, Ctrl+C, Ctrl+Q, the palette).

        Always asks first. It used to stop running tasks (friTap, the file
        monitor, a resident bypass script) *instead* of asking -- on the UI
        thread, so a friTap agent that could not unload froze the UI for
        seconds, and the ``y`` typed for the expected dialog then opened
        Proxy Settings. Running tools are now listed in the dialog and
        stopped after the confirm, off the UI thread (``force_exit``).
        """
        current = self._get_current_screen() if self._get_current_screen else None
        if type(current).__name__ == "QuitConfirmModal":
            return  # already asking (or already quitting)
        self._show_quit_confirmation()

    def maybe_quit(self) -> None:
        """Handle ESC: close the top modal/overlay, or leave a focused input.

        Since the ESC binding has priority=True, we capture ESC before modals can.
        So we need to manually dismiss modals when they're open.

        On the main screen Esc never opens the Quit dialog (q / Ctrl+C do):
        pressed in a panel it used to pop "Quit?" when the user only meant to
        close something (P2 key collision). A focused text input is left
        instead; otherwise a short hint names the quit key.
        """
        from textual.screen import ModalScreen

        is_debug = logger.isEnabledFor(logging.DEBUG)
        if is_debug:
            logger.debug(">>> QuitController.maybe_quit TRIGGERED <<<")
            screen_stack = self._get_screen_stack()
            logger.debug(f"    screen_stack length: {len(screen_stack)}")
            if self._get_current_screen:
                current = self._get_current_screen()
                logger.debug(f"    current screen type: {type(current).__name__}")

        try:
            current_screen = (
                self._get_current_screen() if self._get_current_screen else None
            )

            # IMPORTANT: Check for MainScreen FIRST to prevent accidentally popping it
            # The screen stack includes [DefaultScreen, MainScreen, ...modals...]
            # We never want to pop MainScreen as that would leave a blank screen
            if self._is_main_screen():
                if is_debug:
                    logger.debug("    On MainScreen: Esc never opens Quit")
                self._escape_on_main_screen(current_screen)
                return

            # If there's a modal/overlay screen on top of MainScreen, dismiss it
            screen_stack = self._get_screen_stack()
            if len(screen_stack) > 1 and current_screen is not None:
                if is_debug:
                    logger.debug(
                        f"    Modal/overlay detected: {type(current_screen).__name__}"
                    )

                if isinstance(current_screen, ModalScreen):
                    if is_debug:
                        logger.debug("    Dismissing ModalScreen via action_cancel")
                    # Call the modal's cancel action if it exists, otherwise dismiss
                    if hasattr(current_screen, "action_cancel"):
                        current_screen.action_cancel()
                    elif hasattr(current_screen, "action_dismiss"):
                        current_screen.action_dismiss()
                    else:
                        current_screen.dismiss(None)
                else:
                    # Non-modal overlay screen (like HelpScreen), pop it
                    if is_debug:
                        logger.debug("    Popping overlay screen")
                    if self._pop_screen:
                        self._pop_screen()
                return

            # Fallback - shouldn't normally reach here
            if is_debug:
                logger.warning(
                    f"    Unexpected state: screen={type(current_screen).__name__ if current_screen else 'None'}, "
                    f"stack_len={len(screen_stack)}"
                )

        except Exception as e:
            logger.error(f"!!! Exception in maybe_quit: {e}", exc_info=True)

    @staticmethod
    def _escape_on_main_screen(screen: Any) -> None:
        """Esc on the main screen: close the side slot / log drawer, leave a
        focused input, else hint at ``q``.

        The screen's own ``handle_escape`` (MainScreen) runs first: it closes
        an open Inspector / AI chat, then the log drawer, and declines (False)
        when a text input outside the side slot has focus.
        """
        handle = getattr(screen, "handle_escape", None)
        if handle is not None:
            try:
                if handle():
                    return
            except Exception:
                logger.debug("Esc: screen.handle_escape failed", exc_info=True)
        focused = getattr(screen, "focused", None)
        try:
            from textual.widgets import Input, TextArea

            if isinstance(focused, Input | TextArea):
                screen.set_focus(None)
                return
        except Exception:
            logger.debug("Esc: could not leave the focused input", exc_info=True)
        try:
            screen.app.notify(
                "Esc closes dialogs and inputs. Press q to quit.", timeout=3
            )
        except Exception:
            pass

    def _show_quit_confirmation(self) -> None:
        """Show the quit confirmation modal.

        On confirm the dialog stays up as "Quitting…" (it swallows keys) while
        ``exit_app`` cleans up off the UI thread.
        """
        from sandroid.tui.modals import QuitConfirmModal

        if not self._push_modal:
            # No modal callback, just exit
            if self._exit_app:
                self._exit_app()
            return

        def on_quit_result(confirmed: bool) -> None:
            if confirmed and self._exit_app:
                self._exit_app()

        def on_confirm() -> None:
            if self._exit_app:
                self._exit_app()

        notes = self._quit_notes()
        extra = getattr(self, "_extra_notes", None)
        if extra is not None:
            try:
                notes = [*extra(), *notes]
            except Exception:
                logger.debug("quit notes failed", exc_info=True)
        self._push_modal(
            QuitConfirmModal(notes=notes, on_confirm=on_confirm),
            on_quit_result,
        )

    #: How the dialog names a running background task (TaskService name).
    _TASK_NOTES = {
        "fritap": "friTap",
        "monitor": "the file monitor",
        "recording": "the recording",
        "bypass": "the bypass hooks",
        "network_capture": "the network capture",
        "dexray-intercept": "Dexray Intercept",
    }

    @staticmethod
    def _quit_notes() -> list[str]:
        """What quitting will tear down (shown in the confirm dialog)."""
        notes: list[str] = []
        try:
            from sandroid.services import mitmproxy_service as ms

            svc = ms._INSTANCE
            if svc is not None and svc.is_running():
                notes.append("stops Mitmproxy")
            if svc is not None and svc.owned_device_proxy:
                notes.append("clears the device proxy")
        except Exception:
            pass
        try:
            from sandroid.core.device_guard import peek_device_guard

            guard = peek_device_guard()
            if guard is not None and any(
                guard.kill_switch_wanted(serial)
                for serial in guard.serials_with_state()
            ):
                notes.append(
                    "removes the Kill switch (apps reach the network directly)"
                )
        except Exception:
            pass
        try:
            from sandroid.services import get_task_service

            tasks = get_task_service().get_running_tasks()
        except Exception:
            tasks = []
        for task in tasks:
            name = getattr(task, "name", "")
            label = QuitController._TASK_NOTES.get(name) or getattr(
                task, "display_name", name
            )
            if label:
                notes.append(f"stops {label}")
        notes.extend(QuitController._no_window_notes())
        return notes

    @staticmethod
    def _no_window_notes() -> list[str]:
        """Emulators this Sandroid started with no window keep running after
        the quit (every emulator does; these cannot be seen any more).
        """
        try:
            from sandroid.core import emulator

            names = sorted(
                {
                    launch.avd or launch.serial
                    for launch in emulator.launches()
                    if launch.options.headless and launch.alive
                }
            )
        except Exception:
            logger.debug("quit notes: emulator launches failed", exc_info=True)
            return []
        return [
            f"leaves {name} running without a window (stop it from Devices, D)"
            for name in names
        ]

    def force_exit(self) -> None:
        """Exit the application, cleaning up any active sessions.

        Performs cleanup of objection sessions, background tasks,
        workers, and other resources before exiting.
        """
        from sandroid.services import get_task_service

        # The session timeline first: everything recorded so far is on disk
        # before anything below can hang (bounded; the close comes last).
        run_bounded("timeline flush", lambda: _flush_timeline(1.0), 1.5)

        # A running recording is finalised and a running replay stopped and
        # saved while Tracking and the timeline still run.
        before_exit = getattr(self, "_before_exit", None)
        if before_exit is not None:
            run_bounded("recording", before_exit, RECORDING_QUIT_S)

        # Tracking before anything kills adb processes: its stop and
        # intervention-off lines are written, the helper restores a11y, the
        # getevent is stopped by pid -- and nothing restarts meanwhile.
        run_bounded(
            "tracking",
            lambda: _stop_tracking("quit", TRACKING_STOP_S - 1.0),
            TRACKING_STOP_S,
        )

        # Shutdown UIRequestBus to release any blocked threads
        try:
            from sandroid.core.ui_request_bus import UIRequestBus

            bus = UIRequestBus.get()
            bus.shutdown()
            logger.info("UIRequestBus shutdown complete")
        except Exception as e:
            logger.debug(f"Error shutting down UIRequestBus: {e}")

        # The device must not stay pointed at a mitmweb that is about to die,
        # and mitmweb must not outlive Sandroid: first, and time-boxed.
        shutdown_network(timeout=5.0)

        # Widgets' own device work (e.g. the App lens's adb reads): stop it
        # before the tasks and long before the untracked-work check.
        run_shutdown_hooks(timeout=3.0)

        # The device clock's persistent "adb shell" (opened by a monitor start
        # or a watched-file pull): it was found by the untracked-work check
        # and force-killed on every quit.
        def _close_clock_shells() -> None:
            from sandroid.core import device_clock

            device_clock.close_shells()

        run_bounded("device clock shells", _close_clock_shells, 2.0)

        # Stop all background tasks (friTap, network capture, etc.). A friTap
        # agent that cannot unload must not hold the quit up.
        logger.info("Stopping all background tasks before exit")
        run_bounded("background tasks", lambda: get_task_service().stop_all(), 8.0)

        run_bounded("frida sessions", self._stop_frida_sessions, 6.0)
        self._cleanup_rest()

        # Last: hand SELinux back in the mode Sandroid found (if it changed it).
        from sandroid.services.setup_checks import restore_selinux_on_quit

        run_bounded("SELinux restore", restore_selinux_on_quit, 5.0)

        # Really last: the session timeline's close line (open labels end
        # with "close"), fsync and unlock -- after every step that may still
        # write lines.
        run_bounded("timeline close", lambda: _close_timeline("quit", 2.0), 2.5)

    @staticmethod
    def _stop_frida_sessions() -> None:
        """Stop Frida jobs not registered with the TaskService, then detach."""
        # Ensure Frida sessions are cleaned up even if not registered with TaskService
        try:
            from sandroid.services import get_frida_session_service

            frida_service = get_frida_session_service()

            if frida_service.has_active_session():
                logger.info("Stopping unregistered Frida jobs before exit")
                job_manager = frida_service.get_job_manager()

                # Stop all jobs with timeout to prevent hanging
                try:
                    results = job_manager.stop_jobs(timeout_per_job=2.0)
                    timed_out = [jid for jid, ok in results.items() if not ok]
                    if timed_out:
                        logger.warning(
                            f"Frida jobs timed out during cleanup: {timed_out}"
                        )
                except Exception as e:
                    logger.debug(f"Error stopping Frida jobs: {e}")

                # Detach from app with timeout
                try:
                    job_manager.detach_from_app(timeout=2.0)
                    logger.info("Frida session cleanup complete")
                except Exception as e:
                    logger.debug(f"Error detaching from app: {e}")
        except Exception as e:
            logger.debug(f"Error cleaning up Frida sessions: {e}")

    @staticmethod
    def _cleanup_rest() -> None:
        """Network capture, Objection, untracked work (each time-boxed)."""
        from sandroid.services import (
            get_network_capture_service,
            get_objection_service,
        )

        # Stop network capture if running
        def _stop_capture() -> None:
            if get_network_capture_service().is_capturing():
                logger.info("Stopping network capture before exit")
                from sandroid.analysis.network import Network

                Network().stop()

        run_bounded("network capture", _stop_capture, 4.0)

        # Clean up any active objection session
        started = time.monotonic()
        try:
            objection_service = get_objection_service()
            if objection_service.has_session():
                logger.info("Cleaning up objection session before exit")
                session = objection_service.get_session()
                if session:
                    session._stop_reader = True
                    session._cleanup()
                objection_service.clear()
        except Exception as e:
            logger.debug(f"Error cleaning up objection session: {e}")
        _log_slow_step("objection", started)

        # FINAL STEP: Detect and cleanup untracked background work
        started = time.monotonic()
        try:
            from sandroid.core.background_tracker import get_background_tracker

            tracker = get_background_tracker()
            report = tracker.detect_untracked_work()

            if report.has_untracked_work:
                # Log the report for debugging
                logger.warning(report.format_report())

                # Force cleanup
                cleaned = tracker.force_cleanup(report)

                # Notify user via console (TUI may be shutting down)
                print("\n" + "=" * 60)
                print("WARNING: Detected untracked background tasks during exit!")
                print("=" * 60)
                print(report.format_report())
                print("\nForce-stopped:")
                for item in cleaned:
                    print(f"  - {item}")
                print("=" * 60)
                print("Please report this issue for investigation.\n")
            _untracked_checked.set()
        except Exception as e:
            logger.debug(f"Error in untracked work detection: {e}")
        _log_slow_step("untracked-work check", started)


__all__ = [
    "QuitController",
]
