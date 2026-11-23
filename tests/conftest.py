"""Suite-wide test isolation for Sandroid.

The test suite must never act on a real Android device, emulator or host
process, even when a developer runs ``pytest`` with an emulator attached.
Several code paths reachable from tests (mounting the full TUI
``MainScreen``, building the AI ambient-context block, ...) shell out to
``adb`` -- e.g. ``adb shell su -c pkill -f /data/local/tmp/gost`` or
``iptables`` cleanup -- which would silently modify a connected device.

This conftest therefore installs, for every test:

* **A subprocess guard.** ``subprocess.Popen.__init__`` is wrapped (this also
  covers ``subprocess.run``/``check_output``/``call``, ``os.popen`` and
  ``asyncio.create_subprocess_*``). Any invocation of a device/host-control
  tool (``adb``, ``emulator``, ``frida*``, ``objection``, ``mitmdump``,
  ``pkill`` ...) is *recorded* and replaced by a harmless process that exits
  with status 1 and prints nothing -- the same behaviour as a missing/broken
  ``adb``, so code under test takes its normal error path. Tests that mock
  ``subprocess.run``/``Popen`` themselves are unaffected (their mock replaces
  the guarded callable).
* **A frida guard.** ``frida.get_usb_device``/``get_device``/... raise
  ``frida.InvalidOperationError`` instead of talking to the adb server.
* **A socket guard.** Connections to the adb server (5037), emulator
  console/adb ports (5554-5685) and frida-server (27042/27043) on the local
  host are refused.

Every blocked call is listed in the terminal summary. Set
``SANDROID_TESTS_STRICT_DEVICE=1`` to turn any blocked call into a test error
(useful to hunt down tests that forget to mock the device layer), and
``SANDROID_TESTS_BLOCKED_LOG=<file>`` to append blocked calls to a file.

Tests marked ``@pytest.mark.requires_device`` are skipped unless pytest is run
with ``--allow-device``; only those tests run without the guards.

Additionally the whole session runs with ``HOME``/XDG dirs pointing to a
temporary directory, ``ANDROID_HOME``/``ANDROID_SDK_ROOT`` pointing to a
nonexistent path, any ``SANDROID_*`` / AI-key environment variables removed,
and the working directory set to a temporary directory, so tests neither read
the developer's ``~/.config/sandroid`` nor leave ``./results`` behind.
That scratch directory is created under ``TMPDIR`` (``tools/test.sh`` gives
every run its own) and removed when the session ends.

The session also refuses to start when ``import sandroid`` resolves outside
this checkout's ``src/`` (a venv bound to another worktree would otherwise
silently test that worktree's code), every test restores the
AndroidFridaManager class attributes Sandroid patches at runtime, and every
test starts and ends with the process-wide singletons reset (service
instances, the cached config, the TUI controller registry).

Tests listed in ``tests/slow_tests.txt`` (node IDs, regenerated with
``tools/test.sh --update-slow``) get the ``slow`` marker, which
``tools/test.sh quick`` deselects.

Run the suite with ``tools/test.sh`` (see its header for modes).
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

import pytest

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

#: Executables (basename, case-insensitive, ``.exe`` stripped) that must never
#: really run from the test suite.
_BLOCKED_EXECUTABLES = frozenset(
    {
        "adb",
        "emulator",
        "emulator-headless",
        "avdmanager",
        "sdkmanager",
        "objection",
        "fritap",
        "mitmdump",
        "mitmweb",
        "mitmproxy",
        "pkill",
        "killall",
        "iptables",
        "ip6tables",
        "gost",
        "ipt2socks",
    }
)
_BLOCKED_PREFIXES = ("frida", "qemu-system")
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"})

#: (port) -> reason; only enforced for loopback / unspecified hosts.
_BLOCKED_PORTS = {5037: "adb server", 27042: "frida-server", 27043: "frida-server"}
_BLOCKED_PORT_RANGE = range(5554, 5686)  # emulator console + adb ports
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0", "", "::"})

_FRIDA_DEVICE_FUNCS = (
    "get_usb_device",
    "get_remote_device",
    "get_local_device",
    "get_device",
    "get_device_matching",
    "get_device_manager",
    "enumerate_devices",
    "attach",
    "spawn",
    "resume",
    "kill",
)

# Environment variables that would leak the developer's setup into tests.
_ENV_DROP_RE = re.compile(
    r"^(SANDROID_.*|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|"
    r"GOOGLE_API_KEY|ANDROID_SERIAL|ANDROID_AVD_HOME|ANDROID_EMULATOR_HOME|"
    r"ANDROID_ADB_SERVER_PORT|ADB_SERVER_SOCKET)$"
)

_STRICT = os.environ.get("SANDROID_TESTS_STRICT_DEVICE", "") not in ("", "0")
_BLOCKED_LOG = os.environ.get("SANDROID_TESTS_BLOCKED_LOG")

#: All blocked calls of the session: (nodeid, kind, detail)
_blocked: list[tuple[str, str, str]] = []

_ORIG_POPEN_INIT = subprocess.Popen.__init__
_ORIG_CONNECT = socket.socket.connect
_ORIG_CONNECT_EX = socket.socket.connect_ex

#: A cheap stand-in for a blocked tool: exits 1 without starting an
#: interpreter (falls back to ``python -c`` where there is no ``false``).
_FALSE = next(
    (p for p in ("/usr/bin/false", "/bin/false") if os.access(p, os.X_OK)),
    shutil.which("false") if os.name != "nt" else None,
)

_saved_env: dict[str, str | None] = {}
_saved_cwd: str | None = None

#: Class attributes of AndroidFridaManager's ``FridaManager`` that
#: ``sandroid.core.frida_manager.install_zygote_pid_fix`` replaces process-wide.
_AFM_PATCHED_ATTRS = ("_build_frida_server_launcher", "_sandroid_zygote_pid_fix")
#: ``(FridaManager class, its pristine values)``, captured in ``pytest_configure``.
_afm_pristine: tuple[type, dict[str, Any]] | None = None

#: Where this checkout's sources live; ``import sandroid`` must resolve here.
_SRC_DIR = Path(__file__).resolve().parents[1] / "src"

#: Node IDs of tests over 0.5 s in the last ``full`` run's parallel pass (one
#: per line, ``#`` comments); ``tools/test.sh --update-slow`` rewrites it.
_SLOW_LIST = Path(__file__).with_name("slow_tests.txt")


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _is_blocked_name(token: str) -> bool:
    name = Path(str(token).strip("\"'")).name.lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name in _BLOCKED_EXECUTABLES or name.startswith(_BLOCKED_PREFIXES)


def _split(command: str) -> list[str]:
    try:
        return shlex.split(command, posix=os.name != "nt")
    except ValueError:
        return command.split()


def _shell_command_is_blocked(command: str) -> bool:
    # Any token may start a command (``foo && adb ...``, ``x | pkill ...``),
    # so check every token's basename. False positives only make a host
    # command exit 1, which is harmless for the suite.
    return any(_is_blocked_name(tok) for tok in _split(command))


def _argv_is_blocked(args, executable, shell: bool) -> bool:
    if executable and _is_blocked_name(os.fspath(executable)):
        return True
    if isinstance(args, (str, bytes, os.PathLike)):
        cmd = os.fsdecode(args) if not isinstance(args, str) else args
        return _shell_command_is_blocked(cmd) if shell else _is_blocked_name(cmd)
    argv = [os.fsdecode(a) if not isinstance(a, str) else a for a in args]
    if not argv:
        return False
    if shell:
        return _shell_command_is_blocked(" ".join(argv))
    if _is_blocked_name(argv[0]):
        return True
    # ``sh -c "adb ..."`` style wrappers
    if Path(argv[0]).name.lower().removesuffix(".exe") in _SHELLS:
        return any(_shell_command_is_blocked(a) for a in argv[1:])
    return False


def _current_test() -> str:
    return os.environ.get("PYTEST_CURRENT_TEST", "<no test>").rsplit(" ", 1)[0]


def _record(kind: str, detail: str) -> None:
    entry = (_current_test(), kind, detail)
    _blocked.append(entry)
    if _BLOCKED_LOG:
        try:
            with open(_BLOCKED_LOG, "a", encoding="utf-8") as fh:
                fh.write(f"[{entry[0]}] {kind}: {detail}\n")
        except OSError:
            pass


def _describe(args) -> str:
    if isinstance(args, (str, bytes, os.PathLike)):
        return os.fsdecode(args) if not isinstance(args, str) else args
    return " ".join(os.fsdecode(a) if not isinstance(a, str) else a for a in args)


# --------------------------------------------------------------------------
# Guards
# --------------------------------------------------------------------------


def _guarded_popen_init(self, args, *pargs, **kwargs):
    shell = bool(kwargs.get("shell", False))
    if _argv_is_blocked(args, kwargs.get("executable"), shell):
        _record("subprocess", _describe(args)[:300])
        kwargs["executable"] = None
        if shell:
            args = "exit 1"
        else:
            args = [_FALSE] if _FALSE else [sys.executable, "-c", "raise SystemExit(1)"]
        if shell and os.name == "nt":
            args = "exit /b 1"
    return _ORIG_POPEN_INIT(self, args, *pargs, **kwargs)


def _blocked_address(address) -> str | None:
    if not isinstance(address, tuple) or len(address) < 2:
        return None
    host, port = str(address[0]).lower(), address[1]
    if host not in _LOCAL_HOSTS and not host.startswith("127."):
        return None
    if port in _BLOCKED_PORTS:
        return _BLOCKED_PORTS[port]
    if port in _BLOCKED_PORT_RANGE:
        return "emulator console/adb"
    return None


def _guarded_connect(self, address):
    reason = _blocked_address(address)
    if reason:
        _record("socket", f"connect {address!r} ({reason})")
        raise ConnectionRefusedError(f"blocked by tests/conftest.py: {reason}")
    return _ORIG_CONNECT(self, address)


def _guarded_connect_ex(self, address):
    reason = _blocked_address(address)
    if reason:
        _record("socket", f"connect_ex {address!r} ({reason})")
        return 111  # ECONNREFUSED
    return _ORIG_CONNECT_EX(self, address)


def _make_frida_blocker(frida_mod, name):
    def _blocked_frida_call(*args, **kwargs):
        _record("frida", f"frida.{name}{args!r}")
        raise frida_mod.InvalidOperationError(
            f"frida.{name}() blocked by tests/conftest.py (no device in tests)"
        )

    return _blocked_frida_call


# --------------------------------------------------------------------------
# pytest hooks / fixtures
# --------------------------------------------------------------------------


def pytest_addoption(parser):
    parser.addoption(
        "--allow-device",
        action="store_true",
        default=False,
        help="Run tests marked requires_device against a real device "
        "(those tests run without the device guard).",
    )


def _check_sandroid_source() -> None:
    """Fail the session if ``sandroid`` is imported from another checkout."""
    import sandroid

    where = Path(sandroid.__file__).resolve()
    if not where.is_relative_to(_SRC_DIR):
        raise pytest.UsageError(
            f"sandroid is imported from {where},\n"
            f"not from this checkout's {_SRC_DIR}.\n"
            "The tests would exercise another tree's code. Run tools/test.sh "
            "(it sets PYTHONPATH=<checkout>/src), or reinstall this checkout "
            "with `pip install -e .`."
        )


def _capture_afm_pristine() -> None:
    global _afm_pristine
    try:
        from AndroidFridaManager import FridaManager as afm_cls
    except Exception:  # AFM missing or broken: nothing to restore
        return
    _afm_pristine = (
        afm_cls,
        {a: afm_cls.__dict__[a] for a in _AFM_PATCHED_ATTRS if a in afm_cls.__dict__},
    )


def pytest_configure(config):
    """Isolate HOME/XDG/Android SDK env before any test module is imported."""
    global _saved_cwd
    # Honour TMPDIR as it is now (tools/test.sh sets one per run), even if
    # something computed and cached the temp dir earlier.
    tempfile.tempdir = None
    base = Path(tempfile.mkdtemp(prefix="sandroid-tests-"))
    home = base / "home"
    home.mkdir()
    (base / "cwd").mkdir()
    overrides = {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "ANDROID_HOME": str(base / "no-android-sdk"),
        "ANDROID_SDK_ROOT": str(base / "no-android-sdk"),
    }
    for key in [k for k in os.environ if _ENV_DROP_RE.match(k)]:
        _saved_env.setdefault(key, os.environ.pop(key))
    for key, value in overrides.items():
        _saved_env.setdefault(key, os.environ.get(key))
        os.environ[key] = value
    config._sandroid_test_base = base  # type: ignore[attr-defined]
    _check_sandroid_source()
    global _real_tl
    from sandroid.core import timeline

    _real_tl = timeline
    _capture_afm_pristine()


def pytest_unconfigure(config):
    for key, value in _saved_env.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    _saved_env.clear()
    base = getattr(config, "_sandroid_test_base", None)
    if base is not None:
        shutil.rmtree(base, ignore_errors=True)


@pytest.fixture(autouse=True)
def _restore_afm_class():
    """Undo ``install_zygote_pid_fix`` after every test.

    Services call it when they first build a FridaManager; it patches
    AndroidFridaManager's class for the rest of the process, so a later
    test that checks the unpatched launcher would depend on test order.
    """
    yield
    if _afm_pristine is None:
        return
    afm_cls, pristine = _afm_pristine
    for attr in _AFM_PATCHED_ATTRS:
        if attr in pristine:
            if afm_cls.__dict__.get(attr) is not pristine[attr]:
                setattr(afm_cls, attr, pristine[attr])
        elif attr in afm_cls.__dict__:
            delattr(afm_cls, attr)


#: The config ``get_config()`` loads in the hermetic session (loaded once).
_pristine_config: Any = None


def _reset_module_singletons(*, fresh_config: bool) -> None:
    """Drop the process-wide singletons a test may have created or replaced.

    Only modules that are already imported are touched (importing them here
    would cost time and run their import-time code for every test). With
    ``fresh_config`` the config singleton becomes a copy of the session's
    pristine config instead of being cleared: a test then never pays for (or
    races with) a lazy config load in the middle of its own timing.
    """
    global _pristine_config
    services = sys.modules.get("sandroid.services")
    if services is not None:
        services.reset_services()
    registry = sys.modules.get("sandroid.services.service_registry")
    if registry is not None:
        registry.ServiceRegistry.reset()
    config_mod = sys.modules.get("sandroid.config")
    if config_mod is not None:
        config_mod.reset_config_cache()
        if fresh_config:
            if _pristine_config is None:
                _pristine_config = config_mod.get_config().model_copy(deep=True)
            config_mod.set_config(_pristine_config.model_copy(deep=True))
    # The device-prepared step: off, no serial state (hooks stay registered).
    # (A test may still have a stand-in module there: no reset then.)
    device_prep = sys.modules.get("sandroid.core.device_prep")
    reset_prep = getattr(device_prep, "reset", None)
    if callable(reset_prep):
        reset_prep()
    controllers = sys.modules.get("sandroid.tui.controller_registry")
    if controllers is not None:
        controllers._monitor_controller = None
        controllers._recording_controller = None
    # The process-wide "stop replaying" flag: a test that quits the TUI
    # (launcher -> Player.cancel_all) left it set, so a later Play on the
    # same worker raised "Replay cancelled".
    # (A test may have a stand-in there until its monkeypatch undo: only a
    # real Event is cleared; the reset before the next test gets it then.)
    cancel = getattr(sys.modules.get("sandroid.features.player"), "_cancel_event", None)
    if isinstance(cancel, threading.Event):
        cancel.clear()
    # AI runtime singletons: agent manager (cancels live agents), arbiter,
    # permission store + approval broker, result-store cache, thread-index
    # locks.
    for name in (
        "sandroid.ai.agents",
        "sandroid.ai.arbiter",
        "sandroid.ai.tool_permissions",
        "sandroid.ai.results",
    ):
        module = sys.modules.get(name)
        if module is not None:
            module.reset_for_tests()
    ai_session = sys.modules.get("sandroid.ai.session")
    if ai_session is not None:
        ai_session.reset_for_tests()


@pytest.fixture(autouse=True)
def _reset_singletons():
    """Every test starts with fresh singletons and leaves none behind.

    ``sandroid.services``' factory cache and ``ServiceRegistry``, the
    ``get_config()`` cache (``sandroid.config``) and the TUI controller
    registry are module globals: whatever one test leaves there (a service
    built against its mocks, a config it changed or pointed at its
    ``tmp_path``, an app's controller) would otherwise be what the next test
    on the same xdist worker gets. Before the test the services and
    controllers are cleared and the config is a fresh copy of the default
    one; this also holds when a ``monkeypatch`` undo that runs after this
    fixture's teardown puts an older value back. After the test everything
    is cleared.
    """
    _reset_module_singletons(fresh_config=True)
    yield
    _reset_module_singletons(fresh_config=False)


@pytest.fixture(scope="session", autouse=True)
def _sandroid_tmp_cwd(request):
    """Run the session from a scratch directory (``./results`` etc. land there)."""
    base = getattr(request.config, "_sandroid_test_base", None)
    if base is None:  # pragma: no cover - configure hook always runs
        yield
        return
    old = os.getcwd()
    os.chdir(base / "cwd")
    try:
        yield base / "cwd"
    finally:
        os.chdir(old)


class _NoDeviceShell:
    """``device_clock.SHELL_FACTORY`` for the suite: there is no device."""

    def __init__(self, serial):
        from sandroid.core.device_clock import ShellDeadError

        raise ShellDeadError("no device in tests")


@pytest.fixture(scope="session", autouse=True)
def _no_device_clock():
    """Device clock samples (``core/device_clock.py``) run on background
    threads (device connect, the header's 60 s sample) that can outlive the
    test that started them and run adb inside a later test's subprocess
    mock. For the whole session they find no device; tests that need a
    clock install a fake shell with ``monkeypatch`` (restored to this).
    """
    from sandroid.core import device_clock

    saved = device_clock.SHELL_FACTORY, device_clock._default_send
    device_clock.SHELL_FACTORY = _NoDeviceShell
    device_clock._default_send = lambda serial: lambda command: ("", "")
    yield
    device_clock.SHELL_FACTORY, device_clock._default_send = saved


#: ``emulator_service._auto_start_frida_after_load`` as the module defines it.
_real_frida_after_load: Any = None


@pytest.fixture(scope="session", autouse=True)
def _no_frida_after_load():
    """A snapshot load starts frida-server on a daemon thread
    (``emulator_service._auto_start_frida_after_load``) that outlives the
    test and runs ``adb devices -l`` between tests, where no guard is
    installed. For the whole session a load starts no thread; tests that
    check it use the :func:`frida_after_load` fixture.
    """
    global _real_frida_after_load
    from sandroid.services import emulator_service

    _real_frida_after_load = emulator_service._auto_start_frida_after_load
    emulator_service._auto_start_frida_after_load = lambda serial: None
    yield
    emulator_service._auto_start_frida_after_load = _real_frida_after_load


@pytest.fixture
def frida_after_load(monkeypatch):
    """The real ``_auto_start_frida_after_load`` for this test (returned)."""
    from sandroid.services import emulator_service

    monkeypatch.setattr(
        emulator_service, "_auto_start_frida_after_load", _real_frida_after_load
    )
    return _real_frida_after_load


@pytest.fixture(scope="session", autouse=True)
def _lens_theme_variables():
    """Bare test ``App``s know the App lens's ``$lens-*`` CSS variables.

    The lens widgets' DEFAULT_CSS uses them; ``SandroidTUI`` provides them
    (registered themes + ``get_theme_variable_defaults``), a plain
    ``textual.app.App`` harness would fail to parse that CSS without this.
    """
    from textual.app import App

    from sandroid.tui.themes import lens_css_defaults

    original = App.get_theme_variable_defaults

    def with_lens(self) -> dict[str, str]:
        return {**lens_css_defaults(), **original(self)}

    App.get_theme_variable_defaults = with_lens
    yield
    App.get_theme_variable_defaults = original


@pytest.fixture(autouse=True)
def _isolated_watchlist_dir(tmp_path, monkeypatch):
    """Give every test its own Files-lens watchlist + pulled-files directory.

    The watchlist lives in a stable per-user, per-device directory (it must
    survive restarts); tests point it at their own ``tmp_path`` instead --
    at ``spotlight_files/.watchlist`` below it, where it used to live under
    ``RESULTS_PATH``, so tests that look for ``index.json`` there still do.
    """
    monkeypatch.setenv(
        "SDROID_WATCHLIST_DIR", str(tmp_path / "spotlight_files" / ".watchlist")
    )
    # Pulled versions go to <session results>/files; keep them per test too.
    monkeypatch.setenv("SDROID_FILES_DIR", str(tmp_path / "session" / "files"))
    yield
    # The pull signal's listeners (a Files lens left mounted by a failed
    # test) must not hear the next test's pulls.
    from sandroid.core import watchlist_store

    watchlist_store.reset_pull_listeners()
    # Every pull notes read windows (core.watch_pull -> note_tool_read): a
    # window left by one test must not hide another test's monitor events.
    from sandroid.ai import device_files

    with device_files._TOOL_READS_LOCK:
        device_files._TOOL_READS.clear()


#: The real session-timeline module, captured once in ``pytest_configure``
#: (importing sandroid any earlier would read the real HOME): WP2/WP5 tests
#: may install fakes in ``sys.modules`` for a while; the reset always hits
#: this module object, never a ``sys.modules`` lookup.
_real_tl: Any = None


@pytest.fixture(autouse=True)
def _files_lens_by_file(_reset_singletons):
    """The Files lens tests written for its by-file table keep it:
    ``tui.files_view = "files"`` (the default is the Changes view). Tests of
    the Changes view ask for ``files_changes_view``. The config is a fresh
    copy per test.
    """
    from sandroid.config import get_config

    get_config().tui.files_view = "files"


@pytest.fixture
def files_changes_view(_files_lens_by_file):
    """The Files lens lists one row per change (``tui.files_view``)."""
    from sandroid.config import get_config

    get_config().tui.files_view = "changes"


@pytest.fixture(autouse=True)
def _reset_timeline():
    """Close and drop the session-timeline singleton after every test."""
    yield
    _real_tl.reset_for_tests()


@pytest.fixture
def network_hide_noise():
    """The Network lens hides the flows its rules flag (``N`` on), as
    ``tui.network_hide_noise = true`` in a config says (default: every flow
    is shown, rule matches dimmed). The config is a fresh copy per test.
    """
    from sandroid.config import get_config

    get_config().tui.network_hide_noise = True


@pytest.fixture(autouse=True)
def _reset_network_method():
    """Drop the Network method service and the device guard after every test.

    The service follows process-wide events: a singleton left by one test
    would read the (stub) device whenever a later test changes a proxy.
    """
    yield
    method = sys.modules.get("sandroid.services.network_method")
    if method is not None and method._INSTANCE is not None:
        method._INSTANCE.unsubscribe()
        method._INSTANCE = None
    guard = sys.modules.get("sandroid.core.device_guard")
    if guard is not None:
        guard._INSTANCE = None


@pytest.fixture
def timeline_sink(tmp_path):
    """A bound session timeline: ``(service, path of timeline.jsonl)``.

    ``"emulator-test"`` writes to ``tmp_path/session/dev`` (``files_root()``
    is ``tmp_path/session/files``, so :func:`timeline_folder` is
    ``tmp_path/session``).
    """
    service = _real_tl.get_timeline()
    folder = tmp_path / "session" / "dev"
    status = service.bind("emulator-test", folder)
    assert status.state == "open", status
    return service, folder / _real_tl.FILE_NAME


def _slow_node_ids() -> frozenset[str]:
    try:
        text = _SLOW_LIST.read_text(encoding="utf-8")
    except FileNotFoundError:
        return frozenset()
    ids = (line.split("#", 1)[0].strip() for line in text.splitlines())
    return frozenset(i for i in ids if i)


def pytest_collection_modifyitems(config, items):
    slow = _slow_node_ids()
    if slow:
        for item in items:
            # The exact node id, or the test function for all its parameters.
            if item.nodeid in slow or item.nodeid.split("[", 1)[0] in slow:
                item.add_marker(pytest.mark.slow)
    for item in items:
        for mark in item.iter_markers("quarantine"):
            if not (mark.kwargs.get("reason") and mark.kwargs.get("issue")):
                raise pytest.UsageError(
                    f"{item.nodeid}: quarantine needs reason= and issue=, "
                    "e.g. @pytest.mark.quarantine(reason='races the "
                    "settle timer', issue='#123')"
                )
    if config.getoption("--allow-device"):
        return
    skip = pytest.mark.skip(reason="requires a real device (run with --allow-device)")
    for item in items:
        if "requires_device" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def _block_device_access(request, monkeypatch):
    """Prevent every test from reaching a real device, emulator or frida."""
    if request.config.getoption("--allow-device") and (
        "requires_device" in request.keywords
    ):
        yield
        return

    monkeypatch.setattr(subprocess.Popen, "__init__", _guarded_popen_init)
    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", _guarded_connect_ex)
    frida_mod = sys.modules.get("frida")
    if frida_mod is None:
        try:
            import frida as frida_mod
        except Exception:  # frida missing or broken: nothing to guard
            frida_mod = None
    if frida_mod is not None:
        for name in _FRIDA_DEVICE_FUNCS:
            if hasattr(frida_mod, name):
                monkeypatch.setattr(
                    frida_mod, name, _make_frida_blocker(frida_mod, name)
                )
    # The emulator memory guard watches real qemu processes on the host;
    # never start it from tests (tests/core/test_emulator_guard.py drives
    # EmulatorMemoryGuard.check_once directly).
    try:
        from sandroid.core import emulator_guard
    except Exception:
        emulator_guard = None
    if emulator_guard is not None:
        monkeypatch.setattr(emulator_guard, "start_memory_guard", lambda config: None)
    # Without devices the TUI's post-start check would open the Devices screen
    # over every app test (tests/tui/test_device_controller.py covers it).
    try:
        from sandroid.tui.app import SandroidTUI
    except Exception:
        SandroidTUI = None
    if SandroidTUI is not None:
        monkeypatch.setattr(SandroidTUI, "open_devices_on_startup", False)
    # On hosts without adb (CI runners) ``Adb.init`` raises
    # ``AdbNotFoundError`` the first time a widget asks the device anything
    # (``send_adb_command`` turns it into an "OSError: adb not found" reply).
    # Give it a placeholder path so tests see the same "command failed" path
    # as with a real adb: the Popen guard above blocks every ``adb`` call.
    try:
        from sandroid.core.adb import Adb
    except Exception:
        Adb = None
    if Adb is not None and not Adb.ADB_PATH:
        monkeypatch.setattr(Adb, "ADB_PATH", "adb")

    start = len(_blocked)
    yield
    if _STRICT and len(_blocked) > start:
        calls = "\n  ".join(f"{k}: {d}" for _, k, d in _blocked[start:])
        pytest.fail(
            "test attempted real device access (SANDROID_TESTS_STRICT_DEVICE=1):"
            f"\n  {calls}",
            pytrace=False,
        )


def pytest_sessionfinish(session):
    """On an xdist worker: hand this worker's blocked calls to the controller."""
    workeroutput = getattr(session.config, "workeroutput", None)
    if workeroutput is not None:
        workeroutput["sandroid_blocked"] = [list(entry) for entry in _blocked]


@pytest.hookimpl(optionalhook=True)
def pytest_testnodedown(node, error):
    """On the xdist controller: collect a finished worker's blocked calls."""
    entries = getattr(node, "workeroutput", {}).get("sandroid_blocked", [])
    _blocked.extend(tuple(entry) for entry in entries)


def pytest_terminal_summary(terminalreporter):
    if not _blocked:
        terminalreporter.write_line(
            "sandroid device guard: no device/host-tool access attempted"
        )
        return
    tests = {nodeid for nodeid, _, _ in _blocked}
    terminalreporter.section("sandroid device guard")
    terminalreporter.write_line(
        f"blocked {len(_blocked)} device/host-tool call(s) from {len(tests)} "
        "test(s); none reached a real device. Mock the device layer in these "
        "tests (SANDROID_TESTS_STRICT_DEVICE=1 turns this into errors):"
    )
    for nodeid in sorted(tests):
        n = sum(1 for t, _, _ in _blocked if t == nodeid)
        terminalreporter.write_line(f"  {n:4d}  {nodeid}")
