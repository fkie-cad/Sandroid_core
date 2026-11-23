"""ADB utility functions for error handling and stderr filtering.

This module provides consistent handling of ADB command output,
distinguishing benign informational messages from actionable errors.
"""

import contextlib
import logging
import os
import re
import shlex
import subprocess
import threading

logger = logging.getLogger(__name__)

_quiet = threading.local()


@contextlib.contextmanager
def quiet_adb_warnings():
    """Log failed adb commands of this thread at DEBUG inside the block.

    For probes whose failures are expected and reported in their own words
    (the device->mitmproxy reachability probe, the post-restart settle
    polls): their raw ``ADB command warning (<command line>)`` lines only
    filled the log ticker. The log file still gets them at DEBUG.
    """
    depth = getattr(_quiet, "depth", 0)
    _quiet.depth = depth + 1
    try:
        yield
    finally:
        _quiet.depth = depth


def adb_warnings_quiet() -> bool:
    """True inside :func:`quiet_adb_warnings` on this thread."""
    return bool(getattr(_quiet, "depth", 0))


def quote_host_arg(arg: str, windows: bool | None = None) -> str:
    """Quote one argument for the *host* shell used by ``shell=True``.

    ``Adb.send_adb_command`` runs its command line through the host shell
    (``/bin/sh`` on POSIX, ``cmd.exe`` on Windows), so host-side values that
    may contain spaces or metacharacters (the adb executable path, local file
    paths) must be quoted with that shell's rules: ``shlex.quote`` on POSIX
    (a no-op for plain paths such as ``/usr/bin/adb``), double quotes on
    Windows (``cmd.exe`` does not understand single quotes).

    Args:
        arg: The argument to quote.
        windows: Force Windows (True) or POSIX (False) rules; defaults to the
            running platform.

    Returns:
        The quoted argument.
    """
    if windows is None:
        windows = os.name == "nt"
    if windows:
        return subprocess.list2cmdline([arg])
    return shlex.quote(arg)


# ---------------------------------------------------------------------------
# Device-shell argument safety
#
# ``Adb.send_adb_command`` runs its command line through the HOST shell, and
# ``adb shell`` then hands the joined arguments to the DEVICE shell. A value
# that is not under our control (an AI tool argument, a device filename, a
# package/snapshot name restored from a session) must therefore be safe for
# BOTH shells. These helpers are the single place that encodes that rule; core
# sinks use them instead of interpolating raw values.
# ---------------------------------------------------------------------------

#: Android's package-identifier format: two or more dot-separated segments,
#: each starting with a letter and containing only letters/digits/underscore.
PACKAGE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")

#: Emulator snapshot names Sandroid accepts. Snapshot names become directory
#: names under ``<avd>/snapshots/`` and words on the emulator console, so only
#: a conservative charset is allowed and a leading ``-``/``.`` (option-like,
#: ``..``) is rejected.
SNAPSHOT_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")


def device_shell_arg(arg: str) -> str:
    """Quote ``arg`` as ONE literal word for an ``adb shell`` command.

    The value is quoted for the device shell first and the result again for
    the host shell, so neither shell interprets metacharacters in it.
    """
    return quote_host_arg(shlex.quote(arg))


# ---------------------------------------------------------------------------
# Typed text in log output
#
# ``input text <chars>`` (Rewind's replay types one character per call, so a
# password goes through here character by character) and ``input keyevent``
# with character keys put what the analyst typed on the command line. Every
# place that LOGS an adb command line passes it through
# :func:`redact_typed_text`; what is executed is never changed.
# ---------------------------------------------------------------------------

#: Quote characters a host-quoted command line may put around a word.
_Q = "['\"]*"
#: ``input [source] [-d display] text|keyevent`` or the emulator console's
#: ``event text``, possibly with host-shell quotes around the words.
_TYPING_RE = re.compile(
    rf"\b(?:input{_Q}(?:\s+{_Q}[\w-]+{_Q}){{0,3}}?|event{_Q})"
    rf"\s+{_Q}(text|keyevent){_Q}(?=\s|$)"
)
#: ``KEYCODE_*`` names (without the prefix) that type a character.
_CHAR_KEY_NAMES = frozenset(
    [
        "SPACE",
        "PERIOD",
        "COMMA",
        "AT",
        "MINUS",
        "PLUS",
        "EQUALS",
        "SLASH",
        "BACKSLASH",
        "SEMICOLON",
        "APOSTROPHE",
        "GRAVE",
        "LEFT_BRACKET",
        "RIGHT_BRACKET",
        "STAR",
        "POUND",
    ]
)
#: Numeric key codes that type a character (digits, letters, punctuation,
#: space, numpad).
_CHAR_KEY_CODES = frozenset(
    [*range(7, 19), *range(29, 57), 62, *range(68, 78), 81, *range(144, 164)]
)


def _is_char_key(arg: str) -> bool:
    """Does the ``input keyevent`` argument ``arg`` type a character?"""
    word = arg.strip("'\"").upper()
    if word.isdigit():
        return int(word) in _CHAR_KEY_CODES
    name = word.removeprefix("KEYCODE_")
    return len(name) == 1 or name in _CHAR_KEY_NAMES or name.startswith("NUMPAD_")


def _typing_args(command: str, verb: str, depth: int = 0) -> list[str] | None:
    """The words after ``input ... <verb>`` in ``command``, unwrapping up to
    three layers of host/device quoting; None when it does not parse. (A
    compound command's later words count too: the count is a hint only.)
    """
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    for i, word in enumerate(words):
        if word in ("input", "event"):
            for j in range(i + 1, min(i + 5, len(words))):
                if words[j] == verb:
                    return words[j + 1 :]
    if depth < 3:
        for word in words:
            if verb in word and any(c.isspace() for c in word):
                found = _typing_args(word, verb, depth + 1)
                if found is not None:
                    return found
    return None


def _count(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def redact_typed_text(command: str) -> str:
    """``command`` for a log line, without the characters it types.

    The argument of ``input text`` (and of the emulator console's
    ``event text``) becomes ``<N chars redacted>``; an ``input keyevent``
    whose keys include a character key becomes ``<N keys redacted>``.
    Everything after the verb is dropped from the log line (a quoted
    argument cannot be cut out reliably). Other commands are returned
    unchanged.

    Args:
        command: An adb (or device shell) command line.

    Returns:
        The command line safe to log.
    """
    if not isinstance(command, str) or (
        "text" not in command and "keyevent" not in command
    ):
        return command
    pos = 0
    while True:
        m = _TYPING_RE.search(command, pos)
        if m is None:
            return command
        verb = m.group(1)
        args = _typing_args(command, verb)
        if verb == "keyevent":
            if args is not None and not any(_is_char_key(a) for a in args):
                pos = m.end()  # named keys only (ENTER, BACK): keep, look on
                continue
            what = _count(len(args), "key") if args is not None else "keys"
        else:
            typed = " ".join(args).replace("%s", " ") if args is not None else None
            what = _count(len(typed), "char") if typed is not None else "text"
        return f"{command[: m.end()]} <{what} redacted>"


def device_glob_arg(pattern: str) -> str:
    """Quote a device path *pattern* for ``adb shell``, keeping ``*``/``?``.

    Every literal run of the pattern is quoted for the device shell, while the
    glob characters stay bare so the device shell still expands them; the
    whole word is then quoted for the host shell. ``'/data/a b'*`` style
    output globs exactly like the unquoted pattern did for safe paths.
    """
    parts = re.split(r"([*?])", pattern)
    device_word = "".join(
        p if p in ("*", "?") else (shlex.quote(p) if p else "") for p in parts
    )
    return quote_host_arg(device_word)


def device_shell_command(command: str) -> str:
    """Return ``shell <command>`` with *command* passed intact to the device.

    *command* is a device-shell command line (pipes, redirects and quoting
    are interpreted by the DEVICE shell); it is quoted as one word for the
    host shell so nothing in it runs on the host. Any untrusted value inside
    *command* must itself be quoted with :func:`shlex.quote`.
    """
    return "shell " + quote_host_arg(command)


# ---------------------------------------------------------------------------
# Device path aliases
#
# Android reaches the same app data through several path strings:
# ``/data/user/0`` is a symlink to ``/data/data`` (``Context.getFilesDir()``
# returns the ``/data/user/0/<pkg>`` form), and shared storage is
# ``/sdcard`` = ``/storage/emulated/0`` = ``/storage/self/primary``. The
# kprobe monitor matches the path string a process passes in, so it must
# watch every alias; the Files lens and the watchlist key rows by ONE
# canonical form so the aliases never show up as separate rows.
# ---------------------------------------------------------------------------

#: ``(canonical prefix, aliases)``; a path under an alias maps to the
#: canonical prefix.
_PATH_ALIASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("/data/data", ("/data/user/0",)),
    ("/sdcard", ("/storage/emulated/0", "/storage/self/primary")),
)

#: App-private data root: ``/data/data/<pkg>`` (after canonicalisation).
APP_ROOT_RE = re.compile(r"^/data/data/([^/]+)$")

#: Characters a watched path may not contain. Paths are always quoted for
#: both shells, but a path with these is almost certainly a typo or an
#: attempt to smuggle a command, so it is rejected with a clear message.
SHELL_METACHARACTERS = (";", "`", "$(", "${", "|", "&", "<", ">", "\n", "\r", "\\")


def canonical_device_path(path: str) -> str:
    """One display/key form for a device path.

    Collapses repeated slashes, drops a trailing slash (``databases/`` ->
    ``databases``) and maps alias prefixes to their canonical form
    (``/data/user/0/<pkg>/x`` -> ``/data/data/<pkg>/x``,
    ``/storage/emulated/0/x`` -> ``/sdcard/x``). Relative paths and
    basenames pass through (minus the trailing slash).
    """
    if not path:
        return path
    p = re.sub(r"/{2,}", "/", path)
    if len(p) > 1:
        p = p.rstrip("/") or "/"
    for canonical, aliases in _PATH_ALIASES:
        for alias in aliases:
            if p == alias or p.startswith(alias + "/"):
                return canonical + p[len(alias) :]
    return p


#: Shared storage's lower filesystem: ``/sdcard`` is a FUSE view of
#: ``/data/media/0`` (MediaProvider and the "Whole device" views reach it
#: directly).
_SHARED_STORAGE_LOWER = "/data/media/0"


def list_path(path: str) -> str:
    """:func:`canonical_device_path`, with shared storage's lower filesystem
    as ``/sdcard`` (``/data/media/0/x`` -> ``/sdcard/x``).

    The one form whole-device views key paths by (the monitor's "Whole
    device" scope, whole-device file lists), so a file written through
    either name is one row.
    """
    p = canonical_device_path(path)
    lower = _SHARED_STORAGE_LOWER
    if p == lower or p.startswith(lower + "/"):
        return "/sdcard" + p[len(lower) :]
    return p


def device_path_aliases(path: str) -> list[str]:
    """Every path string that reaches ``path`` (canonical form first)."""
    canonical = canonical_device_path(path)
    out = [canonical]
    for prefix, aliases in _PATH_ALIASES:
        if canonical == prefix or canonical.startswith(prefix + "/"):
            out.extend(alias + canonical[len(prefix) :] for alias in aliases)
    return out


def expand_monitor_paths(paths: list[str] | str) -> list[str]:
    """Monitor targets with every alias added (order kept, no duplicates).

    An app data root (``/data/data/<pkg>``, also given as
    ``/data/user/0/<pkg>``) additionally brings in the app's
    device-encrypted storage ``/data/user_de/0/<pkg>``.
    """
    items = [paths] if isinstance(paths, str) else list(paths or [])
    out: list[str] = []
    for item in items:
        if not item:
            continue
        expanded = device_path_aliases(item)
        match = APP_ROOT_RE.match(expanded[0])
        if match:
            expanded.append(f"/data/user_de/0/{match.group(1)}")
        for p in expanded:
            if p not in out:
                out.append(p)
    return out


def watch_path_problem(path: str) -> str | None:
    """Why ``path`` can't be watched (``None`` if it is fine).

    Watched paths must be absolute device paths without shell
    metacharacters (``;`` `` ` `` ``$(`` ``|`` ``&`` ``<`` ``>`` ...).
    """
    if not path or not path.strip():
        return "Type a device path."
    if not path.startswith("/"):
        return f"Use an absolute device path (starting with /), not '{path}'."
    bad = [c for c in SHELL_METACHARACTERS if c in path]
    if bad:
        shown = " ".join(repr(c)[1:-1] for c in bad)
        return f"Paths can't contain shell metacharacters ({shown})."
    return None


def is_valid_package_name(name: object) -> bool:
    """True if *name* is a string in Android's package-identifier format."""
    return isinstance(name, str) and bool(PACKAGE_NAME_RE.match(name))


def validate_package_name(name: object) -> str:
    """Return *name* if it is a valid Android package name, else raise.

    Raises:
        ValueError: *name* is not in Android's package-identifier format.
    """
    if not is_valid_package_name(name):
        raise ValueError(
            f"invalid package name {name!r}: must match Android's package "
            "identifier format (e.g. 'com.example.app')"
        )
    return name  # type: ignore[return-value]


def validate_snapshot_name(name: object) -> str:
    """Return *name* (``str``/``bytes``) as ``str`` if it is a safe snapshot name.

    Raises:
        ValueError: *name* contains characters outside ``[A-Za-z0-9._-]``,
            starts with ``-``/``.``, or is empty.
    """
    if isinstance(name, bytes):
        try:
            name = name.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError(f"invalid snapshot name {name!r}") from None
    if not isinstance(name, str) or not SNAPSHOT_NAME_RE.match(name):
        raise ValueError(
            f"invalid snapshot name {name!r}: use letters, digits, '.', '_' "
            "or '-' (not starting with '.' or '-')"
        )
    return name


def validate_pid(pid: object) -> int:
    """Return *pid* as a positive ``int`` (accepts ``int`` or digit strings).

    Raises:
        ValueError: *pid* is not a positive integer.
    """
    is_number = isinstance(pid, (int, str)) and not isinstance(pid, bool)
    text = str(pid).strip() if is_number else ""
    if not re.fullmatch(r"[0-9]+", text) or int(text) <= 0:
        raise ValueError(f"invalid pid {pid!r}: must be a positive integer")
    return int(text)


# Benign ADB patterns that should be logged but not treated as errors
BENIGN_ADB_PATTERNS = [
    "daemon not running",
    "daemon started",
    "adb server version",
    "killing...",
    "restarting adbd as root",
    "already running as root",
    # Pull/push success messages go to stderr
    "file pulled",
    "file pushed",
    "files pulled",
    "files pushed",
]

# Whole stderr LINES that are chatter, dropped before the checks below (only
# those lines: a real error in the same stderr still counts). restorecon and
# other libselinux users print "SELinux: Loaded file context from:" plus the
# file_contexts paths on every call (identity apply, persona build).
_NOISE_LINE_PATTERNS = ("selinux: loaded file context from",)
_NOISE_PATH_LINE = re.compile(r"^\s*/\S*file_contexts\S*\s*$", re.IGNORECASE)


def _strip_noise_lines(stderr: str) -> str:
    lines = stderr.splitlines()
    noise = any(p in ln.lower() for ln in lines for p in _NOISE_LINE_PATTERNS)
    kept = [
        ln
        for ln in lines
        if not any(p in ln.lower() for p in _NOISE_LINE_PATTERNS)
        and not (noise and _NOISE_PATH_LINE.match(ln))
    ]
    return "\n".join(kept)


# Error indicators that always indicate a real problem
ADB_ERROR_INDICATORS = [
    "no devices/emulators found",
    "no devices found",
    "device offline",
    "permission denied",
    "error:",
    "failed",
    "cannot",
    "INSTALL_FAILED",
]


def is_adb_error_actionable(stderr: str) -> bool:
    """Check if ADB stderr indicates a real error vs benign message.

    Filters common benign ADB messages (daemon startup, version info)
    from actionable errors (device offline, permission denied).

    Args:
        stderr: The stderr output from ADB command

    Returns:
        True if this is an actionable error requiring user attention,
        False if benign (should be logged but not displayed as error)
    """
    if not stderr:
        return False
    stderr = _strip_noise_lines(stderr)
    if not stderr.strip():
        return False

    stderr_lower = stderr.lower()

    # First check for benign patterns - if found, not actionable
    for pattern in BENIGN_ADB_PATTERNS:
        if pattern in stderr_lower:
            logger.debug(f"ADB benign message filtered: {stderr.strip()}")
            return False

    # Check for error indicators
    for indicator in ADB_ERROR_INDICATORS:
        if indicator in stderr_lower:
            return True

    # If stderr has content but no known patterns, treat as potential error
    # but log for debugging
    if stderr.strip():
        logger.debug(f"ADB unknown stderr: {stderr.strip()}")
        return True

    return False


def format_adb_error(
    command: str,
    stdout: str,
    stderr: str,
    exit_code: int | None = None,
) -> str:
    """Format ADB error with full technical context.

    Creates a detailed error message suitable for forensic analysts,
    including command, output, and exit code.

    Args:
        command: The ADB command that was executed
        stdout: Standard output from the command
        stderr: Standard error from the command
        exit_code: Process exit code if available

    Returns:
        Formatted error string with full context
    """
    parts = [f"ADB command failed: {command}"]

    if exit_code is not None:
        parts.append(f"Exit code: {exit_code}")

    if stderr and stderr.strip():
        parts.append(f"stderr: {stderr.strip()}")

    if stdout and stdout.strip():
        # Truncate long stdout
        stdout_preview = stdout.strip()[:500]
        if len(stdout.strip()) > 500:
            stdout_preview += "... (truncated)"
        parts.append(f"stdout: {stdout_preview}")

    return "\n".join(parts)


def detect_adb_pull_error(output: str, error: str) -> str | None:
    """Check if ADB pull output indicates an error.

    Centralised check for the most common ADB pull failure markers.

    Args:
        output: stdout from the ADB command.
        error: stderr from the ADB command.

    Returns:
        Short error description, or ``None`` when no error detected.
    """
    combined = str(output) + str(error)
    # Before "failed to stat": adb says "failed to stat remote object 'x':
    # Permission denied" for a file it may not read -- not a missing file.
    if "Permission denied" in combined:
        return "Permission denied"
    if "failed to stat remote object" in combined:
        return "File not found on device"
    if "error:" in combined.lower():
        return combined.strip()
    return None


def log_adb_result(
    command: str,
    stdout: str,
    stderr: str,
    log_level: int = logging.DEBUG,
) -> None:
    """Log ADB command result appropriately.

    Logs benign stderr at DEBUG level, actionable errors at WARNING.
    Always logs full stderr to file for debugging.

    Args:
        command: The ADB command that was executed
        stdout: Standard output from the command
        stderr: Standard error from the command
        log_level: Base log level for success (default DEBUG)
    """
    command = redact_typed_text(command)
    if stderr:
        # ``get-state`` is a reachability probe: "device not found" is its
        # expected answer while a snapshot loads or the emulator boots, and
        # every caller handles it -- not something to warn the user about.
        if (
            is_adb_error_actionable(stderr)
            and "get-state" not in command
            and not getattr(_quiet, "depth", 0)
        ):
            logger.warning(f"ADB command warning ({command}): {stderr.strip()}")
        else:
            logger.debug(f"ADB command info ({command}): {stderr.strip()}")
    elif log_level <= logging.DEBUG:
        logger.debug(f"ADB command success: {command}")
