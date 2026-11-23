"""File Extraction Service for Sandroid.

This service handles pulling files from the Android device to the local
filesystem, computing file hashes, and managing file extraction operations.

Extracted from Toolbox class to follow Single Responsibility Principle.

Usage:
    from sandroid.services import get_file_extraction_service
    from sandroid.services.file_extraction_service import FileExtractionService

    # Get service
    extraction = get_file_extraction_service()

    # Pull a single file
    result = extraction.pull_file("/data/data/com.app/databases/app.db", "/tmp/app.db")

    # Pull multiple spotlight files
    results = extraction.pull_spotlight_files(["/data/test1.db", "/data/test2.db"])

    # Compute hash of local file
    hash_value = extraction.compute_hash("/tmp/app.db")
"""

import hashlib
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from sandroid.core.adb_utils import (
    device_shell_arg,
    quote_host_arg,
)
from sandroid.services.protocols import EventBusProtocol

# Import config with fallback for standalone usage
try:
    from sandroid.config import get_config
except ImportError:
    get_config = None

logger = logging.getLogger(__name__)


def pull_command(remote_path: str, local_path: str | Path) -> str:
    """``adb pull`` command line with both paths quoted for the host shell.

    ``Adb.send_adb_command`` runs through the host shell (``shell=True``),
    so unquoted paths with spaces (WebView's ``Session Storage``,
    ``Shared Dictionary``, ``Web Data``) were split into several arguments.
    ``adb pull`` hands the device path to adbd's sync service verbatim (no
    device shell), so host quoting is all it needs.

    Args:
        remote_path: Path on the device, unquoted.
        local_path: Host destination, unquoted.

    Returns:
        The ``pull ...`` command for ``send_adb_command``.
    """
    return f"pull {quote_host_arg(remote_path)} {quote_host_arg(str(local_path))}"


@dataclass
class ExtractionResult:
    """Result of a file extraction operation.

    Attributes:
        source_path: Path of the file on the Android device
        local_path: Path where the file was saved locally
        success: Whether the extraction was successful
        error: Error message if extraction failed, None otherwise
        hash_sha256: SHA-256 hash of the extracted file, None if not computed
    """

    source_path: str
    local_path: str
    success: bool
    error: str | None = None
    hash_sha256: str | None = None


class AdbProtocol(Protocol):
    """Protocol for ADB dependency injection."""

    @staticmethod
    def send_adb_command(command: str) -> tuple[str, str]:
        """Send an ADB command and return (stdout, stderr)."""
        ...


def is_sqlite_file(file_path: str) -> bool:
    r"""Check if a file is a SQLite database by reading its magic header.

    SQLite databases have a distinctive 16-byte header starting with
    "SQLite format 3\\x00". This function reads the header to determine
    if a file is a SQLite database, regardless of its file extension.

    Args:
        file_path: The full path to the file to check.

    Returns:
        True if the file is a SQLite database, False otherwise.
    """
    try:
        with open(file_path, "rb") as f:
            header = f.read(16)
            return header.startswith(b"SQLite format 3\x00")
    except (FileNotFoundError, PermissionError, OSError) as e:
        logger.debug(f"Could not read file header for {file_path}: {e}")
        return False


class FileExtractionService:
    """Service for extracting files from Android devices.

    This service manages:
    - Pulling individual files from device
    - Pulling multiple spotlight files with hierarchy preservation
    - Pulling all files for a specific package
    - Computing file hashes (SHA-256)
    - Handling SQLite WAL and journal files

    Thread Safety:
        File operations should be performed from a single thread.
        Hash computation is thread-safe.

    Example:
        # With dependency injection (for testing)
        from unittest.mock import Mock
        mock_adb = Mock()
        service = FileExtractionService(adb=mock_adb)

        # Using default Adb class
        service = FileExtractionService()
        result = service.pull_file("/data/app.db", "/tmp/app.db")
    """

    # Default app data paths on Android (kept as fallback)
    _DEFAULT_APP_DATA_PATHS = [
        "/data/data/{package}",
        "/data/user/0/{package}",
        "/sdcard/Android/data/{package}",
    ]

    @classmethod
    def _get_app_data_paths(cls) -> list[str]:
        """Get app data paths from config with fallback.

        Returns:
            List of app data path templates with {package} placeholder.
        """
        try:
            if get_config is not None:
                return list(get_config().device_paths.app_data_paths)
        except Exception:
            pass
        return cls._DEFAULT_APP_DATA_PATHS.copy()

    # Keep class-level alias for backwards compatibility
    APP_DATA_PATHS = _DEFAULT_APP_DATA_PATHS

    # File extensions that typically have WAL/journal files
    SQLITE_EXTENSIONS = (".db", ".sqlite", ".sqlite3", ".db3")

    def __init__(
        self,
        adb: AdbProtocol | None = None,
        event_bus: EventBusProtocol | None = None,
        results_path: str | None = None,
    ):
        """Initialize the FileExtractionService.

        Args:
            adb: Optional ADB interface for dependency injection.
                 If not provided, uses the global Adb class.
            event_bus: Optional EventBus for publishing events.
            results_path: Base path for results (defaults to RESULTS_PATH env).
        """
        self._adb = adb
        self._event_bus = event_bus
        self._results_path = results_path or os.getenv("RESULTS_PATH", "./results/")
        self._logger = logger

    def _get_adb(self) -> AdbProtocol:
        """Get the ADB interface.

        Returns:
            The injected ADB interface or the global Adb class.
        """
        if self._adb is not None:
            return self._adb

        # Fall back to global Adb class
        from sandroid.core.adb import Adb

        return Adb

    # =========================================================================
    # File Pulling Operations
    # =========================================================================

    def pull_file(
        self,
        remote_path: str,
        local_path: str,
        compute_hash: bool = False,
    ) -> ExtractionResult:
        """Pull a single file from the Android device.

        Args:
            remote_path: Path of the file on the Android device.
            local_path: Path where the file should be saved locally.
            compute_hash: Whether to compute SHA-256 hash after extraction.

        Returns:
            ExtractionResult with details about the operation.
        """
        # Ensure parent directory exists
        local_dir = Path(local_path).parent
        local_dir.mkdir(parents=True, exist_ok=True)

        adb = self._get_adb()
        from sandroid.core.adb_utils import quiet_adb_warnings

        # _detect_pull_error below says what went wrong, at the right level:
        # no second, raw "ADB command warning" for the same pull.
        with quiet_adb_warnings():
            output, error = adb.send_adb_command(pull_command(remote_path, local_path))

        # Check for common errors in combined output
        combined = str(output) + str(error)

        adb_error = self._detect_pull_error(combined, remote_path)
        if adb_error is not None:
            return ExtractionResult(
                source_path=remote_path,
                local_path=local_path,
                success=False,
                error=adb_error,
            )

        # Verify file was created
        if not os.path.exists(local_path):
            self._logger.error(f"File not created after pull: {local_path}")
            return ExtractionResult(
                source_path=remote_path,
                local_path=local_path,
                success=False,
                error="File not created after pull",
            )

        # Per file only in the log file: a recording pulls every changed file
        # (236 in five minutes of one app) and each line filled the log bar.
        # The batch callers log their own summary.
        self._logger.debug(f"Pulled {remote_path} to {local_path}")

        # Compute hash if requested
        hash_value = None
        if compute_hash:
            hash_value = self.compute_hash(local_path)

        return ExtractionResult(
            source_path=remote_path,
            local_path=local_path,
            success=True,
            hash_sha256=hash_value,
        )

    def pull_spotlight_files(
        self,
        files: list[str],
        output_dir: str | None = None,
        description: str | None = None,
        preserve_hierarchy: bool = True,
        compute_hash: bool = False,
        pull_sqlite_companions: bool = True,
    ) -> list[ExtractionResult]:
        """Pull multiple spotlight files from the device.

        Creates a timestamped subdirectory for the extraction. For SQLite
        database files, also pulls associated WAL and journal files.

        Args:
            files: List of file paths on the device to pull.
            output_dir: Base directory for output. Defaults to
                        RESULTS_PATH/spotlight_files.
            description: Optional description for the subdirectory name.
            preserve_hierarchy: Whether to preserve directory hierarchy
                                when multiple files are pulled.
            compute_hash: Whether to compute SHA-256 hashes.
            pull_sqlite_companions: Whether to pull WAL/journal files
                                    for SQLite databases.

        Returns:
            List of ExtractionResult for each file pulled.
        """
        if not files:
            self._logger.warning("No files provided to pull_spotlight_files")
            return []

        # Filter out WAL/journal files if they're handled separately
        from sandroid.services.forensic_utils import is_wal_or_journal

        filtered_files = [f for f in files if not is_wal_or_journal(f)]

        # Set up output directory
        base_dir = (
            Path(output_dir)
            if output_dir
            else Path(self._results_path) / "spotlight_files"
        )
        base_dir.mkdir(parents=True, exist_ok=True)

        # Create timestamped subdirectory
        timestamp = time.strftime("%Y-%m-%d_%H-%M-%S")
        if description:
            pull_dir = base_dir / f"{timestamp}_{description.replace(' ', '_')}"
        else:
            pull_dir = base_dir / timestamp
        pull_dir.mkdir(parents=True, exist_ok=True)

        self._logger.info(
            f"Pulling {len(filtered_files)} spotlight files to {pull_dir}"
        )

        results = []
        for file_path in filtered_files:
            # Determine target path
            remote_path = Path(file_path.lstrip("/"))
            if preserve_hierarchy and len(filtered_files) > 1:
                target = pull_dir / remote_path
            else:
                target = pull_dir / remote_path.name

            # Pull the main file
            result = self.pull_file(
                remote_path=file_path,
                local_path=str(target),
                compute_hash=compute_hash,
            )
            results.append(result)

            # For SQLite files, pull companion files
            if pull_sqlite_companions and result.success:
                if is_sqlite_file(str(target)):
                    self._pull_sqlite_companions(
                        file_path,
                        str(target),
                        results,
                        compute_hash,
                    )

        self._logger.info(
            f"Pulled {sum(1 for r in results if r.success)}/{len(results)} files successfully"
        )
        return results

    def _pull_sqlite_companions(
        self,
        remote_base: str,
        local_base: str,
        results: list[ExtractionResult],
        compute_hash: bool,
    ) -> None:
        """Pull WAL and journal files for a SQLite database.

        Args:
            remote_base: Base path on device (without -wal/-journal suffix).
            local_base: Base local path.
            results: List to append results to.
            compute_hash: Whether to compute hashes.
        """
        for suffix in ("-wal", "-journal"):
            remote_companion = f"{remote_base}{suffix}"
            local_companion = f"{local_base}{suffix}"

            # Try to pull the companion file (don't log errors for missing)
            result = self._pull_file_silent(
                remote_path=remote_companion,
                local_path=local_companion,
                compute_hash=compute_hash,
            )

            if result.success:
                self._logger.info(f"Pulled SQLite companion: {remote_companion}")
                results.append(result)

    def _pull_file_silent(
        self,
        remote_path: str,
        local_path: str,
        compute_hash: bool = False,
    ) -> ExtractionResult:
        """Pull a file without logging errors for missing files.

        Used for optional companion files like WAL/journal.

        Args:
            remote_path: Path on device.
            local_path: Local destination.
            compute_hash: Whether to compute hash.

        Returns:
            ExtractionResult.
        """
        local_dir = Path(local_path).parent
        local_dir.mkdir(parents=True, exist_ok=True)

        adb = self._get_adb()
        output, error = adb.send_adb_command(pull_command(remote_path, local_path))

        # Check if file exists
        from sandroid.core.adb_utils import detect_adb_pull_error

        pull_err = detect_adb_pull_error(output, error)
        if pull_err:
            return ExtractionResult(
                source_path=remote_path,
                local_path=local_path,
                success=False,
                error=pull_err,
            )

        if not os.path.exists(local_path):
            return ExtractionResult(
                source_path=remote_path,
                local_path=local_path,
                success=False,
                error="File not created",
            )

        hash_value = None
        if compute_hash:
            hash_value = self.compute_hash(local_path)

        return ExtractionResult(
            source_path=remote_path,
            local_path=local_path,
            success=True,
            hash_sha256=hash_value,
        )

    def pull_all_for_package(
        self,
        package: str,
        output_dir: str | None = None,
        compute_hash: bool = False,
    ) -> list[ExtractionResult]:
        """Pull all accessible files for a specific package.

        Searches common app data locations and pulls all files found.

        Args:
            package: The package name (e.g., "com.example.app").
            output_dir: Base directory for output. Defaults to
                        RESULTS_PATH/package_files/{package}.
            compute_hash: Whether to compute SHA-256 hashes.

        Returns:
            List of ExtractionResult for each file pulled.
        """
        if not package:
            self._logger.error("No package name provided")
            return []

        # Set up output directory
        base_dir = (
            Path(output_dir)
            if output_dir
            else Path(self._results_path) / "package_files" / package
        )
        base_dir.mkdir(parents=True, exist_ok=True)

        timestamp = time.strftime("%Y-%m-%d_%H-%M-%S")
        pull_dir = base_dir / timestamp
        pull_dir.mkdir(parents=True, exist_ok=True)

        self._logger.info(f"Pulling all files for package {package} to {pull_dir}")

        results = []
        adb = self._get_adb()

        for path_template in self._get_app_data_paths():
            app_path = path_template.format(package=package)

            # List files in this directory
            output, error = adb.send_adb_command(
                f"shell find {device_shell_arg(app_path)} -type f 2>/dev/null"
            )

            if not output or "No such file" in str(output) or error:
                continue

            files = [f.strip() for f in output.strip().split("\n") if f.strip()]
            self._logger.info(f"Found {len(files)} files in {app_path}")

            for file_path in files:
                # Determine target path (preserve hierarchy under the app path)
                relative_path = file_path.replace(app_path, "").lstrip("/")
                target = (
                    pull_dir / app_path.lstrip("/").replace("/", "_") / relative_path
                )

                result = self.pull_file(
                    remote_path=file_path,
                    local_path=str(target),
                    compute_hash=compute_hash,
                )
                results.append(result)

                # Pull SQLite companions
                if result.success and is_sqlite_file(str(target)):
                    self._pull_sqlite_companions(
                        file_path,
                        str(target),
                        results,
                        compute_hash,
                    )

        self._logger.info(
            f"Pulled {sum(1 for r in results if r.success)}/{len(results)} files for {package}"
        )
        return results

    def _detect_pull_error(self, combined_output: str, remote_path: str) -> str | None:
        """Detect common ADB pull errors from combined stdout/stderr.

        Args:
            combined_output: Combined stdout + stderr from ADB pull command.
            remote_path: The remote path being pulled (for log messages).

        Returns:
            Error message string if an error was detected, None otherwise.
        """
        from sandroid.core.adb_utils import adb_warnings_quiet, detect_adb_pull_error

        err = detect_adb_pull_error(combined_output, "")
        if err:
            # A missing SQLite companion is normal (WAL mode has no -journal,
            # a checkpointed db no -wal): pulled best-effort, never a warning.
            # Nor a file the caller expects may be missing (inside
            # quiet_adb_warnings: a Rewind's Before of a new file), nor a
            # vanished temp file of an atomic write (SharedPreferences
            # renames <name>.xml.bak away right after the commit).
            companion = remote_path.endswith(
                ("-wal", "-journal", "-shm", ".bak", ".tmp")
            )
            expected = companion or adb_warnings_quiet()
            log = (
                self._logger.debug
                if expected and "not found" in err.lower()
                else self._logger.warning
            )
            log(f"ADB pull error for {remote_path}: {err}")
        return err

    # =========================================================================
    # Hash Computation
    # =========================================================================

    def compute_hash(self, file_path: str, algorithm: str = "sha256") -> str:
        """Compute the hash of a local file.

        Args:
            file_path: Path to the local file.
            algorithm: Hash algorithm to use ("sha256", "md5", "sha1").

        Returns:
            Hexadecimal hash string, or empty string if file cannot be read.
        """
        if not os.path.exists(file_path):
            self._logger.warning(f"Cannot compute hash: file not found: {file_path}")
            return ""

        try:
            hasher = hashlib.new(algorithm)
            with open(file_path, "rb") as f:
                # Read in chunks for large files
                for chunk in iter(lambda: f.read(8192), b""):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception as e:
            self._logger.error(f"Error computing hash for {file_path}: {e}")
            return ""

    def compute_hashes_batch(
        self,
        file_paths: list[str],
        algorithm: str = "sha256",
    ) -> dict[str, str]:
        """Compute hashes for multiple files.

        Args:
            file_paths: List of local file paths.
            algorithm: Hash algorithm to use.

        Returns:
            Dictionary mapping file paths to their hash values.
        """
        results = {}
        for file_path in file_paths:
            results[file_path] = self.compute_hash(file_path, algorithm)
        return results

    # =========================================================================
    # Utility Methods
    # =========================================================================

    def get_results_path(self) -> str:
        """Get the configured results path.

        Returns:
            The base results path.
        """
        return self._results_path

    def set_results_path(self, path: str) -> None:
        """Set the base results path.

        Args:
            path: New results path.
        """
        self._results_path = path
        self._logger.info(f"Set results path to: {path}")

    def file_exists_on_device(self, remote_path: str) -> bool:
        """Check if a file exists on the device.

        Args:
            remote_path: Path on the device to check.

        Returns:
            True if file exists, False otherwise.
        """
        adb = self._get_adb()
        output, _error = adb.send_adb_command(
            f"shell test -f {device_shell_arg(remote_path)} && echo EXISTS"
        )

        return "EXISTS" in str(output)

    def get_file_size_on_device(self, remote_path: str) -> int:
        """Get the size of a file on the device.

        Args:
            remote_path: Path on the device.

        Returns:
            File size in bytes, or -1 if file not found.
        """
        adb = self._get_adb()
        output, _error = adb.send_adb_command(
            f"shell stat -c %s {device_shell_arg(remote_path)} 2>/dev/null"
        )

        try:
            return int(output.strip())
        except (ValueError, AttributeError):
            return -1

    def pull_file_legacy(self, number: str, file_to_pull: str) -> None:
        """Pull a file from the emulator preserving directory structure.

        Legacy API compatible with Toolbox.pull_file signature.
        Creates a target directory based on RAW_RESULTS_PATH and the pull ID.

        Args:
            number: The pull id, used as the folder name (e.g., "first", "second", "noise").
            file_to_pull: The file path on the emulator to pull.
        """
        raw_results = os.getenv("RAW_RESULTS_PATH", "")

        # Create the target directory structure if it doesn't exist
        target_dir = os.path.join(
            f"{raw_results}{number}_pull",
            os.path.dirname(file_to_pull.lstrip("/")),
        )
        os.makedirs(target_dir, exist_ok=True)

        # Build the full target path
        target_path = os.path.join(
            f"{raw_results}{number}_pull",
            file_to_pull.lstrip("/"),
        )

        # Pull the file
        adb = self._get_adb()
        output, error = adb.send_adb_command(pull_command(file_to_pull, target_path))

        # Handle common errors
        from sandroid.core.adb_utils import detect_adb_pull_error

        pull_err = detect_adb_pull_error(output, error)
        if pull_err:
            self._logger.warning(f"Pull error for {file_to_pull}: {pull_err}")

    # =========================================================================
    # Hash Calculation for Analysis Results
    # =========================================================================

    @staticmethod
    def _pull_tree_files(folder: Path) -> dict[str, Path]:
        """Map device paths to local files for a (nested) pull directory.

        Pull slots mirror the device tree (``new_pull/data/data/...``), so the
        device path of a local file is ``"/" + <path relative to the slot>``.
        """
        if not folder.is_dir():
            return {}
        files: dict[str, Path] = {}
        for path in sorted(folder.rglob("*")):
            if path.is_file() and not path.is_symlink():
                files["/" + path.relative_to(folder).as_posix()] = path
        return files

    def calculate_hashes(self, raw_results_path: str | None = None) -> dict[str, Any]:
        """Calculate MD5 and SHA-256 hashes for new and changed files.

        Processes files from analysis snapshots:
        - new_pull: Newly created files
        - first_pull: Files before changes
        - second_pull: Files after changes

        Pull directories are walked recursively and files are keyed by their
        device path (e.g. ``/data/data/<pkg>/databases/x.db``). Every pulled
        file is hashed -- also files that changed in the dry run (``noise_pull``),
        whose diffs are still reported.

        Args:
            raw_results_path: The run's ``raw`` folder. Defaults to the
                ``RAW_RESULTS_PATH`` environment variable (legacy behaviour).

        Returns:
            Dictionary with structure (MD5 keys kept for compatibility)::

                {
                    "new_file_hashes": {path: md5, ...},
                    "changed_file_hashes(old,new)": {path: [old_md5, new_md5]},
                    "new_file_hashes_sha256": {path: sha256, ...},
                    "changed_file_hashes_sha256(old,new)": {path: [old, new]},
                }

            Missing versions are given as ``"n/a"``.
        """
        from sandroid.core.run_report import hash_file

        self._logger.info("Calculating Hashes")

        base_folder = Path(
            raw_results_path
            if raw_results_path is not None
            else os.getenv("RAW_RESULTS_PATH", "")
        )

        def _hashes(folder_name: str) -> dict[str, dict[str, str]]:
            result: dict[str, dict[str, str]] = {}
            for device_path, local in self._pull_tree_files(
                base_folder / folder_name
            ).items():
                self._logger.debug(f"Hashing {folder_name}:{device_path}")
                try:
                    result[device_path] = hash_file(local)
                except OSError as e:
                    self._logger.warning(f"Could not hash {local}: {e}")
            return result

        new = _hashes("new_pull")
        old = _hashes("first_pull")
        cur = _hashes("second_pull")

        na = {"md5": "n/a", "sha256": "n/a"}
        changed_paths = sorted(set(old) | set(cur))
        return {
            "new_file_hashes": {p: h["md5"] for p, h in new.items()},
            "changed_file_hashes(old,new)": {
                p: [old.get(p, na)["md5"], cur.get(p, na)["md5"]] for p in changed_paths
            },
            "new_file_hashes_sha256": {p: h["sha256"] for p, h in new.items()},
            "changed_file_hashes_sha256(old,new)": {
                p: [old.get(p, na)["sha256"], cur.get(p, na)["sha256"]]
                for p in changed_paths
            },
        }

    def pull_and_hash_apks(self) -> dict[str, Any]:
        """Pull APKs from the emulator and calculate their MD5/SHA-256 hashes.

        Queries all packages on the device, pulls each APK, computes its hash,
        and deletes the local copy after hashing.

        Returns:
            Dictionary with structure:
            {
                "apk_hashes": ["com.package: md5", ...],
                "apk_hashes_sha256": ["com.package: sha256", ...],
            }
        """
        self._logger.info("Pulling and hashing APKs")

        base_folder = Path(os.getenv("RAW_RESULTS_PATH", ""))
        list_of_all_packages = []
        names_and_hashes = []
        names_and_sha256: list[str] = []

        adb = self._get_adb()

        # Get list of all packages on device
        stdout, stderr = adb.send_adb_command("shell pm list packages")
        for package in stdout.split("\n"):
            if package:
                # Remove "package:" prefix
                list_of_all_packages.append(package[8:])

        # For each package: pull it, get its hash, delete it
        for package in list_of_all_packages:
            pm_out, _stderr = adb.send_adb_command("shell pm path " + package)
            apk_paths = self._parse_pm_path(pm_out)
            if not apk_paths:
                self._logger.error(f"No APK path found for package: {package}")
                names_and_hashes.append(f"{package}: n/a")
                names_and_sha256.append(f"{package}: n/a")
                continue

            # Split APKs: `pm path` lists base.apk plus split_*.apk, one per
            # line. The base APK is reported under the bare package name, each
            # split as "<package>/<split file name>".
            for device_apk in apk_paths:
                apk_name = device_apk.rsplit("/", 1)[-1]
                label = (
                    package
                    if apk_name == "base.apk" or len(apk_paths) == 1
                    else f"{package}/{apk_name}"
                )
                apk_file = base_folder / f"{package}__{apk_name}"

                adb.send_adb_command(pull_command(device_apk, apk_file))

                if apk_file.exists():
                    self._logger.debug(f"Hashing apk {label}")
                    digests = self._hash_apk(apk_file)
                    names_and_hashes.append(f"{label}: {digests['md5']}")
                    names_and_sha256.append(f"{label}: {digests['sha256']}")
                    apk_file.unlink()
                else:
                    self._logger.error(f"Could not pull APK {device_apk} ({label})")
                    names_and_hashes.append(f"{label}: n/a")
                    names_and_sha256.append(f"{label}: n/a")

        return {"apk_hashes": names_and_hashes, "apk_hashes_sha256": names_and_sha256}

    @staticmethod
    def _parse_pm_path(pm_output: str) -> list[str]:
        """Return the device APK paths from ``pm path`` output (handles splits)."""
        return [
            line.strip()[len("package:") :]
            for line in (pm_output or "").splitlines()
            if line.strip().startswith("package:")
        ]

    @staticmethod
    def _hash_apk(apk_file: Path) -> dict[str, str]:
        """MD5 + SHA-256 of a pulled APK (``"n/a"`` if it cannot be read)."""
        from sandroid.core.run_report import hash_file

        try:
            return hash_file(apk_file)
        except OSError:
            return {"md5": "n/a", "sha256": "n/a"}

    # =========================================================================
    # Action Export
    # =========================================================================

    def export_action(
        self,
        snapshot_name: str = "tmp",
        device_name: str = "",
        user_input_callback=None,
    ) -> bool:
        """Export a snapshot and recording as an action archive.

        Creates a .action archive containing the snapshot and the recording
        (``recording.getevent.txt``, or a legacy ``recording.txt``).
        This allows actions to be exported and replayed on other emulators.

        Args:
            snapshot_name: Name of the snapshot to export (default: "tmp").
            device_name: Name of the Android device (for snapshot path).
            user_input_callback: Optional callback to get user input for action name.
                                 If None, uses safe_input from UIService.

        Returns:
            True if export was successful, False otherwise.
        """
        import shutil

        from sandroid.core.run_bundle import recording_path as _recording

        raw_results_path = os.getenv("RAW_RESULTS_PATH", "")
        recording_path = str(_recording(raw_results_path))
        snapshot_path = os.path.join(
            os.path.expanduser("~"),
            ".android",
            "avd",
            f"{device_name}.avd",
            "snapshots",
            snapshot_name,
        )

        self._logger.debug(f'Exporting snapshot "{snapshot_name}"')

        # Check if recording exists
        if not os.path.exists(recording_path):
            self._logger.error("No recording currently loaded")
            return False

        # Check if snapshot exists
        if not os.path.exists(snapshot_path):
            self._logger.error(
                "No snapshot exists, a snapshot has to be part of the export"
            )
            return False

        # Get action name from user
        if user_input_callback:
            action_name = user_input_callback("Name your action for export: ")
        else:
            # Try to get from UIService
            try:
                from sandroid.services import get_ui_service

                action_name = get_ui_service().safe_input(
                    "Name your action for export: "
                )
            except ImportError:
                action_name = input("Name your action for export: ").strip()

        if not action_name:
            self._logger.error("No action name provided")
            return False

        # Check if action already exists
        if os.path.exists(f"{action_name}.action"):
            self._logger.error(
                "An action with this name already exists, choose a different name"
            )
            return False

        try:
            # Copy snapshot directory
            shutil.copytree(snapshot_path, action_name)

            # Copy recording file
            shutil.copy(recording_path, action_name)

            # Create archive
            shutil.make_archive(action_name, "zip", action_name)

            # Rename to .action
            os.rename(f"{action_name}.zip", f"{action_name}.action")

            # Clean up temp directory
            shutil.rmtree(action_name)

            self._logger.info("Action successfully exported.")
            return True

        except Exception as e:
            self._logger.error(f"Failed to export action: {e}")
            # Clean up on failure
            if os.path.exists(action_name):
                shutil.rmtree(action_name, ignore_errors=True)
            if os.path.exists(f"{action_name}.zip"):
                os.remove(f"{action_name}.zip")
            return False


__all__ = [
    "ExtractionResult",
    "FileExtractionService",
    "is_sqlite_file",
]
