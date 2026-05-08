"""
ClearNet - process_identity.py

This module builds stronger identity records for local processes.

Why this matters:

A process name alone is weak.

Malware or unwanted software can use a familiar-looking name such as:

    svchost.exe
    chrome.exe
    update.exe
    system.exe

A stronger process identity can include:

- process ID
- process name
- executable path
- command line
- username
- parent process ID
- parent process name
- create time
- executable SHA256 hash
- suspicious path hints
- masquerading hints

This module is passive and defensive.

It does not kill processes.
It does not modify firewall rules.
It does not scan remote machines.
It only reads local process metadata.

Requires:

    pip install psutil
"""

from __future__ import annotations

import hashlib
import os
import platform
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore


# ============================================================
# Constants
# ============================================================

WINDOWS_SYSTEM_PROCESS_NAMES = {
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsm.exe",
    "svchost.exe",
    "spoolsv.exe",
    "dwm.exe",
    "explorer.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "sihost.exe",
    "fontdrvhost.exe",
    "searchindexer.exe",
    "securityhealthservice.exe",
    "audiodg.exe",
    "conhost.exe",
}

COMMON_BROWSER_PROCESS_NAMES = {
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
}

COMMON_DEV_PROCESS_NAMES = {
    "python.exe",
    "pythonw.exe",
    "node.exe",
    "npm.exe",
    "code.exe",
    "git.exe",
    "docker.exe",
    "docker desktop.exe",
}

WINDOWS_TRUSTED_BASE_PATHS = [
    r"c:\windows\system32",
    r"c:\windows\syswow64",
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
]

WINDOWS_SUSPICIOUS_USER_PATH_HINTS = [
    r"\appdata\local\temp",
    r"\appdata\roaming",
    r"\downloads",
    r"\desktop",
    r"\documents",
    r"\public",
]

MAX_HASH_BYTES = 200 * 1024 * 1024  # 200 MB safety cap


# ============================================================
# Data Models
# ============================================================

@dataclass
class ProcessIdentity:
    """
    Stronger local process identity record.
    """

    process_id: Optional[int] = None
    process_name: str = ""
    executable_path: str = ""
    command_line: str = ""
    username: str = ""

    parent_process_id: Optional[int] = None
    parent_process_name: str = ""

    create_time: str = ""
    executable_sha256: str = ""

    platform_name: str = ""
    is_running: bool = True

    identity_strength: str = "weak"
    suspicious_hints: List[str] = field(default_factory=list)

    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ProcessIdentitySummary:
    """
    Summary of a process identity collection.
    """

    total_processes: int = 0
    strong_identities: int = 0
    partial_identities: int = 0
    weak_identities: int = 0
    suspicious_count: int = 0
    suspicious: List[ProcessIdentity] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_processes": self.total_processes,
            "strong_identities": self.strong_identities,
            "partial_identities": self.partial_identities,
            "weak_identities": self.weak_identities,
            "suspicious_count": self.suspicious_count,
            "suspicious": [item.to_dict() for item in self.suspicious],
        }


# ============================================================
# Basic Helpers
# ============================================================

def psutil_available() -> bool:
    """
    Return True if psutil is installed.
    """

    return psutil is not None


def utc_from_timestamp(timestamp: Optional[float]) -> str:
    """
    Convert a Unix timestamp to ISO UTC text.
    """

    if timestamp is None:
        return ""

    try:
        return datetime.fromtimestamp(float(timestamp), tz=timezone.utc).isoformat()
    except Exception:
        return ""


def normalize_path(path: str) -> str:
    """
    Normalize a path for comparison.
    """

    return (path or "").strip().replace("/", "\\").lower()


def normalize_process_name(name: str) -> str:
    """
    Normalize process name.
    """

    return (name or "").strip().lower()


def safe_join_command_line(command_line: Any) -> str:
    """
    Convert psutil command line list into readable text.
    """

    if not command_line:
        return ""

    if isinstance(command_line, str):
        return command_line

    if isinstance(command_line, list):
        return " ".join(str(item) for item in command_line)

    return str(command_line)


def is_windows() -> bool:
    """
    Return True if running on Windows.
    """

    return platform.system().lower() == "windows"


def path_starts_with(path: str, prefixes: List[str]) -> bool:
    """
    Return True if path starts with one of the prefixes.
    """

    clean = normalize_path(path)

    for prefix in prefixes:
        if clean.startswith(normalize_path(prefix)):
            return True

    return False


def path_contains_any(path: str, fragments: List[str]) -> bool:
    """
    Return True if path contains one of the fragments.
    """

    clean = normalize_path(path)

    for fragment in fragments:
        if normalize_path(fragment) in clean:
            return True

    return False


# ============================================================
# Hashing
# ============================================================

def file_sha256(path: str, max_bytes: int = MAX_HASH_BYTES) -> str:
    """
    Return SHA256 hash of a file.

    Uses a size cap so ClearNet does not accidentally spend too long hashing
    huge files.

    Returns empty string if the file cannot be read.
    """

    if not path:
        return ""

    try:
        file_path = Path(path)

        if not file_path.exists() or not file_path.is_file():
            return ""

        size = file_path.stat().st_size

        if size > max_bytes:
            return ""

        digest = hashlib.sha256()

        with file_path.open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)

        return digest.hexdigest()

    except Exception:
        return ""


# ============================================================
# Suspicion / Masquerading Heuristics
# ============================================================

def get_process_suspicious_hints(
    process_name: str,
    executable_path: str,
    command_line: str = "",
) -> List[str]:
    """
    Generate defensive hints about unusual process identity.

    These are not proof of compromise.
    They are prompts for review.
    """

    hints: List[str] = []

    name = normalize_process_name(process_name)
    path = normalize_path(executable_path)
    cmd = (command_line or "").lower()

    if not name:
        hints.append("Process name could not be read.")

    if not executable_path:
        hints.append("Executable path could not be read.")

    if is_windows():
        if name in WINDOWS_SYSTEM_PROCESS_NAMES:
            if executable_path and not path_starts_with(executable_path, WINDOWS_TRUSTED_BASE_PATHS):
                hints.append(
                    "Process has a trusted Windows-like name but is not running from a standard Windows or Program Files path."
                )

        if name in {"svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "csrss.exe"}:
            if executable_path and not path_starts_with(executable_path, [r"c:\windows\system32"]):
                hints.append(
                    "Critical Windows process name appears outside C:\\Windows\\System32."
                )

        if path_contains_any(executable_path, WINDOWS_SUSPICIOUS_USER_PATH_HINTS):
            if name in WINDOWS_SYSTEM_PROCESS_NAMES:
                hints.append(
                    "Windows-like process is running from a user-writable or temporary location."
                )
            else:
                hints.append(
                    "Process is running from a user-writable or temporary location."
                )

        if name in {"chrome.exe", "firefox.exe", "msedge.exe"}:
            if executable_path and not path_starts_with(executable_path, WINDOWS_TRUSTED_BASE_PATHS):
                hints.append(
                    "Browser-like process is running outside common install locations."
                )

    if " -enc " in cmd or " -encodedcommand " in cmd:
        hints.append("Command line appears to use encoded PowerShell content.")

    if "powershell" in cmd and ("downloadstring" in cmd or "invoke-webrequest" in cmd or "iex" in cmd):
        hints.append("Command line contains PowerShell download or execution patterns.")

    if "cmd.exe /c" in cmd and path_contains_any(executable_path, WINDOWS_SUSPICIOUS_USER_PATH_HINTS):
        hints.append("Command shell activity from a user-writable location.")

    return hints


def calculate_identity_strength(identity: ProcessIdentity) -> str:
    """
    Rate identity completeness.

    strong:
        name + pid + path + hash

    partial:
        name + pid + at least path or command line

    weak:
        limited metadata only
    """

    if (
        identity.process_name
        and identity.process_id is not None
        and identity.executable_path
        and identity.executable_sha256
    ):
        return "strong"

    if (
        identity.process_name
        and identity.process_id is not None
        and (identity.executable_path or identity.command_line)
    ):
        return "partial"

    return "weak"


# ============================================================
# Process Identity Collection
# ============================================================

def get_process_identity(
    process_id: int,
    include_hash: bool = True,
) -> ProcessIdentity:
    """
    Build a ProcessIdentity for a process ID.
    """

    identity = ProcessIdentity(
        process_id=process_id,
        platform_name=platform.system(),
    )

    if psutil is None:
        identity.is_running = False
        identity.suspicious_hints.append("psutil is not installed.")
        identity.identity_strength = "weak"
        return identity

    try:
        process = psutil.Process(process_id)

        identity.process_name = safe_get_process_name(process)
        identity.executable_path = safe_get_process_exe(process)
        identity.command_line = safe_get_process_command_line(process)
        identity.username = safe_get_process_username(process)
        identity.create_time = utc_from_timestamp(safe_get_process_create_time(process))

        parent = safe_get_parent_process(process)

        if parent is not None:
            identity.parent_process_id = parent.pid
            identity.parent_process_name = safe_get_process_name(parent)

        if include_hash and identity.executable_path:
            identity.executable_sha256 = file_sha256(identity.executable_path)

        identity.suspicious_hints = get_process_suspicious_hints(
            process_name=identity.process_name,
            executable_path=identity.executable_path,
            command_line=identity.command_line,
        )

        identity.identity_strength = calculate_identity_strength(identity)

        identity.raw = {
            "status": safe_get_process_status(process),
            "cwd": safe_get_process_cwd(process),
        }

        return identity

    except Exception as exc:
        identity.is_running = False
        identity.suspicious_hints.append(f"Could not inspect process: {exc}")
        identity.identity_strength = calculate_identity_strength(identity)
        return identity


def collect_process_identities(
    include_hash: bool = False,
    max_processes: Optional[int] = None,
) -> List[ProcessIdentity]:
    """
    Collect process identities for all visible processes.

    include_hash is False by default because hashing every running process can
    take longer. For port-owning processes, use get_process_identity() directly
    with include_hash=True if needed.
    """

    identities: List[ProcessIdentity] = []

    if psutil is None:
        return identities

    count = 0

    for process in psutil.process_iter(attrs=[]):
        if max_processes is not None and count >= max_processes:
            break

        try:
            identities.append(
                get_process_identity(
                    process_id=process.pid,
                    include_hash=include_hash,
                )
            )
            count += 1
        except Exception:
            continue

    identities.sort(key=lambda item: (item.process_name.lower(), item.process_id or 0))
    return identities


def summarize_process_identities(
    identities: List[ProcessIdentity],
) -> ProcessIdentitySummary:
    """
    Summarize process identities.
    """

    summary = ProcessIdentitySummary(total_processes=len(identities))

    for identity in identities:
        if identity.identity_strength == "strong":
            summary.strong_identities += 1

        elif identity.identity_strength == "partial":
            summary.partial_identities += 1

        else:
            summary.weak_identities += 1

        if identity.suspicious_hints:
            summary.suspicious.append(identity)

    summary.suspicious_count = len(summary.suspicious)
    return summary


# ============================================================
# psutil Safe Access Helpers
# ============================================================

def safe_get_process_name(process: Any) -> str:
    try:
        return process.name() or ""
    except Exception:
        return ""


def safe_get_process_exe(process: Any) -> str:
    try:
        return process.exe() or ""
    except Exception:
        return ""


def safe_get_process_command_line(process: Any) -> str:
    try:
        return safe_join_command_line(process.cmdline())
    except Exception:
        return ""


def safe_get_process_username(process: Any) -> str:
    try:
        return process.username() or ""
    except Exception:
        return ""


def safe_get_process_create_time(process: Any) -> Optional[float]:
    try:
        return process.create_time()
    except Exception:
        return None


def safe_get_parent_process(process: Any) -> Optional[Any]:
    try:
        return process.parent()
    except Exception:
        return None


def safe_get_process_status(process: Any) -> str:
    try:
        return process.status() or ""
    except Exception:
        return ""


def safe_get_process_cwd(process: Any) -> str:
    try:
        return process.cwd() or ""
    except Exception:
        return ""


# ============================================================
# Port Owner Helpers
# ============================================================

def get_identities_for_pids(
    process_ids: List[int],
    include_hash: bool = True,
) -> Dict[int, ProcessIdentity]:
    """
    Build identities for a list of process IDs.
    """

    result: Dict[int, ProcessIdentity] = {}

    for process_id in sorted(set(pid for pid in process_ids if pid is not None)):
        try:
            result[int(process_id)] = get_process_identity(
                process_id=int(process_id),
                include_hash=include_hash,
            )
        except Exception:
            continue

    return result


def process_identity_brief(identity: ProcessIdentity) -> str:
    """
    Return a short one-line identity description.
    """

    parts: List[str] = []

    if identity.process_name:
        parts.append(identity.process_name)

    if identity.process_id is not None:
        parts.append(f"PID {identity.process_id}")

    if identity.executable_path:
        parts.append(identity.executable_path)

    if identity.identity_strength:
        parts.append(f"identity={identity.identity_strength}")

    if identity.suspicious_hints:
        parts.append(f"hints={len(identity.suspicious_hints)}")

    return " | ".join(parts) if parts else "Unknown process identity"


def process_identity_to_text(identity: ProcessIdentity) -> str:
    """
    Format one process identity as readable text.
    """

    lines: List[str] = []

    title = identity.process_name or "Unknown process"

    if identity.process_id is not None:
        title += f" (PID {identity.process_id})"

    lines.append(title)
    lines.append("-" * 60)
    lines.append(f"Identity strength: {identity.identity_strength}")
    lines.append(f"Running: {identity.is_running}")
    lines.append(f"Executable path: {identity.executable_path or 'Unknown'}")
    lines.append(f"SHA256: {identity.executable_sha256 or 'Not calculated / unavailable'}")
    lines.append(f"Command line: {identity.command_line or 'Unavailable'}")
    lines.append(f"Username: {identity.username or 'Unavailable'}")
    lines.append(f"Created: {identity.create_time or 'Unavailable'}")

    if identity.parent_process_id is not None or identity.parent_process_name:
        lines.append(
            f"Parent: {identity.parent_process_name or 'Unknown'} "
            f"(PID {identity.parent_process_id if identity.parent_process_id is not None else 'unknown'})"
        )

    if identity.suspicious_hints:
        lines.append("")
        lines.append("Review hints:")
        for hint in identity.suspicious_hints:
            lines.append(f"- {hint}")

    return "\n".join(lines)


def process_identity_summary_to_text(summary: ProcessIdentitySummary) -> str:
    """
    Format a ProcessIdentitySummary.
    """

    lines: List[str] = []

    lines.append("Process Identity Summary")
    lines.append("=" * 60)
    lines.append(f"Total processes: {summary.total_processes}")
    lines.append(f"Strong identities: {summary.strong_identities}")
    lines.append(f"Partial identities: {summary.partial_identities}")
    lines.append(f"Weak identities: {summary.weak_identities}")
    lines.append(f"Processes with review hints: {summary.suspicious_count}")

    if summary.suspicious:
        lines.append("")
        lines.append("Processes with review hints")
        lines.append("-" * 60)

        for identity in summary.suspicious[:20]:
            lines.append(process_identity_brief(identity))
            for hint in identity.suspicious_hints:
                lines.append(f"  - {hint}")

    return "\n".join(lines)


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    print("Running ClearNet process identity check.")
    print()

    if not psutil_available():
        print("psutil is not installed. Install it with:")
        print()
        print("pip install psutil")
        raise SystemExit(1)

    identities = collect_process_identities(include_hash=False)
    summary = summarize_process_identities(identities)

    print(process_identity_summary_to_text(summary))