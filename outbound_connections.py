"""
ClearNet - outbound_connections.py

Local outbound connection awareness.

This module observes connection metadata exposed by the operating system. It does
not capture packets, inspect payloads, or contact remote services. It is meant to
help Pulse answer a simple local question:

    Which processes had outbound connections around this pulse sample?

The module is intentionally defensive and read-only.
"""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore


# ============================================================
# Data Models
# ============================================================

@dataclass
class OutboundConnection:
    """One outbound or established connection observed locally."""

    protocol: str = "TCP"
    status: str = ""

    pid: Optional[int] = None
    process_name: str = ""
    executable: str = ""
    executable_sha256: str = ""
    executable_hash_error: str = ""
    virustotal_url: str = ""
    username: str = ""

    local_address: str = ""
    local_port: Optional[int] = None
    remote_address: str = ""
    remote_port: Optional[int] = None

    remote_class: str = "unknown"
    remote_note: str = ""
    robtex_url: str = ""

    def key(self) -> Tuple[str, str, str, str, str, str]:
        """Return a stable-ish dedupe key."""

        return (
            str(self.pid or ""),
            self.process_name.lower(),
            self.local_address,
            str(self.local_port or ""),
            self.remote_address,
            str(self.remote_port or ""),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class OutboundProcessSummary:
    """Connection count grouped by process."""

    process_name: str = ""
    pid: Optional[int] = None
    executable: str = ""
    executable_sha256: str = ""
    executable_hash_error: str = ""
    virustotal_url: str = ""
    connection_count: int = 0
    public_connection_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class OutboundSummary:
    """Summary of outbound connections around a pulse check."""

    available: bool = True
    error: str = ""
    total_connections: int = 0
    public_connections: int = 0
    private_or_local_connections: int = 0
    unknown_connections: int = 0
    top_processes: List[OutboundProcessSummary] = field(default_factory=list)
    connections: List[OutboundConnection] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "available": self.available,
            "error": self.error,
            "total_connections": self.total_connections,
            "public_connections": self.public_connections,
            "private_or_local_connections": self.private_or_local_connections,
            "unknown_connections": self.unknown_connections,
            "top_processes": [item.to_dict() for item in self.top_processes],
            "connections": [item.to_dict() for item in self.connections],
        }


# ============================================================
# Helpers
# ============================================================

def classify_remote_ip(value: str) -> Tuple[str, str, str]:
    """
    Classify an IP address for local reporting.

    Returns: (class, note, robtex_url)
    """

    text = (value or "").strip().strip("[]")

    if not text:
        return "unknown", "No remote address reported.", ""

    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return "unknown", "Remote address is not a plain IP address.", ""

    if ip.is_loopback:
        return "localhost", "Loopback/localhost address.", ""

    if ip.is_private:
        return "private/internal", "Private/internal address, no public lookup URL.", ""

    if ip.is_link_local:
        return "link-local", "Link-local address, no public lookup URL.", ""

    if ip.is_multicast:
        return "multicast", "Multicast address, no public lookup URL.", ""

    if ip.is_unspecified or ip.is_reserved:
        return "reserved", "Reserved or unspecified address, no public lookup URL.", ""

    return "public", "Public remote address.", f"https://robtex.com/en/ip-lookup/{text}"




def sha256_file(path_text: str, max_bytes: int = 512 * 1024 * 1024) -> Tuple[str, str]:
    """
    Return (sha256, error) for an executable path.

    This is local-only. It reads the executable from disk and never contacts
    reputation services. max_bytes is a safety guard so Pulse does not spend
    too long hashing unexpectedly huge files.
    """

    text = (path_text or "").strip()
    if not text:
        return "", "no executable path"

    path = Path(text)

    try:
        if not path.exists():
            return "", "file not found"
        if not path.is_file():
            return "", "path is not a regular file"
        size = path.stat().st_size
        if size > max_bytes:
            return "", f"file larger than local hash limit ({max_bytes} bytes)"

        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)

        return digest.hexdigest(), ""

    except PermissionError:
        return "", "permission denied"
    except OSError as exc:
        return "", f"read error: {exc}"
    except Exception as exc:
        return "", f"hash error: {exc}"


def virustotal_file_url(sha256_value: str) -> str:
    """Return a VirusTotal file URL for a SHA256 value without contacting it."""

    text = (sha256_value or "").strip().lower()
    if len(text) == 64 and all(char in "0123456789abcdef" for char in text):
        return f"https://www.virustotal.com/gui/file/{text}"
    return ""


def _addr_to_parts(addr: Any) -> Tuple[str, Optional[int]]:
    """Return address text and port from psutil addr-like objects."""

    if not addr:
        return "", None

    try:
        ip = str(addr.ip)
        port = int(addr.port)
        return ip, port
    except Exception:
        pass

    if isinstance(addr, tuple):
        if len(addr) >= 2:
            try:
                return str(addr[0]), int(addr[1])
            except Exception:
                return str(addr[0]), None
        if len(addr) == 1:
            return str(addr[0]), None

    return str(addr), None


def _process_info(pid: Optional[int]) -> Tuple[str, str, str]:
    """Best-effort process name, executable, username."""

    if psutil is None or pid is None:
        return "", "", ""

    try:
        proc = psutil.Process(pid)
    except Exception:
        return "", "", ""

    name = ""
    executable = ""
    username = ""

    try:
        name = proc.name() or ""
    except Exception:
        pass

    try:
        executable = proc.exe() or ""
    except Exception:
        pass

    try:
        username = proc.username() or ""
    except Exception:
        pass

    return name, executable, username


def _looks_outbound(conn: Any) -> bool:
    """
    Decide whether a psutil connection is useful for outbound awareness.

    We include connections with a remote address. LISTEN entries usually do not
    have raddr and belong in Exposure, not Pulse outbound awareness.
    """

    try:
        if not conn.raddr:
            return False
    except Exception:
        return False

    status = str(getattr(conn, "status", "") or "").upper()

    # Keep ESTABLISHED and active-ish states. TIME_WAIT belongs to the system
    # and can create lots of stale noise, so skip it for the first version.
    if status in {"TIME_WAIT", "CLOSE_WAIT", "CLOSED"}:
        return False

    return True


# ============================================================
# Collection / Summary
# ============================================================

def collect_outbound_connections(limit: int = 200) -> OutboundSummary:
    """
    Collect current outbound connection metadata.

    This is local-only. It does not contact remote endpoints.
    """

    if psutil is None:
        return OutboundSummary(
            available=False,
            error="psutil is not installed, so outbound connection awareness is unavailable.",
        )

    try:
        raw_connections = psutil.net_connections(kind="inet")
    except Exception as exc:
        return OutboundSummary(
            available=False,
            error=(
                "Outbound connection table could not be read. This can happen on some systems "
                f"without sufficient permissions. Error: {exc}"
            ),
        )

    items: List[OutboundConnection] = []
    hash_cache: Dict[str, Tuple[str, str]] = {}

    for conn in raw_connections:
        if not _looks_outbound(conn):
            continue

        local_address, local_port = _addr_to_parts(getattr(conn, "laddr", None))
        remote_address, remote_port = _addr_to_parts(getattr(conn, "raddr", None))
        remote_class, remote_note, robtex_url = classify_remote_ip(remote_address)

        pid = getattr(conn, "pid", None)
        process_name, executable, username = _process_info(pid)
        executable_sha256 = ""
        executable_hash_error = ""
        virustotal_url = ""
        if executable:
            cached = hash_cache.get(executable)
            if cached is None:
                cached = sha256_file(executable)
                hash_cache[executable] = cached
            executable_sha256, executable_hash_error = cached
            virustotal_url = virustotal_file_url(executable_sha256)

        item = OutboundConnection(
            protocol="TCP" if getattr(conn, "type", None) else "",
            status=str(getattr(conn, "status", "") or ""),
            pid=pid,
            process_name=process_name or "unknown",
            executable=executable,
            executable_sha256=executable_sha256,
            executable_hash_error=executable_hash_error,
            virustotal_url=virustotal_url,
            username=username,
            local_address=local_address,
            local_port=local_port,
            remote_address=remote_address,
            remote_port=remote_port,
            remote_class=remote_class,
            remote_note=remote_note,
            robtex_url=robtex_url,
        )
        items.append(item)

    # Public connections are often the most useful first, then established,
    # then process name and endpoint for stable display.
    items.sort(
        key=lambda item: (
            0 if item.remote_class == "public" else 1,
            item.process_name.lower(),
            item.remote_address,
            item.remote_port or 0,
        )
    )

    if limit > 0:
        items = items[:limit]

    return summarize_outbound_connections(items)


def summarize_outbound_connections(items: List[OutboundConnection]) -> OutboundSummary:
    """Build an OutboundSummary from connection rows."""

    summary = OutboundSummary(available=True, connections=items)
    summary.total_connections = len(items)
    summary.public_connections = sum(1 for item in items if item.remote_class == "public")
    summary.private_or_local_connections = sum(
        1 for item in items
        if item.remote_class in {"private/internal", "localhost", "link-local", "multicast", "reserved"}
    )
    summary.unknown_connections = sum(1 for item in items if item.remote_class == "unknown")

    process_map: Dict[Tuple[str, Optional[int], str], OutboundProcessSummary] = {}

    for item in items:
        key = (item.process_name or "unknown", item.pid, item.executable or "")
        entry = process_map.get(key)
        if entry is None:
            entry = OutboundProcessSummary(
                process_name=item.process_name or "unknown",
                pid=item.pid,
                executable=item.executable,
                executable_sha256=item.executable_sha256,
                executable_hash_error=item.executable_hash_error,
                virustotal_url=item.virustotal_url,
            )
            process_map[key] = entry

        entry.connection_count += 1
        if item.remote_class == "public":
            entry.public_connection_count += 1

    summary.top_processes = sorted(
        process_map.values(),
        key=lambda item: (-item.connection_count, item.process_name.lower()),
    )[:10]

    return summary


def merge_outbound_summaries(
    before: Optional[OutboundSummary],
    after: Optional[OutboundSummary],
    limit: int = 200,
) -> Optional[OutboundSummary]:
    """Merge before/after connection snapshots for a pulse sample."""

    if before is None and after is None:
        return None

    if before is not None and not before.available:
        return before

    if after is not None and not after.available:
        return after

    merged: Dict[Tuple[str, str, str, str, str, str], OutboundConnection] = {}

    for summary in [before, after]:
        if summary is None:
            continue
        for item in summary.connections:
            merged[item.key()] = item

    items = list(merged.values())
    items.sort(
        key=lambda item: (
            0 if item.remote_class == "public" else 1,
            item.process_name.lower(),
            item.remote_address,
            item.remote_port or 0,
        )
    )

    if limit > 0:
        items = items[:limit]

    return summarize_outbound_connections(items)


# ============================================================
# Text Formatting
# ============================================================

def endpoint_text(address: str, port: Optional[int]) -> str:
    if not address:
        return "unknown"
    if port is None:
        return address
    return f"{address}:{port}"


def _connection_density_note(summary: OutboundSummary) -> str:
    """Return a short plain-language note for outbound connection volume."""

    if summary.total_connections == 0:
        return "No active outbound connections were observed."

    if summary.public_connections == 0:
        return "Observed connections were local/private only."

    if summary.public_connections >= 20:
        return (
            "Many public HTTPS connections can be normal while a browser, cloud sync, "
            "developer tooling, or updates are active. Review mainly if this happened during an idle check."
        )

    return "Public outbound connections were observed. Review the top processes if this was unexpected."


def outbound_summary_to_text(summary: Optional[OutboundSummary], detail_limit: Optional[int] = 12) -> str:
    """
    Format outbound awareness for Pulse output.

    detail_limit controls the connection detail section:
    - None = show every observed connection
    - 0 = summary and process identity only
    - positive integer = show that many connection rows
    """

    lines: List[str] = []

    lines.append("Outbound Connection Awareness")
    lines.append("=" * 60)

    if summary is None:
        lines.append("Status: not requested")
        lines.append("Meaning: Outbound awareness was not requested for this pulse sample.")
        return "\n".join(lines)

    if not summary.available:
        lines.append("Status: unavailable")
        lines.append(f"Reason: {summary.error or 'Unknown error.'}")
        return "\n".join(lines)

    lines.append("Status: available")
    lines.append("Scope: connection metadata only. Packet contents are not inspected.")
    lines.append("File identity: executable SHA256 hashes are calculated locally when readable.")
    lines.append(f"Total active outbound connections observed: {summary.total_connections}")
    lines.append(f"Public remote connections: {summary.public_connections}")
    lines.append(f"Private/local/internal connections: {summary.private_or_local_connections}")
    lines.append(f"Unknown remote connections: {summary.unknown_connections}")
    lines.append(f"Interpretation: {_connection_density_note(summary)}")

    if summary.top_processes:
        lines.append("")
        lines.append("Process Identity Summary")
        lines.append("-" * 60)
        lines.append(
            "One entry per active process. File hashes are shown here once, rather than repeated under every connection."
        )
        for index, item in enumerate(summary.top_processes[:12], start=1):
            pid_text = f" PID {item.pid}" if item.pid is not None else ""
            lines.append(
                f"{index}. {item.process_name or 'unknown'}{pid_text}"
            )
            lines.append(
                f"   Connections: {item.connection_count} total, {item.public_connection_count} public"
            )
            if item.executable:
                lines.append(f"   Executable: {item.executable}")
            if item.executable_sha256:
                lines.append(f"   SHA256: {item.executable_sha256}")
                if item.virustotal_url:
                    lines.append(f"   VirusTotal file URL: {item.virustotal_url}")
            elif item.executable_hash_error and item.executable:
                lines.append(f"   SHA256: unavailable ({item.executable_hash_error})")

    if summary.connections:
        lines.append("")
        lines.append("Connection Details")
        lines.append("-" * 60)

        if detail_limit == 0:
            lines.append(
                "Connection details are hidden for this view. Use the Pulse connection detail control to show a smart list or the full list."
            )
        else:
            if detail_limit is None:
                visible_connections = summary.connections
                lines.append(
                    "Showing all observed connections. Use this when you want complete evidence for the pulse sample."
                )
            else:
                visible_connections = summary.connections[:max(0, int(detail_limit))]
                lines.append(
                    f"Showing {len(visible_connections)} of {len(summary.connections)} connection(s). Use Full list for complete evidence."
                )

            for index, item in enumerate(visible_connections, start=1):
                pid_text = f" (PID {item.pid})" if item.pid is not None else ""
                remote = endpoint_text(item.remote_address, item.remote_port)
                local = endpoint_text(item.local_address, item.local_port)
                lines.append(f"{index}. {item.process_name or 'unknown'}{pid_text}")
                lines.append(
                    f"   Remote: {remote} | {item.remote_class} | {item.status or 'unknown'}"
                )
                lines.append(f"   Local: {local}")
                if item.remote_note:
                    lines.append(f"   Note: {item.remote_note}")
                if item.robtex_url:
                    lines.append(f"   Robtex IP URL: {item.robtex_url}")
                if item.executable or item.executable_sha256:
                    lines.append("   File identity: see Process Identity Summary")

                    # Full-list mode is meant for evidence/review, so include
                    # the executable hash directly under each connection as
                    # well. Smart-list mode keeps the connection rows compact
                    # and stores hashes once in Process Identity Summary.
                    if detail_limit is None:
                        if item.executable:
                            lines.append(f"   Executable: {item.executable}")
                        if item.executable_sha256:
                            lines.append(f"   SHA256: {item.executable_sha256}")
                            if item.virustotal_url:
                                lines.append(f"   VirusTotal file URL: {item.virustotal_url}")
                        elif item.executable_hash_error and item.executable:
                            lines.append(f"   SHA256: unavailable ({item.executable_hash_error})")

                lines.append("")

            if detail_limit is not None and detail_limit > 0 and len(summary.connections) > detail_limit:
                lines.append(
                    f"Additional connections omitted from this view: {len(summary.connections) - detail_limit}"
                )
                lines.append(
                    "Use Full list when you need every observed connection for review or reporting."
                )

    return "\n".join(lines).strip()
