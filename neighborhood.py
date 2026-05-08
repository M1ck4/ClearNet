"""
ClearNet - neighborhood.py

This module observes the local network neighborhood.

Why this matters:

exposure.py answers:

    "What is this laptop exposing?"

neighborhood.py answers:

    "Who else appears to be nearby?"

This module starts with passive local observation:

- reads ARP cache
- identifies IP/MAC pairs
- identifies likely gateway device
- remembers previously seen devices
- detects new devices
- detects gateway MAC changes
- detects duplicate or unusual IP/MAC patterns

Design principles:

- Passive by default
- No active scanning by default
- No packets crafted
- No remote probing
- Defensive local awareness only

Future optional upgrades could include:

- vendor lookup from OUI database
- optional ping sweep
- optional mDNS/NetBIOS name discovery
- ARP spoofing watch mode
"""

from __future__ import annotations

import json
import platform
import re
import subprocess
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config import ensure_app_dirs
from models import NetworkSnapshot


# ============================================================
# Paths
# ============================================================

NEIGHBORHOOD_DIR = Path("data") / "neighborhood"
KNOWN_DEVICES_FILE = NEIGHBORHOOD_DIR / "known_devices.json"


# ============================================================
# Severity Labels
# ============================================================

SEVERITY_INFO = "info"
SEVERITY_LOW = "low"
SEVERITY_WARNING = "warning"
SEVERITY_HIGH = "high"


# ============================================================
# Trust Labels
# ============================================================

TRUST_TRUSTED = "trusted"
TRUST_KNOWN = "known"
TRUST_UNKNOWN = "unknown"
TRUST_SUSPICIOUS = "suspicious"
TRUST_IGNORED = "ignored"

VALID_TRUST_LABELS = {
    TRUST_TRUSTED,
    TRUST_KNOWN,
    TRUST_UNKNOWN,
    TRUST_SUSPICIOUS,
    TRUST_IGNORED,
}


# ============================================================
# Data Models
# ============================================================

@dataclass
class NeighborDevice:
    """
    A device observed in the local network neighborhood.
    """

    ip_address: str = ""
    mac_address: str = ""
    hostname: str = ""
    interface: str = ""
    device_type: str = "unknown"

    is_gateway: bool = False
    trust_label: str = TRUST_UNKNOWN

    first_seen: str = ""
    last_seen: str = ""
    seen_count: int = 0

    notes: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class NeighborhoodFinding:
    """
    A finding produced by neighborhood analysis.
    """

    severity: str = SEVERITY_INFO
    title: str = ""
    details: str = ""
    recommendation: str = ""

    ip_address: str = ""
    mac_address: str = ""

    category: str = "neighborhood"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class NeighborhoodResult:
    """
    Full result from neighborhood analysis.
    """

    observed_devices: List[NeighborDevice] = field(default_factory=list)
    known_devices: List[NeighborDevice] = field(default_factory=list)
    findings: List[NeighborhoodFinding] = field(default_factory=list)

    gateway_ip: str = ""
    gateway_mac: str = ""

    observed_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "observed_devices": [device.to_dict() for device in self.observed_devices],
            "known_devices": [device.to_dict() for device in self.known_devices],
            "findings": [finding.to_dict() for finding in self.findings],
            "gateway_ip": self.gateway_ip,
            "gateway_mac": self.gateway_mac,
            "observed_at": self.observed_at,
        }


# ============================================================
# Time / Normalization Helpers
# ============================================================

def utc_now_iso() -> str:
    """
    Current UTC time as ISO text.
    """

    return datetime.now(timezone.utc).isoformat()


def normalize_ip(value: str) -> str:
    """
    Normalize IP address text.
    """

    return (value or "").strip()


def normalize_mac(value: str) -> str:
    """
    Normalize MAC address.

    Converts:
        aa-bb-cc-dd-ee-ff
        AA:BB:CC:DD:EE:FF

    Into:
        aa:bb:cc:dd:ee:ff
    """

    value = (value or "").strip().lower()

    if not value:
        return ""

    value = value.replace("-", ":")
    value = re.sub(r"[^a-f0-9:]", "", value)

    parts = [part for part in value.split(":") if part]

    if len(parts) == 6:
        return ":".join(part.zfill(2) for part in parts)

    raw = value.replace(":", "")

    if len(raw) == 12 and re.fullmatch(r"[a-f0-9]{12}", raw):
        return ":".join(raw[index:index + 2] for index in range(0, 12, 2))

    return value


def is_valid_mac(value: str) -> bool:
    """
    Return True if value looks like a normal MAC address.
    """

    mac = normalize_mac(value)
    return bool(re.fullmatch(r"[a-f0-9]{2}(:[a-f0-9]{2}){5}", mac))


def is_broadcast_or_empty_mac(value: str) -> bool:
    """
    Return True for invalid/broadcast placeholder MACs.
    """

    mac = normalize_mac(value)

    return mac in {
        "",
        "00:00:00:00:00:00",
        "ff:ff:ff:ff:ff:ff",
    }


def is_ipv4(value: str) -> bool:
    """
    Basic IPv4 check.
    """

    parts = normalize_ip(value).split(".")

    if len(parts) != 4:
        return False

    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except Exception:
        return False


def is_local_or_special_ip(value: str) -> bool:
    """
    Return True for addresses that should not be treated as normal neighbor devices.
    """

    ip = normalize_ip(value)

    if not is_ipv4(ip):
        return True

    if ip.startswith("127."):
        return True

    if ip.startswith("169.254."):
        return True

    if ip == "0.0.0.0":
        return True

    if ip == "255.255.255.255":
        return True

    return False


def unique_devices(devices: List[NeighborDevice]) -> List[NeighborDevice]:
    """
    Deduplicate devices by IP and MAC.
    """

    seen = set()
    result: List[NeighborDevice] = []

    for device in devices:
        key = (normalize_ip(device.ip_address), normalize_mac(device.mac_address))

        if key in seen:
            continue

        seen.add(key)
        result.append(device)

    result.sort(key=lambda item: ip_sort_key(item.ip_address))
    return result


def ip_sort_key(ip: str) -> Tuple[int, int, int, int]:
    """
    Sort IPv4 addresses naturally.
    """

    parts = normalize_ip(ip).split(".")

    if len(parts) != 4:
        return (999, 999, 999, 999)

    try:
        return tuple(int(part) for part in parts)  # type: ignore[return-value]
    except Exception:
        return (999, 999, 999, 999)


# ============================================================
# Command Helpers
# ============================================================

def run_local_command(command: List[str], timeout: int = 8) -> str:
    """
    Run a local command and return stdout/stderr.
    """

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            encoding="utf-8",
            errors="replace",
        )

        output = completed.stdout.strip()

        if completed.stderr:
            output = (output + "\n" + completed.stderr.strip()).strip()

        return output

    except Exception:
        return ""


def is_windows() -> bool:
    """
    True on Windows.
    """

    return platform.system().lower() == "windows"


# ============================================================
# ARP Parsing
# ============================================================

def read_arp_cache() -> str:
    """
    Read the local ARP cache.
    """

    return run_local_command(["arp", "-a"], timeout=8)


def parse_arp_cache(output: str) -> List[NeighborDevice]:
    """
    Parse ARP cache output into NeighborDevice objects.

    Supports common Windows output:

        Interface: 172.24.5.239 --- 0x11
          Internet Address      Physical Address      Type
          172.24.0.1            aa-bb-cc-dd-ee-ff     dynamic

    Also supports common Unix-ish output:

        ? (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on wlan0
    """

    devices: List[NeighborDevice] = []

    if not output:
        return devices

    current_interface = ""

    for raw_line in output.splitlines():
        line = raw_line.strip()

        if not line:
            continue

        # Windows interface section:
        # Interface: 172.24.5.239 --- 0x11
        interface_match = re.match(r"^Interface:\s+(.+?)\s+---", line, re.IGNORECASE)

        if interface_match:
            current_interface = interface_match.group(1).strip()
            continue

        # Windows ARP row:
        # 172.24.0.1            aa-bb-cc-dd-ee-ff     dynamic
        win_match = re.match(
            r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([a-fA-F0-9:-]{11,17})\s+(\w+)",
            line,
        )

        if win_match:
            ip = normalize_ip(win_match.group(1))
            mac = normalize_mac(win_match.group(2))
            entry_type = win_match.group(3)

            if should_keep_arp_entry(ip, mac):
                devices.append(
                    NeighborDevice(
                        ip_address=ip,
                        mac_address=mac,
                        interface=current_interface,
                        raw={
                            "source": "arp",
                            "entry_type": entry_type,
                            "raw_line": raw_line,
                        },
                    )
                )

            continue

        # Unix-ish ARP row:
        # ? (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on wlan0
        unix_match = re.search(
            r"\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([a-fA-F0-9:-]{11,17}).*?\s+on\s+(.+)$",
            line,
        )

        if unix_match:
            ip = normalize_ip(unix_match.group(1))
            mac = normalize_mac(unix_match.group(2))
            interface = unix_match.group(3).strip()

            if should_keep_arp_entry(ip, mac):
                devices.append(
                    NeighborDevice(
                        ip_address=ip,
                        mac_address=mac,
                        interface=interface,
                        raw={
                            "source": "arp",
                            "raw_line": raw_line,
                        },
                    )
                )

            continue

    return unique_devices(devices)


def should_keep_arp_entry(ip: str, mac: str) -> bool:
    """
    Decide whether an ARP entry should be kept.
    """

    if is_local_or_special_ip(ip):
        return False

    if not is_valid_mac(mac):
        return False

    if is_broadcast_or_empty_mac(mac):
        return False

    return True


# ============================================================
# Snapshot Helpers
# ============================================================

def get_gateway_ip_from_snapshot(snapshot: Optional[NetworkSnapshot]) -> str:
    """
    Return first default gateway from snapshot.
    """

    if snapshot is None:
        return ""

    gateways = getattr(snapshot, "default_gateways", []) or []

    if not gateways:
        return ""

    return normalize_ip(str(gateways[0]))


def mark_gateway_device(
    devices: List[NeighborDevice],
    gateway_ip: str,
) -> Tuple[List[NeighborDevice], str]:
    """
    Mark gateway device and return gateway MAC.
    """

    gateway_mac = ""

    for device in devices:
        if normalize_ip(device.ip_address) == normalize_ip(gateway_ip):
            device.is_gateway = True
            device.device_type = "gateway"
            gateway_mac = normalize_mac(device.mac_address)

    return devices, gateway_mac


# ============================================================
# Storage
# ============================================================

def ensure_neighborhood_dirs() -> None:
    """
    Create neighborhood data directory.
    """

    ensure_app_dirs()
    NEIGHBORHOOD_DIR.mkdir(parents=True, exist_ok=True)


def load_known_devices() -> List[NeighborDevice]:
    """
    Load known devices from disk.
    """

    ensure_neighborhood_dirs()

    if not KNOWN_DEVICES_FILE.exists():
        return []

    try:
        with KNOWN_DEVICES_FILE.open("r", encoding="utf-8") as file:
            data = json.load(file)

        return [
            device_from_dict(item)
            for item in data.get("devices", [])
        ]

    except Exception:
        return []


def save_known_devices(devices: List[NeighborDevice]) -> Path:
    """
    Save known devices to disk.
    """

    ensure_neighborhood_dirs()

    data = {
        "version": 1,
        "saved_at": utc_now_iso(),
        "devices": [device.to_dict() for device in unique_devices(devices)],
    }

    with KNOWN_DEVICES_FILE.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, sort_keys=True)

    return KNOWN_DEVICES_FILE


def device_from_dict(data: Dict[str, Any]) -> NeighborDevice:
    """
    Convert dictionary to NeighborDevice.
    """

    return NeighborDevice(
        ip_address=str(data.get("ip_address", "")),
        mac_address=normalize_mac(str(data.get("mac_address", ""))),
        hostname=str(data.get("hostname", "")),
        interface=str(data.get("interface", "")),
        device_type=str(data.get("device_type", "unknown")),
        is_gateway=bool(data.get("is_gateway", False)),
        trust_label=str(data.get("trust_label", TRUST_UNKNOWN)),
        first_seen=str(data.get("first_seen", "")),
        last_seen=str(data.get("last_seen", "")),
        seen_count=int(data.get("seen_count", 0) or 0),
        notes=str(data.get("notes", "")),
        raw=dict(data.get("raw", {}) or {}),
    )


# ============================================================
# Matching / Updating
# ============================================================

def device_key(device: NeighborDevice) -> str:
    """
    Stable key for a device.

    MAC is preferred because DHCP can change IP addresses.
    """

    mac = normalize_mac(device.mac_address)

    if mac:
        return f"mac:{mac}"

    return f"ip:{normalize_ip(device.ip_address)}"


def find_known_device(
    observed: NeighborDevice,
    known_devices: List[NeighborDevice],
) -> Optional[NeighborDevice]:
    """
    Find known device by MAC first, then IP.
    """

    observed_mac = normalize_mac(observed.mac_address)
    observed_ip = normalize_ip(observed.ip_address)

    if observed_mac:
        for known in known_devices:
            if normalize_mac(known.mac_address) == observed_mac:
                return known

    if observed_ip:
        for known in known_devices:
            if normalize_ip(known.ip_address) == observed_ip:
                return known

    return None


def update_known_device(
    known: NeighborDevice,
    observed: NeighborDevice,
) -> NeighborDevice:
    """
    Update known device from observed device.
    """

    now = utc_now_iso()

    if not known.first_seen:
        known.first_seen = now

    known.last_seen = now
    known.seen_count += 1

    if observed.ip_address:
        known.ip_address = observed.ip_address

    if observed.mac_address:
        known.mac_address = normalize_mac(observed.mac_address)

    if observed.hostname and not known.hostname:
        known.hostname = observed.hostname

    if observed.interface:
        known.interface = observed.interface

    if observed.is_gateway:
        known.is_gateway = True
        known.device_type = "gateway"

    if observed.device_type != "unknown":
        known.device_type = observed.device_type

    known.raw = observed.raw

    return known


def create_known_device(observed: NeighborDevice) -> NeighborDevice:
    """
    Create a known device from an observed device.
    """

    now = utc_now_iso()

    return NeighborDevice(
        ip_address=observed.ip_address,
        mac_address=normalize_mac(observed.mac_address),
        hostname=observed.hostname,
        interface=observed.interface,
        device_type=observed.device_type,
        is_gateway=observed.is_gateway,
        trust_label=TRUST_UNKNOWN,
        first_seen=now,
        last_seen=now,
        seen_count=1,
        notes=observed.notes,
        raw=observed.raw,
    )


def upsert_observed_devices(
    observed_devices: List[NeighborDevice],
    known_devices: List[NeighborDevice],
) -> Tuple[List[NeighborDevice], List[NeighborDevice]]:
    """
    Update known devices with observed devices.

    Returns:
        updated_known_devices, newly_seen_devices
    """

    updated = list(known_devices)
    newly_seen: List[NeighborDevice] = []

    for observed in observed_devices:
        known = find_known_device(observed, updated)

        if known is None:
            new_device = create_known_device(observed)
            updated.append(new_device)
            newly_seen.append(new_device)

        else:
            update_known_device(known, observed)

    return unique_devices(updated), newly_seen


def set_device_trust_label(
    mac_address: str,
    trust_label: str,
) -> bool:
    """
    Set trust label for a known device by MAC.
    """

    if trust_label not in VALID_TRUST_LABELS:
        return False

    target_mac = normalize_mac(mac_address)
    devices = load_known_devices()

    changed = False

    for device in devices:
        if normalize_mac(device.mac_address) == target_mac:
            device.trust_label = trust_label
            changed = True
            break

    if changed:
        save_known_devices(devices)

    return changed


def forget_device(mac_address: str) -> bool:
    """
    Remove a known device by MAC.
    """

    target_mac = normalize_mac(mac_address)
    devices = load_known_devices()

    new_devices = [
        device for device in devices
        if normalize_mac(device.mac_address) != target_mac
    ]

    if len(new_devices) == len(devices):
        return False

    save_known_devices(new_devices)
    return True


# ============================================================
# Finding Logic
# ============================================================

def analyze_neighborhood(
    snapshot: Optional[NetworkSnapshot] = None,
    auto_save_seen: bool = True,
) -> NeighborhoodResult:
    """
    Analyze local network neighborhood from ARP cache.
    """

    observed_at = utc_now_iso()

    gateway_ip = get_gateway_ip_from_snapshot(snapshot)

    arp_output = read_arp_cache()
    observed_devices = parse_arp_cache(arp_output)
    observed_devices, gateway_mac = mark_gateway_device(observed_devices, gateway_ip)

    known_devices = load_known_devices()

    findings: List[NeighborhoodFinding] = []

    findings.extend(find_new_device_findings(observed_devices, known_devices))
    findings.extend(find_gateway_change_findings(observed_devices, known_devices, gateway_ip, gateway_mac))
    findings.extend(find_duplicate_pattern_findings(observed_devices))

    if not observed_devices:
        findings.append(
            NeighborhoodFinding(
                severity=SEVERITY_INFO,
                title="No neighborhood devices observed",
                details=(
                    "ClearNet did not find usable entries in the ARP cache. "
                    "This can happen if the network is quiet or the ARP cache has not been populated yet."
                ),
                recommendation=(
                    "Use the network normally for a minute, then run the neighborhood check again. "
                    "For passive mode, ClearNet can only see devices that your machine has recently learned about."
                ),
                category="neighborhood",
            )
        )

    if auto_save_seen:
        known_devices, newly_seen = upsert_observed_devices(observed_devices, known_devices)
        save_known_devices(known_devices)

    return NeighborhoodResult(
        observed_devices=observed_devices,
        known_devices=known_devices,
        findings=sort_findings(findings),
        gateway_ip=gateway_ip,
        gateway_mac=gateway_mac,
        observed_at=observed_at,
    )


def find_new_device_findings(
    observed_devices: List[NeighborDevice],
    known_devices: List[NeighborDevice],
) -> List[NeighborhoodFinding]:
    """
    Produce findings for devices not previously known.
    """

    findings: List[NeighborhoodFinding] = []

    for observed in observed_devices:
        known = find_known_device(observed, known_devices)

        if known is not None:
            continue

        if observed.is_gateway:
            severity = SEVERITY_LOW
            title = "New gateway device observed"
            recommendation = (
                "If this is your expected router or hotspot, mark it as known or trusted. "
                "If this appears on an untrusted network, review carefully."
            )
        else:
            severity = SEVERITY_INFO
            title = "New local network device observed"
            recommendation = (
                "This may be normal on shared networks. If this is your own trusted network, "
                "review unknown devices and mark expected ones as known."
            )

        findings.append(
            NeighborhoodFinding(
                severity=severity,
                title=title,
                details=(
                    f"Device observed at {observed.ip_address} with MAC {observed.mac_address}. "
                    f"Interface: {observed.interface or 'unknown'}."
                ),
                recommendation=recommendation,
                ip_address=observed.ip_address,
                mac_address=observed.mac_address,
                category="device",
            )
        )

    return findings


def find_gateway_change_findings(
    observed_devices: List[NeighborDevice],
    known_devices: List[NeighborDevice],
    gateway_ip: str,
    gateway_mac: str,
) -> List[NeighborhoodFinding]:
    """
    Detect gateway MAC changes for the same gateway IP.
    """

    findings: List[NeighborhoodFinding] = []

    if not gateway_ip or not gateway_mac:
        return findings

    gateway_ip = normalize_ip(gateway_ip)
    gateway_mac = normalize_mac(gateway_mac)

    previous_gateway_macs = {
        normalize_mac(device.mac_address)
        for device in known_devices
        if normalize_ip(device.ip_address) == gateway_ip or device.is_gateway
    }

    previous_gateway_macs = {
        mac for mac in previous_gateway_macs
        if mac and mac != gateway_mac
    }

    if previous_gateway_macs:
        findings.append(
            NeighborhoodFinding(
                severity=SEVERITY_WARNING,
                title="Gateway MAC address changed",
                details=(
                    f"The current gateway {gateway_ip} has MAC {gateway_mac}. "
                    f"Previously seen gateway MACs include: {', '.join(sorted(previous_gateway_macs))}."
                ),
                recommendation=(
                    "A gateway MAC change can be normal after router replacement, mesh roaming, or hotspot changes. "
                    "On public or unknown networks, it can also indicate spoofing or a different access point. "
                    "Confirm the router/hotspot is expected."
                ),
                ip_address=gateway_ip,
                mac_address=gateway_mac,
                category="gateway",
            )
        )

    return findings


def find_duplicate_pattern_findings(
    observed_devices: List[NeighborDevice],
) -> List[NeighborhoodFinding]:
    """
    Detect simple duplicate IP/MAC patterns.

    These are not proof of attack, but they are useful review hints.
    """

    findings: List[NeighborhoodFinding] = []

    ip_to_macs: Dict[str, set] = {}
    mac_to_ips: Dict[str, set] = {}

    for device in observed_devices:
        ip = normalize_ip(device.ip_address)
        mac = normalize_mac(device.mac_address)

        if not ip or not mac:
            continue

        ip_to_macs.setdefault(ip, set()).add(mac)
        mac_to_ips.setdefault(mac, set()).add(ip)

    for ip, macs in ip_to_macs.items():
        if len(macs) > 1:
            findings.append(
                NeighborhoodFinding(
                    severity=SEVERITY_WARNING,
                    title="Multiple MAC addresses seen for one IP",
                    details=(
                        f"IP address {ip} is associated with multiple MAC addresses: "
                        f"{', '.join(sorted(macs))}."
                    ),
                    recommendation=(
                        "This can happen during DHCP churn, but it may also indicate IP conflict or ARP spoofing. "
                        "Run the check again and confirm which device should own this IP."
                    ),
                    ip_address=ip,
                    category="duplicate_ip",
                )
            )

    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            severity = SEVERITY_LOW

            # Some routers/proxies can legitimately appear for multiple IPs, so keep it low.
            findings.append(
                NeighborhoodFinding(
                    severity=severity,
                    title="One MAC address seen for multiple IPs",
                    details=(
                        f"MAC address {mac} is associated with multiple IP addresses: "
                        f"{', '.join(sorted(ips, key=ip_sort_key))}."
                    ),
                    recommendation=(
                        "This can be normal for routers, bridges, virtual adapters, or recently changed DHCP leases. "
                        "Review if the pattern appears unexpected."
                    ),
                    mac_address=mac,
                    category="duplicate_mac",
                )
            )

    return findings


# ============================================================
# Sorting / Summaries
# ============================================================

def severity_rank(severity: str) -> int:
    """
    Rank severity.
    """

    ranks = {
        SEVERITY_HIGH: 4,
        SEVERITY_WARNING: 3,
        SEVERITY_LOW: 2,
        SEVERITY_INFO: 1,
    }

    return ranks.get((severity or SEVERITY_INFO).lower(), 1)


def sort_findings(findings: List[NeighborhoodFinding]) -> List[NeighborhoodFinding]:
    """
    Sort findings by severity.
    """

    return sorted(
        findings,
        key=lambda item: (
            -severity_rank(item.severity),
            item.title.lower(),
            item.ip_address,
            item.mac_address,
        ),
    )


def summarize_neighborhood(result: NeighborhoodResult) -> Dict[str, int]:
    """
    Summarize neighborhood result.
    """

    summary = {
        "observed_devices": len(result.observed_devices),
        "known_devices": len(result.known_devices),
        "findings": len(result.findings),
        "high": 0,
        "warning": 0,
        "low": 0,
        "info": 0,
    }

    for finding in result.findings:
        severity = (finding.severity or SEVERITY_INFO).lower()

        if severity in summary:
            summary[severity] += 1
        else:
            summary["info"] += 1

    return summary


# ============================================================
# Formatting
# ============================================================

def device_to_text(device: NeighborDevice, index: Optional[int] = None) -> str:
    """
    Format one neighbor device.
    """

    prefix = f"{index}. " if index is not None else ""

    role = "gateway" if device.is_gateway else device.device_type or "unknown"

    lines: List[str] = []

    lines.append(f"{prefix}{device.ip_address or 'Unknown IP'} / {device.mac_address or 'Unknown MAC'}")
    lines.append(f"   Role: {role}")
    lines.append(f"   Trust: {device.trust_label}")
    lines.append(f"   Interface: {device.interface or 'Unknown'}")

    if device.hostname:
        lines.append(f"   Hostname: {device.hostname}")

    if device.first_seen:
        lines.append(f"   First seen: {device.first_seen}")

    if device.last_seen:
        lines.append(f"   Last seen: {device.last_seen}")

    if device.seen_count:
        lines.append(f"   Seen count: {device.seen_count}")

    if device.notes:
        lines.append(f"   Notes: {device.notes}")

    return "\n".join(lines)


def devices_to_text(
    devices: List[NeighborDevice],
    title: str = "Devices",
    limit: int = 100,
) -> str:
    """
    Format device list.
    """

    lines: List[str] = []

    lines.append(title)
    lines.append("=" * 60)

    if not devices:
        lines.append("No devices found.")
        return "\n".join(lines)

    shown = devices[:limit] if limit > 0 else devices

    for index, device in enumerate(shown, start=1):
        lines.append(device_to_text(device, index=index))
        lines.append("")

    if limit > 0 and len(devices) > limit:
        lines.append(f"Showing first {limit} of {len(devices)} devices.")

    return "\n".join(lines).strip()


def findings_to_text(findings: List[NeighborhoodFinding]) -> str:
    """
    Format neighborhood findings.
    """

    lines: List[str] = []

    lines.append("Neighborhood Findings")
    lines.append("=" * 60)

    if not findings:
        lines.append("No neighborhood findings.")
        return "\n".join(lines)

    for index, finding in enumerate(findings, start=1):
        lines.append(f"{index}. [{finding.severity.upper()}] {finding.title}")
        lines.append(f"   Details: {finding.details}")
        lines.append(f"   Recommendation: {finding.recommendation}")

        if finding.ip_address:
            lines.append(f"   IP: {finding.ip_address}")

        if finding.mac_address:
            lines.append(f"   MAC: {finding.mac_address}")

        lines.append("")

    return "\n".join(lines).strip()


def neighborhood_result_to_text(result: NeighborhoodResult) -> str:
    """
    Format full neighborhood result.
    """

    summary = summarize_neighborhood(result)

    lines: List[str] = []

    lines.append("Network Neighborhood")
    lines.append("=" * 60)
    lines.append(f"Observed at: {result.observed_at}")
    lines.append(f"Observed devices: {summary['observed_devices']}")
    lines.append(f"Known devices: {summary['known_devices']}")
    lines.append(f"Findings: {summary['findings']}")
    lines.append(f"High: {summary['high']}")
    lines.append(f"Warnings: {summary['warning']}")
    lines.append(f"Low: {summary['low']}")
    lines.append(f"Info: {summary['info']}")
    lines.append(f"Gateway IP: {result.gateway_ip or 'Unknown'}")
    lines.append(f"Gateway MAC: {result.gateway_mac or 'Unknown'}")
    lines.append("")
    lines.append(
        "Note: This page uses the local ARP / neighbor cache. It is passive and does not prove every device on the network is visible."
    )
    lines.append("")

    lines.append(findings_to_text(result.findings))
    lines.append("")
    lines.append(devices_to_text(result.observed_devices, title="Observed Devices"))

    return "\n".join(lines).strip()


def known_devices_to_text() -> str:
    """
    Load and format known devices.
    """

    devices = load_known_devices()
    return devices_to_text(devices, title="Known Neighborhood Devices")


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    print("Running ClearNet neighborhood check.")
    print()

    try:
        from snapshot_engine import create_snapshot
    except Exception:
        create_snapshot = None

    snapshot = create_snapshot() if create_snapshot else None

    result = analyze_neighborhood(snapshot=snapshot, auto_save_seen=True)

    print(neighborhood_result_to_text(result))