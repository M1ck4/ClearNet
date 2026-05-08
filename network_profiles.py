"""
ClearNet - network_profiles.py

This module remembers networks ClearNet has seen before.

Why this matters:

Windows can label a network as Public or Private, but ClearNet needs its
own memory too.

A network profile can store:

- network name / SSID when available
- network category from Windows, such as Public or Private
- gateway IP
- gateway MAC address when available
- DNS servers
- local IPs
- first seen time
- last seen time
- trust label
- notes

This allows ClearNet to understand the difference between:

- Home Wi-Fi
- Office LAN
- Mobile hotspot
- Public Wi-Fi
- Unknown network
- Suspicious network

It also lays groundwork for evil twin detection.

Example:

A network may have the same name as a trusted network, but a different
gateway MAC address. That can happen naturally with new routers, mesh nodes,
or extenders, but it can also be a sign of an evil twin hotspot.

This module is passive and defensive.

It does not scan remote systems.
It does not modify network settings.
It only records and compares local network identity details.
"""

from __future__ import annotations

import hashlib
import ipaddress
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

PROFILE_DIR = Path("data") / "profiles"
NETWORK_PROFILE_FILE = PROFILE_DIR / "network_profiles.json"


# ============================================================
# Trust Labels
# ============================================================

TRUST_TRUSTED = "trusted"
TRUST_KNOWN = "known"
TRUST_PUBLIC = "public"
TRUST_UNKNOWN = "unknown"
TRUST_SUSPICIOUS = "suspicious"
TRUST_IGNORED = "ignored"

VALID_TRUST_LABELS = {
    TRUST_TRUSTED,
    TRUST_KNOWN,
    TRUST_PUBLIC,
    TRUST_UNKNOWN,
    TRUST_SUSPICIOUS,
    TRUST_IGNORED,
}


# ============================================================
# Fingerprint Verdicts
# ============================================================
#
# A "fingerprint" is the structural identity of a network — gateway IP,
# gateway MAC, BSSID, sorted DNS servers, and the local IP prefix. Storing
# this with each profile lets ClearNet detect when a network claiming the
# same SSID has actually changed underneath, which is the evil-twin signal.
#
# Verdicts:
#
#   VERDICT_FIRST_SEEN   - profile has no stored fingerprint yet (first sight)
#   VERDICT_MATCH        - all comparable fields match
#   VERDICT_DRIFT        - some non-critical fields differ (e.g. BSSID change
#                          on a mesh network, DHCP lease shifting DNS server
#                          order). The network is still recognisably the same.
#   VERDICT_MISMATCH     - critical structural fields differ (gateway MAC and
#                          gateway IP both differ). Strong evil-twin signal
#                          when the SSID matches.

VERDICT_FIRST_SEEN = "first_seen"
VERDICT_MATCH = "match"
VERDICT_DRIFT = "drift"
VERDICT_MISMATCH = "mismatch"


# Fields that participate in the fingerprint hash. Order matters for the
# hash but not for the verdict logic.
FINGERPRINT_FIELDS = (
    "gateway_ip",
    "gateway_mac",
    "bssid",
    "dns_servers",
    "local_ip_prefix",
)


# ============================================================
# Data Models
# ============================================================

@dataclass
class CurrentNetworkIdentity:
    """
    Identity of the network ClearNet currently sees.
    """

    network_name: str = ""
    network_category: str = "Unknown"

    interface_alias: str = ""
    interface_index: str = ""

    gateway_ip: str = ""
    gateway_mac: str = ""

    dns_servers: List[str] = field(default_factory=list)
    local_ips: List[str] = field(default_factory=list)

    bssid: str = ""
    ssid: str = ""

    detected_at: str = ""

    # Structural fingerprint of this network. Populated by
    # build_current_network_identity. Used for evil-twin detection against
    # stored profiles. Empty when not enough identity data is available
    # to build one.
    fingerprint: Dict[str, Any] = field(default_factory=dict)

    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class KnownNetworkProfile:
    """
    Persistent remembered network profile.
    """

    profile_id: str = ""

    display_name: str = ""
    network_name: str = ""
    ssid: str = ""
    bssid: str = ""

    gateway_ip: str = ""
    gateway_mac: str = ""

    dns_servers: List[str] = field(default_factory=list)
    local_ip_prefixes: List[str] = field(default_factory=list)

    network_category: str = "Unknown"
    trust_label: str = TRUST_UNKNOWN

    first_seen: str = ""
    last_seen: str = ""
    seen_count: int = 0

    notes: str = ""

    aliases: List[str] = field(default_factory=list)
    known_bssids: List[str] = field(default_factory=list)
    known_gateway_macs: List[str] = field(default_factory=list)

    last_identity: Dict[str, Any] = field(default_factory=dict)

    # Structural fingerprint captured the first time the profile was created
    # (or whenever ClearNet refreshes it explicitly). Compared against the
    # current network's fingerprint on each reconnection. Empty for profiles
    # that predate this feature; they get a fingerprint on next sighting.
    fingerprint: Dict[str, Any] = field(default_factory=dict)
    fingerprint_captured_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class NetworkProfileFinding:
    """
    Result of comparing the current network to known profiles.
    """

    severity: str = "info"
    title: str = ""
    details: str = ""
    recommendation: str = ""
    profile_id: str = ""
    trust_label: str = TRUST_UNKNOWN

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class NetworkProfileResult:
    """
    Full network profile evaluation result.
    """

    current_identity: CurrentNetworkIdentity = field(default_factory=CurrentNetworkIdentity)
    matched_profile: Optional[KnownNetworkProfile] = None
    findings: List[NetworkProfileFinding] = field(default_factory=list)
    profiles: List[KnownNetworkProfile] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "current_identity": self.current_identity.to_dict(),
            "matched_profile": self.matched_profile.to_dict() if self.matched_profile else None,
            "findings": [finding.to_dict() for finding in self.findings],
            "profiles": [profile.to_dict() for profile in self.profiles],
        }


# ============================================================
# Time / String Helpers
# ============================================================

def utc_now_iso() -> str:
    """
    Current UTC time as ISO text.
    """

    return datetime.now(timezone.utc).isoformat()


def normalize_text(value: str) -> str:
    """
    Normalize text for matching.
    """

    return (value or "").strip().lower()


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

    # Handle raw 12 character MAC.
    raw = value.replace(":", "")
    if len(raw) == 12 and re.fullmatch(r"[a-f0-9]{12}", raw):
        return ":".join(raw[index:index + 2] for index in range(0, 12, 2))

    return value


def normalize_ip(value: str) -> str:
    """
    Normalize IP-ish text.

    This keeps network profiles from preserving malformed/truncated DNS or
    gateway values. It also repairs the known clipped Google DNS IPv6 edge case
    that can appear in older data:
        1:4860:4860::8844  ->  2001:4860:4860::8844
        1:4860:4860::8888  ->  2001:4860:4860::8888
    """

    candidate = str(value or "").strip().strip("[](),;")

    if not candidate:
        return ""

    candidate = candidate.split("%", 1)[0].strip()

    if candidate.lower() in {"1:4860:4860::8844", "1:4860:4860::8888"}:
        candidate = "200" + candidate

    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return candidate


def normalize_ip_values(values: List[str]) -> List[str]:
    """
    Normalize a list of IP strings while preserving order.
    """

    return unique_values([
        normalized
        for normalized in (normalize_ip(value) for value in values or [])
        if normalized
    ])


def safe_profile_id(value: str) -> str:
    """
    Make a stable profile ID from visible identifiers.
    """

    cleaned = normalize_text(value)
    cleaned = re.sub(r"[^a-z0-9_\-\.]+", "_", cleaned)
    cleaned = cleaned.strip("_")

    if not cleaned:
        cleaned = "unknown_network"

    return cleaned[:80]


def ip_prefix(ip: str) -> str:
    """
    Very simple IPv4 prefix helper.

    192.168.1.25 -> 192.168.1.0/24-ish label

    This is not CIDR logic. It is only a friendly local range clue.
    """

    ip = normalize_ip(ip)

    parts = ip.split(".")

    if len(parts) == 4 and all(part.isdigit() for part in parts):
        return ".".join(parts[:3]) + ".0/24"

    return ip


def unique_values(values: List[str]) -> List[str]:
    """
    Return non-empty unique values, preserving order.
    """

    result: List[str] = []

    for value in values:
        value = (value or "").strip()

        if value and value not in result:
            result.append(value)

    return result


# ============================================================
# Fingerprint Helpers
# ============================================================

def compute_network_fingerprint(
    gateway_ip: str = "",
    gateway_mac: str = "",
    bssid: str = "",
    dns_servers: Optional[List[str]] = None,
    local_ips: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Build a structural fingerprint of a network from its identifying fields.

    Returns a dict with normalised values plus a SHA256 hash of the canonical
    representation. The hash gives a quick equality check; the dict fields
    let us produce a human-readable diff when the hash differs.

    An empty dict is returned only when none of the input fields contains
    any usable data — i.e. we don't have enough to identify the network.
    """

    # Normalise inputs.
    g_ip = normalize_ip(gateway_ip)
    g_mac = normalize_mac(gateway_mac)
    b_ssid = normalize_mac(bssid)

    dns = normalize_ip_values(list(dns_servers or []))
    dns_sorted = sorted(dns)

    local_prefix = ""
    for ip in (local_ips or []):
        prefix = ip_prefix(ip)
        if prefix:
            local_prefix = prefix
            break

    # If we have nothing, return empty so callers can detect "no fingerprint
    # available" rather than treating it as a real (but blank) fingerprint.
    if not any([g_ip, g_mac, b_ssid, dns_sorted, local_prefix]):
        return {}

    canonical = "|".join([
        g_ip,
        g_mac,
        b_ssid,
        ",".join(dns_sorted),
        local_prefix,
    ])

    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return {
        "gateway_ip": g_ip,
        "gateway_mac": g_mac,
        "bssid": b_ssid,
        "dns_servers": dns_sorted,
        "local_ip_prefix": local_prefix,
        "hash": digest,
    }


def fingerprint_from_identity(identity: "CurrentNetworkIdentity") -> Dict[str, Any]:
    """
    Compute a fingerprint from a CurrentNetworkIdentity.
    """

    return compute_network_fingerprint(
        gateway_ip=identity.gateway_ip,
        gateway_mac=identity.gateway_mac,
        bssid=identity.bssid,
        dns_servers=identity.dns_servers,
        local_ips=identity.local_ips,
    )


def fingerprint_from_profile(profile: "KnownNetworkProfile") -> Dict[str, Any]:
    """
    Compute a fingerprint directly from a profile's fields.

    Used when a stored profile predates fingerprinting and we need to
    derive one from its existing data on the fly.
    """

    return compute_network_fingerprint(
        gateway_ip=profile.gateway_ip,
        gateway_mac=profile.gateway_mac,
        bssid=profile.bssid,
        dns_servers=profile.dns_servers,
        # Profile already stores prefixes, not full IPs. Pass them through;
        # ip_prefix() inside compute_network_fingerprint is idempotent on a
        # value that's already in /24 form.
        local_ips=profile.local_ip_prefixes,
    )


def compare_fingerprints(
    current: Dict[str, Any],
    stored: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Compare a current fingerprint against a stored one.

    Returns a dict:
        verdict: one of VERDICT_FIRST_SEEN/MATCH/DRIFT/MISMATCH
        differs: list of field names that differ
        matches: list of field names that match
        unknown: list of field names where one side has no data
        critical_differs: subset of `differs` that contains structural
                          fields (gateway_ip, gateway_mac, local_ip_prefix).
                          When >= 2 of these differ, the verdict is MISMATCH.

    Decision logic:
        - If `stored` is empty -> FIRST_SEEN.
        - If hashes match -> MATCH.
        - Otherwise look at which fields differ:
            * BSSID-only difference -> DRIFT (mesh/extender behaviour).
            * DNS-only difference -> DRIFT (DHCP renewals reorder DNS).
            * gateway_ip OR gateway_mac differ but not both -> DRIFT
              (hardware swap on otherwise-same network).
            * gateway_ip AND gateway_mac BOTH differ -> MISMATCH (this is
              the strong evil-twin signal).
            * local_ip_prefix differs together with gateway_mac -> MISMATCH.
    """

    if not stored:
        return {
            "verdict": VERDICT_FIRST_SEEN,
            "differs": [],
            "matches": [],
            "unknown": [],
            "critical_differs": [],
        }

    if not current:
        # No fingerprint computable for the current network. We can't say
        # anything meaningful, so don't raise an alarm.
        return {
            "verdict": VERDICT_FIRST_SEEN,
            "differs": [],
            "matches": [],
            "unknown": list(FINGERPRINT_FIELDS),
            "critical_differs": [],
        }

    if current.get("hash") and current.get("hash") == stored.get("hash"):
        return {
            "verdict": VERDICT_MATCH,
            "differs": [],
            "matches": list(FINGERPRINT_FIELDS),
            "unknown": [],
            "critical_differs": [],
        }

    differs: List[str] = []
    matches: List[str] = []
    unknown: List[str] = []

    for fname in FINGERPRINT_FIELDS:
        cur_val = current.get(fname)
        sto_val = stored.get(fname)

        # Treat empty strings / empty lists as unknown rather than a real
        # difference. We only raise alarms on positive evidence.
        cur_empty = (not cur_val) if not isinstance(cur_val, list) else len(cur_val) == 0
        sto_empty = (not sto_val) if not isinstance(sto_val, list) else len(sto_val) == 0

        if cur_empty or sto_empty:
            unknown.append(fname)
            continue

        if cur_val == sto_val:
            matches.append(fname)
        else:
            differs.append(fname)

    critical_fields = {"gateway_ip", "gateway_mac", "local_ip_prefix"}
    critical_differs = [name for name in differs if name in critical_fields]

    # Decide verdict.
    verdict = VERDICT_DRIFT

    if "gateway_ip" in differs and "gateway_mac" in differs:
        verdict = VERDICT_MISMATCH

    elif "gateway_mac" in differs and "local_ip_prefix" in differs:
        verdict = VERDICT_MISMATCH

    elif len(critical_differs) >= 2:
        verdict = VERDICT_MISMATCH

    return {
        "verdict": verdict,
        "differs": differs,
        "matches": matches,
        "unknown": unknown,
        "critical_differs": critical_differs,
    }


def format_fingerprint_diff(
    current: Dict[str, Any],
    stored: Dict[str, Any],
    field_names: List[str],
) -> str:
    """
    Format a small human-readable diff for the listed fields.
    """

    lines: List[str] = []

    for fname in field_names:
        cur = current.get(fname, "")
        sto = stored.get(fname, "")

        if isinstance(cur, list):
            cur = ", ".join(cur) if cur else "(none)"

        if isinstance(sto, list):
            sto = ", ".join(sto) if sto else "(none)"

        cur = cur or "(unknown)"
        sto = sto or "(unknown)"

        lines.append(f"  {fname}: stored={sto} | current={cur}")

    return "\n".join(lines)


# ============================================================
# Command Helpers
# ============================================================

def run_local_command(command: List[str], timeout: int = 8) -> str:
    """
    Run a local command safely and return text output.

    This module uses local system tools only.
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
# Windows Network Detection
# ============================================================

def get_windows_connection_profile() -> Dict[str, str]:
    """
    Get active Windows network profile using PowerShell.

    Returns keys where available:

    - Name
    - NetworkCategory
    - InterfaceAlias
    - InterfaceIndex
    """

    if not is_windows():
        return {}

    command = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        (
            "$p = Get-NetConnectionProfile | "
            "Sort-Object InterfaceIndex | "
            "Select-Object -First 1; "
            "if ($null -ne $p) { "
            "Write-Output ('Name=' + $p.Name); "
            "Write-Output ('NetworkCategory=' + $p.NetworkCategory); "
            "Write-Output ('InterfaceAlias=' + $p.InterfaceAlias); "
            "Write-Output ('InterfaceIndex=' + $p.InterfaceIndex); "
            "}"
        ),
    ]

    output = run_local_command(command)

    data: Dict[str, str] = {}

    for raw_line in output.splitlines():
        line = raw_line.strip()

        if "=" not in line:
            continue

        key, value = line.split("=", 1)
        data[key.strip()] = value.strip()

    return data


def get_windows_wifi_info() -> Dict[str, str]:
    """
    Get current Wi-Fi SSID and access point BSSID using netsh.

    Newer Windows builds may display the access point MAC as "AP BSSID"
    instead of "BSSID" or "BSSID 1", so this parser accepts all variants.

    Returns keys:

    - SSID
    - BSSID
    - Authentication
    - Cipher
    """

    if not is_windows():
        return {}

    output = run_local_command(["netsh", "wlan", "show", "interfaces"], timeout=8)

    data: Dict[str, str] = {}

    for raw_line in output.splitlines():
        line = raw_line.strip()

        if ":" not in line:
            continue

        key, value = line.split(":", 1)
        key_clean = re.sub(r"\s+", " ", key.strip()).lower()
        value = value.strip()

        # Avoid matching AP/BSSID as SSID.
        if key_clean == "ssid":
            data["SSID"] = value
            continue

        # Windows variants seen:
        #   BSSID
        #   BSSID 1
        #   AP BSSID
        if key_clean == "ap bssid" or key_clean == "bssid" or key_clean.startswith("bssid "):
            data["BSSID"] = normalize_mac(value)
            continue

        if key_clean == "authentication":
            data["Authentication"] = value
            continue

        if key_clean == "cipher":
            data["Cipher"] = value
            continue

    # Flexible fallback in case the key parser misses an unusual spacing variant.
    if not data.get("BSSID"):
        bssid_match = re.search(
            r"^\s*(?:AP\s+)?BSSID\s*(?:\d+)?\s*:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s*$",
            output,
            flags=re.IGNORECASE | re.MULTILINE,
        )
        if bssid_match:
            data["BSSID"] = normalize_mac(bssid_match.group(1))

    return data


def get_gateway_mac_from_arp(gateway_ip: str) -> str:
    """
    Try to find gateway MAC address from ARP cache.
    """

    gateway_ip = normalize_ip(gateway_ip)

    if not gateway_ip:
        return ""

    if is_windows():
        output = run_local_command(["arp", "-a"], timeout=8)
    else:
        output = run_local_command(["arp", "-a"], timeout=8)

    for raw_line in output.splitlines():
        line = raw_line.strip()

        if gateway_ip not in line:
            continue

        # Windows format often:
        # 192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
        mac_match = re.search(
            r"([a-fA-F0-9]{2}[:-]){5}[a-fA-F0-9]{2}",
            line,
        )

        if mac_match:
            return normalize_mac(mac_match.group(0))

    return ""


# ============================================================
# Current Network Identity
# ============================================================

def build_current_network_identity(
    snapshot: Optional[NetworkSnapshot] = None,
) -> CurrentNetworkIdentity:
    """
    Build current network identity from snapshot and local system context.
    """

    identity = CurrentNetworkIdentity(detected_at=utc_now_iso())

    if snapshot is not None:
        identity.dns_servers = normalize_ip_values(list(snapshot.dns_servers or []))
        identity.local_ips = normalize_ip_values(list(snapshot.local_ips or []))

        if snapshot.default_gateways:
            identity.gateway_ip = normalize_ip(snapshot.default_gateways[0])

    if is_windows():
        profile = get_windows_connection_profile()
        wifi = get_windows_wifi_info()

        identity.network_name = profile.get("Name", "") or wifi.get("SSID", "")
        identity.network_category = profile.get("NetworkCategory", "Unknown") or "Unknown"
        identity.interface_alias = profile.get("InterfaceAlias", "")
        identity.interface_index = profile.get("InterfaceIndex", "")

        identity.ssid = wifi.get("SSID", "")
        identity.bssid = normalize_mac(wifi.get("BSSID", ""))

        identity.raw["windows_connection_profile"] = profile
        identity.raw["windows_wifi"] = wifi

    if not identity.network_name:
        identity.network_name = identity.ssid or identity.gateway_ip or "Unknown Network"

    if identity.gateway_ip:
        identity.gateway_mac = get_gateway_mac_from_arp(identity.gateway_ip)

    # Compute the fingerprint last so it sees all the populated fields.
    identity.fingerprint = fingerprint_from_identity(identity)

    return identity


# ============================================================
# Profile Storage
# ============================================================

def ensure_profile_dirs() -> None:
    """
    Create profile directory.
    """

    ensure_app_dirs()
    PROFILE_DIR.mkdir(parents=True, exist_ok=True)


def load_network_profiles() -> List[KnownNetworkProfile]:
    """
    Load known network profiles from disk.
    """

    ensure_profile_dirs()

    if not NETWORK_PROFILE_FILE.exists():
        return []

    try:
        with NETWORK_PROFILE_FILE.open("r", encoding="utf-8") as file:
            data = json.load(file)

        profiles: List[KnownNetworkProfile] = []

        for item in data.get("profiles", []):
            profiles.append(profile_from_dict(item))

        return profiles

    except Exception:
        return []


def save_network_profiles(profiles: List[KnownNetworkProfile]) -> Path:
    """
    Save known network profiles to disk.
    """

    ensure_profile_dirs()

    data = {
        "version": 1,
        "saved_at": utc_now_iso(),
        "profiles": [profile.to_dict() for profile in profiles],
    }

    with NETWORK_PROFILE_FILE.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, sort_keys=True)

    return NETWORK_PROFILE_FILE


def profile_from_dict(data: Dict[str, Any]) -> KnownNetworkProfile:
    """
    Convert dictionary to KnownNetworkProfile.
    """

    return KnownNetworkProfile(
        profile_id=str(data.get("profile_id", "")),
        display_name=str(data.get("display_name", "")),
        network_name=str(data.get("network_name", "")),
        ssid=str(data.get("ssid", "")),
        bssid=normalize_mac(str(data.get("bssid", ""))),
        gateway_ip=normalize_ip(str(data.get("gateway_ip", ""))),
        gateway_mac=normalize_mac(str(data.get("gateway_mac", ""))),
        dns_servers=normalize_ip_values(list(data.get("dns_servers", []) or [])),
        local_ip_prefixes=list(data.get("local_ip_prefixes", []) or []),
        network_category=str(data.get("network_category", "Unknown")),
        trust_label=str(data.get("trust_label", TRUST_UNKNOWN)),
        first_seen=str(data.get("first_seen", "")),
        last_seen=str(data.get("last_seen", "")),
        seen_count=int(data.get("seen_count", 0) or 0),
        notes=str(data.get("notes", "")),
        aliases=list(data.get("aliases", []) or []),
        known_bssids=[normalize_mac(item) for item in list(data.get("known_bssids", []) or [])],
        known_gateway_macs=[normalize_mac(item) for item in list(data.get("known_gateway_macs", []) or [])],
        last_identity=dict(data.get("last_identity", {}) or {}),
        fingerprint=dict(data.get("fingerprint", {}) or {}),
        fingerprint_captured_at=str(data.get("fingerprint_captured_at", "")),
    )


# ============================================================
# Profile Matching
# ============================================================

def profile_match_score(
    identity: CurrentNetworkIdentity,
    profile: KnownNetworkProfile,
) -> int:
    """
    Score how closely a current identity matches a known profile.
    """

    score = 0

    identity_name = normalize_text(identity.network_name)
    identity_ssid = normalize_text(identity.ssid)
    identity_bssid = normalize_mac(identity.bssid)
    identity_gateway_mac = normalize_mac(identity.gateway_mac)
    identity_gateway_ip = normalize_ip(identity.gateway_ip)

    profile_names = [
        normalize_text(profile.network_name),
        normalize_text(profile.display_name),
        normalize_text(profile.ssid),
    ] + [normalize_text(alias) for alias in profile.aliases]

    profile_names = [item for item in profile_names if item]

    if identity_name and identity_name in profile_names:
        score += 40

    if identity_ssid and identity_ssid in profile_names:
        score += 40

    if identity_bssid and identity_bssid in [normalize_mac(profile.bssid)] + profile.known_bssids:
        score += 50

    if identity_gateway_mac and identity_gateway_mac in [normalize_mac(profile.gateway_mac)] + profile.known_gateway_macs:
        score += 45

    if identity_gateway_ip and identity_gateway_ip == normalize_ip(profile.gateway_ip):
        score += 15

    if identity.dns_servers and profile.dns_servers:
        overlap = set(identity.dns_servers).intersection(set(profile.dns_servers))
        if overlap:
            score += min(10, len(overlap) * 3)

    return score


def find_best_profile_match(
    identity: CurrentNetworkIdentity,
    profiles: List[KnownNetworkProfile],
) -> Tuple[Optional[KnownNetworkProfile], int]:
    """
    Find best matching known profile.
    """

    best_profile: Optional[KnownNetworkProfile] = None
    best_score = 0

    for profile in profiles:
        score = profile_match_score(identity, profile)

        if score > best_score:
            best_profile = profile
            best_score = score

    # Require a modest match threshold.
    if best_score < 40:
        return None, best_score

    return best_profile, best_score


# ============================================================
# Trust Context (read-only lookup)
# ============================================================

@dataclass
class CurrentTrustContext:
    """
    Read-only summary of the current network's trust state.

    Used by exposure (and other modules) to make trust-aware decisions
    without saving anything to disk. Saving and updating profiles still
    happens through evaluate_current_network_profile.

    Fields:
        trust_label             Resolved trust label, or TRUST_UNKNOWN if no
                                profile match.
        matched_profile_id      ID of the matched profile (empty if none).
        fingerprint_verdict     One of VERDICT_FIRST_SEEN / MATCH / DRIFT /
                                MISMATCH. VERDICT_FIRST_SEEN when no profile
                                matched at all (no baseline to compare).
        network_name            Friendly name of the current network.
    """

    trust_label: str = TRUST_UNKNOWN
    matched_profile_id: str = ""
    fingerprint_verdict: str = VERDICT_FIRST_SEEN
    network_name: str = ""


def get_current_trust_context(
    snapshot: Optional[NetworkSnapshot] = None,
) -> CurrentTrustContext:
    """
    Look up the current network's trust label and fingerprint verdict
    without saving anything.

    This is the read-only sibling of evaluate_current_network_profile.
    Other modules (exposure, health, reports) use it to make decisions
    that depend on trust, without triggering profile creation.
    """

    identity = build_current_network_identity(snapshot)
    profiles = load_network_profiles()

    matched, _score = find_best_profile_match(identity, profiles)

    context = CurrentTrustContext(
        network_name=identity.network_name,
    )

    if matched is None:
        context.trust_label = TRUST_UNKNOWN
        context.fingerprint_verdict = VERDICT_FIRST_SEEN
        return context

    context.trust_label = matched.trust_label or TRUST_UNKNOWN
    context.matched_profile_id = matched.profile_id

    stored_fp = matched.fingerprint or fingerprint_from_profile(matched)
    current_fp = identity.fingerprint or fingerprint_from_identity(identity)

    fp_result = compare_fingerprints(current_fp, stored_fp)
    context.fingerprint_verdict = fp_result["verdict"]

    return context


# ============================================================
# Profile Creation / Updating
# ============================================================

def create_profile_from_identity(
    identity: CurrentNetworkIdentity,
    trust_label: str = TRUST_UNKNOWN,
    notes: str = "",
) -> KnownNetworkProfile:
    """
    Create a new KnownNetworkProfile from current identity.
    """

    now = utc_now_iso()

    display_name = identity.network_name or identity.ssid or identity.gateway_ip or "Unknown Network"

    profile_id_seed = (
        identity.bssid
        or identity.gateway_mac
        or identity.ssid
        or identity.network_name
        or identity.gateway_ip
        or display_name
    )

    profile = KnownNetworkProfile(
        profile_id=safe_profile_id(profile_id_seed),
        display_name=display_name,
        network_name=identity.network_name,
        ssid=identity.ssid,
        bssid=normalize_mac(identity.bssid),
        gateway_ip=identity.gateway_ip,
        gateway_mac=normalize_mac(identity.gateway_mac),
        dns_servers=unique_values(identity.dns_servers),
        local_ip_prefixes=unique_values([ip_prefix(ip) for ip in identity.local_ips]),
        network_category=identity.network_category or "Unknown",
        trust_label=trust_label if trust_label in VALID_TRUST_LABELS else TRUST_UNKNOWN,
        first_seen=now,
        last_seen=now,
        seen_count=1,
        notes=notes,
        aliases=unique_values([identity.network_name, identity.ssid]),
        known_bssids=unique_values([normalize_mac(identity.bssid)]),
        known_gateway_macs=unique_values([normalize_mac(identity.gateway_mac)]),
        last_identity=identity.to_dict(),
        fingerprint=dict(identity.fingerprint or {}),
        fingerprint_captured_at=now if identity.fingerprint else "",
    )

    return profile


def update_profile_from_identity(
    profile: KnownNetworkProfile,
    identity: CurrentNetworkIdentity,
) -> KnownNetworkProfile:
    """
    Update a known profile after seeing it again.

    Note: this function does NOT overwrite an existing fingerprint. If the
    profile already has one, we keep it so future comparisons still detect
    drift or evil-twin scenarios. The fingerprint is only backfilled when
    the profile predates this feature (or when refresh_profile_fingerprint
    is called explicitly).
    """

    profile.last_seen = utc_now_iso()
    profile.seen_count += 1

    if identity.network_name and not profile.network_name:
        profile.network_name = identity.network_name

    if identity.ssid and not profile.ssid:
        profile.ssid = identity.ssid

    if identity.gateway_ip and not profile.gateway_ip:
        profile.gateway_ip = identity.gateway_ip

    if identity.gateway_mac and not profile.gateway_mac:
        profile.gateway_mac = normalize_mac(identity.gateway_mac)

    if identity.network_category and identity.network_category != "Unknown":
        profile.network_category = identity.network_category

    profile.dns_servers = unique_values(profile.dns_servers + identity.dns_servers)

    profile.local_ip_prefixes = unique_values(
        profile.local_ip_prefixes + [ip_prefix(ip) for ip in identity.local_ips]
    )

    profile.aliases = unique_values(
        profile.aliases + [identity.network_name, identity.ssid]
    )

    if identity.bssid:
        profile.known_bssids = unique_values(
            profile.known_bssids + [normalize_mac(identity.bssid)]
        )

    if identity.gateway_mac:
        profile.known_gateway_macs = unique_values(
            profile.known_gateway_macs + [normalize_mac(identity.gateway_mac)]
        )

    profile.last_identity = identity.to_dict()

    # Backfill fingerprint only if the profile doesn't already have one.
    # Existing fingerprints are protected so they remain a stable baseline
    # for evil-twin comparisons.
    if not profile.fingerprint and identity.fingerprint:
        profile.fingerprint = dict(identity.fingerprint)
        profile.fingerprint_captured_at = utc_now_iso()

    return profile


def refresh_profile_fingerprint(
    profile: KnownNetworkProfile,
    identity: CurrentNetworkIdentity,
) -> KnownNetworkProfile:
    """
    Explicitly replace the stored fingerprint on a profile.

    Use when the user has confirmed that a fingerprint drift is legitimate
    (e.g. they replaced their home router) and wants the new structural
    identity to become the new baseline.
    """

    if identity.fingerprint:
        profile.fingerprint = dict(identity.fingerprint)
        profile.fingerprint_captured_at = utc_now_iso()

    return profile


def upsert_current_network_profile(
    snapshot: Optional[NetworkSnapshot] = None,
    trust_label: str = TRUST_UNKNOWN,
    notes: str = "",
) -> Tuple[KnownNetworkProfile, List[KnownNetworkProfile]]:
    """
    Create or update the profile for the current network.

    Returns:
        matched_or_created_profile, all_profiles
    """

    identity = build_current_network_identity(snapshot)
    profiles = load_network_profiles()

    match, _score = find_best_profile_match(identity, profiles)

    if match is None:
        profile = create_profile_from_identity(
            identity=identity,
            trust_label=trust_label,
            notes=notes,
        )
        profiles.append(profile)

    else:
        profile = update_profile_from_identity(match, identity)

        # Only update trust label when explicitly provided as something other than unknown.
        if trust_label in VALID_TRUST_LABELS and trust_label != TRUST_UNKNOWN:
            profile.trust_label = trust_label

        if notes:
            profile.notes = notes

    save_network_profiles(profiles)

    return profile, profiles


def set_profile_trust_label(
    profile_id: str,
    trust_label: str,
) -> bool:
    """
    Update trust label for a saved profile.
    """

    if trust_label not in VALID_TRUST_LABELS:
        return False

    profiles = load_network_profiles()

    changed = False

    for profile in profiles:
        if profile.profile_id == profile_id:
            profile.trust_label = trust_label
            changed = True
            break

    if changed:
        save_network_profiles(profiles)

    return changed


def forget_profile(profile_id: str) -> bool:
    """
    Delete a saved profile.
    """

    profiles = load_network_profiles()
    new_profiles = [profile for profile in profiles if profile.profile_id != profile_id]

    if len(new_profiles) == len(profiles):
        return False

    save_network_profiles(new_profiles)
    return True


# ============================================================
# Findings / Evaluation
# ============================================================

def evaluate_current_network_profile(
    snapshot: Optional[NetworkSnapshot] = None,
    auto_save_seen: bool = True,
) -> NetworkProfileResult:
    """
    Evaluate current network against known profiles.
    """

    identity = build_current_network_identity(snapshot)
    profiles = load_network_profiles()

    matched_profile, score = find_best_profile_match(identity, profiles)

    findings: List[NetworkProfileFinding] = []

    if matched_profile is None:
        findings.append(
            NetworkProfileFinding(
                severity="warning",
                title="Unknown network detected",
                details=(
                    f"ClearNet has not seen this network before. "
                    f"Network name: {identity.network_name or 'Unknown'}. "
                    f"Gateway: {identity.gateway_ip or 'Unknown'}."
                ),
                recommendation=(
                    "Treat unknown networks with caution. If this is a trusted network, "
                    "mark it as trusted after confirming the router/gateway is expected."
                ),
                trust_label=TRUST_UNKNOWN,
            )
        )

        if auto_save_seen:
            profile = create_profile_from_identity(identity, trust_label=TRUST_UNKNOWN)
            profiles.append(profile)
            matched_profile = profile
            save_network_profiles(profiles)

    else:
        findings.extend(compare_identity_to_profile(identity, matched_profile, score))

        if auto_save_seen:
            update_profile_from_identity(matched_profile, identity)
            save_network_profiles(profiles)

    return NetworkProfileResult(
        current_identity=identity,
        matched_profile=matched_profile,
        findings=findings,
        profiles=profiles,
    )


def compare_identity_to_profile(
    identity: CurrentNetworkIdentity,
    profile: KnownNetworkProfile,
    score: int,
) -> List[NetworkProfileFinding]:
    """
    Compare current identity to a matched known profile.
    """

    findings: List[NetworkProfileFinding] = []

    trust = profile.trust_label or TRUST_UNKNOWN

    findings.append(
        NetworkProfileFinding(
            severity="info",
            title="Known network matched",
            details=(
                f"Matched profile '{profile.display_name or profile.profile_id}' "
                f"with score {score}. Trust label: {trust}."
            ),
            recommendation="No action needed if this network is expected.",
            profile_id=profile.profile_id,
            trust_label=trust,
        )
    )

    # Fingerprint reverification.
    #
    # This is the strongest signal we have for distinguishing a network we
    # know from a network that merely shares a name. A stored profile with
    # an empty fingerprint is one that predates this feature and will get
    # backfilled on this sighting (handled in update_profile_from_identity).
    stored_fp = profile.fingerprint or {}

    # If the stored profile has no fingerprint yet, derive one from its
    # existing fields so we still get *some* baseline comparison rather
    # than silently skipping it.
    if not stored_fp:
        stored_fp = fingerprint_from_profile(profile)

    current_fp = identity.fingerprint or fingerprint_from_identity(identity)

    fp_result = compare_fingerprints(current_fp, stored_fp)
    verdict = fp_result["verdict"]

    if verdict == VERDICT_MISMATCH:
        # Strong evil-twin signal. Critical structural fields have changed
        # while the network name/SSID still matched well enough to land on
        # this profile.
        diff_text = format_fingerprint_diff(
            current_fp, stored_fp, fp_result["differs"]
        )

        findings.append(
            NetworkProfileFinding(
                severity="high",
                title="Network fingerprint mismatch (possible evil twin)",
                details=(
                    f"The network name matched profile '{profile.display_name or profile.profile_id}', "
                    f"but multiple structural identifiers differ from what ClearNet recorded "
                    f"the last time it saw this network. Differing fields: "
                    f"{', '.join(fp_result['differs'])}.\n"
                    f"{diff_text}"
                ),
                recommendation=(
                    "Treat this network with caution. A matching name with a different "
                    "gateway and MAC can mean a legitimate hardware replacement, but it "
                    "can also mean a hostile access point impersonating a trusted network. "
                    "If you replaced the router yourself, refresh the profile fingerprint. "
                    "Otherwise, do not transmit sensitive traffic on this network."
                ),
                profile_id=profile.profile_id,
                trust_label=trust,
            )
        )

    elif verdict == VERDICT_DRIFT:
        diff_text = format_fingerprint_diff(
            current_fp, stored_fp, fp_result["differs"]
        )

        findings.append(
            NetworkProfileFinding(
                severity="low",
                title="Network fingerprint drift",
                details=(
                    f"The current network mostly matches profile "
                    f"'{profile.display_name or profile.profile_id}', but some details "
                    f"differ from what was recorded previously. Differing fields: "
                    f"{', '.join(fp_result['differs'])}.\n"
                    f"{diff_text}"
                ),
                recommendation=(
                    "Drift can happen normally with mesh networks, extenders, DHCP renewals, "
                    "or DNS changes pushed by the router. If the change is expected, you can "
                    "refresh the fingerprint to make this the new baseline."
                ),
                profile_id=profile.profile_id,
                trust_label=trust,
            )
        )

    # Same friendly name but changed BSSID.
    if identity.ssid and profile.known_bssids:
        current_bssid = normalize_mac(identity.bssid)

        if current_bssid and current_bssid not in profile.known_bssids:
            severity = "warning"

            if trust == TRUST_TRUSTED:
                severity = "warning"

            findings.append(
                NetworkProfileFinding(
                    severity=severity,
                    title="Network name matched but BSSID changed",
                    details=(
                        f"The SSID/name appears known, but the Wi-Fi BSSID changed. "
                        f"Current BSSID: {current_bssid}. Known BSSIDs: {', '.join(profile.known_bssids)}."
                    ),
                    recommendation=(
                        "This can happen with mesh networks, extenders, or a new router, "
                        "but it can also indicate an evil twin hotspot. Confirm this access point is expected."
                    ),
                    profile_id=profile.profile_id,
                    trust_label=trust,
                )
            )

    # Gateway MAC changed.
    if identity.gateway_mac and profile.known_gateway_macs:
        current_gateway_mac = normalize_mac(identity.gateway_mac)

        if current_gateway_mac and current_gateway_mac not in profile.known_gateway_macs:
            findings.append(
                NetworkProfileFinding(
                    severity="warning",
                    title="Gateway MAC address changed",
                    details=(
                        f"The current gateway MAC is {current_gateway_mac}, but known gateway MACs are: "
                        f"{', '.join(profile.known_gateway_macs)}."
                    ),
                    recommendation=(
                        "A changed gateway can be normal after router replacement or hotspot changes, "
                        "but on an untrusted network it may deserve review."
                    ),
                    profile_id=profile.profile_id,
                    trust_label=trust,
                )
            )

    # Public or unknown trust labels.
    if trust in {TRUST_PUBLIC, TRUST_UNKNOWN}:
        findings.append(
            NetworkProfileFinding(
                severity="warning" if trust == TRUST_UNKNOWN else "info",
                title="Network should be treated cautiously",
                details=(
                    f"This network profile has trust label '{trust}'. "
                    f"Network category reported by system: {identity.network_category}."
                ),
                recommendation=(
                    "On public or unknown networks, review broadly listening services such as SMB, RPC, "
                    "remote access, development servers, and P2P listeners."
                ),
                profile_id=profile.profile_id,
                trust_label=trust,
            )
        )

    # System says Public but profile marked trusted.
    if trust == TRUST_TRUSTED and normalize_text(identity.network_category) == "public":
        findings.append(
            NetworkProfileFinding(
                severity="warning",
                title="Trusted profile is currently marked Public by Windows",
                details=(
                    "ClearNet profile is trusted, but Windows reports the current network category as Public."
                ),
                recommendation=(
                    "Confirm whether this is really a trusted network. If it is, you may choose to change "
                    "the Windows network profile to Private. If not, change the ClearNet trust label."
                ),
                profile_id=profile.profile_id,
                trust_label=trust,
            )
        )

    return findings


# ============================================================
# Formatting
# ============================================================

def current_network_identity_to_text(identity: CurrentNetworkIdentity) -> str:
    """
    Format current network identity.
    """

    lines: List[str] = []

    lines.append("Current Network Identity")
    lines.append("=" * 60)
    lines.append(f"Detected at: {identity.detected_at}")
    lines.append(f"Network name: {identity.network_name or 'Unknown'}")
    lines.append(f"SSID: {identity.ssid or 'Unknown'}")
    lines.append(f"BSSID: {identity.bssid or 'Unknown'}")
    lines.append(f"Network category: {identity.network_category or 'Unknown'}")
    lines.append(f"Interface alias: {identity.interface_alias or 'Unknown'}")
    lines.append(f"Interface index: {identity.interface_index or 'Unknown'}")
    lines.append(f"Gateway IP: {identity.gateway_ip or 'Unknown'}")
    lines.append(f"Gateway MAC: {identity.gateway_mac or 'Unknown'}")
    lines.append(f"DNS servers: {', '.join(identity.dns_servers) if identity.dns_servers else 'None found'}")
    lines.append(f"Local IPs: {', '.join(identity.local_ips) if identity.local_ips else 'None found'}")

    return "\n".join(lines)


def profile_to_text(profile: KnownNetworkProfile) -> str:
    """
    Format one known network profile.
    """

    lines: List[str] = []

    lines.append(profile.display_name or profile.profile_id or "Unknown Profile")
    lines.append("-" * 60)
    lines.append(f"Profile ID: {profile.profile_id}")
    lines.append(f"Trust label: {profile.trust_label}")
    lines.append(f"Network category: {profile.network_category}")
    lines.append(f"Network name: {profile.network_name or 'Unknown'}")
    lines.append(f"SSID: {profile.ssid or 'Unknown'}")
    lines.append(f"BSSID: {profile.bssid or 'Unknown'}")
    lines.append(f"Known BSSIDs: {', '.join(profile.known_bssids) if profile.known_bssids else 'None'}")
    lines.append(f"Gateway IP: {profile.gateway_ip or 'Unknown'}")
    lines.append(f"Gateway MAC: {profile.gateway_mac or 'Unknown'}")
    lines.append(f"Known gateway MACs: {', '.join(profile.known_gateway_macs) if profile.known_gateway_macs else 'None'}")
    lines.append(f"DNS servers: {', '.join(profile.dns_servers) if profile.dns_servers else 'None'}")
    lines.append(f"Local IP prefixes: {', '.join(profile.local_ip_prefixes) if profile.local_ip_prefixes else 'None'}")
    lines.append(f"First seen: {profile.first_seen}")
    lines.append(f"Last seen: {profile.last_seen}")
    lines.append(f"Seen count: {profile.seen_count}")

    if profile.notes:
        lines.append(f"Notes: {profile.notes}")

    return "\n".join(lines)


def findings_to_text(findings: List[NetworkProfileFinding]) -> str:
    """
    Format profile findings.
    """

    if not findings:
        return "No network profile findings."

    lines: List[str] = []

    lines.append("Network Profile Findings")
    lines.append("=" * 60)

    for index, finding in enumerate(findings, start=1):
        lines.append(f"{index}. [{finding.severity.upper()}] {finding.title}")
        lines.append(f"   Details: {finding.details}")
        lines.append(f"   Recommendation: {finding.recommendation}")

        if finding.trust_label:
            lines.append(f"   Trust label: {finding.trust_label}")

        if finding.profile_id:
            lines.append(f"   Profile ID: {finding.profile_id}")

        lines.append("")

    return "\n".join(lines).strip()


def network_profile_result_to_text(result: NetworkProfileResult) -> str:
    """
    Format full network profile evaluation result.
    """

    lines: List[str] = []

    lines.append(current_network_identity_to_text(result.current_identity))
    lines.append("")
    lines.append(findings_to_text(result.findings))

    if result.matched_profile:
        lines.append("")
        lines.append("Matched Profile")
        lines.append("=" * 60)
        lines.append(profile_to_text(result.matched_profile))

    return "\n".join(lines).strip()


def profiles_list_to_text(profiles: List[KnownNetworkProfile]) -> str:
    """
    Format all profiles.
    """

    if not profiles:
        return "No known network profiles saved yet."

    lines: List[str] = []

    lines.append("Known Network Profiles")
    lines.append("=" * 60)

    for index, profile in enumerate(profiles, start=1):
        lines.append(f"{index}. {profile.display_name or profile.profile_id}")
        lines.append(f"   Profile ID: {profile.profile_id}")
        lines.append(f"   Trust label: {profile.trust_label}")
        lines.append(f"   Network category: {profile.network_category}")
        lines.append(f"   Gateway: {profile.gateway_ip or 'Unknown'} / {profile.gateway_mac or 'Unknown'}")
        lines.append(f"   Seen: {profile.seen_count} time(s)")
        lines.append(f"   Last seen: {profile.last_seen}")
        lines.append("")

    return "\n".join(lines).strip()


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    print("Running ClearNet network profile check.")
    print()

    try:
        from snapshot_engine import create_snapshot
    except Exception:
        create_snapshot = None

    snapshot = create_snapshot() if create_snapshot else None

    result = evaluate_current_network_profile(snapshot=snapshot, auto_save_seen=True)

    print(network_profile_result_to_text(result))