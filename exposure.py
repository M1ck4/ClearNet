"""
ClearNet - exposure.py

This file analyzes the local machine's network exposure.

The snapshot engine captures listening ports.
The exposure engine interprets those ports and turns them into clear,
defensive findings.

This module answers:

"What is my machine exposing to the local network?"

It checks for:

- listening ports
- risky/common services
- services bound to all interfaces
- localhost-only services
- Windows sharing-related ports
- Windows dynamic RPC/service ports
- Windows Delivery Optimization
- common Windows system service listeners
- Remote Desktop
- SSH
- Telnet
- ADB over TCP
- database services
- development web servers
- Docker API
- known local application services
- broad bind addresses such as 0.0.0.0 or ::

No exploit logic is used.
No remote attack behaviour is used.
This is local defensive awareness only.

Design goal:

ClearNet should avoid shouting about normal Windows background noise.
It should group duplicated IPv4/IPv6 bindings, label common Windows ports,
detect the Windows network profile, and adjust severity based on context.

Example:

SMB on a trusted private network is worth reviewing.
SMB on a public network deserves stronger attention.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import subprocess
from pathlib import Path
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from config import (
    COMMON_PORT_LABELS,
    get_common_port_label,
    get_risky_port_reason,
)

from models import (
    ExposureFinding,
    ListeningPort,
    NetworkSnapshot,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_WARNING,
    SEVERITY_HIGH,
)


# ============================================================
# Exposure Categories
# ============================================================

REMOTE_ACCESS_PORTS = {
    22: "SSH",
    23: "Telnet",
    3389: "Remote Desktop",
    5900: "VNC",
}

WINDOWS_SHARING_PORTS = {
    135: "Windows RPC",
    137: "NetBIOS Name Service",
    138: "NetBIOS Datagram",
    139: "NetBIOS Session",
    445: "SMB / Windows File Sharing",
}

DATABASE_PORTS = {
    1433: "Microsoft SQL Server",
    1521: "Oracle Database",
    3306: "MySQL / MariaDB",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

DEVELOPMENT_PORTS = {
    3000: "Development Web Server",
    5000: "Flask / Development Web Server",
    8000: "Development Web Server",
    8080: "HTTP Alternate / Proxy / Development Server",
    8443: "HTTPS Alternate",
    9000: "Development / Admin Service",
}

HIGH_ATTENTION_PORTS = {
    23: "Telnet is insecure and should usually be disabled.",
    2375: "Docker API without TLS can be dangerous if reachable.",
    5555: "ADB over TCP can allow device control if exposed.",
}

P2P_PROCESS_NAMES = {
    "tixati.exe": "P2P / Torrent Client",
    "qbittorrent.exe": "P2P / Torrent Client",
    "utorrent.exe": "P2P / Torrent Client",
    "bittorrent.exe": "P2P / Torrent Client",
    "transmission.exe": "P2P / Torrent Client",
    "deluge.exe": "P2P / Torrent Client",
}

KNOWN_LOCAL_PROCESS_LABELS = {
    "code.exe": "VS Code Local Service",
    "onedrive.sync.service.exe": "OneDrive Local Sync Service",
    "onedrive.exe": "OneDrive Local Sync Service",
    "nahimicservice.exe": "Nahimic Audio Local Service",
    "jhi_service.exe": "Intel Dynamic Application Loader / JHI Service",
}

WINDOWS_SYSTEM_PROCESS_NAMES = {
    "system",
    "svchost.exe",
    "services.exe",
    "lsass.exe",
    "wininit.exe",
    "spoolsv.exe",
}

WINDOWS_DYNAMIC_PORT_MIN = 49152
WINDOWS_DYNAMIC_PORT_MAX = 65535

WINDOWS_KNOWN_SYSTEM_PORTS = {
    5040: "Windows System Service Listener",
    7680: "Windows Delivery Optimization",
}

BROAD_BIND_ADDRESSES = {
    "0.0.0.0",
    "::",
    "[::]",
    "*",
}

LOCALHOST_PREFIXES = (
    "127.",
)

LOCALHOST_EXACT = {
    "localhost",
    "::1",
    "[::1]",
}


# ============================================================
# Internal Group Model
# ============================================================

@dataclass
class PortExposureGroup:
    """
    A grouped view of one logical listening service.

    Windows often shows both IPv4 and IPv6 bindings for the same service:

        0.0.0.0:445
        :::445

    ClearNet treats those as one logical finding instead of two separate
    problems.
    """

    protocol: str = "TCP"
    port: int = 0
    process_name: str = ""
    process_id: Optional[int] = None
    service_label: str = ""
    risk_note: str = ""
    bindings: List[ListeningPort] = field(default_factory=list)

    def addresses(self) -> List[str]:
        values: List[str] = []

        for item in self.bindings:
            address = item.local_address or ""

            if address not in values:
                values.append(address)

        return values

    def binding_text(self) -> str:
        parts: List[str] = []

        for item in self.bindings:
            address = item.local_address or "unknown address"
            proto = item.protocol or self.protocol or "TCP"
            parts.append(f"{proto} {address}:{item.port}")

        return ", ".join(parts)

    def has_broad_bind(self) -> bool:
        return any(is_broad_bind(item.local_address) for item in self.bindings)

    def has_localhost_bind(self) -> bool:
        return any(is_localhost_bind(item.local_address) for item in self.bindings)

    def has_specific_lan_bind(self) -> bool:
        return any(is_specific_lan_bind(item.local_address) for item in self.bindings)

    def only_localhost(self) -> bool:
        if not self.bindings:
            return False

        return all(is_localhost_bind(item.local_address) for item in self.bindings)


@dataclass
class ExposureContext:
    """
    Context about the current network environment.

    This lets ClearNet judge exposure more intelligently.
    SMB on a private trusted network is different from SMB on public Wi-Fi.

    Trust fields are populated from network_profiles.get_current_trust_context
    when a snapshot is analysed. They default to "unknown" so older callers
    that build an ExposureContext directly still work.
    """

    network_category: str = "Unknown"
    network_name: str = ""
    firewall_profile: str = "Unknown"
    firewall_enabled: Optional[bool] = None

    # ClearNet's own trust label for this network (separate from Windows'
    # public/private/domain category). One of TRUST_TRUSTED, TRUST_KNOWN,
    # TRUST_PUBLIC, TRUST_UNKNOWN, TRUST_SUSPICIOUS, TRUST_IGNORED, or "".
    trust_label: str = ""

    # Fingerprint verdict from network_profiles. One of "first_seen",
    # "match", "drift", "mismatch", or "". A "mismatch" invalidates the
    # trust label — we can't trust a network we can't verify.
    fingerprint_verdict: str = ""

    def is_public(self) -> bool:
        return self.network_category.lower() == "public"

    def is_private(self) -> bool:
        return self.network_category.lower() == "private"

    def is_domain(self) -> bool:
        return self.network_category.lower() == "domainauthenticated"

    def profile_label(self) -> str:
        if self.network_category:
            return self.network_category

        return "Unknown"

    # ---------- Trust-aware helpers ----------

    def is_trust_verified(self) -> bool:
        """
        True when the stored trust label can be relied on — i.e. we have a
        match or only minor drift against the stored fingerprint.

        A fingerprint mismatch (or no fingerprint comparison at all) means
        we should not treat the trust label as authoritative.
        """

        return self.fingerprint_verdict in {"match", "drift"}

    def is_trusted(self) -> bool:
        """
        True when the user has explicitly trusted this network AND the
        fingerprint verifies it.
        """

        return (
            self.trust_label in {"trusted", "known"}
            and self.is_trust_verified()
        )

    def is_suspicious(self) -> bool:
        """
        True when the network is explicitly flagged suspicious, or when
        the fingerprint mismatches a profile we thought we knew.
        """

        if self.trust_label == "suspicious":
            return True

        if self.fingerprint_verdict == "mismatch":
            return True

        return False

    def is_unverified_public(self) -> bool:
        """
        True when there is no positive trust signal — we're either on an
        unknown network or one explicitly marked public.
        """

        if self.trust_label in {"public", "unknown", ""}:
            return True

        return not self.is_trust_verified()

    def firewall_is_enabled(self) -> bool:
        """
        True only when the matching Windows Firewall profile is known enabled.
        """

        return self.firewall_enabled is True

    def firewall_is_disabled(self) -> bool:
        """
        True only when the matching Windows Firewall profile is known disabled.
        """

        return self.firewall_enabled is False

    def firewall_state_text(self) -> str:
        """
        Short human-readable firewall context for exposure output.
        """

        profile = self.firewall_profile or self.profile_label() or "Unknown"

        if self.firewall_enabled is True:
            return f"{profile} firewall profile appears enabled"

        if self.firewall_enabled is False:
            return f"{profile} firewall profile appears disabled"

        return "Firewall profile state could not be confirmed"


# ============================================================
# Address Helpers
# ============================================================

def clean_address(address: str) -> str:
    """
    Normalize an address for comparison.
    """

    return (address or "").strip().lower()


def clean_process_name(process_name: str) -> str:
    """
    Normalize a process name for comparison.
    """

    return (process_name or "").strip().lower()


def is_broad_bind(address: str) -> bool:
    """
    Return True if a service is bound to all interfaces.

    Examples:
    - 0.0.0.0
    - ::
    - *
    """

    return clean_address(address) in BROAD_BIND_ADDRESSES


def is_localhost_bind(address: str) -> bool:
    """
    Return True if a service is bound only to localhost.
    """

    clean = clean_address(address)

    if clean in LOCALHOST_EXACT:
        return True

    return any(clean.startswith(prefix) for prefix in LOCALHOST_PREFIXES)


def is_specific_lan_bind(address: str) -> bool:
    """
    Return True if a service appears bound to a specific non-localhost address.

    This is not always dangerous, but it means the service is not localhost-only.
    """

    clean = clean_address(address)

    if not clean:
        return False

    if is_broad_bind(clean):
        return False

    if is_localhost_bind(clean):
        return False

    return True


def describe_group_bind_scope(group: PortExposureGroup) -> str:
    """
    Return a plain-English description of bind scope for a grouped service.

    Important wording rule:
    ClearNet sees local listening state. It should not claim remote exposure
    unless reachability has actually been confirmed.
    """

    if group.has_broad_bind():
        return (
            "Binding scope: Broad listener. ClearNet observed this service listening "
            "on all local interfaces, but remote reachability has not been confirmed."
        )

    if group.only_localhost():
        return (
            "Binding scope: Localhost only. This service is usually reachable only "
            "from this machine."
        )

    if group.has_specific_lan_bind():
        return (
            "Binding scope: Specific local address. This service is not localhost-only, "
            "but remote reachability still depends on firewall and network rules."
        )

    return "Binding scope: Could not be clearly determined."


def reachability_context_for_group(group: PortExposureGroup, context: ExposureContext) -> str:
    """
    Return the practical reachability interpretation for one grouped listener.

    This is deliberately conservative. Local listening/binding is not the same
    thing as confirmed remote reachability.
    """

    category = get_port_category(group)

    if group.only_localhost():
        return "Reachability: Localhost only, remote reachability is unlikely."

    if group.has_broad_bind() or group.has_specific_lan_bind():
        if (
            context.is_public()
            and context.firewall_is_enabled()
            and category in {"windows_sharing", "windows_known_system", "windows_dynamic_rpc"}
        ):
            return (
                "Reachability: Broad or LAN-bound locally, but the active Public Windows "
                "Firewall profile appears enabled, so inbound Windows service access is "
                "likely blocked unless custom allow rules exist."
            )

        if context.firewall_is_enabled():
            return (
                "Reachability: Broad or LAN-bound locally. Remote reachability is not "
                "confirmed; the active Windows Firewall profile appears enabled and may "
                "block inbound access."
            )

        if context.firewall_is_disabled():
            return (
                "Reachability: Broad or LAN-bound locally and the matching Windows Firewall "
                "profile appears disabled. Other devices may be able to reach this service "
                "if the network path allows it."
            )

        return (
            "Reachability: Broad or LAN-bound locally. Remote reachability is not confirmed; "
            "firewall state could not be confirmed."
        )

    return "Reachability: Local listening was observed, but network reachability is unknown."


# ============================================================
# Network Context Detection
# ============================================================

def run_local_command(command: List[str], timeout: int = 8) -> str:
    """
    Run a local command and return stdout/stderr as text.

    This is used only for defensive local context checks.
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


def get_windows_network_profile() -> ExposureContext:
    """
    Detect the active Windows network profile.

    Uses PowerShell Get-NetConnectionProfile when available.

    Typical NetworkCategory values:
    - Private
    - Public
    - DomainAuthenticated
    """

    if platform.system().lower() != "windows":
        return ExposureContext(network_category="Unknown")

    command = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        (
            "Get-NetConnectionProfile | "
            "Select-Object -First 1 Name,NetworkCategory | "
            "ConvertTo-Json -Compress"
        ),
    ]

    output = run_local_command(command)

    context = ExposureContext(network_category="Unknown")

    if not output:
        return context

    name_match = re.search(r'"Name"\s*:\s*"([^"]*)"', output)
    category_match = re.search(r'"NetworkCategory"\s*:\s*"([^"]*)"', output)

    if name_match:
        context.network_name = name_match.group(1)

    if category_match:
        context.network_category = category_match.group(1)

    return context


def enrich_context_with_firewall(
    snapshot: NetworkSnapshot,
    context: ExposureContext,
) -> ExposureContext:
    """
    Use snapshot firewall information to estimate whether the matching profile is enabled.
    """

    if not snapshot or not snapshot.firewall or not snapshot.firewall.profiles:
        return context

    wanted = context.network_category.lower()

    profile_name_map = {
        "private": "private",
        "public": "public",
        "domainauthenticated": "domain",
    }

    wanted_profile = profile_name_map.get(wanted, "")

    for profile in snapshot.firewall.profiles:
        profile_name = (profile.name or "").lower()

        if wanted_profile and wanted_profile in profile_name:
            context.firewall_profile = profile.name
            context.firewall_enabled = profile.enabled
            return context

    return context


def detect_exposure_context(snapshot: NetworkSnapshot) -> ExposureContext:
    """
    Detect the current network exposure context.
    """

    context = get_windows_network_profile()
    context = enrich_context_with_firewall(snapshot, context)
    context = enrich_context_with_trust(snapshot, context)
    return context


def enrich_context_with_trust(
    snapshot: NetworkSnapshot,
    context: ExposureContext,
) -> ExposureContext:
    """
    Populate the trust label and fingerprint verdict from network_profiles.

    Done as a defensive import so a broken or missing network_profiles module
    can never block exposure analysis.
    """

    try:
        from network_profiles import get_current_trust_context  # type: ignore
    except Exception:
        return context

    try:
        trust_ctx = get_current_trust_context(snapshot)
    except Exception:
        return context

    context.trust_label = trust_ctx.trust_label or ""
    context.fingerprint_verdict = trust_ctx.fingerprint_verdict or ""

    # Backfill the network_name when Windows didn't tell us one but our
    # profile match did.
    if not context.network_name and trust_ctx.network_name:
        context.network_name = trust_ctx.network_name

    return context


def context_sentence(context: ExposureContext) -> str:
    """
    Return a readable context sentence for findings.
    """

    parts: List[str] = []

    parts.append(f"Windows network profile: {context.profile_label()}.")

    if context.network_name:
        parts.append(f"Network name: {context.network_name}.")

    if context.firewall_enabled is True:
        parts.append("Matching Windows Firewall profile appears enabled.")

    elif context.firewall_enabled is False:
        parts.append("Matching Windows Firewall profile appears disabled.")

    else:
        parts.append("Firewall profile state could not be confirmed.")

    # Add ClearNet's own trust state when we have something to say.
    if context.trust_label:
        if context.fingerprint_verdict == "mismatch":
            parts.append(
                f"ClearNet trust label: {context.trust_label}, but the network "
                f"fingerprint does not match the stored profile, so this label "
                f"is being treated as unverified."
            )

        elif context.fingerprint_verdict == "drift":
            parts.append(
                f"ClearNet trust label: {context.trust_label} (minor fingerprint drift)."
            )

        elif context.fingerprint_verdict == "match":
            parts.append(f"ClearNet trust label: {context.trust_label} (fingerprint verified).")

        else:
            parts.append(f"ClearNet trust label: {context.trust_label}.")

    return " ".join(parts)


# ============================================================
# Port and Process Classification
# ============================================================

def is_windows_dynamic_rpc_port(port: int, process_name: str) -> bool:
    """
    Identify likely Windows dynamic RPC/service ports.
    """

    process = clean_process_name(process_name)

    if not (WINDOWS_DYNAMIC_PORT_MIN <= int(port or 0) <= WINDOWS_DYNAMIC_PORT_MAX):
        return False

    return process in WINDOWS_SYSTEM_PROCESS_NAMES


def is_windows_known_system_port(port: int, process_name: str) -> bool:
    """
    Identify known Windows system listener ports.
    """

    process = clean_process_name(process_name)

    if int(port or 0) not in WINDOWS_KNOWN_SYSTEM_PORTS:
        return False

    return process in WINDOWS_SYSTEM_PROCESS_NAMES


def is_p2p_process(process_name: str) -> bool:
    """
    Return True if process appears to be a known P2P/torrent client.
    """

    return clean_process_name(process_name) in P2P_PROCESS_NAMES


def get_known_process_label(process_name: str) -> str:
    """
    Return a known process label if available.
    """

    process = clean_process_name(process_name)

    if process in P2P_PROCESS_NAMES:
        return P2P_PROCESS_NAMES[process]

    if process in KNOWN_LOCAL_PROCESS_LABELS:
        return KNOWN_LOCAL_PROCESS_LABELS[process]

    return ""


def get_effective_service_label(group: PortExposureGroup) -> str:
    """
    Return the best service label for a group.
    """

    process_label = get_known_process_label(group.process_name)

    if process_label:
        return process_label

    if is_windows_known_system_port(group.port, group.process_name):
        return WINDOWS_KNOWN_SYSTEM_PORTS[int(group.port)]

    if is_windows_dynamic_rpc_port(group.port, group.process_name):
        return "Windows Dynamic RPC / Service Port"

    if group.service_label and group.service_label != "Unknown Service":
        return group.service_label

    label = get_common_port_label(group.port)

    if label and label != "Unknown Service":
        return label

    return "Unknown Service"


def get_port_category(group: PortExposureGroup) -> str:
    """
    Return a rough defensive category for a grouped port.
    """

    port = int(group.port or 0)

    if port in HIGH_ATTENTION_PORTS:
        return "high_attention"

    if port in REMOTE_ACCESS_PORTS:
        return "remote_access"

    if port in WINDOWS_SHARING_PORTS:
        return "windows_sharing"

    if is_windows_known_system_port(port, group.process_name):
        return "windows_known_system"

    if is_windows_dynamic_rpc_port(port, group.process_name):
        return "windows_dynamic_rpc"

    if is_p2p_process(group.process_name):
        return "p2p"

    if port in DATABASE_PORTS:
        return "database"

    if get_known_process_label(group.process_name):
        return "known_local_app"

    if port in DEVELOPMENT_PORTS:
        return "development"

    if port in COMMON_PORT_LABELS:
        return "known_service"

    return "unknown"


def category_label(category: str) -> str:
    """
    Human readable category label.
    """

    labels = {
        "remote_access": "Remote Access",
        "windows_sharing": "Windows Sharing",
        "windows_known_system": "Windows System Service",
        "windows_dynamic_rpc": "Windows Dynamic Service",
        "database": "Database",
        "development": "Development Service",
        "p2p": "P2P Application",
        "high_attention": "High Attention Service",
        "known_local_app": "Known Local Application",
        "known_service": "Known Service",
        "unknown": "Unknown Service",
    }

    return labels.get(category, "Unknown Service")


# ============================================================
# Grouping and Deduplication
# ============================================================

def group_key(port: ListeningPort) -> Tuple[str, int, str, Optional[int], str]:
    """
    Create a grouping key for deduplicating IPv4/IPv6 bindings.

    Address is intentionally excluded so 0.0.0.0 and :: can collapse into
    one logical finding.
    """

    protocol = (port.protocol or "TCP").upper().strip()
    port_number = int(port.port or 0)
    process_name = clean_process_name(port.process_name)
    process_id = port.process_id
    service_label = port.service_label or get_common_port_label(port_number)

    return protocol, port_number, process_name, process_id, service_label


def group_listening_ports(ports: List[ListeningPort]) -> List[PortExposureGroup]:
    """
    Group ListeningPort objects into logical exposure groups.
    """

    groups: Dict[Tuple[str, int, str, Optional[int], str], PortExposureGroup] = {}

    for port in ports:
        key = group_key(port)

        protocol, port_number, _process_name, process_id, service_label = key

        if key not in groups:
            groups[key] = PortExposureGroup(
                protocol=protocol,
                port=port_number,
                process_name=port.process_name or "",
                process_id=process_id,
                service_label=service_label,
                risk_note=port.risk_note or get_risky_port_reason(port_number) or "",
                bindings=[],
            )

        groups[key].bindings.append(port)

    result = list(groups.values())
    result.sort(key=lambda item: (item.port, item.process_name.lower(), item.protocol))
    return result


# ============================================================
# Recommendation Logic
# ============================================================

def default_recommendation_for_group(
    group: PortExposureGroup,
    context: Optional[ExposureContext] = None,
) -> str:
    """
    Return a defensive recommendation for a grouped service.
    """

    context = context or ExposureContext()

    port = int(group.port or 0)
    category = get_port_category(group)

    if port == 23:
        return (
            "Telnet is insecure because it does not protect traffic properly. "
            "Disable it unless you have a specific isolated lab reason to use it."
        )

    if port == 5555:
        return (
            "ADB over TCP should not be exposed unless you intentionally enabled it. "
            "Disable wireless debugging or restrict the device if this is unexpected."
        )

    if port == 2375:
        return (
            "Docker API on this port is risky without TLS. Disable it, bind it to "
            "localhost, or protect it with proper access controls."
        )

    if category == "remote_access":
        return (
            "Remote access services should only be enabled intentionally. "
            "Use strong authentication and keep them blocked on untrusted networks."
        )

    if category == "windows_sharing":
        if context.is_private() or context.is_domain():
            return (
                "Windows sharing services can be normal on trusted private networks. "
                "Keep Windows Firewall enabled and avoid using this network profile on public Wi-Fi."
            )

        if context.is_public():
            return (
                "Windows sharing services should not usually be exposed on a public network. "
                "Consider switching the network profile to Private only if this is your trusted network, "
                "or disable File and Printer Sharing for public networks."
            )

        return (
            "Windows sharing services are common on trusted private networks, "
            "but should not be exposed on public or untrusted networks. "
            "Check your Windows network profile and firewall rules."
        )

    if category == "windows_known_system":
        if port == 7680:
            return (
                "This is commonly associated with Windows Delivery Optimization, "
                "which can use peer delivery for Windows and Microsoft Store updates. "
                "It is usually normal on Windows. Review Delivery Optimization settings "
                "if you do not want peer update sharing."
            )

        return (
            "This appears to be a Windows system service listener. It is usually normal, "
            "but review it if you are on a public or untrusted network, or if Windows Firewall is disabled."
        )

    if category == "windows_dynamic_rpc":
        return (
            "This looks like a normal Windows dynamic RPC or service port. "
            "It is usually expected on Windows. Review it mainly if you are on a public "
            "or untrusted network, or if Windows Firewall is disabled."
        )

    if category == "database":
        return (
            "Database services should usually be bound to localhost or restricted "
            "with firewall rules unless you intentionally need network access."
        )

    if category == "development":
        if group.has_broad_bind():
            return (
                "Development servers often do not have production-grade security. "
                "Bind this service to localhost unless other devices need to access it."
            )

        return (
            "Development services are common during coding. Confirm this is expected "
            "and avoid exposing it on untrusted networks."
        )

    if category == "p2p":
        return (
            "This appears to be a P2P or torrent client listening for connections. "
            "This can be normal if the app is running intentionally. Review the app's "
            "listening port, firewall rules, and whether you want it reachable from the network."
        )

    if category == "known_local_app":
        if group.only_localhost():
            return (
                "This looks like a known local application service bound to localhost. "
                "It is usually only reachable from this machine."
            )

        return (
            "This looks like a known application service. Confirm it is expected and "
            "check whether it should be reachable from other devices."
        )

    if group.only_localhost():
        return (
            "This service is local-only. It is usually not reachable from other devices. "
            "Review only if you do not recognize the process."
        )

    if group.has_broad_bind():
        return (
            "Confirm this service is expected. ClearNet has observed a broad local bind, "
            "not confirmed remote reachability. Firewall rules decide whether other devices can reach it."
        )

    return (
        "Confirm this listening service is expected. If it is not needed, close the "
        "application or disable the service."
    )


# ============================================================
# Severity Logic
# ============================================================

def severity_for_group(
    group: PortExposureGroup,
    context: Optional[ExposureContext] = None,
) -> str:
    """
    Decide severity from service type, bind scope, and network context,
    then apply ClearNet's trust-aware adjustments on top.

    This is the public entry point. The base decision lives in
    _base_severity_for_group; this wrapper layers trust on top.
    """

    context = context or ExposureContext()

    base = _base_severity_for_group(group, context)
    return _apply_trust_adjustment(base, group, context)


def _base_severity_for_group(
    group: PortExposureGroup,
    context: Optional[ExposureContext] = None,
) -> str:
    """
    Decide severity from service type, bind scope, and network context.
    """

    context = context or ExposureContext()

    port = int(group.port or 0)
    category = get_port_category(group)

    broad = group.has_broad_bind()
    lan_bound = group.has_specific_lan_bind()
    localhost_only = group.only_localhost()

    firewall_disabled = context.firewall_enabled is False
    public_network = context.is_public()
    private_or_domain = context.is_private() or context.is_domain()

    if localhost_only:
        if port in HIGH_ATTENTION_PORTS:
            return SEVERITY_LOW

        return SEVERITY_INFO

    if port in HIGH_ATTENTION_PORTS:
        if broad or lan_bound:
            return SEVERITY_HIGH

        return SEVERITY_WARNING

    if category == "remote_access":
        if firewall_disabled and (broad or lan_bound):
            return SEVERITY_HIGH

        if broad or lan_bound:
            return SEVERITY_WARNING

        return SEVERITY_LOW

    if category == "windows_sharing":
        if firewall_disabled and (broad or lan_bound):
            return SEVERITY_HIGH

        if public_network and context.firewall_is_enabled() and (broad or lan_bound):
            return SEVERITY_LOW

        if public_network and (broad or lan_bound):
            return SEVERITY_WARNING

        if private_or_domain and (broad or lan_bound):
            return SEVERITY_LOW

        if broad or lan_bound:
            return SEVERITY_WARNING

        return SEVERITY_LOW

    if category == "windows_known_system":
        if public_network and (broad or lan_bound):
            return SEVERITY_LOW

        if private_or_domain:
            return SEVERITY_INFO

        return SEVERITY_LOW

    if category == "windows_dynamic_rpc":
        if public_network and (broad or lan_bound):
            return SEVERITY_LOW

        if private_or_domain:
            return SEVERITY_INFO

        return SEVERITY_LOW

    if category == "database":
        if firewall_disabled and (broad or lan_bound):
            return SEVERITY_HIGH

        if broad or lan_bound:
            return SEVERITY_WARNING

        return SEVERITY_LOW

    if category == "p2p":
        if public_network and (broad or lan_bound):
            return SEVERITY_WARNING

        if broad or lan_bound:
            return SEVERITY_LOW

        return SEVERITY_INFO

    if category == "development":
        if public_network and (broad or lan_bound):
            return SEVERITY_WARNING

        if broad or lan_bound:
            return SEVERITY_LOW

        return SEVERITY_INFO

    if category == "known_local_app":
        if broad or lan_bound:
            return SEVERITY_LOW

        return SEVERITY_INFO

    if group.risk_note:
        if public_network and (broad or lan_bound):
            return SEVERITY_WARNING

        if broad or lan_bound:
            return SEVERITY_LOW

        return SEVERITY_LOW

    if broad:
        if public_network and context.firewall_is_enabled():
            return SEVERITY_LOW

        if public_network:
            return SEVERITY_WARNING

        return SEVERITY_LOW

    return SEVERITY_INFO


# ============================================================
# Trust-Aware Severity Adjustment
# ============================================================

# Severity ladder used for bumping up and down. Lower index = milder.
_SEVERITY_LADDER = [SEVERITY_INFO, SEVERITY_LOW, SEVERITY_WARNING, SEVERITY_HIGH]


def _bump(severity: str, steps: int) -> str:
    """
    Move a severity up (positive steps) or down (negative steps) the ladder.
    Clamps at both ends.
    """

    try:
        index = _SEVERITY_LADDER.index(severity)
    except ValueError:
        index = 0

    new_index = max(0, min(len(_SEVERITY_LADDER) - 1, index + steps))
    return _SEVERITY_LADDER[new_index]


def _apply_trust_adjustment(
    base_severity: str,
    group: PortExposureGroup,
    context: ExposureContext,
) -> str:
    """
    Layer ClearNet's trust-aware adjustment on top of the base severity.

    Rules:
        1. Localhost-only services are never adjusted up. They aren't
           reachable off the box, so trust state is irrelevant.

        2. Fingerprint MISMATCH (possible evil twin) bumps severity up by
           one level on any non-localhost service. Stored trust labels do
           NOT apply when we can't verify which network we're on.

        3. TRUST_SUSPICIOUS bumps any non-localhost service up by one level.

        4. TRUST_TRUSTED or TRUST_KNOWN, with fingerprint verified, can
           de-escalate broad/LAN-bound noisy categories (windows_sharing,
           windows_known_system, windows_dynamic_rpc, known_local_app) by
           one level. Remote access, databases, p2p, and high-attention
           ports are deliberately NOT de-escalated — those deserve attention
           on any network.

        5. TRUST_PUBLIC or TRUST_UNKNOWN with broad/LAN bind can promote
           known-noise services (windows_sharing in particular) when the
           Windows network category didn't already mark this as Public.
           This catches the case where Windows says Private but ClearNet
           knows the network is actually a café you've been to before.
    """

    if group.only_localhost():
        return base_severity

    category = get_port_category(group)
    broad_or_lan = group.has_broad_bind() or group.has_specific_lan_bind()

    # Rule 2 — fingerprint mismatch invalidates any trust.
    if context.fingerprint_verdict == "mismatch":
        if broad_or_lan:
            return _bump(base_severity, +1)
        # Even a localhost-bound service deserves a small bump in the
        # presence of a possible evil twin? No — it's localhost. Skip.
        return base_severity

    # Rule 3 — explicit suspicious label.
    if context.trust_label == "suspicious":
        if broad_or_lan:
            return _bump(base_severity, +1)
        return base_severity

    # Rule 4 — verified trusted/known networks.
    if context.is_trusted():
        forgiving_categories = {
            "windows_sharing",
            "windows_known_system",
            "windows_dynamic_rpc",
            "known_local_app",
        }

        if category in forgiving_categories and broad_or_lan:
            return _bump(base_severity, -1)

        # Don't touch other categories — even on a trusted network we
        # don't want to silently downgrade SSH/RDP/database exposures.
        return base_severity

    # Rule 5 — unverified or public, but Windows didn't say "Public".
    # Only apply this when ClearNet's trust label gives us new information
    # the base logic didn't already consider.
    windows_says_public = context.is_public()
    clearnet_says_unsafe = context.trust_label in {"public", "unknown"}

    if (
        clearnet_says_unsafe
        and not windows_says_public
        and broad_or_lan
        and category in {"windows_sharing", "windows_dynamic_rpc"}
    ):
        return _bump(base_severity, +1)

    return base_severity


# ============================================================
# Finding Creation
# ============================================================

def _representative_binding(group: PortExposureGroup) -> Optional[ListeningPort]:
    """
    Return one representative ListeningPort from the group.

    All bindings in a group share the same PID, so any of them carries the
    same process identity fields. We just take the first non-empty one.
    """

    for binding in group.bindings:
        if binding is not None:
            return binding

    return None


def create_exposure_finding_from_group(
    group: PortExposureGroup,
    context: Optional[ExposureContext] = None,
) -> ExposureFinding:
    """
    Convert a PortExposureGroup into an ExposureFinding.
    """

    context = context or ExposureContext()

    category = get_port_category(group)
    category_name = category_label(category)
    service_label = get_effective_service_label(group)

    risk_note = group.risk_note

    if not risk_note:
        risk_note = get_risky_port_reason(group.port) or ""

    severity = severity_for_group(group, context)
    bind_description = describe_group_bind_scope(group)

    title = f"{category_name}: {service_label} on port {group.port}"

    # Pull richer process identity from the binding's ListeningPort if present.
    rep = _representative_binding(group)

    executable_path = (rep.executable_path or "") if rep is not None else ""
    command_line = (rep.command_line or "") if rep is not None else ""
    username = (rep.username or "") if rep is not None else ""
    parent_process_name = (rep.parent_process_name or "") if rep is not None else ""
    parent_process_id = rep.parent_process_id if rep is not None else None
    process_create_time = (rep.process_create_time or "") if rep is not None else ""
    suspicious_hints: List[str] = list(rep.suspicious_hints) if rep is not None and rep.suspicious_hints else []

    process_text = "unknown process"
    if group.process_name:
        process_text = group.process_name

    if group.process_id is not None:
        process_text = f"{process_text} (PID {group.process_id})"

    details_parts = [
        f"Listening bindings: {group.binding_text()}.",
        f"Service label: {service_label}.",
        f"Process: {process_text}.",
    ]

    if executable_path:
        details_parts.append(f"Executable: {executable_path}.")

    if username:
        details_parts.append(f"Running as: {username}.")

    if parent_process_name:
        if parent_process_id is not None:
            details_parts.append(
                f"Parent process: {parent_process_name} (PID {parent_process_id})."
            )
        else:
            details_parts.append(f"Parent process: {parent_process_name}.")

    if process_create_time:
        details_parts.append(f"Process started: {process_create_time}.")

    if command_line and command_line != group.process_name:
        # Truncate long command lines so the finding stays readable.
        cmd_display = command_line if len(command_line) <= 240 else command_line[:237] + "..."
        cmd_display = str(cmd_display).strip()
        if cmd_display and not cmd_display.endswith("."):
            cmd_display += "."
        details_parts.append(f"Command line: {cmd_display}")

    details_parts.append(bind_description)
    details_parts.append(reachability_context_for_group(group, context))
    details_parts.append(f"Firewall: {context.firewall_state_text()}.")
    details_parts.append(context_sentence(context))

    if category == "windows_known_system":
        if int(group.port or 0) == 7680:
            details_parts.append(
                "This appears to be Windows Delivery Optimization, which is commonly used "
                "for Windows and Microsoft Store update delivery."
            )
        else:
            details_parts.append(
                "This appears to be a Windows system service listener."
            )

    if category == "windows_dynamic_rpc":
        details_parts.append(
            "This appears to be a Windows dynamic RPC/service listener, which is common "
            "for Windows system services."
        )

    if category == "p2p":
        details_parts.append(
            "This appears to be a P2P/torrent application listener."
        )

    if risk_note:
        details_parts.append(f"Risk note: {risk_note}")

    if suspicious_hints:
        details_parts.append(
            "Process identity notes: " + " | ".join(suspicious_hints)
        )

    details = " ".join(details_parts)
    recommendation = default_recommendation_for_group(group, context)

    # If the process identity raised suspicious hints, fold a short reminder
    # into the recommendation. We don't replace the existing recommendation,
    # only append, so port-specific advice is still preserved.
    if suspicious_hints:
        recommendation = (
            recommendation
            + " ClearNet also flagged unusual aspects of this process's identity. "
            "Confirm the executable path is expected before treating this listener as routine."
        ).strip()

    return ExposureFinding(
        severity=severity,
        port=group.port,
        protocol=group.protocol or "TCP",
        title=title,
        details=details,
        process_name=group.process_name,
        process_id=group.process_id,
        recommendation=recommendation,
        executable_path=executable_path,
        suspicious_hints=suspicious_hints,
    )


def create_no_exposure_finding() -> ExposureFinding:
    """
    Create an informational finding when no listening ports are visible.
    """

    return ExposureFinding(
        severity=SEVERITY_INFO,
        port=0,
        protocol="",
        title="No listening ports detected",
        details=(
            "ClearNet did not detect local listening ports from the available data. "
            "This can mean the machine has a minimal local network surface, or that "
            "permissions limited what could be inspected."
        ),
        recommendation=(
            "No action is needed unless you expected to see services. "
            "Running the app with normal permissions can sometimes hide process details."
        ),
    )


# ============================================================
# Main Exposure Analysis
# ============================================================

def analyze_exposure(snapshot: NetworkSnapshot) -> List[ExposureFinding]:
    """
    Analyze a NetworkSnapshot and return exposure findings.
    """

    context = detect_exposure_context(snapshot)
    return analyze_ports(snapshot.listening_ports, context=context)


def analyze_ports(
    ports: List[ListeningPort],
    context: Optional[ExposureContext] = None,
) -> List[ExposureFinding]:
    """
    Analyze a list of ListeningPort objects directly.
    """

    if not ports:
        return [create_no_exposure_finding()]

    context = context or ExposureContext()

    groups = group_listening_ports(ports)
    findings = [
        create_exposure_finding_from_group(group, context=context)
        for group in groups
    ]

    return sort_exposure_findings(findings)


# ============================================================
# Filtering and Sorting
# ============================================================

def severity_score(severity: str) -> int:
    """
    Score severity for sorting.
    """

    scores = {
        SEVERITY_HIGH: 4,
        SEVERITY_WARNING: 3,
        SEVERITY_LOW: 2,
        SEVERITY_INFO: 1,
    }

    return scores.get(severity, 1)


def sort_exposure_findings(findings: List[ExposureFinding]) -> List[ExposureFinding]:
    """
    Sort findings by severity and port number.
    """

    return sorted(
        findings,
        key=lambda item: (
            -severity_score(item.severity),
            item.port,
            item.title.lower(),
        ),
    )


def filter_findings_by_severity(
    findings: List[ExposureFinding],
    minimum_severity: str = SEVERITY_INFO,
) -> List[ExposureFinding]:
    """
    Filter findings by minimum severity.
    """

    minimum_score = severity_score(minimum_severity)

    return [
        finding
        for finding in findings
        if severity_score(finding.severity) >= minimum_score
    ]


def get_attention_findings(findings: List[ExposureFinding]) -> List[ExposureFinding]:
    """
    Return findings that deserve attention.

    This excludes pure informational findings.
    """

    return [
        finding
        for finding in findings
        if finding.severity in {SEVERITY_LOW, SEVERITY_WARNING, SEVERITY_HIGH}
    ]


# ============================================================
# Summary Helpers
# ============================================================

def summarize_exposure(findings: List[ExposureFinding]) -> Dict[str, int]:
    """
    Count exposure findings by severity.
    """

    summary = {
        "high": 0,
        "warning": 0,
        "low": 0,
        "info": 0,
        "total": len(findings),
        "attention": 0,
    }

    for finding in findings:
        if finding.severity in summary:
            summary[finding.severity] += 1
        else:
            summary["info"] += 1

        if finding.severity in {SEVERITY_LOW, SEVERITY_WARNING, SEVERITY_HIGH}:
            summary["attention"] += 1

    return summary


def exposure_status_label(findings: List[ExposureFinding]) -> str:
    """
    Return a simple status label.
    """

    summary = summarize_exposure(findings)

    if summary["high"] > 0:
        return "high attention"

    if summary["warning"] > 0:
        return "review recommended"

    if summary["low"] > 0:
        return "minor attention"

    return "normal"


def exposure_summary_sentence(findings: List[ExposureFinding]) -> str:
    """
    Return a one-sentence exposure summary.
    """

    summary = summarize_exposure(findings)
    status = exposure_status_label(findings)

    return (
        f"Exposure status: {status}. "
        f"Total findings: {summary['total']}. "
        f"High: {summary['high']}. "
        f"Warnings: {summary['warning']}. "
        f"Low: {summary['low']}. "
        f"Info: {summary['info']}."
    )


# ============================================================
# Text Formatting
# ============================================================

DETAIL_FIELD_LABELS = {
    "Listening bindings",
    "Binding scope",
    "Reachability",
    "Service label",
    "Process",
    "Executable",
    "Running as",
    "Parent process",
    "Process started",
    "Command line",
    "Windows network profile",
    "Network name",
    "ClearNet trust label",
    "Risk note",
    "Process identity notes",
}


def _sha256_file(path_text: str, max_bytes: int = 512 * 1024 * 1024) -> Tuple[str, str]:
    """
    Return (sha256, note) for a local executable path.

    This is deliberately best-effort and cross-platform. If the file is missing,
    too large, or not readable, we return an empty hash plus a short note rather
    than raising an exception and breaking exposure output.
    """

    if not path_text:
        return "", ""

    try:
        path = Path(path_text)
    except Exception:
        return "", "unavailable (invalid path)"

    try:
        if not path.exists():
            return "", "unavailable (file not found from this user context)"

        if not path.is_file():
            return "", "unavailable (path is not a file)"

        size = path.stat().st_size
        if size > max_bytes:
            return "", f"skipped (file larger than {max_bytes // (1024 * 1024)} MB)"

        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)

        return digest.hexdigest(), ""

    except PermissionError:
        return "", "unavailable (permission denied)"
    except Exception as exc:
        return "", f"unavailable ({exc.__class__.__name__})"


def _split_detail_sentences(details: str) -> List[str]:
    """
    Split the generated exposure detail string into readable pieces.

    The existing detail generator writes mostly sentence-sized fragments. This
    splitter keeps Windows paths such as C:\\Windows\\System32 intact because it
    only splits after a period followed by whitespace and a capital letter or a
    known label.
    """

    details = (details or "").strip()
    if not details:
        return []

    # Most generated sections already end in ". ". Splitting here is good
    # enough and avoids damaging paths like C:\\Windows\\System32\file.exe.
    raw_parts = re.split(r"\.\s+(?=[A-Z])", details)
    parts: List[str] = []

    for part in raw_parts:
        item = part.strip()
        if not item:
            continue
        if not item.endswith(".") and not item.lower().startswith("command line:"):
            item += "."
        parts.append(item)

    return parts


def _extract_structured_details(details: str) -> Tuple[Dict[str, str], List[str]]:
    """
    Pull generated 'Label: value.' fragments out of the long Details paragraph.

    Returns:
        (fields, narrative_lines)
    """

    fields: Dict[str, str] = {}
    narrative: List[str] = []

    for sentence in _split_detail_sentences(details):
        stripped = sentence.strip()
        matched = False

        for label in DETAIL_FIELD_LABELS:
            prefix = f"{label}:"
            if stripped.startswith(prefix):
                value = stripped[len(prefix):].strip()
                if value.endswith("."):
                    value = value[:-1].rstrip()
                fields[label] = value
                matched = True
                break

        if matched:
            continue

        # Firewall text is generated as a sentence rather than 'label: value'.
        if stripped.startswith("Matching Windows Firewall profile appears"):
            value = stripped
            if value.endswith("."):
                value = value[:-1]
            fields["Firewall"] = value
            continue

        if stripped.startswith("Firewall profile state could not be confirmed"):
            value = stripped
            if value.endswith("."):
                value = value[:-1]
            fields["Firewall"] = value
            continue

        narrative.append(stripped)

    return fields, narrative


def _field_line(label: str, value: str) -> str:
    return f"   {label}: {value}"


def _format_exposure_finding_text(index: int, finding: ExposureFinding) -> List[str]:
    """
    Format one exposure finding with clear fields, hash information, and a
    separate narrative details block.
    """

    lines: List[str] = []
    fields, narrative = _extract_structured_details(finding.details)

    lines.append(f"{index}. [{finding.severity.upper()}] {finding.title}")

    if finding.port:
        lines.append(_field_line("Port", f"{finding.protocol} {finding.port}"))

    process = finding.process_name or fields.get("Process", "")
    if process:
        if finding.process_name and finding.process_id is not None and "PID" not in process:
            process = f"{process} (PID {finding.process_id})"
        lines.append(_field_line("Process", process))

    executable_path = finding.executable_path or fields.get("Executable", "")
    if executable_path:
        lines.append(_field_line("Executable", executable_path))
        file_hash, hash_note = _sha256_file(executable_path)
        if file_hash:
            lines.append(_field_line("SHA256", file_hash))
            lines.append(_field_line("VirusTotal file URL", f"https://www.virustotal.com/gui/file/{file_hash}"))
        elif hash_note:
            lines.append(_field_line("SHA256", hash_note))

    # Keep these high-value structured details out of the long paragraph.
    ordered_fields = [
        "Listening bindings",
        "Binding scope",
        "Reachability",
        "Service label",
        "Running as",
        "Parent process",
        "Process started",
        "Command line",
        "Windows network profile",
        "Network name",
        "Firewall",
        "ClearNet trust label",
        "Risk note",
        "Process identity notes",
    ]

    for label in ordered_fields:
        value = fields.get(label, "")
        if value:
            lines.append(_field_line(label, value))

    if finding.suspicious_hints and not fields.get("Process identity notes"):
        lines.append(_field_line("Process identity notes", " | ".join(finding.suspicious_hints)))

    if narrative:
        lines.append("")
        lines.append("   Details:")
        for sentence in narrative:
            lines.append(f"      {sentence}")

    if finding.recommendation:
        lines.append("")
        lines.append(f"   Recommendation: {finding.recommendation}")

    return lines


def exposure_to_text(findings: List[ExposureFinding]) -> str:
    """
    Convert exposure findings into readable plain text.
    """

    if not findings:
        return "No exposure findings."

    summary = summarize_exposure(findings)

    lines: List[str] = []

    lines.append("Local Exposure Analysis")
    lines.append("=" * 60)
    lines.append(f"Total findings: {summary['total']}")
    lines.append(f"High: {summary['high']}")
    lines.append(f"Warnings: {summary['warning']}")
    lines.append(f"Low: {summary['low']}")
    lines.append(f"Info: {summary['info']}")
    lines.append(f"Attention items: {summary['attention']}")
    lines.append("")
    lines.append(
        "Note: ClearNet observes local listening state. Broadly bound services are not "
        "treated as confirmed remote exposure unless reachability is proven."
    )
    lines.append("")

    for index, finding in enumerate(findings, start=1):
        lines.extend(_format_exposure_finding_text(index, finding))
        lines.append("")
    
    return "\n".join(lines).strip()

def exposure_to_markdown(findings: List[ExposureFinding]) -> str:
    """
    Convert exposure findings into Markdown.
    """

    if not findings:
        return "## Local Exposure Analysis\n\nNo exposure findings.\n"

    summary = summarize_exposure(findings)
    status = exposure_status_label(findings)

    lines: List[str] = []

    lines.append("## Local Exposure Analysis")
    lines.append("")
    lines.append(f"**Status:** {status}")
    lines.append("")
    lines.append(
        "> ClearNet observes local listening state. A broadly bound service is not "
        "confirmed remote exposure unless reachability is proven."
    )
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---:|")
    lines.append(f"| High | {summary['high']} |")
    lines.append(f"| Warning | {summary['warning']} |")
    lines.append(f"| Low | {summary['low']} |")
    lines.append(f"| Info | {summary['info']} |")
    lines.append(f"| Total | {summary['total']} |")
    lines.append("")
    lines.append("### Findings")
    lines.append("")

    for finding in findings:
        lines.append(f"#### [{finding.severity.upper()}] {finding.title}")
        lines.append("")

        if finding.port:
            lines.append(f"**Port:** {finding.protocol} {finding.port}")
        else:
            lines.append("**Port:** Not applicable")

        lines.append("")

        if finding.process_name:
            process = finding.process_name
            if finding.process_id is not None:
                process = f"{process} (PID {finding.process_id})"
            lines.append(f"**Process:** {process}")
            lines.append("")

        lines.append(f"**Details:** {finding.details}")
        lines.append("")
        lines.append(f"**Recommendation:** {finding.recommendation}")
        lines.append("")

    return "\n".join(lines).strip()


# ============================================================
# Convenience Runner
# ============================================================

def run_exposure_check(snapshot: Optional[NetworkSnapshot] = None) -> List[ExposureFinding]:
    """
    Run exposure analysis.

    If no snapshot is passed, this function creates one using snapshot_engine.
    """

    if snapshot is None:
        from snapshot_engine import create_snapshot

        snapshot = create_snapshot()

    return analyze_exposure(snapshot)


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    print("Running ClearNet local exposure analysis...")
    print()

    findings = run_exposure_check()
    print(exposure_to_text(findings))