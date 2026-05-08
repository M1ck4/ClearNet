"""
ClearNet - compare_engine.py

This file compares two NetworkSnapshot objects and returns structured
ChangeFinding objects.

The snapshot engine answers:

"What does the network look like right now?"

The compare engine answers:

"What changed since last time?"

This module does not capture network data.
This module does not save reports.
This module only compares already-created snapshots.

The comparison rules are intentionally simple, readable, and defensive.
No AI is required. ClearNet explains changes using clear rule logic.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from models import (
    ChangeFinding,
    ListeningPort,
    NetworkSnapshot,
    make_high_change,
    make_info_change,
    make_warning_change,
)


# ============================================================
# Helper Functions
# ============================================================

def normalize_list(values: Iterable[Any]) -> List[str]:
    """
    Convert an iterable into a sorted, clean, unique list of strings.

    Sorting makes comparisons stable.
    """

    cleaned: Set[str] = set()

    for value in values:
        if value is None:
            continue

        text = str(value).strip()

        if text:
            cleaned.add(text)

    return sorted(cleaned)


def list_diff(old_values: Iterable[Any], new_values: Iterable[Any]) -> Tuple[List[str], List[str]]:
    """
    Return:

    added, removed
    """

    old_set = set(normalize_list(old_values))
    new_set = set(normalize_list(new_values))

    added = sorted(new_set - old_set)
    removed = sorted(old_set - new_set)

    return added, removed


def values_changed(old_value: Any, new_value: Any) -> bool:
    """
    Compare two simple values.
    """

    return str(old_value or "").strip() != str(new_value or "").strip()


def bool_label(value: Optional[bool]) -> str:
    """
    Make boolean values easier to read.
    """

    if value is True:
        return "on"

    if value is False:
        return "off"

    return "unknown"


def format_list(values: Iterable[Any]) -> str:
    """
    Format a list for human-readable finding details.
    """

    items = normalize_list(values)

    if not items:
        return "none"

    return ", ".join(items)


def make_added_removed_details(
    thing_name: str,
    added: List[str],
    removed: List[str],
) -> str:
    """
    Build a readable detail string for added/removed list changes.
    """

    parts: List[str] = []

    if added:
        parts.append(f"Added {thing_name}: {', '.join(added)}.")

    if removed:
        parts.append(f"Removed {thing_name}: {', '.join(removed)}.")

    return " ".join(parts).strip()


def listening_port_key(port: ListeningPort) -> str:
    """
    Create a stable key for comparing listening ports.

    We intentionally include protocol, address, and port.
    Process name can change, so process comparison is handled separately.
    """

    protocol = (port.protocol or "").upper().strip()
    address = (port.local_address or "").strip()
    return f"{protocol}|{address}|{int(port.port or 0)}"


def listening_port_group_key(port: ListeningPort) -> str:
    """
    Create a key that groups IPv4 and IPv6 bindings of the same logical
    service together.

    Excludes the local address so 0.0.0.0:445 and :::445 share one key.
    Includes process_name so a different process taking the same port
    (e.g. after a restart) shows as a distinct group.
    """

    protocol = (port.protocol or "").upper().strip()
    process = (port.process_name or "").strip().lower()
    return f"{protocol}|{int(port.port or 0)}|{process}"


def group_listening_ports_by_service(
    ports: List[ListeningPort],
) -> Dict[str, List[ListeningPort]]:
    """
    Group a list of ListeningPort objects by logical service.

    Returns a dict of group_key -> list of bindings. Each list contains
    one or more ListeningPort objects that represent the same logical
    service listening on different addresses (typically IPv4 and IPv6).
    """

    groups: Dict[str, List[ListeningPort]] = {}

    for port in ports:
        key = listening_port_group_key(port)
        groups.setdefault(key, []).append(port)

    return groups


def listening_port_display(port: ListeningPort) -> str:
    """
    Return a readable port description.
    """

    label = port.service_label or "Unknown Service"
    process = port.process_name or "unknown process"
    address = port.local_address or "unknown address"
    protocol = port.protocol or "TCP"

    return f"{protocol} {address}:{port.port} ({label}, {process})"


def listening_port_group_display(bindings: List[ListeningPort]) -> str:
    """
    Return a readable description for a group of bindings that represent
    one logical service.

    Combines all the addresses into one string so a single finding can show
    "TCP 0.0.0.0:445, TCP :::445" rather than producing two findings.
    """

    if not bindings:
        return "unknown service"

    rep = bindings[0]
    label = rep.service_label or "Unknown Service"
    process = rep.process_name or "unknown process"
    protocol = rep.protocol or "TCP"

    addresses = []
    for binding in bindings:
        addr = binding.local_address or "unknown address"
        addresses.append(f"{binding.protocol or protocol} {addr}:{binding.port}")

    return f"{', '.join(addresses)} ({label}, {process})"


def port_bind_is_broad(address: str) -> bool:
    """
    Check whether a listening address is broadly bound.

    0.0.0.0 and :: mean the service may listen on all interfaces.
    """

    clean = (address or "").strip().lower()

    return clean in {
        "0.0.0.0",
        "::",
        "[::]",
        "*",
    }


def group_has_broad_bind(bindings: List[ListeningPort]) -> bool:
    """
    True if any binding in the group is broadly bound.
    """

    return any(port_bind_is_broad(binding.local_address) for binding in bindings)


def port_bind_is_localhost(address: str) -> bool:
    """
    Check whether a listening address is local-only.
    """

    clean = (address or "").strip().lower()

    return (
        clean.startswith("127.")
        or clean == "::1"
        or clean == "localhost"
    )


# ============================================================
# Main Comparison Function
# ============================================================

def compare_snapshots(
    old_snapshot: Optional[NetworkSnapshot],
    new_snapshot: NetworkSnapshot,
) -> List[ChangeFinding]:
    """
    Compare an old snapshot with a new snapshot.

    If there is no old snapshot, return a single informational finding.
    """

    if old_snapshot is None:
        return [
            make_info_change(
                category="baseline",
                title="Baseline snapshot created",
                details=(
                    "No previous snapshot was available. "
                    "This snapshot will be used as the baseline for future comparisons."
                ),
                old_value=None,
                new_value=new_snapshot.snapshot_id,
                recommendation=(
                    "Run ClearNet again later to detect network changes over time."
                ),
            )
        ]

    findings: List[ChangeFinding] = []

    findings.extend(compare_identity(old_snapshot, new_snapshot))
    findings.extend(compare_ips(old_snapshot, new_snapshot))
    findings.extend(compare_gateways(old_snapshot, new_snapshot))
    findings.extend(compare_dns(old_snapshot, new_snapshot))
    findings.extend(compare_public_ip(old_snapshot, new_snapshot))
    findings.extend(compare_adapters(old_snapshot, new_snapshot))
    findings.extend(compare_routes(old_snapshot, new_snapshot))
    findings.extend(compare_proxy(old_snapshot, new_snapshot))
    findings.extend(compare_firewall(old_snapshot, new_snapshot))
    findings.extend(compare_listening_ports(old_snapshot, new_snapshot))

    if not findings:
        findings.append(
            make_info_change(
                category="summary",
                title="No major network changes detected",
                details=(
                    "The current snapshot appears consistent with the previous snapshot."
                ),
                old_value=old_snapshot.snapshot_id,
                new_value=new_snapshot.snapshot_id,
                recommendation=(
                    "No action is needed unless you are still experiencing network problems."
                ),
            )
        )

    return findings


# ============================================================
# Identity Comparison
# ============================================================

def compare_identity(
    old: NetworkSnapshot,
    new: NetworkSnapshot,
) -> List[ChangeFinding]:
    """
    Compare host identity fields.
    """

    findings: List[ChangeFinding] = []

    if values_changed(old.hostname, new.hostname):
        findings.append(
            make_warning_change(
                category="identity",
                title="Hostname changed",
                details=(
                    f"The hostname changed from '{old.hostname}' to '{new.hostname}'."
                ),
                old_value=old.hostname,
                new_value=new.hostname,
                recommendation=(
                    "This may be normal if the computer was renamed, "
                    "or if snapshots were taken on different machines."
                ),
            )
        )

    if values_changed(old.platform, new.platform):
        findings.append(
            make_warning_change(
                category="identity",
                title="Platform changed",
                details=(
                    f"The platform changed from '{old.platform}' to '{new.platform}'."
                ),
                old_value=old.platform,
                new_value=new.platform,
                recommendation=(
                    "Confirm that the snapshots are from the same machine or environment."
                ),
            )
        )

    return findings


# ============================================================
# IP, Gateway, and DNS Comparison
# ============================================================

def compare_ips(
    old: NetworkSnapshot,
    new: NetworkSnapshot,
) -> List[ChangeFinding]:
    """
    Compare local IP addresses.
    """

    added, removed = list_diff(old.local_ips, new.local_ips)

    if not added and not removed:
        return []

    severity = "info"

    if added and removed:
        severity = "warning"

    details = make_added_removed_details("local IP address", added, removed)

    return [
        ChangeFinding(
            severity=severity,
            category="ip",
            title="Local IP address changed",
            details=details,
            old_value=old.local_ips,
            new_value=new.local_ips,
            recommendation=(
                "This is often normal on DHCP networks. "
                "If connectivity broke after this change, check your DHCP lease, "
                "router, VPN, or network adapter."
            ),
        )
    ]


def compare_gateways(
    old: NetworkSnapshot,
    new: NetworkSnapshot,
) -> List[ChangeFinding]:
    """
    Compare default gateways.
    """

    added, removed = list_diff(old.default_gateways, new.default_gateways)

    if not added and not removed:
        return []

    severity = "warning"

    details = make_added_removed_details("default gateway", added, removed)

    return [
        ChangeFinding(
            severity=severity,
            category="gateway",
            title="Default gateway changed",
            details=details,
            old_value=old.default_gateways,
            new_value=new.default_gateways,
            recommendation=(
                "A gateway change can happen when switching Wi-Fi networks, "
                "using a hotspot, enabling a VPN, or changing router settings. "
                "If internet access is broken, this is an important place to check."
            ),
        )
    ]


def compare_dns(
    old: NetworkSnapshot,
    new: NetworkSnapshot,
) -> List[ChangeFinding]:
    """
    Compare DNS servers.
    """

    added, removed = list_diff(old.dns_servers, new.dns_servers)

    if not added and not removed:
        return []

    severity = "warning"

    details = make_added_removed_details("DNS server", added, removed)

    return [
        ChangeFinding(
            severity=severity,
            category="dns",
            title="DNS servers changed",
            details=details,
            old_value=old.dns_servers,
            new_value=new.dns_servers,
            recommendation=(
                "Unexpected DNS changes can affect browsing, filtering, privacy, "
                "or name resolution. Check whether this was caused by a VPN, router, "
                "manual adapter setting, or security tool."
            ),
        )
    ]


def compare_public_ip(
    old: NetworkSnapshot,
    new: NetworkSnapshot,
) -> List[ChangeFinding]:
    """
    Compare public IP address.

    Public IP checking is optional, so empty values are ignored.
    """

    findings: List[ChangeFinding] = []

    if not old.public_ip and not new.public_ip:
        return findings

    if values_changed(old.public_ip, new.public_ip):
        findings.append(
            make_info_change(
                category="public_ip",
                title="Public IP changed",
                details=(
                    f"The public IP changed from "
                    f"'{old.public_ip or 'not checked'}' to '{new.public_ip or 'not checked'}'."
                ),
                old_value=old.public_ip,
                new_value=new.public_ip,
                recommendation=(
                    "This can be normal on home internet, mobile hotspots, VPNs, "
                    "or after reconnecting to an ISP."
                ),
            )
        )

    return findings


# ============================================================
# Adapter Comparison
# ============================================================

def compare_adapters(
    old: NetworkSnapshot,
    new: NetworkSnapshot,
) -> List[ChangeFinding]:
    """
    Compare adapter names and basic adapter state.
    """

    findings: List[ChangeFinding] = []

    old_by_name = {adapter.name: adapter for adapter in old.adapters}
    new_by_name = {adapter.name: adapter for adapter in new.adapters}

    added_names = sorted(set(new_by_name.keys()) - set(old_by_name.keys()))
    removed_names = sorted(set(old_by_name.keys()) - set(new_by_name.keys()))

    if added_names:
        findings.append(
            make_info_change(
                category="adapter",
                title="Network adapter appeared",
                details=f"New adapter(s): {', '.join(added_names)}.",
                old_value=list(old_by_name.keys()),
                new_value=list(new_by_name.keys()),
                recommendation=(
                    "This may happen when enabling a VPN, virtual machine adapter, "
                    "USB network adapter, Bluetooth PAN, or phone tethering."
                ),
            )
        )

    if removed_names:
        findings.append(
            make_warning_change(
                category="adapter",
                title="Network adapter disappeared",
                details=f"Removed adapter(s): {', '.join(removed_names)}.",
                old_value=list(old_by_name.keys()),
                new_value=list(new_by_name.keys()),
                recommendation=(
                    "This may happen when disabling Wi-Fi, unplugging an adapter, "
                    "disconnecting a VPN, or changing drivers."
                ),
            )
        )

    shared_names = sorted(set(old_by_name.keys()) & set(new_by_name.keys()))

    for name in shared_names:
        old_adapter = old_by_name[name]
        new_adapter = new_by_name[name]

        if values_changed(old_adapter.status, new_adapter.status):
            findings.append(
                make_warning_change(
                    category="adapter",
                    title=f"Adapter status changed: {name}",
                    details=(
                        f"Adapter '{name}' changed from "
                        f"'{old_adapter.status or 'unknown'}' to "
                        f"'{new_adapter.status or 'unknown'}'."
                    ),
                    old_value=old_adapter.status,
                    new_value=new_adapter.status,
                    recommendation=(
                        "If connectivity changed, check whether this adapter was disabled, "
                        "disconnected, or replaced by another network path."
                    ),
                )
            )

        old_ips = old_adapter.ipv4_addresses
        new_ips = new_adapter.ipv4_addresses
        added_ips, removed_ips = list_diff(old_ips, new_ips)

        if added_ips or removed_ips:
            findings.append(
                ChangeFinding(
                    severity="info",
                    category="adapter",
                    title=f"Adapter IP changed: {name}",
                    details=make_added_removed_details("adapter IPv4 address", added_ips, removed_ips),
                    old_value=old_ips,
                    new_value=new_ips,
                    recommendation=(
                        "This is often normal with DHCP. If the new IP is outside your expected "
                        "subnet, check the network you are connected to."
                    ),
                )
            )

        old_dns = old_adapter.dns_servers
        new_dns = new_adapter.dns_servers
        added_dns, removed_dns = list_diff(old_dns, new_dns)

        if added_dns or removed_dns:
            findings.append(
                ChangeFinding(
                    severity="warning",
                    category="adapter",
                    title=f"Adapter DNS changed: {name}",
                    details=make_added_removed_details("adapter DNS server", added_dns, removed_dns),
                    old_value=old_dns,
                    new_value=new_dns,
                    recommendation=(
                        "Adapter-specific DNS changes can affect browsing and domain lookup. "
                        "Check VPN, DHCP, router, and manual adapter settings."
                    ),
                )
            )

        old_gateways = old_adapter.gateways
        new_gateways = new_adapter.gateways
        added_gateways, removed_gateways = list_diff(old_gateways, new_gateways)

        if added_gateways or removed_gateways:
            findings.append(
                ChangeFinding(
                    severity="warning",
                    category="adapter",
                    title=f"Adapter gateway changed: {name}",
                    details=make_added_removed_details("adapter gateway", added_gateways, removed_gateways),
                    old_value=old_gateways,
                    new_value=new_gateways,
                    recommendation=(
                        "A gateway change can alter where traffic leaves your machine. "
                        "This may be expected after changing Wi-Fi, enabling a VPN, or tethering."
                    ),
                )
            )

        if old_adapter.dhcp_enabled != new_adapter.dhcp_enabled:
            findings.append(
                ChangeFinding(
                    severity="info",
                    category="adapter",
                    title=f"Adapter DHCP state changed: {name}",
                    details=(
                        f"Adapter '{name}' DHCP changed from "
                        f"{bool_label(old_adapter.dhcp_enabled)} to "
                        f"{bool_label(new_adapter.dhcp_enabled)}."
                    ),
                    old_value=old_adapter.dhcp_enabled,
                    new_value=new_adapter.dhcp_enabled,
                    recommendation=(
                        "If this was unexpected, check whether the adapter was changed "
                        "from automatic addressing to a static configuration."
                    ),
                )
            )

        if values_changed(old_adapter.dhcp_server, new_adapter.dhcp_server):
            findings.append(
                ChangeFinding(
                    severity="warning",
                    category="adapter",
                    title=f"DHCP server changed: {name}",
                    details=(
                        f"Adapter '{name}' DHCP server changed from "
                        f"'{old_adapter.dhcp_server or 'unknown'}' to "
                        f"'{new_adapter.dhcp_server or 'unknown'}'."
                    ),
                    old_value=old_adapter.dhcp_server,
                    new_value=new_adapter.dhcp_server,
                    recommendation=(
                        "Unexpected DHCP server changes can indicate that you joined a different "
                        "network, your router changed, or another DHCP server is present."
                    ),
                )
            )

    return findings


# ============================================================
# Route Comparison
# ============================================================

def route_key(route: Any) -> str:
    """
    Create a stable route comparison key.
    """

    return "|".join(
        [
            str(getattr(route, "destination", "") or "").strip(),
            str(getattr(route, "netmask", "") or "").strip(),
            str(getattr(route, "gateway", "") or "").strip(),
            str(getattr(route, "interface", "") or "").strip(),
        ]
    )


def compare_routes(
    old: NetworkSnapshot,
    new: NetworkSnapshot,
) -> List[ChangeFinding]:
    """
    Compare routing table entries.

    We keep this summarized because route tables can be noisy.
    """

    old_keys = {route_key(route): route for route in old.routes}
    new_keys = {route_key(route): route for route in new.routes}

    added = sorted(set(new_keys.keys()) - set(old_keys.keys()))
    removed = sorted(set(old_keys.keys()) - set(new_keys.keys()))

    findings: List[ChangeFinding] = []

    if added or removed:
        details_parts: List[str] = []

        if added:
            details_parts.append(f"{len(added)} route(s) added.")

        if removed:
            details_parts.append(f"{len(removed)} route(s) removed.")

        findings.append(
            ChangeFinding(
                severity="info",
                category="route",
                title="Routing table changed",
                details=" ".join(details_parts),
                old_value={
                    "route_count": len(old.routes),
                    "removed": added_or_removed_preview(removed),
                },
                new_value={
                    "route_count": len(new.routes),
                    "added": added_or_removed_preview(added),
                },
                recommendation=(
                    "Routing changes are common when VPNs, virtual adapters, containers, "
                    "hotspots, or network tools are enabled. If traffic is going the wrong way, "
                    "review gateway and VPN routes first."
                ),
            )
        )

    return findings


def added_or_removed_preview(values: List[str], limit: int = 8) -> List[str]:
    """
    Return a small preview of noisy added/removed route data.
    """

    if len(values) <= limit:
        return values

    return values[:limit] + [f"... {len(values) - limit} more"]


# ============================================================
# Proxy Comparison
# ============================================================

def compare_proxy(
    old: NetworkSnapshot,
    new: NetworkSnapshot,
) -> List[ChangeFinding]:
    """
    Compare proxy state.
    """

    findings: List[ChangeFinding] = []

    if old.proxy.enabled != new.proxy.enabled:
        severity = "warning" if new.proxy.enabled else "info"

        findings.append(
            ChangeFinding(
                severity=severity,
                category="proxy",
                title="Proxy state changed",
                details=(
                    f"Proxy changed from {bool_label(old.proxy.enabled)} "
                    f"to {bool_label(new.proxy.enabled)}."
                ),
                old_value=old.proxy.to_dict(),
                new_value=new.proxy.to_dict(),
                recommendation=(
                    "A proxy can redirect web traffic. If this was unexpected, "
                    "check VPN tools, browser tools, malware protection, or manual proxy settings."
                ),
            )
        )

    if values_changed(old.proxy.server, new.proxy.server):
        findings.append(
            ChangeFinding(
                severity="warning",
                category="proxy",
                title="Proxy server changed",
                details=(
                    f"Proxy server changed from "
                    f"'{old.proxy.server or 'none'}' to '{new.proxy.server or 'none'}'."
                ),
                old_value=old.proxy.server,
                new_value=new.proxy.server,
                recommendation=(
                    "Unexpected proxy server changes can affect privacy, browsing, and access. "
                    "Confirm that the new proxy is intentional."
                ),
            )
        )

    old_bypass = old.proxy.bypass_list
    new_bypass = new.proxy.bypass_list
    added, removed = list_diff(old_bypass, new_bypass)

    if added or removed:
        findings.append(
            ChangeFinding(
                severity="info",
                category="proxy",
                title="Proxy bypass list changed",
                details=make_added_removed_details("proxy bypass entry", added, removed),
                old_value=old_bypass,
                new_value=new_bypass,
                recommendation=(
                    "Proxy bypass changes can alter which sites or local addresses avoid the proxy."
                ),
            )
        )

    return findings


# ============================================================
# Firewall Comparison
# ============================================================

def compare_firewall(
    old: NetworkSnapshot,
    new: NetworkSnapshot,
) -> List[ChangeFinding]:
    """
    Compare firewall profiles.
    """

    findings: List[ChangeFinding] = []

    old_profiles = {profile.name: profile for profile in old.firewall.profiles}
    new_profiles = {profile.name: profile for profile in new.firewall.profiles}

    all_names = sorted(set(old_profiles.keys()) | set(new_profiles.keys()))

    for name in all_names:
        old_profile = old_profiles.get(name)
        new_profile = new_profiles.get(name)

        if old_profile is None and new_profile is not None:
            findings.append(
                make_info_change(
                    category="firewall",
                    title=f"Firewall profile appeared: {name}",
                    details=f"Firewall profile '{name}' appeared.",
                    old_value=None,
                    new_value=new_profile.to_dict(),
                    recommendation="No action needed unless this is unexpected.",
                )
            )
            continue

        if old_profile is not None and new_profile is None:
            findings.append(
                make_warning_change(
                    category="firewall",
                    title=f"Firewall profile disappeared: {name}",
                    details=f"Firewall profile '{name}' disappeared.",
                    old_value=old_profile.to_dict(),
                    new_value=None,
                    recommendation=(
                        "If firewall data disappeared unexpectedly, the command may have failed "
                        "or permissions may have changed."
                    ),
                )
            )
            continue

        if old_profile is None or new_profile is None:
            continue

        if old_profile.enabled != new_profile.enabled:
            severity = "high" if new_profile.enabled is False else "info"

            findings.append(
                ChangeFinding(
                    severity=severity,
                    category="firewall",
                    title=f"Firewall state changed: {name}",
                    details=(
                        f"Firewall profile '{name}' changed from "
                        f"{bool_label(old_profile.enabled)} to {bool_label(new_profile.enabled)}."
                    ),
                    old_value=old_profile.enabled,
                    new_value=new_profile.enabled,
                    recommendation=(
                        "If the firewall was turned off unexpectedly, re-enable it or check "
                        "what application changed the setting."
                    ),
                )
            )

        if values_changed(
            old_profile.default_inbound_action,
            new_profile.default_inbound_action,
        ):
            findings.append(
                ChangeFinding(
                    severity="warning",
                    category="firewall",
                    title=f"Firewall inbound policy changed: {name}",
                    details=(
                        f"Profile '{name}' inbound policy changed from "
                        f"'{old_profile.default_inbound_action or 'unknown'}' to "
                        f"'{new_profile.default_inbound_action or 'unknown'}'."
                    ),
                    old_value=old_profile.default_inbound_action,
                    new_value=new_profile.default_inbound_action,
                    recommendation=(
                        "Inbound policy affects whether outside connections are blocked or allowed. "
                        "Unexpected changes should be reviewed."
                    ),
                )
            )

        if values_changed(
            old_profile.default_outbound_action,
            new_profile.default_outbound_action,
        ):
            findings.append(
                ChangeFinding(
                    severity="info",
                    category="firewall",
                    title=f"Firewall outbound policy changed: {name}",
                    details=(
                        f"Profile '{name}' outbound policy changed from "
                        f"'{old_profile.default_outbound_action or 'unknown'}' to "
                        f"'{new_profile.default_outbound_action or 'unknown'}'."
                    ),
                    old_value=old_profile.default_outbound_action,
                    new_value=new_profile.default_outbound_action,
                    recommendation=(
                        "Outbound policy changes can affect which apps can reach the internet."
                    ),
                )
            )

    return findings


# ============================================================
# Listening Port Comparison
# ============================================================

def compare_listening_ports(
    old: NetworkSnapshot,
    new: NetworkSnapshot,
) -> List[ChangeFinding]:
    """
    Compare listening ports.

    This detects new local services, removed services, process changes,
    and broadly-bound risky ports.

    Bindings on the same protocol+port+process are grouped together so
    that a service listening on both IPv4 and IPv6 produces ONE finding
    rather than two duplicates.
    """

    findings: List[ChangeFinding] = []

    old_groups = group_listening_ports_by_service(old.listening_ports)
    new_groups = group_listening_ports_by_service(new.listening_ports)

    added_keys = sorted(set(new_groups.keys()) - set(old_groups.keys()))
    removed_keys = sorted(set(old_groups.keys()) - set(new_groups.keys()))
    shared_keys = sorted(set(old_groups.keys()) & set(new_groups.keys()))

    for key in added_keys:
        bindings = new_groups[key]
        rep = bindings[0]

        # Combine all the new bindings into one structured value so
        # downstream consumers (reports, UI) still see every address.
        new_value = {
            "protocol": rep.protocol,
            "port": rep.port,
            "process_name": rep.process_name,
            "process_id": rep.process_id,
            "service_label": rep.service_label,
            "risk_note": rep.risk_note,
            "bindings": [binding.to_dict() for binding in bindings],
        }

        severity = "info"

        if rep.risk_note:
            severity = "warning"

        if rep.risk_note and group_has_broad_bind(bindings):
            severity = "high"

        details = f"New listening service detected: {listening_port_group_display(bindings)}."

        if rep.risk_note:
            details += f" Risk note: {rep.risk_note}"

        findings.append(
            ChangeFinding(
                severity=severity,
                category="exposure",
                title=f"New listening port: {rep.port}",
                details=details,
                old_value=None,
                new_value=new_value,
                recommendation=(
                    "Confirm this service is expected. If it is not needed, close the app "
                    "or disable the service. Be more cautious if it is bound to 0.0.0.0 "
                    "or another non-localhost address."
                ),
            )
        )

    for key in removed_keys:
        bindings = old_groups[key]
        rep = bindings[0]

        old_value = {
            "protocol": rep.protocol,
            "port": rep.port,
            "process_name": rep.process_name,
            "process_id": rep.process_id,
            "service_label": rep.service_label,
            "bindings": [binding.to_dict() for binding in bindings],
        }

        findings.append(
            ChangeFinding(
                severity="info",
                category="exposure",
                title=f"Listening port closed: {rep.port}",
                details=(
                    "Previously listening service is no longer present: "
                    f"{listening_port_group_display(bindings)}."
                ),
                old_value=old_value,
                new_value=None,
                recommendation=(
                    "This is usually normal when an app closes, a service stops, "
                    "or a network mode changes."
                ),
            )
        )

    for key in shared_keys:
        old_bindings = old_groups[key]
        new_bindings = new_groups[key]

        old_rep = old_bindings[0]
        new_rep = new_bindings[0]

        # Process change is keyed into group_key already (via process_name),
        # so a "different process on same port" actually appears as
        # one removed_key + one added_key rather than as a shared_key. The
        # check below is a safety net for cases where process_name was
        # empty in one snapshot but populated in the other.
        if values_changed(old_rep.process_name, new_rep.process_name):
            findings.append(
                ChangeFinding(
                    severity="warning",
                    category="exposure",
                    title=f"Listening port process changed: {new_rep.port}",
                    details=(
                        f"Port {new_rep.port} stayed open, but the process changed from "
                        f"'{old_rep.process_name or 'unknown'}' to "
                        f"'{new_rep.process_name or 'unknown'}'."
                    ),
                    old_value=old_rep.to_dict(),
                    new_value=new_rep.to_dict(),
                    recommendation=(
                        "A process change on the same port may be normal after updates or restarts, "
                        "but should be reviewed if unexpected."
                    ),
                )
            )

        if new_rep.risk_note and group_has_broad_bind(new_bindings):
            findings.append(
                ChangeFinding(
                    severity="warning",
                    category="exposure",
                    title=f"Broad local listener still present: {new_rep.port}",
                    details=(
                        f"{listening_port_group_display(new_bindings)} is bound broadly. "
                        f"Risk note: {new_rep.risk_note}"
                    ),
                    old_value=old_rep.to_dict(),
                    new_value=new_rep.to_dict(),
                    recommendation=(
                        "If this service is not required on the local network, bind it to localhost, "
                        "disable it, or restrict it with firewall rules."
                    ),
                )
            )

    return findings


# ============================================================
# Summary Helpers
# ============================================================

def summarize_findings(findings: List[ChangeFinding]) -> Dict[str, int]:
    """
    Count findings by severity.
    """

    summary = {
        "critical": 0,
        "high": 0,
        "warning": 0,
        "low": 0,
        "info": 0,
        "total": len(findings),
    }

    for finding in findings:
        severity = finding.severity

        if severity in summary:
            summary[severity] += 1
        else:
            summary["info"] += 1

    return summary


def findings_to_text(findings: List[ChangeFinding]) -> str:
    """
    Convert findings into a readable plain-text block.
    """

    if not findings:
        return "No findings."

    lines: List[str] = []

    summary = summarize_findings(findings)

    lines.append("Change Summary")
    lines.append("=" * 60)
    lines.append(f"Total findings: {summary['total']}")
    lines.append(f"Critical: {summary['critical']}")
    lines.append(f"High: {summary['high']}")
    lines.append(f"Warnings: {summary['warning']}")
    lines.append(f"Low: {summary['low']}")
    lines.append(f"Info: {summary['info']}")
    lines.append("")
    if any(finding.category == "exposure" for finding in findings):
        lines.append(
            "Note: Exposure change findings are local observations. A broad listener is not "
            "confirmed remote reachability unless tested from another device or network path."
        )
        lines.append("")

    for index, finding in enumerate(findings, start=1):
        lines.append(f"{index}. [{finding.severity.upper()}] {finding.title}")
        lines.append(f"   Category: {finding.category}")
        lines.append(f"   Details: {finding.details}")

        if finding.recommendation:
            lines.append(f"   Recommendation: {finding.recommendation}")

        lines.append("")

    return "\n".join(lines).strip()


def get_most_serious_severity(findings: List[ChangeFinding]) -> str:
    """
    Return the highest severity in a finding list.
    """

    order = {
        "critical": 5,
        "high": 4,
        "warning": 3,
        "low": 2,
        "info": 1,
    }

    highest = "info"
    highest_score = 1

    for finding in findings:
        score = order.get(finding.severity, 1)

        if score > highest_score:
            highest = finding.severity
            highest_score = score

    return highest


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    from snapshot_engine import (
        create_snapshot,
        get_latest_snapshot,
        save_snapshot,
    )

    print("Creating current snapshot...")
    current_snapshot = create_snapshot()

    print("Loading previous snapshot...")
    previous_snapshot = get_latest_snapshot()

    print("Comparing snapshots...")
    changes = compare_snapshots(previous_snapshot, current_snapshot)

    print()
    print(findings_to_text(changes))
    print()

    saved_path = save_snapshot(current_snapshot)
    print(f"Saved current snapshot to: {saved_path}")