"""
ClearNet - report_engine.py

This file generates readable ClearNet reports.

The report engine does not capture network data.
The report engine does not compare snapshots.
The report engine does not run diagnostics.

It simply takes structured ClearNet objects and turns them into useful
reports for the user.

Supported output in this first version:

- Markdown report
- Plain text report
- JSON report

Reports can include:

- current snapshot summary
- previous snapshot summary
- network changes
- local exposure findings
- diagnostic results
- plugin results
- notes
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from config import REPORT_DIR, ensure_app_dirs
from models import (
    ChangeFinding,
    DiagnosticResult,
    ExposureFinding,
    NetworkSnapshot,
    PluginResult,
    ReportBundle,
    dataclass_to_dict,
    utc_now_iso,
)


# ============================================================
# Filename Helpers
# ============================================================

def now_for_filename() -> str:
    """
    Return a filesystem-safe timestamp.
    """

    return datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def safe_filename(value: str) -> str:
    """
    Make a simple safe filename.
    """

    cleaned = "".join(
        char if char.isalnum() or char in {"-", "_", "."} else "_"
        for char in value.strip()
    )

    cleaned = cleaned.strip("_")

    if not cleaned:
        cleaned = "ClearNet_report"

    return cleaned


def default_report_filename(extension: str = "md") -> str:
    """
    Return a default report filename.
    """

    extension = extension.strip().lstrip(".") or "md"
    return f"ClearNet_report_{now_for_filename()}.{extension}"


# ============================================================
# Severity Helpers
# ============================================================

def severity_score(severity: str) -> int:
    """
    Score severity for summaries.
    """

    scores = {
        "critical": 5,
        "high": 4,
        "warning": 3,
        "low": 2,
        "info": 1,
    }

    return scores.get((severity or "info").lower(), 1)


def count_severities(items: List[Any]) -> Dict[str, int]:
    """
    Count severity values from finding-like objects.
    """

    summary = {
        "critical": 0,
        "high": 0,
        "warning": 0,
        "low": 0,
        "info": 0,
        "total": len(items),
    }

    for item in items:
        severity = getattr(item, "severity", "info")

        if severity in summary:
            summary[severity] += 1
        else:
            summary["info"] += 1

    return summary


def most_serious_severity(items: List[Any]) -> str:
    """
    Return the highest severity label from finding-like objects.
    """

    if not items:
        return "info"

    highest = "info"
    highest_score = 1

    for item in items:
        severity = getattr(item, "severity", "info")
        score = severity_score(severity)

        if score > highest_score:
            highest = severity
            highest_score = score

    return highest


# ============================================================
# Report Bundle Creation
# ============================================================

def create_report_bundle(
    current_snapshot: Optional[NetworkSnapshot] = None,
    previous_snapshot: Optional[NetworkSnapshot] = None,
    changes: Optional[List[ChangeFinding]] = None,
    exposures: Optional[List[ExposureFinding]] = None,
    diagnostics: Optional[List[DiagnosticResult]] = None,
    plugin_results: Optional[List[PluginResult]] = None,
    system_status: Optional[Dict[str, Any]] = None,
    notes: Optional[List[str]] = None,
    title: str = "ClearNet Report",
) -> ReportBundle:
    """
    Create a ReportBundle from optional report sections.
    """

    return ReportBundle(
        title=title,
        generated_at=utc_now_iso(),
        current_snapshot=current_snapshot,
        previous_snapshot=previous_snapshot,
        changes=changes or [],
        exposures=exposures or [],
        diagnostics=diagnostics or [],
        plugin_results=plugin_results or [],
        system_status=system_status,
        notes=notes or [],
    )


# ============================================================
# Snapshot Formatting
# ============================================================

def snapshot_summary_dict(snapshot: Optional[NetworkSnapshot]) -> Dict[str, Any]:
    """
    Return a report-friendly snapshot summary.
    """

    if snapshot is None:
        return {}

    return {
        "snapshot_id": snapshot.snapshot_id,
        "timestamp": snapshot.timestamp,
        "hostname": snapshot.hostname,
        "username": snapshot.username,
        "platform": snapshot.platform,
        "local_ips": snapshot.local_ips,
        "default_gateways": snapshot.default_gateways,
        "dns_servers": snapshot.dns_servers,
        "public_ip": snapshot.public_ip,
        "adapter_count": len(snapshot.adapters),
        "route_count": len(snapshot.routes),
        "listening_port_count": len(snapshot.listening_ports),
        "notes": snapshot.notes,
    }


def snapshot_summary_markdown(snapshot: Optional[NetworkSnapshot], heading: str) -> str:
    """
    Convert a snapshot summary to Markdown.
    """

    if snapshot is None:
        return f"## {heading}\n\nNo snapshot available.\n"

    summary = snapshot_summary_dict(snapshot)

    lines: List[str] = []

    lines.append(f"## {heading}")
    lines.append("")
    lines.append(f"**Snapshot ID:** `{summary['snapshot_id']}`")
    lines.append("")
    lines.append(f"**Timestamp:** {summary['timestamp']}")
    lines.append("")
    lines.append(f"**Hostname:** {summary['hostname']}")
    lines.append("")
    lines.append(f"**Platform:** {summary['platform']}")
    lines.append("")
    lines.append(f"**Local IPs:** {format_inline_list(summary['local_ips'])}")
    lines.append("")
    lines.append(f"**Default gateways:** {format_inline_list(summary['default_gateways'])}")
    lines.append("")
    lines.append(f"**DNS servers:** {format_inline_list(summary['dns_servers'])}")
    lines.append("")
    lines.append(f"**Public IP:** {summary['public_ip'] or 'Not checked'}")
    lines.append("")
    lines.append(f"**Adapters:** {summary['adapter_count']}")
    lines.append("")
    lines.append(f"**Routes:** {summary['route_count']}")
    lines.append("")
    lines.append(f"**Listening ports:** {summary['listening_port_count']}")
    lines.append("")

    if summary["notes"]:
        lines.append("### Snapshot Notes")
        lines.append("")
        for note in summary["notes"]:
            lines.append(f"- {note}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"


def snapshot_summary_text(snapshot: Optional[NetworkSnapshot], heading: str) -> str:
    """
    Convert a snapshot summary to plain text.
    """

    if snapshot is None:
        return f"{heading}\n{'=' * len(heading)}\nNo snapshot available.\n"

    summary = snapshot_summary_dict(snapshot)

    lines: List[str] = []

    lines.append(heading)
    lines.append("=" * len(heading))
    lines.append(f"Snapshot ID: {summary['snapshot_id']}")
    lines.append(f"Timestamp: {summary['timestamp']}")
    lines.append(f"Hostname: {summary['hostname']}")
    lines.append(f"Platform: {summary['platform']}")
    lines.append(f"Local IPs: {format_plain_list(summary['local_ips'])}")
    lines.append(f"Default gateways: {format_plain_list(summary['default_gateways'])}")
    lines.append(f"DNS servers: {format_plain_list(summary['dns_servers'])}")
    lines.append(f"Public IP: {summary['public_ip'] or 'Not checked'}")
    lines.append(f"Adapters: {summary['adapter_count']}")
    lines.append(f"Routes: {summary['route_count']}")
    lines.append(f"Listening ports: {summary['listening_port_count']}")

    if summary["notes"]:
        lines.append("")
        lines.append("Snapshot Notes:")
        for note in summary["notes"]:
            lines.append(f"- {note}")

    return "\n".join(lines).strip() + "\n"


# ============================================================
# General Formatting Helpers
# ============================================================

def format_inline_list(values: List[Any]) -> str:
    """
    Format values as an inline Markdown-friendly list.
    """

    if not values:
        return "None"

    return ", ".join(f"`{value}`" for value in values)


def format_plain_list(values: List[Any]) -> str:
    """
    Format values as a plain text list.
    """

    if not values:
        return "None"

    return ", ".join(str(value) for value in values)


def markdown_table_escape(value: Any) -> str:
    """
    Escape a value for a simple Markdown table.
    """

    text = str(value)
    text = text.replace("|", "\\|")
    text = text.replace("\n", " ")
    return text


# ============================================================
# Change Formatting
# ============================================================

def changes_markdown(changes: List[ChangeFinding]) -> str:
    """
    Convert change findings to Markdown.
    """

    lines: List[str] = []

    lines.append("## Network Changes")
    lines.append("")

    if not changes:
        lines.append("No network changes were included in this report.")
        lines.append("")
        return "\n".join(lines).strip() + "\n"

    summary = count_severities(changes)

    lines.append("### Change Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---:|")
    lines.append(f"| Critical | {summary['critical']} |")
    lines.append(f"| High | {summary['high']} |")
    lines.append(f"| Warning | {summary['warning']} |")
    lines.append(f"| Low | {summary['low']} |")
    lines.append(f"| Info | {summary['info']} |")
    lines.append(f"| Total | {summary['total']} |")
    lines.append("")
    lines.append("### Findings")
    lines.append("")

    for finding in changes:
        lines.append(f"#### [{finding.severity.upper()}] {finding.title}")
        lines.append("")
        lines.append(f"**Category:** {finding.category or 'general'}")
        lines.append("")
        lines.append(f"**Details:** {finding.details}")
        lines.append("")

        if finding.recommendation:
            lines.append(f"**Recommendation:** {finding.recommendation}")
            lines.append("")

    return "\n".join(lines).strip() + "\n"


def changes_text(changes: List[ChangeFinding]) -> str:
    """
    Convert change findings to plain text.
    """

    lines: List[str] = []

    lines.append("Network Changes")
    lines.append("=" * 60)

    if not changes:
        lines.append("No network changes were included in this report.")
        return "\n".join(lines).strip() + "\n"

    summary = count_severities(changes)

    lines.append(f"Total: {summary['total']}")
    lines.append(f"Critical: {summary['critical']}")
    lines.append(f"High: {summary['high']}")
    lines.append(f"Warnings: {summary['warning']}")
    lines.append(f"Low: {summary['low']}")
    lines.append(f"Info: {summary['info']}")
    lines.append("")

    for index, finding in enumerate(changes, start=1):
        lines.append(f"{index}. [{finding.severity.upper()}] {finding.title}")
        lines.append(f"   Category: {finding.category or 'general'}")
        lines.append(f"   Details: {finding.details}")

        if finding.recommendation:
            lines.append(f"   Recommendation: {finding.recommendation}")

        lines.append("")

    return "\n".join(lines).strip() + "\n"


# ============================================================
# Exposure Formatting
# ============================================================

def exposures_markdown(exposures: List[ExposureFinding]) -> str:
    """
    Convert exposure findings to Markdown.
    """

    lines: List[str] = []

    lines.append("## Local Exposure")
    lines.append("")

    if not exposures:
        lines.append("No local exposure findings were included in this report.")
        lines.append("")
        return "\n".join(lines).strip() + "\n"

    summary = count_severities(exposures)

    lines.append("### Exposure Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---:|")
    lines.append(f"| Critical | {summary['critical']} |")
    lines.append(f"| High | {summary['high']} |")
    lines.append(f"| Warning | {summary['warning']} |")
    lines.append(f"| Low | {summary['low']} |")
    lines.append(f"| Info | {summary['info']} |")
    lines.append(f"| Total | {summary['total']} |")
    lines.append("")
    lines.append("### Findings")
    lines.append("")

    for finding in exposures:
        lines.append(f"#### [{finding.severity.upper()}] {finding.title}")
        lines.append("")

        if finding.port:
            lines.append(f"**Port:** `{finding.protocol} {finding.port}`")
            lines.append("")

        if finding.process_name:
            process = finding.process_name
            if finding.process_id is not None:
                process = f"{process} (PID {finding.process_id})"

            lines.append(f"**Process:** `{process}`")
            lines.append("")

        lines.append(f"**Details:** {finding.details}")
        lines.append("")

        if finding.recommendation:
            lines.append(f"**Recommendation:** {finding.recommendation}")
            lines.append("")

    return "\n".join(lines).strip() + "\n"


def exposures_text(exposures: List[ExposureFinding]) -> str:
    """
    Convert exposure findings to plain text.
    """

    lines: List[str] = []

    lines.append("Local Exposure")
    lines.append("=" * 60)

    if not exposures:
        lines.append("No local exposure findings were included in this report.")
        return "\n".join(lines).strip() + "\n"

    summary = count_severities(exposures)

    lines.append(f"Total: {summary['total']}")
    lines.append(f"Critical: {summary['critical']}")
    lines.append(f"High: {summary['high']}")
    lines.append(f"Warnings: {summary['warning']}")
    lines.append(f"Low: {summary['low']}")
    lines.append(f"Info: {summary['info']}")
    lines.append("")

    for index, finding in enumerate(exposures, start=1):
        lines.append(f"{index}. [{finding.severity.upper()}] {finding.title}")

        if finding.port:
            lines.append(f"   Port: {finding.protocol} {finding.port}")

        if finding.process_name:
            process = finding.process_name
            if finding.process_id is not None:
                process = f"{process} (PID {finding.process_id})"

            lines.append(f"   Process: {process}")

        lines.append(f"   Details: {finding.details}")

        if finding.recommendation:
            lines.append(f"   Recommendation: {finding.recommendation}")

        lines.append("")

    return "\n".join(lines).strip() + "\n"


# ============================================================
# Diagnostic Formatting
# ============================================================

def diagnostics_markdown(diagnostics: List[DiagnosticResult]) -> str:
    """
    Convert diagnostics to Markdown.
    """

    lines: List[str] = []

    lines.append("## Diagnostics")
    lines.append("")

    if not diagnostics:
        lines.append("No diagnostics were included in this report.")
        lines.append("")
        return "\n".join(lines).strip() + "\n"

    for result in diagnostics:
        lines.append(f"### {result.title}")
        lines.append("")
        lines.append(f"**Timestamp:** {result.timestamp}")
        lines.append("")
        lines.append(f"**Status:** {result.status}")
        lines.append("")
        lines.append(f"**Summary:** {result.summary}")
        lines.append("")
        lines.append(f"**Likely cause:** {result.likely_cause}")
        lines.append("")
        lines.append(f"**Recommendation:** {result.recommendation}")
        lines.append("")
        lines.append("#### Steps")
        lines.append("")
        lines.append("| Status | Step | Details |")
        lines.append("|---|---|---|")

        for step in result.steps:
            lines.append(
                "| "
                f"{markdown_table_escape(step.status)} | "
                f"{markdown_table_escape(step.name)} | "
                f"{markdown_table_escape(step.details)} |"
            )

        lines.append("")

    return "\n".join(lines).strip() + "\n"


def diagnostics_text(diagnostics: List[DiagnosticResult]) -> str:
    """
    Convert diagnostics to plain text.
    """

    lines: List[str] = []

    lines.append("Diagnostics")
    lines.append("=" * 60)

    if not diagnostics:
        lines.append("No diagnostics were included in this report.")
        return "\n".join(lines).strip() + "\n"

    for result in diagnostics:
        lines.append(result.title)
        lines.append("-" * 60)
        lines.append(f"Timestamp: {result.timestamp}")
        lines.append(f"Status: {result.status}")
        lines.append(f"Summary: {result.summary}")
        lines.append(f"Likely cause: {result.likely_cause}")
        lines.append(f"Recommendation: {result.recommendation}")
        lines.append("")
        lines.append("Steps:")

        for index, step in enumerate(result.steps, start=1):
            lines.append(f"{index}. [{step.status.upper()}] {step.name}")
            lines.append(f"   {step.details}")

        lines.append("")

    return "\n".join(lines).strip() + "\n"



# ============================================================
# System Status Formatting
# ============================================================

def _system_value(status: Optional[Dict[str, Any]], key: str, default: str = "N/A") -> Any:
    if not isinstance(status, dict):
        return default
    value = status.get(key, default)
    if value is None or value == "":
        return default
    return value


def _format_system_value(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(str(item) for item in value) if value else "N/A"
    return str(value if value is not None and value != "" else "N/A")


def system_status_markdown(system_status: Optional[Dict[str, Any]]) -> str:
    """
    Convert System page/network status into Markdown.
    """

    lines: List[str] = []
    lines.append("## System Network Status")
    lines.append("")

    if not system_status:
        lines.append("No System network status was included in this report.")
        lines.append("")
        return "\n".join(lines).strip() + "\n"

    lines.append(
        "> System status is a best-effort snapshot of local network identity, adapter configuration, "
        "wireless details, performance vitals, and security context. Public IP/location/provider data "
        "is only included when public lookup is enabled."
    )
    lines.append("")

    sections = [
        ("Connection Identity", [
            ("Collected", "collected_at"),
            ("Connection type", "connection_type"),
            ("SSID", "ssid"),
            ("BSSID", "bssid"),
            ("Host", "host"),
            ("Localhost", "localhost"),
            ("Public IP", "public_ip"),
            ("ISP", "isp"),
            ("ASN", "asn"),
            ("City", "city"),
            ("Region", "region"),
            ("Country", "country"),
            ("Coordinates", "coordinates"),
        ]),
        ("Network Configuration", [
            ("Adapter", "adapter_name"),
            ("Adapter description", "adapter_description"),
            ("Adapter MAC", "adapter_mac"),
            ("Internal IPs", "internal_ips"),
            ("Gateway", "gateway"),
            ("Subnet masks", "subnet_masks"),
            ("Broadcast addresses", "broadcast_addresses"),
            ("Network IDs", "network_ids"),
            ("DNS", "dns_servers"),
            ("DHCP server", "dhcp_server"),
            ("Proxy server", "proxy_server"),
            ("MTU", "mtu"),
        ]),
        ("Advanced Wireless", [
            ("Signal", "signal"),
            ("Radio type", "radio_type"),
            ("Protocol", "wifi_protocol"),
            ("Authentication", "authentication"),
            ("Cipher", "cipher"),
            ("Frequency band", "frequency_band"),
            ("Channel", "channel"),
            ("Receive link speed", "receive_rate_mbps"),
            ("Transmit link speed", "transmit_rate_mbps"),
        ]),
        ("Internet Speed Test", [
            ("Status", "speed_test_status"),
            ("Download", "speed_download_mbps"),
            ("Upload", "speed_upload_mbps"),
            ("Ping", "speed_ping_ms"),
            ("Server", "speed_server"),
        ]),
        ("Performance and Security Context", [
            ("Packet loss", "packet_loss"),
            ("Latency", "latency_ms"),
            ("Jitter", "jitter_ms"),
            ("Firewall profile", "firewall_profile"),
            ("Firewall enabled", "firewall_enabled"),
            ("VPN status", "vpn_status"),
            ("DNS privacy", "dns_privacy"),
            ("Gateway vendor hint", "gateway_vendor_hint"),
        ]),
    ]

    for title, rows in sections:
        lines.append(f"### {title}")
        lines.append("")
        lines.append("| Field | Value |")
        lines.append("|---|---|")
        for label, key in rows:
            lines.append(f"| {label} | `{_format_system_value(_system_value(system_status, key))}` |")
        lines.append("")

    neighbor_cache = _system_value(system_status, "neighbor_cache", [])
    if neighbor_cache:
        lines.append("### ARP / Neighbor Cache")
        lines.append("")
        lines.append("| IP | MAC | Type | Interface | Gateway |")
        lines.append("|---|---|---|---|---|")
        for row in neighbor_cache:
            if isinstance(row, dict):
                lines.append(
                    f"| `{row.get('ip', 'N/A')}` | `{row.get('mac', 'N/A')}` | "
                    f"`{row.get('type', '')}` | `{row.get('interface', '')}` | "
                    f"{'yes' if row.get('is_gateway') else 'no'} |"
                )
        lines.append("")
        lines.append(
            "ARP / neighbor cache entries are passive local observations, not a complete network scan."
        )
        lines.append("")

    unavailable = _system_value(system_status, "unavailable", [])
    if unavailable:
        lines.append("### Unavailable / Driver-dependent")
        lines.append("")
        for item in unavailable:
            lines.append(f"- {item}")
        lines.append("")

    notes = _system_value(system_status, "notes", [])
    if notes:
        lines.append("### System Notes")
        lines.append("")
        for item in notes:
            lines.append(f"- {item}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"


def system_status_text(system_status: Optional[Dict[str, Any]]) -> str:
    """
    Convert System page/network status into plain text.
    """

    lines: List[str] = []
    lines.append("System Network Status")
    lines.append("=" * 60)

    if not system_status:
        lines.append("No System network status was included in this report.")
        return "\n".join(lines).strip() + "\n"

    def add_section(title: str, rows: List[tuple]) -> None:
        lines.append("")
        lines.append(title)
        lines.append("-" * 60)
        for label, key in rows:
            lines.append(f"{label}: {_format_system_value(_system_value(system_status, key))}")

    add_section("Connection Identity", [
        ("Collected", "collected_at"),
        ("Connection type", "connection_type"),
        ("SSID", "ssid"),
        ("BSSID", "bssid"),
        ("Host", "host"),
        ("Localhost", "localhost"),
        ("Public IP", "public_ip"),
        ("ISP", "isp"),
        ("ASN", "asn"),
        ("City", "city"),
        ("Region", "region"),
        ("Country", "country"),
        ("Coordinates", "coordinates"),
    ])

    add_section("Network Configuration", [
        ("Adapter", "adapter_name"),
        ("Adapter description", "adapter_description"),
        ("Adapter MAC", "adapter_mac"),
        ("Internal IPs", "internal_ips"),
        ("Gateway", "gateway"),
        ("Subnet masks", "subnet_masks"),
        ("Broadcast addresses", "broadcast_addresses"),
        ("Network IDs", "network_ids"),
        ("DNS", "dns_servers"),
        ("DHCP server", "dhcp_server"),
        ("Proxy server", "proxy_server"),
        ("MTU", "mtu"),
    ])

    add_section("Advanced Wireless", [
        ("Signal", "signal"),
        ("Radio type", "radio_type"),
        ("Protocol", "wifi_protocol"),
        ("Authentication", "authentication"),
        ("Cipher", "cipher"),
        ("Frequency band", "frequency_band"),
        ("Channel", "channel"),
        ("Receive link speed", "receive_rate_mbps"),
        ("Transmit link speed", "transmit_rate_mbps"),
    ])

    add_section("Internet Speed Test", [
        ("Status", "speed_test_status"),
        ("Download", "speed_download_mbps"),
        ("Upload", "speed_upload_mbps"),
        ("Ping", "speed_ping_ms"),
        ("Server", "speed_server"),
    ])

    neighbor_cache = _system_value(system_status, "neighbor_cache", [])
    if neighbor_cache:
        lines.append("")
        lines.append("ARP / Neighbor Cache")
        lines.append("-" * 60)
        for row in neighbor_cache:
            if isinstance(row, dict):
                gateway = " gateway" if row.get("is_gateway") else ""
                entry_type = f" {row.get('type')}" if row.get("type") else ""
                interface = f" via {row.get('interface')}" if row.get("interface") else ""
                lines.append(f"{row.get('ip', 'N/A')}  {row.get('mac', 'N/A')}{entry_type}{gateway}{interface}")
        lines.append("Note: ARP / neighbor cache entries are passive local observations, not a complete network scan.")

    add_section("Performance and Security Context", [
        ("Packet loss", "packet_loss"),
        ("Latency", "latency_ms"),
        ("Jitter", "jitter_ms"),
        ("Firewall profile", "firewall_profile"),
        ("Firewall enabled", "firewall_enabled"),
        ("VPN status", "vpn_status"),
        ("DNS privacy", "dns_privacy"),
        ("Gateway vendor hint", "gateway_vendor_hint"),
    ])

    neighbor_cache = _system_value(system_status, "neighbor_cache", [])
    if neighbor_cache:
        lines.append("### ARP / Neighbor Cache")
        lines.append("")
        lines.append("| IP | MAC | Type | Interface | Gateway |")
        lines.append("|---|---|---|---|---|")
        for row in neighbor_cache:
            if isinstance(row, dict):
                lines.append(
                    f"| `{row.get('ip', 'N/A')}` | `{row.get('mac', 'N/A')}` | "
                    f"`{row.get('type', '')}` | `{row.get('interface', '')}` | "
                    f"{'yes' if row.get('is_gateway') else 'no'} |"
                )
        lines.append("")
        lines.append(
            "ARP / neighbor cache entries are passive local observations, not a complete network scan."
        )
        lines.append("")

    unavailable = _system_value(system_status, "unavailable", [])
    if unavailable:
        lines.append("")
        lines.append("Unavailable / Driver-dependent")
        lines.append("-" * 60)
        for item in unavailable:
            lines.append(f"- {item}")

    notes = _system_value(system_status, "notes", [])
    if notes:
        lines.append("")
        lines.append("System Notes")
        lines.append("-" * 60)
        for item in notes:
            lines.append(f"- {item}")

    return "\n".join(lines).strip() + "\n"


# ============================================================
# Plugin Formatting
# ============================================================

def plugin_results_markdown(plugin_results: List[PluginResult]) -> str:
    """
    Convert plugin results to Markdown.
    """

    lines: List[str] = []

    lines.append("## Plugin Results")
    lines.append("")

    if not plugin_results:
        lines.append("No plugin results were included in this report.")
        lines.append("")
        return "\n".join(lines).strip() + "\n"

    for result in plugin_results:
        lines.append(f"### {result.plugin_name}")
        lines.append("")
        lines.append(f"**Status:** {result.status}")
        lines.append("")

        if result.summary:
            lines.append(f"**Summary:** {result.summary}")
            lines.append("")

        if not result.findings:
            lines.append("No findings.")
            lines.append("")
            continue

        for finding in result.findings:
            lines.append(f"#### [{finding.severity.upper()}] {finding.title}")
            lines.append("")

            if finding.details:
                lines.append(f"**Details:** {finding.details}")
                lines.append("")

            if finding.recommendation:
                lines.append(f"**Recommendation:** {finding.recommendation}")
                lines.append("")

    return "\n".join(lines).strip() + "\n"


def plugin_results_text(plugin_results: List[PluginResult]) -> str:
    """
    Convert plugin results to plain text.
    """

    lines: List[str] = []

    lines.append("Plugin Results")
    lines.append("=" * 60)

    if not plugin_results:
        lines.append("No plugin results were included in this report.")
        return "\n".join(lines).strip() + "\n"

    for result in plugin_results:
        lines.append(f"Plugin: {result.plugin_name}")
        lines.append(f"Status: {result.status}")

        if result.summary:
            lines.append(f"Summary: {result.summary}")

        if result.findings:
            lines.append("Findings:")

            for index, finding in enumerate(result.findings, start=1):
                lines.append(f"{index}. [{finding.severity.upper()}] {finding.title}")

                if finding.details:
                    lines.append(f"   Details: {finding.details}")

                if finding.recommendation:
                    lines.append(f"   Recommendation: {finding.recommendation}")
        else:
            lines.append("Findings: none")

        lines.append("")

    return "\n".join(lines).strip() + "\n"


# ============================================================
# Notes Formatting
# ============================================================

def notes_markdown(notes: List[str]) -> str:
    """
    Convert notes to Markdown.
    """

    lines: List[str] = []

    lines.append("## Notes")
    lines.append("")

    if not notes:
        lines.append("No notes were included.")
        lines.append("")
        return "\n".join(lines).strip() + "\n"

    for note in notes:
        lines.append(f"- {note}")

    lines.append("")
    return "\n".join(lines).strip() + "\n"


def notes_text(notes: List[str]) -> str:
    """
    Convert notes to plain text.
    """

    lines: List[str] = []

    lines.append("Notes")
    lines.append("=" * 60)

    if not notes:
        lines.append("No notes were included.")
        return "\n".join(lines).strip() + "\n"

    for note in notes:
        lines.append(f"- {note}")

    return "\n".join(lines).strip() + "\n"


# ============================================================
# Full Report Generation
# ============================================================

def report_overview_markdown(bundle: ReportBundle) -> str:
    """
    Generate a high-level Markdown overview.
    """

    change_summary = count_severities(bundle.changes)
    exposure_summary = count_severities(bundle.exposures)

    diagnostic_statuses = [item.status for item in bundle.diagnostics]
    plugin_count = len(bundle.plugin_results)

    lines: List[str] = []

    lines.append("## Overview")
    lines.append("")
    lines.append(f"**Generated at:** {bundle.generated_at}")
    lines.append("")
    lines.append(f"**Current snapshot:** `{bundle.current_snapshot.snapshot_id}`" if bundle.current_snapshot else "**Current snapshot:** None")
    lines.append("")
    lines.append(f"**Previous snapshot:** `{bundle.previous_snapshot.snapshot_id}`" if bundle.previous_snapshot else "**Previous snapshot:** None")
    lines.append("")
    lines.append(f"**Network change findings:** {change_summary['total']}")
    lines.append("")
    lines.append(f"**Exposure findings:** {exposure_summary['total']}")
    lines.append("")
    lines.append(f"**Diagnostics included:** {len(bundle.diagnostics)}")
    lines.append("")
    lines.append(f"**Diagnostic statuses:** {format_plain_list(diagnostic_statuses)}")
    lines.append("")
    lines.append(f"**Plugin results:** {plugin_count}")
    lines.append("")

    return "\n".join(lines).strip() + "\n"


def report_overview_text(bundle: ReportBundle) -> str:
    """
    Generate a high-level plain text overview.
    """

    change_summary = count_severities(bundle.changes)
    exposure_summary = count_severities(bundle.exposures)

    diagnostic_statuses = [item.status for item in bundle.diagnostics]

    lines: List[str] = []

    lines.append("Overview")
    lines.append("=" * 60)
    lines.append(f"Generated at: {bundle.generated_at}")
    lines.append(f"Current snapshot: {bundle.current_snapshot.snapshot_id if bundle.current_snapshot else 'None'}")
    lines.append(f"Previous snapshot: {bundle.previous_snapshot.snapshot_id if bundle.previous_snapshot else 'None'}")
    lines.append(f"Network change findings: {change_summary['total']}")
    lines.append(f"Exposure findings: {exposure_summary['total']}")
    lines.append(f"Diagnostics included: {len(bundle.diagnostics)}")
    lines.append(f"Diagnostic statuses: {format_plain_list(diagnostic_statuses)}")
    lines.append(f"System status included: {'yes' if getattr(bundle, 'system_status', None) else 'no'}")
    lines.append(f"Plugin results: {len(bundle.plugin_results)}")

    return "\n".join(lines).strip() + "\n"


def generate_markdown_report(bundle: ReportBundle) -> str:
    """
    Generate a full Markdown report.
    """

    lines: List[str] = []

    lines.append(f"# {bundle.title}")
    lines.append("")
    lines.append(report_overview_markdown(bundle))
    lines.append(snapshot_summary_markdown(bundle.current_snapshot, "Current Snapshot"))
    lines.append(snapshot_summary_markdown(bundle.previous_snapshot, "Previous Snapshot"))
    lines.append(changes_markdown(bundle.changes))
    lines.append(exposures_markdown(bundle.exposures))
    lines.append(diagnostics_markdown(bundle.diagnostics))
    lines.append(system_status_markdown(getattr(bundle, "system_status", None)))
    lines.append(plugin_results_markdown(bundle.plugin_results))
    lines.append(notes_markdown(bundle.notes))

    return "\n".join(lines).strip() + "\n"


def generate_text_report(bundle: ReportBundle) -> str:
    """
    Generate a full plain text report.
    """

    lines: List[str] = []

    lines.append(bundle.title)
    lines.append("=" * len(bundle.title))
    lines.append("")
    lines.append(report_overview_text(bundle))
    lines.append("")
    lines.append(snapshot_summary_text(bundle.current_snapshot, "Current Snapshot"))
    lines.append("")
    lines.append(snapshot_summary_text(bundle.previous_snapshot, "Previous Snapshot"))
    lines.append("")
    lines.append(changes_text(bundle.changes))
    lines.append("")
    lines.append(exposures_text(bundle.exposures))
    lines.append("")
    lines.append(diagnostics_text(bundle.diagnostics))
    lines.append("")
    lines.append(system_status_text(getattr(bundle, "system_status", None)))
    lines.append("")
    lines.append(plugin_results_text(bundle.plugin_results))
    lines.append("")
    lines.append(notes_text(bundle.notes))

    return "\n".join(lines).strip() + "\n"


def generate_json_report(bundle: ReportBundle) -> str:
    """
    Generate a full JSON report.
    """

    return json.dumps(dataclass_to_dict(bundle), indent=4, sort_keys=True)


# ============================================================
# Save Reports
# ============================================================

def save_report(content: str, filename: Optional[str] = None) -> Path:
    """
    Save report content to the reports folder.
    """

    ensure_app_dirs()

    if filename is None:
        filename = default_report_filename("md")

    filename = safe_filename(filename)
    path = REPORT_DIR / filename

    with path.open("w", encoding="utf-8") as file:
        file.write(content)

    return path


def save_markdown_report(bundle: ReportBundle, filename: Optional[str] = None) -> Path:
    """
    Generate and save a Markdown report.
    """

    if filename is None:
        filename = default_report_filename("md")

    content = generate_markdown_report(bundle)
    return save_report(content, filename)


def save_text_report(bundle: ReportBundle, filename: Optional[str] = None) -> Path:
    """
    Generate and save a plain text report.
    """

    if filename is None:
        filename = default_report_filename("txt")

    content = generate_text_report(bundle)
    return save_report(content, filename)


def save_json_report(bundle: ReportBundle, filename: Optional[str] = None) -> Path:
    """
    Generate and save a JSON report.
    """

    if filename is None:
        filename = default_report_filename("json")

    content = generate_json_report(bundle)
    return save_report(content, filename)


def save_all_report_formats(
    bundle: ReportBundle,
    base_filename: Optional[str] = None,
) -> Dict[str, Path]:
    """
    Save Markdown, text, and JSON versions of the same report.
    """

    if base_filename is None:
        base_filename = f"ClearNet_report_{now_for_filename()}"

    base_filename = safe_filename(base_filename)
    base_filename = Path(base_filename).stem

    paths = {
        "markdown": save_markdown_report(bundle, f"{base_filename}.md"),
        "text": save_text_report(bundle, f"{base_filename}.txt"),
        "json": save_json_report(bundle, f"{base_filename}.json"),
    }

    return paths


# ============================================================
# Convenience Runner
# ============================================================

def create_full_report_from_current_state(
    include_diagnostics: bool = True,
    include_plugins: bool = True,
    save_snapshot_after: bool = True,
) -> ReportBundle:
    """
    Convenience function that creates a full report from the current system state.

    This imports the engines locally to avoid circular import problems.
    """

    from snapshot_engine import create_snapshot, get_latest_snapshot, save_snapshot
    from compare_engine import compare_snapshots
    from exposure import analyze_exposure
    from diagnostics import run_basic_diagnostics
    from plugin_manager import run_all_plugins

    previous_snapshot = get_latest_snapshot()
    current_snapshot = create_snapshot()

    changes = compare_snapshots(previous_snapshot, current_snapshot)
    exposures = analyze_exposure(current_snapshot)

    diagnostics: List[DiagnosticResult] = []
    if include_diagnostics:
        diagnostics.append(run_basic_diagnostics(current_snapshot))

    plugin_results: List[PluginResult] = []
    if include_plugins:
        plugin_results = run_all_plugins(snapshot=current_snapshot)

    if save_snapshot_after:
        save_snapshot(current_snapshot)

    return create_report_bundle(
        current_snapshot=current_snapshot,
        previous_snapshot=previous_snapshot,
        changes=changes,
        exposures=exposures,
        diagnostics=diagnostics,
        plugin_results=plugin_results,
        notes=[
            "This report was generated locally by ClearNet.",
            "Findings are defensive awareness notes, not proof of compromise.",
        ],
    )


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    print("Generating ClearNet report...")
    print()

    bundle = create_full_report_from_current_state(
        include_diagnostics=True,
        include_plugins=True,
        save_snapshot_after=True,
    )

    paths = save_all_report_formats(bundle)

    print("Reports saved:")
    for report_type, path in paths.items():
        print(f"- {report_type}: {path}")