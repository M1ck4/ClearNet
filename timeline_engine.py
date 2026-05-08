"""
ClearNet - timeline_engine.py

This module builds a timeline from saved ClearNet snapshots.

Why this matters:

A single snapshot tells you what the network looks like now.
A comparison tells you what changed since the previous snapshot.
A timeline tells you the story.

This module answers questions like:

- When did this port first appear?
- When did this process begin listening?
- When did DNS change?
- When did the gateway change?
- When did a new adapter appear?
- When did a firewall profile change?
- Has this exposure been present for days, weeks, or only one snapshot?

The timeline engine is passive and defensive.

It does not scan.
It does not change firewall rules.
It only reads saved snapshots and produces events.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from models import (
    NetworkSnapshot,
    ListeningPort,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_WARNING,
    SEVERITY_HIGH,
)

from snapshot_engine import (
    list_snapshot_files,
    load_snapshot,
)


# ============================================================
# Event Types
# ============================================================

EVENT_SNAPSHOT = "snapshot"
EVENT_PORT_OPENED = "port_opened"
EVENT_PORT_CLOSED = "port_closed"
EVENT_PORT_PROCESS_CHANGED = "port_process_changed"
EVENT_DNS_CHANGED = "dns_changed"
EVENT_GATEWAY_CHANGED = "gateway_changed"
EVENT_LOCAL_IP_CHANGED = "local_ip_changed"
EVENT_ADAPTER_CHANGED = "adapter_changed"
EVENT_FIREWALL_CHANGED = "firewall_changed"
EVENT_PUBLIC_IP_CHANGED = "public_ip_changed"
EVENT_HOST_CHANGED = "host_changed"


# ============================================================
# Data Models
# ============================================================

@dataclass
class TimelineEvent:
    """
    One event in the ClearNet historical timeline.
    """

    timestamp: str = ""
    event_type: str = ""
    severity: str = SEVERITY_INFO
    title: str = ""
    details: str = ""
    snapshot_id: str = ""

    old_value: Any = None
    new_value: Any = None

    key: str = ""
    category: str = ""

    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TimelineSummary:
    """
    Summary of generated timeline events.
    """

    snapshot_count: int = 0
    event_count: int = 0
    first_snapshot_time: str = ""
    last_snapshot_time: str = ""

    high_count: int = 0
    warning_count: int = 0
    low_count: int = 0
    info_count: int = 0

    port_opened_count: int = 0
    port_closed_count: int = 0
    dns_change_count: int = 0
    gateway_change_count: int = 0
    adapter_change_count: int = 0
    firewall_change_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TimelineResult:
    """
    Full timeline result.
    """

    snapshots: List[NetworkSnapshot] = field(default_factory=list)
    events: List[TimelineEvent] = field(default_factory=list)
    summary: TimelineSummary = field(default_factory=TimelineSummary)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "snapshots": [
                snapshot.to_dict() if hasattr(snapshot, "to_dict") else {}
                for snapshot in self.snapshots
            ],
            "events": [event.to_dict() for event in self.events],
            "summary": self.summary.to_dict(),
        }


# ============================================================
# Time Helpers
# ============================================================

def parse_time(value: str) -> datetime:
    """
    Parse an ISO timestamp safely.

    Returns datetime.min with UTC if parsing fails, so bad timestamps sort first.
    """

    if not value:
        return datetime.min.replace(tzinfo=timezone.utc)

    try:
        cleaned = value.strip()

        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"

        parsed = datetime.fromisoformat(cleaned)

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed

    except Exception:
        return datetime.min.replace(tzinfo=timezone.utc)


def timeline_sort_key(event: TimelineEvent) -> Tuple[datetime, str, str]:
    """
    Sort key for events.
    """

    return (
        parse_time(event.timestamp),
        event.event_type,
        event.title,
    )


# ============================================================
# Snapshot Loading
# ============================================================

def load_all_snapshots() -> List[NetworkSnapshot]:
    """
    Load all saved snapshots from disk.
    """

    snapshots: List[NetworkSnapshot] = []

    for path in list_snapshot_files():
        snapshot = load_snapshot(path)

        if snapshot is not None:
            snapshots.append(snapshot)

    snapshots.sort(key=lambda item: parse_time(item.timestamp))
    return snapshots


def load_recent_snapshots(limit: int = 50) -> List[NetworkSnapshot]:
    """
    Load the most recent saved snapshots.
    """

    snapshots = load_all_snapshots()

    if limit <= 0:
        return snapshots

    return snapshots[-limit:]


# ============================================================
# Snapshot Field Helpers
# ============================================================

def safe_list(value: Any) -> List[Any]:
    """
    Return value as a list.
    """

    if value is None:
        return []

    if isinstance(value, list):
        return value

    return [value]


def sorted_text_list(value: Any) -> List[str]:
    """
    Convert a value/list to a sorted unique text list.
    """

    items = [str(item).strip() for item in safe_list(value) if str(item).strip()]
    return sorted(set(items))


def snapshot_timestamp(snapshot: NetworkSnapshot) -> str:
    """
    Return snapshot timestamp.
    """

    return getattr(snapshot, "timestamp", "") or ""


def snapshot_id(snapshot: NetworkSnapshot) -> str:
    """
    Return snapshot ID.
    """

    return getattr(snapshot, "snapshot_id", "") or ""


def get_snapshot_dns(snapshot: NetworkSnapshot) -> List[str]:
    return sorted_text_list(getattr(snapshot, "dns_servers", []))


def get_snapshot_gateways(snapshot: NetworkSnapshot) -> List[str]:
    return sorted_text_list(getattr(snapshot, "default_gateways", []))


def get_snapshot_local_ips(snapshot: NetworkSnapshot) -> List[str]:
    return sorted_text_list(getattr(snapshot, "local_ips", []))


def get_snapshot_adapters(snapshot: NetworkSnapshot) -> List[str]:
    """
    Return stable adapter labels from snapshot adapters.

    This function is deliberately forgiving because the exact adapter model
    may evolve as ClearNet grows.
    """

    adapters = getattr(snapshot, "adapters", []) or []
    labels: List[str] = []

    for adapter in adapters:
        name = getattr(adapter, "name", "") or getattr(adapter, "adapter_name", "") or ""
        description = getattr(adapter, "description", "") or ""
        mac = getattr(adapter, "mac_address", "") or ""

        label_parts = [part for part in [name, description, mac] if part]
        label = " | ".join(label_parts)

        if label:
            labels.append(label)

    return sorted(set(labels))


def get_snapshot_public_ip(snapshot: NetworkSnapshot) -> str:
    """
    Return public IP if available.
    """

    value = getattr(snapshot, "public_ip", "") or ""
    return str(value).strip()


def get_firewall_state(snapshot: NetworkSnapshot) -> List[str]:
    """
    Return stable firewall profile state labels.
    """

    firewall = getattr(snapshot, "firewall", None)

    if firewall is None:
        return []

    profiles = getattr(firewall, "profiles", []) or []
    labels: List[str] = []

    for profile in profiles:
        name = getattr(profile, "name", "") or "Unknown"
        enabled = getattr(profile, "enabled", None)

        if enabled is True:
            state = "enabled"
        elif enabled is False:
            state = "disabled"
        else:
            state = "unknown"

        labels.append(f"{name}:{state}")

    return sorted(set(labels))


# ============================================================
# Port Identity Helpers
# ============================================================

def normalize_process_name(value: str) -> str:
    return (value or "").strip().lower()


def normalize_address(value: str) -> str:
    return (value or "").strip().lower()


def listening_port_key(port: ListeningPort) -> str:
    """
    Create a stable key for a listening port.

    The process name is intentionally NOT part of the key, so the timeline can
    detect when the process owning the same port changes.
    """

    protocol = (getattr(port, "protocol", "") or "TCP").upper()
    local_address = normalize_address(getattr(port, "local_address", "") or "")
    port_number = int(getattr(port, "port", 0) or 0)

    return f"{protocol}|{local_address}|{port_number}"


def listening_port_process_identity(port: ListeningPort) -> str:
    """
    Return a process identity string for a listening port.
    """

    process_name = getattr(port, "process_name", "") or ""
    process_id = getattr(port, "process_id", None)

    if process_id is not None:
        return f"{process_name} (PID {process_id})"

    return process_name or "Unknown process"


def listening_port_display(port: ListeningPort) -> str:
    """
    Return a readable listening port label.
    """

    protocol = (getattr(port, "protocol", "") or "TCP").upper()
    address = getattr(port, "local_address", "") or "unknown"
    port_number = int(getattr(port, "port", 0) or 0)
    process = listening_port_process_identity(port)

    return f"{protocol} {address}:{port_number} owned by {process}"


def listening_port_map(snapshot: NetworkSnapshot) -> Dict[str, ListeningPort]:
    """
    Return listening ports keyed by protocol/address/port.
    """

    ports = getattr(snapshot, "listening_ports", []) or []
    result: Dict[str, ListeningPort] = {}

    for port in ports:
        key = listening_port_key(port)
        result[key] = port

    return result


def severity_for_open_port(port: ListeningPort) -> str:
    """
    Return rough severity for newly opened port events.
    """

    port_number = int(getattr(port, "port", 0) or 0)
    address = normalize_address(getattr(port, "local_address", "") or "")

    broad = address in {"0.0.0.0", "::", "[::]", "*"}

    if port_number in {23, 2375, 5555}:
        return SEVERITY_HIGH

    if port_number in {135, 139, 445, 3389, 5900}:
        return SEVERITY_WARNING

    if broad:
        return SEVERITY_LOW

    return SEVERITY_INFO


# ============================================================
# Event Creation Helpers
# ============================================================

def make_event(
    snapshot: NetworkSnapshot,
    event_type: str,
    severity: str,
    title: str,
    details: str,
    old_value: Any = None,
    new_value: Any = None,
    key: str = "",
    category: str = "",
    metadata: Optional[Dict[str, Any]] = None,
) -> TimelineEvent:
    """
    Create a TimelineEvent.
    """

    return TimelineEvent(
        timestamp=snapshot_timestamp(snapshot),
        event_type=event_type,
        severity=severity,
        title=title,
        details=details,
        snapshot_id=snapshot_id(snapshot),
        old_value=old_value,
        new_value=new_value,
        key=key,
        category=category,
        metadata=metadata or {},
    )


def make_snapshot_event(snapshot: NetworkSnapshot) -> TimelineEvent:
    """
    Create event for a snapshot being recorded.
    """

    hostname = getattr(snapshot, "hostname", "") or "Unknown host"

    return make_event(
        snapshot=snapshot,
        event_type=EVENT_SNAPSHOT,
        severity=SEVERITY_INFO,
        title="Snapshot recorded",
        details=f"Snapshot recorded for {hostname}.",
        key=snapshot_id(snapshot),
        category="snapshot",
    )


# ============================================================
# Comparison Logic
# ============================================================

def compare_simple_list_field(
    previous: NetworkSnapshot,
    current: NetworkSnapshot,
    previous_values: List[str],
    current_values: List[str],
    event_type: str,
    title: str,
    category: str,
    severity: str = SEVERITY_LOW,
) -> List[TimelineEvent]:
    """
    Compare simple list fields and produce one event when changed.
    """

    if previous_values == current_values:
        return []

    return [
        make_event(
            snapshot=current,
            event_type=event_type,
            severity=severity,
            title=title,
            details=(
                f"{title}. "
                f"Previous: {', '.join(previous_values) if previous_values else 'none'}. "
                f"Current: {', '.join(current_values) if current_values else 'none'}."
            ),
            old_value=previous_values,
            new_value=current_values,
            category=category,
        )
    ]


def compare_ports(
    previous: NetworkSnapshot,
    current: NetworkSnapshot,
) -> List[TimelineEvent]:
    """
    Compare listening ports between two snapshots.
    """

    events: List[TimelineEvent] = []

    old_ports = listening_port_map(previous)
    new_ports = listening_port_map(current)

    old_keys = set(old_ports.keys())
    new_keys = set(new_ports.keys())

    opened = sorted(new_keys - old_keys)
    closed = sorted(old_keys - new_keys)
    common = sorted(old_keys.intersection(new_keys))

    for key in opened:
        port = new_ports[key]
        display = listening_port_display(port)

        events.append(
            make_event(
                snapshot=current,
                event_type=EVENT_PORT_OPENED,
                severity=severity_for_open_port(port),
                title="Listening port opened",
                details=f"A new listening port appeared: {display}.",
                old_value=None,
                new_value=port_to_dict(port),
                key=key,
                category="port",
                metadata={
                    "port": int(getattr(port, "port", 0) or 0),
                    "process_name": getattr(port, "process_name", "") or "",
                    "process_id": getattr(port, "process_id", None),
                    "local_address": getattr(port, "local_address", "") or "",
                    "protocol": getattr(port, "protocol", "") or "TCP",
                },
            )
        )

    for key in closed:
        port = old_ports[key]
        display = listening_port_display(port)

        events.append(
            make_event(
                snapshot=current,
                event_type=EVENT_PORT_CLOSED,
                severity=SEVERITY_INFO,
                title="Listening port closed",
                details=f"A listening port disappeared: {display}.",
                old_value=port_to_dict(port),
                new_value=None,
                key=key,
                category="port",
                metadata={
                    "port": int(getattr(port, "port", 0) or 0),
                    "process_name": getattr(port, "process_name", "") or "",
                    "process_id": getattr(port, "process_id", None),
                    "local_address": getattr(port, "local_address", "") or "",
                    "protocol": getattr(port, "protocol", "") or "TCP",
                },
            )
        )

    for key in common:
        old_port = old_ports[key]
        new_port = new_ports[key]

        old_process = listening_port_process_identity(old_port)
        new_process = listening_port_process_identity(new_port)

        if old_process != new_process:
            events.append(
                make_event(
                    snapshot=current,
                    event_type=EVENT_PORT_PROCESS_CHANGED,
                    severity=SEVERITY_WARNING,
                    title="Listening port owner changed",
                    details=(
                        f"The owner of listening port {key} changed. "
                        f"Previous owner: {old_process}. Current owner: {new_process}."
                    ),
                    old_value=port_to_dict(old_port),
                    new_value=port_to_dict(new_port),
                    key=key,
                    category="port",
                    metadata={
                        "old_process": old_process,
                        "new_process": new_process,
                    },
                )
            )

    return events


def port_to_dict(port: ListeningPort) -> Dict[str, Any]:
    """
    Convert ListeningPort to dictionary safely.
    """

    if hasattr(port, "to_dict"):
        try:
            return port.to_dict()
        except Exception:
            pass

    return {
        "protocol": getattr(port, "protocol", "") or "TCP",
        "local_address": getattr(port, "local_address", "") or "",
        "port": int(getattr(port, "port", 0) or 0),
        "process_name": getattr(port, "process_name", "") or "",
        "process_id": getattr(port, "process_id", None),
        "service_label": getattr(port, "service_label", "") or "",
        "risk_note": getattr(port, "risk_note", "") or "",
    }


def compare_snapshots_for_timeline(
    previous: NetworkSnapshot,
    current: NetworkSnapshot,
) -> List[TimelineEvent]:
    """
    Generate timeline events for transition from previous snapshot to current.
    """

    events: List[TimelineEvent] = []

    events.extend(compare_ports(previous, current))

    events.extend(
        compare_simple_list_field(
            previous=previous,
            current=current,
            previous_values=get_snapshot_dns(previous),
            current_values=get_snapshot_dns(current),
            event_type=EVENT_DNS_CHANGED,
            title="DNS servers changed",
            category="dns",
            severity=SEVERITY_WARNING,
        )
    )

    events.extend(
        compare_simple_list_field(
            previous=previous,
            current=current,
            previous_values=get_snapshot_gateways(previous),
            current_values=get_snapshot_gateways(current),
            event_type=EVENT_GATEWAY_CHANGED,
            title="Default gateway changed",
            category="gateway",
            severity=SEVERITY_WARNING,
        )
    )

    events.extend(
        compare_simple_list_field(
            previous=previous,
            current=current,
            previous_values=get_snapshot_local_ips(previous),
            current_values=get_snapshot_local_ips(current),
            event_type=EVENT_LOCAL_IP_CHANGED,
            title="Local IP addresses changed",
            category="ip",
            severity=SEVERITY_LOW,
        )
    )

    events.extend(
        compare_simple_list_field(
            previous=previous,
            current=current,
            previous_values=get_snapshot_adapters(previous),
            current_values=get_snapshot_adapters(current),
            event_type=EVENT_ADAPTER_CHANGED,
            title="Network adapters changed",
            category="adapter",
            severity=SEVERITY_LOW,
        )
    )

    events.extend(
        compare_simple_list_field(
            previous=previous,
            current=current,
            previous_values=get_firewall_state(previous),
            current_values=get_firewall_state(current),
            event_type=EVENT_FIREWALL_CHANGED,
            title="Firewall profile state changed",
            category="firewall",
            severity=SEVERITY_WARNING,
        )
    )

    old_public_ip = get_snapshot_public_ip(previous)
    new_public_ip = get_snapshot_public_ip(current)

    if old_public_ip != new_public_ip:
        events.append(
            make_event(
                snapshot=current,
                event_type=EVENT_PUBLIC_IP_CHANGED,
                severity=SEVERITY_LOW,
                title="Public IP changed",
                details=(
                    f"Public IP changed. Previous: {old_public_ip or 'unknown'}. "
                    f"Current: {new_public_ip or 'unknown'}."
                ),
                old_value=old_public_ip,
                new_value=new_public_ip,
                category="public_ip",
            )
        )

    old_host = getattr(previous, "hostname", "") or ""
    new_host = getattr(current, "hostname", "") or ""

    if old_host and new_host and old_host != new_host:
        events.append(
            make_event(
                snapshot=current,
                event_type=EVENT_HOST_CHANGED,
                severity=SEVERITY_WARNING,
                title="Hostname changed",
                details=f"Hostname changed from {old_host} to {new_host}.",
                old_value=old_host,
                new_value=new_host,
                category="host",
            )
        )

    return events


# ============================================================
# Timeline Build
# ============================================================

def build_timeline(
    snapshots: Optional[List[NetworkSnapshot]] = None,
    include_snapshot_events: bool = True,
) -> TimelineResult:
    """
    Build a full timeline from snapshots.
    """

    if snapshots is None:
        snapshots = load_all_snapshots()

    snapshots = sorted(snapshots, key=lambda item: parse_time(item.timestamp))

    events: List[TimelineEvent] = []

    if include_snapshot_events:
        for snapshot in snapshots:
            events.append(make_snapshot_event(snapshot))

    for index in range(1, len(snapshots)):
        previous = snapshots[index - 1]
        current = snapshots[index]
        events.extend(compare_snapshots_for_timeline(previous, current))

    events.sort(key=timeline_sort_key)

    summary = summarize_timeline(snapshots, events)

    return TimelineResult(
        snapshots=snapshots,
        events=events,
        summary=summary,
    )


def build_recent_timeline(
    limit: int = 50,
    include_snapshot_events: bool = True,
) -> TimelineResult:
    """
    Build timeline from recent snapshots.
    """

    snapshots = load_recent_snapshots(limit=limit)
    return build_timeline(
        snapshots=snapshots,
        include_snapshot_events=include_snapshot_events,
    )


# ============================================================
# Summary and Filtering
# ============================================================

def summarize_timeline(
    snapshots: List[NetworkSnapshot],
    events: List[TimelineEvent],
) -> TimelineSummary:
    """
    Summarize timeline events.
    """

    summary = TimelineSummary(
        snapshot_count=len(snapshots),
        event_count=len(events),
    )

    if snapshots:
        summary.first_snapshot_time = snapshot_timestamp(snapshots[0])
        summary.last_snapshot_time = snapshot_timestamp(snapshots[-1])

    for event in events:
        severity = (event.severity or SEVERITY_INFO).lower()

        if severity == SEVERITY_HIGH:
            summary.high_count += 1
        elif severity == SEVERITY_WARNING:
            summary.warning_count += 1
        elif severity == SEVERITY_LOW:
            summary.low_count += 1
        else:
            summary.info_count += 1

        if event.event_type == EVENT_PORT_OPENED:
            summary.port_opened_count += 1
        elif event.event_type == EVENT_PORT_CLOSED:
            summary.port_closed_count += 1
        elif event.event_type == EVENT_DNS_CHANGED:
            summary.dns_change_count += 1
        elif event.event_type == EVENT_GATEWAY_CHANGED:
            summary.gateway_change_count += 1
        elif event.event_type == EVENT_ADAPTER_CHANGED:
            summary.adapter_change_count += 1
        elif event.event_type == EVENT_FIREWALL_CHANGED:
            summary.firewall_change_count += 1

    return summary


def filter_events_by_severity(
    events: List[TimelineEvent],
    minimum_severity: str = SEVERITY_INFO,
) -> List[TimelineEvent]:
    """
    Filter timeline events by minimum severity.
    """

    rank = {
        SEVERITY_INFO: 1,
        SEVERITY_LOW: 2,
        SEVERITY_WARNING: 3,
        SEVERITY_HIGH: 4,
    }

    minimum = rank.get(minimum_severity, 1)

    return [
        event for event in events
        if rank.get(event.severity, 1) >= minimum
    ]


def filter_events_by_category(
    events: List[TimelineEvent],
    category: str,
) -> List[TimelineEvent]:
    """
    Filter timeline events by category.
    """

    category = (category or "").lower()

    return [
        event for event in events
        if (event.category or "").lower() == category
    ]


def find_first_event_for_key(
    events: List[TimelineEvent],
    key: str,
    event_type: Optional[str] = None,
) -> Optional[TimelineEvent]:
    """
    Find first event for a key.
    """

    for event in sorted(events, key=timeline_sort_key):
        if event.key != key:
            continue

        if event_type and event.event_type != event_type:
            continue

        return event

    return None


def find_port_history(
    events: List[TimelineEvent],
    port_number: int,
) -> List[TimelineEvent]:
    """
    Return all timeline events involving a port number.
    """

    result: List[TimelineEvent] = []

    for event in events:
        metadata_port = event.metadata.get("port")

        if metadata_port == port_number:
            result.append(event)
            continue

        if f":{port_number}" in event.key:
            result.append(event)

    return sorted(result, key=timeline_sort_key)


# ============================================================
# Text Formatting
# ============================================================

def timeline_summary_to_text(summary: TimelineSummary) -> str:
    """
    Format timeline summary.
    """

    lines: List[str] = []

    lines.append("Timeline Summary")
    lines.append("=" * 60)
    lines.append(f"Snapshots: {summary.snapshot_count}")
    lines.append(f"Events: {summary.event_count}")
    lines.append(f"First snapshot: {summary.first_snapshot_time or 'None'}")
    lines.append(f"Last snapshot: {summary.last_snapshot_time or 'None'}")
    lines.append("")
    lines.append(f"High: {summary.high_count}")
    lines.append(f"Warnings: {summary.warning_count}")
    lines.append(f"Low: {summary.low_count}")
    lines.append(f"Info: {summary.info_count}")
    lines.append("")
    lines.append(f"Ports opened: {summary.port_opened_count}")
    lines.append(f"Ports closed: {summary.port_closed_count}")
    lines.append(f"DNS changes: {summary.dns_change_count}")
    lines.append(f"Gateway changes: {summary.gateway_change_count}")
    lines.append(f"Adapter changes: {summary.adapter_change_count}")
    lines.append(f"Firewall changes: {summary.firewall_change_count}")

    return "\n".join(lines)


def timeline_event_to_text(event: TimelineEvent, index: Optional[int] = None) -> str:
    """
    Format one timeline event.
    """

    prefix = f"{index}. " if index is not None else ""

    lines: List[str] = []

    lines.append(f"{prefix}[{event.severity.upper()}] {event.timestamp} - {event.title}")
    lines.append(f"   Type: {event.event_type}")
    lines.append(f"   Category: {event.category or 'general'}")
    lines.append(f"   Details: {event.details}")

    if event.snapshot_id:
        lines.append(f"   Snapshot: {event.snapshot_id}")

    if event.key:
        lines.append(f"   Key: {event.key}")

    return "\n".join(lines)


def timeline_events_to_text(
    events: List[TimelineEvent],
    limit: int = 200,
) -> str:
    """
    Format timeline events.
    """

    if not events:
        return "No timeline events found."

    shown = events[-limit:] if limit > 0 else events

    lines: List[str] = []

    lines.append("Timeline Events")
    lines.append("=" * 60)

    for index, event in enumerate(shown, start=1):
        lines.append(timeline_event_to_text(event, index=index))
        lines.append("")

    if limit > 0 and len(events) > limit:
        lines.append(f"Showing latest {limit} of {len(events)} events.")

    return "\n".join(lines).strip()


def timeline_result_to_text(
    result: TimelineResult,
    event_limit: int = 200,
) -> str:
    """
    Format full timeline result.
    """

    lines: List[str] = []

    lines.append(timeline_summary_to_text(result.summary))
    lines.append("")
    lines.append(timeline_events_to_text(result.events, limit=event_limit))

    return "\n".join(lines).strip()


def port_history_to_text(
    events: List[TimelineEvent],
    port_number: int,
) -> str:
    """
    Format history for one port.
    """

    history = find_port_history(events, port_number)

    if not history:
        return f"No timeline history found for port {port_number}."

    lines: List[str] = []

    lines.append(f"Port {port_number} Timeline")
    lines.append("=" * 60)

    for index, event in enumerate(history, start=1):
        lines.append(timeline_event_to_text(event, index=index))
        lines.append("")

    return "\n".join(lines).strip()


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    print("Building ClearNet timeline.")
    print()

    result = build_recent_timeline(limit=50, include_snapshot_events=True)

    print(timeline_result_to_text(result, event_limit=100))