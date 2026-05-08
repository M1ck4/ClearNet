"""
ClearNet - models.py

This file defines the core data structures used across ClearNet.

The purpose of this file is to give the whole app a shared language.
Instead of passing messy dictionaries everywhere, the main parts of the
program can pass clear objects such as NetworkSnapshot, AdapterInfo,
ListeningPort, ChangeFinding, DiagnosticResult, and ReportBundle.

These models are intentionally simple and JSON-friendly.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional


# ============================================================
# General Helpers
# ============================================================

def utc_now_iso() -> str:
    """
    Return the current time in ISO format.

    This is used for snapshots, findings, diagnostics, and reports.
    """

    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def safe_string(value: Any) -> str:
    """
    Convert a value to a clean string.
    """

    if value is None:
        return ""

    return str(value).strip()


def dataclass_to_dict(obj: Any) -> Any:
    """
    Convert dataclasses, lists, and dictionaries into plain JSON-friendly data.

    This lets the rest of the app safely save models to JSON.
    """

    if is_dataclass(obj):
        return asdict(obj)

    if isinstance(obj, list):
        return [dataclass_to_dict(item) for item in obj]

    if isinstance(obj, dict):
        return {key: dataclass_to_dict(value) for key, value in obj.items()}

    return obj


# ============================================================
# Severity Constants
# ============================================================

SEVERITY_INFO = "info"
SEVERITY_LOW = "low"
SEVERITY_WARNING = "warning"
SEVERITY_HIGH = "high"
SEVERITY_CRITICAL = "critical"

VALID_SEVERITIES = {
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_WARNING,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
}


def normalize_severity(severity: str) -> str:
    """
    Keep severity values consistent.
    """

    severity = safe_string(severity).lower()

    if severity in VALID_SEVERITIES:
        return severity

    return SEVERITY_INFO


# ============================================================
# Network Snapshot Models
# ============================================================

@dataclass
class AdapterInfo:
    """
    Represents a local network adapter/interface.
    """

    name: str = ""
    description: str = ""
    status: str = ""
    mac_address: str = ""
    ipv4_addresses: List[str] = field(default_factory=list)
    ipv6_addresses: List[str] = field(default_factory=list)
    dns_servers: List[str] = field(default_factory=list)
    gateways: List[str] = field(default_factory=list)
    dhcp_enabled: Optional[bool] = None
    dhcp_server: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class RouteInfo:
    """
    Represents a route from the local routing table.
    """

    destination: str = ""
    netmask: str = ""
    gateway: str = ""
    interface: str = ""
    metric: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class ProxyInfo:
    """
    Represents local proxy status.
    """

    enabled: bool = False
    server: str = ""
    bypass_list: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class FirewallProfile:
    """
    Represents one firewall profile, such as Domain, Private, or Public.
    """

    name: str = ""
    enabled: Optional[bool] = None
    default_inbound_action: str = ""
    default_outbound_action: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class FirewallInfo:
    """
    Represents firewall state across profiles.
    """

    profiles: List[FirewallProfile] = field(default_factory=list)
    raw_summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class ListeningPort:
    """
    Represents a locally listening network port.

    This is used by exposure checks and snapshots.

    The optional process identity fields (executable_path, command_line,
    username, parent_process_name, process_create_time, executable_sha256,
    identity_strength, suspicious_hints) are populated by the snapshot
    engine using process_identity.get_process_identity. They default to
    empty so older snapshot files still load cleanly.
    """

    protocol: str = ""
    local_address: str = ""
    port: int = 0
    process_name: str = ""
    process_id: Optional[int] = None
    service_label: str = ""
    risk_note: str = ""

    # Optional richer process identity. Empty when psutil is unavailable
    # or when the OS denies access to a process.
    executable_path: str = ""
    command_line: str = ""
    username: str = ""
    parent_process_id: Optional[int] = None
    parent_process_name: str = ""
    process_create_time: str = ""
    executable_sha256: str = ""
    identity_strength: str = ""
    suspicious_hints: List[str] = field(default_factory=list)

    def endpoint(self) -> str:
        """
        Return address:port as a readable endpoint.
        """

        if self.local_address:
            return f"{self.local_address}:{self.port}"

        return str(self.port)

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class NetworkSnapshot:
    """
    Represents one full snapshot of the machine's network state.
    """

    snapshot_id: str = ""
    timestamp: str = field(default_factory=utc_now_iso)

    hostname: str = ""
    username: str = ""
    platform: str = ""

    local_ips: List[str] = field(default_factory=list)
    default_gateways: List[str] = field(default_factory=list)
    dns_servers: List[str] = field(default_factory=list)
    public_ip: str = ""

    adapters: List[AdapterInfo] = field(default_factory=list)
    routes: List[RouteInfo] = field(default_factory=list)
    proxy: ProxyInfo = field(default_factory=ProxyInfo)
    firewall: FirewallInfo = field(default_factory=FirewallInfo)
    listening_ports: List[ListeningPort] = field(default_factory=list)

    notes: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    def summary(self) -> Dict[str, Any]:
        """
        Return a small summary for dashboards and reports.
        """

        return {
            "snapshot_id": self.snapshot_id,
            "timestamp": self.timestamp,
            "hostname": self.hostname,
            "platform": self.platform,
            "local_ips": self.local_ips,
            "default_gateways": self.default_gateways,
            "dns_servers": self.dns_servers,
            "public_ip": self.public_ip,
            "adapter_count": len(self.adapters),
            "route_count": len(self.routes),
            "listening_port_count": len(self.listening_ports),
        }

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


# ============================================================
# Finding Models
# ============================================================

@dataclass
class ChangeFinding:
    """
    Represents a detected difference between two snapshots.
    """

    severity: str = SEVERITY_INFO
    category: str = ""
    title: str = ""
    details: str = ""
    old_value: Any = None
    new_value: Any = None
    recommendation: str = ""
    timestamp: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class ExposureFinding:
    """
    Represents a local exposure concern.

    Example:
    - SMB is open
    - RDP is listening
    - ADB is visible
    - A local web server is bound to 0.0.0.0
    """

    severity: str = SEVERITY_INFO
    port: int = 0
    protocol: str = ""
    title: str = ""
    details: str = ""
    process_name: str = ""
    process_id: Optional[int] = None
    recommendation: str = ""

    # Richer process attribution, populated when the snapshot has it.
    executable_path: str = ""
    suspicious_hints: List[str] = field(default_factory=list)

    timestamp: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class DiagnosticStep:
    """
    Represents one step in a diagnostic run.

    Example:
    - Ping gateway
    - Ping external IP
    - DNS lookup
    """

    name: str = ""
    status: str = ""
    details: str = ""
    value: Any = None
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class DiagnosticResult:
    """
    Represents a full diagnostic run.
    """

    title: str = "Network Diagnostic"
    status: str = "unknown"
    summary: str = ""
    likely_cause: str = ""
    recommendation: str = ""
    steps: List[DiagnosticStep] = field(default_factory=list)
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


# ============================================================
# Plugin Models
# ============================================================

@dataclass
class PluginMetadata:
    """
    Represents a loaded plugin.
    """

    name: str = ""
    description: str = ""
    version: str = ""
    author: str = ""
    filename: str = ""
    enabled: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class PluginFinding:
    """
    Represents a finding returned by a plugin.
    """

    severity: str = SEVERITY_INFO
    title: str = ""
    details: str = ""
    recommendation: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class PluginResult:
    """
    Represents the result returned by a plugin run.
    """

    plugin_name: str = ""
    status: str = "unknown"
    summary: str = ""
    findings: List[PluginFinding] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


# ============================================================
# Plugin Models v2 — Manifest, Lifecycle, Threat Findings
# ============================================================
#
# These models support the folder-based plugin format introduced after
# the original single-file plugin system. They live alongside the v1
# models above so existing plugins continue to work unchanged.
#
# A v2 plugin is a folder containing at minimum:
#
#   plugin.toml    - manifest (parsed without executing plugin code)
#   plugin.py      - code, including event handler functions
#
# The manifest declares the plugin's identity, the events it handles,
# and the data scopes it requires. The plugin manager enforces those
# scopes when constructing the data layer the plugin sees.

# Plugin API version. Manifests declare which API they target so future
# versions of ClearNet can decide how to load older plugins.
PLUGIN_API_VERSION = 2

# Allowed values for capabilities.scopes in plugin.toml.
# Anything outside this set causes the manifest to fail validation.
VALID_PLUGIN_SCOPES = {
    "snapshots:read",
    "profiles:read",
    "findings:read",
    "timeline:read",
    "settings:read",
    "diagnostics:read",
    "exposure:read",
    "neighborhood:read",
    "pulse:read",
    "health:read",
    "analysis:run",
    "storage:read",
    "storage:write",
    "reports:write",
    "actions:request",
    "rules:read",
}

# Allowed values for capabilities.events in plugin.toml.
# Plugins implement on_<event_name>(ctx) handlers; the dispatcher only
# calls handlers for events the manifest declared.
VALID_PLUGIN_EVENTS = {
    "manual_run",
    "app_started",
    "snapshot_taken",
    "network_changed",
    "diagnostics_completed",
    "exposure_completed",
    "profile_evaluated",
    "neighborhood_checked",
    "timeline_built",
    "pulse_completed",
    "health_updated",
    "report_building",
    "report_generated",
    "plugin_enabled",
    "plugin_disabled",
}

# Plugin install/lifecycle status values.
PLUGIN_STATUS_OK = "ok"
PLUGIN_STATUS_DISABLED = "disabled"
PLUGIN_STATUS_INVALID = "invalid"
PLUGIN_STATUS_LOAD_FAILED = "load_failed"
PLUGIN_STATUS_NEEDS_REVIEW = "needs_review"

# Confidence levels for ThreatFinding.
THREAT_CONFIDENCE_LOW = "low"
THREAT_CONFIDENCE_MEDIUM = "medium"
THREAT_CONFIDENCE_HIGH = "high"

VALID_THREAT_CONFIDENCE = {
    THREAT_CONFIDENCE_LOW,
    THREAT_CONFIDENCE_MEDIUM,
    THREAT_CONFIDENCE_HIGH,
}


def normalize_threat_confidence(value: str) -> str:
    """
    Keep confidence values consistent.
    """

    value = safe_string(value).lower()

    if value in VALID_THREAT_CONFIDENCE:
        return value

    return THREAT_CONFIDENCE_LOW


# ------------------------------------------------------------
# Manifest models
# ------------------------------------------------------------

@dataclass
class PluginCapabilities:
    """
    Capabilities and side-effect declarations from a plugin manifest.

    These are honesty flags rather than enforced policy. The user sees
    them before installing a plugin so they know what it intends to do.

    The 'scopes' field IS enforced — the data layer only exposes methods
    matching the granted scopes. A plugin without 'snapshots:read' calling
    data.snapshots.recent() raises PluginPermissionError.
    """

    scopes: List[str] = field(default_factory=list)
    events: List[str] = field(default_factory=list)
    network_access: bool = False
    filesystem_writes: bool = False
    filesystem_reads: bool = False
    system_commands: bool = False
    requires_admin: bool = False
    internet_access: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class PluginManifest:
    """
    Parsed contents of plugin.toml.

    Constructed by parsing the manifest file without executing any plugin
    code. This is what the install dialog shows the user before they
    confirm installing the plugin.
    """

    # Identity
    plugin_id: str = ""
    name: str = ""
    version: str = ""
    author: str = ""
    description: str = ""
    category: str = "Utilities"
    risk_level: str = "low"

    # API contract
    api_version: int = PLUGIN_API_VERSION

    # Capabilities
    capabilities: PluginCapabilities = field(default_factory=PluginCapabilities)

    # Optional plugin-declared settings schema/defaults. ClearNet does
    # not render this yet, but plugin authors can declare defaults now
    # and future GUI code can build a settings panel from the same data.
    settings_schema: Dict[str, Any] = field(default_factory=dict)

    # Where the manifest came from on disk. Empty when synthesised
    # from a legacy plugin.
    source_path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


# ------------------------------------------------------------
# Lifecycle models
# ------------------------------------------------------------

@dataclass
class InstalledPluginInfo:
    """
    Represents one plugin currently installed in the plugins directory.

    This is what the GUI's "Installed Plugins" list displays. It combines
    the manifest, registry state (enabled/disabled), and load status into
    one summary object.
    """

    manifest: PluginManifest = field(default_factory=PluginManifest)
    enabled: bool = True
    installed_at: str = ""
    status: str = PLUGIN_STATUS_OK
    status_detail: str = ""

    # True for legacy single-file plugins, False for folder plugins.
    is_legacy: bool = False

    # Trust/change tracking. Hashes refer to the deterministic package hash
    # calculated from plugin file paths + contents.
    source: str = ""
    previous_version: str = ""
    installed_hash: str = ""
    current_hash: str = ""
    last_scanned_hash: str = ""
    last_scan_time: str = ""
    changed_since_scan: bool = False
    trust_status: str = "unreviewed"

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class PluginValidationResult:
    """
    Result of validating a plugin package WITHOUT installing it.

    Used to power the "review before installing" dialog. The GUI calls
    plugin_manager.validate_plugin_package(path) and shows the user what
    they would be installing — name, author, version, scopes, capabilities,
    plus any warnings — and only then does the user confirm.
    """

    valid: bool = False
    manifest: Optional[PluginManifest] = None

    # Soft warnings that do not block install but the user should see.
    # Examples: "this plugin declares network_access=True",
    #           "this plugin requests an unfamiliar scope",
    #           "this plugin id is already installed at v0.1.0".
    warnings: List[str] = field(default_factory=list)

    # Hard errors that block install.
    errors: List[str] = field(default_factory=list)

    # If a plugin with the same id is already installed, the existing
    # version. Used to distinguish "fresh install" from "upgrade" from
    # "downgrade attempt".
    existing_version: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class PluginInstallResult:
    """
    Result of an actual install operation.
    """

    success: bool = False
    plugin_id: str = ""
    installed_path: str = ""
    message: str = ""

    # True when the install replaced a previously installed version of
    # the same plugin id.
    was_upgrade: bool = False

    # The version that was previously installed, if any.
    previous_version: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


# ------------------------------------------------------------
# Errors
# ------------------------------------------------------------

class PluginPermissionError(Exception):
    """
    Raised when a plugin attempts a data layer operation it has not
    been granted via its manifest's capabilities.scopes list.

    This is intentionally a normal exception, not a security boundary.
    Plugins are local Python and could in principle bypass the data
    layer entirely. The point is: a well-behaved plugin gets a clear
    error when it accidentally exceeds its declared scope, and a
    misbehaving plugin's misbehaviour is visible at the API level
    rather than being silently allowed.
    """

    pass


class PluginManifestError(Exception):
    """
    Raised when a plugin.toml manifest is missing required fields,
    contains invalid values, or cannot be parsed.

    The plugin manager catches this during discovery/install and
    surfaces it as a validation error.
    """

    pass


# ------------------------------------------------------------
# Threat-model finding (richer than PluginFinding)
# ------------------------------------------------------------

@dataclass
class ThreatFinding:
    """
    A finding produced by a threat-model plugin.

    Extends PluginFinding with the structure needed to "show your work":
    which indicator family matched, what specific indicators were
    observed, the confidence level, and a plain-language note about
    typical false-positive scenarios.

    Threat plugins should prefer ThreatFinding over plain dicts so that
    findings carry their evidence chain. The plugin manager normalises
    plain-dict returns into PluginFinding (the simpler v1 model) and
    ThreatFinding instances are preserved as-is.
    """

    severity: str = SEVERITY_INFO
    title: str = ""
    details: str = ""
    recommendation: str = ""

    indicator_family: str = ""
    confidence: str = THREAT_CONFIDENCE_LOW
    indicators_matched: List[str] = field(default_factory=list)
    false_positive_note: str = ""

    # Free-form structured payload for plugin-specific data. Goes into
    # the report output and is preserved across save/load.
    data: Dict[str, Any] = field(default_factory=dict)

    timestamp: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)
        self.confidence = normalize_threat_confidence(self.confidence)

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


# ============================================================
# Report Model
# ============================================================

@dataclass
class ReportBundle:
    """
    Represents everything needed to generate a report.
    """

    title: str = "ClearNet Report"
    generated_at: str = field(default_factory=utc_now_iso)

    current_snapshot: Optional[NetworkSnapshot] = None
    previous_snapshot: Optional[NetworkSnapshot] = None

    changes: List[ChangeFinding] = field(default_factory=list)
    exposures: List[ExposureFinding] = field(default_factory=list)
    diagnostics: List[DiagnosticResult] = field(default_factory=list)
    plugin_results: List[PluginResult] = field(default_factory=list)

    # Optional System page/network status snapshot. Stored as a plain dict so
    # report generation does not depend on importing system_info.py everywhere.
    system_status: Optional[Dict[str, Any]] = None

    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


# ============================================================
# Factory Helpers
# ============================================================

def make_info_change(
    category: str,
    title: str,
    details: str,
    old_value: Any = None,
    new_value: Any = None,
    recommendation: str = "",
) -> ChangeFinding:
    """
    Quickly create an informational change finding.
    """

    return ChangeFinding(
        severity=SEVERITY_INFO,
        category=category,
        title=title,
        details=details,
        old_value=old_value,
        new_value=new_value,
        recommendation=recommendation,
    )


def make_warning_change(
    category: str,
    title: str,
    details: str,
    old_value: Any = None,
    new_value: Any = None,
    recommendation: str = "",
) -> ChangeFinding:
    """
    Quickly create a warning change finding.
    """

    return ChangeFinding(
        severity=SEVERITY_WARNING,
        category=category,
        title=title,
        details=details,
        old_value=old_value,
        new_value=new_value,
        recommendation=recommendation,
    )


def make_high_change(
    category: str,
    title: str,
    details: str,
    old_value: Any = None,
    new_value: Any = None,
    recommendation: str = "",
) -> ChangeFinding:
    """
    Quickly create a high-severity change finding.
    """

    return ChangeFinding(
        severity=SEVERITY_HIGH,
        category=category,
        title=title,
        details=details,
        old_value=old_value,
        new_value=new_value,
        recommendation=recommendation,
    )


# ============================================================
# Dictionary Rebuild Helpers
# ============================================================

def adapter_from_dict(data: Dict[str, Any]) -> AdapterInfo:
    return AdapterInfo(
        name=data.get("name", ""),
        description=data.get("description", ""),
        status=data.get("status", ""),
        mac_address=data.get("mac_address", ""),
        ipv4_addresses=list(data.get("ipv4_addresses", [])),
        ipv6_addresses=list(data.get("ipv6_addresses", [])),
        dns_servers=list(data.get("dns_servers", [])),
        gateways=list(data.get("gateways", [])),
        dhcp_enabled=data.get("dhcp_enabled"),
        dhcp_server=data.get("dhcp_server", ""),
    )


def route_from_dict(data: Dict[str, Any]) -> RouteInfo:
    return RouteInfo(
        destination=data.get("destination", ""),
        netmask=data.get("netmask", ""),
        gateway=data.get("gateway", ""),
        interface=data.get("interface", ""),
        metric=data.get("metric", ""),
    )


def proxy_from_dict(data: Dict[str, Any]) -> ProxyInfo:
    return ProxyInfo(
        enabled=bool(data.get("enabled", False)),
        server=data.get("server", ""),
        bypass_list=list(data.get("bypass_list", [])),
    )


def firewall_profile_from_dict(data: Dict[str, Any]) -> FirewallProfile:
    return FirewallProfile(
        name=data.get("name", ""),
        enabled=data.get("enabled"),
        default_inbound_action=data.get("default_inbound_action", ""),
        default_outbound_action=data.get("default_outbound_action", ""),
    )


def firewall_from_dict(data: Dict[str, Any]) -> FirewallInfo:
    profiles = [
        firewall_profile_from_dict(item)
        for item in data.get("profiles", [])
        if isinstance(item, dict)
    ]

    return FirewallInfo(
        profiles=profiles,
        raw_summary=data.get("raw_summary", ""),
    )


def listening_port_from_dict(data: Dict[str, Any]) -> ListeningPort:
    return ListeningPort(
        protocol=data.get("protocol", ""),
        local_address=data.get("local_address", ""),
        port=int(data.get("port", 0) or 0),
        process_name=data.get("process_name", ""),
        process_id=data.get("process_id"),
        service_label=data.get("service_label", ""),
        risk_note=data.get("risk_note", ""),
        executable_path=data.get("executable_path", "") or "",
        command_line=data.get("command_line", "") or "",
        username=data.get("username", "") or "",
        parent_process_id=data.get("parent_process_id"),
        parent_process_name=data.get("parent_process_name", "") or "",
        process_create_time=data.get("process_create_time", "") or "",
        executable_sha256=data.get("executable_sha256", "") or "",
        identity_strength=data.get("identity_strength", "") or "",
        suspicious_hints=list(data.get("suspicious_hints", []) or []),
    )


def snapshot_from_dict(data: Dict[str, Any]) -> NetworkSnapshot:
    """
    Rebuild a NetworkSnapshot from saved JSON data.
    """

    adapters = [
        adapter_from_dict(item)
        for item in data.get("adapters", [])
        if isinstance(item, dict)
    ]

    routes = [
        route_from_dict(item)
        for item in data.get("routes", [])
        if isinstance(item, dict)
    ]

    listening_ports = [
        listening_port_from_dict(item)
        for item in data.get("listening_ports", [])
        if isinstance(item, dict)
    ]

    proxy_data = data.get("proxy", {})
    firewall_data = data.get("firewall", {})

    if not isinstance(proxy_data, dict):
        proxy_data = {}

    if not isinstance(firewall_data, dict):
        firewall_data = {}

    return NetworkSnapshot(
        snapshot_id=data.get("snapshot_id", ""),
        timestamp=data.get("timestamp", utc_now_iso()),
        hostname=data.get("hostname", ""),
        username=data.get("username", ""),
        platform=data.get("platform", ""),
        local_ips=list(data.get("local_ips", [])),
        default_gateways=list(data.get("default_gateways", [])),
        dns_servers=list(data.get("dns_servers", [])),
        public_ip=data.get("public_ip", ""),
        adapters=adapters,
        routes=routes,
        proxy=proxy_from_dict(proxy_data),
        firewall=firewall_from_dict(firewall_data),
        listening_ports=listening_ports,
        notes=list(data.get("notes", [])),
        raw=dict(data.get("raw", {})),
    )


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    snapshot = NetworkSnapshot(
        snapshot_id="test-snapshot",
        hostname="example-host",
        username="example-user",
        platform="Windows",
        local_ips=["192.168.1.10"],
        default_gateways=["192.168.1.1"],
        dns_servers=["1.1.1.1", "8.8.8.8"],
        listening_ports=[
            ListeningPort(
                protocol="TCP",
                local_address="0.0.0.0",
                port=445,
                process_name="System",
                process_id=4,
                service_label="SMB / Windows File Sharing",
                risk_note="SMB/File Sharing should not be exposed on public or untrusted networks.",
            )
        ],
    )

    print("Snapshot summary:")
    print(snapshot.summary())
    print()

    print("Snapshot dictionary:")
    print(snapshot.to_dict())