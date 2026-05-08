"""
ClearNet - health_engine.py

Turns ClearNet findings into a practical health score.

This version avoids over-penalising repeated low-level exposure findings.
It groups and caps exposure penalties so normal Windows background services
do not collapse the score to 0/100.

The health score should feel calm and useful:

- No checks run yet: GUI should show "not calculated"
- Healthy diagnostics: little or no penalty
- High latency only: small penalty
- Public/unknown network with Windows sharing visible: review recommended
- Serious remote exposure: stronger penalty
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from models import (
    ChangeFinding,
    DiagnosticResult,
    ExposureFinding,
    PluginResult,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_WARNING,
    SEVERITY_LOW,
    SEVERITY_INFO,
    dataclass_to_dict,
)


# ============================================================
# Models
# ============================================================

@dataclass
class HealthReason:
    """
    A score-reducing reason.
    """

    severity: str = SEVERITY_INFO
    category: str = ""
    title: str = ""
    details: str = ""
    points: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class HealthRecommendation:
    """
    A recommendation generated from health scoring.
    """

    priority: int = 0
    title: str = ""
    details: str = ""
    source: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass
class HealthResult:
    """
    Full ClearNet health result.
    """

    score: int = 100
    status: str = "healthy"
    summary: str = ""
    reasons: List[HealthReason] = field(default_factory=list)
    recommendations: List[HealthRecommendation] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dataclass_to_dict(self)


# ============================================================
# Constants
# ============================================================

DEFAULT_STARTING_SCORE = 100
MIN_SCORE = 0
MAX_SCORE = 100

SEVERITY_PENALTIES = {
    SEVERITY_CRITICAL: 30,
    SEVERITY_HIGH: 22,
    SEVERITY_WARNING: 8,
    SEVERITY_LOW: 2,
    SEVERITY_INFO: 0,
}

CHANGE_CATEGORY_EXTRA_PENALTIES = {
    "firewall": 8,
    "proxy": 6,
    "dns": 5,
    "gateway": 5,
    "adapter": 2,
    "route": 1,
    "ip": 1,
    "public_ip": 0,
    "baseline": 0,
    "summary": 0,
}

DIAGNOSTIC_STATUS_PENALTIES = {
    "failed": 30,
    "warning": 6,
    "unknown": 4,
    "ok": 0,
}

PLUGIN_STATUS_PENALTIES = {
    "error": 6,
    "failed": 6,
    "warning": 3,
    "complete": 0,
    "ok": 0,
}


# ============================================================
# General Helpers
# ============================================================

def clamp_score(score: int) -> int:
    """
    Keep score between 0 and 100.
    """

    return max(MIN_SCORE, min(MAX_SCORE, int(score)))


def severity_penalty(severity: str) -> int:
    """
    Return the base penalty for a severity.
    """

    return SEVERITY_PENALTIES.get((severity or SEVERITY_INFO).lower(), 0)


def status_from_score(score: int) -> str:
    """
    Convert score to a clear status label.
    """

    if score >= 90:
        return "healthy"

    if score >= 75:
        return "mostly healthy"

    if score >= 55:
        return "review recommended"

    if score >= 35:
        return "attention needed"

    return "serious issues likely"


def status_summary(status: str, score: int) -> str:
    """
    Create a one-sentence summary from status and score.
    """

    if status == "healthy":
        return f"Health score is {score}/100. The network appears healthy based on current checks."

    if status == "mostly healthy":
        return f"Health score is {score}/100. The network mostly looks healthy, with minor items worth reviewing."

    if status == "review recommended":
        return f"Health score is {score}/100. The network is working, but some findings deserve review."

    if status == "attention needed":
        return f"Health score is {score}/100. ClearNet found issues that may affect connectivity or exposure."

    return f"Health score is {score}/100. ClearNet found serious issues that should be reviewed."


def add_reason(
    reasons: List[HealthReason],
    severity: str,
    category: str,
    title: str,
    details: str,
    points: int,
) -> None:
    """
    Add a score-reducing reason.
    """

    if points <= 0:
        return

    reasons.append(
        HealthReason(
            severity=severity,
            category=category,
            title=title,
            details=details,
            points=points,
        )
    )


def add_recommendation(
    recommendations: List[HealthRecommendation],
    priority: int,
    title: str,
    details: str,
    source: str,
) -> None:
    """
    Add a recommendation, avoiding duplicates by title.
    """

    title_clean = title.strip().lower()

    for existing in recommendations:
        if existing.title.strip().lower() == title_clean:
            return

    recommendations.append(
        HealthRecommendation(
            priority=priority,
            title=title,
            details=details,
            source=source,
        )
    )


def sort_reasons(reasons: List[HealthReason]) -> List[HealthReason]:
    """
    Sort reasons by point impact.
    """

    return sorted(
        reasons,
        key=lambda item: (-item.points, item.severity, item.title.lower()),
    )


def sort_recommendations(recommendations: List[HealthRecommendation]) -> List[HealthRecommendation]:
    """
    Sort recommendations by priority.
    """

    return sorted(
        recommendations,
        key=lambda item: (-item.priority, item.title.lower()),
    )


def contains_any(value: str, needles: List[str]) -> bool:
    """
    Case-insensitive substring helper.
    """

    value = (value or "").lower()
    return any(needle.lower() in value for needle in needles)


# ============================================================
# Change Scoring
# ============================================================

def score_change_findings(
    changes: List[ChangeFinding],
    reasons: List[HealthReason],
    recommendations: List[HealthRecommendation],
) -> int:
    """
    Score network change findings.

    Changes are capped so a large number of small route/IP changes does not
    dominate the whole health score.
    """

    penalty_total = 0

    for finding in changes:
        category = (finding.category or "").lower()
        severity = (finding.severity or SEVERITY_INFO).lower()

        if category in {"summary", "baseline"}:
            points = 0
        else:
            points = severity_penalty(severity) + CHANGE_CATEGORY_EXTRA_PENALTIES.get(category, 0)

        penalty_total += points

        add_reason(
            reasons,
            severity,
            f"change:{category or 'general'}",
            finding.title,
            finding.details,
            points,
        )

        create_change_recommendation(finding, recommendations)

    return min(penalty_total, 35)


def create_change_recommendation(
    finding: ChangeFinding,
    recommendations: List[HealthRecommendation],
) -> None:
    """
    Add recommendations based on change findings.
    """

    category = (finding.category or "").lower()

    if category == "dns":
        add_recommendation(
            recommendations,
            80,
            "Review DNS changes",
            (
                "DNS controls how website names become IP addresses. "
                "If this change was unexpected, check router, VPN, adapter DNS, "
                "or security software settings."
            ),
            "change:dns",
        )

    elif category == "gateway":
        add_recommendation(
            recommendations,
            75,
            "Review default gateway changes",
            (
                "A gateway change can alter where traffic leaves the machine. "
                "Check Wi-Fi, tethering, VPN, router, or hotspot changes."
            ),
            "change:gateway",
        )

    elif category == "proxy":
        add_recommendation(
            recommendations,
            85,
            "Confirm proxy settings are intentional",
            (
                "A proxy can redirect web traffic. If one appeared unexpectedly, "
                "review VPN tools, browser tools, security software, or manual proxy settings."
            ),
            "change:proxy",
        )

    elif category == "firewall":
        add_recommendation(
            recommendations,
            90,
            "Review firewall state",
            (
                "Firewall changes can affect what can reach your computer. "
                "If a firewall profile was disabled or inbound policy changed, review it carefully."
            ),
            "change:firewall",
        )

    elif category == "adapter":
        add_recommendation(
            recommendations,
            55,
            "Review adapter changes",
            (
                "New or changed adapters can come from VPNs, virtual machines, USB devices, "
                "tethering, Bluetooth networking, or driver changes."
            ),
            "change:adapter",
        )

    elif category == "route":
        add_recommendation(
            recommendations,
            50,
            "Review route changes",
            (
                "Routing changes are common with VPNs, containers, virtual adapters, and hotspots. "
                "If traffic is going the wrong way, review VPN and default route settings."
            ),
            "change:route",
        )


# ============================================================
# Exposure Scoring
# ============================================================

def exposure_category_from_finding(finding: ExposureFinding) -> str:
    """
    Classify an exposure finding into a health-scoring category.
    """

    title = finding.title or ""
    details = finding.details or ""
    combined = f"{title} {details}".lower()
    port = int(finding.port or 0)

    if "windows sharing" in combined or "smb" in combined or "netbios" in combined or "windows rpc" in combined:
        return "windows_sharing"

    if "windows dynamic rpc" in combined or "windows dynamic service" in combined:
        return "windows_dynamic"

    if "windows delivery optimization" in combined or "windows system service" in combined:
        return "windows_system"

    if "p2p" in combined or "torrent" in combined:
        return "p2p"

    if "localhost only" in combined or "known local application" in combined:
        return "local_only"

    if "remote access" in combined or port in {22, 23, 3389, 5900}:
        return "remote_access"

    if port in {1433, 1521, 3306, 5432, 6379, 9200, 27017}:
        return "database"

    return "other"


def exposure_points_for_finding(finding: ExposureFinding) -> int:
    """
    Return raw points for one exposure finding before category caps.
    """

    severity = (finding.severity or SEVERITY_INFO).lower()
    category = exposure_category_from_finding(finding)
    port = int(finding.port or 0)
    combined = f"{finding.title or ''} {finding.details or ''}".lower()

    firewall_likely_blocking = (
        "firewall profile appears enabled" in combined
        or "firewall profile appears enabled" in combined
        or "likely blocked" in combined
    )
    local_observation_only = (
        "remote reachability has not been confirmed" in combined
        or "not confirmed remote reachability" in combined
        or "not confirmed" in combined
    )

    if severity == SEVERITY_INFO:
        return 0

    if severity == SEVERITY_LOW:
        if category in {"windows_dynamic", "windows_system", "local_only"}:
            return 0

        if category == "windows_sharing" and firewall_likely_blocking:
            return 0

        if category == "p2p":
            return 3

        if category == "windows_sharing":
            return 1 if local_observation_only else 2

        return 1

    if severity == SEVERITY_WARNING:
        if category == "windows_sharing" and firewall_likely_blocking:
            return 2

        if category == "windows_sharing":
            return 4 if local_observation_only else 6

        if category == "p2p":
            return 6

        if category in {"windows_dynamic", "windows_system"}:
            return 2

        return 8

    if severity == SEVERITY_HIGH:
        if port in {23, 2375, 5555}:
            return 24

        return 18

    if severity == SEVERITY_CRITICAL:
        return 28

    return 0


def score_exposure_findings(
    exposures: List[ExposureFinding],
    reasons: List[HealthReason],
    recommendations: List[HealthRecommendation],
) -> int:
    """
    Score exposure findings with grouping/caps.

    This prevents normal Windows service noise from dropping health to zero.
    """

    if not exposures:
        return 0

    category_points: Dict[str, int] = {
        "windows_sharing": 0,
        "remote_access": 0,
        "database": 0,
        "p2p": 0,
        "other": 0,
        "windows_dynamic": 0,
        "windows_system": 0,
        "local_only": 0,
    }

    highest_examples: Dict[str, ExposureFinding] = {}

    for finding in exposures:
        category = exposure_category_from_finding(finding)
        points = exposure_points_for_finding(finding)

        category_points[category] = category_points.get(category, 0) + points

        if points > 0:
            old = highest_examples.get(category)

            if old is None or points > exposure_points_for_finding(old):
                highest_examples[category] = finding

        create_exposure_recommendation(finding, recommendations)

    # Caps are the important part.
    # Repeated Windows service findings should not stack forever.
    capped = {
        "windows_sharing": min(category_points.get("windows_sharing", 0), 14),
        "remote_access": min(category_points.get("remote_access", 0), 24),
        "database": min(category_points.get("database", 0), 20),
        "p2p": min(category_points.get("p2p", 0), 6),
        "other": min(category_points.get("other", 0), 10),
        "windows_dynamic": min(category_points.get("windows_dynamic", 0), 2),
        "windows_system": min(category_points.get("windows_system", 0), 2),
        "local_only": 0,
    }

    total = sum(capped.values())

    for category, points in capped.items():
        if points <= 0:
            continue

        example = highest_examples.get(category)
        title = exposure_reason_title(category, example)
        details = exposure_reason_details(category, example)
        severity = example.severity if example else SEVERITY_LOW

        add_reason(
            reasons,
            severity,
            f"exposure:{category}",
            title,
            details,
            points,
        )

    return min(total, 35)


def exposure_reason_title(category: str, example: Optional[ExposureFinding]) -> str:
    """
    Make exposure reason titles readable.
    """

    if category == "windows_sharing":
        return "Windows sharing services are reachable or broadly bound"

    if category == "remote_access":
        return "Remote access service exposure"

    if category == "database":
        return "Database service exposure"

    if category == "p2p":
        return "P2P application is listening"

    if category == "windows_dynamic":
        return "Windows dynamic service ports detected"

    if category == "windows_system":
        return "Windows system service listeners detected"

    if category == "other":
        return "Other listening services need review"

    return example.title if example else "Exposure finding"


def exposure_reason_details(category: str, example: Optional[ExposureFinding]) -> str:
    """
    Make exposure reason details readable.
    """

    if category == "windows_sharing":
        return (
            "Windows RPC, NetBIOS, or SMB are listening locally. This can be normal on Windows. "
            "ClearNet does not treat local listening as confirmed remote reachability; review firewall "
            "profile, sharing settings, and whether another device can actually connect."
        )

    if category == "p2p":
        return (
            "A P2P or torrent client is listening for connections. This is normal if intentional, "
            "but should be reviewed on public or shared networks."
        )

    if category == "windows_dynamic":
        return (
            "Windows dynamic RPC or service ports were detected. These are usually normal and are lightly weighted."
        )

    if category == "windows_system":
        return (
            "Known Windows system service listeners were detected. These are usually normal and are lightly weighted."
        )

    if category == "remote_access":
        return (
            "A remote access service appears reachable or broadly bound. Confirm it is expected and protected."
        )

    if category == "database":
        return (
            "A database service appears reachable or broadly bound. Confirm this is intentional and firewall-restricted."
        )

    if example:
        return example.details

    return "Exposure finding detected."


def create_exposure_recommendation(
    finding: ExposureFinding,
    recommendations: List[HealthRecommendation],
) -> None:
    """
    Add recommendations from exposure findings.
    """

    category = exposure_category_from_finding(finding)
    port = int(finding.port or 0)

    if category == "windows_sharing":
        add_recommendation(
            recommendations,
            80,
            "Review Windows sharing on this network",
            (
                "Windows RPC, NetBIOS, and SMB can be normal on Windows. "
                "ClearNet has observed local listening state, not confirmed remote reachability. "
                "Check the Windows network profile, firewall settings, and file/printer sharing rules."
            ),
            "exposure:windows_sharing",
        )

    elif category == "p2p":
        add_recommendation(
            recommendations,
            60,
            "Confirm P2P listening is intentional",
            (
                "A torrent/P2P application appears to be listening broadly. "
                "This can be normal, but confirm you want it reachable and that firewall rules match your intent."
            ),
            "exposure:p2p",
        )

    elif port == 5555:
        add_recommendation(
            recommendations,
            95,
            "Review ADB over TCP exposure",
            (
                "Port 5555 is commonly used for Android Debug Bridge over TCP. "
                "If unexpected, disable wireless debugging or restrict access."
            ),
            "exposure:5555",
        )

    elif port == 23:
        add_recommendation(
            recommendations,
            95,
            "Disable Telnet if possible",
            "Telnet is insecure and should not be exposed on normal networks.",
            "exposure:23",
        )

    elif port == 2375:
        add_recommendation(
            recommendations,
            95,
            "Protect Docker API access",
            (
                "Docker API on port 2375 without TLS can be risky. "
                "Bind it to localhost, disable it, or protect it properly."
            ),
            "exposure:2375",
        )

    elif category == "remote_access":
        add_recommendation(
            recommendations,
            82,
            "Review remote access services",
            (
                "Remote access ports should only be open intentionally, "
                "with strong authentication and firewall restrictions."
            ),
            "exposure:remote_access",
        )

    elif category == "database":
        add_recommendation(
            recommendations,
            78,
            "Review database service exposure",
            (
                "Database services should usually be bound to localhost or restricted with firewall rules "
                "unless network access is intentional."
            ),
            "exposure:database",
        )


# ============================================================
# Diagnostic Scoring
# ============================================================

def score_diagnostics(
    diagnostics: List[DiagnosticResult],
    reasons: List[HealthReason],
    recommendations: List[HealthRecommendation],
) -> int:
    """
    Score diagnostic results.

    Latency warnings are intentionally light. If TCP and DNS work, high ping
    should be a note, not a disaster.
    """

    penalty_total = 0

    for result in diagnostics:
        status = (result.status or "unknown").lower()
        cause = (result.likely_cause or "").lower()
        summary = (result.summary or "").lower()
        combined = f"{cause} {summary}"

        points = DIAGNOSTIC_STATUS_PENALTIES.get(status, 4)

        # High latency alone is usually not severe if connectivity works.
        if status == "warning" and "latency" in combined:
            points = 3

        # ICMP/ping weirdness should be light if normal TCP/DNS works.
        if status == "warning" and ("icmp" in combined or "ping" in combined):
            points = min(points, 3)

        failed_steps = [
            step for step in result.steps
            if (step.status or "").lower() == "failed"
        ]

        if status == "failed" and failed_steps:
            points += min(12, len(failed_steps) * 4)

        penalty_total += points

        add_reason(
            reasons,
            diagnostic_status_to_severity(status),
            "diagnostic",
            result.title,
            result.summary or result.likely_cause,
            points,
        )

        create_diagnostic_recommendations(result, recommendations)

    return min(penalty_total, 35)


def diagnostic_status_to_severity(status: str) -> str:
    """
    Convert diagnostic status to severity.
    """

    status = (status or "unknown").lower()

    if status == "failed":
        return SEVERITY_HIGH

    if status == "warning":
        return SEVERITY_WARNING

    if status == "unknown":
        return SEVERITY_LOW

    return SEVERITY_INFO


def create_diagnostic_recommendations(
    result: DiagnosticResult,
    recommendations: List[HealthRecommendation],
) -> None:
    """
    Add recommendations from diagnostic result.
    """

    status = (result.status or "").lower()
    cause = (result.likely_cause or "").lower()
    summary = (result.summary or "").lower()

    if status == "ok":
        return

    if "gateway" in cause or "router" in cause:
        add_recommendation(
            recommendations,
            90,
            "Check local gateway or router connection",
            (
                "The gateway test failed or looked unhealthy. Check Wi-Fi, Ethernet, hotspot state, "
                "router power, DHCP lease, and local IP configuration."
            ),
            "diagnostic:gateway",
        )

    if "dns" in cause or "dns" in summary:
        add_recommendation(
            recommendations,
            85,
            "Check DNS resolution",
            (
                "Internet by IP may work while website names fail. Check configured DNS servers, "
                "VPN DNS settings, router DNS forwarding, or security filtering."
            ),
            "diagnostic:dns",
        )

    if "packet loss" in cause or "packet loss" in summary:
        add_recommendation(
            recommendations,
            70,
            "Investigate packet loss",
            (
                "Packet loss can cause lag, dropouts, slow browsing, and unstable connections. "
                "Run repeated tests over time."
            ),
            "diagnostic:packet_loss",
        )

    if "latency" in cause or "latency" in summary:
        add_recommendation(
            recommendations,
            50,
            "Monitor high latency",
            (
                "Connectivity is working, but latency is elevated. On public Wi-Fi, hotspots, VPNs, "
                "or congested networks this can be normal. Retest later or compare against another network."
            ),
            "diagnostic:latency",
        )

    if "icmp" in cause or "ping" in cause or "traceroute" in cause:
        add_recommendation(
            recommendations,
            40,
            "Treat ping and traceroute failures carefully",
            (
                "Some networks block or de-prioritise ICMP and traceroute while normal web traffic still works. "
                "Use TCP and DNS checks as stronger evidence of normal application connectivity."
            ),
            "diagnostic:icmp",
        )


# ============================================================
# Plugin Scoring
# ============================================================

def score_plugin_results(
    plugin_results: List[PluginResult],
    reasons: List[HealthReason],
    recommendations: List[HealthRecommendation],
) -> int:
    """
    Score plugin results lightly.
    """

    penalty_total = 0

    for result in plugin_results:
        status = (result.status or "complete").lower()
        status_points = PLUGIN_STATUS_PENALTIES.get(status, 0)

        finding_points = 0

        for finding in result.findings:
            finding_points += min(4, severity_penalty(finding.severity))

        points = status_points + min(10, finding_points)
        penalty_total += points

        if points > 0:
            add_reason(
                reasons,
                plugin_status_to_severity(status),
                "plugin",
                f"Plugin result: {result.plugin_name}",
                result.summary or f"{len(result.findings)} plugin finding(s).",
                points,
            )

        if status in {"error", "failed"}:
            add_recommendation(
                recommendations,
                35,
                f"Review plugin failure: {result.plugin_name}",
                (
                    "A plugin failed while running. This may not indicate a network problem, "
                    "but the plugin should be checked, updated, disabled, or removed."
                ),
                "plugin",
            )

    return min(penalty_total, 15)


def plugin_status_to_severity(status: str) -> str:
    """
    Convert plugin status to severity.
    """

    status = (status or "complete").lower()

    if status in {"error", "failed"}:
        return SEVERITY_WARNING

    if status == "warning":
        return SEVERITY_LOW

    return SEVERITY_INFO


# ============================================================
# Main Health Calculation
# ============================================================

def calculate_health(
    changes: Optional[List[ChangeFinding]] = None,
    exposures: Optional[List[ExposureFinding]] = None,
    diagnostics: Optional[List[DiagnosticResult]] = None,
    plugin_results: Optional[List[PluginResult]] = None,
) -> HealthResult:
    """
    Calculate overall ClearNet health.
    """

    changes = changes or []
    exposures = exposures or []
    diagnostics = diagnostics or []
    plugin_results = plugin_results or []

    reasons: List[HealthReason] = []
    recommendations: List[HealthRecommendation] = []

    score = DEFAULT_STARTING_SCORE

    score -= score_change_findings(changes, reasons, recommendations)
    score -= score_exposure_findings(exposures, reasons, recommendations)
    score -= score_diagnostics(diagnostics, reasons, recommendations)
    score -= score_plugin_results(plugin_results, reasons, recommendations)

    score = clamp_score(score)
    status = status_from_score(score)

    reasons = sort_reasons(reasons)[:10]
    recommendations = sort_recommendations(recommendations)[:8]

    return HealthResult(
        score=score,
        status=status,
        summary=status_summary(status, score),
        reasons=reasons,
        recommendations=recommendations,
    )


# ============================================================
# Text Formatting
# ============================================================

def health_to_text(result: HealthResult) -> str:
    """
    Convert HealthResult to readable text.
    """

    lines: List[str] = []

    lines.append("ClearNet Health")
    lines.append("=" * 60)
    lines.append(f"Score: {result.score}/100")
    lines.append(f"Status: {result.status}")
    lines.append(f"Summary: {result.summary}")
    lines.append("")

    lines.append("Main Reasons")
    lines.append("-" * 60)

    if not result.reasons:
        lines.append("No score-reducing reasons were found.")
    else:
        for index, reason in enumerate(result.reasons, start=1):
            lines.append(
                f"{index}. [{reason.severity.upper()}] -{reason.points} "
                f"{reason.title}"
            )
            lines.append(f"   Category: {reason.category}")
            lines.append(f"   Details: {reason.details}")

    lines.append("")
    lines.append("Top Recommendations")
    lines.append("-" * 60)

    if not result.recommendations:
        lines.append("No recommendations were generated.")
    else:
        for index, recommendation in enumerate(result.recommendations, start=1):
            lines.append(f"{index}. {recommendation.title}")
            lines.append(f"   {recommendation.details}")
            lines.append(f"   Source: {recommendation.source}")

    return "\n".join(lines).strip()


def health_to_markdown(result: HealthResult) -> str:
    """
    Convert HealthResult to Markdown.
    """

    lines: List[str] = []

    lines.append("## ClearNet Health")
    lines.append("")
    lines.append(f"**Score:** {result.score}/100")
    lines.append("")
    lines.append(f"**Status:** {result.status}")
    lines.append("")
    lines.append(f"**Summary:** {result.summary}")
    lines.append("")

    lines.append("### Main Reasons")
    lines.append("")

    if not result.reasons:
        lines.append("No score-reducing reasons were found.")
        lines.append("")
    else:
        for reason in result.reasons:
            lines.append(f"#### [{reason.severity.upper()}] -{reason.points} {reason.title}")
            lines.append("")
            lines.append(f"**Category:** {reason.category}")
            lines.append("")
            lines.append(f"**Details:** {reason.details}")
            lines.append("")

    lines.append("### Top Recommendations")
    lines.append("")

    if not result.recommendations:
        lines.append("No recommendations were generated.")
        lines.append("")
    else:
        for recommendation in result.recommendations:
            lines.append(f"#### {recommendation.title}")
            lines.append("")
            lines.append(recommendation.details)
            lines.append("")
            lines.append(f"**Source:** {recommendation.source}")
            lines.append("")

    return "\n".join(lines).strip()


def health_status_short(result: HealthResult) -> str:
    """
    Return compact health label.
    """

    return f"Health: {result.score}/100, {result.status}"


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    from snapshot_engine import create_snapshot, get_latest_snapshot, save_snapshot
    from compare_engine import compare_snapshots
    from diagnostics import run_basic_diagnostics
    from exposure import analyze_exposure
    from plugin_manager import run_all_plugins

    print("Running ClearNet health check.")
    print()

    previous_snapshot = get_latest_snapshot()
    current_snapshot = create_snapshot()

    changes = compare_snapshots(previous_snapshot, current_snapshot)
    exposures = analyze_exposure(current_snapshot)
    diagnostics = [run_basic_diagnostics(current_snapshot)]
    plugin_results = run_all_plugins(current_snapshot)

    health = calculate_health(
        changes=changes,
        exposures=exposures,
        diagnostics=diagnostics,
        plugin_results=plugin_results,
    )

    print(health_to_text(health))

    save_snapshot(current_snapshot)