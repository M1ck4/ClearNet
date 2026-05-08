"""
ClearNet - pulse_engine.py

This module observes network traffic volume over time.

Why this matters:

ClearNet already detects structural changes:

- listening ports
- DNS servers
- gateways
- adapters
- firewall state

pulse_engine.py adds activity awareness:

- How much data is being uploaded?
- How much data is being downloaded?
- Is the current traffic unusually high compared to recent history?
- Which network interface is busiest?
- Is there a sudden upload spike that deserves review?

Design principles:

- Passive by default
- No packet capture
- No payload inspection
- No remote probing
- No process termination
- No firewall changes

This module uses psutil network counters.

Requires:

    pip install psutil
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, median
from typing import Any, Dict, List, Optional, Tuple

from config import ensure_app_dirs
from outbound_connections import (
    OutboundSummary,
    collect_outbound_connections,
    merge_outbound_summaries,
    outbound_summary_to_text,
)

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore


# ============================================================
# Paths
# ============================================================

PULSE_DIR = Path("data") / "pulse"
PULSE_HISTORY_FILE = PULSE_DIR / "pulse_history.json"


# ============================================================
# Severity Labels
# ============================================================

SEVERITY_INFO = "info"
SEVERITY_LOW = "low"
SEVERITY_WARNING = "warning"
SEVERITY_HIGH = "high"


# ============================================================
# Settings
# ============================================================

DEFAULT_SAMPLE_SECONDS = 5
DEFAULT_HISTORY_LIMIT = 1000

UPLOAD_SPIKE_WARNING_MULTIPLIER = 5.0
DOWNLOAD_SPIKE_WARNING_MULTIPLIER = 5.0

UPLOAD_SPIKE_MIN_BYTES_PER_SECOND = 500_000       # roughly 0.5 MB/s
DOWNLOAD_SPIKE_MIN_BYTES_PER_SECOND = 1_000_000   # roughly 1 MB/s

HIGH_UPLOAD_BYTES_PER_SECOND = 2_000_000          # roughly 2 MB/s
HIGH_DOWNLOAD_BYTES_PER_SECOND = 5_000_000        # roughly 5 MB/s


# ============================================================
# Data Models
# ============================================================

@dataclass
class InterfaceCounter:
    """
    Raw interface counter at one moment.
    """

    interface_name: str = ""
    bytes_sent: int = 0
    bytes_recv: int = 0
    packets_sent: int = 0
    packets_recv: int = 0
    errin: int = 0
    errout: int = 0
    dropin: int = 0
    dropout: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PulseSample:
    """
    A point-in-time sample of network counters.
    """

    timestamp: str = ""
    unix_time: float = 0.0

    total_bytes_sent: int = 0
    total_bytes_recv: int = 0

    interfaces: List[InterfaceCounter] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "unix_time": self.unix_time,
            "total_bytes_sent": self.total_bytes_sent,
            "total_bytes_recv": self.total_bytes_recv,
            "interfaces": [item.to_dict() for item in self.interfaces],
        }


@dataclass
class InterfacePulseRate:
    """
    Traffic rate for one interface between two samples.
    """

    interface_name: str = ""
    bytes_sent_per_second: float = 0.0
    bytes_recv_per_second: float = 0.0
    packets_sent_per_second: float = 0.0
    packets_recv_per_second: float = 0.0

    sent_delta: int = 0
    recv_delta: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PulseRate:
    """
    Traffic rate between two samples.
    """

    start_time: str = ""
    end_time: str = ""
    duration_seconds: float = 0.0

    bytes_sent_per_second: float = 0.0
    bytes_recv_per_second: float = 0.0

    sent_delta: int = 0
    recv_delta: int = 0

    interface_rates: List[InterfacePulseRate] = field(default_factory=list)

    busiest_upload_interface: str = ""
    busiest_download_interface: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_seconds": self.duration_seconds,
            "bytes_sent_per_second": self.bytes_sent_per_second,
            "bytes_recv_per_second": self.bytes_recv_per_second,
            "sent_delta": self.sent_delta,
            "recv_delta": self.recv_delta,
            "interface_rates": [item.to_dict() for item in self.interface_rates],
            "busiest_upload_interface": self.busiest_upload_interface,
            "busiest_download_interface": self.busiest_download_interface,
        }


@dataclass
class PulseBaseline:
    """
    Recent traffic baseline.
    """

    sample_count: int = 0

    avg_upload_bps: float = 0.0
    avg_download_bps: float = 0.0

    median_upload_bps: float = 0.0
    median_download_bps: float = 0.0

    max_upload_bps: float = 0.0
    max_download_bps: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PulseFinding:
    """
    A finding from pulse analysis.
    """

    severity: str = SEVERITY_INFO
    title: str = ""
    details: str = ""
    recommendation: str = ""
    category: str = "pulse"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PulseResult:
    """
    Full pulse check result.
    """

    rate: Optional[PulseRate] = None
    baseline: PulseBaseline = field(default_factory=PulseBaseline)
    findings: List[PulseFinding] = field(default_factory=list)
    history_count: int = 0
    outbound_summary: Optional[OutboundSummary] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rate": self.rate.to_dict() if self.rate else None,
            "baseline": self.baseline.to_dict(),
            "findings": [item.to_dict() for item in self.findings],
            "history_count": self.history_count,
            "outbound_summary": self.outbound_summary.to_dict() if self.outbound_summary else None,
        }


# ============================================================
# Time / Formatting Helpers
# ============================================================

def utc_now_iso() -> str:
    """
    Current UTC time as ISO text.
    """

    return datetime.now(timezone.utc).isoformat()


def bytes_to_human(value: float) -> str:
    """
    Format bytes as readable size.
    """

    value = float(value or 0)

    units = ["B", "KB", "MB", "GB", "TB"]
    index = 0

    while value >= 1024 and index < len(units) - 1:
        value /= 1024
        index += 1

    if index == 0:
        return f"{value:.0f} {units[index]}"

    return f"{value:.2f} {units[index]}"


def rate_to_human(bytes_per_second: float) -> str:
    """
    Format bytes per second.
    """

    return f"{bytes_to_human(bytes_per_second)}/s"


def safe_float(value: Any) -> float:
    """
    Convert to float safely.
    """

    try:
        return float(value)
    except Exception:
        return 0.0


def safe_int(value: Any) -> int:
    """
    Convert to int safely.
    """

    try:
        return int(value)
    except Exception:
        return 0


# ============================================================
# Availability / Storage
# ============================================================

def psutil_available() -> bool:
    """
    Return True if psutil is installed.
    """

    return psutil is not None


def ensure_pulse_dirs() -> None:
    """
    Create pulse data directory.
    """

    ensure_app_dirs()
    PULSE_DIR.mkdir(parents=True, exist_ok=True)


def load_pulse_history() -> List[PulseRate]:
    """
    Load pulse rate history from disk.
    """

    ensure_pulse_dirs()

    if not PULSE_HISTORY_FILE.exists():
        return []

    try:
        with PULSE_HISTORY_FILE.open("r", encoding="utf-8") as file:
            data = json.load(file)

        return [
            pulse_rate_from_dict(item)
            for item in data.get("rates", [])
        ]

    except Exception:
        return []


def save_pulse_history(
    history: List[PulseRate],
    limit: int = DEFAULT_HISTORY_LIMIT,
) -> Path:
    """
    Save pulse rate history to disk.
    """

    ensure_pulse_dirs()

    if limit > 0:
        history = history[-limit:]

    data = {
        "version": 1,
        "saved_at": utc_now_iso(),
        "rates": [item.to_dict() for item in history],
    }

    with PULSE_HISTORY_FILE.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, sort_keys=True)

    return PULSE_HISTORY_FILE


def append_pulse_rate_to_history(
    rate: PulseRate,
    limit: int = DEFAULT_HISTORY_LIMIT,
) -> List[PulseRate]:
    """
    Append one pulse rate to history and save.
    """

    history = load_pulse_history()
    history.append(rate)
    save_pulse_history(history, limit=limit)
    return history[-limit:] if limit > 0 else history


def clear_pulse_history() -> Path:
    """
    Clear saved pulse history.
    """

    ensure_pulse_dirs()

    data = {
        "version": 1,
        "saved_at": utc_now_iso(),
        "rates": [],
    }

    with PULSE_HISTORY_FILE.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, sort_keys=True)

    return PULSE_HISTORY_FILE


# ============================================================
# Dict Conversion
# ============================================================

def interface_rate_from_dict(data: Dict[str, Any]) -> InterfacePulseRate:
    """
    Convert dict to InterfacePulseRate.
    """

    return InterfacePulseRate(
        interface_name=str(data.get("interface_name", "")),
        bytes_sent_per_second=safe_float(data.get("bytes_sent_per_second", 0)),
        bytes_recv_per_second=safe_float(data.get("bytes_recv_per_second", 0)),
        packets_sent_per_second=safe_float(data.get("packets_sent_per_second", 0)),
        packets_recv_per_second=safe_float(data.get("packets_recv_per_second", 0)),
        sent_delta=safe_int(data.get("sent_delta", 0)),
        recv_delta=safe_int(data.get("recv_delta", 0)),
    )


def pulse_rate_from_dict(data: Dict[str, Any]) -> PulseRate:
    """
    Convert dict to PulseRate.
    """

    return PulseRate(
        start_time=str(data.get("start_time", "")),
        end_time=str(data.get("end_time", "")),
        duration_seconds=safe_float(data.get("duration_seconds", 0)),
        bytes_sent_per_second=safe_float(data.get("bytes_sent_per_second", 0)),
        bytes_recv_per_second=safe_float(data.get("bytes_recv_per_second", 0)),
        sent_delta=safe_int(data.get("sent_delta", 0)),
        recv_delta=safe_int(data.get("recv_delta", 0)),
        interface_rates=[
            interface_rate_from_dict(item)
            for item in data.get("interface_rates", []) or []
        ],
        busiest_upload_interface=str(data.get("busiest_upload_interface", "")),
        busiest_download_interface=str(data.get("busiest_download_interface", "")),
    )


# ============================================================
# Sampling
# ============================================================

def take_pulse_sample() -> PulseSample:
    """
    Take one network counter sample.
    """

    if psutil is None:
        return PulseSample(timestamp=utc_now_iso(), unix_time=time.time())

    timestamp = utc_now_iso()
    unix_time = time.time()

    total = psutil.net_io_counters(pernic=False)
    if total is None:
        return PulseSample(timestamp=timestamp, unix_time=unix_time)

    per_interface = psutil.net_io_counters(pernic=True) or {}

    interfaces: List[InterfaceCounter] = []

    for name, counter in per_interface.items():
        interfaces.append(
            InterfaceCounter(
                interface_name=name,
                bytes_sent=int(counter.bytes_sent),
                bytes_recv=int(counter.bytes_recv),
                packets_sent=int(counter.packets_sent),
                packets_recv=int(counter.packets_recv),
                errin=int(counter.errin),
                errout=int(counter.errout),
                dropin=int(counter.dropin),
                dropout=int(counter.dropout),
            )
        )

    interfaces.sort(key=lambda item: item.interface_name.lower())

    return PulseSample(
        timestamp=timestamp,
        unix_time=unix_time,
        total_bytes_sent=int(total.bytes_sent),
        total_bytes_recv=int(total.bytes_recv),
        interfaces=interfaces,
    )


def sample_pulse_rate(
    duration_seconds: int = DEFAULT_SAMPLE_SECONDS,
) -> PulseRate:
    """
    Take two samples and calculate traffic rate.

    This blocks for duration_seconds.
    """

    start = take_pulse_sample()
    time.sleep(max(1, int(duration_seconds)))
    end = take_pulse_sample()

    return calculate_pulse_rate(start, end)


def calculate_pulse_rate(
    start: PulseSample,
    end: PulseSample,
) -> PulseRate:
    """
    Calculate traffic rate between two samples.
    """

    duration = max(0.001, float(end.unix_time - start.unix_time))

    sent_delta = max(0, int(end.total_bytes_sent - start.total_bytes_sent))
    recv_delta = max(0, int(end.total_bytes_recv - start.total_bytes_recv))

    interface_rates = calculate_interface_rates(start, end, duration)

    busiest_upload = ""
    busiest_download = ""

    if interface_rates:
        busiest_upload_item = max(interface_rates, key=lambda item: item.bytes_sent_per_second)
        busiest_download_item = max(interface_rates, key=lambda item: item.bytes_recv_per_second)

        if busiest_upload_item.bytes_sent_per_second > 0:
            busiest_upload = busiest_upload_item.interface_name

        if busiest_download_item.bytes_recv_per_second > 0:
            busiest_download = busiest_download_item.interface_name

    return PulseRate(
        start_time=start.timestamp,
        end_time=end.timestamp,
        duration_seconds=duration,
        bytes_sent_per_second=sent_delta / duration,
        bytes_recv_per_second=recv_delta / duration,
        sent_delta=sent_delta,
        recv_delta=recv_delta,
        interface_rates=interface_rates,
        busiest_upload_interface=busiest_upload,
        busiest_download_interface=busiest_download,
    )


def calculate_interface_rates(
    start: PulseSample,
    end: PulseSample,
    duration: float,
) -> List[InterfacePulseRate]:
    """
    Calculate per-interface rates.
    """

    start_map = {
        item.interface_name: item
        for item in start.interfaces
    }

    end_map = {
        item.interface_name: item
        for item in end.interfaces
    }

    rates: List[InterfacePulseRate] = []

    for name, end_counter in end_map.items():
        start_counter = start_map.get(name)

        if start_counter is None:
            continue

        sent_delta = max(0, end_counter.bytes_sent - start_counter.bytes_sent)
        recv_delta = max(0, end_counter.bytes_recv - start_counter.bytes_recv)

        packets_sent_delta = max(0, end_counter.packets_sent - start_counter.packets_sent)
        packets_recv_delta = max(0, end_counter.packets_recv - start_counter.packets_recv)

        rates.append(
            InterfacePulseRate(
                interface_name=name,
                bytes_sent_per_second=sent_delta / duration,
                bytes_recv_per_second=recv_delta / duration,
                packets_sent_per_second=packets_sent_delta / duration,
                packets_recv_per_second=packets_recv_delta / duration,
                sent_delta=sent_delta,
                recv_delta=recv_delta,
            )
        )

    rates.sort(
        key=lambda item: (
            -(item.bytes_sent_per_second + item.bytes_recv_per_second),
            item.interface_name.lower(),
        )
    )

    return rates


# ============================================================
# Baseline / Analysis
# ============================================================

def build_pulse_baseline(
    history: List[PulseRate],
    window: int = 50,
) -> PulseBaseline:
    """
    Build recent traffic baseline from history.
    """

    if window > 0:
        recent = history[-window:]
    else:
        recent = history

    baseline = PulseBaseline(sample_count=len(recent))

    if not recent:
        return baseline

    upload_values = [item.bytes_sent_per_second for item in recent]
    download_values = [item.bytes_recv_per_second for item in recent]

    baseline.avg_upload_bps = mean(upload_values) if upload_values else 0.0
    baseline.avg_download_bps = mean(download_values) if download_values else 0.0

    baseline.median_upload_bps = median(upload_values) if upload_values else 0.0
    baseline.median_download_bps = median(download_values) if download_values else 0.0

    baseline.max_upload_bps = max(upload_values) if upload_values else 0.0
    baseline.max_download_bps = max(download_values) if download_values else 0.0

    return baseline


def analyze_pulse_rate(
    rate: PulseRate,
    baseline: PulseBaseline,
) -> List[PulseFinding]:
    """
    Analyze traffic rate against baseline.
    """

    findings: List[PulseFinding] = []

    if baseline.sample_count < 5:
        findings.append(
            PulseFinding(
                severity=SEVERITY_INFO,
                title="Pulse baseline still warming up",
                details=(
                    f"Only {baseline.sample_count} previous pulse sample(s) are available. "
                    "ClearNet needs more samples before spike detection becomes meaningful."
                ),
                recommendation=(
                    "Run pulse checks over time or later add watch mode so ClearNet can build a normal traffic baseline."
                ),
                category="baseline",
            )
        )

    upload_baseline = max(baseline.median_upload_bps, 1.0)
    download_baseline = max(baseline.median_download_bps, 1.0)

    upload_ratio = rate.bytes_sent_per_second / upload_baseline
    download_ratio = rate.bytes_recv_per_second / download_baseline

    if (
        baseline.sample_count >= 5
        and rate.bytes_sent_per_second >= UPLOAD_SPIKE_MIN_BYTES_PER_SECOND
        and upload_ratio >= UPLOAD_SPIKE_WARNING_MULTIPLIER
    ):
        findings.append(
            PulseFinding(
                severity=SEVERITY_WARNING,
                title="Upload traffic spike detected",
                details=(
                    f"Current upload rate is {rate_to_human(rate.bytes_sent_per_second)}. "
                    f"Recent median upload baseline is {rate_to_human(baseline.median_upload_bps)}. "
                    f"Ratio: {upload_ratio:.1f}x. "
                    f"Busiest upload interface: {rate.busiest_upload_interface or 'unknown'}."
                ),
                recommendation=(
                    "Review whether a sync client, backup tool, torrent client, browser upload, VPN, "
                    "or other application is expected to be uploading data."
                ),
                category="upload_spike",
            )
        )

    if (
        baseline.sample_count >= 5
        and rate.bytes_recv_per_second >= DOWNLOAD_SPIKE_MIN_BYTES_PER_SECOND
        and download_ratio >= DOWNLOAD_SPIKE_WARNING_MULTIPLIER
    ):
        findings.append(
            PulseFinding(
                severity=SEVERITY_LOW,
                title="Download traffic spike detected",
                details=(
                    f"Current download rate is {rate_to_human(rate.bytes_recv_per_second)}. "
                    f"Recent median download baseline is {rate_to_human(baseline.median_download_bps)}. "
                    f"Ratio: {download_ratio:.1f}x. "
                    f"Busiest download interface: {rate.busiest_download_interface or 'unknown'}."
                ),
                recommendation=(
                    "Download spikes are often normal during updates, streaming, browsing, or file downloads. "
                    "Review if this happened unexpectedly."
                ),
                category="download_spike",
            )
        )

    if rate.bytes_sent_per_second >= HIGH_UPLOAD_BYTES_PER_SECOND:
        findings.append(
            PulseFinding(
                severity=SEVERITY_LOW,
                title="High upload rate observed",
                details=(
                    f"Upload rate is {rate_to_human(rate.bytes_sent_per_second)} "
                    f"over {rate.duration_seconds:.1f} seconds."
                ),
                recommendation=(
                    "High upload can be normal for cloud sync, video calls, torrents, or backups. "
                    "If unexpected, check active applications and network connections."
                ),
                category="high_upload",
            )
        )

    if rate.bytes_recv_per_second >= HIGH_DOWNLOAD_BYTES_PER_SECOND:
        findings.append(
            PulseFinding(
                severity=SEVERITY_INFO,
                title="High download rate observed",
                details=(
                    f"Download rate is {rate_to_human(rate.bytes_recv_per_second)} "
                    f"over {rate.duration_seconds:.1f} seconds."
                ),
                recommendation=(
                    "High download is usually less concerning than high upload. "
                    "Review if no download, stream, update, or sync activity was expected."
                ),
                category="high_download",
            )
        )

    if not findings:
        findings.append(
            PulseFinding(
                severity=SEVERITY_INFO,
                title="Traffic volume appears normal",
                details=(
                    f"Upload: {rate_to_human(rate.bytes_sent_per_second)}. "
                    f"Download: {rate_to_human(rate.bytes_recv_per_second)}."
                ),
                recommendation="No action needed based on this pulse sample.",
                category="normal",
            )
        )

    return sort_findings(findings)


def run_pulse_check(
    duration_seconds: int = DEFAULT_SAMPLE_SECONDS,
    save_history: bool = True,
    history_limit: int = DEFAULT_HISTORY_LIMIT,
    include_outbound: bool = True,
) -> PulseResult:
    """
    Run a pulse check.

    This samples traffic over duration_seconds, compares it to recent history,
    optionally stores the new rate, and can include local-only outbound
    connection metadata awareness.
    """

    if psutil is None:
        return PulseResult(
            rate=None,
            baseline=PulseBaseline(),
            findings=[
                PulseFinding(
                    severity=SEVERITY_WARNING,
                    title="psutil is not installed",
                    details="ClearNet cannot collect traffic counters because psutil is missing.",
                    recommendation="Install psutil with: pip install psutil",
                    category="dependency",
                )
            ],
            history_count=0,
            outbound_summary=None,
        )

    history_before = load_pulse_history()
    baseline = build_pulse_baseline(history_before)

    outbound_before = collect_outbound_connections() if include_outbound else None
    rate = sample_pulse_rate(duration_seconds=duration_seconds)
    outbound_after = collect_outbound_connections() if include_outbound else None
    outbound_summary = merge_outbound_summaries(outbound_before, outbound_after) if include_outbound else None
    findings = analyze_pulse_rate(rate, baseline)

    if save_history:
        history_after = append_pulse_rate_to_history(rate, limit=history_limit)
    else:
        history_after = history_before

    return PulseResult(
        rate=rate,
        baseline=baseline,
        findings=findings,
        history_count=len(history_after),
        outbound_summary=outbound_summary,
    )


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


def sort_findings(findings: List[PulseFinding]) -> List[PulseFinding]:
    """
    Sort findings by severity.
    """

    return sorted(
        findings,
        key=lambda item: (
            -severity_rank(item.severity),
            item.title.lower(),
        ),
    )


def summarize_pulse_result(result: PulseResult) -> Dict[str, int]:
    """
    Summarize pulse result.
    """

    summary = {
        "findings": len(result.findings),
        "high": 0,
        "warning": 0,
        "low": 0,
        "info": 0,
        "history_count": result.history_count,
    }

    for finding in result.findings:
        severity = (finding.severity or SEVERITY_INFO).lower()

        if severity in summary:
            summary[severity] += 1
        else:
            summary["info"] += 1

    return summary


# ============================================================
# Text Formatting
# ============================================================


def _pulse_severity_status(findings: List[PulseFinding]) -> str:
    """Return a friendly pulse status from finding severities."""

    severities = {(item.severity or SEVERITY_INFO).lower() for item in findings}

    if SEVERITY_HIGH in severities:
        return "attention needed"
    if SEVERITY_WARNING in severities:
        return "elevated"
    if SEVERITY_LOW in severities:
        return "review"
    return "normal"


def _ratio_to_text(value: float) -> str:
    """Format baseline ratio in a readable way."""

    if value <= 0:
        return "n/a"
    if value < 0.1:
        return "below 0.1x"
    return f"{value:.1f}x"


def pulse_summary_to_text(result: PulseResult) -> str:
    """Format a compact pulse summary before detailed output."""

    lines: List[str] = []
    lines.append("Pulse Summary")
    lines.append("=" * 60)

    status = _pulse_severity_status(result.findings)
    lines.append(f"Pulse status: {status}")

    if result.rate is None:
        lines.append("Current upload: unavailable")
        lines.append("Current download: unavailable")
        lines.append("Baseline comparison: unavailable")
        return "\n".join(lines)

    rate = result.rate
    baseline = result.baseline

    lines.append(f"Current upload: {rate_to_human(rate.bytes_sent_per_second)}")
    lines.append(f"Current download: {rate_to_human(rate.bytes_recv_per_second)}")
    lines.append(f"Uploaded during sample: {bytes_to_human(rate.sent_delta)}")
    lines.append(f"Downloaded during sample: {bytes_to_human(rate.recv_delta)}")

    if baseline.sample_count >= 1:
        upload_base = max(baseline.avg_upload_bps, 1.0)
        download_base = max(baseline.avg_download_bps, 1.0)
        upload_ratio = rate.bytes_sent_per_second / upload_base
        download_ratio = rate.bytes_recv_per_second / download_base
        lines.append(
            "Baseline comparison: "
            f"upload {_ratio_to_text(upload_ratio)} average, "
            f"download {_ratio_to_text(download_ratio)} average"
        )
    else:
        lines.append("Baseline comparison: no previous samples yet")

    if result.outbound_summary is not None and result.outbound_summary.available:
        top = result.outbound_summary.top_processes[0] if result.outbound_summary.top_processes else None
        if top is not None:
            lines.append(
                "Most active outbound process: "
                f"{top.process_name or 'unknown'}"
                f" ({top.connection_count} connection(s), {top.public_connection_count} public)"
            )
        lines.append(
            "Outbound summary: "
            f"{result.outbound_summary.total_connections} connection(s), "
            f"{result.outbound_summary.public_connections} public"
        )
    elif result.outbound_summary is not None and not result.outbound_summary.available:
        lines.append("Outbound summary: unavailable")
    else:
        lines.append("Outbound summary: not requested")

    return "\n".join(lines)


def pulse_rate_to_text(rate: PulseRate) -> str:
    """
    Format PulseRate.
    """

    lines: List[str] = []

    lines.append("Current Pulse Rate")
    lines.append("=" * 60)
    lines.append(f"Start: {rate.start_time}")
    lines.append(f"End: {rate.end_time}")
    lines.append(f"Duration: {rate.duration_seconds:.1f} seconds")
    lines.append(f"Upload: {rate_to_human(rate.bytes_sent_per_second)}")
    lines.append(f"Download: {rate_to_human(rate.bytes_recv_per_second)}")
    lines.append(f"Uploaded during sample: {bytes_to_human(rate.sent_delta)}")
    lines.append(f"Downloaded during sample: {bytes_to_human(rate.recv_delta)}")
    lines.append(f"Busiest upload interface: {rate.busiest_upload_interface or 'none'}")
    lines.append(f"Busiest download interface: {rate.busiest_download_interface or 'none'}")

    if rate.interface_rates:
        lines.append("")
        lines.append("Interface Rates")
        lines.append("-" * 60)

        for item in rate.interface_rates[:20]:
            if item.bytes_sent_per_second <= 0 and item.bytes_recv_per_second <= 0:
                continue

            lines.append(
                f"{item.interface_name}: "
                f"up {rate_to_human(item.bytes_sent_per_second)}, "
                f"down {rate_to_human(item.bytes_recv_per_second)}"
            )

    return "\n".join(lines)


def pulse_baseline_to_text(baseline: PulseBaseline) -> str:
    """
    Format PulseBaseline.
    """

    lines: List[str] = []

    lines.append("Pulse Baseline")
    lines.append("=" * 60)
    lines.append(f"Samples: {baseline.sample_count}")
    lines.append(f"Average upload: {rate_to_human(baseline.avg_upload_bps)}")
    lines.append(f"Average download: {rate_to_human(baseline.avg_download_bps)}")
    lines.append(f"Median upload: {rate_to_human(baseline.median_upload_bps)}")
    lines.append(f"Median download: {rate_to_human(baseline.median_download_bps)}")
    lines.append(f"Max upload: {rate_to_human(baseline.max_upload_bps)}")
    lines.append(f"Max download: {rate_to_human(baseline.max_download_bps)}")

    return "\n".join(lines)


def pulse_findings_to_text(findings: List[PulseFinding]) -> str:
    """
    Format pulse findings.
    """

    lines: List[str] = []

    lines.append("Pulse Findings")
    lines.append("=" * 60)

    if not findings:
        lines.append("No pulse findings.")
        return "\n".join(lines)

    for index, finding in enumerate(findings, start=1):
        lines.append(f"{index}. [{finding.severity.upper()}] {finding.title}")
        lines.append(f"   Details: {finding.details}")
        lines.append(f"   Recommendation: {finding.recommendation}")
        lines.append(f"   Category: {finding.category}")
        lines.append("")

    return "\n".join(lines).strip()


def pulse_result_to_text(result: PulseResult, outbound_detail_limit: Optional[int] = 12) -> str:
    """
    Format full PulseResult.

    outbound_detail_limit controls how many outbound connection rows are shown:
    None = full list, 0 = summary only, positive integer = smart limited list.
    """

    lines: List[str] = []

    lines.append("Network Pulse")
    lines.append("=" * 60)
    lines.append(f"History samples: {result.history_count}")
    lines.append("")
    lines.append(pulse_summary_to_text(result))
    lines.append("")

    if result.rate is not None:
        lines.append(pulse_rate_to_text(result.rate))
        lines.append("")

    lines.append(pulse_baseline_to_text(result.baseline))
    lines.append("")
    if result.outbound_summary is not None:
        lines.append(outbound_summary_to_text(result.outbound_summary, detail_limit=outbound_detail_limit))
        lines.append("")
    lines.append(pulse_findings_to_text(result.findings))

    return "\n".join(lines).strip()


def pulse_history_to_text(
    history: Optional[List[PulseRate]] = None,
    limit: int = 50,
) -> str:
    """
    Format recent pulse history.
    """

    if history is None:
        history = load_pulse_history()

    shown = history[-limit:] if limit > 0 else history

    lines: List[str] = []

    lines.append("Pulse History")
    lines.append("=" * 60)
    lines.append(f"Total samples: {len(history)}")
    lines.append("")

    if not shown:
        lines.append("No pulse history saved.")
        return "\n".join(lines)

    for index, item in enumerate(shown, start=1):
        lines.append(
            f"{index}. {item.end_time} | "
            f"up {rate_to_human(item.bytes_sent_per_second)} | "
            f"down {rate_to_human(item.bytes_recv_per_second)}"
        )

    if limit > 0 and len(history) > limit:
        lines.append("")
        lines.append(f"Showing latest {limit} of {len(history)} samples.")

    return "\n".join(lines)


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    print("Running ClearNet pulse check.")
    print()

    if not psutil_available():
        print("psutil is not installed. Install it with:")
        print()
        print("pip install psutil")
        raise SystemExit(1)

    result = run_pulse_check(
        duration_seconds=DEFAULT_SAMPLE_SECONDS,
        save_history=True,
        include_outbound=True,
    )

    print(pulse_result_to_text(result))