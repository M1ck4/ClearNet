"""
ClearNet - diagnostics.py

This file runs safe local network diagnostic tests.

The diagnostics engine answers:

"Is the network working, and where does it seem to be failing?"

This module is defensive and safe. It uses normal troubleshooting checks:

- ping default gateway
- ping external IP
- DNS lookup test
- TCP connection test to a domain on port 443
- traceroute to external target for route visibility
- rule-based likely cause explanation

Important design note:

The external IP setting, such as 1.1.1.1 or 8.8.8.8, is used for ICMP
ping and traceroute style tests only.

ClearNet does NOT use 1.1.1.1:443 or 8.8.8.8:443 as a web/TCP test,
because DNS resolver IPs are not reliable general HTTPS targets.

The TCP test uses the DNS test domain instead, such as:

    example.com:443

No AI is used. The explanations are simple decision rules.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import time
import urllib.error
import urllib.request
from statistics import mean
from typing import Any, Dict, List, Optional, Tuple

from config import (
    IS_WINDOWS,
    load_settings,
)

from models import (
    DiagnosticResult,
    DiagnosticStep,
    NetworkSnapshot,
    utc_now_iso,
)


# ============================================================
# Command Helper
# ============================================================

def run_command(command: List[str], timeout: int = 15) -> Tuple[bool, str]:
    """
    Run a system command safely.

    Returns:
        (success, output)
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

        return completed.returncode == 0, output

    except FileNotFoundError:
        return False, f"Command not found: {' '.join(command)}"

    except subprocess.TimeoutExpired:
        return False, f"Command timed out: {' '.join(command)}"

    except Exception as exc:
        return False, f"Command error: {exc}"


# ============================================================
# Ping Helpers
# ============================================================

def build_ping_command(target: str, count: int, timeout_seconds: int) -> List[str]:
    """
    Build a platform-specific ping command.

    Windows:
        ping -n 4 -w 3000 1.1.1.1

    Linux/macOS:
        ping -c 4 -W 3 1.1.1.1
    """

    if IS_WINDOWS:
        return [
            "ping",
            "-n",
            str(count),
            "-w",
            str(timeout_seconds * 1000),
            target,
        ]

    return [
        "ping",
        "-c",
        str(count),
        "-W",
        str(timeout_seconds),
        target,
    ]


def parse_ping_output(output: str) -> Dict[str, Any]:
    """
    Parse ping output into useful values.

    This parser supports common Windows and Unix-like ping output.
    It is intentionally forgiving.
    """

    data: Dict[str, Any] = {
        "packets_sent": None,
        "packets_received": None,
        "packet_loss_percent": None,
        "min_ms": None,
        "avg_ms": None,
        "max_ms": None,
        "raw": output,
    }

    text = output.replace("\r", "")

    # Windows packet summary:
    # Packets: Sent = 4, Received = 4, Lost = 0 (0% loss)
    win_packets = re.search(
        r"Sent\s*=\s*(\d+),\s*Received\s*=\s*(\d+),\s*Lost\s*=\s*(\d+)\s*\((\d+)%\s*loss\)",
        text,
        re.IGNORECASE,
    )

    if win_packets:
        sent = int(win_packets.group(1))
        received = int(win_packets.group(2))
        loss = int(win_packets.group(4))

        data["packets_sent"] = sent
        data["packets_received"] = received
        data["packet_loss_percent"] = loss

    # Windows timing:
    # Minimum = 10ms, Maximum = 20ms, Average = 15ms
    win_times = re.search(
        r"Minimum\s*=\s*(\d+)ms,\s*Maximum\s*=\s*(\d+)ms,\s*Average\s*=\s*(\d+)ms",
        text,
        re.IGNORECASE,
    )

    if win_times:
        data["min_ms"] = float(win_times.group(1))
        data["max_ms"] = float(win_times.group(2))
        data["avg_ms"] = float(win_times.group(3))

    # Linux/macOS packet summary:
    # 4 packets transmitted, 4 received, 0% packet loss
    unix_packets = re.search(
        r"(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets )?received,.*?(\d+(?:\.\d+)?)%\s+packet loss",
        text,
        re.IGNORECASE,
    )

    if unix_packets:
        sent = int(unix_packets.group(1))
        received = int(unix_packets.group(2))
        loss = float(unix_packets.group(3))

        data["packets_sent"] = sent
        data["packets_received"] = received
        data["packet_loss_percent"] = loss

    # Linux/macOS timing:
    # rtt min/avg/max/mdev = 10.1/12.3/15.4/1.2 ms
    unix_times = re.search(
        r"(?:rtt|round-trip).*?=\s*([\d\.]+)/([\d\.]+)/([\d\.]+)/",
        text,
        re.IGNORECASE,
    )

    if unix_times:
        data["min_ms"] = float(unix_times.group(1))
        data["avg_ms"] = float(unix_times.group(2))
        data["max_ms"] = float(unix_times.group(3))

    # Fallback: extract individual time= values
    if data["avg_ms"] is None:
        times = re.findall(r"time[=<]\s*(\d+(?:\.\d+)?)\s*ms", text, re.IGNORECASE)

        if times:
            values = [float(item) for item in times]
            data["min_ms"] = min(values)
            data["avg_ms"] = mean(values)
            data["max_ms"] = max(values)

            if data["packets_sent"] is None:
                data["packets_sent"] = len(values)

            if data["packets_received"] is None:
                data["packets_received"] = len(values)

            if data["packet_loss_percent"] is None:
                data["packet_loss_percent"] = 0

    return data


def ping_target(
    target: str,
    count: int = 4,
    timeout_seconds: int = 3,
) -> DiagnosticStep:
    """
    Ping a target and return a DiagnosticStep.
    """

    if not target:
        return DiagnosticStep(
            name="Ping target",
            status="skipped",
            details="No target was provided.",
            value={},
        )

    command = build_ping_command(target, count, timeout_seconds)
    success, output = run_command(command, timeout=max(8, count * timeout_seconds + 5))
    parsed = parse_ping_output(output)

    loss = parsed.get("packet_loss_percent")
    avg_ms = parsed.get("avg_ms")
    received = parsed.get("packets_received")

    if success and received and received > 0:
        status = "ok"

        details = f"Ping to {target} succeeded."

        if loss is not None:
            details += f" Packet loss: {loss}%."

        if avg_ms is not None:
            details += f" Average latency: {avg_ms:.1f} ms."

    else:
        status = "failed"
        details = f"Ping to {target} failed."

        if output:
            short_output = output.splitlines()[-1].strip() if output.splitlines() else output
            details += f" Last output: {short_output}"

    return DiagnosticStep(
        name=f"Ping {target}",
        status=status,
        details=details,
        value={
            "target": target,
            "command": command,
            "parsed": parsed,
        },
    )


# ============================================================
# DNS Helpers
# ============================================================

def dns_lookup(domain: str) -> DiagnosticStep:
    """
    Resolve a domain using the system resolver.
    """

    if not domain:
        return DiagnosticStep(
            name="DNS lookup",
            status="skipped",
            details="No DNS test domain was provided.",
            value={},
        )

    start = time.perf_counter()

    try:
        results = socket.getaddrinfo(domain, None)
        elapsed_ms = (time.perf_counter() - start) * 1000

        addresses: List[str] = []

        for result in results:
            address = result[4][0]

            if address not in addresses:
                addresses.append(address)

        return DiagnosticStep(
            name=f"DNS lookup {domain}",
            status="ok",
            details=(
                f"DNS lookup succeeded for {domain}. "
                f"Resolved {len(addresses)} address(es) in {elapsed_ms:.1f} ms."
            ),
            value={
                "domain": domain,
                "addresses": addresses,
                "elapsed_ms": elapsed_ms,
            },
        )

    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000

        return DiagnosticStep(
            name=f"DNS lookup {domain}",
            status="failed",
            details=(
                f"DNS lookup failed for {domain} after {elapsed_ms:.1f} ms. "
                f"Error: {exc}"
            ),
            value={
                "domain": domain,
                "elapsed_ms": elapsed_ms,
                "error": str(exc),
            },
        )


# ============================================================
# TCP Connectivity Helpers
# ============================================================

def tcp_connect(
    host: str,
    port: int = 443,
    timeout_seconds: int = 5,
) -> DiagnosticStep:
    """
    Test TCP connectivity to a host and port.

    This should be used with a normal domain, such as example.com:443,
    not with DNS resolver IPs such as 1.1.1.1:443 or 8.8.8.8:443.
    """

    if not host:
        return DiagnosticStep(
            name=f"TCP connect :{port}",
            status="skipped",
            details="No TCP test host was provided.",
            value={},
        )

    start = time.perf_counter()

    try:
        with socket.create_connection((host, int(port)), timeout=timeout_seconds):
            elapsed_ms = (time.perf_counter() - start) * 1000

            return DiagnosticStep(
                name=f"TCP connect {host}:{port}",
                status="ok",
                details=(
                    f"TCP connection to {host}:{port} succeeded in {elapsed_ms:.1f} ms. "
                    "This suggests normal application traffic can reach the target."
                ),
                value={
                    "host": host,
                    "port": port,
                    "elapsed_ms": elapsed_ms,
                },
            )

    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000

        return DiagnosticStep(
            name=f"TCP connect {host}:{port}",
            status="failed",
            details=(
                f"TCP connection to {host}:{port} failed after {elapsed_ms:.1f} ms. "
                f"Error: {exc}"
            ),
            value={
                "host": host,
                "port": port,
                "elapsed_ms": elapsed_ms,
                "error": str(exc),
            },
        )


# ============================================================
# Traceroute Helpers
# ============================================================

def build_traceroute_command(target: str) -> List[str]:
    """
    Build a platform-specific traceroute command.
    """

    if IS_WINDOWS:
        return ["tracert", "-d", target]

    return ["traceroute", "-n", target]


def traceroute_target(
    target: str,
    timeout_seconds: int = 30,
    app_tcp_ok: bool = False,
) -> DiagnosticStep:
    """
    Run a basic traceroute.

    This can be slower than basic checks, but ClearNet includes it by default
    because route visibility is useful when a gateway works but the path beyond it is degraded.

    If application TCP connectivity works, traceroute failure is treated
    as a warning rather than a hard failure.
    """

    if not target:
        return DiagnosticStep(
            name="Traceroute",
            status="skipped",
            details="No traceroute target was provided.",
            value={},
        )

    command = build_traceroute_command(target)
    success, output = run_command(command, timeout=timeout_seconds)
    hops = parse_traceroute_hops(output)

    if success:
        status = "ok"
        details = f"Traceroute to {target} completed."

    elif app_tcp_ok:
        status = "warning"
        details = (
            f"Traceroute to {target} failed or timed out. "
            "TCP connectivity worked, so this traceroute failure may be caused by "
            "ICMP/TTL filtering rather than a full internet outage."
        )

    else:
        status = "failed"
        details = f"Traceroute to {target} failed or timed out."

    return DiagnosticStep(
        name=f"Traceroute {target}",
        status=status,
        details=details,
        value={
            "target": target,
            "command": command,
            "hop_count": len(hops),
            "hops": hops,
            "raw": output,
        },
    )


def parse_traceroute_hops(output: str) -> List[str]:
    """
    Extract simple hop lines from traceroute/tracert output.
    """

    hops: List[str] = []

    for raw_line in output.splitlines():
        line = raw_line.strip()

        if not line:
            continue

        if re.match(r"^\d+\s+", line):
            hops.append(line)

    return hops


def extract_public_ip_from_hop(hop_line: str) -> Optional[str]:
    """
    Extract the last public IPv4/IPv6 address from a traceroute hop line.

    Traceroute output often contains private carrier/router hops such as
    10.x.x.x or 172.16/12 addresses. Those are not useful for public lookup
    services, so ClearNet only returns globally routable addresses here.
    """

    candidates = re.findall(
        r"(?<![A-Fa-f0-9:.])(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Fa-f0-9:]{2,}:[A-Fa-f0-9:.]{2,})(?![A-Fa-f0-9:.])",
        hop_line,
    )

    for candidate in reversed(candidates):
        try:
            ip_obj = ipaddress.ip_address(candidate.strip("[]"))
        except ValueError:
            continue

        if ip_obj.is_global:
            return str(ip_obj)

    return None


def extract_last_ip_from_hop(hop_line: str) -> Optional[str]:
    """
    Extract the last IPv4/IPv6 address from a traceroute hop line, including
    private/internal addresses. This is used only for local explanation and
    summary, not for public lookup links.
    """

    candidates = re.findall(
        r"(?<![A-Fa-f0-9:.])(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Fa-f0-9:]{2,}:[A-Fa-f0-9:.]{2,})(?![A-Fa-f0-9:.])",
        hop_line,
    )

    for candidate in reversed(candidates):
        try:
            ipaddress.ip_address(candidate.strip("[]"))
        except ValueError:
            continue
        return candidate.strip("[]")

    return None


def describe_hop_ip(ip_text: Optional[str]) -> str:
    """
    Return a compact, user-facing description for a traceroute hop address.
    """

    if not ip_text:
        return "unknown address"

    try:
        ip_obj = ipaddress.ip_address(str(ip_text).strip("[]"))
    except ValueError:
        return "unknown address"

    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_link_local:
        return "link-local"
    if ip_obj.is_private:
        return "private/internal"
    if ip_obj.is_reserved or ip_obj.is_multicast or ip_obj.is_unspecified:
        return "reserved/internal"
    if ip_obj.is_global:
        return "public"
    return "non-public"


def extract_latency_values_from_hop(hop_line: str) -> List[float]:
    """
    Extract millisecond latency samples from a traceroute hop line.
    """

    values: List[float] = []
    for match in re.findall(r"(\d+(?:\.\d+)?)\s*ms", hop_line, flags=re.IGNORECASE):
        try:
            values.append(float(match))
        except Exception:
            continue
    return values


def format_traceroute_summary(hops: List[str]) -> List[str]:
    """
    Build a compact explanation of a traceroute path.
    """

    if not hops:
        return []

    public_count = 0
    private_count = 0
    unknown_count = 0

    for hop in hops:
        ip_text = extract_last_ip_from_hop(str(hop))
        label = describe_hop_ip(ip_text)
        if label == "public":
            public_count += 1
        elif label in {"private/internal", "loopback", "link-local", "reserved/internal", "non-public"}:
            private_count += 1
        else:
            unknown_count += 1

    first_ip = extract_last_ip_from_hop(str(hops[0]))
    final_ip = extract_last_ip_from_hop(str(hops[-1]))
    final_latencies = extract_latency_values_from_hop(str(hops[-1]))

    lines: List[str] = []
    lines.append("   Route summary:")
    lines.append(f"      First hop: {first_ip or 'unknown'}, {describe_hop_ip(first_ip)}")
    lines.append(f"      Final hop: {final_ip or 'unknown'}, {describe_hop_ip(final_ip)}")
    lines.append(f"      Public hops: {public_count}")
    lines.append(f"      Private/internal hops: {private_count}")
    if unknown_count:
        lines.append(f"      Unknown/unparsed hops: {unknown_count}")
    if final_latencies:
        low = min(final_latencies)
        high = max(final_latencies)
        if low == high:
            lines.append(f"      Final hop latency: {low:.1f} ms")
        else:
            lines.append(f"      Final hop latency range: {low:.1f}-{high:.1f} ms")
    lines.append("      Interpretation: Route completed and produced hop visibility. Private/internal hops are common inside provider networks.")
    return lines


def is_public_hop_lookup_candidate(hop_line: str) -> Optional[str]:
    """
    Return a public IP suitable for a public lookup service, if the hop has one.
    """

    return extract_public_ip_from_hop(hop_line)


def robtex_ip_lookup_url(ip_address: str) -> str:
    """
    Build a Robtex IP lookup URL without contacting Robtex.
    """

    return f"https://robtex.com/en/ip-lookup/{ip_address}"


# ============================================================
# Context and Quality Helpers
# ============================================================

def diagnostic_step(
    name: str,
    status: str,
    details: str,
    section: str,
    value: Optional[Dict[str, Any]] = None,
) -> DiagnosticStep:
    """
    Create a DiagnosticStep with a standard section tag.
    """

    payload: Dict[str, Any] = dict(value or {})
    payload["section"] = section

    return DiagnosticStep(
        name=name,
        status=status,
        details=details,
        value=payload,
    )


def quality_label_latency(ms: Optional[float], kind: str = "internet") -> str:
    """
    Turn latency into a small quality label.
    """

    if ms is None:
        return "unknown"

    if kind == "gateway":
        if ms <= 10:
            return "excellent"
        if ms <= 30:
            return "good"
        if ms <= 80:
            return "fair"
        return "slow"

    if ms <= 60:
        return "good"
    if ms <= 150:
        return "fair"
    if ms <= 300:
        return "slow"
    return "very slow"


def quality_label_loss(loss: Optional[float]) -> str:
    """
    Turn packet loss into a small quality label.
    """

    if loss is None:
        return "unknown"

    if loss <= 0:
        return "none"
    if loss <= 2:
        return "minor"
    if loss <= 10:
        return "noticeable"
    return "severe"


def local_network_context(snapshot: Optional[NetworkSnapshot]) -> DiagnosticStep:
    """
    Summarize local network context from the current snapshot.
    """

    if snapshot is None:
        return diagnostic_step(
            name="Local network context",
            status="skipped",
            details="No snapshot was available for local network context.",
            section="context",
            value={},
        )

    active_adapters: List[str] = []

    for adapter in getattr(snapshot, "adapters", []) or []:
        status = str(getattr(adapter, "status", "") or "").strip()
        ipv4 = getattr(adapter, "ipv4_addresses", []) or []
        ipv6 = getattr(adapter, "ipv6_addresses", []) or []

        if ipv4 or ipv6 or status.lower() in {"up", "connected", "true"}:
            label = getattr(adapter, "name", "") or getattr(adapter, "description", "") or "adapter"
            active_adapters.append(str(label))

    status = "ok" if snapshot.local_ips and snapshot.default_gateways else "warning"

    if not snapshot.local_ips:
        details = "No local IP address was found in the snapshot. The machine may not be connected to a network."
    elif not snapshot.default_gateways:
        details = "Local IP address exists, but no default gateway was found. Internet access may be unavailable."
    else:
        details = "Local IP address, gateway, and DNS context are available from the snapshot."

    return diagnostic_step(
        name="Local network context",
        status=status,
        details=details,
        section="context",
        value={
            "hostname": getattr(snapshot, "hostname", ""),
            "platform": getattr(snapshot, "platform", ""),
            "local_ips": list(getattr(snapshot, "local_ips", []) or []),
            "gateways": list(getattr(snapshot, "default_gateways", []) or []),
            "dns_servers": list(getattr(snapshot, "dns_servers", []) or []),
            "public_ip_present": bool(getattr(snapshot, "public_ip", "")),
            "adapter_count": len(getattr(snapshot, "adapters", []) or []),
            "active_adapters": active_adapters[:5],
        },
    )


def route_sanity_check(snapshot: Optional[NetworkSnapshot]) -> DiagnosticStep:
    """
    Do a simple default-route sanity check from snapshot data.
    """

    if snapshot is None:
        return diagnostic_step(
            name="Route sanity",
            status="skipped",
            details="No snapshot was available for route analysis.",
            section="context",
        )

    gateways = list(getattr(snapshot, "default_gateways", []) or [])
    routes = list(getattr(snapshot, "routes", []) or [])

    default_routes = []
    for route in routes:
        destination = str(getattr(route, "destination", "") or "").strip()
        if destination in {"0.0.0.0", "0.0.0.0/0", "default", "::/0"}:
            default_routes.append(route)

    if not gateways and not default_routes:
        status = "warning"
        details = "No default gateway or obvious default route was found. Internet access may be impaired."
    elif len(gateways) > 1:
        status = "info"
        details = "Multiple default gateways were observed. This can be normal with VPNs, virtual adapters, or multiple active networks."
    else:
        status = "ok"
        details = "Default route context appears present."

    return diagnostic_step(
        name="Route sanity",
        status=status,
        details=details,
        section="context",
        value={
            "gateways": gateways,
            "default_route_count": len(default_routes),
            "route_count": len(routes),
            "default_routes": [
                {
                    "destination": getattr(route, "destination", ""),
                    "netmask": getattr(route, "netmask", ""),
                    "gateway": getattr(route, "gateway", ""),
                    "interface": getattr(route, "interface", ""),
                    "metric": getattr(route, "metric", ""),
                }
                for route in default_routes
            ],
            "routes_sample": [
                {
                    "destination": getattr(route, "destination", ""),
                    "netmask": getattr(route, "netmask", ""),
                    "gateway": getattr(route, "gateway", ""),
                    "interface": getattr(route, "interface", ""),
                    "metric": getattr(route, "metric", ""),
                }
                for route in routes[:12]
            ],
        },
    )


def firewall_context(snapshot: Optional[NetworkSnapshot]) -> DiagnosticStep:
    """
    Summarize firewall state when the snapshot has it.
    """

    if snapshot is None:
        return diagnostic_step(
            name="Firewall context",
            status="skipped",
            details="No snapshot was available for firewall context.",
            section="context",
        )

    firewall = getattr(snapshot, "firewall", None)
    profiles = list(getattr(firewall, "profiles", []) or []) if firewall else []

    if not profiles:
        return diagnostic_step(
            name="Firewall context",
            status="warning",
            details="Firewall profile state could not be confirmed from the snapshot.",
            section="context",
            value={"profiles": []},
        )

    disabled = [profile for profile in profiles if getattr(profile, "enabled", None) is False]
    unknown = [profile for profile in profiles if getattr(profile, "enabled", None) is None]

    if disabled:
        status = "warning"
        details = "One or more firewall profiles appear disabled. Review exposure findings more carefully on this network."
    elif unknown:
        status = "info"
        details = "Firewall profiles were detected, but some profile states could not be confirmed."
    else:
        status = "ok"
        details = "Firewall profile information was found and profiles appear enabled."

    profile_rows = []
    for profile in profiles:
        enabled = getattr(profile, "enabled", None)
        if enabled is True:
            enabled_text = "enabled"
        elif enabled is False:
            enabled_text = "disabled"
        else:
            enabled_text = "unknown"

        profile_rows.append({
            "name": getattr(profile, "name", ""),
            "enabled": enabled_text,
            "inbound": getattr(profile, "default_inbound_action", ""),
            "outbound": getattr(profile, "default_outbound_action", ""),
        })

    return diagnostic_step(
        name="Firewall context",
        status=status,
        details=details,
        section="context",
        value={"profiles": profile_rows},
    )


def proxy_context(snapshot: Optional[NetworkSnapshot]) -> DiagnosticStep:
    """
    Summarize proxy state from the snapshot.
    """

    if snapshot is None:
        return diagnostic_step(
            name="Proxy context",
            status="skipped",
            details="No snapshot was available for proxy context.",
            section="context",
        )

    proxy = getattr(snapshot, "proxy", None)

    if proxy is None:
        return diagnostic_step(
            name="Proxy context",
            status="skipped",
            details="Proxy information was not available in the snapshot.",
            section="context",
        )

    enabled = bool(getattr(proxy, "enabled", False))
    server = str(getattr(proxy, "server", "") or "")

    if enabled:
        status = "info"
        details = "A system proxy appears to be configured. This may be normal for VPNs, work networks, filtering tools, or development setups."
    else:
        status = "ok"
        details = "No enabled system proxy was reported by the snapshot."

    return diagnostic_step(
        name="Proxy context",
        status=status,
        details=details,
        section="context",
        value={
            "enabled": enabled,
            "server": server,
            "bypass_list": list(getattr(proxy, "bypass_list", []) or []),
        },
    )


def captive_portal_check(domain: str = "example.com", timeout_seconds: int = 5) -> DiagnosticStep:
    """
    Best-effort captive portal / HTTP interception check.

    This makes one normal HTTP request to the configured DNS test domain.
    It does not submit credentials and does not inspect private traffic.
    """

    url = f"http://{domain}/"

    class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
            return None

    opener = urllib.request.build_opener(NoRedirectHandler)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "ClearNet-Diagnostics/1.0"},
        method="GET",
    )

    start = time.perf_counter()

    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            elapsed_ms = (time.perf_counter() - start) * 1000
            status_code = int(getattr(response, "status", 0) or 0)
            final_url = response.geturl()
            body = response.read(4096).decode("utf-8", errors="replace")

        lower_body = body.lower()

        if domain == "example.com" and "example domain" in lower_body:
            status = "ok"
            details = "HTTP test page looked normal. No obvious captive portal or HTTP interception was detected."
        elif 200 <= status_code < 300:
            status = "info"
            details = "HTTP request succeeded, but the response was not the usual example.com page. This can be normal if the test domain was changed."
        else:
            status = "warning"
            details = f"HTTP request returned status {status_code}. A captive portal or interception layer is possible."

        return diagnostic_step(
            name="Captive portal / HTTP interception check",
            status=status,
            details=details,
            section="reachability",
            value={
                "url": url,
                "status_code": status_code,
                "final_url": final_url,
                "elapsed_ms": elapsed_ms,
            },
        )

    except urllib.error.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000

        if exc.code in {301, 302, 303, 307, 308}:
            location = exc.headers.get("Location", "")
            return diagnostic_step(
                name="Captive portal / HTTP interception check",
                status="warning",
                details="HTTP request was redirected. This may indicate a captive portal, login page, or network interception.",
                section="reachability",
                value={
                    "url": url,
                    "status_code": exc.code,
                    "redirect_location": location,
                    "elapsed_ms": elapsed_ms,
                },
            )

        return diagnostic_step(
            name="Captive portal / HTTP interception check",
            status="warning",
            details=f"HTTP request returned {exc.code}. This may indicate network filtering, portal behaviour, or a blocked HTTP test.",
            section="reachability",
            value={"url": url, "status_code": exc.code, "elapsed_ms": elapsed_ms},
        )

    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000
        return diagnostic_step(
            name="Captive portal / HTTP interception check",
            status="warning",
            details=f"HTTP portal check could not complete after {elapsed_ms:.1f} ms. Error: {exc}",
            section="reachability",
            value={"url": url, "elapsed_ms": elapsed_ms, "error": str(exc)},
        )


def build_quality_step(
    gateway_step: Optional[DiagnosticStep],
    external_ping_step: Optional[DiagnosticStep],
    dns_step: Optional[DiagnosticStep],
    app_tcp_step: Optional[DiagnosticStep],
) -> DiagnosticStep:
    """
    Build a compact quality assessment from measured diagnostic timings.
    """

    gateway_ms = extract_avg_latency(gateway_step)
    external_ms = extract_avg_latency(external_ping_step)
    external_loss = extract_packet_loss(external_ping_step)

    dns_ms: Optional[float] = None
    tcp_ms: Optional[float] = None

    try:
        dns_ms = float((dns_step.value or {}).get("elapsed_ms")) if dns_step and (dns_step.value or {}).get("elapsed_ms") is not None else None
    except Exception:
        dns_ms = None

    try:
        tcp_ms = float((app_tcp_step.value or {}).get("elapsed_ms")) if app_tcp_step and (app_tcp_step.value or {}).get("elapsed_ms") is not None else None
    except Exception:
        tcp_ms = None

    labels = {
        "gateway_latency": quality_label_latency(gateway_ms, kind="gateway"),
        "external_latency": quality_label_latency(external_ms, kind="internet"),
        "packet_loss": quality_label_loss(external_loss),
        "dns_latency": quality_label_latency(dns_ms, kind="internet"),
        "tcp_connect": quality_label_latency(tcp_ms, kind="internet"),
    }

    warning_labels = {"slow", "very slow", "noticeable", "severe"}

    if any(value in warning_labels for value in labels.values()):
        status = "warning"
        details = "One or more quality indicators look degraded. Review the timing details below."
    elif step_ok(dns_step) and step_ok(app_tcp_step):
        status = "ok"
        details = "Gateway, DNS, and TCP application checks look usable based on this diagnostic run."
    else:
        status = "info"
        details = "Quality could not be fully graded because one or more core checks did not complete."

    return diagnostic_step(
        name="Connection quality",
        status=status,
        details=details,
        section="quality",
        value={
            "gateway_avg_ms": gateway_ms,
            "external_avg_ms": external_ms,
            "external_packet_loss_percent": external_loss,
            "dns_elapsed_ms": dns_ms,
            "tcp_elapsed_ms": tcp_ms,
            "labels": labels,
        },
    )


# ============================================================
# Diagnostic Logic
# ============================================================

def step_ok(step: Optional[DiagnosticStep]) -> bool:
    """
    Return True if a diagnostic step succeeded.
    """

    return bool(step and step.status == "ok")


def step_failed(step: Optional[DiagnosticStep]) -> bool:
    """
    Return True if a diagnostic step failed.
    """

    return bool(step and step.status == "failed")


def extract_packet_loss(step: Optional[DiagnosticStep]) -> Optional[float]:
    """
    Extract packet loss from a ping DiagnosticStep.
    """

    if step is None:
        return None

    try:
        parsed = step.value.get("parsed", {})
        loss = parsed.get("packet_loss_percent")

        if loss is None:
            return None

        return float(loss)

    except Exception:
        return None


def extract_avg_latency(step: Optional[DiagnosticStep]) -> Optional[float]:
    """
    Extract average latency from a ping DiagnosticStep.
    """

    if step is None:
        return None

    try:
        parsed = step.value.get("parsed", {})
        avg = parsed.get("avg_ms")

        if avg is None:
            return None

        return float(avg)

    except Exception:
        return None


def explain_diagnostic_result(
    gateway_step: Optional[DiagnosticStep],
    external_ping_step: Optional[DiagnosticStep],
    dns_step: Optional[DiagnosticStep],
    app_tcp_step: Optional[DiagnosticStep],
) -> Tuple[str, str, str]:
    """
    Return:

        status, likely_cause, recommendation

    This is the rule-based diagnostic brain.
    """

    gateway_ok = step_ok(gateway_step) if gateway_step else None
    external_ping_ok = step_ok(external_ping_step) if external_ping_step else None
    dns_ok = step_ok(dns_step)
    app_tcp_ok = step_ok(app_tcp_step)

    external_loss = extract_packet_loss(external_ping_step)
    external_latency = extract_avg_latency(external_ping_step)

    # Best-case: DNS and TCP application traffic work.
    if dns_ok and app_tcp_ok:
        if gateway_step is not None and gateway_ok is False:
            return (
                "warning",
                "Application connectivity works, but the local gateway did not respond to ping.",
                (
                    "Normal web traffic appears to work. The gateway may block ping, "
                    "or the snapshot gateway may not be the active path. Review only if local access is unstable."
                ),
            )

        if external_ping_ok is False:
            return (
                "ok",
                "Normal web connectivity works. ICMP ping to the external test IP did not respond.",
                (
            "No action is needed unless you specifically need ping or traceroute to work. "
            "Some routers, hotspots, mobile networks, VPNs, firewalls, or upstream providers block "
            "or ignore ICMP traffic while normal web traffic continues to work."
                ),
            )

        if external_loss is not None and external_loss > 0:
            return (
                "warning",
                "Connectivity works, but packet loss was detected.",
                (
                    "Packet loss can cause lag, call dropouts, slow browsing, and unstable connections. "
                    "Run repeated tests over time to see whether it is constant or time-based."
                ),
            )

        if external_latency is not None and external_latency >= 150:
            return (
                "warning",
                "Connectivity works, but latency is high.",
                (
                    "High latency can be caused by weak Wi-Fi, mobile hotspot congestion, VPN routing, "
                    "ISP congestion, or distant servers."
                ),
            )

        return (
            "ok",
            "Gateway, DNS, and TCP application connectivity all appear to be working.",
            "No major connectivity problem was detected by these basic tests.",
        )

    # DNS works, but TCP to the domain fails.
    if dns_ok and not app_tcp_ok:
        if external_ping_ok:
            return (
                "warning",
                "DNS and ping work, but TCP application connectivity failed.",
                (
                    "This may indicate web traffic filtering, firewall rules, proxy issues, VPN routing issues, "
                    "or a problem reaching the specific domain test target."
                ),
            )

        return (
            "failed",
            "DNS resolution works, but application connectivity and external ping failed.",
            (
                "The local network may be working, but normal internet application traffic appears impaired. "
                "Check firewall rules, VPN/proxy settings, router internet status, or ISP/mobile data status."
            ),
        )

    # DNS fails, but TCP cannot be trusted because it uses the domain.
    if not dns_ok:
        if gateway_step is not None and gateway_ok is False:
            return (
                "failed",
                "The local gateway/router did not respond, and DNS failed.",
                (
                    "Check Wi-Fi connection, Ethernet cable, hotspot state, adapter status, local IP address, "
                    "and DHCP lease."
                ),
            )

        if external_ping_ok:
            return (
                "warning",
                "Internet by IP appears reachable, but DNS resolution failed.",
                (
                    "Check configured DNS servers, router DNS forwarding, VPN DNS settings, or security filtering."
                ),
            )

        return (
            "failed",
            "DNS resolution failed and external reachability could not be confirmed.",
            (
                "Check DNS settings, router status, ISP/mobile connection, VPN routing, or firewall rules."
            ),
        )

    return (
        "unknown",
        "The diagnostic result was inconclusive.",
        "Review each diagnostic step and run the test again if needed.",
    )


# ============================================================
# Main Diagnostic Runner
# ============================================================

def run_basic_diagnostics(
    snapshot: Optional[NetworkSnapshot] = None,
    include_traceroute: bool = True,
) -> DiagnosticResult:
    """
    Run the ClearNet diagnostic sequence.

    This includes local network context, route/firewall/proxy context,
    reachability checks, traceroute route visibility, a captive-portal/interception
    check, and a compact quality assessment.
    """

    settings = load_settings()

    ping_count = int(settings.get("default_ping_count", 4) or 4)
    ping_timeout = int(settings.get("default_ping_timeout_seconds", 3) or 3)
    ping_target_host = str(settings.get("default_ping_target", "google.com") or "google.com")
    dns_domain = str(settings.get("default_dns_test_domain", "example.com") or "example.com")

    steps: List[DiagnosticStep] = []

    # Local/context checks first. These are snapshot-based and do not create
    # extra network traffic.
    steps.append(local_network_context(snapshot))
    steps.append(route_sanity_check(snapshot))
    steps.append(firewall_context(snapshot))
    steps.append(proxy_context(snapshot))

    gateway_step: Optional[DiagnosticStep] = None
    external_ping_step: Optional[DiagnosticStep] = None
    dns_step: Optional[DiagnosticStep] = None
    app_tcp_step: Optional[DiagnosticStep] = None

    gateway = ""

    if snapshot and snapshot.default_gateways:
        gateway = snapshot.default_gateways[0]

    if gateway:
        gateway_step = ping_target(gateway, count=ping_count, timeout_seconds=ping_timeout)
        if isinstance(gateway_step.value, dict):
            gateway_step.value["section"] = "reachability"
        steps.append(gateway_step)
    else:
        gateway_step = diagnostic_step(
            name="Ping gateway",
            status="skipped",
            details="No default gateway was available in the snapshot.",
            section="reachability",
            value={},
        )
        steps.append(gateway_step)

    # External target is used for ICMP ping only.
    external_ping_step = ping_target(
        ping_target_host,
        count=ping_count,
        timeout_seconds=ping_timeout,
    )
    if isinstance(external_ping_step.value, dict):
        external_ping_step.value["section"] = "reachability"
    steps.append(external_ping_step)

    # DNS test uses the configured domain.
    dns_step = dns_lookup(dns_domain)
    if isinstance(dns_step.value, dict):
        dns_step.value["section"] = "reachability"
    steps.append(dns_step)

    # TCP test uses the configured domain, not the external ping target.
    app_tcp_step = tcp_connect(
        dns_domain,
        port=443,
        timeout_seconds=5,
    )
    if isinstance(app_tcp_step.value, dict):
        app_tcp_step.value["section"] = "reachability"
    steps.append(app_tcp_step)

    # HTTP/captive portal check only makes sense once DNS worked. If DNS did
    # not work, record it as skipped so the report remains complete.
    if step_ok(dns_step):
        steps.append(captive_portal_check(dns_domain))
    else:
        steps.append(
            diagnostic_step(
                name="Captive portal / HTTP interception check",
                status="skipped",
                details="Skipped because DNS lookup did not succeed.",
                section="reachability",
            )
        )

    if include_traceroute:
        traceroute_step = traceroute_target(
            ping_target_host,
            app_tcp_ok=step_ok(app_tcp_step),
        )
        if isinstance(traceroute_step.value, dict):
            traceroute_step.value["section"] = "reachability"
        steps.append(traceroute_step)

    steps.append(
        build_quality_step(
            gateway_step=gateway_step,
            external_ping_step=external_ping_step,
            dns_step=dns_step,
            app_tcp_step=app_tcp_step,
        )
    )

    status, likely_cause, recommendation = explain_diagnostic_result(
        gateway_step=gateway_step,
        external_ping_step=external_ping_step,
        dns_step=dns_step,
        app_tcp_step=app_tcp_step,
    )

    # Context warnings should gently lift the overall status if basic internet
    # works but local risk context deserves attention.
    context_warnings = [
        step for step in steps
        if (step.value or {}).get("section") == "context" and step.status == "warning"
    ]

    if status == "ok" and context_warnings:
        status = "warning"
        likely_cause = (
            likely_cause + " Local context also has one or more review items."
        ).strip()
        recommendation = (
            recommendation + " Review the Local Network Context section for firewall, route, or profile notes."
        ).strip()

    summary = build_diagnostic_summary(steps, status, likely_cause)

    return DiagnosticResult(
        title="Network Diagnostic",
        status=status,
        summary=summary,
        likely_cause=likely_cause,
        recommendation=recommendation,
        steps=steps,
        timestamp=utc_now_iso(),
    )

def build_diagnostic_summary(
    steps: List[DiagnosticStep],
    status: str,
    likely_cause: str,
) -> str:
    """
    Build a short readable summary.
    """

    ok_count = len([step for step in steps if step.status == "ok"])
    warning_count = len([step for step in steps if step.status == "warning"])
    failed_count = len([step for step in steps if step.status == "failed"])
    skipped_count = len([step for step in steps if step.status == "skipped"])

    return (
        f"Diagnostic status: {status}. "
        f"Steps passed: {ok_count}. "
        f"Steps warning: {warning_count}. "
        f"Steps failed: {failed_count}. "
        f"Steps skipped: {skipped_count}. "
        f"{likely_cause}"
    )


# ============================================================
# Text Formatting
# ============================================================

def _format_list(values: List[Any], empty: str = "None") -> str:
    clean = [str(item) for item in values if str(item).strip()]
    return ", ".join(clean) if clean else empty


def _format_ms(value: Any) -> str:
    try:
        return f"{float(value):.1f} ms"
    except Exception:
        return "unknown"


def _format_percent(value: Any) -> str:
    try:
        return f"{float(value):.1f}%"
    except Exception:
        return "unknown"


def _split_link_local_ips(values: List[Any]) -> tuple[List[str], List[str]]:
    normal: List[str] = []
    link_local: List[str] = []

    for item in values or []:
        text = str(item).strip()
        if not text:
            continue
        if text.startswith("169.254.") or text.lower().startswith("fe80:"):
            link_local.append(text)
        else:
            normal.append(text)

    return normal, link_local


def _step_section(step: DiagnosticStep) -> str:
    try:
        return str((step.value or {}).get("section", "reachability"))
    except Exception:
        return "reachability"


def _format_route_row(route: Dict[str, Any]) -> str:
    destination = str(route.get("destination") or "").strip() or "unknown"
    netmask = str(route.get("netmask") or "").strip()
    gateway = str(route.get("gateway") or "").strip() or "on-link"
    interface = str(route.get("interface") or "").strip() or "unknown interface"
    metric = str(route.get("metric") or "").strip()

    destination_text = destination
    if netmask and netmask not in {"0.0.0.0", "::"} and "/" not in destination_text:
        destination_text = f"{destination} / {netmask}"

    parts = [f"Destination: {destination_text}", f"Gateway: {gateway}", f"Interface: {interface}"]
    if metric:
        parts.append(f"Metric: {metric}")
    return " | ".join(parts)


def _append_context_step(lines: List[str], step: DiagnosticStep) -> None:
    value = step.value or {}
    lines.append(f"[{step.status.upper()}] {step.name}")
    lines.append(f"   Meaning: {step.details}")

    if step.name == "Local network context":
        normal_ips, link_local_ips = _split_link_local_ips(value.get('local_ips', []))

        lines.append(f"   Hostname: {value.get('hostname') or 'Unknown'}")
        lines.append(f"   Platform: {value.get('platform') or 'Unknown'}")
        lines.append(f"   Local IPs: {_format_list(normal_ips, 'Not reported')}")
        if link_local_ips:
            lines.append(
                f"   Link-local IPs: {_format_list(link_local_ips)} "
                "(often unused adapters, virtual adapters, or fallback addresses)"
            )
        lines.append(f"   Gateways: {_format_list(value.get('gateways', []), 'Not reported')}")
        lines.append(f"   DNS servers: {_format_list(value.get('dns_servers', []), 'Not reported by snapshot')}")
        lines.append(f"   Active adapters: {_format_list(value.get('active_adapters', []), 'Not detected')}")

    elif step.name == "Route sanity":
        lines.append(f"   Gateways: {_format_list(value.get('gateways', []))}")
        lines.append(f"   Default route count: {value.get('default_route_count', 'unknown')}")
        lines.append(f"   Total local routes: {value.get('route_count', 'unknown')}")
        lines.append("   Metric note: Route metric is priority/cost. Lower numbers are usually preferred.")

        default_routes = value.get("default_routes", []) or []
        if default_routes:
            lines.append("")
            lines.append("   Default internet route:")
            for route in default_routes[:6]:
                lines.append(f"      - {_format_route_row(route)}")
            lines.append("      Meaning: This is the route used for general internet traffic when no more specific local route matches.")

        sample_routes = value.get("routes_sample", []) or []
        if sample_routes:
            highlight_routes: List[Dict[str, Any]] = []
            for route in sample_routes:
                destination = str(route.get("destination") or "")
                interface = str(route.get("interface") or "")
                gateway = str(route.get("gateway") or "")
                if destination.startswith("127.") or interface.startswith("127."):
                    continue
                if destination.startswith("224.") or destination.startswith("255."):
                    continue
                # The default route is already shown above, so do not repeat it here.
                if destination in {"0.0.0.0", "::", "::/0"}:
                    continue
                if not gateway and not destination:
                    continue
                highlight_routes.append(route)

            if highlight_routes:
                lines.append("")
                lines.append("   Local route table highlights:")
                lines.append("      Meaning: These are selected local routing rules on this computer, not the same as the traceroute path through the internet.")
                for route in highlight_routes[:4]:
                    lines.append(f"      - {_format_route_row(route)}")
                omitted = max(0, int(value.get('route_count') or 0) - len(highlight_routes[:4]) - len(default_routes[:6]))
                if omitted:
                    lines.append("      - Additional local, loopback, multicast, or low-priority routes omitted from this summary.")
            else:
                lines.append("")
                lines.append("   Local route table highlights:")
                lines.append("      No additional user-relevant local routes were highlighted. Loopback and multicast routes were omitted from this summary.")

    elif step.name == "Firewall context":
        profiles = value.get("profiles", []) or []
        if profiles:
            for profile in profiles:
                lines.append(
                    "   Profile: "
                    f"{profile.get('name') or 'Unknown'} | "
                    f"{profile.get('enabled') or 'unknown'} | "
                    f"Inbound: {profile.get('inbound') or 'unknown'} | "
                    f"Outbound: {profile.get('outbound') or 'unknown'}"
                )
        else:
            lines.append("   Profiles: Not available")

    elif step.name == "Proxy context":
        lines.append(f"   Proxy enabled: {value.get('enabled')}")
        if value.get("server"):
            lines.append(f"   Proxy server: {value.get('server')}")
        bypass = value.get("bypass_list", []) or []
        if bypass:
            lines.append(f"   Bypass list: {_format_list(bypass)}")

    lines.append("")


def _append_reachability_step(lines: List[str], index: int, step: DiagnosticStep) -> None:
    value = step.value or {}
    lines.append(f"{index}. [{step.status.upper()}] {step.name}")
    lines.append(f"   Result: {step.details}")

    parsed = value.get("parsed") if isinstance(value, dict) else None
    if isinstance(parsed, dict):
        loss = parsed.get("packet_loss_percent")
        avg = parsed.get("avg_ms")
        sent = parsed.get("packets_sent")
        received = parsed.get("packets_received")
        if sent is not None or received is not None:
            lines.append(f"   Packets: sent={sent}, received={received}, loss={loss}%")
        if avg is not None:
            lines.append(f"   Latency: avg={float(avg):.1f} ms")

    if "addresses" in value:
        lines.append(f"   Resolved addresses: {_format_list(value.get('addresses', []))}")
    if "elapsed_ms" in value and value.get("elapsed_ms") is not None:
        try:
            lines.append(f"   Elapsed: {float(value.get('elapsed_ms')):.1f} ms")
        except Exception:
            pass
    if "status_code" in value:
        lines.append(f"   HTTP status: {value.get('status_code')}")
    if "redirect_location" in value and value.get("redirect_location"):
        lines.append(f"   Redirect location: {value.get('redirect_location')}")
    if "hop_count" in value:
        lines.append(f"   Hops observed: {value.get('hop_count')}")
        hops = value.get("hops", []) or []
        if hops:
            lines.extend(format_traceroute_summary([str(hop) for hop in hops]))
            lines.append("   Route path:")
            for hop in hops[:30]:
                hop_text = str(hop)
                public_ip = is_public_hop_lookup_candidate(hop_text)
                if public_ip:
                    lines.append(f"      {hop_text}")
                    lines.append(f"         Robtex IP URL: {robtex_ip_lookup_url(public_ip)}")
                else:
                    hop_ip = extract_last_ip_from_hop(hop_text)
                    hop_kind = describe_hop_ip(hop_ip)
                    lines.append(f"      {hop_text}  ({hop_kind}, no public lookup)")
            if len(hops) > 30:
                lines.append(f"      ... {len(hops) - 30} additional hop(s) omitted.")
        else:
            raw = str(value.get("raw") or "").strip()
            if raw:
                lines.append("   Route path: no parseable hop lines found; raw traceroute output was captured.")

    lines.append("")


def _append_quality_step(lines: List[str], step: DiagnosticStep) -> None:
    value = step.value or {}
    labels = value.get("labels", {}) or {}

    lines.append(f"[{step.status.upper()}] {step.name}")
    lines.append(f"   Meaning: {step.details}")
    lines.append(
        f"   Gateway latency: {labels.get('gateway_latency', 'unknown')} "
        f"({_format_ms(value.get('gateway_avg_ms'))})"
    )
    lines.append(
        f"   External ping latency: {labels.get('external_latency', 'unknown')} "
        f"({_format_ms(value.get('external_avg_ms'))})"
    )
    lines.append(
        f"   Packet loss: {labels.get('packet_loss', 'unknown')} "
        f"({_format_percent(value.get('external_packet_loss_percent'))})"
    )
    lines.append(
        f"   DNS latency: {labels.get('dns_latency', 'unknown')} "
        f"({_format_ms(value.get('dns_elapsed_ms'))})"
    )
    lines.append(
        f"   TCP connect: {labels.get('tcp_connect', 'unknown')} "
        f"({_format_ms(value.get('tcp_elapsed_ms'))})"
    )
    lines.append("")


def diagnostic_to_text(result: DiagnosticResult) -> str:
    """
    Convert a DiagnosticResult into readable plain text.
    """

    lines: List[str] = []

    context_steps = [step for step in result.steps if _step_section(step) == "context"]
    reachability_steps = [step for step in result.steps if _step_section(step) == "reachability"]
    quality_steps = [step for step in result.steps if _step_section(step) == "quality"]

    ok_count = len([step for step in result.steps if step.status == "ok"])
    warning_count = len([step for step in result.steps if step.status == "warning"])
    failed_count = len([step for step in result.steps if step.status == "failed"])
    skipped_count = len([step for step in result.steps if step.status == "skipped"])

    lines.append(result.title)
    lines.append("=" * 60)
    lines.append(f"Timestamp: {result.timestamp}")
    lines.append(f"Status: {result.status}")
    lines.append(
        f"Step summary: ok={ok_count}, warning={warning_count}, failed={failed_count}, skipped={skipped_count}"
    )
    lines.append(f"Likely cause: {result.likely_cause}")
    lines.append(f"Recommendation: {result.recommendation}")
    lines.append("")

    if context_steps:
        lines.append("Local Network Context")
        lines.append("-" * 60)
        for step in context_steps:
            _append_context_step(lines, step)

    if reachability_steps:
        lines.append("Reachability Checks")
        lines.append("-" * 60)
        for index, step in enumerate(reachability_steps, start=1):
            _append_reachability_step(lines, index, step)

    if quality_steps:
        lines.append("Quality Assessment")
        lines.append("-" * 60)
        for step in quality_steps:
            _append_quality_step(lines, step)

    lines.append("Notes")
    lines.append("-" * 60)
    lines.append("These are ordinary troubleshooting checks. Traceroute is included for route visibility, but some networks block or hide traceroute hops while web traffic still works.")
    lines.append("Robtex lookup URLs are generated locally for public traceroute hops only. Private/internal hops are marked without public lookup links. ClearNet does not open URLs or contact Robtex.")
    lines.append("Captive portal detection is best-effort and may warn on networks that redirect or filter ordinary HTTP traffic.")

    return "\n".join(lines)


# ============================================================
# Extra Utility: Quick Internet Check
# ============================================================

def quick_connectivity_check() -> bool:
    """
    Return True if basic application connectivity appears to work.

    This uses DNS test domain TCP 443, not external IP ping.
    """

    settings = load_settings()
    dns_domain = str(settings.get("default_dns_test_domain", "example.com") or "example.com")

    step = tcp_connect(dns_domain, port=443, timeout_seconds=3)
    return step.status == "ok"


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    try:
        from snapshot_engine import create_snapshot
    except ImportError:
        create_snapshot = None

    print("Running ClearNet diagnostics...")
    print(f"Platform: {platform.system()}")
    print()

    snap = create_snapshot() if create_snapshot else None

    result = run_basic_diagnostics(snapshot=snap, include_traceroute=True)

    print(diagnostic_to_text(result))