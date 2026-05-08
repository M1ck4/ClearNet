"""
ClearNet - snapshot_engine.py

This file captures the current local network state and saves it as a
NetworkSnapshot.

For the first version, this module is designed mainly for Windows because
that is the user's current development environment. The structure still
allows Linux and macOS support to be added later.

Snapshot responsibility:

- hostname
- username
- platform
- local IP addresses
- adapters
- DNS servers
- gateways
- routes
- proxy status
- firewall status
- listening ports
- optional public IP check
- save/load snapshots as JSON

This module should not explain changes. That belongs in compare_engine.py.
This module should not make reports. That belongs in report_engine.py.
This module simply answers:

"What does the network look like right now?"
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore

try:
    import requests
except ImportError:
    requests = None  # type: ignore

from config import (
    APP_NAME,
    IS_LINUX,
    IS_MACOS,
    IS_WINDOWS,
    SNAPSHOT_DIR,
    get_common_port_label,
    get_platform_label,
    get_risky_port_reason,
    load_settings,
    ensure_app_dirs,
)

from models import (
    AdapterInfo,
    FirewallInfo,
    FirewallProfile,
    ListeningPort,
    NetworkSnapshot,
    ProxyInfo,
    RouteInfo,
    snapshot_from_dict,
)


# ============================================================
# Small Utility Helpers
# ============================================================

def now_for_filename() -> str:
    """
    Return a filesystem-safe timestamp.
    """

    return datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def create_snapshot_id() -> str:
    """
    Create a short readable snapshot ID.
    """

    return f"snapshot-{now_for_filename()}-{uuid.uuid4().hex[:8]}"


def run_command(command: List[str], timeout: int = 10) -> Tuple[bool, str]:
    """
    Run a local system command safely and return:

    (success, output)

    This function does not raise exceptions for normal command failures.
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


def unique_keep_order(values: List[str]) -> List[str]:
    """
    Remove duplicates while preserving order.
    """

    seen = set()
    result = []

    for value in values:
        clean = str(value).strip()

        if not clean:
            continue

        if clean not in seen:
            seen.add(clean)
            result.append(clean)

    return result


def normalize_ip_address(value: str) -> str:
    """
    Return a canonical IP address string, or an empty string if invalid.

    Uses ipaddress instead of socket.inet_aton because inet_aton is too loose
    for UI/report data. Also repairs the known clipped Google DNS IPv6 edge
    case from older snapshots/parsers:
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
        return ""


def normalize_ip_list(values: List[str]) -> List[str]:
    """
    Normalize IP strings and remove duplicates while preserving order.
    """

    normalized_values: List[str] = []

    for value in values or []:
        normalized = normalize_ip_address(value)
        if normalized:
            normalized_values.append(normalized)

    return unique_keep_order(normalized_values)


def is_ipv4(value: str) -> bool:
    """
    Strict IPv4 validation.
    """

    try:
        return ipaddress.ip_address(str(value or "").strip()).version == 4
    except ValueError:
        return False


def is_ipv6(value: str) -> bool:
    """
    Strict IPv6 validation.

    Strips an optional zone suffix ("%eth0" / "%12") before validating, since
    Windows ipconfig sometimes emits link-local addresses like "fe80::1%12".
    """

    candidate = str(value or "").split("%", 1)[0].strip()

    try:
        return ipaddress.ip_address(candidate).version == 6
    except ValueError:
        return False


# Compiled patterns for finding IP addresses inside larger strings.
_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_IPV6_RE = re.compile(r"(?<![A-Za-z0-9\.])([0-9A-Fa-f:]*:[0-9A-Fa-f:]+(?:%[A-Za-z0-9_\-]+)?)")


def find_ips_in_text(text: str) -> List[str]:
    """
    Return every valid IP address inside the given line of text.

    Results are normalized through ipaddress so malformed display strings and
    loose socket parsing do not leak into snapshots or the dashboard.
    """

    found: List[str] = []

    for match in _IPV4_RE.findall(text or ""):
        normalized = normalize_ip_address(match)
        if normalized and is_ipv4(normalized):
            found.append(normalized)

    for match in _IPV6_RE.findall(text or ""):
        candidate = match.strip()
        if candidate in ("", ":", "::"):
            continue

        normalized = normalize_ip_address(candidate)
        if normalized and is_ipv6(normalized):
            found.append(normalized)

    return unique_keep_order(found)


def clean_windows_value(value: str) -> str:
    """
    Clean common Windows command output values.
    """

    value = value.strip()
    value = value.replace("\r", "")
    value = re.sub(r"\s+", " ", value)
    return value.strip()


# ============================================================
# Host and IP Collection
# ============================================================

def get_hostname() -> str:
    """
    Return the local hostname.
    """

    try:
        return socket.gethostname()
    except Exception:
        return ""


def get_username() -> str:
    """
    Return the current username.
    """

    try:
        return os.getlogin()
    except Exception:
        return os.environ.get("USERNAME") or os.environ.get("USER") or ""


def get_local_ips_from_socket() -> List[str]:
    """
    Get likely local IPv4 addresses using socket lookups.

    This is a fallback. Adapter parsing usually gives richer data.
    """

    ips: List[str] = []

    try:
        hostname = socket.gethostname()
        results = socket.getaddrinfo(hostname, None)

        for item in results:
            address = item[4][0]

            if is_ipv4(address) and not address.startswith("127."):
                ips.append(address)

    except Exception:
        pass

    return unique_keep_order(ips)


def get_local_ips_from_psutil() -> List[str]:
    """
    Get local IPv4 addresses from psutil.
    """

    ips: List[str] = []

    if psutil is None:
        return ips

    try:
        for _name, addresses in psutil.net_if_addrs().items():
            for addr in addresses:
                if getattr(addr, "family", None) == socket.AF_INET:
                    ip = getattr(addr, "address", "")

                    if ip and not ip.startswith("127."):
                        ips.append(ip)

    except Exception:
        pass

    return unique_keep_order(ips)


def get_local_ips() -> List[str]:
    """
    Get local IPv4 addresses from all available safe methods.
    """

    ips = []
    ips.extend(get_local_ips_from_psutil())
    ips.extend(get_local_ips_from_socket())
    return unique_keep_order(ips)


# ============================================================
# Adapter Collection
# ============================================================

def get_adapters_from_psutil() -> List[AdapterInfo]:
    """
    Build adapter information using psutil.

    psutil works across Windows, Linux, and macOS, but does not provide
    everything we need, such as DNS or DHCP state.
    """

    adapters: List[AdapterInfo] = []

    if psutil is None:
        return adapters

    try:
        stats = psutil.net_if_stats()
        addresses = psutil.net_if_addrs()

        for name, addr_list in addresses.items():
            adapter = AdapterInfo(name=name)

            stat = stats.get(name)
            if stat:
                adapter.status = "up" if stat.isup else "down"

            for addr in addr_list:
                family = getattr(addr, "family", None)
                address = getattr(addr, "address", "")

                if not address:
                    continue

                if family == socket.AF_INET:
                    if not address.startswith("127."):
                        adapter.ipv4_addresses.append(address)

                elif family == socket.AF_INET6:
                    if not address.startswith("::1"):
                        adapter.ipv6_addresses.append(address)

                else:
                    # MAC address handling differs slightly across platforms.
                    # psutil exposes AF_LINK on Unix-like systems and may expose
                    # a numeric family on Windows.
                    if "-" in address or ":" in address:
                        if len(address) >= 11 and not adapter.mac_address:
                            adapter.mac_address = address

            adapter.ipv4_addresses = unique_keep_order(adapter.ipv4_addresses)
            adapter.ipv6_addresses = unique_keep_order(adapter.ipv6_addresses)

            adapters.append(adapter)

    except Exception:
        pass

    return adapters


def parse_windows_ipconfig(ipconfig_text: str) -> Dict[str, Dict[str, Any]]:
    """
    Parse Windows ipconfig /all output into adapter blocks.

    This parser is intentionally forgiving. Windows ipconfig output can vary
    by language, adapter type, and OS version.
    """

    adapter_blocks: Dict[str, Dict[str, Any]] = {}
    current_name: Optional[str] = None

    for raw_line in ipconfig_text.splitlines():
        line = raw_line.rstrip()

        if not line.strip():
            continue

        # Adapter headers commonly look like:
        # Wireless LAN adapter Wi-Fi:
        # Ethernet adapter Ethernet:
        # Unknown adapter Local Area Connection:
        header_match = re.match(r"^[A-Za-z0-9\s\-\._]+ adapter (.+):$", line.strip(), re.IGNORECASE)

        if header_match:
            current_name = clean_windows_value(header_match.group(1))
            adapter_blocks[current_name] = {
                "name": current_name,
                "description": "",
                "mac_address": "",
                "ipv4_addresses": [],
                "ipv6_addresses": [],
                "dns_servers": [],
                "gateways": [],
                "dhcp_enabled": None,
                "dhcp_server": "",
            }
            continue

        if current_name is None:
            continue

        block = adapter_blocks[current_name]

        # Most useful lines are "Key . . . . . : Value"
        if ":" not in line:
            continue

        key, value = line.split(":", 1)
        key = clean_windows_value(key.replace(".", ""))
        value = clean_windows_value(value)

        key_lower = key.lower()

        if "description" in key_lower:
            block["description"] = value

        elif "physical address" in key_lower:
            block["mac_address"] = value

        elif "dhcp enabled" in key_lower:
            if value.lower().startswith("yes"):
                block["dhcp_enabled"] = True
            elif value.lower().startswith("no"):
                block["dhcp_enabled"] = False

        elif "dhcp server" in key_lower:
            block["dhcp_server"] = value

        elif "ipv4 address" in key_lower:
            # Example value: 192.168.1.12(Preferred)
            ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", value)
            if ip_match:
                block["ipv4_addresses"].append(ip_match.group(1))

        elif "temporary ipv6 address" in key_lower or "ipv6 address" in key_lower:
            # Strip preferred text if present.
            ipv6 = value.split("(")[0].strip()
            if ipv6:
                block["ipv6_addresses"].append(ipv6)

        elif "default gateway" in key_lower:
            for ip in find_ips_in_text(value):
                block["gateways"].append(ip)

        elif "dns servers" in key_lower:
            for ip in find_ips_in_text(value):
                block["dns_servers"].append(ip)

        else:
            # DNS servers often continue on the following indented lines
            # without the "DNS Servers" key. The second pass below handles
            # those continuation lines.
            pass

    # Second pass: better DNS continuation support.
    # This is intentionally separate to keep the main parser simple.
    current_name = None
    last_key = ""

    # A real ipconfig key/value line uses the dotted separator pattern:
    #   "DNS Servers . . . . . . . . . . . : 1.1.1.1"
    # Continuation lines for multi-value fields (DNS, Default Gateway) are
    # indented and contain no such pattern. We must NOT split a continuation
    # line on its first colon — IPv6 addresses are full of colons, and
    # splitting on them would destroy the address.
    is_real_kv_re = re.compile(r"^\s*\S.*\.\s*\.\s*.*:\s*")

    for raw_line in ipconfig_text.splitlines():
        line = raw_line.rstrip()

        header_match = re.match(r"^[A-Za-z0-9\s\-\._]+ adapter (.+):$", line.strip(), re.IGNORECASE)

        if header_match:
            current_name = clean_windows_value(header_match.group(1))
            last_key = ""
            continue

        if current_name is None or current_name not in adapter_blocks:
            continue

        is_real_kv = bool(is_real_kv_re.match(line)) and ":" in line

        if is_real_kv:
            key, value = line.split(":", 1)
            key = clean_windows_value(key.replace(".", ""))
            value = clean_windows_value(value)
            last_key = key.lower()

            if "dns servers" in last_key:
                for ip in find_ips_in_text(value):
                    adapter_blocks[current_name]["dns_servers"].append(ip)

            elif "default gateway" in last_key:
                for ip in find_ips_in_text(value):
                    adapter_blocks[current_name]["gateways"].append(ip)

        else:
            stripped = line.strip()

            if not stripped:
                continue

            ips = find_ips_in_text(stripped)

            if ips and "dns servers" in last_key:
                for ip in ips:
                    adapter_blocks[current_name]["dns_servers"].append(ip)

            elif ips and "default gateway" in last_key:
                for ip in ips:
                    adapter_blocks[current_name]["gateways"].append(ip)

    for block in adapter_blocks.values():
        block["ipv4_addresses"] = unique_keep_order(block.get("ipv4_addresses", []))
        block["ipv6_addresses"] = unique_keep_order(block.get("ipv6_addresses", []))
        block["dns_servers"] = unique_keep_order(block.get("dns_servers", []))
        block["gateways"] = unique_keep_order(block.get("gateways", []))

    return adapter_blocks


def merge_adapter_data(
    psutil_adapters: List[AdapterInfo],
    windows_blocks: Dict[str, Dict[str, Any]],
) -> List[AdapterInfo]:
    """
    Merge psutil adapter data with Windows ipconfig data.
    """

    merged: Dict[str, AdapterInfo] = {}

    for adapter in psutil_adapters:
        merged[adapter.name] = adapter

    for name, block in windows_blocks.items():
        if name not in merged:
            merged[name] = AdapterInfo(name=name)

        adapter = merged[name]

        adapter.description = block.get("description", adapter.description)
        adapter.mac_address = block.get("mac_address", adapter.mac_address)
        adapter.dhcp_enabled = block.get("dhcp_enabled", adapter.dhcp_enabled)
        adapter.dhcp_server = block.get("dhcp_server", adapter.dhcp_server)

        adapter.ipv4_addresses = unique_keep_order(
            adapter.ipv4_addresses + list(block.get("ipv4_addresses", []))
        )

        adapter.ipv6_addresses = unique_keep_order(
            adapter.ipv6_addresses + list(block.get("ipv6_addresses", []))
        )

        adapter.dns_servers = unique_keep_order(
            adapter.dns_servers + list(block.get("dns_servers", []))
        )

        adapter.gateways = unique_keep_order(
            adapter.gateways + list(block.get("gateways", []))
        )

    return list(merged.values())


def get_adapters() -> List[AdapterInfo]:
    """
    Get adapter information using the best available method.
    """

    psutil_adapters = get_adapters_from_psutil()

    if IS_WINDOWS:
        success, output = run_command(["ipconfig", "/all"], timeout=10)

        if success and output:
            windows_blocks = parse_windows_ipconfig(output)
            return merge_adapter_data(psutil_adapters, windows_blocks)

    return psutil_adapters


def get_dns_servers_from_adapters(adapters: List[AdapterInfo]) -> List[str]:
    """
    Collect all DNS servers from adapter information.
    """

    dns_servers: List[str] = []

    for adapter in adapters:
        dns_servers.extend(adapter.dns_servers)

    return normalize_ip_list(dns_servers)


# ----- DNS fallbacks (Windows) ---------------------------------------

def _parse_powershell_dns_output(text: str) -> List[str]:
    """
    Parse the output of:
        Get-DnsClientServerAddress | Select-Object -ExpandProperty ServerAddresses

    Each non-empty line is treated as one address. The result is filtered
    against is_ipv4/is_ipv6 to drop blanks and section dividers.
    """

    found: List[str] = []

    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        # Skip table headers if the user invoked it without -ExpandProperty.
        if line.lower().startswith("serveraddresses") or set(line) <= {"-", " "}:
            continue
        for ip in find_ips_in_text(line):
            found.append(ip)

    return unique_keep_order(found)


def get_dns_servers_via_powershell() -> List[str]:
    """
    Ask Windows for its configured DNS servers via PowerShell.

    This is more reliable than ipconfig parsing because it returns a clean
    list per adapter without localised key strings to match. We deliberately
    request only the ServerAddresses field so the output is just IPs.

    Returns an empty list on non-Windows hosts or if PowerShell isn't
    available / fails.
    """

    if not IS_WINDOWS:
        return []

    # -NoProfile makes startup faster and avoids the user's PS profile
    # accidentally polluting stdout. -Command runs the script and exits.
    script = (
        "Get-DnsClientServerAddress -ErrorAction SilentlyContinue | "
        "Where-Object { $_.ServerAddresses } | "
        "Select-Object -ExpandProperty ServerAddresses"
    )

    success, output = run_command(
        ["powershell", "-NoProfile", "-Command", script],
        timeout=10,
    )

    if not success or not output:
        return []

    return _parse_powershell_dns_output(output)


def get_dns_servers_via_nslookup() -> List[str]:
    """
    Last-resort DNS detection: parse the "Default Server" line from a no-op
    nslookup invocation. Works on any Windows install that has nslookup.

    nslookup writes its banner to stderr-or-stdout depending on version,
    which is fine because run_command already merges them.
    """

    if not IS_WINDOWS:
        return []

    success, output = run_command(["nslookup", "-type=A", "."], timeout=8)

    if not output:
        return []

    found: List[str] = []

    for raw in output.splitlines():
        line = raw.strip()
        # Match both "Default Server:" and "Address:" lines from the banner.
        if not line:
            continue
        lower = line.lower()
        if lower.startswith("default server:") or lower.startswith("address:") or lower.startswith("addresses:"):
            for ip in find_ips_in_text(line):
                # Filter out the punctuation at the end of "Address:  127.0.0.1#53"
                found.append(ip)

    return unique_keep_order(found)


def get_dns_servers_with_fallbacks(adapters: List[AdapterInfo]) -> List[str]:
    """
    Top-level DNS resolver. Tries adapters first (which already include the
    ipconfig second-pass), then PowerShell, then nslookup.

    On non-Windows, only the adapter-derived list is used.
    """

    primary = get_dns_servers_from_adapters(adapters)

    if primary:
        return primary

    # Fallbacks only run when the primary path returned nothing, so the
    # common case takes zero extra subprocesses.
    if IS_WINDOWS:
        ps_dns = get_dns_servers_via_powershell()
        if ps_dns:
            return ps_dns

        nslookup_dns = get_dns_servers_via_nslookup()
        if nslookup_dns:
            return nslookup_dns

    return []


def get_gateways_from_adapters(adapters: List[AdapterInfo]) -> List[str]:
    """
    Collect all gateways from adapter information.
    """

    gateways: List[str] = []

    for adapter in adapters:
        gateways.extend(adapter.gateways)

    return unique_keep_order(gateways)


# ============================================================
# Route Collection
# ============================================================

def parse_windows_routes(route_text: str) -> List[RouteInfo]:
    """
    Parse Windows route print output.

    This is a simple parser for the IPv4 route table.
    """

    routes: List[RouteInfo] = []
    in_ipv4_table = False
    in_active_routes = False

    for raw_line in route_text.splitlines():
        line = raw_line.strip()

        if not line:
            continue

        if "IPv4 Route Table" in line:
            in_ipv4_table = True
            continue

        if in_ipv4_table and "IPv6 Route Table" in line:
            break

        if in_ipv4_table and line.startswith("Active Routes"):
            in_active_routes = True
            continue

        if not in_ipv4_table or not in_active_routes:
            continue

        if line.startswith("Network Destination"):
            continue

        if line.startswith("="):
            continue

        if line.startswith("Persistent Routes"):
            break

        parts = re.split(r"\s+", line)

        if len(parts) >= 5:
            destination, netmask, gateway, interface, metric = parts[:5]

            if is_ipv4(destination) or destination == "0.0.0.0":
                routes.append(
                    RouteInfo(
                        destination=destination,
                        netmask=netmask,
                        gateway=gateway,
                        interface=interface,
                        metric=metric,
                    )
                )

    return routes


def parse_linux_routes(route_text: str) -> List[RouteInfo]:
    """
    Parse basic Linux ip route output.
    """

    routes: List[RouteInfo] = []

    for raw_line in route_text.splitlines():
        line = raw_line.strip()

        if not line:
            continue

        parts = line.split()
        destination = parts[0]

        gateway = ""
        interface = ""
        metric = ""

        if destination == "default":
            destination = "0.0.0.0/0"

        if "via" in parts:
            idx = parts.index("via")
            if idx + 1 < len(parts):
                gateway = parts[idx + 1]

        if "dev" in parts:
            idx = parts.index("dev")
            if idx + 1 < len(parts):
                interface = parts[idx + 1]

        if "metric" in parts:
            idx = parts.index("metric")
            if idx + 1 < len(parts):
                metric = parts[idx + 1]

        routes.append(
            RouteInfo(
                destination=destination,
                netmask="",
                gateway=gateway,
                interface=interface,
                metric=metric,
            )
        )

    return routes


def get_routes() -> List[RouteInfo]:
    """
    Get local routing table.
    """

    if IS_WINDOWS:
        success, output = run_command(["route", "print"], timeout=10)

        if success:
            return parse_windows_routes(output)

    elif IS_LINUX:
        success, output = run_command(["ip", "route"], timeout=10)

        if success:
            return parse_linux_routes(output)

    elif IS_MACOS:
        success, output = run_command(["netstat", "-rn"], timeout=10)

        if success:
            # Simple macOS support can be improved later.
            return [
                RouteInfo(destination=line.strip())
                for line in output.splitlines()
                if line.strip()
            ]

    return []


def get_default_gateways_from_routes(routes: List[RouteInfo]) -> List[str]:
    """
    Extract default gateways from route entries.
    """

    gateways: List[str] = []

    for route in routes:
        destination = route.destination.strip()

        if destination in {"0.0.0.0", "0.0.0.0/0", "default"}:
            if route.gateway and route.gateway.lower() != "on-link":
                gateways.append(route.gateway)

    return unique_keep_order(gateways)


# ============================================================
# Proxy Collection
# ============================================================

def parse_windows_proxy(proxy_text: str) -> ProxyInfo:
    """
    Parse Windows netsh winhttp show proxy output.
    """

    proxy = ProxyInfo(enabled=False)

    lower = proxy_text.lower()

    if "direct access" in lower or "no proxy server" in lower:
        proxy.enabled = False
        return proxy

    if "proxy server" in lower:
        proxy.enabled = True

    for raw_line in proxy_text.splitlines():
        line = raw_line.strip()

        if not line:
            continue

        if "Proxy Server" in line:
            parts = line.split(":", 1)
            if len(parts) == 2:
                proxy.server = parts[1].strip()

        elif "Bypass List" in line:
            parts = line.split(":", 1)
            if len(parts) == 2:
                bypass = parts[1].strip()
                proxy.bypass_list = [item.strip() for item in bypass.split(";") if item.strip()]

    return proxy


def get_proxy_info() -> ProxyInfo:
    """
    Get local proxy information.

    Windows support is implemented first.
    """

    if IS_WINDOWS:
        success, output = run_command(["netsh", "winhttp", "show", "proxy"], timeout=10)

        if success and output:
            return parse_windows_proxy(output)

    # Environment variable fallback.
    proxy = ProxyInfo(enabled=False)

    proxy_vars = [
        os.environ.get("HTTP_PROXY"),
        os.environ.get("HTTPS_PROXY"),
        os.environ.get("http_proxy"),
        os.environ.get("https_proxy"),
    ]

    found = [item for item in proxy_vars if item]

    if found:
        proxy.enabled = True
        proxy.server = found[0] or ""

    return proxy


# ============================================================
# Firewall Collection
# ============================================================

def parse_windows_firewall(firewall_text: str) -> FirewallInfo:
    """
    Parse basic Windows firewall profile information.

    The command output can vary. We store raw_summary as well so nothing
    important is lost if parsing is imperfect.
    """

    info = FirewallInfo(raw_summary=firewall_text)
    current_profile: Optional[FirewallProfile] = None

    for raw_line in firewall_text.splitlines():
        line = raw_line.strip()

        if not line:
            continue

        profile_match = re.match(r"(.+ Profile) Settings:", line, re.IGNORECASE)

        if profile_match:
            if current_profile:
                info.profiles.append(current_profile)

            current_profile = FirewallProfile(name=profile_match.group(1).strip())
            continue

        if current_profile is None:
            continue

        if line.lower().startswith("state"):
            parts = re.split(r"\s{2,}", line)
            value = parts[-1].strip().lower() if parts else ""

            if value == "on":
                current_profile.enabled = True
            elif value == "off":
                current_profile.enabled = False

        elif line.lower().startswith("firewall policy"):
            # Example:
            # Firewall Policy        BlockInbound,AllowOutbound
            parts = re.split(r"\s{2,}", line)

            if len(parts) >= 2:
                policy = parts[-1]

                if "," in policy:
                    inbound, outbound = policy.split(",", 1)
                    current_profile.default_inbound_action = inbound.strip()
                    current_profile.default_outbound_action = outbound.strip()
                else:
                    current_profile.default_inbound_action = policy.strip()

    if current_profile:
        info.profiles.append(current_profile)

    return info


def get_firewall_info() -> FirewallInfo:
    """
    Get firewall information.
    """

    if IS_WINDOWS:
        success, output = run_command(
            ["netsh", "advfirewall", "show", "allprofiles"],
            timeout=10,
        )

        if success and output:
            return parse_windows_firewall(output)

    return FirewallInfo(raw_summary="Firewall parsing not implemented for this platform yet.")


# ============================================================
# Listening Port Collection
# ============================================================

def get_listening_ports_from_psutil() -> List[ListeningPort]:
    """
    Get listening ports using psutil.

    This is the cleanest cross-platform method. On some systems, process names
    may require elevated privileges.

    When process_identity is available, each listening port is enriched with
    a fuller process identity (executable path, command line, parent process,
    suspicious hints, etc.). Identities are cached per-PID for the duration of
    this call so we don't repeat psutil lookups (or hash the same exe twice)
    for processes listening on multiple ports.
    """

    ports: List[ListeningPort] = []

    if psutil is None:
        return ports

    # process_identity is part of ClearNet but we import it defensively so a
    # missing/broken import never prevents a snapshot from completing.
    try:
        from process_identity import get_process_identity  # type: ignore
        identity_available = True
    except Exception:
        get_process_identity = None  # type: ignore
        identity_available = False

    # PID -> ProcessIdentity cache. Same process can show up many times when
    # bound on both IPv4 and IPv6 or many ports; we only want to identify it
    # (and hash its exe) once per snapshot.
    identity_cache: Dict[int, Any] = {}

    try:
        connections = psutil.net_connections(kind="inet")

        for conn in connections:
            status = getattr(conn, "status", "")

            if str(status).upper() != "LISTEN":
                continue

            local = getattr(conn, "laddr", None)
            pid = getattr(conn, "pid", None)

            if not local:
                continue

            local_address = getattr(local, "ip", "")
            port = int(getattr(local, "port", 0) or 0)

            if port <= 0:
                continue

            protocol = "TCP"

            process_name = ""
            executable_path = ""
            command_line = ""
            username = ""
            parent_process_id: Optional[int] = None
            parent_process_name = ""
            process_create_time = ""
            executable_sha256 = ""
            identity_strength = ""
            suspicious_hints: List[str] = []

            if pid:
                # Cheap fallback name first, in case identity lookup fails.
                try:
                    process = psutil.Process(pid)
                    process_name = process.name()
                except Exception:
                    process_name = ""

                # Full identity (with cache).
                if identity_available and get_process_identity is not None:
                    identity = identity_cache.get(pid)

                    if identity is None:
                        try:
                            identity = get_process_identity(pid, include_hash=True)
                        except Exception:
                            identity = None

                        if identity is not None:
                            identity_cache[pid] = identity

                    if identity is not None:
                        # Prefer the identity-derived name when available, since
                        # it can resolve cases where psutil.Process(pid).name()
                        # returned empty.
                        if identity.process_name:
                            process_name = identity.process_name

                        executable_path = identity.executable_path or ""
                        command_line = identity.command_line or ""
                        username = identity.username or ""
                        parent_process_id = identity.parent_process_id
                        parent_process_name = identity.parent_process_name or ""
                        process_create_time = identity.create_time or ""
                        executable_sha256 = identity.executable_sha256 or ""
                        identity_strength = identity.identity_strength or ""
                        suspicious_hints = list(identity.suspicious_hints or [])

            service_label = get_common_port_label(port)
            risk_note = get_risky_port_reason(port) or ""

            ports.append(
                ListeningPort(
                    protocol=protocol,
                    local_address=local_address,
                    port=port,
                    process_name=process_name,
                    process_id=pid,
                    service_label=service_label,
                    risk_note=risk_note,
                    executable_path=executable_path,
                    command_line=command_line,
                    username=username,
                    parent_process_id=parent_process_id,
                    parent_process_name=parent_process_name,
                    process_create_time=process_create_time,
                    executable_sha256=executable_sha256,
                    identity_strength=identity_strength,
                    suspicious_hints=suspicious_hints,
                )
            )

    except Exception:
        pass

    ports.sort(key=lambda item: (item.port, item.local_address))
    return ports


def parse_windows_netstat(netstat_text: str) -> List[ListeningPort]:
    """
    Fallback parser for Windows netstat -ano output.
    """

    ports: List[ListeningPort] = []

    for raw_line in netstat_text.splitlines():
        line = raw_line.strip()

        if not line:
            continue

        if not line.upper().startswith("TCP"):
            continue

        parts = re.split(r"\s+", line)

        if len(parts) < 5:
            continue

        protocol = parts[0]
        local_endpoint = parts[1]
        state = parts[3]
        pid_text = parts[4]

        if state.upper() != "LISTENING":
            continue

        if ":" not in local_endpoint:
            continue

        address, port_text = local_endpoint.rsplit(":", 1)

        try:
            port = int(port_text)
        except ValueError:
            continue

        try:
            pid = int(pid_text)
        except ValueError:
            pid = None

        service_label = get_common_port_label(port)
        risk_note = get_risky_port_reason(port) or ""

        ports.append(
            ListeningPort(
                protocol=protocol,
                local_address=address,
                port=port,
                process_name="",
                process_id=pid,
                service_label=service_label,
                risk_note=risk_note,
            )
        )

    ports.sort(key=lambda item: (item.port, item.local_address))
    return ports


def get_listening_ports() -> List[ListeningPort]:
    """
    Get local listening ports.
    """

    ports = get_listening_ports_from_psutil()

    if ports:
        return ports

    if IS_WINDOWS:
        success, output = run_command(["netstat", "-ano"], timeout=10)

        if success and output:
            return parse_windows_netstat(output)

    return []


# ============================================================
# Public IP Collection
# ============================================================

def get_public_ip(settings: Dict[str, Any]) -> str:
    """
    Optionally get public IP address.

    This is disabled by default because it requires an external request.
    """

    if not settings.get("check_public_ip", False):
        return ""

    if requests is None:
        return ""

    service = settings.get("public_ip_service", "https://api.ipify.org")

    try:
        response = requests.get(service, timeout=5)

        if response.ok:
            return response.text.strip()

    except Exception:
        return ""

    return ""


# ============================================================
# Snapshot Creation
# ============================================================

def create_snapshot() -> NetworkSnapshot:
    """
    Capture the current network state.
    """

    ensure_app_dirs()
    settings = load_settings()

    adapters = get_adapters()
    routes = get_routes()

    adapter_dns = get_dns_servers_with_fallbacks(adapters)
    adapter_gateways = get_gateways_from_adapters(adapters)
    route_gateways = get_default_gateways_from_routes(routes)

    local_ips = get_local_ips()

    # If psutil/socket missed some IPs, use adapter IPs too.
    for adapter in adapters:
        local_ips.extend(adapter.ipv4_addresses)

    local_ips = normalize_ip_list(local_ips)

    default_gateways = normalize_ip_list(adapter_gateways + route_gateways)
    dns_servers = normalize_ip_list(adapter_dns)

    include_ports = bool(settings.get("include_listening_ports_in_snapshot", True))

    listening_ports = get_listening_ports() if include_ports else []

    snapshot = NetworkSnapshot(
        snapshot_id=create_snapshot_id(),
        hostname=get_hostname(),
        username=get_username(),
        platform=get_platform_label(),
        local_ips=local_ips,
        default_gateways=default_gateways,
        dns_servers=dns_servers,
        public_ip=get_public_ip(settings),
        adapters=adapters,
        routes=routes,
        proxy=get_proxy_info(),
        firewall=get_firewall_info(),
        listening_ports=listening_ports,
        notes=[],
        raw={
            "app_name": APP_NAME,
            "source": "snapshot_engine",
            "psutil_available": psutil is not None,
            "requests_available": requests is not None,
            "platform_flags": {
                "is_windows": IS_WINDOWS,
                "is_linux": IS_LINUX,
                "is_macos": IS_MACOS,
            },
        },
    )

    if not psutil:
        snapshot.notes.append(
            "psutil is not installed. Some adapter and port information may be limited."
        )

    if not settings.get("check_public_ip", False):
        snapshot.notes.append(
            "Public IP check is disabled in settings."
        )

    return snapshot


# ============================================================
# Snapshot File Handling
# ============================================================

def snapshot_to_json(snapshot: NetworkSnapshot) -> str:
    """
    Convert a snapshot to pretty JSON.
    """

    return json.dumps(snapshot.to_dict(), indent=4, sort_keys=True)


def save_snapshot(snapshot: NetworkSnapshot, filename: Optional[str] = None) -> Path:
    """
    Save a NetworkSnapshot as JSON and return the saved path.
    """

    ensure_app_dirs()

    if filename is None:
        filename = f"{snapshot.snapshot_id}.json"

    path = SNAPSHOT_DIR / filename

    with path.open("w", encoding="utf-8") as file:
        file.write(snapshot_to_json(snapshot))

    trim_old_snapshots()

    return path


def load_snapshot(path: Path | str) -> Optional[NetworkSnapshot]:
    """
    Load a snapshot from a JSON file.
    """

    try:
        snapshot_path = Path(path)

        with snapshot_path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        if not isinstance(data, dict):
            return None

        return snapshot_from_dict(data)

    except Exception:
        return None


def list_snapshot_files() -> List[Path]:
    """
    Return snapshot JSON files newest first.
    """

    ensure_app_dirs()

    files = [
        path for path in SNAPSHOT_DIR.glob("*.json")
        if path.is_file()
    ]

    files.sort(key=lambda item: item.stat().st_mtime, reverse=True)
    return files


def get_latest_snapshot() -> Optional[NetworkSnapshot]:
    """
    Load the newest saved snapshot, if any exists.
    """

    files = list_snapshot_files()

    if not files:
        return None

    return load_snapshot(files[0])


def get_previous_snapshot_excluding(snapshot_id: str) -> Optional[NetworkSnapshot]:
    """
    Load the newest snapshot that does not match the given snapshot ID.
    """

    for path in list_snapshot_files():
        snapshot = load_snapshot(path)

        if snapshot and snapshot.snapshot_id != snapshot_id:
            return snapshot

    return None


def trim_old_snapshots() -> None:
    """
    Keep only the configured number of newest snapshots.
    """

    settings = load_settings()
    max_keep = int(settings.get("max_snapshots_to_keep", 100) or 100)

    if max_keep <= 0:
        return

    files = list_snapshot_files()

    for old_file in files[max_keep:]:
        try:
            old_file.unlink()
        except Exception:
            pass


# ============================================================
# Snapshot Display Helpers
# ============================================================

def snapshot_brief_text(snapshot: NetworkSnapshot) -> str:
    """
    Create a short readable snapshot summary.
    """

    lines = [
        f"Snapshot ID: {snapshot.snapshot_id}",
        f"Timestamp: {snapshot.timestamp}",
        f"Hostname: {snapshot.hostname}",
        f"Platform: {snapshot.platform}",
        f"Local IPs: {', '.join(snapshot.local_ips) if snapshot.local_ips else 'None found'}",
        f"Gateways: {', '.join(snapshot.default_gateways) if snapshot.default_gateways else 'None found'}",
        f"DNS Servers: {', '.join(snapshot.dns_servers) if snapshot.dns_servers else 'None found'}",
        f"Public IP: {snapshot.public_ip if snapshot.public_ip else 'Not checked'}",
        f"Adapters: {len(snapshot.adapters)}",
        f"Routes: {len(snapshot.routes)}",
        f"Listening Ports: {len(snapshot.listening_ports)}",
    ]

    if snapshot.notes:
        lines.append("")
        lines.append("Notes:")
        for note in snapshot.notes:
            lines.append(f"- {note}")

    return "\n".join(lines)


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    print("Creating ClearNet snapshot...")
    snap = create_snapshot()
    saved_path = save_snapshot(snap)

    print()
    print(snapshot_brief_text(snap))
    print()
    print(f"Saved snapshot to: {saved_path}")