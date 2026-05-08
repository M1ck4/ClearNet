"""
ClearNet - system_info.py

Best-effort local system/network status collection.

This module is intentionally defensive and mostly local-first. Public location,
ISP, and ASN are only requested when ClearNet's existing setting
`check_public_ip` is enabled. Without that setting, location/provider fields
are shown as not requested.
"""

from __future__ import annotations

import ipaddress
import json
import platform
import re
import socket
import subprocess
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Tuple

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore

try:
    import requests
except ImportError:
    requests = None  # type: ignore

from config import load_settings


def _run_command(command: List[str], timeout: int = 8) -> Tuple[bool, str]:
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
    except Exception as exc:
        return False, str(exc)


def _clean(value: Any, default: str = "N/A") -> str:
    text = str(value or "").strip()
    return text if text else default


def _unique(values: List[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for value in values:
        clean = str(value or "").strip()
        if not clean or clean in seen:
            continue
        seen.add(clean)
        out.append(clean)
    return out


def _normalize_ip(value: str) -> str:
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


def _find_ips(text: str) -> List[str]:
    found: List[str] = []
    for token in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|(?<![A-Za-z0-9\.])(?:[0-9A-Fa-f:]*:[0-9A-Fa-f:]+)(?:%[A-Za-z0-9_\-]+)?", text or ""):
        normalized = _normalize_ip(token)
        if normalized:
            found.append(normalized)
    return _unique(found)


@dataclass
class SystemNetworkStatus:
    collected_at: str = ""
    host: str = ""
    localhost: str = "127.0.0.1"
    connection_type: str = "Unknown"

    ssid: str = "N/A"
    bssid: str = "N/A"
    signal: str = "N/A"
    rssi: str = "N/A"
    radio_type: str = "N/A"
    wifi_protocol: str = "N/A"
    authentication: str = "N/A"
    cipher: str = "N/A"
    channel: str = "N/A"
    frequency_band: str = "N/A"
    receive_rate_mbps: str = "N/A"
    transmit_rate_mbps: str = "N/A"

    adapter_name: str = "N/A"
    adapter_description: str = "N/A"
    adapter_mac: str = "N/A"
    internal_ips: List[str] = field(default_factory=list)
    gateway: str = "N/A"
    subnet_masks: List[str] = field(default_factory=list)
    broadcast_addresses: List[str] = field(default_factory=list)
    network_ids: List[str] = field(default_factory=list)
    dns_servers: List[str] = field(default_factory=list)
    dhcp_server: str = "N/A"
    proxy_server: str = "N/A"
    mtu: str = "N/A"

    public_ip: str = "Not requested"
    city: str = "Not requested"
    region: str = "Not requested"
    country: str = "Not requested"
    coordinates: str = "Not requested"
    isp: str = "Not requested"
    asn: str = "Not requested"

    firewall_profile: str = "N/A"
    firewall_enabled: str = "N/A"
    vpn_status: str = "Unknown"
    dns_privacy: str = "Unknown"
    gateway_vendor_hint: str = "N/A"

    packet_loss: str = "Not tested"
    latency_ms: str = "Not tested"
    jitter_ms: str = "Not tested"

    speed_test_status: str = "Disabled in Settings"
    speed_download_mbps: str = "Not tested"
    speed_upload_mbps: str = "Not tested"
    speed_ping_ms: str = "Not tested"
    speed_server: str = "Not selected"

    neighbor_cache: List[Dict[str, Any]] = field(default_factory=list)

    unavailable: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _wifi_protocol_from_radio(radio_type: str) -> str:
    value = (radio_type or "").lower()
    if "802.11be" in value:
        return "Wi-Fi 7 (802.11be)"
    if "802.11ax" in value:
        return "Wi-Fi 6 / 6E (802.11ax)"
    if "802.11ac" in value:
        return "Wi-Fi 5 (802.11ac)"
    if "802.11n" in value:
        return "Wi-Fi 4 (802.11n)"
    if "802.11g" in value:
        return "Wi-Fi 3 (802.11g)"
    if "802.11a" in value:
        return "Wi-Fi 2 (802.11a)"
    if "802.11b" in value:
        return "Wi-Fi 1 (802.11b)"
    return "Unknown"


def _band_from_channel(channel: str, radio_type: str = "") -> str:
    """
    Best-effort band from channel/radio.

    6 GHz channel numbering overlaps in awkward ways, so avoid claiming 6 GHz
    unless the radio type clearly supports 6E/ax/be and the channel is outside
    the common 5 GHz range. Channel 44 on 802.11n/ac/ax is 5 GHz.
    """

    try:
        ch = int(str(channel).strip())
    except Exception:
        return "N/A"

    radio = str(radio_type or "").lower()

    if 1 <= ch <= 14:
        return "2.4 GHz"

    if 32 <= ch <= 177:
        return "5 GHz"

    if "802.11ax" in radio or "802.11be" in radio:
        return "6 GHz possible"

    return "Unknown"


def _parse_netsh_wlan_interfaces() -> Dict[str, str]:
    if platform.system().lower() != "windows":
        return {}

    ok, output = _run_command(["netsh", "wlan", "show", "interfaces"], timeout=8)
    if not ok or not output:
        return {}

    data: Dict[str, str] = {}
    for raw in output.splitlines():
        if ":" not in raw:
            continue
        key, value = raw.split(":", 1)
        key = re.sub(r"\s+", " ", key.strip()).lower()
        value = value.strip()
        if key and value:
            data[key] = value
    # Flexible BSSID fallback. Some Windows builds display this as "BSSID 1";
    # newer builds may display "AP BSSID". Preserve the full MAC address.
    if not data.get("bssid") and not data.get("bssid 1") and not data.get("ap bssid"):
        bssid_match = re.search(
            r"^\s*(?:AP\s+)?BSSID\s*(?:\d+)?\s*:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s*$",
            output,
            flags=re.IGNORECASE | re.MULTILINE,
        )
        if bssid_match:
            data["ap bssid"] = bssid_match.group(1).lower()

    return data


def _parse_ipconfig_all() -> Dict[str, Dict[str, Any]]:
    if platform.system().lower() != "windows":
        return {}

    ok, output = _run_command(["ipconfig", "/all"], timeout=10)
    if not ok or not output:
        return {}

    adapters: Dict[str, Dict[str, Any]] = {}
    current: Optional[str] = None
    last_key = ""

    header_re = re.compile(r"^[A-Za-z0-9\s\-\._]+ adapter (.+):$", re.IGNORECASE)
    real_kv_re = re.compile(r"^\s*\S.*\.\s*\.\s*.*:\s*")

    for raw in output.splitlines():
        line = raw.rstrip()
        header = header_re.match(line.strip())
        if header:
            current = header.group(1).strip()
            adapters[current] = {
                "name": current,
                "description": "",
                "mac": "",
                "ipv4": [],
                "ipv6": [],
                "subnet_masks": [],
                "gateways": [],
                "dns": [],
                "dhcp": "",
            }
            last_key = ""
            continue

        if current is None or current not in adapters:
            continue

        is_kv = bool(real_kv_re.match(line)) and ":" in line
        if is_kv:
            key, value = line.split(":", 1)
            key = re.sub(r"\s+", " ", key.replace(".", "").strip()).lower()
            value = value.strip()
            last_key = key

            if "description" in key:
                adapters[current]["description"] = value
            elif "physical address" in key:
                adapters[current]["mac"] = value
            elif "ipv4 address" in key:
                adapters[current]["ipv4"].extend(_find_ips(value))
            elif "ipv6 address" in key and "temporary" not in key:
                adapters[current]["ipv6"].extend(_find_ips(value))
            elif "subnet mask" in key:
                adapters[current]["subnet_masks"].extend(_find_ips(value))
            elif "default gateway" in key:
                adapters[current]["gateways"].extend(_find_ips(value))
            elif "dns servers" in key:
                adapters[current]["dns"].extend(_find_ips(value))
            elif "dhcp server" in key:
                ips = _find_ips(value)
                adapters[current]["dhcp"] = ips[0] if ips else value
        else:
            stripped = line.strip()
            if not stripped:
                continue
            ips = _find_ips(stripped)
            if not ips:
                continue
            if "dns servers" in last_key:
                adapters[current]["dns"].extend(ips)
            elif "default gateway" in last_key:
                adapters[current]["gateways"].extend(ips)

    for adapter in adapters.values():
        for key in ["ipv4", "ipv6", "subnet_masks", "gateways", "dns"]:
            adapter[key] = _unique(adapter.get(key, []))

    return adapters


def _get_proxy_server() -> str:
    if platform.system().lower() == "windows":
        script = (
            "Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' "
            "| Select-Object ProxyEnable,ProxyServer | ConvertTo-Json -Compress"
        )
        ok, output = _run_command(["powershell", "-NoProfile", "-Command", script], timeout=8)
        if ok and output:
            try:
                data = json.loads(output)
                if int(data.get("ProxyEnable", 0)) == 1:
                    return _clean(data.get("ProxyServer"), "Enabled, server unavailable")
                return "None detected"
            except Exception:
                pass
    return "N/A"


def _get_firewall_state() -> Tuple[str, str]:
    if platform.system().lower() != "windows":
        return ("N/A", "N/A")

    script = r"""
$profile = Get-NetConnectionProfile | Select-Object -First 1
$category = if ($profile) { $profile.NetworkCategory.ToString() } else { "Unknown" }
$fwName = if ($category -eq "DomainAuthenticated") { "Domain" } else { $category }
$fw = Get-NetFirewallProfile | Where-Object { $_.Name -eq $fwName } | Select-Object -First 1
[PSCustomObject]@{
    NetworkCategory = $category
    FirewallProfile = if ($fw) { $fw.Name } else { "Unknown" }
    Enabled = if ($fw) { $fw.Enabled.ToString() } else { "Unknown" }
} | ConvertTo-Json -Compress
"""
    ok, output = _run_command(["powershell", "-NoProfile", "-Command", script], timeout=10)

    if not ok or not output:
        return ("Unknown", "Unknown")

    try:
        data = json.loads(output)
        category = str(data.get("NetworkCategory", "Unknown") or "Unknown")
        enabled_raw = str(data.get("Enabled", "Unknown") or "Unknown").lower()

        if enabled_raw == "true":
            enabled = "Yes"
        elif enabled_raw == "false":
            enabled = "No"
        else:
            enabled = "Unknown"

        return (category, enabled)
    except Exception:
        return ("Unknown", "Unknown")

def _get_mtu(active_adapter: str = "") -> str:
    """
    Return MTU for the active adapter where possible.

    The old display listed every adapter and became noisy. System should show
    the active adapter first and only fall back to a compact multi-adapter view
    when the active adapter cannot be matched.
    """

    mtu_map = _get_mtu_map()
    if not mtu_map:
        return "N/A"

    active = str(active_adapter or "").strip()

    if active:
        if active in mtu_map:
            return f"{active}: {mtu_map[active]}"

        active_lower = active.lower()
        for alias, mtu in mtu_map.items():
            if alias.lower() == active_lower or active_lower in alias.lower():
                return f"{alias}: {mtu}"

    items = [
        f"{name}: {mtu}"
        for name, mtu in mtu_map.items()
        if str(mtu).isdigit()
        and "loopback" not in name.lower()
    ]

    if items:
        return "; ".join(items[:3])

    return "N/A"

def _detect_vpn(adapters: Dict[str, Dict[str, Any]]) -> str:
    names = " ".join([name.lower() for name in adapters.keys()])
    vpn_terms = ["vpn", "wireguard", "openvpn", "tap", "tun", "tailscale", "zerotier", "nord", "proton", "mullvad", "expressvpn"]
    if any(term in names for term in vpn_terms):
        return "Likely active or installed"
    return "Not detected"


def _dns_privacy_hint(dns_servers: List[str], vpn_status: str, proxy: str) -> str:
    known_privacy_dns = {
        "1.1.1.1", "1.0.0.1",
        "8.8.8.8", "8.8.4.4",
        "9.9.9.9", "149.112.112.112",
        "2001:4860:4860::8888", "2001:4860:4860::8844",
        "2606:4700:4700::1111", "2606:4700:4700::1001",
    }
    if "likely" in vpn_status.lower():
        return "Unknown, VPN may protect DNS"
    if proxy and proxy not in {"N/A", "None detected"}:
        return "Unknown, proxy may affect DNS"
    if any(dns in known_privacy_dns for dns in dns_servers):
        return "Provider supports encrypted DNS, but Windows/browser use is not confirmed"
    return "Unknown or likely plain DNS"


def _public_ip_context(settings: Dict[str, Any]) -> Dict[str, str]:
    if not bool(settings.get("check_public_ip", False)):
        return {
            "public_ip": "Not requested",
            "city": "Not requested",
            "region": "Not requested",
            "country": "Not requested",
            "coordinates": "Not requested",
            "isp": "Not requested",
            "asn": "Not requested",
        }

    if requests is None:
        return {
            "public_ip": "Unavailable",
            "city": "Unavailable",
            "region": "Unavailable",
            "country": "Unavailable",
            "coordinates": "Unavailable",
            "isp": "Unavailable",
            "asn": "Unavailable",
        }

    try:
        # ipinfo gives useful ISP/ASN/location context in one request.
        resp = requests.get("https://ipinfo.io/json", timeout=6)
        if resp.status_code != 200:
            raise RuntimeError(f"HTTP {resp.status_code}")
        data = resp.json()
        org = str(data.get("org", "") or "")
        asn = org.split(" ", 1)[0] if org.upper().startswith("AS") else "Unknown"
        isp = org.split(" ", 1)[1] if " " in org else org or "Unknown"
        return {
            "public_ip": _clean(data.get("ip"), "Unknown"),
            "city": _clean(data.get("city"), "Unknown"),
            "region": _clean(data.get("region"), "Unknown"),
            "country": _clean(data.get("country"), "Unknown"),
            "coordinates": _clean(data.get("loc"), "Unknown"),
            "isp": _clean(isp, "Unknown"),
            "asn": _clean(asn, "Unknown"),
        }
    except Exception:
        return {
            "public_ip": "Lookup failed",
            "city": "Lookup failed",
            "region": "Lookup failed",
            "country": "Lookup failed",
            "coordinates": "Lookup failed",
            "isp": "Lookup failed",
            "asn": "Lookup failed",
        }


def _performance_probe() -> Tuple[str, str, str]:
    """
    Lightweight ping probe. Returns packet loss, average latency, and jitter.

    Jitter is calculated as the spread between individual reply times when
    enough replies are available. If ICMP is blocked by the target/network,
    ClearNet reports that directly rather than pretending latency is known.
    """

    settings = load_settings()
    preferred_target = str(settings.get("default_ping_target", "") or "").strip()

    targets = []
    if preferred_target:
        targets.append(preferred_target)

    # Try a few common targets because some networks block ICMP to specific
    # providers while allowing it elsewhere.
    for fallback in ["google.com", "1.1.1.1", "8.8.8.8"]:
        if fallback not in targets:
            targets.append(fallback)

    last_output = ""

    for target in targets:
        if platform.system().lower() == "windows":
            ok, output = _run_command(["ping", "-n", "4", target], timeout=10)
        else:
            ok, output = _run_command(["ping", "-c", "4", target], timeout=10)

        last_output = output or last_output

        if not output:
            continue

        loss = "Unknown"
        latency = "Unknown"
        jitter = "Unknown"

        # Windows: Lost = 0 (0% loss)
        m = re.search(r"\((\d+(?:\.\d+)?)\s*%\s*loss\)", output, flags=re.I)
        if m:
            loss = f"{m.group(1)}%"
        else:
            # Linux/macOS: 0% packet loss
            m = re.search(r"(\d+(?:\.\d+)?)\s*%\s*packet loss", output, flags=re.I)
            if m:
                loss = f"{m.group(1)}%"

        # Windows usually emits time=12ms or time<1ms. Some variants add spaces.
        times: List[float] = []

        for token in re.findall(r"time\s*[=<]\s*(\d+(?:\.\d+)?)\s*ms", output, flags=re.I):
            try:
                times.append(float(token))
            except Exception:
                pass

        # Unix/macOS often reports: time=12.3 ms
        if not times:
            for token in re.findall(r"time[=<](\d+(?:\.\d+)?)\s*ms", output, flags=re.I):
                try:
                    times.append(float(token))
                except Exception:
                    pass

        # Windows summary: Minimum = 12ms, Maximum = 20ms, Average = 15ms
        avg = re.search(r"Average\s*=\s*(\d+(?:\.\d+)?)\s*ms", output, flags=re.I)
        if avg:
            latency = f"{float(avg.group(1)):.1f} ms"
        elif times:
            latency = f"{sum(times) / len(times):.1f} ms"
        else:
            # Unix summary: rtt min/avg/max/mdev = 10.1/12.2/14.3/1.1 ms
            unix_avg = re.search(
                r"(?:rtt|round-trip).*?=\s*[\d\.]+/([\d\.]+)/[\d\.]+/([\d\.]+)\s*ms",
                output,
                flags=re.I,
            )
            if unix_avg:
                latency = f"{float(unix_avg.group(1)):.1f} ms"
                jitter = f"{float(unix_avg.group(2)):.1f} ms"

        if len(times) >= 2:
            # Simple jitter approximation suitable for a quick health/vitals display.
            jitter = f"{max(times) - min(times):.1f} ms"
        elif jitter == "Unknown":
            jitter = "Not enough samples" if times else "Unavailable"

        # If we got any useful result from this target, return it.
        if loss != "Unknown" or latency != "Unknown":
            return (loss, latency, jitter)

        # If command succeeded but parsing failed, keep trying other targets.
        if ok:
            continue

    if last_output:
        # There was output, but no usable timing data. This usually means ICMP was blocked,
        # unreachable, or the command output was not in a recognized format.
        return ("ICMP blocked or unparsed", "Unavailable", "Unavailable")

    return ("Unavailable", "Unavailable", "Unavailable")


def _network_math(ip_text: str, mask_text: str) -> Tuple[str, str]:
    try:
        network = ipaddress.ip_network(f"{ip_text}/{mask_text}", strict=False)
        return (str(network.network_address), str(network.broadcast_address))
    except Exception:
        return ("N/A", "N/A")



def _is_apipa(value: str) -> bool:
    return str(value or "").strip().startswith("169.254.")


def _is_virtual_adapter(name: str, description: str = "") -> bool:
    combined = f"{name} {description}".lower()
    virtual_terms = [
        "wi-fi direct",
        "wifi direct",
        "local area connection*",
        "bluetooth",
        "virtual",
        "hyper-v",
        "vmware",
        "virtualbox",
        "loopback",
    ]
    return any(term in combined for term in virtual_terms)


def _choose_adapter(
    adapters: Dict[str, Dict[str, Any]],
    wifi_name: str = "",
) -> Optional[Dict[str, Any]]:
    """
    Pick the best real adapter.

    Prefer the actual netsh WLAN interface name, but avoid Microsoft Wi-Fi
    Direct / virtual adapters. If unavailable, prefer an adapter with a gateway
    and a non-APIPA IPv4 address.
    """

    wifi_name_clean = str(wifi_name or "").strip().lower()

    if wifi_name_clean:
        for name, data in adapters.items():
            description = str(data.get("description", "") or "")
            if name.strip().lower() == wifi_name_clean and not _is_virtual_adapter(name, description):
                return data

        for name, data in adapters.items():
            description = str(data.get("description", "") or "")
            if (
                wifi_name_clean in name.lower()
                or wifi_name_clean in description.lower()
            ) and not _is_virtual_adapter(name, description):
                return data

    candidates = []
    for name, data in adapters.items():
        description = str(data.get("description", "") or "")
        ipv4s = [ip for ip in data.get("ipv4", []) if "." in ip]
        normal_ipv4s = [ip for ip in ipv4s if not _is_apipa(ip)]
        gateways = data.get("gateways", []) or []
        score = 0
        if normal_ipv4s:
            score += 20
        if gateways:
            score += 10
        if not _is_virtual_adapter(name, description):
            score += 8
        else:
            score -= 10
        if "wi-fi" in name.lower() or "wireless" in description.lower():
            score += 5
        candidates.append((score, data))

    if not candidates:
        return None

    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def _display_internal_ips(values: List[str]) -> List[str]:
    """
    Hide APIPA clutter when normal local addresses are available, but keep a
    small note so the user knows link-local addresses existed.
    """

    values = _unique(values)
    normal = [value for value in values if not _is_apipa(value)]
    apipa = [value for value in values if _is_apipa(value)]

    if normal and apipa:
        return normal + [f"+{len(apipa)} APIPA/link-local hidden"]

    return values


def _get_adapter_prefixes() -> List[Dict[str, Any]]:
    """
    Get adapter IP/prefix/gateway/DHCP information from PowerShell.

    This fills gaps left by ipconfig parsing, especially subnet/prefix data.
    """

    if platform.system().lower() != "windows":
        return []

    script = r"""
Get-NetIPConfiguration |
ForEach-Object {
    [PSCustomObject]@{
        InterfaceAlias = $_.InterfaceAlias
        InterfaceDescription = $_.InterfaceDescription
        IPv4Address = ($_.IPv4Address | ForEach-Object { $_.IPAddress }) -join ','
        IPv4PrefixLength = ($_.IPv4Address | ForEach-Object { $_.PrefixLength }) -join ','
        IPv6Address = ($_.IPv6Address | ForEach-Object { $_.IPAddress }) -join ','
        IPv6PrefixLength = ($_.IPv6Address | ForEach-Object { $_.PrefixLength }) -join ','
        Gateway = ($_.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) -join ','
        DNSServer = ($_.DNSServer.ServerAddresses) -join ','
    }
} | ConvertTo-Json -Compress
"""
    ok, output = _run_command(["powershell", "-NoProfile", "-Command", script], timeout=10)

    if not ok or not output:
        return []

    try:
        data = json.loads(output)
        if isinstance(data, dict):
            data = [data]
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _prefix_to_mask(prefix: Any) -> str:
    try:
        prefix_int = int(str(prefix).strip())
        return str(ipaddress.IPv4Network(f"0.0.0.0/{prefix_int}").netmask)
    except Exception:
        return ""


def _get_mtu_map() -> Dict[str, str]:
    """
    Return interface alias -> MTU using PowerShell, avoiding brittle netsh table parsing.
    """

    if platform.system().lower() != "windows":
        return {}

    script = (
        "Get-NetIPInterface -AddressFamily IPv4 | "
        "Select-Object InterfaceAlias,NlMtu | ConvertTo-Json -Compress"
    )
    ok, output = _run_command(["powershell", "-NoProfile", "-Command", script], timeout=8)

    if not ok or not output:
        return {}

    try:
        data = json.loads(output)
        if isinstance(data, dict):
            data = [data]
        result = {}
        for item in data or []:
            alias = str(item.get("InterfaceAlias", "") or "").strip()
            mtu = str(item.get("NlMtu", "") or "").strip()
            if alias and mtu:
                result[alias] = mtu
        return result
    except Exception:
        return {}


def _security_note_for_auth(authentication: str, cipher: str) -> str:
    auth = str(authentication or "").upper()
    ciph = str(cipher or "").upper()

    if "WPA3" in auth:
        return "WPA3 detected."
    if "WPA2" in auth:
        return "WPA2 detected."
    if "OWE" in auth:
        return "OWE/Enhanced Open detected. Windows reports this connection as encrypted over the air, but not WPA2/WPA3 authenticated."
    if "OPEN" in auth:
        return "Open Wi-Fi detected: use caution on this network."
    if "WEP" in auth:
        return "WEP detected: this is obsolete and insecure."
    if ciph and ciph != "N/A":
        return f"Wireless cipher detected: {cipher}."
    return "Wireless security could not be fully determined."


def _is_multicast_or_broadcast_neighbor(ip_value: str, mac_value: str) -> bool:
    """
    True for multicast/broadcast neighbor rows that clutter the System view.

    Examples commonly seen in ARP output:
      224.0.0.22   01:00:5e:00:00:16
      224.0.0.252  01:00:5e:00:00:fc
    """

    ip_text = str(ip_value or "").strip()
    mac_text = str(mac_value or "").strip().lower()

    try:
        ip_obj = ipaddress.ip_address(ip_text)
        if ip_obj.is_multicast or ip_obj.is_unspecified:
            return True
    except ValueError:
        pass

    if ip_text == "255.255.255.255":
        return True

    multicast_mac_prefixes = (
        "01:00:5e",
        "33:33",
        "ff:ff:ff:ff:ff:ff",
    )

    return any(mac_text.startswith(prefix) for prefix in multicast_mac_prefixes)


def _collect_neighbor_cache() -> List[Dict[str, Any]]:
    """
    Collect the local ARP / neighbor cache.

    This is passive local observation, not a network scan. It shows devices the
    machine has recently learned about, not every device on the network.
    """

    try:
        from neighborhood import read_arp_cache, parse_arp_cache
    except Exception:
        return []

    try:
        devices = parse_arp_cache(read_arp_cache())
    except Exception:
        return []

    rows: List[Dict[str, Any]] = []
    for device in devices:
        ip_value = getattr(device, "ip_address", "")
        mac_value = getattr(device, "mac_address", "")

        if _is_multicast_or_broadcast_neighbor(ip_value, mac_value):
            continue

        rows.append({
            "ip": ip_value,
            "mac": mac_value,
            "interface": getattr(device, "interface", ""),
            "type": getattr(device, "raw", {}).get("entry_type", "") if isinstance(getattr(device, "raw", {}), dict) else "",
            "is_gateway": bool(getattr(device, "is_gateway", False)),
        })

    return rows


def _run_speed_test(settings: Dict[str, Any]) -> Dict[str, str]:
    """
    Optional internet speed test.

    Uses speedtest-cli when installed. It automatically selects a nearby/low
    latency server from the provider's server list. Disabled by default in
    Settings because it contacts external servers and uses bandwidth.
    """

    if not bool(settings.get("enable_system_speed_test", False)):
        return {
            "status": "Disabled in Settings",
            "download": "Not tested",
            "upload": "Not tested",
            "ping": "Not tested",
            "server": "Not selected",
        }

    try:
        import speedtest  # type: ignore
    except Exception:
        return {
            "status": "Enabled, but speedtest-cli is not installed",
            "download": "Unavailable",
            "upload": "Unavailable",
            "ping": "Unavailable",
            "server": "Install with: pip install speedtest-cli",
        }

    try:
        tester = speedtest.Speedtest()
        tester.get_servers([])
        best = tester.get_best_server()

        download_mbps = tester.download() / 1_000_000
        upload_mbps = tester.upload(pre_allocate=False) / 1_000_000

        sponsor = str(best.get("sponsor", "") or "").strip()
        name = str(best.get("name", "") or "").strip()
        country = str(best.get("country", "") or "").strip()
        ping = best.get("latency", "")

        server_bits = [bit for bit in [sponsor, name, country] if bit]
        server_text = " / ".join(server_bits) if server_bits else "Auto selected"

        return {
            "status": "Complete",
            "download": f"{download_mbps:.2f} Mbps",
            "upload": f"{upload_mbps:.2f} Mbps",
            "ping": f"{float(ping):.1f} ms" if str(ping) != "" else "Unknown",
            "server": server_text,
        }
    except Exception as exc:
        return {
            "status": f"Failed: {exc.__class__.__name__}",
            "download": "Unavailable",
            "upload": "Unavailable",
            "ping": "Unavailable",
            "server": "Unavailable",
        }


def _neighbor_cache_text(rows: List[Dict[str, Any]], limit: int = 24) -> List[str]:
    if not rows:
        return ["No ARP / neighbor cache entries observed."]

    lines: List[str] = []
    for row in rows[:limit]:
        gateway = " gateway" if row.get("is_gateway") else ""
        entry_type = f" {row.get('type')}" if row.get("type") else ""
        interface = f" via {row.get('interface')}" if row.get("interface") else ""
        lines.append(
            f"{row.get('ip', 'N/A')}  {row.get('mac', 'N/A')}{entry_type}{gateway}{interface}"
        )

    if len(rows) > limit:
        lines.append(f"+{len(rows) - limit} more neighbor entries")

    return lines


def collect_system_network_status(snapshot: Any = None, runtime_settings: Optional[Dict[str, Any]] = None) -> SystemNetworkStatus:
    settings = load_settings()
    if runtime_settings:
        settings.update(runtime_settings)
    status = SystemNetworkStatus()
    status.collected_at = time.strftime("%Y-%m-%d %H:%M:%S")
    status.host = socket.gethostname()

    wlan = _parse_netsh_wlan_interfaces()
    ipconfig = _parse_ipconfig_all()

    status.ssid = wlan.get("ssid", "N/A")
    status.bssid = (
        wlan.get("ap bssid")
        or wlan.get("bssid")
        or wlan.get("bssid 1")
        or next((value for key, value in wlan.items() if key.endswith("bssid") or key.startswith("bssid")), "N/A")
    )
    status.signal = wlan.get("signal", "N/A")
    status.rssi = wlan.get("rssi", "N/A")
    status.radio_type = wlan.get("radio type", "N/A")
    status.wifi_protocol = _wifi_protocol_from_radio(status.radio_type)
    status.authentication = wlan.get("authentication", "N/A")
    status.cipher = wlan.get("cipher", "N/A")
    status.channel = wlan.get("channel", "N/A")
    status.frequency_band = _band_from_channel(status.channel, status.radio_type)
    status.receive_rate_mbps = wlan.get("receive rate (mbps)", "N/A")
    status.transmit_rate_mbps = wlan.get("transmit rate (mbps)", "N/A")

    if status.ssid != "N/A":
        status.connection_type = "Wi-Fi"
        status.adapter_name = wlan.get("name", "N/A")
    else:
        status.connection_type = "Ethernet / Other"

    # Select the best real adapter. Avoid Wi-Fi Direct / virtual adapters when possible.
    selected = _choose_adapter(ipconfig, status.adapter_name)

    if selected:
        status.adapter_name = selected.get("name") or status.adapter_name
        status.adapter_description = selected.get("description") or "N/A"
        status.adapter_mac = selected.get("mac") or "N/A"
        raw_internal_ips = _unique(list(selected.get("ipv4", [])) + list(selected.get("ipv6", [])))
        status.internal_ips = _display_internal_ips(raw_internal_ips)
        status.gateway = (selected.get("gateways") or ["N/A"])[0]
        status.subnet_masks = selected.get("subnet_masks") or []
        status.dns_servers = selected.get("dns") or []
        status.dhcp_server = selected.get("dhcp") or "N/A"

        # Fill subnet/prefix data from PowerShell if ipconfig parsing was thin.
        for prefix_info in _get_adapter_prefixes():
            alias = str(prefix_info.get("InterfaceAlias", "") or "")
            desc = str(prefix_info.get("InterfaceDescription", "") or "")

            if alias != status.adapter_name and desc != status.adapter_description:
                continue

            if not status.subnet_masks:
                prefixes = [p for p in str(prefix_info.get("IPv4PrefixLength", "")).split(",") if p.strip()]
                masks = [_prefix_to_mask(prefix) for prefix in prefixes]
                status.subnet_masks = _unique([mask for mask in masks if mask])

            if status.gateway == "N/A":
                gateways = _find_ips(str(prefix_info.get("Gateway", "") or ""))
                status.gateway = gateways[0] if gateways else "N/A"

            if not status.dns_servers:
                status.dns_servers = _find_ips(str(prefix_info.get("DNSServer", "") or ""))

            break

    # Fall back to snapshot where useful.
    if snapshot is not None:
        if not status.internal_ips:
            status.internal_ips = list(getattr(snapshot, "local_ips", []) or [])
        if status.gateway == "N/A":
            gateways = list(getattr(snapshot, "default_gateways", []) or [])
            status.gateway = gateways[0] if gateways else "N/A"
        if not status.dns_servers:
            status.dns_servers = list(getattr(snapshot, "dns_servers", []) or [])
        if str(getattr(snapshot, "public_ip", "") or ""):
            status.public_ip = str(getattr(snapshot, "public_ip"))

    if status.internal_ips and status.subnet_masks:
        for ip_value in status.internal_ips:
            if "." not in ip_value or _is_apipa(ip_value) or "+" in ip_value:
                continue
            network_id, broadcast = _network_math(ip_value, status.subnet_masks[0])
            if network_id != "N/A":
                status.network_ids.append(network_id)
            if broadcast != "N/A":
                status.broadcast_addresses.append(broadcast)

    status.network_ids = _unique(status.network_ids)
    status.broadcast_addresses = _unique(status.broadcast_addresses)

    status.proxy_server = _get_proxy_server()
    status.firewall_profile, status.firewall_enabled = _get_firewall_state()
    status.mtu = _get_mtu(status.adapter_name)
    status.vpn_status = _detect_vpn(ipconfig)
    status.dns_privacy = _dns_privacy_hint(status.dns_servers, status.vpn_status, status.proxy_server)

    public = _public_ip_context(settings)
    if status.public_ip in {"Not requested", "N/A", ""}:
        status.public_ip = public["public_ip"]
    status.city = public["city"]
    status.region = public["region"]
    status.country = public["country"]
    status.coordinates = public["coordinates"]
    status.isp = public["isp"]
    status.asn = public["asn"]

    status.packet_loss, status.latency_ms, status.jitter_ms = _performance_probe()

    speed = _run_speed_test(settings)
    status.speed_test_status = speed.get("status", "Unknown")
    status.speed_download_mbps = speed.get("download", "Not tested")
    status.speed_upload_mbps = speed.get("upload", "Not tested")
    status.speed_ping_ms = speed.get("ping", "Not tested")
    status.speed_server = speed.get("server", "Not selected")

    status.neighbor_cache = _collect_neighbor_cache()

    if status.public_ip == "Not requested":
        status.notes.append("Public IP, ISP, ASN, and location lookup are disabled in Settings, so this page stays local-first.")
    status.notes.append(_security_note_for_auth(status.authentication, status.cipher))
    status.notes.append("Location, ISP, and ASN are IP-based estimates when public lookup is enabled, not precise physical location.")
    status.notes.append("DNS privacy and VPN status are best-effort hints, not proof.")

    return status


def _line(label: str, value: Any) -> str:
    if isinstance(value, list):
        value = ", ".join(value) if value else "N/A"
    return f"{label}: {_clean(value)}"


def system_status_to_text(status: SystemNetworkStatus) -> str:
    lines: List[str] = []
    lines.append("System Network Status")
    lines.append("=" * 60)
    lines.append(_line("Collected", status.collected_at))
    lines.append("")

    lines.append("Connection Identity")
    lines.append("-" * 60)
    for label, value in [
        ("Connection type", status.connection_type),
        ("SSID", status.ssid),
        ("BSSID", status.bssid),
        ("Host", status.host),
        ("Localhost", status.localhost),
        ("Public IP", status.public_ip),
        ("ISP", status.isp),
        ("ASN", status.asn),
        ("City", status.city),
        ("Region", status.region),
        ("Country", status.country),
        ("Coordinates", status.coordinates),
    ]:
        lines.append(_line(label, value))
    lines.append("")

    lines.append("Network Configuration")
    lines.append("-" * 60)
    for label, value in [
        ("Adapter", status.adapter_name),
        ("Adapter description", status.adapter_description),
        ("Adapter MAC", status.adapter_mac),
        ("Internal IPs", status.internal_ips),
        ("Gateway", status.gateway),
        ("Subnet masks", status.subnet_masks),
        ("Broadcast addresses", status.broadcast_addresses),
        ("Network IDs", status.network_ids),
        ("DNS", status.dns_servers),
        ("DHCP server", status.dhcp_server),
        ("Proxy server", status.proxy_server),
        ("MTU", status.mtu),
    ]:
        lines.append(_line(label, value))
    lines.append("")

    lines.append("Advanced Wireless")
    lines.append("-" * 60)
    for label, value in [
        ("Signal", status.signal),
        ("RSSI", status.rssi),
        ("Radio type", status.radio_type),
        ("Protocol", status.wifi_protocol),
        ("Authentication", status.authentication),
        ("Cipher", status.cipher),
        ("Frequency band", status.frequency_band),
        ("Channel", status.channel),
        ("Receive link speed", f"{status.receive_rate_mbps} Mbps" if status.receive_rate_mbps != "N/A" else "N/A"),
        ("Transmit link speed", f"{status.transmit_rate_mbps} Mbps" if status.transmit_rate_mbps != "N/A" else "N/A"),
    ]:
        lines.append(_line(label, value))
    lines.append("")

    lines.append("Performance Vitals")
    lines.append("-" * 60)
    for label, value in [
        ("Packet loss", status.packet_loss),
        ("Latency", status.latency_ms),
        ("Jitter", status.jitter_ms),
    ]:
        lines.append(_line(label, value))
    lines.append("")

    lines.append("Internet Speed Test")
    lines.append("-" * 60)
    for label, value in [
        ("Status", status.speed_test_status),
        ("Download", status.speed_download_mbps),
        ("Upload", status.speed_upload_mbps),
        ("Ping", status.speed_ping_ms),
        ("Server", status.speed_server),
    ]:
        lines.append(_line(label, value))
    lines.append("")

    lines.append("ARP / Neighbor Cache")
    lines.append("-" * 60)
    lines.extend(_neighbor_cache_text(status.neighbor_cache))
    lines.append("")
    lines.append("Note: The ARP / neighbor cache is passive. It shows devices this machine has recently learned about, not every device on the network.")
    lines.append("")

    lines.append("Security Context")
    lines.append("-" * 60)
    for label, value in [
        ("Firewall profile", status.firewall_profile),
        ("Firewall enabled", status.firewall_enabled),
        ("VPN status", status.vpn_status),
        ("DNS privacy", status.dns_privacy),
        ("Gateway vendor hint", status.gateway_vendor_hint),
    ]:
        lines.append(_line(label, value))
    lines.append("")

    if status.unavailable:
        lines.append("Unavailable / Driver-dependent")
        lines.append("-" * 60)
        lines.extend(f"- {item}" for item in status.unavailable)
        lines.append("")

    if status.notes:
        lines.append("Notes")
        lines.append("-" * 60)
        lines.extend(f"- {item}" for item in status.notes)

    return "\n".join(lines).strip()
