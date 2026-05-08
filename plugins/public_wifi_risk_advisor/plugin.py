"""
Public Wi-Fi Risk Advisor

Local defensive plugin. It asks ClearNet's System collector for current
network context, then explains the practical risk in plain language.
"""

def _value(obj, name, default="N/A"):
    return getattr(obj, name, default)


def _is_missing(value):
    return value in (None, "", "N/A", "Unknown", "Not detected", "Not requested")


def on_manual_run(ctx):
    findings = []

    try:
        from system_info import collect_system_network_status

        status = collect_system_network_status(
            runtime_settings={
                "check_public_ip": False,
                "enable_system_speed_test": False,
            }
        )
    except Exception as exc:
        return {
            "status": "error",
            "summary": "Could not collect System network status.",
            "findings": [{
                "severity": "info",
                "title": "System status unavailable",
                "details": f"ClearNet could not collect current System status: {exc}",
                "recommendation": "Open the System page and refresh it, then try this plugin again.",
            }],
        }

    auth = str(_value(status, "authentication", "") or "").strip()
    cipher = str(_value(status, "cipher", "") or "").strip()
    firewall_profile = str(_value(status, "firewall_profile", "") or "").strip()
    firewall_enabled = str(_value(status, "firewall_enabled", "") or "").strip()
    vpn_status = str(_value(status, "vpn_status", "") or "").strip()
    dns_privacy = str(_value(status, "dns_privacy", "") or "").strip()
    ssid = str(_value(status, "ssid", "N/A") or "N/A")
    bssid = str(_value(status, "bssid", "N/A") or "N/A")

    lowered_auth = auth.lower()
    lowered_firewall = firewall_profile.lower()
    lowered_vpn = vpn_status.lower()

    if "owe" in lowered_auth:
        findings.append({
            "severity": "low",
            "title": "Enhanced Open Wi-Fi detected",
            "details": f"Windows reports Authentication={auth}, Cipher={cipher}. OWE encrypts traffic over the air, but it does not authenticate the network like WPA2/WPA3.",
            "recommendation": "Treat this as public Wi-Fi. Avoid trusting the network identity by SSID alone and use a VPN for sensitive work if available.",
            "data": {"ssid": ssid, "bssid": bssid, "auth": auth, "cipher": cipher},
        })
    elif "open" in lowered_auth or auth == "":
        findings.append({
            "severity": "warning",
            "title": "Open or unknown Wi-Fi authentication",
            "details": f"Windows reports Authentication={auth or 'unknown'}, Cipher={cipher or 'unknown'}.",
            "recommendation": "Avoid sensitive activity unless protected by a trusted VPN or encrypted application protocols.",
            "data": {"ssid": ssid, "bssid": bssid, "auth": auth, "cipher": cipher},
        })
    elif "wpa" in lowered_auth:
        findings.append({
            "severity": "info",
            "title": "Authenticated Wi-Fi security reported",
            "details": f"Windows reports Authentication={auth}, Cipher={cipher}.",
            "recommendation": "This is stronger than open/enhanced-open Wi-Fi. Still verify you trust the network owner.",
            "data": {"ssid": ssid, "bssid": bssid, "auth": auth, "cipher": cipher},
        })

    if "public" in lowered_firewall and firewall_enabled.lower() in {"yes", "true", "enabled"}:
        findings.append({
            "severity": "info",
            "title": "Windows Firewall is using the Public profile",
            "details": "The Public firewall profile is active and enabled, which is usually the right posture for public or guest Wi-Fi.",
            "recommendation": "Keep file sharing and discovery restricted on public networks.",
        })
    elif firewall_enabled.lower() not in {"yes", "true", "enabled"}:
        findings.append({
            "severity": "warning",
            "title": "Firewall may not be enabled",
            "details": f"ClearNet reports firewall profile={firewall_profile}, enabled={firewall_enabled}.",
            "recommendation": "Review Windows Firewall settings before trusting this network.",
        })
    elif "private" in lowered_firewall:
        findings.append({
            "severity": "low",
            "title": "Private firewall profile on current network",
            "details": "The Private firewall profile can allow more discovery or sharing than Public.",
            "recommendation": "Use Public profile on guest/public Wi-Fi unless this is a trusted home or work network.",
        })

    if "not detected" in lowered_vpn or _is_missing(vpn_status):
        findings.append({
            "severity": "info",
            "title": "VPN not detected",
            "details": "ClearNet did not detect an active VPN-style interface.",
            "recommendation": "For public Wi-Fi, consider using a trusted VPN when handling sensitive accounts or private work.",
        })

    if dns_privacy:
        findings.append({
            "severity": "info",
            "title": "DNS privacy note",
            "details": dns_privacy,
            "recommendation": "If privacy matters on this network, confirm your browser or OS is actually using encrypted DNS.",
        })

    summary = f"Reviewed Wi-Fi security, firewall, VPN, and DNS privacy for SSID '{ssid}'."

    try:
        ctx.reports.add_section(
            "Public Wi-Fi Risk Advisor",
            summary + "\n\n" + "\n".join(f"- [{f['severity']}] {f['title']}: {f['details']}" for f in findings),
            priority=35,
        )
    except Exception:
        pass

    return {
        "status": "complete",
        "summary": summary,
        "findings": findings,
    }
