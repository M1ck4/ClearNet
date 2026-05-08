"""
Gateway / Neighbor Watch

Passive local-neighborhood plugin. It does not scan. It uses ClearNet's
existing Neighborhood result and plugin-owned storage to remember the
last gateway and neighbor set it saw.
"""

def _as_list(value):
    if value is None:
        return []
    try:
        return list(value)
    except Exception:
        return []


def _device_key(device):
    ip = str(getattr(device, "ip_address", "") or getattr(device, "ip", "") or "")
    mac = str(getattr(device, "mac_address", "") or getattr(device, "mac", "") or "")
    return ip, mac


def _find_gateway(result):
    gateway_ip = str(getattr(result, "gateway_ip", "") or "")
    gateway_mac = str(getattr(result, "gateway_mac", "") or "")

    if gateway_ip or gateway_mac:
        return gateway_ip, gateway_mac

    for device in _as_list(getattr(result, "observed_devices", [])):
        if bool(getattr(device, "is_gateway", False)):
            return _device_key(device)

    return "", ""


def on_manual_run(ctx):
    result = None
    try:
        result = ctx.data.neighborhood.current()
    except Exception:
        result = None

    if result is None:
        return {
            "status": "complete",
            "summary": "No neighborhood data available.",
            "findings": [{
                "severity": "info",
                "title": "Neighborhood data unavailable",
                "details": "ClearNet has not collected neighborhood data yet.",
                "recommendation": "Run Full Check or open the Neighborhood page and check again.",
            }],
        }

    gateway_ip, gateway_mac = _find_gateway(result)
    observed = _as_list(getattr(result, "observed_devices", []))

    current_neighbors = {}
    for device in observed:
        ip, mac = _device_key(device)
        if ip:
            current_neighbors[ip] = mac

    previous_gateway = ctx.storage.get("gateway", {})
    previous_neighbors = ctx.storage.get("neighbors", {})

    findings = []

    if gateway_ip or gateway_mac:
        current_gateway = {"ip": gateway_ip, "mac": gateway_mac}
        if previous_gateway:
            old_ip = previous_gateway.get("ip", "")
            old_mac = previous_gateway.get("mac", "")
            if old_mac and gateway_mac and old_mac.lower() != gateway_mac.lower():
                findings.append({
                    "severity": "warning",
                    "title": "Gateway MAC changed",
                    "details": f"Gateway {gateway_ip or old_ip} changed from {old_mac} to {gateway_mac}.",
                    "recommendation": "If you did not change networks or routers, review the Network Profile and Neighborhood pages for possible gateway change or captive network behavior.",
                    "data": {"old_gateway": previous_gateway, "new_gateway": current_gateway},
                })
            elif old_ip and gateway_ip and old_ip != gateway_ip:
                findings.append({
                    "severity": "low",
                    "title": "Gateway IP changed",
                    "details": f"Gateway changed from {old_ip} to {gateway_ip}.",
                    "recommendation": "This can be normal after changing networks. Confirm this matches your expected router/hotspot.",
                    "data": {"old_gateway": previous_gateway, "new_gateway": current_gateway},
                })
        else:
            findings.append({
                "severity": "info",
                "title": "Gateway baseline stored",
                "details": f"Stored current gateway baseline: {gateway_ip or 'unknown IP'} / {gateway_mac or 'unknown MAC'}.",
                "recommendation": "Future runs can warn if this gateway identity changes.",
            })

        ctx.storage.set("gateway", current_gateway)

    new_neighbors = []
    old_ips = set(previous_neighbors.keys()) if isinstance(previous_neighbors, dict) else set()
    for ip, mac in current_neighbors.items():
        if ip not in old_ips:
            new_neighbors.append((ip, mac))

    if previous_neighbors and new_neighbors:
        sample = ", ".join(f"{ip} ({mac or 'no MAC'})" for ip, mac in new_neighbors[:8])
        severity = "low" if len(new_neighbors) <= 3 else "warning"
        findings.append({
            "severity": severity,
            "title": "New neighbor cache entries observed",
            "details": f"{len(new_neighbors)} new neighbor entries were observed: {sample}",
            "recommendation": "This is often normal on busy Wi-Fi. Review if you are on a private network or if the entries look unexpected.",
            "data": {"new_neighbors": [{"ip": ip, "mac": mac} for ip, mac in new_neighbors]},
        })

    ctx.storage.set("neighbors", current_neighbors)

    if not findings:
        findings.append({
            "severity": "info",
            "title": "Gateway and neighbor cache look stable",
            "details": f"Observed {len(current_neighbors)} neighbor entries. No gateway identity change detected.",
            "recommendation": "No action needed.",
        })

    try:
        ctx.reports.add_section(
            "Gateway / Neighbor Watch",
            f"Gateway: {gateway_ip or 'unknown'} / {gateway_mac or 'unknown'}\nObserved neighbors: {len(current_neighbors)}",
            priority=40,
        )
    except Exception:
        pass

    return {
        "status": "complete",
        "summary": f"Checked gateway and {len(current_neighbors)} neighbor entries.",
        "findings": findings,
    }


def on_neighborhood_checked(ctx):
    return on_manual_run(ctx)
