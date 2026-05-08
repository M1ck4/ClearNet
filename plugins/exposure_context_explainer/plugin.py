"""
Exposure Context Explainer

Summarises ClearNet exposure findings in practical terms.
"""

COMMON_WINDOWS_PORTS = {
    135: ("Windows RPC", "Usually normal locally, but should not be exposed to public/untrusted networks."),
    137: ("NetBIOS Name Service", "Legacy Windows discovery; avoid on public networks."),
    138: ("NetBIOS Datagram", "Legacy Windows discovery; avoid on public networks."),
    139: ("NetBIOS Session", "Legacy Windows file/printer sharing; avoid on public networks."),
    445: ("SMB / Windows File Sharing", "Normal for Windows sharing, but high-risk if exposed beyond trusted LAN."),
    3389: ("Remote Desktop", "Powerful remote access service. Should be disabled or tightly restricted if unused."),
    5353: ("mDNS", "Local discovery. Usually normal on home networks."),
    1900: ("SSDP / UPnP discovery", "Local device discovery. Usually normal, but noisy."),
}


def _finding_text(finding):
    title = str(getattr(finding, "title", "") or "")
    details = str(getattr(finding, "details", "") or "")
    rec = str(getattr(finding, "recommendation", "") or "")
    severity = str(getattr(finding, "severity", "info") or "info")
    return severity, title, details, rec


def _port_in_text(port, *values):
    token = str(port)
    for value in values:
        text = str(value or "")
        if f":{token}" in text or f" {token}" in text or f"port {token}" in text.lower():
            return True
    return False


def on_manual_run(ctx):
    try:
        exposure = list(ctx.data.exposure.latest())
    except Exception:
        exposure = []

    if not exposure:
        return {
            "status": "complete",
            "summary": "No exposure findings available.",
            "findings": [{
                "severity": "info",
                "title": "No exposure findings to explain",
                "details": "ClearNet did not provide exposure findings for the latest snapshot.",
                "recommendation": "Run Full Check or open the Exposure page first.",
            }],
        }

    severity_counts = {}
    for f in exposure:
        sev = str(getattr(f, "severity", "info") or "info").lower()
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    findings = [{
        "severity": "info",
        "title": "Exposure summary",
        "details": "Exposure findings by severity: " + ", ".join(f"{k}: {v}" for k, v in sorted(severity_counts.items())),
        "recommendation": "Use this as context. A local listener is not always reachable from outside the machine or network.",
        "data": {"counts": severity_counts},
    }]

    matched_ports = []
    for port, (name, meaning) in COMMON_WINDOWS_PORTS.items():
        for f in exposure:
            sev, title, details, rec = _finding_text(f)
            if _port_in_text(port, title, details, rec):
                matched_ports.append((port, name, meaning))
                break

    if matched_ports:
        details = "\n".join(f"- {port}: {name}. {meaning}" for port, name, meaning in matched_ports)
        severity = "warning" if any(port in {445, 3389} for port, _, _ in matched_ports) else "info"
        findings.append({
            "severity": severity,
            "title": "Common local services need context",
            "details": details,
            "recommendation": "Confirm the Windows Firewall profile and whether these services are actually reachable from another device. Local/broad binding is not the same as confirmed external exposure.",
        })

    high_like = []
    for f in exposure:
        sev, title, details, rec = _finding_text(f)
        if sev in {"high", "critical", "warning"}:
            high_like.append(title or details[:80])

    if high_like:
        findings.append({
            "severity": "low",
            "title": "Exposure findings worth reviewing first",
            "details": "; ".join(high_like[:8]),
            "recommendation": "Review the Exposure page and focus on services that are both broadly listening and reachable on untrusted networks.",
        })

    try:
        ctx.reports.add_section(
            "Exposure Context Explainer",
            "\n".join(f"- [{f['severity']}] {f['title']}: {f['details']}" for f in findings),
            priority=42,
        )
    except Exception:
        pass

    return {
        "status": "complete",
        "summary": f"Explained {len(exposure)} exposure finding(s).",
        "findings": findings,
    }


def on_exposure_completed(ctx):
    return on_manual_run(ctx)
