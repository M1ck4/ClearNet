"""
Settings Privacy Auditor

Checks ClearNet settings and explains external-contact options.
"""

def on_manual_run(ctx):
    try:
        settings = ctx.data.settings.all()
    except Exception:
        settings = {}

    findings = []

    mode = settings.get("clearnet_mode", "Unknown")
    public_ip = bool(settings.get("check_public_ip", False))
    speed_enabled = bool(settings.get("enable_system_speed_test", False))
    speed_full = bool(settings.get("include_speed_test_in_full_check", False))
    plugins_enabled = bool(settings.get("enable_plugins", True))

    findings.append({
        "severity": "info",
        "title": "ClearNet privacy mode",
        "details": f"Current mode: {mode}. Public IP lookup={public_ip}. Speed test enabled={speed_enabled}. Speed test during Full Check={speed_full}.",
        "recommendation": "Use Local Only if you want ClearNet to avoid public IP lookup and speed test behavior.",
    })

    if public_ip:
        findings.append({
            "severity": "low",
            "title": "Public IP lookup is enabled",
            "details": "Public IP/ISP/location lookup may contact an external service and produce approximate IP-based location.",
            "recommendation": "Disable this in Settings if you want local-only behavior.",
        })

    if speed_enabled or speed_full:
        severity = "warning" if speed_full else "low"
        findings.append({
            "severity": severity,
            "title": "Internet speed test setting enabled",
            "details": "Speed tests contact external speed test servers and can use bandwidth.",
            "recommendation": "Keep speed test manual/off for metered networks or when testing privacy posture.",
        })

    if plugins_enabled:
        findings.append({
            "severity": "info",
            "title": "Plugin system enabled",
            "details": "Plugins are local Python extensions. ClearNet now shows declared category, risk level, and access contract.",
            "recommendation": "Only enable plugins you trust. Review the contract and run Security Scan before enabling.",
        })
    else:
        findings.append({
            "severity": "info",
            "title": "Plugin system disabled",
            "details": "The plugin system is disabled in Settings.",
            "recommendation": "No plugin action needed.",
        })

    try:
        ctx.actions.review_setting(
            "clearnet_mode",
            "Review ClearNet mode if you want to switch between Local Only, Balanced, and Full Context.",
        )
    except Exception:
        pass

    try:
        ctx.reports.add_section(
            "Settings Privacy Auditor",
            "\n".join(f"- [{f['severity']}] {f['title']}: {f['details']}" for f in findings),
            priority=28,
        )
    except Exception:
        pass

    return {
        "status": "complete",
        "summary": "Reviewed ClearNet privacy-related settings.",
        "findings": findings,
    }
