"""
Network Posture Summary

A compact defensive roll-up from several ClearNet data views.
"""

def _count(items):
    try:
        return len(list(items))
    except Exception:
        return 0


def _safe(call, default=None):
    try:
        return call()
    except Exception:
        return default


def on_manual_run(ctx):
    health = _safe(lambda: ctx.data.health.latest(), None)
    exposure = _safe(lambda: list(ctx.data.exposure.latest()), [])
    neighborhood = _safe(lambda: ctx.data.neighborhood.current(), None)
    settings = _safe(lambda: ctx.data.settings.all(), {})
    profile_match = _safe(lambda: ctx.data.profiles.current_match(), None)

    findings = []

    score = getattr(health, "score", None)
    label = getattr(health, "label", "") or getattr(health, "status", "")
    if score is not None:
        sev = "info" if int(score) >= 80 else ("low" if int(score) >= 65 else "warning")
        findings.append({
            "severity": sev,
            "title": "Current health posture",
            "details": f"ClearNet health score is {score}/100 {label}.",
            "recommendation": "Use the dashboard attention and module cards to review any weak areas.",
        })

    exposure_count = _count(exposure)
    if exposure_count:
        sev_counts = {}
        for item in exposure:
            sev = str(getattr(item, "severity", "info") or "info").lower()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1
        findings.append({
            "severity": "low" if not any(k in sev_counts for k in ("warning", "high", "critical")) else "warning",
            "title": "Exposure posture",
            "details": f"{exposure_count} exposure finding(s): " + ", ".join(f"{k}: {v}" for k, v in sorted(sev_counts.items())),
            "recommendation": "Focus on broadly listening services that are reachable on untrusted networks.",
            "data": {"exposure_counts": sev_counts},
        })
    else:
        findings.append({
            "severity": "info",
            "title": "No exposure findings available",
            "details": "The latest exposure view did not return findings.",
            "recommendation": "Run Full Check to refresh exposure data.",
        })

    if neighborhood is not None:
        observed = getattr(neighborhood, "observed_devices", []) or []
        gateway_ip = getattr(neighborhood, "gateway_ip", "") or "unknown"
        findings.append({
            "severity": "info",
            "title": "Neighborhood posture",
            "details": f"Gateway: {gateway_ip}. Observed neighbor entries: {_count(observed)}.",
            "recommendation": "On public Wi-Fi, nearby neighbor visibility can be normal but should be treated as untrusted.",
        })

    trust = ""
    try:
        if profile_match and getattr(profile_match, "matched_profile", None):
            trust = getattr(profile_match.matched_profile, "trust_label", "") or ""
    except Exception:
        trust = ""

    if trust:
        findings.append({
            "severity": "info",
            "title": "Network profile trust",
            "details": f"Current matched profile trust label: {trust}.",
            "recommendation": "Keep public/guest networks marked as unknown or public unless you fully trust them.",
        })

    mode = settings.get("clearnet_mode", "Unknown") if isinstance(settings, dict) else "Unknown"
    findings.append({
        "severity": "info",
        "title": "ClearNet mode",
        "details": f"ClearNet mode is set to: {mode}.",
        "recommendation": "Use Local Only when you want no external lookups, Balanced for everyday use, and Full Context when you intentionally want richer internet context.",
    })

    body = "\n".join(f"- [{f['severity']}] {f['title']}: {f['details']}" for f in findings)
    try:
        ctx.reports.add_section("Network Posture Summary", body, priority=25)
    except Exception:
        pass

    return {
        "status": "complete",
        "summary": "Built a compact network posture summary.",
        "findings": findings,
    }


def on_report_building(ctx):
    return on_manual_run(ctx)
