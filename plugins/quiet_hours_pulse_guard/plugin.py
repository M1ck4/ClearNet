"""
Quiet Hours Pulse Guard

Reads saved Pulse history and highlights traffic during likely quiet hours.
"""

from datetime import datetime


QUIET_START = 0
QUIET_END = 5


def _parse_time(value):
    text = str(value or "")
    if not text:
        return None
    text = text.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except Exception:
        return None


def _rate_value(rate, *names):
    for name in names:
        value = getattr(rate, name, None)
        if isinstance(value, (int, float)):
            return float(value)
    return 0.0


def _sample_time(sample):
    for name in ("timestamp", "sampled_at", "created_at", "collected_at", "start_time"):
        parsed = _parse_time(getattr(sample, name, ""))
        if parsed is not None:
            return parsed
    return None


def on_manual_run(ctx):
    try:
        history = list(ctx.data.pulse.history(limit=300))
    except Exception:
        history = []

    if not history:
        return {
            "status": "complete",
            "summary": "No Pulse history available.",
            "findings": [{
                "severity": "info",
                "title": "No Pulse history to review",
                "details": "Pulse history is empty or unavailable.",
                "recommendation": "Run Pulse or Full Check a few times before using this plugin.",
            }],
        }

    quiet_samples = []
    for sample in history:
        dt = _sample_time(sample)
        if dt is None:
            continue
        if QUIET_START <= dt.hour < QUIET_END:
            rate = getattr(sample, "rate", sample)
            upload = _rate_value(rate, "bytes_sent_per_second", "upload_bps", "sent_per_second")
            download = _rate_value(rate, "bytes_recv_per_second", "download_bps", "recv_per_second")
            total = upload + download
            quiet_samples.append((dt, upload, download, total))

    findings = []

    if not quiet_samples:
        findings.append({
            "severity": "info",
            "title": "No quiet-hours Pulse samples found",
            "details": f"Checked {len(history)} Pulse history entries. None were timestamped between {QUIET_START}:00 and {QUIET_END}:00.",
            "recommendation": "No action needed. Run Pulse during quiet hours if you want this plugin to build a stronger baseline.",
        })
    else:
        quiet_samples.sort(key=lambda item: item[3], reverse=True)
        top = quiet_samples[:5]
        total_avg = sum(item[3] for item in quiet_samples) / max(1, len(quiet_samples))
        severity = "low" if total_avg < 50_000 else "warning"
        details = "\n".join(
            f"- {dt.isoformat()} upload={upload:.0f} B/s download={download:.0f} B/s"
            for dt, upload, download, total in top
        )
        findings.append({
            "severity": severity,
            "title": "Quiet-hours traffic observed",
            "details": f"Found {len(quiet_samples)} quiet-hours Pulse sample(s). Average combined rate: {total_avg:.0f} B/s.\n{details}",
            "recommendation": "This can be normal for updates, cloud sync, or messaging apps. Review Pulse outbound details if traffic looks unexpected.",
            "data": {"quiet_sample_count": len(quiet_samples), "average_bps": total_avg},
        })

    try:
        ctx.reports.add_section(
            "Quiet Hours Pulse Guard",
            "\n".join(f"- [{f['severity']}] {f['title']}: {f['details']}" for f in findings),
            priority=45,
        )
    except Exception:
        pass

    return {
        "status": "complete",
        "summary": f"Reviewed {len(history)} Pulse history entries.",
        "findings": findings,
    }


def on_pulse_completed(ctx):
    return on_manual_run(ctx)
