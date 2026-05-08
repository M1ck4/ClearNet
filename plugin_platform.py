"""
ClearNet - plugin_platform.py

User-facing plugin capability layer for v2 plugins.

This module gives community plugin authors a richer, safer surface than
"just run arbitrary Python". A plugin context can now expose helpers for:

- creating standard findings
- plugin-owned storage
- safe user-reviewable action requests
- report section contribution
- reusable ClearNet analysis calls
- simple JSON rule packs

These helpers are not a sandbox. They are a clean contract. Plugin authors
can build useful extensions without importing half of ClearNet's codebase,
and users can see what capabilities a plugin requested in plugin.toml.
"""

from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from config import DATA_DIR
from models import (
    PluginFinding,
    PluginPermissionError,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_WARNING,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
    normalize_severity,
    utc_now_iso,
)


def _plain(value: Any) -> Any:
    """Return a JSON-friendly representation of common ClearNet objects."""
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, list):
        return [_plain(item) for item in value]
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    return value


class PluginFindingBuilder:
    """
    Small helper attached as ctx.finding.

    Plugins may either return findings directly, or call:

        ctx.finding.warning("Title", "Details", "Recommendation")

    and return None. The plugin manager will merge the collected findings
    into the final PluginResult.
    """

    def __init__(self) -> None:
        self._findings: List[PluginFinding] = []

    def add(
        self,
        severity: str,
        title: str,
        details: str = "",
        recommendation: str = "",
        data: Optional[Dict[str, Any]] = None,
    ) -> PluginFinding:
        finding = PluginFinding(
            severity=normalize_severity(severity),
            title=str(title),
            details=str(details or ""),
            recommendation=str(recommendation or ""),
            data=dict(data or {}),
            timestamp=utc_now_iso(),
        )
        self._findings.append(finding)
        return finding

    def info(self, title: str, details: str = "", recommendation: str = "", data: Optional[Dict[str, Any]] = None) -> PluginFinding:
        return self.add(SEVERITY_INFO, title, details, recommendation, data)

    def low(self, title: str, details: str = "", recommendation: str = "", data: Optional[Dict[str, Any]] = None) -> PluginFinding:
        return self.add(SEVERITY_LOW, title, details, recommendation, data)

    def warning(self, title: str, details: str = "", recommendation: str = "", data: Optional[Dict[str, Any]] = None) -> PluginFinding:
        return self.add(SEVERITY_WARNING, title, details, recommendation, data)

    def high(self, title: str, details: str = "", recommendation: str = "", data: Optional[Dict[str, Any]] = None) -> PluginFinding:
        return self.add(SEVERITY_HIGH, title, details, recommendation, data)

    def critical(self, title: str, details: str = "", recommendation: str = "", data: Optional[Dict[str, Any]] = None) -> PluginFinding:
        return self.add(SEVERITY_CRITICAL, title, details, recommendation, data)

    def all(self) -> List[PluginFinding]:
        return list(self._findings)


class PluginStorage:
    """Plugin-owned JSON storage under ClearNet's data directory."""

    def __init__(self, plugin_id: str, scopes: List[str]) -> None:
        self.plugin_id = plugin_id
        self._can_read = "storage:read" in scopes or "storage:write" in scopes
        self._can_write = "storage:write" in scopes
        self._dir = DATA_DIR / "plugin_storage"
        self._path = self._dir / f"{plugin_id}.json"

    def _require_read(self) -> None:
        if not self._can_read:
            raise PluginPermissionError("Plugin storage read requires scope 'storage:read'.")

    def _require_write(self) -> None:
        if not self._can_write:
            raise PluginPermissionError("Plugin storage write requires scope 'storage:write'.")

    def _load(self) -> Dict[str, Any]:
        self._require_read()
        if not self._path.is_file():
            return {}
        try:
            with self._path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
            return dict(data) if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save(self, data: Dict[str, Any]) -> None:
        self._require_write()
        self._dir.mkdir(parents=True, exist_ok=True)
        with self._path.open("w", encoding="utf-8") as fh:
            json.dump(_plain(data), fh, indent=2, sort_keys=True)

    def get(self, key: str, default: Any = None) -> Any:
        return self._load().get(str(key), default)

    def set(self, key: str, value: Any) -> None:
        data = self._load() if self._path.is_file() else {}
        data[str(key)] = _plain(value)
        self._save(data)

    def delete(self, key: str) -> None:
        data = self._load()
        data.pop(str(key), None)
        self._save(data)

    def all(self) -> Dict[str, Any]:
        return self._load()

    def keys(self) -> List[str]:
        return sorted(self._load().keys())


class PluginReportBuilder:
    """Collect report sections contributed by a plugin."""

    def __init__(self, scopes: List[str]) -> None:
        self._enabled = "reports:write" in scopes
        self._sections: List[Dict[str, Any]] = []

    def _require_write(self) -> None:
        if not self._enabled:
            raise PluginPermissionError("Adding report sections requires scope 'reports:write'.")

    def add_section(self, title: str, body: str, priority: int = 50) -> Dict[str, Any]:
        self._require_write()
        section = {"title": str(title), "body": str(body), "priority": int(priority)}
        self._sections.append(section)
        return section

    def add_recommendation(self, title: str, details: str) -> Dict[str, Any]:
        self._require_write()
        section = {
            "title": f"Recommendation: {title}",
            "body": str(details),
            "priority": 30,
        }
        self._sections.append(section)
        return section

    def sections(self) -> List[Dict[str, Any]]:
        return list(self._sections)


class SafeActionRequests:
    """
    Collect user-reviewable action requests.

    These methods do not change the system. They create structured requests
    that ClearNet can display to the user. This keeps plugins advisory by
    default while still letting them guide practical next steps.
    """

    def __init__(self, scopes: List[str]) -> None:
        self._enabled = "actions:request" in scopes
        self._requests: List[Dict[str, Any]] = []

    def _require(self) -> None:
        if not self._enabled:
            raise PluginPermissionError("Action requests require scope 'actions:request'.")

    def request(self, title: str, details: str, action_type: str = "review", data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self._require()
        item = {
            "title": str(title),
            "details": str(details or ""),
            "action_type": str(action_type or "review"),
            "data": _plain(data or {}),
            "created_at": utc_now_iso(),
        }
        self._requests.append(item)
        return item

    def open_path(self, path: str, title: str = "Open file location") -> Dict[str, Any]:
        return self.request(title, f"Open this path for review: {path}", "open_path", {"path": path})

    def review_setting(self, setting_name: str, details: str) -> Dict[str, Any]:
        return self.request(f"Review setting: {setting_name}", details, "review_setting", {"setting": setting_name})

    def all(self) -> List[Dict[str, Any]]:
        return list(self._requests)


class AnalysisToolkit:
    """Reusable ClearNet analysis helpers for plugins."""

    def __init__(self, scopes: List[str]) -> None:
        self._enabled = "analysis:run" in scopes

    def _require(self) -> None:
        if not self._enabled:
            raise PluginPermissionError("Analysis helpers require scope 'analysis:run'.")

    def latest_exposure(self) -> List[Any]:
        self._require()
        from snapshot_engine import get_latest_snapshot
        from exposure import analyze_exposure
        snapshot = get_latest_snapshot()
        return list(analyze_exposure(snapshot)) if snapshot else []

    def latest_changes(self) -> List[Any]:
        self._require()
        from snapshot_engine import list_snapshot_files, load_snapshot
        from compare_engine import compare_snapshots
        files = list_snapshot_files()
        if len(files) < 2:
            return []
        old = load_snapshot(files[-2])
        new = load_snapshot(files[-1])
        return list(compare_snapshots(old, new)) if old and new else []

    def classify_port(self, port: int) -> Dict[str, Any]:
        self._require()
        common = {
            22: ("SSH", "Remote shell / administration"),
            53: ("DNS", "Domain name service"),
            80: ("HTTP", "Web server"),
            443: ("HTTPS", "Secure web server"),
            445: ("SMB", "Windows file sharing"),
            3389: ("RDP", "Windows Remote Desktop"),
            5900: ("VNC", "Remote desktop / screen sharing"),
            8080: ("HTTP alternate", "Development or proxy web service"),
        }
        label, meaning = common.get(int(port), ("Unknown", "No built-in classification."))
        return {"port": int(port), "label": label, "meaning": meaning}

    def suspicious_process_path(self, path: str) -> Dict[str, Any]:
        self._require()
        text = (path or "").lower().replace("\\", "/")
        hints: List[str] = []
        for marker in ["/temp/", "/tmp/", "/downloads/", "/appdata/roaming/", "/appdata/local/temp/"]:
            if marker in text:
                hints.append(f"Runs from user-writable or temporary path: {marker}")
        return {"path": path, "suspicious": bool(hints), "hints": hints}


class RulePackRunner:
    """Run simple JSON rule packs from a plugin's rules/ folder."""

    def __init__(self, plugin_dir: Path, scopes: List[str]) -> None:
        self.plugin_dir = Path(plugin_dir)
        self._enabled = "rules:read" in scopes

    def _require(self) -> None:
        if not self._enabled:
            raise PluginPermissionError("Rule-pack access requires scope 'rules:read'.")

    def run(self, snapshot: Any = None) -> List[PluginFinding]:
        self._require()
        if snapshot is None:
            from snapshot_engine import get_latest_snapshot
            snapshot = get_latest_snapshot()
        if snapshot is None:
            return []

        rules_dir = self.plugin_dir / "rules"
        if not rules_dir.is_dir():
            return []

        findings: List[PluginFinding] = []
        for path in sorted(rules_dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            for rule in data.get("rules", []) if isinstance(data, dict) else []:
                if isinstance(rule, dict):
                    findings.extend(self._apply_rule(rule, snapshot))
        return findings

    def _apply_rule(self, rule: Dict[str, Any], snapshot: Any) -> List[PluginFinding]:
        when = rule.get("when", {}) if isinstance(rule.get("when", {}), dict) else {}
        findings: List[PluginFinding] = []
        ports = list(getattr(snapshot, "listening_ports", []) or [])
        for lp in ports:
            if not self._match_port_rule(when, lp):
                continue
            findings.append(PluginFinding(
                severity=normalize_severity(str(rule.get("severity", "info"))),
                title=str(rule.get("title", "Rule matched")),
                details=str(rule.get("details", "A rule matched the current snapshot.")),
                recommendation=str(rule.get("recommendation", "Review this finding.")),
                data={
                    "rule_id": rule.get("id", ""),
                    "port": getattr(lp, "port", None),
                    "process_name": getattr(lp, "process_name", ""),
                    "local_address": getattr(lp, "local_address", ""),
                },
                timestamp=utc_now_iso(),
            ))
        return findings

    def _match_port_rule(self, when: Dict[str, Any], lp: Any) -> bool:
        port = when.get("port")
        if port not in (None, ""):
            try:
                if int(getattr(lp, "port", 0)) != int(port):
                    return False
            except Exception:
                return False

        ports = when.get("ports")
        if isinstance(ports, list) and ports:
            try:
                if int(getattr(lp, "port", 0)) not in {int(p) for p in ports}:
                    return False
            except Exception:
                return False

        address = str(when.get("local_address", "") or "").strip()
        if address and str(getattr(lp, "local_address", "") or "") != address:
            return False

        process_contains = str(when.get("process_name_contains", "") or "").lower().strip()
        if process_contains:
            if process_contains not in str(getattr(lp, "process_name", "") or "").lower():
                return False

        path_contains = str(when.get("path_contains", "") or "").lower().strip()
        if path_contains:
            if path_contains not in str(getattr(lp, "executable_path", "") or "").lower():
                return False

        return True
