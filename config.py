"""
ClearNet - config.py

This file holds the application's core settings, paths, folder setup,
and small utility functions that other modules can safely import.

ClearNet is intended to be a defensive local network awareness tool.
It stores snapshots, reports, plugins, and app data locally.
"""

from __future__ import annotations

import json
import os
import platform
from pathlib import Path
from typing import Any, Dict


# ============================================================
# App Identity
# ============================================================

APP_NAME = "ClearNet"
APP_VERSION = "0.1.0"
APP_AUTHOR = "Michael L Neivandt"
APP_DESCRIPTION = "A defensive network awareness and change-tracking tool."


# ============================================================
# Platform Information
# ============================================================

SYSTEM_NAME = platform.system()
IS_WINDOWS = SYSTEM_NAME.lower() == "windows"
IS_LINUX = SYSTEM_NAME.lower() == "linux"
IS_MACOS = SYSTEM_NAME.lower() == "darwin"


# ============================================================
# Base Paths
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "data"
SNAPSHOT_DIR = DATA_DIR / "snapshots"
REPORT_DIR = DATA_DIR / "reports"
LOG_DIR = DATA_DIR / "logs"

PLUGIN_DIR = BASE_DIR / "plugins"

SETTINGS_FILE = DATA_DIR / "settings.json"
APP_LOG_FILE = LOG_DIR / "ClearNet.log"


# ============================================================
# Default Settings
# ============================================================

DEFAULT_SETTINGS: Dict[str, Any] = {
    "app_name": APP_NAME,
    "app_version": APP_VERSION,

    # Snapshot behaviour
    "auto_snapshot_on_start": True,
    "save_snapshot_on_exit": False,
    "max_snapshots_to_keep": 100,

    # Operating mode / privacy
    "clearnet_mode": "Balanced",

    # Diagnostics
    "default_ping_count": 4,
    "default_ping_timeout_seconds": 3,
    "default_dns_test_domain": "example.com",
    "default_ping_target": "google.com",
    "include_traceroute_in_full_check": True,

    # Public IP checking can be useful, but it requires an external web request.
    # Keep it off by default so the tool works locally and privately first.
    "check_public_ip": False,
    "public_ip_service": "https://api.ipify.org",

    # Optional internet speed test. Disabled by default because it contacts
    # external test servers and can use significant bandwidth.
    "enable_system_speed_test": False,
    "include_speed_test_in_full_check": False,
    "speed_test_provider": "auto",

    # Exposure checks
    "include_listening_ports_in_snapshot": True,
    "flag_common_risky_ports": True,

    # Full Check modules
    "run_profiles_in_full_check": True,
    "run_neighborhood_in_full_check": True,
    "run_pulse_in_full_check": True,
    "run_plugins_in_full_check": True,

    # Pulse behaviour
    "pulse_default_sample_seconds": 10,
    "pulse_include_outbound": True,
    "pulse_save_history": True,

    # Plugin behaviour
    "enable_plugins": True,
    "plugin_timeout_seconds": 30,

    # UI
    "theme": "dark",
    "window_width": 1200,
    "window_height": 760,

    # Reports
    "default_report_format": "markdown",
    "open_reports_folder_after_save": False,
}


# ============================================================
# Common Ports for Local Exposure Awareness
# ============================================================

COMMON_PORT_LABELS: Dict[int, str] = {
    20: "FTP Data",
    21: "FTP Control",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP Server",
    68: "DHCP Client",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    135: "Windows RPC",
    137: "NetBIOS Name Service",
    138: "NetBIOS Datagram",
    139: "NetBIOS Session",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB / Windows File Sharing",
    465: "SMTPS",
    500: "IKE / VPN",
    587: "SMTP Submission",
    631: "IPP / Printing",
    993: "IMAPS",
    995: "POP3S",
    1433: "Microsoft SQL Server",
    1521: "Oracle Database",
    1723: "PPTP VPN",
    1883: "MQTT",
    2049: "NFS",
    2375: "Docker API Unencrypted",
    2376: "Docker API TLS",
    3000: "Development Web Server",
    3306: "MySQL / MariaDB",
    3389: "Remote Desktop Protocol",
    5000: "Development Web Server / Flask",
    5432: "PostgreSQL",
    5555: "Android Debug Bridge",
    5601: "Kibana",
    5900: "VNC",
    6379: "Redis",
    8000: "Development Web Server",
    8080: "HTTP Alternate / Proxy",
    8443: "HTTPS Alternate",
    9000: "Development / Admin Service",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


RISKY_PORTS: Dict[int, str] = {
    21: "FTP can expose file access if misconfigured.",
    22: "SSH should only be exposed intentionally.",
    23: "Telnet is insecure and should generally be disabled.",
    135: "Windows RPC should not be exposed on untrusted networks.",
    139: "NetBIOS should not be exposed on untrusted networks.",
    445: "SMB/File Sharing should not be exposed on public or untrusted networks.",
    1433: "Database services should not usually be exposed locally unless intentional.",
    2375: "Docker API without TLS can be dangerous if reachable.",
    3306: "Database services should not usually be exposed locally unless intentional.",
    3389: "Remote Desktop should only be enabled intentionally and protected.",
    5555: "ADB over TCP can allow device control if exposed.",
    5900: "VNC should only be enabled intentionally and protected.",
    6379: "Redis should not usually be exposed without strict controls.",
    9200: "Elasticsearch should not usually be exposed without strict controls.",
    27017: "MongoDB should not usually be exposed without strict controls.",
}


# ============================================================
# Folder Setup
# ============================================================

def ensure_app_dirs() -> None:
    """
    Create all required ClearNet folders if they do not already exist.
    This should be called once when the app starts.
    """

    folders = [
        DATA_DIR,
        SNAPSHOT_DIR,
        REPORT_DIR,
        LOG_DIR,
        PLUGIN_DIR,
    ]

    for folder in folders:
        folder.mkdir(parents=True, exist_ok=True)


# ============================================================
# Settings Handling
# ============================================================

def load_settings() -> Dict[str, Any]:
    """
    Load user settings from data/settings.json.

    If the settings file does not exist or is invalid, default settings are used.
    Missing keys are automatically filled from DEFAULT_SETTINGS.
    """

    ensure_app_dirs()

    if not SETTINGS_FILE.exists():
        save_settings(DEFAULT_SETTINGS)
        return DEFAULT_SETTINGS.copy()

    try:
        with SETTINGS_FILE.open("r", encoding="utf-8") as file:
            loaded = json.load(file)

        if not isinstance(loaded, dict):
            save_settings(DEFAULT_SETTINGS)
            return DEFAULT_SETTINGS.copy()

        settings = DEFAULT_SETTINGS.copy()
        settings.update(loaded)
        return settings

    except (OSError, json.JSONDecodeError):
        save_settings(DEFAULT_SETTINGS)
        return DEFAULT_SETTINGS.copy()


def save_settings(settings: Dict[str, Any]) -> None:
    """
    Save settings to data/settings.json.
    """

    ensure_app_dirs()

    clean_settings = DEFAULT_SETTINGS.copy()
    clean_settings.update(settings)

    with SETTINGS_FILE.open("w", encoding="utf-8") as file:
        json.dump(clean_settings, file, indent=4, sort_keys=True)


def reset_settings() -> Dict[str, Any]:
    """
    Reset settings back to defaults and return the default settings.
    """

    save_settings(DEFAULT_SETTINGS)
    return DEFAULT_SETTINGS.copy()


# ============================================================
# Path Helpers
# ============================================================

def get_snapshot_path(filename: str) -> Path:
    """
    Return a full path inside the snapshots folder.
    """

    ensure_app_dirs()
    return SNAPSHOT_DIR / filename


def get_report_path(filename: str) -> Path:
    """
    Return a full path inside the reports folder.
    """

    ensure_app_dirs()
    return REPORT_DIR / filename


def get_plugin_path(filename: str) -> Path:
    """
    Return a full path inside the plugins folder.
    """

    ensure_app_dirs()
    return PLUGIN_DIR / filename


# ============================================================
# Utility Helpers
# ============================================================

def get_platform_label() -> str:
    """
    Return a friendly platform label.
    """

    if IS_WINDOWS:
        return "Windows"

    if IS_LINUX:
        return "Linux"

    if IS_MACOS:
        return "macOS"

    return SYSTEM_NAME or "Unknown"


def is_supported_platform() -> bool:
    """
    For early versions, ClearNet will be designed mainly for Windows,
    but the structure allows Linux and macOS support later.
    """

    return IS_WINDOWS or IS_LINUX or IS_MACOS


def get_common_port_label(port: int) -> str:
    """
    Return a friendly label for a known port.
    """

    return COMMON_PORT_LABELS.get(port, "Unknown Service")


def get_risky_port_reason(port: int) -> str | None:
    """
    Return the defensive risk note for a port, if one exists.
    """

    return RISKY_PORTS.get(port)


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    ensure_app_dirs()
    settings = load_settings()

    print(f"{APP_NAME} {APP_VERSION}")
    print(f"Platform: {get_platform_label()}")
    print(f"Base directory: {BASE_DIR}")
    print(f"Data directory: {DATA_DIR}")
    print(f"Snapshot directory: {SNAPSHOT_DIR}")
    print(f"Report directory: {REPORT_DIR}")
    print(f"Plugin directory: {PLUGIN_DIR}")
    print()
    print("Settings loaded:")
    print(json.dumps(settings, indent=4))