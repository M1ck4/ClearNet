"""
ClearNet - plugin_manager.py

This module is ClearNet's plugin system. It supports the v2 folder-based
plugin format only. Legacy single-file .py plugins are intentionally
ignored and can no longer be installed or run.

A v2 plugin is a folder under plugins/ containing:

                    plugin.toml    authoritative manifest, parsed
                                   without executing plugin code
                    plugin.py      code with on_<event>(ctx) handlers
                    indicators/    optional knowledge-base data
                    README.md      optional human documentation

Only v2 folders are discovered, listed, scanned, installed, and run.

Lifecycle:

    list_installed_plugins()
    validate_plugin_package(path)       inspect WITHOUT installing
    install_plugin_from_zip(path)
    install_plugin_from_folder(path)
    install_plugin_from_file(py_path)   compatibility stub; rejects .py plugins
    enable_plugin(plugin_id)
    disable_plugin(plugin_id)
    uninstall_plugin(plugin_id)

The registry (installed.json) lives inside PLUGIN_DIR. Copying the
plugins folder copies the install state.

Important honesty note:

    Plugins are local Python. The data layer scopes provide a clear
    contract and surface errors when plugins exceed their declared
    capabilities, but they are NOT a security sandbox. Only install
    plugins from sources you trust.
"""

from __future__ import annotations

import builtins
import importlib.util
import re
import queue
import threading
import json
import shutil
import sys
import tempfile
import traceback
import zipfile
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, Dict, List, Optional, Tuple

from config import (
    BASE_DIR,
    DATA_DIR,
    PLUGIN_DIR,
    REPORT_DIR,
    SNAPSHOT_DIR,
    load_settings,
    ensure_app_dirs,
)

from models import (
    NetworkSnapshot,
    PluginCapabilities,
    PluginFinding,
    PluginInstallResult,
    PluginManifest,
    PluginManifestError,
    PluginMetadata,
    PluginResult,
    PluginValidationResult,
    InstalledPluginInfo,
    ThreatFinding,
    PLUGIN_API_VERSION,
    PLUGIN_STATUS_OK,
    PLUGIN_STATUS_DISABLED,
    PLUGIN_STATUS_INVALID,
    PLUGIN_STATUS_LOAD_FAILED,
    PLUGIN_STATUS_NEEDS_REVIEW,
    SEVERITY_INFO,
    VALID_PLUGIN_EVENTS,
    VALID_PLUGIN_SCOPES,
    normalize_severity,
    utc_now_iso,
)

from plugin_data import build_plugin_data_layer
from plugin_platform import (
    AnalysisToolkit,
    PluginFindingBuilder,
    PluginReportBuilder,
    PluginStorage,
    RulePackRunner,
    SafeActionRequests,
)
from plugin_security import (
    append_plugin_audit_event,
    plugin_security_report_to_text,
    read_security_report,
    scan_plugin_path,
    calculate_plugin_hash,
    write_security_report,
)



# ============================================================
# Runtime guardrails (soft security)
# ============================================================
#
# These controls are not a sandbox. They are runtime visibility and soft
# enforcement layers for plugin execution. They help stop accidental misuse
# and low-effort malicious plugins, while hash locking and static review remain
# the primary gate before a plugin is loaded.

# Runtime attribution is intentionally thread-local. This avoids misattributing
# normal ClearNet host activity to a plugin running in another thread. A plugin
# that spawns its own thread may escape this attribution, so plugin_security.py
# flags thread-spawning APIs for review. sys.path/sys.modules mutation is also
# treated as a critical static finding because it can poison future imports.
_PLUGIN_RUNTIME = threading.local()
_AUDIT_HOOK_INSTALLED = False

_BLOCKED_IMPORTS_NETWORK = {
    "socket", "requests", "urllib", "urllib.request", "http", "http.client",
    "ftplib", "smtplib", "imaplib", "poplib", "paramiko", "telnetlib",
    "websocket", "aiohttp", "httpx",
}

_BLOCKED_IMPORTS_PROCESS = {
    "subprocess", "multiprocessing", "pty", "asyncio.subprocess",
}

_BLOCKED_IMPORTS_SYSTEM = {
    "ctypes", "winreg",
}

_AUDIT_EVENTS_OF_INTEREST = {
    "subprocess.Popen",
    "os.system",
    "os.exec",
    "os.spawn",
    "os.posix_spawn",
    "compile",
    "exec",
    "import",
    "socket.connect",
    "socket.__new__",
    "urllib.Request",
    "open",
    "sys.addaudithook",
    "ctypes.dlopen",
    "ctypes.dlsym",
    "winreg.CreateKey",
    "winreg.OpenKey",
    "winreg.SetValue",
    "winreg.DeleteKey",
}


def _runtime_caps(manifest: PluginManifest) -> Dict[str, bool]:
    caps = manifest.capabilities
    return {
        "network": bool(getattr(caps, "network_access", False) or getattr(caps, "internet_access", False)),
        "commands": bool(getattr(caps, "system_commands", False)),
        "filesystem_reads": bool(getattr(caps, "filesystem_reads", False)),
        "filesystem_writes": bool(getattr(caps, "filesystem_writes", False)),
        "requires_admin": bool(getattr(caps, "requires_admin", False)),
    }


def _set_runtime_plugin(plugin_id: str, manifest: PluginManifest, phase: str) -> None:
    _PLUGIN_RUNTIME.plugin_id = plugin_id
    _PLUGIN_RUNTIME.manifest = manifest
    _PLUGIN_RUNTIME.phase = phase


def _clear_runtime_plugin() -> None:
    _PLUGIN_RUNTIME.plugin_id = ""
    _PLUGIN_RUNTIME.manifest = None
    _PLUGIN_RUNTIME.phase = ""


def _current_runtime_manifest() -> Optional[PluginManifest]:
    return getattr(_PLUGIN_RUNTIME, "manifest", None)


def _current_runtime_plugin_id() -> str:
    return str(getattr(_PLUGIN_RUNTIME, "plugin_id", "") or "")


def _audit_hook(event: str, args: Any) -> None:
    """
    PEP 578 audit hook.

    This sees runtime actions even if a plugin hid strings from static review.
    It only acts when ClearNet has marked the current thread as running plugin
    code. Outside plugin execution/loading it is passive.
    """

    manifest = _current_runtime_manifest()
    plugin_id = _current_runtime_plugin_id()

    if not manifest or not plugin_id:
        return

    if event not in _AUDIT_EVENTS_OF_INTEREST:
        return

    caps = _runtime_caps(manifest)
    details = {
        "event": event,
        "args": repr(args)[:1000],
        "phase": str(getattr(_PLUGIN_RUNTIME, "phase", "")),
    }

    try:
        append_plugin_audit_event("runtime_audit", plugin_id, details)
    except Exception:
        pass

    # Block high-impact runtime actions unless the manifest declares them.
    if event in {"subprocess.Popen", "os.system", "os.posix_spawn"} and not caps["commands"]:
        raise PermissionError(
            f"Plugin '{plugin_id}' attempted {event}, but system_commands=true is not declared."
        )

    if (event.startswith("socket.") or event == "urllib.Request") and not caps["network"]:
        raise PermissionError(
            f"Plugin '{plugin_id}' attempted network activity ({event}), but network/internet access is not declared."
        )

    if event in {"compile", "exec"} and not caps["commands"]:
        raise PermissionError(
            f"Plugin '{plugin_id}' attempted dynamic code execution ({event}), but system_commands=true is not declared."
        )

    # File audit events are noisy. Enforce writes only when the mode is obvious.
    if event == "open" and not caps["filesystem_writes"]:
        try:
            mode = ""
            if isinstance(args, tuple) and len(args) >= 2:
                mode = str(args[1] or "")
            if any(flag in mode for flag in ("w", "a", "x", "+")):
                raise PermissionError(
                    f"Plugin '{plugin_id}' attempted file write mode '{mode}', but filesystem_writes=true is not declared."
                )
        except PermissionError:
            raise
        except Exception:
            pass

    if event.startswith("ctypes.") and not caps["commands"]:
        raise PermissionError(
            f"Plugin '{plugin_id}' attempted native API access ({event}), but system_commands=true is not declared."
        )

    if event.startswith("winreg.") and not caps["commands"]:
        raise PermissionError(
            f"Plugin '{plugin_id}' attempted registry access ({event}), but system_commands=true is not declared."
        )


def ensure_plugin_audit_hook() -> None:
    """
    Install the global audit hook once.

    Audit hooks cannot be removed. This hook is intentionally passive except
    while a plugin is being loaded or run in the current thread.
    """

    global _AUDIT_HOOK_INSTALLED

    if _AUDIT_HOOK_INSTALLED:
        return

    try:
        sys.addaudithook(_audit_hook)
        _AUDIT_HOOK_INSTALLED = True
    except Exception:
        # Some embedded runtimes may not allow this. Static scanning and hash
        # gating still remain in place.
        _AUDIT_HOOK_INSTALLED = False


def _guarded_import_factory(manifest: PluginManifest):
    # Deprecated in-process import-jail helper.
    # Do not use in the GUI process because replacing builtins.__import__
    # is global and can break the ClearNet host.
    original_import = builtins.__import__
    caps = _runtime_caps(manifest)
    plugin_id = manifest.plugin_id

    def guarded_import(name: str, globals=None, locals=None, fromlist=(), level: int = 0):
        root = str(name or "").split(".")[0]
        full = str(name or "")

        if not caps["network"] and (root in _BLOCKED_IMPORTS_NETWORK or full in _BLOCKED_IMPORTS_NETWORK):
            raise PermissionError(
                f"Plugin '{plugin_id}' attempted to import '{name}', but network/internet access is not declared."
            )

        if not caps["commands"] and (root in _BLOCKED_IMPORTS_PROCESS or full in _BLOCKED_IMPORTS_PROCESS):
            raise PermissionError(
                f"Plugin '{plugin_id}' attempted to import '{name}', but system_commands=true is not declared."
            )

        if not caps["commands"] and (root in _BLOCKED_IMPORTS_SYSTEM or full in _BLOCKED_IMPORTS_SYSTEM):
            raise PermissionError(
                f"Plugin '{plugin_id}' attempted to import '{name}', but system_commands=true is not declared."
            )

        return original_import(name, globals, locals, fromlist, level)

    return original_import, guarded_import


class _PluginRuntimeGuard:
    """
    Soft runtime boundary for plugin loading/execution.

    Important design note:
    ClearNet no longer monkey-patches builtins.__import__ here. That approach
    is global to the whole Python process, so it can accidentally block
    CustomTkinter/Tkinter or other ClearNet host imports while a plugin is
    running. In-process import jailing is too blunt for a GUI application.

    This guard now provides thread-local attribution for the PEP 578 audit hook.
    Static scanning still flags forbidden imports before enable/run. Runtime
    audit enforcement still blocks high-impact events such as subprocess,
    os.system, socket activity, file writes, ctypes, winreg, compile, and exec
    when the plugin did not declare the matching capability.

    True import jailing should be done in a separate plugin subprocess.
    """

    def __init__(self, manifest: PluginManifest, phase: str) -> None:
        self.manifest = manifest
        self.phase = phase

    def __enter__(self):
        ensure_plugin_audit_hook()
        _set_runtime_plugin(self.manifest.plugin_id, self.manifest, self.phase)
        return self

    def __exit__(self, exc_type, exc, tb):
        _clear_runtime_plugin()
        return False

# ============================================================
# TOML parsing (Python 3.11+ stdlib, fallback to tomli, else None)
# ============================================================

try:
    import tomllib as _toml  # type: ignore
    _TOML_AVAILABLE = True
    _TOML_LOAD_MODE = "rb"
except ImportError:
    try:
        import tomli as _toml  # type: ignore
        _TOML_AVAILABLE = True
        _TOML_LOAD_MODE = "rb"
    except ImportError:
        _toml = None  # type: ignore
        _TOML_AVAILABLE = False
        _TOML_LOAD_MODE = "rb"


# ============================================================
# Constants
# ============================================================

# Filenames inside a v2 plugin folder.
MANIFEST_FILENAME = "plugin.toml"
PLUGIN_MAIN_FILENAME = "plugin.py"
PLUGIN_EXECUTION_TIMEOUT_SECONDS = 30

# Registry that tracks installed plugins and their enabled state.
REGISTRY_FILENAME = "installed.json"

# Maximum number of files we'll extract from a plugin zip. Defensive
# against a malicious or malformed zip.
ZIP_MAX_FILES = 1000

# Maximum total bytes we'll extract from a plugin zip.
ZIP_MAX_TOTAL_BYTES = 50 * 1024 * 1024  # 50 MB


# ============================================================
# Internal Containers
# ============================================================

@dataclass
class LoadedPlugin:
    """
    Internal wrapper for a loaded plugin module.

    For v2 plugins, ``manifest`` is the parsed plugin.toml. The
    ``is_legacy`` flag remains only for compatibility with older registry
    records and is always False for loadable plugins.
    """

    metadata: PluginMetadata
    manifest: PluginManifest
    module: ModuleType
    path: Path
    is_legacy: bool


# ============================================================
# Folder & Discovery
# ============================================================

def ensure_plugin_folder() -> None:
    """
    Make sure the plugins folder exists.
    """

    ensure_app_dirs()
    PLUGIN_DIR.mkdir(parents=True, exist_ok=True)


def is_legacy_plugin_file(path: Path) -> bool:
    """
    Legacy single-file .py plugins are no longer supported.

    This compatibility helper always returns False so old .py files in
    the plugins folder are ignored instead of discovered or run.
    """

    return False


def is_v2_plugin_folder(path: Path) -> bool:
    """
    Return True if a path looks like a v2 folder-based plugin.
    """

    if not path.is_dir():
        return False

    if path.name.startswith("_") or path.name.startswith("."):
        return False

    if path.name == "__pycache__":
        return False

    return (path / MANIFEST_FILENAME).is_file()


def list_legacy_plugin_files() -> List[Path]:
    """
    Legacy single-file .py plugins are no longer supported.
    """

    ensure_plugin_folder()
    return []


def list_v2_plugin_folders() -> List[Path]:
    """
    Return v2 folder-based plugins from the plugins folder.
    """

    ensure_plugin_folder()

    folders = [
        path for path in PLUGIN_DIR.iterdir()
        if is_v2_plugin_folder(path)
    ]

    folders.sort(key=lambda item: item.name.lower())
    return folders


def list_plugin_files() -> List[Path]:
    """
    Backwards-compatible helper. Legacy .py plugins are no longer
    supported, so this returns an empty list.
    """

    return []


# ============================================================
# Manifest Parsing (v2)
# ============================================================

def parse_plugin_manifest(manifest_path: Path) -> PluginManifest:
    """
    Read and validate a plugin.toml file. Returns a PluginManifest.

    Raises PluginManifestError on any parsing or validation problem.
    Does NOT execute any plugin code.
    """

    if not _TOML_AVAILABLE:
        raise PluginManifestError(
            "TOML support is not available. Python 3.11+ provides tomllib "
            "in the standard library, or install 'tomli'. v2 folder plugins "
            "cannot be loaded without it; v1 single-file plugins still work."
        )

    if not manifest_path.is_file():
        raise PluginManifestError(f"Manifest not found: {manifest_path}")

    try:
        with manifest_path.open(_TOML_LOAD_MODE) as fh:
            raw = _toml.load(fh)  # type: ignore[union-attr]
    except Exception as exc:
        raise PluginManifestError(
            f"Could not parse {manifest_path}: {exc}"
        ) from exc

    if not isinstance(raw, dict):
        raise PluginManifestError(
            f"Manifest at {manifest_path} did not parse to a table."
        )

    plugin_section = raw.get("plugin")
    if not isinstance(plugin_section, dict):
        raise PluginManifestError(
            f"Manifest is missing the [plugin] section."
        )

    # Required identity fields.
    plugin_id = str(plugin_section.get("id", "")).strip()
    if not plugin_id:
        raise PluginManifestError(
            "Manifest [plugin] section is missing 'id'."
        )

    if not _is_valid_plugin_id(plugin_id):
        raise PluginManifestError(
            f"Invalid plugin id '{plugin_id}'. Plugin ids must be "
            "lowercase letters, digits, and underscores, and must start "
            "with a letter."
        )

    name = str(plugin_section.get("name", plugin_id)).strip()
    version = str(plugin_section.get("version", "")).strip()
    author = str(plugin_section.get("author", "")).strip()
    description = str(plugin_section.get("description", "")).strip()
    category = str(plugin_section.get("category", "Utilities")).strip() or "Utilities"
    risk_level = str(plugin_section.get("risk_level", "low")).strip().lower() or "low"

    # api_version is optional; defaults to current.
    try:
        api_version = int(plugin_section.get("api_version", PLUGIN_API_VERSION))
    except (TypeError, ValueError):
        raise PluginManifestError(
            "Manifest [plugin].api_version must be an integer."
        )

    # Capabilities.
    cap_section = raw.get("capabilities", {})
    if not isinstance(cap_section, dict):
        raise PluginManifestError(
            "Manifest [capabilities] section must be a table."
        )

    raw_scopes = cap_section.get("scopes", [])
    if not isinstance(raw_scopes, list):
        raise PluginManifestError(
            "[capabilities].scopes must be a list of strings."
        )

    scopes: List[str] = []
    for scope in raw_scopes:
        if not isinstance(scope, str):
            raise PluginManifestError(
                "Every entry in [capabilities].scopes must be a string."
            )
        scopes.append(scope.strip().lower())

    raw_events = cap_section.get("events", [])
    if not isinstance(raw_events, list):
        raise PluginManifestError(
            "[capabilities].events must be a list of strings."
        )

    events: List[str] = []
    for event in raw_events:
        if not isinstance(event, str):
            raise PluginManifestError(
                "Every entry in [capabilities].events must be a string."
            )
        events.append(event.strip().lower())

    network_access = bool(cap_section.get("network_access", False))
    filesystem_writes = bool(cap_section.get("filesystem_writes", False))
    filesystem_reads = bool(cap_section.get("filesystem_reads", False))
    system_commands = bool(cap_section.get("system_commands", False))
    requires_admin = bool(cap_section.get("requires_admin", False))
    internet_access = bool(cap_section.get("internet_access", network_access))

    capabilities = PluginCapabilities(
        scopes=scopes,
        events=events,
        network_access=network_access,
        filesystem_writes=filesystem_writes,
        filesystem_reads=filesystem_reads,
        system_commands=system_commands,
        requires_admin=requires_admin,
        internet_access=internet_access,
    )

    raw_settings_schema = raw.get("settings", {})
    if raw_settings_schema is None:
        raw_settings_schema = {}
    if not isinstance(raw_settings_schema, dict):
        raise PluginManifestError("Manifest [settings] section must be a table if present.")

    return PluginManifest(
        plugin_id=plugin_id,
        name=name,
        version=version,
        author=author,
        description=description,
        category=category,
        risk_level=risk_level,
        api_version=api_version,
        capabilities=capabilities,
        settings_schema=dict(raw_settings_schema),
        source_path=str(manifest_path),
    )


def _is_valid_plugin_id(plugin_id: str) -> bool:
    """
    True if a plugin id is a safe folder name and a sane identifier.
    """

    if not plugin_id:
        return False

    if not plugin_id[0].isalpha():
        return False

    for char in plugin_id:
        if not (char.isalnum() or char == "_"):
            return False

    if len(plugin_id) > 64:
        return False

    return True


# ============================================================
# Module Loading
# ============================================================

def _load_module_from_path(module_name: str, path: Path, manifest: Optional[PluginManifest] = None) -> Optional[ModuleType]:
    """
    Internal helper: import a Python module from a file path. Returns
    None on any failure.
    """

    try:
        spec = importlib.util.spec_from_file_location(module_name, path)

        if spec is None or spec.loader is None:
            return None

        module = importlib.util.module_from_spec(spec)

        # For v2 folder plugins, register the module under its module
        # name so that any 'import .submodule' style imports inside the
        # plugin can find sibling files. We unregister in unload paths.
        sys.modules[module_name] = module

        try:
            if manifest is not None:
                with _PluginRuntimeGuard(manifest, phase="load"):
                    spec.loader.exec_module(module)
            else:
                spec.loader.exec_module(module)
            return module
        except Exception as exc:
            sys.modules.pop(module_name, None)
            try:
                append_plugin_audit_event(
                    "load_blocked_or_failed",
                    getattr(manifest, "plugin_id", module_name) if manifest is not None else module_name,
                    {"error": str(exc), "module": module_name},
                )
            except Exception:
                pass
            return None

    except Exception:
        return None


def load_legacy_plugin_module(path: Path) -> Optional[ModuleType]:
    """
    Load a v1 single-file plugin.
    """

    module_name = f"ClearNet_plugin_{path.stem}"
    return _load_module_from_path(module_name, path)


def load_v2_plugin_module(plugin_dir: Path, plugin_id: str, manifest: Optional[PluginManifest] = None) -> Optional[ModuleType]:
    """
    Load the plugin.py file from a v2 plugin folder.
    """

    plugin_py = plugin_dir / PLUGIN_MAIN_FILENAME
    if not plugin_py.is_file():
        return None

    module_name = f"ClearNet_plugin_v2_{plugin_id}"
    return _load_module_from_path(module_name, plugin_py, manifest=manifest)


def plugin_has_run_function(module: ModuleType) -> bool:
    """
    Check whether a v1 plugin module has a callable run(context).
    """

    run_func = getattr(module, "run", None)
    return callable(run_func)


def v2_plugin_handler_for(module: ModuleType, event: str) -> Optional[Any]:
    """
    Return the handler function on a v2 plugin module for the given
    event, or None if no callable handler is defined.

    Convention: event 'manual_run' maps to ``on_manual_run(ctx)``.
    """

    event_clean = (event or "").strip().lower()
    if not event_clean:
        return None

    handler_name = f"on_{event_clean}"
    handler = getattr(module, handler_name, None)

    if callable(handler):
        return handler

    return None


# ============================================================
# Synthesised v1 Manifest (for unified handling)
# ============================================================

def _synthesise_legacy_manifest(module: ModuleType, path: Path) -> PluginManifest:
    """
    Build a PluginManifest from a v1 plugin's module-level constants.

    Legacy plugins predate the scope system, so they are granted no
    scopes by default. This is intentional: a v1 plugin uses the
    legacy dict-style context, not the scoped data layer.
    """

    name = str(getattr(module, "PLUGIN_NAME", path.stem))
    description = str(getattr(module, "PLUGIN_DESCRIPTION", ""))
    version = str(getattr(module, "PLUGIN_VERSION", ""))
    author = str(getattr(module, "PLUGIN_AUTHOR", ""))

    return PluginManifest(
        plugin_id=path.stem,
        name=name,
        version=version,
        author=author,
        description=description,
        category="Legacy",
        risk_level="unknown",
        api_version=0,  # Legacy
        capabilities=PluginCapabilities(),
        source_path=str(path),
    )


def _legacy_metadata(manifest: PluginManifest, path: Path) -> PluginMetadata:
    """
    Build a v1-style PluginMetadata from a manifest.
    """

    return PluginMetadata(
        name=manifest.name,
        description=manifest.description,
        version=manifest.version,
        author=manifest.author,
        filename=path.name,
        enabled=True,
    )


def get_plugin_metadata(module: ModuleType, path: Path) -> PluginMetadata:
    """
    BACKWARDS COMPATIBLE: extract v1-style metadata from a module.
    """

    manifest = _synthesise_legacy_manifest(module, path)
    return _legacy_metadata(manifest, path)


# ============================================================
# Unified Loading
# ============================================================

def load_legacy_plugin(path: Path) -> Optional[LoadedPlugin]:
    """
    Legacy single-file plugins are no longer supported.
    """

    return None


def load_v2_plugin(plugin_dir: Path) -> Optional[LoadedPlugin]:
    """
    Load one v2 folder-based plugin.
    """

    manifest_path = plugin_dir / MANIFEST_FILENAME

    try:
        manifest = parse_plugin_manifest(manifest_path)
    except PluginManifestError:
        return None

    module = load_v2_plugin_module(plugin_dir, manifest.plugin_id, manifest=manifest)

    if module is None:
        return None

    metadata = PluginMetadata(
        name=manifest.name,
        description=manifest.description,
        version=manifest.version,
        author=manifest.author,
        filename=plugin_dir.name,
        enabled=True,
    )

    return LoadedPlugin(
        metadata=metadata,
        manifest=manifest,
        module=module,
        path=plugin_dir,
        is_legacy=False,
    )


# Kept for backwards compatibility with any external code that imports
# the old name.
def load_plugin(path: Path) -> Optional[LoadedPlugin]:
    """
    Backwards-compatible helper. Legacy .py plugins are no longer
    supported, so this never loads a plugin.
    """

    return None


def load_plugins() -> List[LoadedPlugin]:
    """
    Load every enabled v2 plugin currently installed and enabled.

    Disabled plugins are skipped. The plugin system being globally
    disabled in settings (enable_plugins=False) returns an empty list.
    """

    settings = load_settings()

    if not settings.get("enable_plugins", True):
        return []

    registry = _read_registry()
    plugins: List[LoadedPlugin] = []

    # Legacy .py plugins are intentionally ignored in v2-only mode.
    for path in list_legacy_plugin_files():
        plugin_id = path.stem

        # Auto-register legacy plugins that aren't in the registry yet.
        # They default to enabled.
        if plugin_id not in registry:
            _registry_record(registry, plugin_id, {
                "enabled": False,
                "installed_at": utc_now_iso(),
                "version": "",
                "is_legacy": True,
                "trusted": False,
                "note": "Auto-discovered plugin, disabled by default for safety.",
            })

        if not registry.get(plugin_id, {}).get("enabled", False):
            continue

        hash_status = get_plugin_hash_status(plugin_id)
        if hash_status.get("changed_since_scan") or hash_status.get("needs_review"):
            continue

        loaded = load_legacy_plugin(path)
        if loaded is not None:
            plugins.append(loaded)

    # v2 folder plugins.
    for plugin_dir in list_v2_plugin_folders():
        plugin_id = plugin_dir.name

        if plugin_id not in registry:
            # Try to read the version from the manifest before registering.
            try:
                m = parse_plugin_manifest(plugin_dir / MANIFEST_FILENAME)
                version = m.version
            except PluginManifestError:
                version = ""

            _registry_record(registry, plugin_id, {
                "enabled": False,
                "installed_at": utc_now_iso(),
                "version": version,
                "is_legacy": False,
                "trusted": False,
                "note": "Auto-discovered plugin, disabled by default for safety.",
            })

        if not registry.get(plugin_id, {}).get("enabled", False):
            continue

        hash_status = get_plugin_hash_status(plugin_id)
        if hash_status.get("changed_since_scan") or hash_status.get("needs_review"):
            continue

        loaded = load_v2_plugin(plugin_dir)
        if loaded is not None:
            plugins.append(loaded)

    _write_registry(registry)
    return plugins


def list_plugin_metadata() -> List[PluginMetadata]:
    """
    BACKWARDS COMPATIBLE: return v1-style metadata for every loadable
    plugin. Used by the GUI's existing "available plugins" view.
    """

    return [plugin.metadata for plugin in load_plugins()]


# ============================================================
# Plugin Context
# ============================================================

@dataclass
class PluginContext:
    """
    Context object passed to v2 plugin event handlers.

    Available attributes:

        data        scoped read-only PluginDataLayer
        finding     standard finding builder; e.g. ctx.finding.warning(...)
        storage     plugin-owned JSON storage when storage scopes are declared
        reports     report section builder when reports:write is declared
        actions     user-reviewable action requests when actions:request is declared
        analysis    reusable ClearNet analysis helpers when analysis:run is declared
        rules       simple JSON rule-pack runner when rules:read is declared
        event       the event name being dispatched
        payload     event-specific payload
        plugin_dir  Path to the plugin's own folder
        manifest    the plugin's PluginManifest
        settings    a dict of ClearNet user settings (read-only copy)
        now         UTC timestamp string at dispatch time
        logger      simple logger function: logger("message", level=...)
    """

    data: Any
    finding: Any
    storage: Any
    reports: Any
    actions: Any
    analysis: Any
    rules: Any
    event: str
    payload: Any
    plugin_dir: Path
    manifest: PluginManifest
    settings: Dict[str, Any]
    now: str
    logger: Any


def _build_v2_context(
    plugin: LoadedPlugin,
    event: str,
    payload: Any,
) -> PluginContext:
    """
    Construct a PluginContext for a v2 plugin handler call.
    """

    data_layer = build_plugin_data_layer(plugin.manifest.capabilities.scopes)

    settings = load_settings()

    def _log(message: str, level: str = "info") -> None:
        # Simple stderr logger; can be replaced with a proper sink later.
        prefix = f"[plugin:{plugin.manifest.plugin_id}:{level}]"
        try:
            print(f"{prefix} {message}")
        except Exception:
            pass

    scopes = list(plugin.manifest.capabilities.scopes or [])

    return PluginContext(
        data=data_layer,
        finding=PluginFindingBuilder(),
        storage=PluginStorage(plugin.manifest.plugin_id, scopes),
        reports=PluginReportBuilder(scopes),
        actions=SafeActionRequests(scopes),
        analysis=AnalysisToolkit(scopes),
        rules=RulePackRunner(plugin.path, scopes),
        event=event,
        payload=payload,
        plugin_dir=plugin.path,
        manifest=plugin.manifest,
        settings=dict(settings) if isinstance(settings, dict) else {},
        now=utc_now_iso(),
        logger=_log,
    )


def build_plugin_context(
    snapshot: Optional[NetworkSnapshot] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    BACKWARDS COMPATIBLE: build the legacy (v1) dict context.

    v1 plugins receive this dict; v2 plugins receive a PluginContext.
    """

    settings = load_settings()

    context: Dict[str, Any] = {
        "snapshot": snapshot,
        "settings": settings,
        "app_paths": {
            "base_dir": str(BASE_DIR),
            "data_dir": str(DATA_DIR),
            "snapshot_dir": str(SNAPSHOT_DIR),
            "report_dir": str(REPORT_DIR),
            "plugin_dir": str(PLUGIN_DIR),
        },
        "timestamp": utc_now_iso(),
    }

    if extra:
        context.update(extra)

    return context


# ============================================================
# Result Normalisation
# ============================================================

def normalize_plugin_finding(raw: Any) -> PluginFinding:
    """
    Convert raw plugin finding data into a PluginFinding object.

    Accepts:
      - PluginFinding instances (returned as-is)
      - ThreatFinding instances (preserved by flattening into
        PluginFinding fields, with the threat-specific fields put
        into PluginFinding.data so reports can pick them up)
      - plain dicts
      - anything else (wrapped as info finding)
    """

    if isinstance(raw, PluginFinding):
        return raw

    if isinstance(raw, ThreatFinding):
        # Flatten ThreatFinding into a PluginFinding plus richer data.
        return PluginFinding(
            severity=raw.severity,
            title=raw.title,
            details=raw.details,
            recommendation=raw.recommendation,
            data={
                "indicator_family": raw.indicator_family,
                "confidence": raw.confidence,
                "indicators_matched": list(raw.indicators_matched),
                "false_positive_note": raw.false_positive_note,
                **(raw.data or {}),
            },
            timestamp=raw.timestamp,
        )

    if not isinstance(raw, dict):
        return PluginFinding(
            severity=SEVERITY_INFO,
            title="Plugin returned an unstructured finding",
            details=str(raw),
            recommendation="Review the plugin output.",
            data={},
        )

    severity = normalize_severity(str(raw.get("severity", SEVERITY_INFO)))

    title = str(raw.get("title", "Untitled plugin finding"))
    details = str(raw.get("details", ""))
    recommendation = str(raw.get("recommendation", ""))
    data_field = raw.get("data", {})

    if not isinstance(data_field, dict):
        data_field = {"value": data_field}

    return PluginFinding(
        severity=severity,
        title=title,
        details=details,
        recommendation=recommendation,
        data=dict(data_field),
    )


def normalize_plugin_result(plugin: LoadedPlugin, raw_result: Any) -> PluginResult:
    """
    Normalise the value returned from a plugin run into a PluginResult.

    Accepts the same shapes the v1 system accepted: a dict with
    'findings' / 'summary' / 'status', a list of findings, or a
    single finding-like value.
    """

    plugin_name = plugin.metadata.name or plugin.path.name

    if isinstance(raw_result, PluginResult):
        if not raw_result.plugin_name:
            raw_result.plugin_name = plugin_name
        return raw_result

    findings: List[PluginFinding] = []
    summary = ""
    status = "complete"
    raw_payload: Dict[str, Any] = {}

    if isinstance(raw_result, dict):
        status = str(raw_result.get("status", status))
        summary = str(raw_result.get("summary", ""))
        raw_findings = raw_result.get("findings", [])

        if isinstance(raw_findings, list):
            for entry in raw_findings:
                findings.append(normalize_plugin_finding(entry))

        elif raw_findings:
            findings.append(normalize_plugin_finding(raw_findings))

        # Stash anything else for traceability.
        for key, value in raw_result.items():
            if key not in {"status", "summary", "findings", "plugin_name"}:
                raw_payload[key] = value

    elif isinstance(raw_result, list):
        for entry in raw_result:
            findings.append(normalize_plugin_finding(entry))

    elif raw_result is None:
        # Plugin completed but returned nothing. That's fine.
        pass

    else:
        findings.append(normalize_plugin_finding(raw_result))

    return PluginResult(
        plugin_name=plugin_name,
        status=status,
        summary=summary,
        findings=findings,
        raw=raw_payload,
    )


def plugin_error_result(
    plugin_name: str,
    error_message: str,
    traceback_text: str = "",
) -> PluginResult:
    """
    Build a PluginResult representing a plugin that failed to run.
    """

    return PluginResult(
        plugin_name=plugin_name,
        status="error",
        summary=f"Plugin failed: {error_message}",
        findings=[
            PluginFinding(
                severity=SEVERITY_INFO,
                title="Plugin error",
                details=error_message,
                recommendation="Check the plugin code and re-run.",
                data={"traceback": traceback_text} if traceback_text else {},
            )
        ],
        raw={"traceback": traceback_text} if traceback_text else {},
    )




def _finalize_v2_plugin_result(plugin: LoadedPlugin, ctx: PluginContext, raw_result: Any) -> PluginResult:
    """
    Normalise a v2 handler return value and merge any output collected
    through the new ctx helpers.
    """

    result = normalize_plugin_result(plugin, raw_result)

    try:
        collected = ctx.finding.all()
        if collected:
            result.findings.extend(collected)
    except Exception:
        pass

    extras: Dict[str, Any] = {}

    try:
        sections = ctx.reports.sections()
        if sections:
            extras["report_sections"] = sections
    except Exception:
        pass

    try:
        actions = ctx.actions.all()
        if actions:
            extras["action_requests"] = actions
    except Exception:
        pass

    if extras:
        if not isinstance(result.raw, dict):
            result.raw = {}
        result.raw.update(extras)

    return result

# ============================================================
# Running Plugins
# ============================================================

def _call_plugin_with_timeout(plugin: LoadedPlugin, func: Any, arg: Any) -> Tuple[bool, Any]:
    """
    Run a plugin entry point with a soft timeout.

    Important: Python threads cannot be safely killed. If a plugin spins forever,
    this returns a timeout result to ClearNet, but the daemon thread may continue
    until process exit. True hard containment requires process isolation.
    """

    result_queue: "queue.Queue[Tuple[bool, Any]]" = queue.Queue(maxsize=1)

    def worker() -> None:
        try:
            with _PluginRuntimeGuard(plugin.manifest, phase="run"):
                result_queue.put((True, func(arg)))
        except Exception as exc:
            result_queue.put((False, exc))

    timeout = PLUGIN_EXECUTION_TIMEOUT_SECONDS
    try:
        timeout = int((load_settings() or {}).get("plugin_timeout_seconds", PLUGIN_EXECUTION_TIMEOUT_SECONDS))
    except Exception:
        timeout = PLUGIN_EXECUTION_TIMEOUT_SECONDS

    thread = threading.Thread(
        target=worker,
        name=f"ClearNetPlugin-{plugin.manifest.plugin_id or plugin.metadata.name}",
        daemon=True,
    )
    thread.start()
    thread.join(max(1, timeout))

    if thread.is_alive():
        append_plugin_audit_event(
            "runtime_timeout",
            plugin.manifest.plugin_id or plugin.metadata.name,
            {"timeout_seconds": timeout},
        )
        return False, TimeoutError(
            f"Plugin exceeded the configured timeout of {timeout} second(s). "
            "ClearNet returned control, but Python cannot safely terminate a stuck thread. "
            "Disable this plugin and restart ClearNet if the process remains busy."
        )

    try:
        return result_queue.get_nowait()
    except Exception:
        return False, RuntimeError("Plugin exited without returning a result.")


def run_plugin(
    plugin: LoadedPlugin,
    context: Optional[Dict[str, Any]] = None,
    event: str = "manual_run",
    payload: Any = None,
) -> PluginResult:
    """
    Run a single loaded plugin and return a PluginResult.

    For v1 (legacy) plugins, calls module.run(legacy_dict_context).
    For v2 plugins, calls module.on_<event>(PluginContext) for the
    matching handler. Plugins that did not declare the event in their
    manifest are not invoked.
    """

    plugin_name = plugin.metadata.name or plugin.path.name

    append_plugin_audit_event("run_started", plugin.manifest.plugin_id or plugin_name, {"event": event})

    try:
        # ---------- v1 path ----------
        if plugin.is_legacy:
            run_func = getattr(plugin.module, "run", None)

            if not callable(run_func):
                return plugin_error_result(
                    plugin_name=plugin_name,
                    error_message="Legacy plugin has no callable run(context).",
                )

            ctx_dict = context if context is not None else build_plugin_context()
            ok, raw_result = _call_plugin_with_timeout(plugin, run_func, ctx_dict)
            if not ok:
                raise raw_result
            return normalize_plugin_result(plugin, raw_result)

        # ---------- v2 path ----------
        event_clean = (event or "manual_run").strip().lower()

        # Manifest must declare the event for the handler to be called.
        if event_clean not in {e.lower() for e in plugin.manifest.capabilities.events}:
            # Not an error — the plugin simply didn't subscribe to this
            # event. Return an empty completed result.
            return PluginResult(
                plugin_name=plugin_name,
                status="skipped",
                summary=(
                    f"Plugin does not declare event '{event_clean}' in its "
                    f"manifest, so the handler was not called."
                ),
            )

        handler = v2_plugin_handler_for(plugin.module, event_clean)
        if handler is None:
            return PluginResult(
                plugin_name=plugin_name,
                status="skipped",
                summary=(
                    f"Plugin manifest declares event '{event_clean}' but "
                    f"no on_{event_clean}(ctx) function is defined."
                ),
            )

        ctx = _build_v2_context(plugin, event_clean, payload)

        # Optional JSON rule packs let community users create simple
        # detections without writing Python logic. They run before the
        # Python handler so the handler can add context or return None.
        try:
            if ctx.data.has_scope("rules:read"):
                for rule_finding in ctx.rules.run(payload):
                    ctx.finding.add(
                        rule_finding.severity,
                        rule_finding.title,
                        rule_finding.details,
                        rule_finding.recommendation,
                        rule_finding.data,
                    )
        except Exception as rule_exc:
            ctx.finding.warning(
                "Rule pack could not be evaluated",
                str(rule_exc),
                "Check the plugin's rules/*.json files."
            )

        ok, raw_result = _call_plugin_with_timeout(plugin, handler, ctx)
        if not ok:
            raise raw_result
        return _finalize_v2_plugin_result(plugin, ctx, raw_result)

    except Exception as exc:
        return plugin_error_result(
            plugin_name=plugin_name,
            error_message=str(exc),
            traceback_text=traceback.format_exc(),
        )


def run_plugin_by_name(
    plugin_name: str,
    snapshot: Optional[NetworkSnapshot] = None,
    extra_context: Optional[Dict[str, Any]] = None,
) -> Optional[PluginResult]:
    """
    BACKWARDS COMPATIBLE: run a plugin by name or filename stem,
    invoking the manual_run event for v2 plugins.
    """

    plugins = load_plugins()
    legacy_context = build_plugin_context(snapshot=snapshot, extra=extra_context)

    wanted = plugin_name.strip().lower()

    for plugin in plugins:
        names = {
            plugin.metadata.name.strip().lower(),
            plugin.path.stem.strip().lower(),
            plugin.path.name.strip().lower(),
            plugin.manifest.plugin_id.strip().lower(),
        }

        if wanted in names:
            return run_plugin(
                plugin,
                context=legacy_context,
                event="manual_run",
                payload=None,
            )

    return None


def run_all_plugins(
    snapshot: Optional[NetworkSnapshot] = None,
    extra_context: Optional[Dict[str, Any]] = None,
) -> List[PluginResult]:
    """
    BACKWARDS COMPATIBLE: run every loadable plugin's manual_run path
    (v1 plugins via run(); v2 plugins via on_manual_run() if declared).
    """

    plugins = load_plugins()
    legacy_context = build_plugin_context(snapshot=snapshot, extra=extra_context)

    results: List[PluginResult] = []

    for plugin in plugins:
        results.append(run_plugin(
            plugin,
            context=legacy_context,
            event="manual_run",
            payload=None,
        ))

    return results


def dispatch_event(
    event: str,
    payload: Any = None,
) -> List[PluginResult]:
    """
    Dispatch an event to every v2 plugin that declared it.

    v1 plugins are NOT called by event dispatch — only by the legacy
    run_all_plugins / run_plugin_by_name paths. This is intentional;
    v1 plugins predate events.

    Returns the list of PluginResult objects from plugins that handled
    the event. Plugins that didn't declare it are silently skipped.
    """

    event_clean = (event or "").strip().lower()
    if not event_clean:
        return []

    plugins = load_plugins()
    results: List[PluginResult] = []

    for plugin in plugins:
        if plugin.is_legacy:
            continue

        declared = {e.lower() for e in plugin.manifest.capabilities.events}
        if event_clean not in declared:
            continue

        results.append(run_plugin(
            plugin,
            context=None,
            event=event_clean,
            payload=payload,
        ))

    return results


# ============================================================
# Registry
# ============================================================
#
# The registry tracks installed plugins and their enabled state.
# It lives at PLUGIN_DIR / installed.json and is the source of truth
# for "is this plugin enabled". The presence of files in PLUGIN_DIR
# is the source of truth for "is this plugin installed".

def _registry_path() -> Path:
    return PLUGIN_DIR / REGISTRY_FILENAME


def _read_registry() -> Dict[str, Dict[str, Any]]:
    """
    Read the install registry. Returns an empty dict if missing or
    corrupt — never raises.
    """

    path = _registry_path()
    if not path.is_file():
        return {}

    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            return {}
        # Sanitise: every entry must be a dict.
        return {
            str(plugin_id): dict(entry)
            for plugin_id, entry in data.items()
            if isinstance(entry, dict)
        }
    except Exception:
        return {}


def _write_registry(registry: Dict[str, Dict[str, Any]]) -> None:
    """
    Write the install registry. Best-effort; failures are swallowed
    because a registry write should never block plugin operation.
    """

    ensure_plugin_folder()
    path = _registry_path()

    try:
        with path.open("w", encoding="utf-8") as fh:
            json.dump(registry, fh, indent=2, sort_keys=True)
    except Exception:
        pass


def _registry_record(
    registry: Dict[str, Dict[str, Any]],
    plugin_id: str,
    record: Dict[str, Any],
) -> None:
    """
    Insert or merge a record for a plugin id in the registry dict
    (in place).
    """

    existing = registry.get(plugin_id, {})
    existing.update(record)
    registry[plugin_id] = existing


def _version_tokens(version: str) -> List[Any]:
    """Return simple comparison tokens for human plugin versions."""

    tokens: List[Any] = []
    for part in re.split(r"[.\-_+\s]+", str(version or "")):
        if not part:
            continue
        if part.isdigit():
            tokens.append(int(part))
        else:
            tokens.append(part.lower())
    return tokens


def _compare_versions(old: str, new: str) -> int:
    """
    Best-effort version comparison.

    Returns -1 if new appears higher, 0 if equal/unknown, 1 if new appears
    lower. This intentionally stays lightweight and avoids external deps.
    """

    old_tokens = _version_tokens(old)
    new_tokens = _version_tokens(new)

    if not old_tokens or not new_tokens:
        return 0

    if new_tokens == old_tokens:
        return 0

    try:
        return -1 if new_tokens > old_tokens else 1
    except Exception:
        return 0


def _safe_backup_name(plugin_id: str, version: str = "") -> str:
    stamp = utc_now_iso().replace(":", "-").replace(".", "-")
    version_part = re.sub(r"[^A-Za-z0-9_.-]+", "_", version or "unknown")
    return f"{plugin_id}_{version_part}_{stamp}.zip"


def _backup_existing_plugin(plugin_id: str, existing_path: Path, previous_version: str = "") -> str:
    """
    Zip the existing plugin before replacing it. Best effort. Returns the
    backup path as text, or empty string if no backup was made.
    """

    if not existing_path.exists():
        return ""

    backup_dir = PLUGIN_DIR / "_backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_path = backup_dir / _safe_backup_name(plugin_id, previous_version)

    try:
        with zipfile.ZipFile(backup_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            if existing_path.is_file():
                zf.write(existing_path, arcname=existing_path.name)
            else:
                for item in existing_path.rglob("*"):
                    if item.is_file():
                        if "__pycache__" in item.parts:
                            continue
                        zf.write(item, arcname=str(item.relative_to(existing_path.parent)).replace("\\", "/"))
        return str(backup_path)
    except Exception:
        return ""


def _scan_target_for_plugin(plugin_id: str) -> Tuple[Optional[Path], Optional[PluginManifest], bool]:
    """Return (path_to_hash_or_scan, manifest, is_legacy) for an installed plugin."""

    plugin_id = (plugin_id or "").strip()
    if not plugin_id:
        return None, None, False

    folder = PLUGIN_DIR / plugin_id
    legacy_file = PLUGIN_DIR / f"{plugin_id}.py"

    if folder.is_dir() and (folder / MANIFEST_FILENAME).is_file():
        try:
            manifest = parse_plugin_manifest(folder / MANIFEST_FILENAME)
        except PluginManifestError:
            manifest = PluginManifest(plugin_id=plugin_id, name=plugin_id)
        return folder, manifest, False

    if legacy_file.is_file():
        manifest = PluginManifest(plugin_id=plugin_id, name=plugin_id, api_version=0)
        return legacy_file, manifest, True

    return None, None, False


def get_plugin_hash_status(plugin_id: str) -> Dict[str, Any]:
    """
    Return current hash/trust status for an installed plugin without changing
    the last trusted scan hash. If a plugin changed since the last scan, it is
    automatically disabled in the registry and marked as needing review.
    """

    plugin_id = (plugin_id or "").strip()
    registry = _read_registry()
    entry = registry.get(plugin_id, {})

    target, _manifest, is_legacy = _scan_target_for_plugin(plugin_id)
    current_hash = calculate_plugin_hash(target) if target else ""
    last_scanned_hash = str(entry.get("last_scanned_hash") or entry.get("security_sha256") or "")
    installed_hash = str(entry.get("installed_hash") or entry.get("security_sha256") or "")

    changed = bool(last_scanned_hash and current_hash and current_hash != last_scanned_hash)
    needs_review = bool(current_hash and not last_scanned_hash) or changed

    trust_status = str(entry.get("trust_status") or "unreviewed")
    status_detail = ""

    if changed:
        trust_status = "changed_since_scan"
        status_detail = "Plugin files changed since the last security scan. Rescan before enabling or running."
        if registry.get(plugin_id, {}).get("enabled", False):
            registry[plugin_id]["enabled"] = False
            registry[plugin_id]["trusted"] = False
            registry[plugin_id]["trust_status"] = trust_status
            registry[plugin_id]["changed_since_scan"] = True
            registry[plugin_id]["current_hash"] = current_hash
            registry[plugin_id]["disabled_reason"] = "changed_since_scan"
            _write_registry(registry)
            append_plugin_audit_event("auto_disabled", plugin_id, {"reason": "changed_since_scan"})
    elif needs_review:
        trust_status = "needs_review"
        status_detail = "Plugin has not been security-scanned yet."

    return {
        "plugin_id": plugin_id,
        "is_legacy": is_legacy,
        "current_hash": current_hash,
        "installed_hash": installed_hash,
        "last_scanned_hash": last_scanned_hash,
        "last_scan_time": str(entry.get("last_scan_time", "")),
        "changed_since_scan": changed,
        "needs_review": needs_review,
        "trust_status": trust_status,
        "status_detail": status_detail,
        "source": str(entry.get("source", "")),
        "previous_version": str(entry.get("previous_version", "")),
    }


def _update_registry_after_scan(plugin_id: str, security: Any, manifest: Optional[PluginManifest], is_legacy: bool) -> None:
    registry = _read_registry()
    entry = registry.get(plugin_id, {})
    entry.update({
        "version": manifest.version if manifest else str(entry.get("version", "")),
        "is_legacy": bool(is_legacy),
        "security_risk": security.risk_level,
        "security_score": security.risk_score,
        "security_sha256": security.sha256,
        "current_hash": security.sha256,
        "last_scanned_hash": security.sha256,
        "last_scan_time": security.scanned_at,
        "changed_since_scan": False,
        "trust_status": "reviewed_blocked" if security.has_critical else "reviewed",
    })
    registry[plugin_id] = entry
    _write_registry(registry)


# ============================================================
# Installed Plugin Listing
# ============================================================

def list_installed_plugins() -> List[InstalledPluginInfo]:
    """
    Return one InstalledPluginInfo per plugin currently installed.

    Combines on-disk presence with registry state so the GUI can
    show a unified "installed plugins" list with enabled/disabled
    status, manifest details, and load status.
    """

    registry = _read_registry()
    results: List[InstalledPluginInfo] = []

    # v2 folder plugins first (they are the format we recommend).
    for plugin_dir in list_v2_plugin_folders():
        plugin_id = plugin_dir.name
        entry = registry.get(plugin_id, {})

        manifest: Optional[PluginManifest] = None
        status = PLUGIN_STATUS_OK
        status_detail = ""

        try:
            manifest = parse_plugin_manifest(plugin_dir / MANIFEST_FILENAME)
        except PluginManifestError as exc:
            status = PLUGIN_STATUS_INVALID
            status_detail = str(exc)
            # Build a minimal placeholder manifest so the GUI still has
            # something to display.
            manifest = PluginManifest(
                plugin_id=plugin_id,
                name=plugin_id,
            )

        hash_status = get_plugin_hash_status(manifest.plugin_id or plugin_id)
        entry = _read_registry().get(manifest.plugin_id or plugin_id, entry)
        enabled = bool(entry.get("enabled", False))

        if hash_status.get("changed_since_scan") or hash_status.get("needs_review"):
            if status == PLUGIN_STATUS_OK:
                status = PLUGIN_STATUS_NEEDS_REVIEW
            if hash_status.get("status_detail"):
                status_detail = str(hash_status.get("status_detail"))

        if enabled and status == PLUGIN_STATUS_OK:
            # Try to load the module to confirm it imports cleanly.
            try:
                module = load_v2_plugin_module(plugin_dir, manifest.plugin_id)
                if module is None:
                    status = PLUGIN_STATUS_LOAD_FAILED
                    status_detail = "plugin.py could not be imported."
            except Exception as exc:
                status = PLUGIN_STATUS_LOAD_FAILED
                status_detail = str(exc)

        if not enabled and status == PLUGIN_STATUS_OK:
            status = PLUGIN_STATUS_DISABLED

        results.append(InstalledPluginInfo(
            manifest=manifest,
            enabled=enabled,
            installed_at=str(entry.get("installed_at", "")),
            status=status,
            status_detail=status_detail,
            is_legacy=False,
            source=str(entry.get("source", "")),
            previous_version=str(entry.get("previous_version", "")),
            installed_hash=str(hash_status.get("installed_hash", "")),
            current_hash=str(hash_status.get("current_hash", "")),
            last_scanned_hash=str(hash_status.get("last_scanned_hash", "")),
            last_scan_time=str(hash_status.get("last_scan_time", "")),
            changed_since_scan=bool(hash_status.get("changed_since_scan", False)),
            trust_status=str(hash_status.get("trust_status", "unreviewed")),
        ))

    # Legacy .py plugins are intentionally ignored in v2-only mode.
    for path in list_legacy_plugin_files():
        plugin_id = path.stem
        entry = registry.get(plugin_id, {})

        module = load_legacy_plugin_module(path)
        if module is None:
            results.append(InstalledPluginInfo(
                manifest=PluginManifest(
                    plugin_id=plugin_id,
                    name=plugin_id,
                    source_path=str(path),
                ),
                enabled=bool(entry.get("enabled", False)),
                installed_at=str(entry.get("installed_at", "")),
                status=PLUGIN_STATUS_LOAD_FAILED,
                status_detail="Plugin file could not be imported.",
                is_legacy=True,
            ))
            continue

        manifest = _synthesise_legacy_manifest(module, path)
        hash_status = get_plugin_hash_status(plugin_id)
        entry = _read_registry().get(plugin_id, entry)
        enabled = bool(entry.get("enabled", False))

        if not plugin_has_run_function(module):
            status = PLUGIN_STATUS_INVALID
            status_detail = "Legacy plugin has no run(context) function."
        elif hash_status.get("changed_since_scan") or hash_status.get("needs_review"):
            status = PLUGIN_STATUS_NEEDS_REVIEW
            status_detail = str(hash_status.get("status_detail", ""))
        elif not enabled:
            status = PLUGIN_STATUS_DISABLED
            status_detail = ""
        else:
            status = PLUGIN_STATUS_OK
            status_detail = ""

        results.append(InstalledPluginInfo(
            manifest=manifest,
            enabled=enabled,
            installed_at=str(entry.get("installed_at", "")),
            status=status,
            status_detail=status_detail,
            is_legacy=True,
            source=str(entry.get("source", "")),
            previous_version=str(entry.get("previous_version", "")),
            installed_hash=str(hash_status.get("installed_hash", "")),
            current_hash=str(hash_status.get("current_hash", "")),
            last_scanned_hash=str(hash_status.get("last_scanned_hash", "")),
            last_scan_time=str(hash_status.get("last_scan_time", "")),
            changed_since_scan=bool(hash_status.get("changed_since_scan", False)),
            trust_status=str(hash_status.get("trust_status", "unreviewed")),
        ))

    results.sort(key=lambda item: item.manifest.name.lower())
    return results


def _find_installed_plugin(plugin_id: str) -> Optional[InstalledPluginInfo]:
    """
    Locate a single InstalledPluginInfo by id (folder name for v2,
    filename stem for v1). Returns None if not installed.
    """

    plugin_id = plugin_id.strip()
    for info in list_installed_plugins():
        if info.manifest.plugin_id == plugin_id:
            return info

    return None


# ============================================================
# Validation (without installing)
# ============================================================

def validate_plugin_package(path: Path) -> PluginValidationResult:
    """
    Inspect a plugin package WITHOUT installing it.

    ``path`` may be:
      - a .zip file containing a v2 plugin folder
      - a directory containing a v2 plugin folder layout
      - a single .py file (treated as a legacy plugin)

    Returns a PluginValidationResult describing what would happen if
    the user installed it.

    This NEVER executes plugin code. Manifests are parsed; modules
    are imported only by the actual install path.
    """

    result = PluginValidationResult()

    if not path.exists():
        result.errors.append(f"Path does not exist: {path}")
        return result

    if path.is_file() and path.suffix.lower() == ".py":
        result.errors.append(
            "Single-file .py legacy plugins are no longer supported. "
            "Install a v2 plugin zip or a folder containing plugin.toml and plugin.py."
        )
        return result

    if path.is_file() and path.suffix.lower() == ".zip":
        return _validate_zip(path, result)

    if path.is_dir():
        return _validate_directory(path, result)

    result.errors.append(
        f"Unsupported plugin package type: {path}. Expected a .zip archive "
        f"or a folder containing plugin.toml and plugin.py."
    )
    return result


def _validate_legacy_py(path: Path, result: PluginValidationResult) -> PluginValidationResult:
    """
    Validate a v1 single-file plugin path.
    """

    plugin_id = path.stem

    if not _is_valid_plugin_id(plugin_id):
        result.errors.append(
            f"Filename '{path.name}' does not produce a valid plugin id "
            "(must start with a letter; only letters, digits, and "
            "underscores allowed)."
        )
        return result

    # We can't safely "validate" code without importing it, and we don't
    # want to import during validation. Just synthesise a minimal manifest.
    manifest = PluginManifest(
        plugin_id=plugin_id,
        name=path.stem,
        version="",
        author="",
        description="Legacy single-file plugin (no manifest).",
        api_version=0,
        capabilities=PluginCapabilities(),
        source_path=str(path),
    )

    result.manifest = manifest
    security = scan_plugin_path(path, manifest)
    for issue in security.issues:
        result.warnings.append(
            f"Security scan [{issue.severity.upper()}]: {issue.title} - {issue.details}"
        )
    if security.has_critical:
        result.warnings.append(
            "Security scan found CRITICAL indicators. ClearNet will refuse to enable this plugin unless the code is changed."
        )
    result.warnings.append(
        "Legacy single-file plugin: capabilities cannot be inspected "
        "before install. v2 folder plugins with plugin.toml are "
        "recommended for new development."
    )

    existing = _find_installed_plugin(plugin_id)
    if existing is not None:
        result.existing_version = existing.manifest.version
        result.warnings.append(
            f"A plugin with id '{plugin_id}' is already installed. "
            "Installing will replace it, make a backup, disable it, and require review before it can run again."
        )

    result.valid = True
    return result


def _validate_directory(path: Path, result: PluginValidationResult) -> PluginValidationResult:
    """
    Validate a v2 plugin folder (or a folder containing one).
    """

    # Two cases:
    # 1. The folder IS the plugin folder (contains plugin.toml directly).
    # 2. The folder contains a single plugin folder.
    candidate = path

    if not (candidate / MANIFEST_FILENAME).is_file():
        # Maybe a wrapper folder?
        children = [p for p in candidate.iterdir() if p.is_dir()]
        candidates_with_manifest = [
            p for p in children if (p / MANIFEST_FILENAME).is_file()
        ]
        if len(candidates_with_manifest) == 1:
            candidate = candidates_with_manifest[0]
        elif len(candidates_with_manifest) > 1:
            result.errors.append(
                "Folder contains multiple plugin folders. Install one "
                "at a time."
            )
            return result
        else:
            result.errors.append(
                f"No {MANIFEST_FILENAME} found in {path} or its immediate "
                f"children. Not a v2 plugin folder."
            )
            return result

    # plugin.py must exist.
    if not (candidate / PLUGIN_MAIN_FILENAME).is_file():
        result.errors.append(
            f"Plugin folder is missing {PLUGIN_MAIN_FILENAME}."
        )
        return result

    # Parse manifest.
    try:
        manifest = parse_plugin_manifest(candidate / MANIFEST_FILENAME)
    except PluginManifestError as exc:
        result.errors.append(f"Invalid manifest: {exc}")
        return result

    # Folder name should match plugin_id (defensive against
    # masquerading attacks where one plugin pretends to be another).
    if candidate.name != manifest.plugin_id:
        result.warnings.append(
            f"Folder name '{candidate.name}' does not match the "
            f"manifest's plugin id '{manifest.plugin_id}'. The plugin "
            f"will be installed under id '{manifest.plugin_id}'."
        )

    result.manifest = manifest

    security = scan_plugin_path(candidate, manifest)
    write_security_report(manifest.plugin_id, security)
    for issue in security.issues:
        result.warnings.append(
            f"Security scan [{issue.severity.upper()}]: {issue.title} - {issue.details}"
        )
    if security.has_critical:
        result.warnings.append(
            "Security scan found CRITICAL indicators. ClearNet will refuse to enable this plugin unless the code is changed."
        )

    # Plugin contract hints.
    allowed_categories = {"system", "network", "exposure", "diagnostics", "pulse", "profiles", "neighborhood", "reports", "privacy", "utilities", "experimental", "legacy"}
    if manifest.category.strip().lower() not in allowed_categories:
        result.warnings.append(f"Manifest category '{manifest.category}' is not one of the common ClearNet categories.")

    allowed_risks = {"info", "low", "medium", "warning", "high", "critical", "unknown"}
    if manifest.risk_level.strip().lower() not in allowed_risks:
        result.warnings.append(f"Manifest risk_level '{manifest.risk_level}' is not recognised.")

    if manifest.capabilities.internet_access or manifest.capabilities.network_access:
        result.warnings.append("Plugin declares network/internet access.")
    if manifest.capabilities.filesystem_reads:
        result.warnings.append("Plugin declares filesystem read access.")
    if manifest.capabilities.filesystem_writes:
        result.warnings.append("Plugin declares filesystem write access.")
    if manifest.capabilities.system_commands:
        result.warnings.append("Plugin declares system command execution.")
    if manifest.capabilities.requires_admin:
        result.warnings.append("Plugin declares that it may require administrator privileges.")

    # API version compatibility.
    if manifest.api_version > PLUGIN_API_VERSION:
        result.warnings.append(
            f"This plugin targets plugin API v{manifest.api_version}, "
            f"but ClearNet supports v{PLUGIN_API_VERSION}. It may not "
            f"work as intended."
        )

    # Unknown scopes.
    for scope in manifest.capabilities.scopes:
        if scope not in VALID_PLUGIN_SCOPES:
            result.warnings.append(
                f"Manifest declares unknown scope '{scope}'. ClearNet "
                f"will silently ignore it. Recognised scopes: "
                f"{', '.join(sorted(VALID_PLUGIN_SCOPES))}."
            )

    # Unknown events.
    for event in manifest.capabilities.events:
        if event not in VALID_PLUGIN_EVENTS:
            result.warnings.append(
                f"Manifest declares unknown event '{event}'. ClearNet "
                f"will not dispatch it. Recognised events: "
                f"{', '.join(sorted(VALID_PLUGIN_EVENTS))}."
            )

    # Honesty flags worth surfacing.
    if manifest.capabilities.network_access:
        result.warnings.append(
            "This plugin declares network_access=True. It may make "
            "outbound network requests."
        )
    if manifest.capabilities.filesystem_writes:
        result.warnings.append(
            "This plugin declares filesystem_writes=True. It may write "
            "files outside its own folder."
        )

    # Pre-existing install? Same plugin id means update/reinstall, not a second side-by-side copy.
    existing = _find_installed_plugin(manifest.plugin_id)
    if existing is not None:
        result.existing_version = existing.manifest.version
        cmp = _compare_versions(existing.manifest.version, manifest.version)
        if cmp < 0:
            result.warnings.append(
                f"Update detected: installed version {existing.manifest.version or 'unknown'} "
                f"will be replaced by {manifest.version or 'unknown'}. ClearNet will back up the old plugin, disable the updated plugin, and require review."
            )
        elif cmp > 0:
            result.warnings.append(
                f"Downgrade detected: installed version {existing.manifest.version or 'unknown'} "
                f"would be replaced by {manifest.version or 'unknown'}. ClearNet will back up the current plugin and require review."
            )
        else:
            result.warnings.append(
                f"A plugin with id '{manifest.plugin_id}' is already installed. Installing will replace it, back it up, disable it, and require review."
            )

    # Stash the actual candidate path so install can use it.
    result.manifest.source_path = str(candidate)

    result.valid = True
    return result


def _validate_zip(path: Path, result: PluginValidationResult) -> PluginValidationResult:
    """
    Validate a .zip plugin package by extracting to a temp dir and
    validating that.
    """

    try:
        with zipfile.ZipFile(path) as zf:
            members = zf.infolist()
    except Exception as exc:
        result.errors.append(f"Could not read zip file: {exc}")
        return result

    if len(members) > ZIP_MAX_FILES:
        result.errors.append(
            f"Zip contains {len(members)} entries, exceeding the safety "
            f"limit of {ZIP_MAX_FILES}."
        )
        return result

    total_size = sum(getattr(m, "file_size", 0) for m in members)
    if total_size > ZIP_MAX_TOTAL_BYTES:
        result.errors.append(
            f"Zip uncompressed size ({total_size} bytes) exceeds the "
            f"safety limit of {ZIP_MAX_TOTAL_BYTES} bytes."
        )
        return result

    # Refuse zip slip / absolute paths / parent traversal.
    for member in members:
        member_path = Path(member.filename)
        if member.filename.startswith("/") or member_path.is_absolute():
            result.errors.append(
                f"Zip entry has an absolute path: {member.filename}"
            )
            return result
        if ".." in member_path.parts:
            result.errors.append(
                f"Zip entry uses parent traversal: {member.filename}"
            )
            return result

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        try:
            with zipfile.ZipFile(path) as zf:
                zf.extractall(tmp_path)
        except Exception as exc:
            result.errors.append(f"Could not extract zip: {exc}")
            return result

        return _validate_directory(tmp_path, result)


# ============================================================
# Install
# ============================================================

def install_plugin_from_folder(folder_path: Path) -> PluginInstallResult:
    """
    Install a v2 plugin from a folder on disk.

    The folder may either be the plugin folder itself (containing
    plugin.toml) or a wrapper folder containing a single plugin folder.
    The plugin is copied into PLUGIN_DIR under the name from its
    manifest's plugin_id.
    """

    result = PluginInstallResult()
    validation = _validate_directory(folder_path, PluginValidationResult())

    if not validation.valid or validation.manifest is None:
        result.message = (
            "Validation failed: " + " | ".join(validation.errors)
            if validation.errors
            else "Validation failed."
        )
        return result

    manifest = validation.manifest
    src = Path(manifest.source_path)

    return _copy_plugin_into_place(src, manifest, result, validation)


def install_plugin_from_zip(zip_path: Path) -> PluginInstallResult:
    """
    Install a v2 plugin from a .zip archive.
    """

    result = PluginInstallResult()
    validation = validate_plugin_package(zip_path)

    if not validation.valid or validation.manifest is None:
        result.message = (
            "Validation failed: " + " | ".join(validation.errors)
            if validation.errors
            else "Validation failed."
        )
        return result

    # Extract the zip to a persistent temp dir, then copy into place.
    # We re-extract here because validate_plugin_package used a temp
    # dir that's already been cleaned up.
    manifest = validation.manifest
    plugin_id = manifest.plugin_id

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        try:
            with zipfile.ZipFile(zip_path) as zf:
                zf.extractall(tmp_path)
        except Exception as exc:
            result.message = f"Could not extract zip: {exc}"
            return result

        # Locate the actual plugin folder inside the extracted tree.
        candidate = tmp_path
        if not (candidate / MANIFEST_FILENAME).is_file():
            for child in candidate.iterdir():
                if child.is_dir() and (child / MANIFEST_FILENAME).is_file():
                    candidate = child
                    break

        if not (candidate / MANIFEST_FILENAME).is_file():
            result.message = "Could not locate plugin folder inside zip."
            return result

        # Re-parse manifest from extracted location to get the right paths.
        try:
            manifest = parse_plugin_manifest(candidate / MANIFEST_FILENAME)
        except PluginManifestError as exc:
            result.message = f"Manifest parse failed during install: {exc}"
            return result

        manifest.source_path = str(candidate)
        return _copy_plugin_into_place(candidate, manifest, result, validation)


def install_plugin_from_file(py_path: Path) -> PluginInstallResult:
    """
    Compatibility stub for the removed legacy .py plugin installer.

    ClearNet is now v2-only. Use install_plugin_from_zip() for packaged
    v2 plugins or install_plugin_from_folder() for unpacked v2 folders.
    """

    result = PluginInstallResult()
    result.success = False
    result.message = (
        "Single-file .py legacy plugins are no longer supported. "
        "Install a v2 plugin zip or a folder containing plugin.toml and plugin.py."
    )
    return result


def _copy_plugin_into_place(
    src: Path,
    manifest: PluginManifest,
    result: PluginInstallResult,
    validation: PluginValidationResult,
) -> PluginInstallResult:
    """
    Copy a validated v2 plugin folder into PLUGIN_DIR/<plugin_id>.
    """

    ensure_plugin_folder()
    plugin_id = manifest.plugin_id
    dest = PLUGIN_DIR / plugin_id

    # Detect upgrade vs fresh install.
    was_upgrade = dest.exists()
    previous_version = validation.existing_version

    backup_path = ""
    if dest.exists():
        backup_path = _backup_existing_plugin(plugin_id, dest, previous_version)
        try:
            shutil.rmtree(dest)
        except Exception as exc:
            result.message = (
                f"Could not remove existing install at {dest}: {exc}"
            )
            return result

    security = scan_plugin_path(src, manifest)

    try:
        shutil.copytree(src, dest)
    except Exception as exc:
        result.message = f"Failed to copy plugin: {exc}"
        return result

    write_security_report(plugin_id, security)

    # Register.
    registry = _read_registry()
    _registry_record(registry, plugin_id, {
        "enabled": False,
        "installed_at": utc_now_iso(),
        "version": manifest.version,
        "is_legacy": False,
        "trusted": False,
        "trust_status": "needs_review",
        "source": "folder_or_zip",
        "previous_version": previous_version,
        "backup_path": backup_path,
        "security_risk": security.risk_level,
        "security_score": security.risk_score,
        "security_sha256": security.sha256,
        "installed_hash": security.sha256,
        "current_hash": security.sha256,
        "last_scanned_hash": security.sha256,
        "last_scan_time": security.scanned_at,
        "changed_since_scan": False,
    })
    _write_registry(registry)

    result.success = True
    result.plugin_id = plugin_id
    result.installed_path = str(dest)
    result.was_upgrade = was_upgrade
    result.previous_version = previous_version
    append_plugin_audit_event("installed", plugin_id, {"legacy": False, "risk": security.risk_level, "score": security.risk_score})
    result.message = (
        f"Installed plugin '{manifest.name}' v{manifest.version} disabled by default. Review and enable it manually."
        if not was_upgrade
        else f"Upgraded plugin '{manifest.name}' to v{manifest.version} disabled by default. Review and enable it manually."
    )
    return result


# ============================================================
# Enable / Disable / Uninstall
# ============================================================

def enable_plugin(plugin_id: str) -> bool:
    """
    Mark a plugin as enabled in the registry. Returns True on success.

    Safety policy: plugins are disabled by default. Enabling performs a
    fresh static scan and refuses CRITICAL-risk plugins. This is not a
    sandbox; it is a guardrail against obvious dangerous code.
    """

    plugin_id = plugin_id.strip()
    if not plugin_id:
        return False

    ensure_plugin_folder()
    folder = PLUGIN_DIR / plugin_id
    legacy_file = PLUGIN_DIR / f"{plugin_id}.py"

    manifest: Optional[PluginManifest] = None
    scan_target: Optional[Path] = None

    if folder.is_dir() and (folder / MANIFEST_FILENAME).is_file():
        try:
            manifest = parse_plugin_manifest(folder / MANIFEST_FILENAME)
        except PluginManifestError:
            return False
        scan_target = folder
    elif legacy_file.is_file():
        manifest = PluginManifest(plugin_id=plugin_id, name=plugin_id, api_version=0)
        scan_target = legacy_file
    else:
        return False

    security = scan_plugin_path(scan_target, manifest)
    write_security_report(plugin_id, security)

    if security.has_critical:
        append_plugin_audit_event("enable_blocked", plugin_id, {
            "reason": "critical_static_security_risk",
            "risk": security.risk_level,
            "score": security.risk_score,
        })
        return False

    registry = _read_registry()
    if plugin_id not in registry:
        registry[plugin_id] = {
            "enabled": False,
            "installed_at": utc_now_iso(),
            "version": manifest.version if manifest else "",
            "is_legacy": bool(legacy_file.is_file()),
            "trusted": False,
        }

    registry[plugin_id]["enabled"] = True
    registry[plugin_id]["trusted"] = True
    registry[plugin_id]["enabled_at"] = utc_now_iso()
    registry[plugin_id]["security_risk"] = security.risk_level
    registry[plugin_id]["security_score"] = security.risk_score
    registry[plugin_id]["security_sha256"] = security.sha256
    registry[plugin_id]["current_hash"] = security.sha256
    registry[plugin_id]["last_scanned_hash"] = security.sha256
    registry[plugin_id]["last_scan_time"] = security.scanned_at
    registry[plugin_id]["changed_since_scan"] = False
    registry[plugin_id]["trust_status"] = "reviewed"
    registry[plugin_id].pop("disabled_reason", None)
    _write_registry(registry)
    append_plugin_audit_event("enabled", plugin_id, {"risk": security.risk_level, "score": security.risk_score})
    return True

def disable_plugin(plugin_id: str) -> bool:
    """
    Mark a plugin as disabled in the registry. The plugin's files
    remain on disk; it just won't be loaded or run.
    """

    plugin_id = plugin_id.strip()
    if not plugin_id:
        return False

    registry = _read_registry()
    if plugin_id not in registry:
        registry[plugin_id] = {
            "enabled": False,
            "installed_at": utc_now_iso(),
            "version": "",
            "is_legacy": False,
        }
    else:
        registry[plugin_id]["enabled"] = False

    _write_registry(registry)
    append_plugin_audit_event("disabled", plugin_id, {})
    return True


def uninstall_plugin(plugin_id: str) -> bool:
    """
    Remove a plugin's files from PLUGIN_DIR and remove its registry
    entry. Returns True on success, False if the plugin was not found
    or could not be removed.
    """

    plugin_id = plugin_id.strip()
    if not plugin_id:
        return False

    ensure_plugin_folder()

    # v2 folder install
    folder = PLUGIN_DIR / plugin_id
    legacy_file = PLUGIN_DIR / f"{plugin_id}.py"

    removed_anything = False

    if folder.is_dir():
        try:
            shutil.rmtree(folder)
            removed_anything = True
        except Exception:
            return False

    if legacy_file.is_file():
        try:
            legacy_file.unlink()
            removed_anything = True
        except Exception:
            return False

    # Drop the registry entry regardless of whether files were present;
    # this also cleans up stale registry rows.
    registry = _read_registry()
    if plugin_id in registry:
        registry.pop(plugin_id, None)
        _write_registry(registry)
        removed_anything = True

    if removed_anything:
        append_plugin_audit_event("uninstalled", plugin_id, {})

    return removed_anything


def get_plugin_security_report(plugin_id: str):
    """Return the latest static security report for an installed plugin."""
    plugin_id = (plugin_id or "").strip()
    if not plugin_id:
        return None
    folder = PLUGIN_DIR / plugin_id
    legacy_file = PLUGIN_DIR / f"{plugin_id}.py"
    manifest = None
    target = None
    if folder.is_dir() and (folder / MANIFEST_FILENAME).is_file():
        try:
            manifest = parse_plugin_manifest(folder / MANIFEST_FILENAME)
        except PluginManifestError:
            manifest = PluginManifest(plugin_id=plugin_id, name=plugin_id)
        target = folder
    elif legacy_file.is_file():
        manifest = PluginManifest(plugin_id=plugin_id, name=plugin_id, api_version=0)
        target = legacy_file
    else:
        return read_security_report(plugin_id)
    report = scan_plugin_path(target, manifest)
    write_security_report(plugin_id, report)
    _update_registry_after_scan(plugin_id, report, manifest, bool(legacy_file.is_file()))
    append_plugin_audit_event("security_scanned", plugin_id, {"risk": report.risk_level, "score": report.risk_score})
    return report


# ============================================================
# Example Plugin Creation
# ============================================================

def create_example_plugin(overwrite: bool = False) -> Path:
    """
    BACKWARDS COMPATIBLE: create the legacy example plugin file in
    PLUGIN_DIR. Used by the GUI to bootstrap a fresh install.
    """

    ensure_plugin_folder()

    path = PLUGIN_DIR / "example_plugin.py"

    if path.exists() and not overwrite:
        return path

    content = '''"""
Example ClearNet Plugin (v1 legacy format)

This plugin demonstrates the simple ClearNet plugin format.
It does not perform any risky action.

For new development, ClearNet recommends the v2 folder format with a
plugin.toml manifest. See plugins/example_threat_plugin/ for a worked
example.
"""

PLUGIN_NAME = "Example Plugin"
PLUGIN_DESCRIPTION = "Demonstrates the ClearNet plugin format."
PLUGIN_VERSION = "0.1.0"
PLUGIN_AUTHOR = "ClearNet"


def run(context):
    snapshot = context.get("snapshot")

    findings = []

    if snapshot is None:
        findings.append({
            "severity": "info",
            "title": "No snapshot provided",
            "details": "The plugin ran, but no snapshot was provided in the context.",
            "recommendation": "Pass a snapshot to the plugin if it needs network state."
        })
    else:
        findings.append({
            "severity": "info",
            "title": "Snapshot received",
            "details": f"The plugin received snapshot: {snapshot.snapshot_id}",
            "recommendation": "This confirms the plugin system is working."
        })

    return {
        "plugin_name": PLUGIN_NAME,
        "status": "complete",
        "summary": "Example plugin completed successfully.",
        "findings": findings
    }
'''

    path.write_text(content, encoding="utf-8")
    return path


# ============================================================
# Text Formatting (BACKWARDS COMPATIBLE)
# ============================================================

def installed_plugins_to_text(installed_list: List[InstalledPluginInfo]) -> str:
    """Convert installed plugin records into readable security-aware text."""

    if not installed_list:
        return "No plugins installed. Use Install Zip/Py or Install Folder to add one."

    lines: List[str] = []
    lines.append("Installed Plugins")
    lines.append("=" * 60)

    registry = _read_registry()

    for index, info in enumerate(installed_list, start=1):
        manifest = info.manifest
        entry = registry.get(manifest.plugin_id, {})
        lines.append(f"{index}. {manifest.name or manifest.plugin_id}")
        lines.append(f"   ID: {manifest.plugin_id}")
        lines.append(f"   Type: {'v2 folder'}")
        lines.append(f"   Enabled: {'Yes' if info.enabled else 'No'}")
        lines.append(f"   Status: {info.status}")
        if info.status_detail:
            lines.append(f"   Status detail: {info.status_detail}")
        if manifest.version:
            lines.append(f"   Version: {manifest.version}")
        if manifest.author:
            lines.append(f"   Author: {manifest.author}")
        if manifest.description:
            lines.append(f"   Description: {manifest.description}")

        scopes = manifest.capabilities.scopes or []
        events = manifest.capabilities.events or []
        lines.append(f"   Scopes: {', '.join(scopes) if scopes else '(none declared)'}")
        lines.append(f"   Events: {', '.join(events) if events else '(none declared)'}")
        lines.append(f"   Network access declared: {manifest.capabilities.network_access}")
        lines.append(f"   Filesystem writes declared: {manifest.capabilities.filesystem_writes}")
        if getattr(manifest, "settings_schema", None):
            lines.append(f"   Settings declared: {', '.join(sorted(manifest.settings_schema.keys()))}")

        if entry:
            risk = entry.get("security_risk", "unknown")
            score = entry.get("security_score", "")
            sha = entry.get("security_sha256", "")
            lines.append(f"   Security risk: {risk} {f'(score {score})' if score != '' else ''}")
            if sha:
                lines.append(f"   SHA256: {sha}")

        lines.append("")

    return "\n".join(lines).strip()

def plugin_metadata_to_text(metadata_list: List[PluginMetadata]) -> str:
    """
    Convert plugin metadata into readable text.
    """

    if not metadata_list:
        return "No plugins found."

    lines: List[str] = []

    lines.append("Available Plugins")
    lines.append("=" * 60)

    for index, metadata in enumerate(metadata_list, start=1):
        lines.append(f"{index}. {metadata.name}")
        lines.append(f"   File: {metadata.filename}")

        if metadata.description:
            lines.append(f"   Description: {metadata.description}")

        if metadata.version:
            lines.append(f"   Version: {metadata.version}")

        if metadata.author:
            lines.append(f"   Author: {metadata.author}")

        lines.append("")

    return "\n".join(lines).strip()



def plugin_contract_to_text(manifest: PluginManifest) -> str:
    """Format the declared plugin contract without executing plugin code."""
    caps = manifest.capabilities
    lines = [
        "Plugin Contract", "=" * 60,
        f"Name: {manifest.name or manifest.plugin_id}",
        f"ID: {manifest.plugin_id}",
        f"Version: {manifest.version or 'unknown'}",
        f"Author: {manifest.author or 'unknown'}",
        f"Category: {getattr(manifest, 'category', 'Utilities')}",
        f"Declared risk: {getattr(manifest, 'risk_level', 'low')}",
        f"API version: {manifest.api_version}", "",
        "Declared Access", "-" * 60,
        f"Network access: {caps.network_access}",
        f"Internet access: {getattr(caps, 'internet_access', False)}",
        f"Filesystem reads: {getattr(caps, 'filesystem_reads', False)}",
        f"Filesystem writes: {caps.filesystem_writes}",
        f"System commands: {getattr(caps, 'system_commands', False)}",
        f"Requires admin: {getattr(caps, 'requires_admin', False)}", "",
        "Scopes:",
    ]
    lines.extend([f"- {scope}" for scope in caps.scopes] if caps.scopes else ["- none declared"])
    lines += ["", "Events:"]
    lines.extend([f"- {event}" for event in caps.events] if caps.events else ["- none declared"])
    if manifest.description:
        lines += ["", "Description:", manifest.description]
    return "\n".join(lines).strip()


def plugin_results_to_text(results: List[PluginResult]) -> str:
    """
    Convert plugin results into readable text.
    """

    if not results:
        return "No plugin results."

    lines: List[str] = []

    lines.append("Plugin Results")
    lines.append("=" * 60)
    lines.append(
        "Note: Plugins should distinguish local listening/binding observations from confirmed remote reachability."
    )
    lines.append("")

    for result in results:
        lines.append(f"Plugin: {result.plugin_name}")
        lines.append(f"Status: {result.status}")

        if result.summary:
            lines.append(f"Summary: {result.summary}")

        if isinstance(result.raw, dict):
            if result.raw.get("action_requests"):
                lines.append("Action requests:")
                for req in result.raw.get("action_requests", []):
                    if isinstance(req, dict):
                        lines.append(f"  - {req.get('title', 'Action request')}: {req.get('details', '')}")
            if result.raw.get("report_sections"):
                lines.append(f"Report sections contributed: {len(result.raw.get('report_sections', []))}")

        if result.findings:
            lines.append("Findings:")

            for index, finding in enumerate(result.findings, start=1):
                lines.append(f"  {index}. [{finding.severity.upper()}] {finding.title}")

                if finding.details:
                    lines.append(f"     Details: {finding.details}")

                if finding.recommendation:
                    lines.append(f"     Recommendation: {finding.recommendation}")
        else:
            lines.append("Findings: none")

        lines.append("")

    return "\n".join(lines).strip()


def plugin_results_to_markdown(results: List[PluginResult]) -> str:
    """
    Convert plugin results into Markdown.
    """

    if not results:
        return "## Plugin Results\n\nNo plugin results.\n"

    lines: List[str] = []

    lines.append("## Plugin Results")
    lines.append("")

    for result in results:
        lines.append(f"### {result.plugin_name}")
        lines.append("")
        lines.append(f"**Status:** {result.status}")
        lines.append("")

        if result.summary:
            lines.append(f"**Summary:** {result.summary}")
            lines.append("")

        if result.findings:
            for finding in result.findings:
                lines.append(f"#### [{finding.severity.upper()}] {finding.title}")
                lines.append("")

                if finding.details:
                    lines.append(f"**Details:** {finding.details}")
                    lines.append("")

                if finding.recommendation:
                    lines.append(f"**Recommendation:** {finding.recommendation}")
                    lines.append("")
        else:
            lines.append("No findings.")
            lines.append("")

    return "\n".join(lines).strip()


# ============================================================
# Plugin Health Check
# ============================================================

def plugin_health_check() -> Dict[str, Any]:
    """
    Return a simple plugin system health summary.
    """

    legacy_files = list_legacy_plugin_files()
    v2_folders = list_v2_plugin_folders()
    loaded = load_plugins()

    return {
        "plugin_dir": str(PLUGIN_DIR),
        "legacy_plugin_file_count": 0,
        "v2_plugin_folder_count": len(v2_folders),
        "loaded_plugin_count": len(loaded),
        "legacy_files": [],
        "folders": [path.name for path in v2_folders],
        "loaded": [plugin.metadata.to_dict() for plugin in loaded],
        "toml_available": _TOML_AVAILABLE,
    }


# ============================================================
# Simple Test
# ============================================================

if __name__ == "__main__":
    print("ClearNet Plugin Manager")
    print()

    ensure_plugin_folder()

    if not list_legacy_plugin_files() and not list_v2_plugin_folders():
        example_path = create_example_plugin()
        print(f"Created example plugin: {example_path}")
        print()

    metadata = list_plugin_metadata()
    print(plugin_metadata_to_text(metadata))
    print()

    print("Installed plugins (rich view):")
    for info in list_installed_plugins():
        marker = "[v2]"
        enabled_marker = "ENABLED" if info.enabled else "DISABLED"
        print(f"  {marker} {info.manifest.name} ({info.manifest.plugin_id}) "
              f"v{info.manifest.version or '?'} - {enabled_marker} - {info.status}")
    print()

    try:
        from snapshot_engine import create_snapshot

        snapshot = create_snapshot()
    except Exception:
        snapshot = None

    results = run_all_plugins(snapshot=snapshot)
    print(plugin_results_to_text(results))
