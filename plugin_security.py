"""
ClearNet - plugin_security.py

Static safety checks and audit logging for ClearNet plugins.

This module does not claim to sandbox Python. A plugin is still local code.
The goal is to make risk visible before install/enable/run, disable new
plugins by default, and leave an audit trail of plugin activity.
"""

from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import math
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from config import DATA_DIR, PLUGIN_DIR, ensure_app_dirs
from models import PluginManifest, utc_now_iso

AUDIT_DIR = DATA_DIR / "logs"
AUDIT_FILE = AUDIT_DIR / "plugin_audit.jsonl"

# Files/folders a plugin should never modify or directly target. Even if a
# plugin declares filesystem_writes=true, touching ClearNet's trust/audit
# stores is a much higher-risk behavior.
PROTECTED_CLEARNET_PATH_HINTS = [
    "trusted_plugins.json",
    "installed.json",
    "plugin_audit.jsonl",
    "security_reports",
    "logs",
    "data/logs",
    "data\\logs",
    "plugins/installed.json",
    "plugins\\installed.json",
]

PLUGIN_FILE_MAX_BYTES = 2 * 1024 * 1024
PLUGIN_TOTAL_MAX_BYTES = 20 * 1024 * 1024

NETWORK_IMPORTS = {
    "socket", "requests", "urllib", "urllib.request", "http", "http.client",
    "ftplib", "smtplib", "imaplib", "poplib", "paramiko", "telnetlib",
    "websocket", "aiohttp", "httpx",
}

PROCESS_IMPORTS = {
    "subprocess", "multiprocessing", "pty", "asyncio.subprocess",
}

SYSTEM_IMPORTS = {
    "os", "sys", "ctypes", "winreg", "platform", "shutil",
}

SUSPICIOUS_IMPORTS = {
    "ctypes": ("high", "Can call native operating-system APIs."),
    "winreg": ("high", "Can modify Windows registry keys."),
    "subprocess": ("high", "Can launch external programs or shell commands."),
    "paramiko": ("medium", "Can create SSH connections."),
    "smtplib": ("medium", "Can send email."),
    "ftplib": ("medium", "Can transfer files over FTP."),
    "socket": ("medium", "Can open raw network connections."),
    "requests": ("medium", "Can make outbound HTTP requests."),
    "urllib": ("medium", "Can make outbound HTTP requests."),
    "httpx": ("medium", "Can make outbound HTTP requests."),
    "aiohttp": ("medium", "Can make outbound HTTP requests."),
    "base64": ("low", "Sometimes used for legitimate encoding, sometimes used to hide code."),
    "marshal": ("high", "Can load opaque Python bytecode-like data."),
    "pickle": ("medium", "Unsafe when loading untrusted data."),
    "runpy": ("high", "Can execute Python modules or files dynamically."),
    "code": ("high", "Can create interactive code execution surfaces."),
    "codeop": ("medium", "Can compile dynamic Python code."),
    "imp": ("medium", "Deprecated dynamic import/loading support."),
    "importlib": ("medium", "Can dynamically import or reload modules."),
    "importlib.util": ("high", "Can load arbitrary file paths as Python modules."),
    "pty": ("high", "Can spawn pseudo-terminal sessions."),
    "tempfile": ("low", "Often legitimate, but can be used for dropper staging."),
    "threading": ("medium", "Can spawn background threads that are harder to supervise."),
    "xmlrpc": ("medium", "Can expose or call XML-RPC services."),
    "xml.etree.ElementTree": ("medium", "XML parsing can be risky with untrusted input."),
}

DANGEROUS_CALLS = {
    "eval": ("critical", "Executes a string as Python code."),
    "exec": ("critical", "Executes dynamic Python code."),
    "compile": ("high", "Can prepare dynamic code for execution."),
    "__import__": ("high", "Can dynamically import modules and hide intent."),
    "os.system": ("high", "Runs a shell command."),
    "os.popen": ("high", "Runs a shell command and captures output."),
    "subprocess.Popen": ("high", "Starts an external process."),
    "subprocess.run": ("high", "Runs an external command."),
    "subprocess.call": ("high", "Runs an external command."),
    "subprocess.check_call": ("high", "Runs an external command."),
    "subprocess.check_output": ("high", "Runs an external command."),
    "shutil.rmtree": ("high", "Can delete directory trees."),
    "os.remove": ("medium", "Can delete files."),
    "os.unlink": ("medium", "Can delete files."),
    "os.rename": ("medium", "Can move or rename files."),
    "open": ("low", "Can read or write local files."),
    "Path.open": ("low", "Can read or write local files."),
    "builtins.exec": ("critical", "Executes dynamic Python code through builtins."),
    "builtins.eval": ("critical", "Evaluates dynamic Python expressions through builtins."),
    "builtins.compile": ("high", "Compiles dynamic Python code through builtins."),
    "builtins.__import__": ("high", "Dynamically imports modules through builtins."),
    "importlib.import_module": ("high", "Dynamically imports modules."),
    "importlib.reload": ("medium", "Reloads modules and can alter runtime behavior."),
    "importlib.util.spec_from_file_location": ("high", "Can load arbitrary Python files as modules."),
    "runpy.run_path": ("critical", "Executes Python code from an arbitrary file path."),
    "runpy.run_module": ("high", "Executes a Python module dynamically."),
    "code.interact": ("critical", "Can open an interactive Python console."),
    "code.InteractiveConsole": ("high", "Can create an interactive Python console."),
    "os.execv": ("critical", "Replaces the current process image."),
    "os.execvp": ("critical", "Replaces the current process image."),
    "os.execve": ("critical", "Replaces the current process image."),
    "os.spawnv": ("high", "Spawns an external process."),
    "os.spawnvp": ("high", "Spawns an external process."),
    "os.fork": ("high", "Forks the current process on Unix-like systems."),
    "posix.system": ("high", "Runs a shell command."),
    "pty.spawn": ("critical", "Spawns a process attached to a pseudo-terminal."),
    "threading.Thread": ("high", "Can spawn a background thread that may outlive the plugin call."),
    "_thread.start_new_thread": ("high", "Can spawn a background thread that may outlive the plugin call."),
}

PERSISTENCE_PATTERNS = [
    r"startup", r"start menu", r"scheduled task", r"schtasks", r"runonce",
    r"currentversion\\run", r"launchagents", r"launchdaemons", r"crontab",
    r"systemd", r"autorun", r"~/.bashrc", r"~/.zshrc", r"~/.profile",
    r"~/library/launchagents", r"/etc/init\.d", r"/etc/systemd/system",
    r"registry::hkcu", r"hklm\\system\\currentcontrolset\\services",
]

SECRET_PATTERNS = [
    r"api[_-]?key", r"token", r"password", r"passwd", r"secret",
    r"cookie", r"credentials", r"\.env", r"id_rsa", r"ssh",
    r"AKIA[0-9A-Z]{16}",
    r"ghp_[A-Za-z0-9]{36}",
    r"xox[baprs]-[A-Za-z0-9-]+",
    r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
]

# Command / script indicators that deserve close review in plugins.
# These do not mean a plugin is definitely malicious, but they are the
# kinds of patterns a malicious plugin could use to launch PowerShell,
# hide commands, download payloads, create persistence, or modify security.
COMMAND_EXECUTION_PATTERNS = [
    (r"\bpowershell(?:\.exe)?\b", "high", "PowerShell execution reference"),
    (r"\bpwsh(?:\.exe)?\b", "high", "PowerShell Core execution reference"),
    (r"\bcmd(?:\.exe)?\b", "high", "Windows command shell reference"),
    (r"\bstart-process\b", "high", "PowerShell Start-Process reference"),
    (r"\binvoke-webrequest\b", "high", "PowerShell web download/request reference"),
    (r"\binvoke-restmethod\b", "high", "PowerShell web API request reference"),
    (r"\binvoke-expression\b|\biex\b", "critical", "PowerShell dynamic code execution reference"),
    (r"\bdownloadstring\b", "critical", "PowerShell download-and-execute style reference"),
    (r"\bencodedcommand\b|\s-enc\b", "critical", "Encoded PowerShell command reference"),
    (r"\bfrombase64string\b|base64\s*\.\s*b64decode|base64\s*\.\s*decodebytes", "high", "Base64 decode/deobfuscation reference"),
    (r"\bpython\s+-c\b|\bpy\s+-c\b", "high", "Inline Python command execution reference"),
    (r"\bcertutil\b", "high", "Windows certutil reference often used for download/encoding"),
    (r"\bbitsadmin\b", "high", "Windows BITSAdmin transfer reference"),
    (r"\bmshta\b", "critical", "Windows mshta script execution reference"),
    (r"\bwscript\b|\bcscript\b", "high", "Windows script host reference"),
    (r"\brundll32\b|\bregsvr32\b", "critical", "Windows LOLBin execution reference"),
    (r"\bschtasks\b|new-scheduledtask|register-scheduledtask", "high", "Scheduled task persistence reference"),
    (r"\breg\s+add\b|currentversion\\run|runonce", "high", "Registry persistence/reference"),
    (r"\bnetsh\b.*\badvfirewall\b", "high", "Firewall modification command reference"),
    (r"\bset-mppreference\b|add-mppreference|disableantispyware|exclusionpath", "critical", "Defender configuration tampering reference"),
    (r"\bcurl\b|\bwget\b", "medium", "Command-line web download/request reference"),
    (r"\bnew-object\s+net\.webclient\b", "high", "PowerShell WebClient reference"),
    (r"\bvssadmin\b", "high", "Windows shadow copy management reference"),
    (r"\bwmic\b", "high", "Windows WMI command reference"),
    (r"\badd-mppreference\b", "critical", "Defender exclusion/tampering reference"),
    (r"\bnew-service\b|\bsc\s+create\b", "high", "Service creation/persistence reference"),
    (r"\btaskkill\b|\btasklist\b", "medium", "Process enumeration/termination reference"),
    (r"\bwhoami\b", "medium", "Identity discovery command reference"),
    (r"\bnet\s+user\b|\bnet\s+localgroup\b", "high", "Windows account/group management reference"),
    (r"\bwevtutil\b", "high", "Windows event log utility reference"),
    (r"\bsudo\b|\bsu\s+-\b", "high", "Unix privilege escalation shell reference"),
    (r"\bchmod\s+\+s\b|\bchmod\s+777\b", "high", "Dangerous Unix permission change reference"),
    (r"\bnohup\b|\bdisown\b", "medium", "Background persistence/nohup style reference"),
]

DYNAMIC_ACCESS_NAMES = {
    "__builtins__",
    "builtins",
    "globals",
    "locals",
    "vars",
    "__dict__",
    "__class__",
    "__mro__",
    "__subclasses__",
    "__base__",
    "__bases__",
    "mro",
}

SUSPICIOUS_DYNAMIC_NAMES = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "open",
    "system",
    "popen",
    "run",
    "call",
    "check_call",
    "check_output",
    "Popen",
    "powershell",
    "cmd",
    "subprocess",
}

OBFUSCATION_CALLS = {
    "base64.b64decode": ("high", "Base64 decoding can hide command/code payloads."),
    "base64.decodebytes": ("high", "Base64 decoding can hide command/code payloads."),
    "binascii.unhexlify": ("high", "Hex decoding can hide command/code payloads."),
    "bytes.fromhex": ("high", "Hex decoding can hide command/code payloads."),
    "codecs.decode": ("medium", "Dynamic decoding can hide strings or code."),
    "zlib.decompress": ("high", "Compressed payload decompression can hide code."),
    "gzip.decompress": ("high", "Compressed payload decompression can hide code."),
    "bz2.decompress": ("high", "Compressed payload decompression can hide code."),
    "lzma.decompress": ("high", "Compressed payload decompression can hide code."),
    "marshal.loads": ("critical", "marshal.loads can load opaque Python bytecode-like payloads."),
    "pickle.loads": ("high", "pickle.loads is unsafe with untrusted data."),
    "marshal.load": ("critical", "marshal.load can load opaque Python bytecode-like payloads from a file."),
    "pickle.load": ("high", "pickle.load is unsafe with untrusted data."),
    "dill.loads": ("high", "dill.loads can deserialize executable Python objects."),
    "cloudpickle.loads": ("high", "cloudpickle.loads can deserialize executable Python objects."),
    "yaml.load": ("high", "yaml.load can be unsafe without SafeLoader."),
    "xml.etree.ElementTree.parse": ("medium", "XML parsing should be reviewed for untrusted input/XXE-style risks."),
}

LONG_RANDOM_STRING_MIN_LEN = 64
HIGH_ENTROPY_THRESHOLD = 4.75
HIGH_ENTROPY_FILE_RATIO = 0.30

SUSPICIOUS_DEPENDENCIES = {
    "requests": ("medium", "HTTP client dependency can contact external services."),
    "httpx": ("medium", "HTTP client dependency can contact external services."),
    "aiohttp": ("medium", "HTTP client dependency can contact external services."),
    "websocket-client": ("medium", "WebSocket dependency can contact external services."),
    "paramiko": ("medium", "SSH dependency can create remote connections."),
    "scapy": ("high", "Packet/network tooling dependency."),
    "impacket": ("high", "Security/network protocol tooling dependency."),
    "pywin32": ("medium", "Windows API access dependency."),
    "pypiwin32": ("medium", "Windows API access dependency."),
    "psutil": ("low", "System/process/network inspection dependency."),
    "cryptography": ("low", "Cryptography dependency; sometimes normal, sometimes used for payload handling."),
    "pycryptodome": ("medium", "Cryptography dependency; sometimes used for obfuscation or payload handling."),
    "pynput": ("critical", "Keyboard/mouse input hook dependency."),
    "keyboard": ("critical", "Keyboard input hook dependency."),
    "mouse": ("high", "Mouse input hook dependency."),
    "pyautogui": ("high", "GUI automation dependency."),
}

DEPENDENCY_FILES = {
    "requirements.txt",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "Pipfile",
}



URL_PATTERN = re.compile(r"https?://|ftp://|wss?://", re.IGNORECASE)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

RISK_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _is_public_ip_literal(text: str) -> bool:
    """Return True only for routable/public-looking IP literals."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _contains_network_destination(text: str) -> bool:
    """Detect explicit outbound destinations while ignoring local/wildcard examples."""
    if URL_PATTERN.search(text):
        return True
    for match in IP_PATTERN.finditer(text):
        if _is_public_ip_literal(match.group(0)):
            return True
    return False


def _literal_string(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _strings_in_node(node: ast.AST) -> List[str]:
    """
    Collect literal string fragments inside an AST node.

    This catches normal strings and many f-string constant fragments, which
    helps identify suspicious command text passed into subprocess/os.system.
    """

    values: List[str] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            values.append(child.value)
    return values


def _scan_command_text(
    command_text: str,
    report: PluginSecurityReport,
    file_path: Path,
    root: Path,
    line: int = 0,
    context: str = "Command/script indicator",
) -> bool:
    """
    Scan text for risky command/script patterns. Returns True if any pattern hit.
    """

    hit = False
    if not command_text:
        return False

    for pattern, severity, reason in COMMAND_EXECUTION_PATTERNS:
        if re.search(pattern, command_text, re.IGNORECASE | re.DOTALL):
            hit = True
            snippet = command_text.strip().replace("\\n", " ")
            if len(snippet) > 180:
                snippet = snippet[:177] + "..."
            _add_issue(
                report,
                severity,
                context,
                f"{reason}. Matched pattern '{pattern}'. Text: {snippet}",
                file_path,
                root,
                line=line,
                recommendation=(
                    "Only allow this if the plugin is trusted and explicitly declares "
                    "system_commands=true. Review the command text before enabling."
                ),
            )
    return hit



def _static_string_value(node: ast.AST, constants: Optional[Dict[str, str]] = None) -> Optional[str]:
    """
    Best-effort static string evaluator.

    This intentionally supports only safe, simple string construction patterns
    that are common in obfuscation, such as "sys" + "tem" or f"pow{'er'}shell".
    It does not execute plugin code.
    """

    constants = constants or {}

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value

    if isinstance(node, ast.Name) and node.id in constants:
        return constants[node.id]

    if isinstance(node, ast.JoinedStr):
        parts: List[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                inner = _static_string_value(value.value, constants)
                if inner is None:
                    return None
                parts.append(inner)
            else:
                return None
        return "".join(parts)

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_string_value(node.left, constants)
        right = _static_string_value(node.right, constants)
        if left is not None and right is not None:
            return left + right

    if isinstance(node, ast.Call):
        name = _call_name(node.func)
        if name == "''.join" or name.endswith(".join"):
            if len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple)):
                parts: List[str] = []
                for element in node.args[0].elts:
                    value = _static_string_value(element, constants)
                    if value is None:
                        return None
                    parts.append(value)
                # Only support obvious empty-string joins.
                if isinstance(node.func, ast.Attribute):
                    joiner = _static_string_value(node.func.value, constants)
                    if joiner is not None:
                        return joiner.join(parts)

    return None


def _entropy(value: str) -> float:
    if not value:
        return 0.0

    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1

    length = len(value)
    ent = 0.0
    for count in counts.values():
        p = count / length
        ent -= p * math.log2(p)
    return ent


def _looks_like_encoded_blob(value: str) -> bool:
    if len(value) < LONG_RANDOM_STRING_MIN_LEN:
        return False

    compact = re.sub(r"\s+", "", value)
    if len(compact) < LONG_RANDOM_STRING_MIN_LEN:
        return False

    # Long base64/hex-like strings are worth manual review even if entropy is
    # slightly below the threshold.
    if re.fullmatch(r"[A-Za-z0-9+/=_-]{64,}", compact):
        return _entropy(compact) >= 4.35
    if re.fullmatch(r"[A-Fa-f0-9]{64,}", compact):
        return True

    return _entropy(compact) >= HIGH_ENTROPY_THRESHOLD


def _node_contains_call(node: ast.AST, names: set[str]) -> bool:
    """
    Return True if an AST node contains a call with one of the supplied names.

    Used to flag recursive string obfuscation such as:
        "".join([chr(115), chr(121), ...])
    inside getattr() or __import__().
    """

    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            call_name = _call_name(child.func)
            if call_name in names or any(call_name.endswith(f".{name}") for name in names):
                return True
    return False


def _scan_dynamic_access(
    node: ast.Call,
    name: str,
    report: PluginSecurityReport,
    file_path: Path,
    root: Path,
    constants: Optional[Dict[str, str]] = None,
) -> bool:
    """
    Detect getattr/__builtins__/globals style dynamic access to sensitive names.
    Returns True when it sees a risky dynamic access pattern.
    """

    hit = False
    line = getattr(node, "lineno", 0)

    if name == "getattr":
        attr_node = node.args[1] if len(node.args) >= 2 else None
        attr_value = _static_string_value(attr_node, constants) if attr_node is not None else None
        target_name = _call_name(node.args[0]) if node.args else ""

        if attr_node is not None and _node_contains_call(attr_node, {"chr", "join"}):
            hit = True
            _add_issue(
                report,
                "critical",
                "Obfuscated getattr attribute",
                "getattr() builds its attribute using chr()/join()-style string construction. This can hide names such as system, exec, or Popen.",
                file_path,
                root,
                line=line,
                recommendation="Do not enable unless this is fully reviewed and expected.",
            )

        if attr_value is None:
            hit = True
            _add_issue(
                report,
                "critical",
                "Dynamic getattr access",
                "getattr() uses a non-literal attribute name. This can hide calls such as os.system or subprocess.Popen.",
                file_path,
                root,
                line=line,
                recommendation="Manually review dynamic attribute access before enabling this plugin.",
            )
        else:
            lowered = attr_value.lower()
            if lowered in {x.lower() for x in SUSPICIOUS_DYNAMIC_NAMES} or lowered in {"system", "popen"}:
                hit = True
                _add_issue(
                    report,
                    "critical",
                    "Dynamic access to sensitive attribute",
                    f"getattr() resolves sensitive attribute '{attr_value}' on '{target_name or 'unknown target'}'.",
                    file_path,
                    root,
                    line=line,
                    recommendation="Do not enable unless this is expected and system_commands=true is declared.",
                )

    if name == "__import__":
        import_node = node.args[0] if node.args else None
        import_value = _static_string_value(import_node, constants) if import_node is not None else None

        if import_node is not None and _node_contains_call(import_node, {"chr", "join"}):
            hit = True
            _add_issue(
                report,
                "critical",
                "Obfuscated dynamic import",
                "__import__() builds the module name using chr()/join()-style string construction.",
                file_path,
                root,
                line=line,
                recommendation="Manually review dynamic imports before enabling this plugin.",
            )

        if import_value is None:
            hit = True
            _add_issue(
                report,
                "high",
                "Dynamic import target",
                "__import__() uses a non-literal module name.",
                file_path,
                root,
                line=line,
                recommendation="Dynamic imports make plugin behavior harder to review.",
            )

    if name in {"globals", "locals", "vars"}:
        hit = True
        _add_issue(
            report,
            "high",
            "Dynamic namespace access",
            f"Calls {name}(), which can be used to reach hidden functions or bypass simple static checks.",
            file_path,
            root,
            line=line,
            recommendation="Manually review why this plugin needs dynamic namespace access.",
        )

    return hit


def _scan_sys_path_manipulation(
    node: ast.AST,
    report: PluginSecurityReport,
    file_path: Path,
    root: Path,
) -> bool:
    """
    Flag assignments/mutations involving sys.path.

    Changing sys.path can hijack later imports by placing a malicious folder
    ahead of normal module locations.
    """

    hit = False

    def touches_sys_path(target: ast.AST) -> bool:
        name = _call_name(target)
        if name == "sys.path" or name.startswith("sys.path."):
            return True
        if isinstance(target, ast.Subscript):
            return _call_name(target.value) == "sys.path"
        return False

    targets = []

    if isinstance(node, ast.Assign):
        targets.extend(list(node.targets))
    elif isinstance(node, ast.AnnAssign):
        targets.append(node.target)
    elif isinstance(node, ast.AugAssign):
        targets.append(node.target)
    elif isinstance(node, ast.Delete):
        targets.extend(list(node.targets))
    elif isinstance(node, ast.Call):
        call_name = _call_name(node.func)
        if call_name.startswith("sys.path.") or call_name in {
            "sys.path.append",
            "sys.path.insert",
            "sys.path.extend",
            "sys.path.remove",
            "sys.path.pop",
            "sys.path.clear",
        }:
            targets.append(node.func)

    for target in targets:
        if touches_sys_path(target):
            hit = True
            _add_issue(
                report,
                "critical",
                "sys.path manipulation",
                "Plugin modifies or mutates sys.path. This can hijack future imports by redirecting module resolution.",
                file_path,
                root,
                line=getattr(node, "lineno", 0),
                recommendation="Do not enable unless this is a trusted plugin loader and the behavior is fully understood.",
            )

    return hit


def _scan_sys_modules_manipulation(
    node: ast.AST,
    report: PluginSecurityReport,
    file_path: Path,
    root: Path,
) -> bool:
    """
    Flag assignments/deletions/mutations involving sys.modules.

    A malicious plugin can poison sys.modules to redirect later imports
    to attacker-controlled module objects.
    """

    hit = False

    def touches_sys_modules(target: ast.AST) -> bool:
        name = _call_name(target)
        if name == "sys.modules" or name.startswith("sys.modules."):
            return True
        if isinstance(target, ast.Subscript):
            return _call_name(target.value) == "sys.modules"
        return False

    targets: List[ast.AST] = []

    if isinstance(node, ast.Assign):
        targets.extend(list(node.targets))
    elif isinstance(node, ast.AnnAssign):
        targets.append(node.target)
    elif isinstance(node, ast.AugAssign):
        targets.append(node.target)
    elif isinstance(node, ast.Delete):
        targets.extend(list(node.targets))
    elif isinstance(node, ast.Call):
        call_name = _call_name(node.func)
        if call_name.startswith("sys.modules.") or call_name in {
            "sys.modules.pop",
            "sys.modules.clear",
            "sys.modules.update",
            "sys.modules.setdefault",
        }:
            targets.append(node.func)

    for target in targets:
        if touches_sys_modules(target):
            hit = True
            _add_issue(
                report,
                "critical",
                "sys.modules manipulation",
                "Plugin modifies or mutates sys.modules. This can poison imports and redirect ClearNet or plugin imports to attacker-controlled code.",
                file_path,
                root,
                line=getattr(node, "lineno", 0),
                recommendation="Do not enable unless this is a trusted plugin loader and the behavior is fully understood.",
            )

    return hit


def _scan_subscript_dynamic_access(
    node: ast.Subscript,
    report: PluginSecurityReport,
    file_path: Path,
    root: Path,
    constants: Optional[Dict[str, str]] = None,
) -> bool:
    """
    Detect __builtins__['exec'], globals()['eval'], obj.__dict__['system'], etc.
    """

    target_name = _call_name(node.value)
    if isinstance(node.value, ast.Call):
        target_name = _call_name(node.value.func)
    key = None

    # Python 3.9+ slice is expression directly.
    key = _static_string_value(getattr(node, "slice", None), constants)

    if not target_name:
        return False

    line = getattr(node, "lineno", 0)
    target_lower = target_name.lower()
    key_lower = (key or "").lower()

    if any(marker.lower() in target_lower for marker in DYNAMIC_ACCESS_NAMES):
        severity = "critical" if key_lower in {x.lower() for x in SUSPICIOUS_DYNAMIC_NAMES} else "high"
        detail_key = f" key '{key}'" if key else " a dynamic/non-literal key"
        _add_issue(
            report,
            severity,
            "Dynamic dictionary/builtins access",
            f"Accesses '{target_name}' with{detail_key}. This can hide dangerous functions such as exec, eval, __import__, or os.system.",
            file_path,
            root,
            line=line,
            recommendation="Manually review dynamic namespace/builtins access before enabling.",
        )
        return True

    return False


def _call_appears_to_write_file(node: ast.Call, name: str) -> bool:
    """Heuristic: distinguish read-only file access from writes."""
    if name in {"Path.write_text", "Path.write_bytes"} or name.endswith(".write_text") or name.endswith(".write_bytes"):
        return True

    if name not in {"open", "Path.open"} and not name.endswith(".open"):
        return False

    mode = ""
    if name == "open" or name.endswith("open"):
        if len(node.args) >= 2:
            mode = _literal_string(node.args[1])
        for kw in node.keywords:
            if kw.arg == "mode":
                mode = _literal_string(kw.value)

    # Python open() defaults to read mode. Treat unknown/dynamic mode as
    # review-worthy only if it explicitly contains a write-ish character.
    return any(ch in mode for ch in ("w", "a", "x", "+"))


@dataclass
class PluginSecurityIssue:
    severity: str
    title: str
    details: str
    file: str = ""
    line: int = 0
    recommendation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PluginSecurityReport:
    plugin_id: str = ""
    scanned_path: str = ""
    scanned_at: str = ""
    file_count: int = 0
    total_bytes: int = 0
    sha256: str = ""
    risk_level: str = "info"
    risk_score: int = 0
    issues: List[PluginSecurityIssue] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def has_high_or_worse(self) -> bool:
        return RISK_ORDER.get(self.risk_level, 0) >= RISK_ORDER["high"]

    @property
    def has_critical(self) -> bool:
        return RISK_ORDER.get(self.risk_level, 0) >= RISK_ORDER["critical"]

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["issues"] = [issue.to_dict() for issue in self.issues]
        return data


def _severity_score(severity: str) -> int:
    return {"info": 0, "low": 1, "medium": 3, "high": 7, "critical": 15}.get(severity, 0)


def _score_to_level(score: int, max_sev: str) -> str:
    if RISK_ORDER.get(max_sev, 0) >= RISK_ORDER["critical"]:
        return "critical"
    if score >= 14 or max_sev == "high":
        return "high"
    if score >= 6 or max_sev == "medium":
        return "medium"
    if score >= 1 or max_sev == "low":
        return "low"
    return "info"


def _iter_plugin_files(path: Path) -> List[Path]:
    if path.is_file():
        return [path]
    files: List[Path] = []
    for item in path.rglob("*"):
        if item.is_file():
            if "__pycache__" in item.parts:
                continue
            files.append(item)
    return files


def _package_hash(files: Iterable[Path], root: Path) -> Tuple[str, int, int]:
    h = hashlib.sha256()
    count = 0
    total = 0
    for file_path in sorted(files, key=lambda p: str(p.relative_to(root) if root.is_dir() else p.name)):
        count += 1
        try:
            data = file_path.read_bytes()
        except Exception:
            continue
        total += len(data)
        rel = str(file_path.relative_to(root) if root.is_dir() else file_path.name).replace("\\", "/")
        h.update(rel.encode("utf-8", errors="replace"))
        h.update(b"\0")
        h.update(data)
        h.update(b"\0")
    return h.hexdigest(), count, total


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        left = _call_name(node.value)
        return f"{left}.{node.attr}" if left else node.attr
    if isinstance(node, ast.Call):
        return _call_name(node.func)
    return ""


def _resolve_alias_name(name: str, aliases: Dict[str, str]) -> str:
    if not name:
        return name

    parts = name.split(".")
    if parts[0] in aliases:
        return ".".join([aliases[parts[0]]] + parts[1:])

    if name in aliases:
        return aliases[name]

    return name


def _module_string_constants(tree: ast.AST) -> Dict[str, str]:
    constants: Dict[str, str] = {}

    body = getattr(tree, "body", [])
    for node in body:
        if isinstance(node, ast.Assign):
            value = _static_string_value(node.value, constants)
            if value is None:
                continue
            for target in node.targets:
                if isinstance(target, ast.Name):
                    constants[target.id] = value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            value = _static_string_value(node.value, constants)
            if value is not None:
                constants[node.target.id] = value

    return constants


def _scan_raw_text_fallback(
    text: str,
    report: PluginSecurityReport,
    file_path: Path,
    root: Path,
    reason: str = "Raw text sweep",
) -> None:
    lower_text = text.lower()

    for pattern in PERSISTENCE_PATTERNS:
        if re.search(pattern, lower_text):
            _add_issue(report, "high", f"{reason}: persistence text found", f"Matched pattern '{pattern}'.", file_path, root, recommendation="Check for startup, scheduled task, registry Run, service, cron, or shell-profile persistence behaviour.")

    if _scan_command_text(text, report, file_path, root, context=f"{reason}: suspicious command indicator"):
        pass

    for pattern in SECRET_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            _add_issue(report, "medium", f"{reason}: credential/secret indicator", f"Matched pattern '{pattern}'.", file_path, root, recommendation="Check that the plugin is not collecting or embedding credentials, tokens, cookies, or private keys.")

    if _contains_network_destination(text):
        _add_issue(report, "medium", f"{reason}: network destination text found", "The file contains a URL or public IP address literal.", file_path, root, recommendation="Confirm any outbound destination is documented and expected.")

    _scan_protected_clearnet_paths(text, report, file_path, root)


def _scan_source_encoding(text: str, report: PluginSecurityReport, file_path: Path, root: Path) -> None:
    first_two = "\n".join(text.splitlines()[:2])
    match = re.search(r"coding[:=]\s*([-\w.]+)", first_two, re.IGNORECASE)
    if not match:
        return

    encoding = match.group(1).lower()
    allowed = {"utf-8", "utf8", "ascii", "latin-1", "latin1"}
    if encoding not in allowed:
        _add_issue(
            report,
            "high",
            "Unusual Python source encoding",
            f"Python file declares source encoding '{encoding}'. Unusual encodings can hide source text from reviewers.",
            file_path,
            root,
            recommendation="Manually review the decoded source before enabling this plugin.",
        )


def _add_issue(report: PluginSecurityReport, severity: str, title: str, details: str, file: Path, root: Path, line: int = 0, recommendation: str = "") -> None:
    try:
        rel = str(file.relative_to(root)) if root.is_dir() else file.name
    except Exception:
        rel = str(file)
    report.issues.append(PluginSecurityIssue(
        severity=severity,
        title=title,
        details=details,
        file=rel.replace("\\", "/"),
        line=line,
        recommendation=recommendation,
    ))



def _scan_protected_clearnet_paths(
    text: str,
    report: PluginSecurityReport,
    file_path: Path,
    root: Path,
) -> bool:
    """
    Flag references to ClearNet's own trust/audit/data stores.

    General filesystem access is one thing. Touching ClearNet's plugin
    registry, trust store, or audit logs is a separate integrity risk.
    """

    hit = False
    lowered = text.lower()

    for hint in PROTECTED_CLEARNET_PATH_HINTS:
        if hint.lower() in lowered:
            hit = True
            _add_issue(
                report,
                "critical",
                "ClearNet trust/audit store reference",
                f"Plugin references protected ClearNet path or file hint: '{hint}'.",
                file_path,
                root,
                recommendation=(
                    "Plugins should not read or modify ClearNet trust stores, plugin registry, "
                    "security reports, or audit logs. Do not enable unless this is an official "
                    "maintenance plugin and fully reviewed."
                ),
            )

    # Also catch direct DATA_DIR / PLUGIN_DIR references in plugin code.
    if re.search(r"\b(DATA_DIR|PLUGIN_DIR|AUDIT_FILE|AUDIT_DIR)\b", text):
        hit = True
        _add_issue(
            report,
            "high",
            "ClearNet internal data path reference",
            "Plugin references ClearNet internal data path constants.",
            file_path,
            root,
            recommendation="Review carefully. Plugins should normally use ctx.storage, ctx.reports, and scoped APIs instead of direct ClearNet paths.",
        )

    return hit


def _collect_import_aliases(tree: ast.AST) -> Dict[str, str]:
    """
    First-pass alias collection.

    This avoids ast.walk ordering problems where a function body using an alias
    appears before the import statement in traversal order.
    """

    aliases: Dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name.strip()
                if alias.asname:
                    aliases[alias.asname] = name
                else:
                    aliases[name.split(".")[0]] = name.split(".")[0]

        elif isinstance(node, ast.ImportFrom):
            module = (node.module or "").strip()
            for alias in node.names:
                imported_name = f"{module}.{alias.name}" if module else alias.name
                aliases[alias.asname or alias.name] = imported_name

    return aliases


def _collect_assignment_aliases(tree: ast.AST, aliases: Dict[str, str], constants: Dict[str, str]) -> Dict[str, str]:
    """
    Best-effort assignment alias tracking.

    Catches common evasion patterns:
        danger = os.system
        runner = subprocess.run
        alias = getattr(os, "sys" + "tem")
    """

    result = dict(aliases)

    # A few passes allow simple chains such as a = os.system; b = a.
    for _ in range(3):
        changed = False

        for node in ast.walk(tree):
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue

            value_node = node.value
            if value_node is None:
                continue

            value_name = ""
            if isinstance(value_node, ast.Call) and _call_name(value_node.func) == "getattr":
                if len(value_node.args) >= 2:
                    target = _resolve_alias_name(_call_name(value_node.args[0]), result)
                    attr = _static_string_value(value_node.args[1], constants)
                    if target and attr:
                        value_name = f"{target}.{attr}"
            else:
                value_name = _resolve_alias_name(_call_name(value_node), result)

            if not value_name:
                continue

            targets = list(node.targets) if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    if result.get(target.id) != value_name:
                        result[target.id] = value_name
                        changed = True

        if not changed:
            break

    return result


def _is_literal_command_argument(node: ast.AST, constants: Dict[str, str]) -> bool:
    if _static_string_value(node, constants) is not None:
        return True

    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_static_string_value(element, constants) is not None for element in node.elts)

    return False


def _scan_subprocess_shell_true(
    node: ast.Call,
    name: str,
    report: PluginSecurityReport,
    file_path: Path,
    root: Path,
    constants: Dict[str, str],
) -> bool:
    """
    subprocess.*(..., shell=True) with a dynamic command is a high-confidence
    danger signal.
    """

    if not (name.startswith("subprocess.") or name in {"Popen", "run", "call", "check_call", "check_output"}):
        return False

    shell_true = False
    for kw in node.keywords:
        if kw.arg == "shell":
            if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                shell_true = True
            elif not isinstance(kw.value, ast.Constant):
                shell_true = True

    if not shell_true:
        return False

    first_arg = node.args[0] if node.args else None
    dynamic_command = first_arg is None or not _is_literal_command_argument(first_arg, constants)

    severity = "critical" if dynamic_command else "high"
    details = (
        "subprocess call uses shell=True with a dynamic/non-literal command argument."
        if dynamic_command
        else "subprocess call uses shell=True."
    )

    _add_issue(
        report,
        severity,
        "subprocess shell=True usage",
        details,
        file_path,
        root,
        line=getattr(node, "lineno", 0),
        recommendation="Avoid shell=True in plugins. If absolutely required, declare system_commands=true and keep the command literal and reviewable.",
    )
    return True


def _scan_python_file(file_path: Path, root: Path, report: PluginSecurityReport, manifest: Optional[PluginManifest]) -> None:
    try:
        raw = file_path.read_bytes()
    except Exception as exc:
        report.errors.append(f"Could not read {file_path}: {exc}")
        return

    if len(raw) > PLUGIN_FILE_MAX_BYTES:
        _add_issue(report, "high", "Large Python file", f"Python file is {len(raw)} bytes, above the safety review limit.", file_path, root, recommendation="Manually review this plugin before enabling.")

    text = raw.decode("utf-8", errors="replace")
    _scan_source_encoding(text, report, file_path, root)
    protected_path_seen = _scan_protected_clearnet_paths(text, report, file_path, root)

    try:
        tree = ast.parse(text, filename=str(file_path))
    except SyntaxError as exc:
        _add_issue(report, "high", "Python syntax error", str(exc), file_path, root, line=getattr(exc, "lineno", 0) or 0, recommendation="Do not enable until the syntax error is fixed.")
        _scan_raw_text_fallback(text, report, file_path, root, reason="Syntax-error raw sweep")
        return

    module_constants = _module_string_constants(tree)
    aliases: Dict[str, str] = _collect_import_aliases(tree)
    aliases = _collect_assignment_aliases(tree, aliases, module_constants)

    imported: List[str] = []
    file_write_seen = False
    process_or_shell_seen = False
    suspicious_command_text_seen = False
    dynamic_access_seen = bool(protected_path_seen)
    obfuscation_seen = False

    literal_strings = _strings_in_node(tree)
    encoded_blob_count = 0
    encoded_blob_bytes = 0
    for literal in literal_strings:
        if _looks_like_encoded_blob(literal):
            encoded_blob_count += 1
            encoded_blob_bytes += len(literal)

    if encoded_blob_count:
        ratio = encoded_blob_bytes / max(1, len(text))
        severity = "high" if ratio >= HIGH_ENTROPY_FILE_RATIO else "medium"
        _add_issue(
            report,
            severity,
            "High-entropy or encoded string content",
            f"Found {encoded_blob_count} long encoded/high-entropy string(s), covering about {ratio:.0%} of the file.",
            file_path,
            root,
            recommendation="Manually review for packed, encrypted, or hidden command/code payloads.",
        )
        obfuscation_seen = True

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name.strip()
                imported.append(name)
                root_name = name.split(".")[0]
                if name in SUSPICIOUS_IMPORTS or root_name in SUSPICIOUS_IMPORTS:
                    sev, reason = SUSPICIOUS_IMPORTS.get(name, SUSPICIOUS_IMPORTS.get(root_name, ("low", "Potentially sensitive import.")))
                    _add_issue(report, sev, "Sensitive import", f"Imports '{name}'. {reason}", file_path, root, line=node.lineno, recommendation="Confirm the plugin genuinely needs this import.")

        elif isinstance(node, ast.ImportFrom):
            module = (node.module or "").strip()
            imported.append(module)
            root_name = module.split(".")[0]
            if module in SUSPICIOUS_IMPORTS or root_name in SUSPICIOUS_IMPORTS:
                sev, reason = SUSPICIOUS_IMPORTS.get(module, SUSPICIOUS_IMPORTS.get(root_name, ("low", "Potentially sensitive import.")))
                _add_issue(report, sev, "Sensitive import", f"Imports from '{module}'. {reason}", file_path, root, line=node.lineno, recommendation="Confirm the plugin genuinely needs this import.")

        elif isinstance(node, ast.Call):
            raw_name = _call_name(node.func)
            name = _resolve_alias_name(raw_name, aliases)

            if _scan_dynamic_access(node, name, report, file_path, root, constants=module_constants):
                dynamic_access_seen = True

            if name in OBFUSCATION_CALLS:
                sev, reason = OBFUSCATION_CALLS[name]
                obfuscation_seen = True
                _add_issue(
                    report,
                    sev,
                    "Obfuscation/decode call",
                    f"Calls '{name}'. {reason}",
                    file_path,
                    root,
                    line=getattr(node, "lineno", 0),
                    recommendation="Review decoded/decompressed payloads before enabling this plugin.",
                )

            if name in DANGEROUS_CALLS:
                sev, reason = DANGEROUS_CALLS[name]
                _add_issue(report, sev, "Sensitive function call", f"Calls '{name}'. {reason}", file_path, root, line=getattr(node, "lineno", 0), recommendation="Only allow this if the plugin is trusted and the behaviour is expected.")

            if _scan_subprocess_shell_true(node, name, report, file_path, root, module_constants):
                process_or_shell_seen = True

            if (
                name in DANGEROUS_CALLS
                or name.startswith("subprocess.")
                or name in {"os.system", "os.popen"}
            ):
                process_or_shell_seen = True
                for command_text in _strings_in_node(node):
                    if _scan_command_text(
                        command_text,
                        report,
                        file_path,
                        root,
                        line=getattr(node, "lineno", 0),
                        context="Suspicious command text",
                    ):
                        suspicious_command_text_seen = True

            if _call_appears_to_write_file(node, name):
                file_write_seen = True

            if _scan_sys_modules_manipulation(node, report, file_path, root):
                dynamic_access_seen = True
            if _scan_sys_path_manipulation(node, report, file_path, root):
                dynamic_access_seen = True

        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Delete)):
            if _scan_sys_modules_manipulation(node, report, file_path, root):
                dynamic_access_seen = True
            if _scan_sys_path_manipulation(node, report, file_path, root):
                dynamic_access_seen = True

        elif isinstance(node, ast.Subscript):
            if _scan_subscript_dynamic_access(node, report, file_path, root, constants=module_constants):
                dynamic_access_seen = True

        elif isinstance(node, ast.Attribute):
            full_name = _call_name(node)
            lowered = full_name.lower()
            if any(marker.lower() in lowered for marker in DYNAMIC_ACCESS_NAMES):
                dynamic_access_seen = True
                _add_issue(
                    report,
                    "high",
                    "Dynamic/builtins attribute access",
                    f"Accesses '{full_name}', which can be used to reach sensitive functions dynamically.",
                    file_path,
                    root,
                    line=getattr(node, "lineno", 0),
                    recommendation="Manually review dynamic/builtins access before enabling.",
                )

        elif isinstance(node, ast.Name):
            if node.id in {"__builtins__", "__loader__", "__spec__"}:
                dynamic_access_seen = True
                _add_issue(
                    report,
                    "high",
                    "Sensitive Python runtime name access",
                    f"References '{node.id}'.",
                    file_path,
                    root,
                    line=getattr(node, "lineno", 0),
                    recommendation="Manually review direct access to Python runtime internals.",
                )

    lower_text = text.lower()
    for pattern in PERSISTENCE_PATTERNS:
        if re.search(pattern, lower_text):
            _add_issue(report, "high", "Persistence-related text found", f"Matched pattern '{pattern}'.", file_path, root, recommendation="Check for startup, scheduled task, registry Run, service, or cron persistence behaviour.")

    if _scan_command_text(
        text,
        report,
        file_path,
        root,
        context="Suspicious script/command indicator",
    ):
        suspicious_command_text_seen = True

    for pattern in SECRET_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            _add_issue(report, "medium", "Credential-related text found", f"Matched pattern '{pattern}'.", file_path, root, recommendation="Check that the plugin is not collecting credentials, tokens, cookies, or private keys.")

    if _contains_network_destination(text):
        sev = "medium"
        if manifest is not None and not manifest.capabilities.network_access:
            sev = "high"
        _add_issue(report, sev, "Network destination text found", "The plugin contains a URL or public IP address literal.", file_path, root, recommendation="Confirm any outbound destination is documented and expected.")

    if manifest is not None:
        caps = manifest.capabilities
        declared_network = bool(getattr(caps, "network_access", False) or getattr(caps, "internet_access", False))
        declared_writes = bool(getattr(caps, "filesystem_writes", False))
        declared_commands = bool(getattr(caps, "system_commands", False))
        imported_roots = {name.split(".")[0] for name in imported}

        if not declared_network and imported_roots.intersection({m.split('.')[0] for m in NETWORK_IMPORTS}):
            _add_issue(report, "high", "Network capability mismatch", "Plugin imports network-capable modules but plugin.toml does not declare network_access=true or internet_access=true.", file_path, root, recommendation="Update the manifest or remove network behaviour.")

        if not declared_writes and file_write_seen:
            _add_issue(report, "medium", "Filesystem-write capability mismatch", "Plugin appears able to write files but plugin.toml does not declare filesystem_writes=true.", file_path, root, recommendation="Update the manifest or keep file writes inside the plugin folder only.")

        if not declared_commands and (
            process_or_shell_seen
            or suspicious_command_text_seen
            or dynamic_access_seen
            or imported_roots.intersection({m.split('.')[0] for m in PROCESS_IMPORTS})
        ):
            _add_issue(report, "critical", "System-command capability mismatch", "Plugin appears able to launch commands, use dynamic runtime access, or contains command-execution indicators, but plugin.toml does not declare system_commands=true.", file_path, root, recommendation="Do not enable unless you fully trust the plugin and the manifest honestly declares this behaviour.")

        if obfuscation_seen and not declared_commands:
            _add_issue(report, "high", "Obfuscation requires manual review", "Plugin contains encoded/decode/decompression indicators but does not declare system_commands=true.", file_path, root, recommendation="Review hidden/decoded content before enabling this plugin.")




def calculate_plugin_hash(path: Path) -> str:
    """
    Return the same deterministic SHA256 package hash used by scan_plugin_path.

    This is intentionally exported for plugin trust/change detection. It hashes
    relative file paths and file contents, ignoring __pycache__ just like the
    security scanner.
    """

    path = Path(path)
    if not path.exists():
        return ""

    root = path if path.is_dir() else path.parent
    files = _iter_plugin_files(path)
    sha, _count, _total = _package_hash(files, root)
    return sha



def _normalise_dependency_name(value: str) -> str:
    text = str(value or "").strip().lower()
    text = re.split(r"[<>=!~;\\[\\]\\s]", text, maxsplit=1)[0]
    text = text.replace("_", "-")
    return text


def _scan_dependency_file(file_path: Path, root: Path, report: PluginSecurityReport, manifest: Optional[PluginManifest]) -> None:
    """
    Lightweight dependency review.

    This does not query vulnerability databases, because ClearNet should remain
    local-first. It flags dependency files and known sensitive packages so users
    know when a plugin may pull in extra code.
    """

    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        _add_issue(report, "medium", "Dependency file unreadable", f"Could not read dependency file: {exc}", file_path, root)
        return

    _add_issue(
        report,
        "medium",
        "Dependency file present",
        f"Plugin includes dependency file '{file_path.name}'. Dependencies add supply-chain risk and should be reviewed before installation.",
        file_path,
        root,
        recommendation="Prefer plugins with no external dependencies. Review every dependency before enabling.",
    )

    lowered = text.lower()
    declared_network = False
    declared_commands = False
    if manifest is not None:
        caps = manifest.capabilities
        declared_network = bool(getattr(caps, "network_access", False) or getattr(caps, "internet_access", False))
        declared_commands = bool(getattr(caps, "system_commands", False))

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        dep = _normalise_dependency_name(line)
        if not dep:
            continue

        if dep in SUSPICIOUS_DEPENDENCIES:
            sev, reason = SUSPICIOUS_DEPENDENCIES[dep]
            _add_issue(
                report,
                sev,
                "Sensitive dependency declared",
                f"Dependency '{dep}' found. {reason}",
                file_path,
                root,
                recommendation="Review why the plugin needs this dependency and whether the manifest declares matching access.",
            )

    if not declared_network and any(name in lowered for name in ("requests", "httpx", "aiohttp", "socket", "paramiko", "scapy", "impacket")):
        _add_issue(
            report,
            "high",
            "Dependency/network capability mismatch",
            "Dependency file suggests network-capable packages, but the manifest does not declare network_access=true or internet_access=true.",
            file_path,
            root,
            recommendation="Do not enable until the manifest honestly declares network/internet access or the dependency is removed.",
        )

    if not declared_commands and any(name in lowered for name in ("pywin32", "pypiwin32", "pyautogui", "pynput", "keyboard", "mouse", "impacket")):
        _add_issue(
            report,
            "high",
            "Dependency/system capability mismatch",
            "Dependency file suggests system-control packages, but the manifest does not declare system_commands=true.",
            file_path,
            root,
            recommendation="Do not enable until the manifest honestly declares system command/control behavior or the dependency is removed.",
        )


def scan_plugin_path(path: Path, manifest: Optional[PluginManifest] = None) -> PluginSecurityReport:
    path = Path(path)
    report = PluginSecurityReport(
        plugin_id=(manifest.plugin_id if manifest else path.stem),
        scanned_path=str(path),
        scanned_at=utc_now_iso(),
    )

    if not path.exists():
        report.errors.append(f"Path does not exist: {path}")
        report.risk_level = "high"
        report.risk_score = 7
        return report

    root = path if path.is_dir() else path.parent
    files = _iter_plugin_files(path)
    sha, count, total = _package_hash(files, root)
    report.sha256 = sha
    report.file_count = count
    report.total_bytes = total

    if total > PLUGIN_TOTAL_MAX_BYTES:
        report.issues.append(PluginSecurityIssue(
            severity="high",
            title="Large plugin package",
            details=f"Plugin package is {total} bytes, above the safety review limit.",
            recommendation="Manually review before enabling.",
        ))

    for item in files:
        if item.is_symlink():
            try:
                resolved = item.resolve()
                root_resolved = root.resolve()
                outside = root_resolved not in resolved.parents and resolved != root_resolved
            except Exception:
                outside = True
            severity = "critical" if outside else "high"
            _add_issue(report, severity, "Symlink inside plugin package", f"Contains symlink '{item.name}'" + (" pointing outside the plugin tree." if outside else "."), item, root, recommendation="Do not enable plugins containing symlinks unless fully trusted.")

        suffix = item.suffix.lower()
        if suffix in {".exe", ".dll", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".js", ".jse", ".wsf", ".scr", ".hta"}:
            _add_issue(report, "high", "Executable or script payload", f"Contains '{item.name}'.", item, root, recommendation="Plugins should usually be Python/text only. Review this payload carefully.")
        if suffix in {".pyc", ".pyo"}:
            _add_issue(report, "high", "Compiled Python payload", f"Contains compiled Python file '{item.name}'.", item, root, recommendation="Compiled Python payloads are harder to review. Prefer source-only plugins.")
        if suffix in {".zip", ".egg", ".whl"}:
            _add_issue(report, "high", "Bundled import/archive payload", f"Contains archive/import package '{item.name}'.", item, root, recommendation="Review bundled archives/wheels carefully. They may contain hidden importable code.")
        if item.name in DEPENDENCY_FILES:
            _scan_dependency_file(item, root, report, manifest)
        if suffix == ".py":
            _scan_python_file(item, root, report, manifest)

    score = 0
    max_sev = "info"
    for issue in report.issues:
        score += _severity_score(issue.severity)
        if RISK_ORDER.get(issue.severity, 0) > RISK_ORDER.get(max_sev, 0):
            max_sev = issue.severity

    report.risk_score = score
    report.risk_level = _score_to_level(score, max_sev)
    return report


def plugin_security_report_to_text(report: PluginSecurityReport) -> str:
    lines: List[str] = []
    lines.append("Plugin Security Review")
    lines.append("=" * 60)
    lines.append(f"Plugin id: {report.plugin_id or '(unknown)'}")
    lines.append(f"Risk level: {report.risk_level.upper()}  Score: {report.risk_score}")
    lines.append(f"Files: {report.file_count}  Bytes: {report.total_bytes}")
    if report.sha256:
        lines.append(f"Package SHA256: {report.sha256}")
    if report.scanned_path:
        lines.append(f"Path: {report.scanned_path}")
    lines.append("")

    if report.errors:
        lines.append("Errors:")
        for err in report.errors:
            lines.append(f"- {err}")
        lines.append("")

    if not report.issues:
        lines.append("No suspicious static indicators were found.")
    else:
        lines.append("Issues:")
        for idx, issue in enumerate(report.issues, start=1):
            loc = f" ({issue.file}:{issue.line})" if issue.file and issue.line else (f" ({issue.file})" if issue.file else "")
            lines.append(f"{idx}. [{issue.severity.upper()}] {issue.title}{loc}")
            lines.append(f"   {issue.details}")
            if issue.recommendation:
                lines.append(f"   Recommendation: {issue.recommendation}")
    return "\n".join(lines).strip()


def write_security_report(plugin_id: str, report: PluginSecurityReport) -> None:
    try:
        ensure_app_dirs()
        path = PLUGIN_DIR / f".{plugin_id}.security.json"
        path.write_text(json.dumps(report.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
    except Exception:
        pass


def read_security_report(plugin_id: str) -> Optional[PluginSecurityReport]:
    path = PLUGIN_DIR / f".{plugin_id}.security.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        report = PluginSecurityReport(
            plugin_id=str(data.get("plugin_id", plugin_id)),
            scanned_path=str(data.get("scanned_path", "")),
            scanned_at=str(data.get("scanned_at", "")),
            file_count=int(data.get("file_count", 0) or 0),
            total_bytes=int(data.get("total_bytes", 0) or 0),
            sha256=str(data.get("sha256", "")),
            risk_level=str(data.get("risk_level", "info")),
            risk_score=int(data.get("risk_score", 0) or 0),
            errors=[str(x) for x in data.get("errors", []) if isinstance(x, str)],
        )
        for raw in data.get("issues", []):
            if isinstance(raw, dict):
                report.issues.append(PluginSecurityIssue(
                    severity=str(raw.get("severity", "info")),
                    title=str(raw.get("title", "")),
                    details=str(raw.get("details", "")),
                    file=str(raw.get("file", "")),
                    line=int(raw.get("line", 0) or 0),
                    recommendation=str(raw.get("recommendation", "")),
                ))
        return report
    except Exception:
        return None


def append_plugin_audit_event(action: str, plugin_id: str, details: Optional[Dict[str, Any]] = None) -> None:
    try:
        ensure_app_dirs()
        AUDIT_DIR.mkdir(parents=True, exist_ok=True)
        record = {
            "timestamp": utc_now_iso(),
            "action": action,
            "plugin_id": plugin_id,
            "details": details or {},
        }
        with AUDIT_FILE.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
    except Exception:
        pass
