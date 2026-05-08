# ClearNet

ClearNet watches what your machine is doing on the network and tells you when something changes. It captures snapshots of your local network state — listening ports, running processes, outbound connections, the network you're connected to — and explains in plain language what's different from last time.

It is not antivirus. It is not a firewall. It does not scan other machines, modify firewall rules, kill processes, or block traffic. It watches, snapshots, compares, and explains.

I built this for myself. I live nomadically and connect to networks I don't fully trust — coffee shops, holiday parks, mobile hotspots, the occasional sketchy free Wi-Fi. ClearNet is what I wanted: a calm, local, read-only tool for situational awareness on a single machine.

This repository is **archived as of v0.1.0**. I don't plan to maintain it, accept pull requests, or respond to issues. Fork it freely. The code is here because pieces of it might be useful to someone, and because abandoning it on my hard drive felt worse than putting it where it could be found.

## Table of contents

- [Quick start](#quick-start)
- [What it does](#what-it-does)
- [What it isn't](#what-it-isnt)
- [Platforms](#platforms)
- [Architecture](#architecture)
- [The engines](#the-engines)
- [Data model](#data-model)
- [The plugin system](#the-plugin-system)
- [Tests](#tests)
- [Files generated locally](#files-generated-locally)
- [Design principles](#design-principles)
- [Status](#status)

## Quick start

Requires **Python 3.11+** on **Windows** (Linux/macOS partially supported, see [Platforms](#platforms)).

```bash
git clone https://github.com/M1ck4/ClearNet.git
cd ClearNet
pip install -r requirements.txt
python main.py
```

On first run, ClearNet creates a `data/` folder next to the app for snapshots, reports, logs, and settings, and a `plugins/` folder for any plugins you install. Both are local-only — nothing leaves your machine unless you explicitly enable optional features like public IP lookup.

## What it does

![ClearNet dashboard](docs/dashboard.png)

ClearNet captures snapshots of your machine's local network state and compares them over time. Each snapshot includes:

- **Listening ports** and the processes that own them
- **Outbound connections** — read-only metadata, not packet capture
- **Local network neighborhood** observed passively from the ARP cache
- **System and network profile** — interface, ISP, ASN if you've enabled the lookup
- **Process identity** stronger than process names alone, so malware naming itself `svchost.exe` doesn't blend in

When you take a new snapshot, the compare engine diffs it against the previous one and explains what changed in plain language: a new listening port appeared, a process that used to bind to localhost is now bound to a public interface, a network profile you've connected to before now has a different gateway MAC. The explanations come from rule logic — no AI, no cloud, no telemetry.

The dashboard pulls everything together: a single health score (0–100), grouped finding counts by severity, a snapshot timestamp, and a "next best action" suggestion drawn from the highest-priority findings.

On top of the snapshot/compare core, ClearNet runs a set of single-purpose engines for diagnostics, exposure analysis, traffic pulse, neighborhood observation, network profile memory, and a timeline that turns saved snapshots into a narrative. Each is described in [The engines](#the-engines) below.

Everything is stored locally under `data/` next to the app. There is no cloud component.

## What it isn't

Security tools that overclaim are worse than tools that don't exist, so to be specific:

- **Not a sandbox.** Plugins run as full Python in the same process.
- **Not antivirus.** It does not scan files for malware signatures.
- **Not a firewall.** It does not block traffic. It only observes.
- **Not a network scanner.** It does not probe other machines on your LAN. The "neighborhood" feature is passive observation only — it reads the ARP cache, it doesn't generate ARP requests or send pings.
- **Not a pentesting tool.** There is no exploit logic anywhere in the codebase.
- **Does not phone home.** The only outbound network calls it makes are the ones you explicitly enable (public IP / ASN lookup), and you can turn those off.

## Platforms

Built and tested mainly on **Windows**. The snapshot engine in particular leans on Windows-specific data sources: `netsh` for adapter and firewall information, the Windows network category (Public/Private/Domain), `arp -a` for the neighborhood, and Windows-style listening port semantics.

The code paths for **Linux and macOS** exist and parts of the app will run, but they're less complete. Snapshot capture works at a basic level using `psutil` cross-platform APIs; firewall and adapter detail is reduced; some Windows-specific exposure rules don't apply. Expect rough edges and missing data.

## Architecture

ClearNet is organised as a set of single-purpose engines coordinated by the GUI. Each engine has one job and a docstring at the top declaring what it does and what it deliberately does *not* do.

```
                  ┌──────────────┐
                  │  snapshot_   │  captures current state
                  │  engine.py   │
                  └──────┬───────┘
                         │ NetworkSnapshot
                         ▼
   ┌──────────────────────────────────────────────────┐
   │                                                  │
   ▼                                                  ▼
┌─────────────┐  ┌──────────────┐  ┌─────────────┐  ┌────────────┐
│ compare_    │  │ exposure.py  │  │ health_     │  │ timeline_  │
│ engine.py   │  │              │  │ engine.py   │  │ engine.py  │
└─────────────┘  └──────────────┘  └─────────────┘  └────────────┘
       │                │                  │               │
       └────────────────┴────────┬─────────┴───────────────┘
                                 ▼
                         ┌──────────────┐
                         │ report_      │
                         │ engine.py    │
                         └──────────────┘
```

Supporting engines run alongside the snapshot/compare core: `diagnostics.py` for connectivity testing, `pulse_engine.py` for traffic volume, `neighborhood.py` for nearby devices, `network_profiles.py` for network memory, `outbound_connections.py` for connection metadata, `process_identity.py` for stronger process fingerprinting, `system_info.py` for system status.

Plugin subsystem: `plugin_manager.py` handles loading and the runtime audit hook, `plugin_security.py` is the static scanner, `plugin_platform.py` is the user-facing API surface a plugin sees, `plugin_data.py` is the scoped read-only data layer.

Shared dataclasses live in `models.py`. The GUI is in `gui.py`. Each file's module docstring explains what it does and what it doesn't — they're worth reading before modifying anything.

## The engines

### snapshot_engine.py

Captures a `NetworkSnapshot` describing the current network state. The snapshot includes hostname, username, platform, local IP addresses, network adapters, DNS servers, gateways, routing table, proxy status, firewall status, listening ports, and an optional public IP check. Snapshots are saved as JSON under `data/snapshots/` with a timestamped filename.

The snapshot engine is read-only. It executes commands like `ipconfig /all`, `netstat -ano`, `route print`, and `netsh advfirewall show allprofiles` to gather information, parses the output, and stores it. It does not modify any system state.

### compare_engine.py

Diffs two `NetworkSnapshot` objects and produces `ChangeFinding` records describing what changed. Severity is rule-based: a new listening port on a public interface is `high`; a small change in DNS server order is `info`. The engine groups related changes (e.g., multiple new IPv6 addresses on the same adapter) so the output stays readable instead of overwhelming.

### diagnostics.py

Runs a sequence of safe local checks:

- Ping default gateway
- Ping external IP (configurable target, e.g. 1.1.1.1)
- DNS lookup test against a configurable domain
- TCP connection test to that domain on port 443
- Traceroute to an external target

Each step records timing, success/failure, and any error message. The engine then applies rule logic to suggest a likely cause: "DNS lookup failed but ICMP works → DNS server may be misconfigured"; "Gateway ping fails → check Wi-Fi connection or cable".

A specific design note: ClearNet does not use 1.1.1.1:443 or 8.8.8.8:443 as a TCP test target, because DNS resolver IPs are not reliable general HTTPS targets. The TCP test uses a configurable domain (default `example.com`) on port 443.

### exposure.py

Interprets the listening ports in a snapshot and produces `ExposureFinding` records. It checks for risky/common services, services bound to all interfaces (`0.0.0.0` or `::`), localhost-only services (low risk), Windows sharing ports, dynamic RPC ports, Delivery Optimization, common Windows system services, Remote Desktop, SSH, Telnet, ADB over TCP, database services, development web servers, Docker API, and known local application services.

The engine's calmness is deliberate: it groups duplicated IPv4/IPv6 bindings into one finding instead of two, labels common Windows ports so they don't appear as mysterious unknowns, and adjusts severity based on the network's trust level. SMB on a trusted private network is worth reviewing; SMB on a public network is more serious.

### health_engine.py

Aggregates findings from all the other engines into a single 0–100 health score plus a list of `HealthReason` entries explaining the deductions. Repeated low-level findings are grouped and capped to prevent the score from collapsing to zero on a normal Windows machine with two dozen background services listening. The score is meant to feel useful, not alarming.

### neighborhood.py

Reads the ARP cache and identifies IP/MAC pairs visible on the local network, including a likely gateway device. It remembers previously seen devices and detects new ones, gateway MAC changes, and unusual IP/MAC patterns.

This is passive observation. It does not generate ARP requests, send pings, or probe remote machines. Future optional upgrades (vendor lookup, mDNS discovery, ARP spoofing watch) are noted in the file's docstring but not implemented.

### network_profiles.py

Maintains a memory of networks ClearNet has seen before. A profile stores the network name (SSID when available), Windows network category (Public/Private/Domain), gateway IP, gateway MAC when available, DNS servers, local IPs, first-seen and last-seen times, a trust label, and free-form notes.

This memory is what enables evil-twin awareness. If you connect to a network with the same SSID as a previously trusted one but a different gateway MAC, that's reported. The change can be innocent (router replaced, mesh extender introduced) or it can be a sign of an evil-twin hotspot. ClearNet flags the discrepancy; the user decides what it means.

### outbound_connections.py

Observes connection metadata exposed by the operating system via `psutil`. For each established or outbound connection it records the local address, remote address, status, owning PID, and a coarse classification (loopback, link-local, public, multicast). It does not capture packets, inspect payloads, or contact remote services. Its job is to answer: "Which processes had outbound connections around this pulse sample?"

### process_identity.py

Builds richer identity records for local processes than just the process name. A process name is weak — malware can name itself `svchost.exe`. An identity record includes the PID, name, executable path, command line, username, parent PID and parent name, creation time, executable SHA256 hash, suspicious-path hints (executables running from `%TEMP%`, `Downloads`, etc.), and masquerading hints (a process named `svchost.exe` running from anywhere other than `System32`).

### pulse_engine.py

Observes network traffic volume over time using `psutil`'s network counters. Samples bytes-in and bytes-out per interface at intervals, maintains recent history, and detects sudden upload spikes that deserve review. No packet capture, no payload inspection — just byte counts.

### timeline_engine.py

Turns the saved snapshot history into a narrative. A single snapshot tells you what the network looks like now. A comparison tells you what changed since last time. A timeline tells you the story: when did this port first appear, how long has this exposure been present, when did the gateway last change, when did a new adapter appear. The timeline engine reads saved snapshots and produces ordered events grouped by category.

### system_info.py

Gathers best-effort local system status: hostname, platform, uptime, current network adapter in use, and (only if explicitly enabled in settings) public IP, ISP, and ASN via an external lookup service. The external lookup is opt-in and clearly labelled as the only place ClearNet contacts a remote service.

### report_engine.py

Takes structured ClearNet objects and produces human-readable reports in Markdown, plain text, or JSON. Reports can include the current and previous snapshot summaries, network changes, exposure findings, diagnostic results, plugin results, and freeform notes. Reports are saved to `data/reports/` with timestamps.

## Data model

All inter-module communication uses dataclasses defined in `models.py`. Every dataclass is JSON-serialisable so snapshots, reports, and registry entries persist as plain text.

The most important types:

| Dataclass | What it represents |
|---|---|
| `NetworkSnapshot` | A complete capture of network state at one point in time. |
| `AdapterInfo` | One network adapter/interface. |
| `ListeningPort` | A locally listening port with bind address, protocol, PID, process name. |
| `RouteInfo` | One row from the local routing table. |
| `ProxyInfo` | Local proxy configuration. |
| `FirewallInfo` / `FirewallProfile` | Firewall state across profiles (Domain/Private/Public). |
| `ChangeFinding` | A detected difference between two snapshots, with severity and explanation. |
| `ExposureFinding` | A local exposure concern, with severity and recommended review action. |
| `DiagnosticResult` / `DiagnosticStep` | A diagnostic run and its individual steps. |
| `PluginManifest` / `PluginCapabilities` | Parsed plugin.toml content. |
| `PluginFinding` / `PluginResult` | Output from a plugin run. |
| `ReportBundle` | Everything needed to render one report. |

Severity values are shared constants (`SEVERITY_INFO`, `SEVERITY_LOW`, `SEVERITY_WARNING`, `SEVERITY_HIGH`, `SEVERITY_CRITICAL`) so every engine speaks the same language.

## The plugin system

ClearNet supports v2 plugins. A plugin is a folder under `plugins/` containing:

```
plugins/
└── my_plugin/
    ├── plugin.toml    # manifest
    └── plugin.py      # entry point
```

The manifest declares identity, capabilities, and which events the plugin wants to handle. Example:

```toml
[plugin]
id = "my_plugin"
name = "My Plugin"
version = "1.0.0"
author = "Your Name"
description = "Counts how many listening ports are bound to 0.0.0.0."
api_version = 2
category = "Utilities"
risk_level = "low"

[capabilities]
scopes = ["snapshots:read"]
events = ["manual_run", "snapshot_taken"]
network_access = false
internet_access = false
filesystem_reads = false
filesystem_writes = false
system_commands = false
requires_admin = false
```

The plugin code receives a context object with helpers for creating findings, accessing scoped read-only data, requesting the user's permission for actions, and contributing report sections:

```python
def on_manual_run(ctx):
    snapshots = ctx.data.snapshots.recent(limit=1)
    if not snapshots:
        return ctx.finding("info", "No snapshots yet", "Take a snapshot first.")

    latest = snapshots[0]
    broad = [p for p in latest.listening_ports if p.address in ("0.0.0.0", "::")]

    return ctx.finding(
        severity="info" if not broad else "low",
        title=f"{len(broad)} ports bound to all interfaces",
        details=", ".join(f"{p.port}/{p.protocol}" for p in broad) or "none",
    )
```

Available scopes:

| Scope | What it grants |
|---|---|
| `snapshots:read` | `ctx.data.snapshots` — list and load saved snapshots |
| `profiles:read` | `ctx.data.profiles` — read network profile memory |
| `findings:read` | `ctx.data.findings` — read past compare/exposure findings |
| `timeline:read` | `ctx.data.timeline` — read the timeline event stream |
| `settings:read` | `ctx.data.settings` — read user settings |
| `diagnostics:read` | `ctx.data.diagnostics` — read past diagnostic runs |
| `exposure:read` | `ctx.data.exposure` — read past exposure findings |
| `neighborhood:read` | `ctx.data.neighborhood` — read past neighborhood observations |
| `pulse:read` | `ctx.data.pulse` — read past pulse samples |
| `health:read` | `ctx.data.health` — read past health scores |

Available events: `manual_run`, `app_started`, `snapshot_taken`, `network_changed`, `diagnostics_completed`, `exposure_completed`, `profile_evaluated`, `neighborhood_checked`, `timeline_built`, `pulse_completed`, `health_updated`, `report_building`, `report_generated`, `plugin_enabled`, `plugin_disabled`.

A plugin without a granted scope does not have the corresponding attribute on `ctx.data` at all — `hasattr(ctx.data, 'snapshots')` returns `False`. This is enforced at construction, not just at access time. The data layer also returns fresh dataclass instances rebuilt from disk on each call, so plugins can't mutate ClearNet's state by holding a reference.

### Plugin security model

Plugins are full Python code running in your process. There is no sandbox. What ClearNet does instead is layered:

1. **Static scanning before install.** `plugin_security.py` parses each Python file in the plugin and flags risky patterns: dynamic code execution, dangerous calls, alias bypasses (`import os as o; o.system(...)`), assignment alias chains (`runner = os.system; runner(...)`), constant-folding bypasses (`getattr(os, "sys" + "tem")`), dynamic attribute resolution, base64/marshal/pickle obfuscation calls, high-entropy encoded blobs, unusual source encodings, `sys.path` manipulation, references to ClearNet's own trust stores (`installed.json`, `plugin_audit.jsonl`), and a pile of other patterns. It's an honest static analyzer, not a sandbox. It catches lazy and copy-pasted malware and raises the bar against easy bypasses.

2. **Manifest-declared capabilities.** A plugin must declare in `plugin.toml` whether it needs network access, filesystem writes, or system commands. If the static scanner sees code that wants those capabilities and the manifest doesn't declare them, that's a critical-severity finding and the plugin is blocked by default. The mismatch is the signal — a plugin that imports `subprocess` but doesn't admit to needing `system_commands` is dishonest about what it does.

3. **Hash-locked trust.** When you accept a plugin's security report, ClearNet records its SHA256 over the entire package. If the plugin files change later — even by a single byte — trust is invalidated and the plugin must be re-reviewed before it can run again. This catches both legitimate updates (which deserve a fresh review) and tampering.

4. **Runtime audit hook.** When a plugin runs, ClearNet uses a PEP 578 audit hook with thread-local plugin attribution. If the plugin tries to call `subprocess.Popen`, open a socket, write a file, or touch `ctypes`/`winreg` without the matching declared capability, it gets a `PermissionError`. This is soft enforcement — defeatable by determined code — but it catches honest mistakes and obfuscated payloads that slipped past static review. Hard import isolation would require running plugins in a separate subprocess; ClearNet doesn't do that, and is honest about not doing it.

5. **Audit trail.** Plugin lifecycle events (install, enable, disable, run, runtime audit-hook events) are appended to `data/logs/plugin_audit.jsonl` as one JSON object per line. The log is append-only and survives across runs.

What this **does not** do: stop a determined attacker who has read this README and the scanner source. Static analysis of Python is undecidable in the general case. The goal is to make the user the enforcement mechanism, with the scanner doing as much of the work as possible to make their decision informed.

If you don't trust a plugin, don't enable it. The scanner is a tool to help you decide. It is not a replacement for deciding.

### Plugins are off by default

Newly installed plugins are never enabled automatically. Installing a plugin produces a security report; enabling it requires a separate user action. Disabling a plugin is one click and takes effect on the next event. Removing a plugin deletes the folder and removes the registry entry.

## Tests

A pytest suite for the static scanner lives in `tests/`. From the repo root:

```bash
pip install pytest
pytest tests/
```

The tests stub `config` and `models` so the scanner is exercised in isolation without the rest of the app needing to import. They document — in runnable form — what the scanner is supposed to catch:

- **Bypass coverage** (`test_bypass_coverage.py`) — alias resolution in all forms, dynamic and reflective access, obfuscation calls, source encoding tricks
- **Dangerous calls** (`test_dangerous_calls.py`) — direct dangerous calls, `subprocess(shell=True)` with both literal and dynamic command arguments, PowerShell/LOLBin patterns, persistence indicators
- **Manifest and protection** (`test_manifest_and_protection.py`) — manifest/code mismatch (caught when missing, silent when honestly declared), `sys.path` tampering, references to ClearNet's own trust stores
- **Package and baseline** (`test_package_and_baseline.py`) — symlinks, archives, `.pyc` payloads, embedded secrets (real AWS/GitHub/RSA patterns), and a clean-plugin baseline confirming benign code stays clean

Expected result on Windows: 50 passed, 1 skipped (the symlink test skips because Windows requires admin privileges to create symlinks). On Linux/macOS: 51 passed.

The tests do not cover the runtime audit-hook layer in `plugin_manager.py`. Testing that requires standing up the host app and running plugins for real, which is outside the scope of these unit tests. The runtime guard is documented and reviewed by reading.

## Files generated locally

ClearNet keeps everything under two folders next to the app:

```
data/
├── snapshots/                  # JSON snapshots, one per capture
├── reports/                    # generated Markdown/text/JSON reports
├── logs/
│   ├── ClearNet.log            # app log
│   └── plugin_audit.jsonl      # plugin lifecycle and runtime events
├── settings.json               # user settings
└── (assorted cache/state files used by the engines)

plugins/
├── installed.json              # plugin registry: trust state, hashes, enabled flag
├── <plugin_id>/                # one folder per installed plugin
│   ├── plugin.toml
│   └── plugin.py
└── .<plugin_id>.security.json  # last security report per plugin
```

Both folders are created automatically on first run. They're in `.gitignore` so they never end up in version control.

## Design principles

A few things I held to throughout the codebase, in case they're useful as reference:

- **Local-first.** The only outbound calls are explicit and optional.
- **Read-only and passive.** ClearNet never modifies system state, kills processes, changes firewall rules, or scans other machines.
- **Rule-based, not statistical.** Explanations come from logic anyone can audit. No AI, no models, no learned weights.
- **Modular.** Each engine has one job and a docstring at the top declaring what it does and what it doesn't.
- **Plugins extend, they don't escape.** A plugin's capabilities are a subset of the host's, declared in advance, statically analyzed, runtime-gated.
- **Calm, not alarmist.** Scoring caps repeated low-level findings. The exposure engine doesn't shout about normal Windows background services. The goal is for a green score to mean something.

## Status

v0.1.0. Archived. Not maintained.

If something here is useful to you — a single engine, the plugin security work, the snapshot/compare model, even just the design notes in the docstrings — copy it freely and use it however you like.

If you're considering this for actual security in a serious context, please don't. It works for me on my machine in my situation. It hasn't been audited, fuzz-tested at scale, or hardened against a real adversary. Build your own thing or use a tool with a team behind it.
