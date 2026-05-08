# ClearNet

ClearNet watches what your machine is doing on the network and tells you when something changes. It captures snapshots of your local network state — listening ports, running processes, outbound connections, the network you're connected to — and explains in plain language what's different from last time.

It is not antivirus. It is not a firewall. It does not scan other machines, modify firewall rules, kill processes, or block traffic. It watches, snapshots, compares, and explains.

I built this for myself. I live nomadically and connect to networks I don't fully trust — coffee shops, holiday parks, mobile hotspots, the occasional sketchy free Wi-Fi. ClearNet is what I wanted: a calm, local, read-only tool for situational awareness on a single machine.

This repository is **archived as of v0.1.0**. I don't plan to maintain it, accept pull requests, or respond to issues. Fork it freely. The code is here because pieces of it might be useful to someone, and because abandoning it on my hard drive felt worse than putting it where it could be found.

## Quick start

Requires **Python 3.11+** on **Windows** (Linux/macOS partially supported, see [Platforms](#platforms)).

```bash
git clone https://github.com/M1ck4/ClearNet.git
cd ClearNet
pip install -r requirements.txt
python main.py
```

## What it does

![ClearNet dashboard](docs/dashboard.png)

ClearNet captures snapshots of your machine's local network state and compares them over time. Each snapshot includes:

- **Listening ports** and the processes that own them
- **Outbound connections** — read-only metadata, not packet capture
- **Local network neighborhood** observed passively
- **System and network profile** — interface, ISP, ASN if you've enabled the lookup
- **Process identity** stronger than process names alone, so malware naming itself `svchost.exe` doesn't blend in

When you take a new snapshot, the compare engine diffs it against the previous one and explains what changed in plain language: a new listening port appeared, a process that used to bind to localhost is now bound to a public interface, a network profile you've connected to before now has a different gateway MAC. The explanations come from rule logic — no AI, no cloud, no telemetry.

On top of the snapshot/compare core, ClearNet runs:

- **Diagnostics** — DNS, ICMP reach, TCP reach to a known-good host. Safe local troubleshooting.
- **Exposure analysis** — interprets which open ports actually matter, calmly. It tries hard not to shout about normal Windows background services.
- **Health score** — turns findings into a single number meant to feel useful, not alarming. Repeated low-level findings are grouped and capped so a green score actually means something.
- **Pulse engine** — observes traffic volume over time using `psutil` counters.
- **Timeline engine** — builds a narrative from your saved snapshots. What did the network look like a week ago? When did this port first appear?
- **Network profiles** — remembers networks you've connected to. Lays groundwork for evil-twin detection: same SSID, different gateway MAC, different ASN.
- **Reports** — readable output of all of the above.

Everything is stored locally under `data/` next to the app. Snapshots, reports, logs, settings, plugin registry. There is no cloud component.

## What it isn't

Security tools that overclaim are worse than tools that don't exist, so to be specific:

- **Not a sandbox.** Plugins run as full Python in the same process.
- **Not antivirus.** It does not scan files for malware signatures.
- **Not a firewall.** It does not block traffic. It only observes.
- **Not a network scanner.** It does not probe other machines on your LAN. The "neighborhood" feature is passive observation only.
- **Not a pentesting tool.** There is no exploit logic anywhere in the codebase.
- **Does not phone home.** The only outbound network calls it makes are the ones you explicitly enable (public IP / ASN lookup), and you can turn those off.

## Platforms

Built and tested mainly on **Windows**. The snapshot engine in particular leans on Windows-specific data sources.

The code paths for Linux and macOS exist and parts of the app will run, but they're less complete. Expect rough edges and missing data.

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

Supporting engines: `diagnostics.py`, `pulse_engine.py`, `neighborhood.py`, `network_profiles.py`, `outbound_connections.py`, `process_identity.py`, `system_info.py`. Plugin subsystem: `plugin_manager.py`, `plugin_security.py`, `plugin_platform.py`, `plugin_data.py`.

Shared dataclasses (`NetworkSnapshot`, `ListeningPort`, `ChangeFinding`, `DiagnosticResult`, `ReportBundle`, `PluginManifest`) live in `models.py`. The GUI is in `gui.py`. Each file's docstring explains what it does — open any of them for the design notes.

## The plugin system

ClearNet supports v2 plugins: a folder with `plugin.toml` (manifest) and `plugin.py` (code). Plugins receive a context object with a scoped data layer (`ctx.data` for read-only ClearNet data, `ctx.storage` for plugin-private storage). They can hook into events or run on manual trigger.

Plugins are **off by default** when installed. You enable them deliberately, after reviewing what they do.

Plugins are full Python code running in your process — there is no sandbox. What ClearNet does instead is layered:

1. **Static scanning before install.** `plugin_security.py` parses each Python file in the plugin and flags risky patterns: dynamic code execution, dangerous calls, alias bypasses (`import os as o; o.system(...)`), assignment alias chains, dynamic attribute resolution, encoded payloads, unusual source encodings, `sys.path` manipulation, references to ClearNet's own trust stores, and a pile of other things. It's an honest static analyzer, not a sandbox. It catches lazy and copy-pasted malware, and raises the bar against easy bypasses.

2. **Manifest-declared capabilities.** A plugin must declare in `plugin.toml` whether it needs network access, filesystem writes, or system commands. If the static scanner sees code that wants those capabilities and the manifest doesn't declare them, that's a critical-severity finding and the plugin is blocked by default.

3. **Hash-locked trust.** When you accept a plugin's security report, ClearNet records its SHA256. If the plugin files change later — even by a single byte — trust is invalidated and the plugin must be re-reviewed before it can run again.

4. **Runtime audit hook.** When a plugin runs, ClearNet uses a PEP 578 audit hook with thread-local plugin attribution. If the plugin tries to call `subprocess.Popen`, open a socket, write a file, or touch `ctypes`/`winreg` without the matching declared capability, it gets a `PermissionError`. This is soft enforcement — defeatable by determined code — but it catches honest mistakes and obfuscated payloads that slipped past static review. (Hard import isolation would require a separate plugin subprocess; ClearNet doesn't do that, and is honest about it.)

5. **Audit trail.** Plugin lifecycle events (install, enable, disable, run, runtime audit-hook events) are appended to `data/logs/plugin_audit.jsonl`.

What this **does not** do: stop a determined attacker who has read this README and the scanner source. Static analysis of Python is undecidable in the general case. The goal is to make the user the enforcement mechanism, with the scanner doing as much of the work as possible to make their decision informed.

If you don't trust a plugin, don't enable it. The scanner is a tool to help you decide. It is not a replacement for deciding.

## Tests

A pytest suite for the static scanner lives in `tests/`. From the repo root:

```bash
pip install pytest
pytest tests/
```

The tests stub `config` and `models` so the scanner is exercised in isolation. They document — in runnable form — what the scanner is supposed to catch: alias bypasses, dynamic access, obfuscation, manifest mismatches, `sys.path` tampering, embedded secrets, and more. See `tests/README.md` for the layout.

Expected result on Windows is 50 passed, 1 skipped (the symlink test skips because Windows requires admin privileges to create symlinks). On Linux/macOS, all 51 pass.

## Design principles

A few things I held to throughout the codebase, in case they're useful as reference:

- **Local-first.** The only outbound calls are explicit and optional.
- **Read-only and passive.** ClearNet never modifies system state, kills processes, changes firewall rules, or scans other machines.
- **Rule-based, not statistical.** Explanations come from logic anyone can audit. No AI, no models, no learned weights.
- **Modular.** Each engine has one job and a docstring at the top declaring what it does and what it doesn't.
- **Plugins extend, they don't escape.** A plugin's capabilities are a subset of the host's, declared in advance, statically analyzed, runtime-gated.

## Status

v0.1.0. Archived. Not maintained.

If something here is useful to you — a single engine, the plugin security work, the snapshot/compare model, even just the design notes in the docstrings — copy it freely and use it however you like.

If you're considering this for actual security in a serious context, please don't. It works for me on my machine in my situation. It hasn't been audited, fuzz-tested at scale, or hardened against a real adversary. Build your own thing or use a tool with a team behind it.