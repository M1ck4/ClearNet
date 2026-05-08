"""
ClearNet - gui.py

Main graphical interface for ClearNet.

This is a single-file GUI. The previous gui_extra_tabs.py has been folded in.

Layout:

    +----------------+----------------------------------------------+
    |                |  header (title, subtitle, health badge)      |
    |   sidebar      +----------------------------------------------+
    |   - logo       |                                              |
    |   - run check  |                                              |
    |   - nav list   |  page content                                |
    |   - status     |                                              |
    |                |                                              |
    |                +----------------------------------------------+
    |                |  status bar                                  |
    +----------------+----------------------------------------------+

The sidebar is a single unified nav list. There is no separate "actions" pile
of buttons; per-page actions live in each page's own toolbar.

Pages:
    Dashboard, Changes, Diagnostics, Exposure, Plugins, Reports,
    Profiles, Neighborhood, Timeline, Pulse, Settings

Recommended package:

    pip install customtkinter
"""

from __future__ import annotations

import os
import platform
import re
import subprocess
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any, Dict, List, Optional

try:
    import customtkinter as ctk
except ImportError:
    ctk = None  # type: ignore

from config import (
    APP_NAME,
    APP_VERSION,
    DATA_DIR,
    REPORT_DIR,
    SNAPSHOT_DIR,
    LOG_DIR,
    PLUGIN_DIR,
    ensure_app_dirs,
    load_settings,
    save_settings,
)

from models import (
    ChangeFinding,
    DiagnosticResult,
    ExposureFinding,
    NetworkSnapshot,
    PluginResult,
)

from snapshot_engine import (
    create_snapshot,
    get_latest_snapshot,
    list_snapshot_files,
    load_snapshot,
    save_snapshot,
    snapshot_brief_text,
)

from compare_engine import (
    compare_snapshots,
    findings_to_text,
    summarize_findings,
)

from diagnostics import (
    diagnostic_to_text,
    run_basic_diagnostics,
)

from exposure import (
    analyze_exposure,
    exposure_summary_sentence,
    exposure_to_text,
)

from plugin_manager import (
    disable_plugin,
    enable_plugin,
    get_plugin_security_report,
    install_plugin_from_folder,
    install_plugin_from_zip,
    installed_plugins_to_text,
    list_installed_plugins,
    plugin_contract_to_text,
    plugin_results_to_text,
    run_all_plugins,
    run_plugin_by_name,
    uninstall_plugin,
    validate_plugin_package,
)
from plugin_security import plugin_security_report_to_text

from report_engine import (
    create_report_bundle,
    generate_json_report,
    generate_markdown_report,
    generate_text_report,
    save_all_report_formats,
    save_json_report,
    save_markdown_report,
    save_text_report,
)

from health_engine import (
    calculate_health,
    health_status_short,
    health_to_text,
)

from network_profiles import (
    TRUST_KNOWN,
    TRUST_PUBLIC,
    TRUST_SUSPICIOUS,
    TRUST_TRUSTED,
    evaluate_current_network_profile,
    load_network_profiles,
    network_profile_result_to_text,
    profiles_list_to_text,
    upsert_current_network_profile,
)

from neighborhood import (
    analyze_neighborhood,
    known_devices_to_text,
    neighborhood_result_to_text,
)

from timeline_engine import (
    build_recent_timeline,
    port_history_to_text,
    timeline_result_to_text,
)

from pulse_engine import (
    DEFAULT_SAMPLE_SECONDS,
    clear_pulse_history,
    load_pulse_history,
    pulse_history_to_text,
    pulse_result_to_text,
    run_pulse_check,
)

from system_info import (
    collect_system_network_status,
    system_status_to_text,
)


# ============================================================
# CustomTkinter Availability
# ============================================================

def require_customtkinter() -> None:
    """
    Raise a clear error if CustomTkinter is not installed.
    """

    if ctk is None:
        raise ImportError(
            "CustomTkinter is not installed. Install it with:\n\n"
            "pip install customtkinter"
        )


# ============================================================
# Design Tokens
# ============================================================

# Sidebar / surface colours. These work in both dark and light themes because
# CustomTkinter accepts (light_colour, dark_colour) tuples for most widgets.

SIDEBAR_BG = ("#f3f4f6", "#15171b")
SIDEBAR_BORDER = ("#e2e4ea", "#0d0e11")

CARD_BG = ("#ffffff", "#1d2026")
CARD_BORDER = ("#e2e4ea", "#262a31")

TOOLBAR_BG = ("#ffffff", "#1d2026")

PAGE_BG = ("#f6f7fa", "#101216")

ACCENT = "#3b82f6"
ACCENT_HOVER = "#2563eb"

MUTED_TEXT = ("gray35", "gray65")
SOFT_BUTTON_FG = ("#e5e7eb", "#2a2e36")
SOFT_BUTTON_HOVER = ("#d4d7dd", "#343943")

SEVERITY_COLOURS: Dict[str, str] = {
    "CRITICAL": "#ef4444",
    "HIGH": "#ef4444",
    "FAILED": "#ef4444",
    "ERROR": "#ef4444",

    "WARNING": "#f59e0b",
    "WARN": "#f59e0b",

    "LOW": "#fbbf24",
    "MINOR": "#fbbf24",

    "INFO": "#60a5fa",
    "INFORMATION": "#60a5fa",

    "OK": "#22c55e",
    "SUCCESS": "#22c55e",
    "COMPLETE": "#22c55e",

    "SKIPPED": "#9ca3af",
    "UNKNOWN": "#9ca3af",
}

STATUS_COLOURS: Dict[str, str] = {
    "healthy": "#22c55e",
    "mostly healthy": "#84cc16",
    "review recommended": "#f59e0b",
    "attention needed": "#f97316",
    "serious issues likely": "#ef4444",
    "ok": "#22c55e",
    "warning": "#f59e0b",
    "failed": "#ef4444",
    "unknown": "#9ca3af",
    "not calculated": "#3a3f49",
    "normal": "#22c55e",
    "elevated": "#f59e0b",
    "review": "#f59e0b",
    "quiet": "#60a5fa",
    "attention needed": "#ef4444",
    "available": "#22c55e",
    "unavailable": "#ef4444",
    "not requested": "#9ca3af",
}


# ============================================================
# Output Font Settings
# ============================================================

OUTPUT_FONT_FAMILY = "Consolas"
DEFAULT_OUTPUT_FONT_SIZE = 12
MIN_OUTPUT_FONT_SIZE = 9
MAX_OUTPUT_FONT_SIZE = 22

OUTPUT_FONT_SIZE = DEFAULT_OUTPUT_FONT_SIZE


def clamp_output_font_size(value: Any) -> int:
    """
    Keep output font size within a comfortable readable range.
    """

    try:
        size = int(value)
    except Exception:
        size = DEFAULT_OUTPUT_FONT_SIZE

    return max(MIN_OUTPUT_FONT_SIZE, min(MAX_OUTPUT_FONT_SIZE, size))


def get_output_font_size(textbox: Any = None) -> int:
    """
    Return the font size used for output textboxes.
    """

    if textbox is not None:
        value = getattr(textbox, "_clearnet_output_font_size", None)
        if value is not None:
            return clamp_output_font_size(value)

    return clamp_output_font_size(OUTPUT_FONT_SIZE)


def output_font(
    textbox: Any = None,
    weight: str = "normal",
    offset: int = 0,
):
    """
    Build a tkinter font tuple for output text.
    """

    size = clamp_output_font_size(get_output_font_size(textbox) + offset)

    if weight == "normal":
        return (OUTPUT_FONT_FAMILY, size)

    return (OUTPUT_FONT_FAMILY, size, weight)


def severity_colour(severity: str) -> str:
    """
    Return colour for a severity/status string.
    """

    key = (severity or "info").strip().upper()
    return SEVERITY_COLOURS.get(key, "#60a5fa")


def status_colour(status: str) -> str:
    """
    Return colour for a health/status label.
    """

    key = (status or "unknown").strip().lower()
    return STATUS_COLOURS.get(key, "#9ca3af")


def safe_text(value: Any) -> str:
    """
    Convert any value to readable text.
    """

    if value is None:
        return ""

    return str(value)


# ============================================================
# Textbox Helpers
# ============================================================

def get_inner_text_widget(textbox: Any) -> Any:
    """
    CTkTextbox wraps a tkinter Text widget internally.
    """

    return getattr(textbox, "_textbox", textbox)


def clear_textbox(textbox: Any) -> None:
    """
    Clear a CustomTkinter textbox.
    """

    textbox.configure(state="normal")
    textbox.delete("1.0", "end")
    textbox.configure(state="disabled")


def set_textbox(textbox: Any, text: str) -> None:
    """
    Set plain text inside a CustomTkinter textbox.
    """

    textbox.configure(state="normal")
    textbox.delete("1.0", "end")
    textbox.insert("1.0", text)
    textbox.configure(state="disabled")


def append_textbox(textbox: Any, text: str) -> None:
    """
    Append text inside a CustomTkinter textbox.
    """

    textbox.configure(state="normal")
    textbox.insert("end", text)
    textbox.see("end")
    textbox.configure(state="disabled")


def set_colored_textbox(textbox: Any, text: str) -> None:
    """
    Set text inside a CTkTextbox and colour-code important lines.
    """

    textbox.configure(state="normal")
    textbox.delete("1.0", "end")
    textbox.insert("1.0", text)

    try:
        inner = get_inner_text_widget(textbox)

        for tag, colour in SEVERITY_COLOURS.items():
            inner.tag_configure(
                tag,
                foreground=colour,
                font=output_font(textbox, "bold"),
            )

        inner.tag_configure(
            "HEADING",
            foreground="#ffffff",
            font=output_font(textbox, "bold", 2),
        )
        inner.tag_configure(
            "SUBHEADING",
            foreground="#d6d6d6",
            font=output_font(textbox, "bold"),
        )
        inner.tag_configure(
            "DETAIL_LABEL",
            foreground="#8fbfff",
            font=output_font(textbox, "bold"),
        )
        inner.tag_configure(
            "RECOMMENDATION_LABEL",
            foreground="#22c55e",
            font=output_font(textbox, "bold"),
        )
        inner.tag_configure(
            "MUTED",
            foreground="#8a8a8a",
            font=output_font(textbox),
        )

        lines = text.splitlines()

        for line_number, line in enumerate(lines, start=1):
            upper = line.upper()
            line_start = f"{line_number}.0"
            line_end = f"{line_number}.end"

            stripped = line.strip()

            if stripped:
                if line_number + 1 <= len(lines):
                    next_line = lines[line_number].strip()
                    if next_line and set(next_line) in [{"="}, {"-"}]:
                        inner.tag_add("HEADING", line_start, line_end)
                        continue

            if stripped and set(stripped) in [{"="}, {"-"}]:
                inner.tag_add("MUTED", line_start, line_end)
                continue

            applied = False
            for tag in SEVERITY_COLOURS:
                token = f"[{tag}]"
                if token in upper:
                    inner.tag_add(tag, line_start, line_end)
                    applied = True
                    break

            if applied:
                continue

            if stripped.lower().startswith(("status:", "pulse status:")):
                value = stripped.split(":", 1)[-1].strip()
                colour = SEVERITY_COLOURS.get(value.upper(), status_colour(value))
                tag = f"STATUS_{value.upper().replace(' ', '_')}"
                inner.tag_configure(tag, foreground=colour, font=output_font(textbox, "bold"))
                inner.tag_add(tag, line_start, line_end)
                continue

            if stripped.startswith("Details:") or stripped.startswith("   Details:"):
                # Tag exactly the "Details:" label, not the body that follows.
                # The line may have leading whitespace, so anchor the end
                # column to the real position where the colon sits + 1.
                indent = len(line) - len(line.lstrip())
                label_end_col = indent + len("Details:")
                inner.tag_add("DETAIL_LABEL", line_start, f"{line_number}.{label_end_col}")
                continue

            if stripped.startswith("Recommendation:") or stripped.startswith("   Recommendation:"):
                indent = len(line) - len(line.lstrip())
                label_end_col = indent + len("Recommendation:")
                inner.tag_add("RECOMMENDATION_LABEL", line_start, f"{line_number}.{label_end_col}")
                continue

            structured_prefixes = (
                "Port:", "Process:", "Executable:", "SHA256:",
                "VirusTotal file URL:", "Robtex IP URL:", "Public lookup:",
                "Listening bindings:", "Service label:", "Running as:",
                "Parent process:", "Process started:", "Command line:",
                "Windows network profile:", "Network name:", "Firewall:",
                "ClearNet trust label:", "Risk note:", "Process identity notes:",
                "Category:", "Summary:", "Likely cause:", "Timestamp:", "Score:",
                "Remote:", "Local:", "Status:", "Remote class:", "Note:", "Scope:",
                "Total active outbound connections observed:", "Public remote connections:",
                "Private/local/internal connections:", "Unknown remote connections:",
                "Pulse status:", "File identity:", "Current upload:", "Current download:",
                "Uploaded during sample:", "Downloaded during sample:",
                "Baseline comparison:", "Most active outbound process:",
                "Outbound summary:", "Interpretation:", "Samples:",
                "Average upload:", "Average download:", "Median upload:",
                "Median download:", "Max upload:", "Max download:",
                "Busiest upload interface:", "Busiest download interface:",
            )

            if stripped.startswith("- ") and "connection(s)" in stripped:
                inner.tag_add("DETAIL_LABEL", line_start, line_end)
                continue

            if stripped.startswith(structured_prefixes):
                indent = len(line) - len(line.lstrip())
                label_end_col = indent + len(stripped.split(":", 1)[0]) + 1
                inner.tag_add("SUBHEADING", line_start, f"{line_number}.{label_end_col}")

        apply_exposure_copy_links(textbox)

    except Exception:
        pass

    textbox.configure(state="disabled")


def set_report_textbox(textbox: Any, text: str) -> None:
    """
    Reports are often Markdown/plain text, but still benefit from colour tags.
    """

    set_colored_textbox(textbox, text)


def _copy_text_with_status(textbox: Any, text: str, message: str) -> None:
    """
    Copy text to the clipboard and show a small in-app status message.

    This deliberately does not open browsers, contact web services, or create
    extra windows. It is a local acknowledgement that the copy action worked.
    """

    if not text:
        return

    try:
        textbox.clipboard_clear()
        textbox.clipboard_append(text)
    except Exception:
        return

    try:
        root = textbox.winfo_toplevel()
        if hasattr(root, "set_status"):
            root.set_status(message)
            root.after(1800, lambda: root.set_status("Ready"))
    except Exception:
        pass


def apply_exposure_copy_links(textbox: Any) -> None:
    """
    Turn selected structured Exposure fields into click-to-copy links.

    The previous advanced right-click menu depended on mouse/cursor position
    inside a long scrolling text box. This approach is simpler and sturdier:
    each finding prints its own SHA256 and VirusTotal URL fields,
    and the value part of each line becomes an underlined copy link.

    Executable paths are intentionally not clickable here. Copying an .exe
    path is not the same as opening the containing folder, and it made the
    Exposure output feel misleading.
    """

    try:
        inner = get_inner_text_widget(textbox)
        text = inner.get("1.0", "end-1c")
    except Exception:
        return

    link_specs = {
        "SHA256": "hash copied",
        "VirusTotal file URL": "VirusTotal URL copied",
        "Robtex IP URL": "Robtex URL copied",
    }

    try:
        # Base style for all copy links. Individual tags are created per line
        # so each binding captures the correct value for that exact finding.
        for existing in list(inner.tag_names()):
            if str(existing).startswith("COPY_LINK_"):
                inner.tag_delete(existing)
    except Exception:
        pass

    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        for label, message in link_specs.items():
            prefix = f"{label}:"
            if not stripped.startswith(prefix):
                continue

            value = stripped.split(":", 1)[1].strip()
            if not value:
                continue

            # Do not turn failure notes into external lookup links.
            if label == "SHA256" and not re.fullmatch(r"[a-fA-F0-9]{64}", value):
                continue

            indent = len(line) - len(line.lstrip())
            value_start_col = indent + len(prefix) + 1
            # Skip any extra spaces after the colon.
            while value_start_col < len(line) and line[value_start_col] == " ":
                value_start_col += 1
            value_end_col = len(line)

            tag_name = f"COPY_LINK_{label.replace(' ', '_')}_{line_no}"
            start_index = f"{line_no}.{value_start_col}"
            end_index = f"{line_no}.{value_end_col}"

            try:
                inner.tag_add(tag_name, start_index, end_index)
                inner.tag_configure(
                    tag_name,
                    foreground=ACCENT,
                    underline=True,
                    font=output_font(textbox, "bold"),
                )
                inner.tag_bind(
                    tag_name,
                    "<Button-1>",
                    lambda _event, v=value, m=message: _copy_text_with_status(textbox, v, m),
                )
                inner.tag_bind(tag_name, "<Enter>", lambda _event: inner.configure(cursor="hand2"))
                inner.tag_bind(tag_name, "<Leave>", lambda _event: inner.configure(cursor=""))
            except Exception:
                pass


def attach_textbox_context_menu(textbox: Any) -> None:
    """
    Add a simple, reliable right-click copy menu to output boxes.

    Exposure/Diagnostics-specific actions such as copying hashes, VirusTotal URLs,
    and Robtex hop lookup URLs are handled by underlined click-to-copy fields
    in the output text.
    Keeping the context menu basic removes the stale mouse/cursor bug from long
    scrollable output.
    """

    try:
        inner = get_inner_text_widget(textbox)
    except Exception:
        inner = textbox

    def clipboard_set(text: str, message: str = "copied") -> None:
        _copy_text_with_status(textbox, text, message)

    def get_all_text() -> str:
        try:
            return inner.get("1.0", "end-1c")
        except Exception:
            return ""

    def get_current_line() -> str:
        try:
            index_value = inner.index("insert")
            line_no = int(str(index_value).split(".", 1)[0])
            return inner.get(f"{line_no}.0", f"{line_no}.end")
        except Exception:
            return ""

    def get_selected_text() -> str:
        try:
            return inner.get("sel.first", "sel.last")
        except Exception:
            return ""

    def select_all() -> None:
        try:
            inner.tag_add("sel", "1.0", "end-1c")
            inner.mark_set("insert", "1.0")
            inner.see("insert")
        except Exception:
            pass

    def show_menu(event: Any) -> str:
        try:
            clicked_index = inner.index(f"@{event.x},{event.y}")
            inner.mark_set("insert", clicked_index)
        except Exception:
            pass

        selected_text = get_selected_text()
        has_selection = bool(selected_text)
        line_text = get_current_line()
        all_text = get_all_text()

        menu = tk.Menu(textbox, tearoff=False)
        menu.add_command(
            label="Copy selected",
            command=lambda: clipboard_set(selected_text, "selection copied"),
            state=("normal" if has_selection else "disabled"),
        )
        menu.add_command(label="Copy current line", command=lambda: clipboard_set(line_text, "line copied"))
        menu.add_command(label="Copy all", command=lambda: clipboard_set(all_text, "all output copied"))
        menu.add_separator()
        menu.add_command(label="Select all", command=select_all)

        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            try:
                menu.grab_release()
            except Exception:
                pass

        return "break"

    try:
        inner.bind("<Button-3>", show_menu)
        inner.bind("<Control-a>", lambda event: (select_all(), "break")[-1])
    except Exception:
        pass


# ============================================================
# Small UI Helpers
# ============================================================

def make_card(
    parent: Any,
    title: Optional[str] = None,
    subtitle: Optional[str] = None,
) -> Any:
    """
    Create a titled card frame with consistent styling.

    Returns the card. Card content goes in card.body.
    """

    card = ctk.CTkFrame(
        parent,
        corner_radius=12,
        fg_color=CARD_BG,
        border_width=1,
        border_color=CARD_BORDER,
    )
    card.grid_columnconfigure(0, weight=1)

    next_row = 0

    if title is not None:
        title_label = ctk.CTkLabel(
            card,
            text=title,
            font=ctk.CTkFont(size=13, weight="bold"),
            anchor="w",
            text_color=MUTED_TEXT,
        )
        title_label.grid(row=next_row, column=0, padx=18, pady=(14, 0), sticky="ew")
        next_row += 1

    if subtitle is not None:
        subtitle_label = ctk.CTkLabel(
            card,
            text=subtitle,
            font=ctk.CTkFont(size=11, weight="bold"),
            anchor="w",
            text_color=MUTED_TEXT,
            wraplength=320,
            justify="left",
        )
        subtitle_label.grid(row=next_row, column=0, padx=18, pady=(2, 0), sticky="ew")
        next_row += 1

    body = ctk.CTkFrame(card, fg_color="transparent")
    body.grid(row=next_row, column=0, padx=18, pady=(8, 16), sticky="nsew")
    body.grid_columnconfigure(0, weight=1)

    card.body = body  # attach for callers
    card.grid_rowconfigure(next_row, weight=1)

    return card


def make_toolbar(parent: Any) -> Any:
    """
    Create a slim toolbar bar above page content.
    """

    toolbar = ctk.CTkFrame(
        parent,
        corner_radius=12,
        fg_color=TOOLBAR_BG,
        border_width=1,
        border_color=CARD_BORDER,
    )
    toolbar.grid_columnconfigure(20, weight=1)
    return toolbar


def make_output_frame(parent: Any) -> Any:
    """
    Create a framed output area (border + padding) and return (frame, textbox).
    """

    frame = ctk.CTkFrame(
        parent,
        corner_radius=12,
        fg_color=CARD_BG,
        border_width=1,
        border_color=CARD_BORDER,
    )
    frame.grid_columnconfigure(0, weight=1)
    frame.grid_rowconfigure(0, weight=1)

    textbox = ctk.CTkTextbox(
        frame,
        wrap="word",
        font=(OUTPUT_FONT_FAMILY, DEFAULT_OUTPUT_FONT_SIZE),
        fg_color="transparent",
        border_width=0,
    )
    textbox.grid(row=0, column=0, padx=14, pady=14, sticky="nsew")
    textbox.configure(state="disabled")
    attach_textbox_context_menu(textbox)

    return frame, textbox


def make_help_banner(parent: Any, text: str) -> Any:
    """
    Create a soft help/explanation banner for a page.
    """

    banner = ctk.CTkFrame(
        parent,
        corner_radius=10,
        fg_color=("#eef2ff", "#1a1f2b"),
        border_width=1,
        border_color=("#dbe2f5", "#222732"),
    )
    banner.grid_columnconfigure(0, weight=1)

    label = ctk.CTkLabel(
        banner,
        text=text,
        justify="left",
        anchor="w",
        text_color=("gray25", "gray70"),
        wraplength=1100,
        font=ctk.CTkFont(size=12),
    )
    label.grid(row=0, column=0, padx=14, pady=10, sticky="ew")

    return banner


def _styled_button(
    parent: Any,
    text: str,
    command: Any,
    fg_color: Any,
    hover_color: Any,
    text_color: Any = None,
    **kwargs: Any,
) -> Any:
    """
    Internal helper. Builds a button with our default styling, but lets the
    caller override anything (height, width, font, etc.) via kwargs.
    """

    defaults: Dict[str, Any] = {
        "height": 34,
        "corner_radius": 8,
        "fg_color": fg_color,
        "hover_color": hover_color,
        "font": ctk.CTkFont(size=12, weight="bold"),
    }

    if text_color is not None:
        defaults["text_color"] = text_color

    defaults.update(kwargs)

    return ctk.CTkButton(parent, text=text, command=command, **defaults)


def primary_button(parent: Any, text: str, command: Any, **kwargs: Any) -> Any:
    """
    Build a primary styled button.
    """

    return _styled_button(parent, text, command, ACCENT, ACCENT_HOVER, **kwargs)


def soft_button(parent: Any, text: str, command: Any, **kwargs: Any) -> Any:
    """
    Build a secondary/soft styled button.
    """

    return _styled_button(
        parent,
        text,
        command,
        fg_color=SOFT_BUTTON_FG,
        hover_color=SOFT_BUTTON_HOVER,
        text_color=("gray10", "gray90"),
        **kwargs,
    )


def danger_button(parent: Any, text: str, command: Any, **kwargs: Any) -> Any:
    """
    Build a destructive-action button.
    """

    return _styled_button(parent, text, command, "#9b2c2c", "#7f2222", **kwargs)


def open_folder(path: Path) -> None:
    """
    Open a folder in the operating system file explorer.
    """

    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)

    system = platform.system().lower()

    try:
        if system == "windows":
            os.startfile(str(path))  # type: ignore[attr-defined]
        elif system == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except Exception as exc:
        messagebox.showerror("Open Folder Error", str(exc))


def get_previous_for_current(current_snapshot: NetworkSnapshot) -> Optional[NetworkSnapshot]:
    """
    Get the newest saved snapshot that is not the current snapshot.
    """

    for path in list_snapshot_files():
        snapshot = load_snapshot(path)

        if snapshot and snapshot.snapshot_id != current_snapshot.snapshot_id:
            return snapshot

    return None


def parse_int_entry(entry: Any, default: int, minimum: int = 1, maximum: int = 9999) -> int:
    """
    Parse integer from CTkEntry safely.
    """

    try:
        value = int(entry.get().strip())
    except Exception:
        value = default

    return max(minimum, min(maximum, value))


# ============================================================
# Sidebar Navigation Definition
# ============================================================

# (section_name, glyph) — glyphs are unicode characters that render in the
# default font, so no icon font is needed.

NAV_SECTIONS = [
    # Core overview first.
    ("Dashboard",    "▦"),
    ("System",       "◉"),

    # Main checks and findings.
    ("Diagnostics",  "✓"),
    ("Exposure",     "◎"),
    ("Changes",      "≡"),

    # Context and longer-running awareness tools.
    ("Profiles",     "◈"),
    ("Neighborhood", "⌂"),
    ("Pulse",        "♥"),
    ("Timeline",     "⌚"),

    # Output and extension management.
    ("Reports",      "❒"),
    ("Plugins",      "◇"),

    # Keep Settings at the bottom.
    ("Settings",     "⚙"),
]


# ============================================================
# Main App
# ============================================================

class ClearNetApp(ctk.CTk if ctk else tk.Tk):
    """
    Main ClearNet application window.
    """

    def __init__(self) -> None:
        require_customtkinter()

        super().__init__()

        ensure_app_dirs()

        self.settings = load_settings()

        self.output_font_size = clamp_output_font_size(
            self.settings.get("output_font_size", DEFAULT_OUTPUT_FONT_SIZE)
        )
        self.output_textboxes: List[Any] = []
        self.nav_buttons: Dict[str, Any] = {}
        self.pages: Dict[str, Any] = {}
        self.current_section: str = "Dashboard"
        self._fullscreen: bool = False

        global OUTPUT_FONT_SIZE
        OUTPUT_FONT_SIZE = self.output_font_size

        # State
        self.current_snapshot: Optional[NetworkSnapshot] = None
        self.previous_snapshot: Optional[NetworkSnapshot] = None
        self.changes: List[ChangeFinding] = []
        self.exposures: List[ExposureFinding] = []
        self.diagnostics: List[DiagnosticResult] = []
        self.plugin_results: List[PluginResult] = []
        self.health_result: Any = None
        self.timeline_last_result: Any = None
        self.system_network_status: Any = None
        self.profile_last_result: Any = None
        self.neighborhood_last_result: Any = None
        self.pulse_last_result: Any = None

        self.is_busy = False
        self.busy_buttons: List[Any] = []

        self._configure_window()
        self._build_layout()
        self._initial_load()

    # ========================================================
    # Window Setup
    # ========================================================

    def _safe_close(self) -> None:
        """
        Safe close handler for the main window.

        Registered by _configure_window using:
            self.protocol("WM_DELETE_WINDOW", self._safe_close)

        It avoids startup crashes caused by a missing on_close method and
        respects the optional Save Snapshot on Exit setting.
        """

        try:
            if bool((self.settings or {}).get("save_snapshot_on_exit", False)):
                try:
                    snapshot = create_snapshot()
                    save_snapshot(snapshot)
                    self.current_snapshot = snapshot
                except Exception:
                    pass
        except Exception:
            pass

        try:
            self.destroy()
        except Exception:
            try:
                self.quit()
            except Exception:
                pass

    def _configure_window(self) -> None:
        """
        Configure root window.
        """

        theme = str(self.settings.get("theme", "dark") or "dark").lower()

        if theme not in {"dark", "light", "system"}:
            theme = "dark"

        ctk.set_appearance_mode(theme)
        ctk.set_default_color_theme("blue")

        width = int(self.settings.get("window_width", 1280) or 1280)
        height = int(self.settings.get("window_height", 820) or 820)

        self.title(f"{APP_NAME} {APP_VERSION}")

        # Start with a sensible fallback geometry, then maximize the normal
        # application window. This avoids the app opening partly off-screen on
        # smaller displays while keeping the title bar/taskbar available.
        self.geometry(f"{width}x{height}")
        self.minsize(1080, 700)
        self.after(120, self.maximize_window)

        self.configure(fg_color=PAGE_BG)

        # Optional keyboard helpers: F11 enters borderless fullscreen, Escape exits.
        self.bind("<F11>", lambda _event: self.toggle_fullscreen())
        self.bind("<Escape>", lambda _event: self.exit_fullscreen())

        self.protocol("WM_DELETE_WINDOW", self._safe_close)

    def maximize_window(self) -> None:
        """
        Maximize the application using the best available platform method.

        This is not borderless fullscreen; it keeps the normal window frame and
        taskbar behaviour. F11 can still be used for temporary fullscreen.
        """

        try:
            self.state("zoomed")
            return
        except Exception:
            pass

        try:
            self.attributes("-zoomed", True)
            return
        except Exception:
            pass

        # Last-resort fallback: use almost the full screen.
        try:
            screen_width = self.winfo_screenwidth()
            screen_height = self.winfo_screenheight()
            self.geometry(f"{screen_width}x{screen_height}+0+0")
        except Exception:
            pass

    def toggle_fullscreen(self) -> None:
        """
        Toggle temporary borderless fullscreen with F11.
        """

        self._fullscreen = not bool(getattr(self, "_fullscreen", False))
        try:
            self.attributes("-fullscreen", self._fullscreen)
        except Exception:
            self._fullscreen = False

    def exit_fullscreen(self) -> None:
        """
        Exit temporary borderless fullscreen with Escape.
        """

        self._fullscreen = False
        try:
            self.attributes("-fullscreen", False)
        except Exception:
            pass

    def _build_layout(self) -> None:
        """
        Build main app layout.
        """

        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Sidebar
        self.sidebar = ctk.CTkFrame(
            self,
            width=240,
            corner_radius=0,
            fg_color=SIDEBAR_BG,
            border_width=0,
        )
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        # Main column
        self.main_area = ctk.CTkFrame(self, corner_radius=0, fg_color=PAGE_BG)
        self.main_area.grid(row=0, column=1, sticky="nsew")
        self.main_area.grid_columnconfigure(0, weight=1)
        self.main_area.grid_rowconfigure(1, weight=1)

        self._build_sidebar()
        self._build_header()
        self._build_pages_container()
        # Bottom status bar removed. The sidebar status card is now the single
        # status display, which gives the dashboard more vertical room.
        self.statusbar = None
        self.status_label = None
        self.busy_label = None

        self._build_pages()

        self.show_section("Dashboard")
        self._refresh_output_textboxes()

    # ========================================================
    # Sidebar
    # ========================================================

    def _build_sidebar(self) -> None:
        """
        Build the sidebar.

        Single unified design:
        - logo
        - primary action (Run Full Check)
        - nav list (with glyphs)
        - status pill at bottom
        """

        self.sidebar.grid_columnconfigure(0, weight=1)
        self.sidebar.grid_rowconfigure(3, weight=1)

        # Brand
        brand = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        brand.grid(row=0, column=0, padx=20, pady=(22, 18), sticky="ew")
        brand.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            brand,
            text="ClearNet",
            font=ctk.CTkFont(size=24, weight="bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            brand,
            text="Network clarity tool",
            font=ctk.CTkFont(size=11),
            anchor="w",
            text_color=MUTED_TEXT,
        ).grid(row=1, column=0, sticky="w", pady=(2, 0))

        # Primary action
        self.btn_full = primary_button(
            self.sidebar,
            text="◉  Run Full Check",
            command=self.run_full_check_clicked,
            height=40,
        )
        self.btn_full.grid(row=1, column=0, padx=16, pady=(0, 18), sticky="ew")

        # Nav heading
        ctk.CTkLabel(
            self.sidebar,
            text="NAVIGATION",
            font=ctk.CTkFont(size=10, weight="bold"),
            anchor="w",
            text_color=MUTED_TEXT,
        ).grid(row=2, column=0, padx=22, pady=(0, 6), sticky="ew")

        # Nav list (no scroll frame - we have 11 items, all fit)
        nav_frame = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        nav_frame.grid(row=3, column=0, padx=10, pady=0, sticky="new")
        nav_frame.grid_columnconfigure(0, weight=1)

        for index, (name, glyph) in enumerate(NAV_SECTIONS):
            button = ctk.CTkButton(
                nav_frame,
                text=f"   {glyph}    {name}",
                anchor="w",
                height=34,
                corner_radius=8,
                fg_color="transparent",
                hover_color=SOFT_BUTTON_FG,
                text_color=("gray15", "gray85"),
                font=ctk.CTkFont(size=13),
                command=lambda n=name: self.show_section(n),
            )
            button.grid(row=index, column=0, padx=6, pady=2, sticky="ew")
            self.nav_buttons[name] = button

        # Status pill
        self.side_status_frame = ctk.CTkFrame(
            self.sidebar,
            corner_radius=10,
            fg_color=CARD_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        self.side_status_frame.grid(row=4, column=0, padx=14, pady=(10, 6), sticky="ew")
        self.side_status_frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self.side_status_frame,
            text="STATUS",
            font=ctk.CTkFont(size=9, weight="bold"),
            anchor="w",
            text_color=MUTED_TEXT,
        ).grid(row=0, column=0, padx=12, pady=(8, 0), sticky="ew")

        self.side_status_label = ctk.CTkLabel(
            self.side_status_frame,
            text="Ready",
            wraplength=200,
            justify="left",
            anchor="w",
            font=ctk.CTkFont(size=12),
        )
        self.side_status_label.grid(row=1, column=0, padx=12, pady=(2, 10), sticky="ew")

        # Footer
        ctk.CTkLabel(
            self.sidebar,
            text=f"v{APP_VERSION}",
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=10),
        ).grid(row=5, column=0, padx=20, pady=(0, 14), sticky="sw")

    # ========================================================
    # Header
    # ========================================================

    def _build_header(self) -> None:
        """
        Build top header.
        """

        self.header = ctk.CTkFrame(self.main_area, corner_radius=0, fg_color=PAGE_BG)
        self.header.grid(row=0, column=0, sticky="ew", padx=24, pady=(20, 8))
        self.header.grid_columnconfigure(0, weight=1)
        self.header.grid_columnconfigure(1, weight=0)

        title_block = ctk.CTkFrame(self.header, fg_color="transparent")
        title_block.grid(row=0, column=0, sticky="ew")
        title_block.grid_columnconfigure(0, weight=1)

        self.header_title = ctk.CTkLabel(
            title_block,
            text="Dashboard",
            font=ctk.CTkFont(size=24, weight="bold"),
            anchor="w",
        )
        self.header_title.grid(row=0, column=0, sticky="ew")

        self.header_subtitle = ctk.CTkLabel(
            title_block,
            text="Run a full check to build a clear picture of this network.",
            font=ctk.CTkFont(size=12),
            text_color=MUTED_TEXT,
            anchor="w",
        )
        self.header_subtitle.grid(row=1, column=0, sticky="ew", pady=(2, 0))

        self.health_badge = ctk.CTkLabel(
            self.header,
            text="Health: not calculated",
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color="#3a3f49",
            corner_radius=20,
            padx=18,
            pady=10,
            text_color="#ffffff",
        )
        self.health_badge.grid(row=0, column=1, padx=(20, 0), sticky="e")

    # ========================================================
    # Pages container (manual stacked frames - no CTkTabview)
    # ========================================================

    def _build_pages_container(self) -> None:
        """
        Container that holds all page frames stacked at the same grid cell.

        We swap visibility with grid_remove / grid instead of using CTkTabview,
        which removes the need to hide its tab buttons.
        """

        self.pages_container = ctk.CTkFrame(
            self.main_area,
            corner_radius=0,
            fg_color=PAGE_BG,
        )
        self.pages_container.grid(row=1, column=0, sticky="nsew", padx=24, pady=(8, 8))
        self.pages_container.grid_columnconfigure(0, weight=1)
        self.pages_container.grid_rowconfigure(0, weight=1)

    def _make_page(self, name: str) -> Any:
        """
        Create a new page frame, register it, and return it.
        """

        page = ctk.CTkFrame(self.pages_container, fg_color="transparent")
        page.grid(row=0, column=0, sticky="nsew")
        page.grid_columnconfigure(0, weight=1)
        page.grid_remove()

        self.pages[name] = page
        return page

    # ========================================================
    # Status bar
    # ========================================================

    def _build_statusbar(self) -> None:
        """
        Build bottom status bar.
        """

        self.statusbar = ctk.CTkFrame(
            self.main_area,
            height=32,
            corner_radius=0,
            fg_color=SIDEBAR_BG,
        )
        self.statusbar.grid(row=2, column=0, sticky="ew")
        self.statusbar.grid_columnconfigure(0, weight=1)
        self.statusbar.grid_columnconfigure(1, weight=0)

        self.status_label = ctk.CTkLabel(
            self.statusbar,
            text="Ready",
            anchor="w",
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=11),
        )
        self.status_label.grid(row=0, column=0, padx=18, pady=6, sticky="ew")

        self.busy_label = ctk.CTkLabel(
            self.statusbar,
            text="",
            text_color=ACCENT,
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self.busy_label.grid(row=0, column=1, padx=18, pady=6, sticky="e")

    # ========================================================
    # Page Builders
    # ========================================================

    def _build_pages(self) -> None:
        """
        Build all 11 pages.
        """

        self._build_dashboard_page()
        self._build_system_page()
        self._build_changes_page()
        self._build_diagnostics_page()
        self._build_exposure_page()
        self._build_plugins_page()
        self._build_reports_page()
        self._build_profiles_page()
        self._build_neighborhood_page()
        self._build_timeline_page()
        self._build_pulse_page()
        self._build_settings_page()

    # ----- Dashboard -----
    #
    # Layout:
    #
    #   row 0 : Hero       | Health card (4col, weighted)  +  Identity card (8col, chips)
    #   row 1 : Module strip| Changes / Exposure / Diagnostics / Plugins  (clickable tiles)
    #   row 2 : Lower row  | Attention (5col, list w/ dots) +  Network Surface (7col)
    #   row 3 : Action bar | activity message (left)  +  contextual primary CTA (right)
    #
    # All instance attribute names from the original dashboard are preserved so
    # update_dashboard() and other code paths keep working unchanged.

    def _build_dashboard_page(self) -> None:
        page = self._make_page("Dashboard")

        for col in range(12):
            page.grid_columnconfigure(col, weight=1, uniform="dashboard")
        # Dashboard vertical space is now shared by the real panels only.
        # The old bottom action strip was removed, so row 0 and row 2 can
        # breathe instead of leaving space for a redundant button.
        page.grid_rowconfigure(0, weight=2, minsize=300)
        page.grid_rowconfigure(1, weight=0, minsize=130)
        page.grid_rowconfigure(2, weight=2, minsize=245)

        # ----- row 0 : HERO ----------------------------------------------------

        self._build_dashboard_health_hero(page)
        self._build_dashboard_identity_hero(page)

        # ----- row 1 : MODULE STRIP -------------------------------------------

        self.dashboard_changes_tile = self._make_module_tile(
            page,
            title="CHANGES",
            section="Changes",
            empty_detail="No comparison run yet.",
        )
        self.dashboard_changes_tile.grid(row=1, column=0, columnspan=3, padx=(0, 8), pady=(0, 12), sticky="nsew")
        self.dashboard_changes_count_label = self.dashboard_changes_tile.count_label
        self.dashboard_changes_detail_label = self.dashboard_changes_tile.detail_label

        self.dashboard_exposure_tile = self._make_module_tile(
            page,
            title="EXPOSURE",
            section="Exposure",
            empty_detail="No exposure findings yet.",
        )
        self.dashboard_exposure_tile.grid(row=1, column=3, columnspan=3, padx=8, pady=(0, 12), sticky="nsew")
        self.dashboard_exposure_count_label = self.dashboard_exposure_tile.count_label
        self.dashboard_exposure_detail_label = self.dashboard_exposure_tile.detail_label

        self.dashboard_diagnostics_tile = self._make_module_tile(
            page,
            title="DIAGNOSTICS",
            section="Diagnostics",
            empty_detail="Diagnostics not run yet.",
        )
        self.dashboard_diagnostics_tile.grid(row=1, column=6, columnspan=3, padx=8, pady=(0, 12), sticky="nsew")
        self.dashboard_diagnostics_count_label = self.dashboard_diagnostics_tile.count_label
        self.dashboard_diagnostics_detail_label = self.dashboard_diagnostics_tile.detail_label

        self.dashboard_plugins_tile = self._make_module_tile(
            page,
            title="PLUGINS",
            section="Plugins",
            empty_detail="Plugins not run yet.",
        )
        self.dashboard_plugins_tile.grid(row=1, column=9, columnspan=3, padx=(8, 0), pady=(0, 12), sticky="nsew")
        self.dashboard_plugins_count_label = self.dashboard_plugins_tile.count_label
        self.dashboard_plugins_detail_label = self.dashboard_plugins_tile.detail_label

        # ----- row 2 : LOWER ROW ----------------------------------------------

        self._build_dashboard_attention_card(page)
        self._build_dashboard_surface_card(page)

        # Hidden Next Best Action label kept for backwards compat with code that
        # still configures top_recommendation_label. We surface its content via
        # the attention card heading when one exists.
        self.top_recommendation_label = ctk.CTkLabel(page, text="")

        # The bottom Dashboard action/activity strip has been removed.
        # The sidebar already owns the primary Run Full Check action, and the
        # global status bar already carries activity messages. Keep no-op
        # compatibility objects so older update paths can still call
        # .configure(), .grid(), or .grid_remove() without drawing anything.

        class _DashboardNoopWidget:
            def configure(self, *args: Any, **kwargs: Any) -> None:
                return None

            def grid(self, *args: Any, **kwargs: Any) -> None:
                return None

            def grid_remove(self, *args: Any, **kwargs: Any) -> None:
                return None

        self.dashboard_activity_label = _DashboardNoopWidget()
        self.dashboard_action_button = _DashboardNoopWidget()

    # ----- dashboard subcomponents ----------------------------------------

    def _build_dashboard_health_hero(self, page: Any) -> None:
        """Hero card on the left: large score, status pill, summary, contextual CTA."""

        card = ctk.CTkFrame(
            page,
            corner_radius=12,
            fg_color=CARD_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        card.grid(row=0, column=0, columnspan=4, padx=(0, 8), pady=(0, 12), sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(3, weight=1)

        # Header row: title + status pill
        header = ctk.CTkFrame(card, fg_color="transparent")
        header.grid(row=0, column=0, padx=18, pady=(14, 0), sticky="ew")
        header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header,
            text="NETWORK HEALTH",
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
            text_color=MUTED_TEXT,
        ).grid(row=0, column=0, sticky="w")

        # Pill (status word). We pad it with internal whitespace in the text
        # because CTkLabel doesn't accept padx/pady at construction.
        self.dashboard_health_pill = ctk.CTkLabel(
            header,
            text="  NOT CALCULATED  ",
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color="#ffffff",
            fg_color="#3a3f49",
            corner_radius=10,
            height=20,
        )
        self.dashboard_health_pill.grid(row=0, column=1, sticky="e")

        # Big score
        self.health_score_label = ctk.CTkLabel(
            card,
            text="—",
            font=ctk.CTkFont(size=64, weight="bold"),
            anchor="w",
            text_color="#9ca3af",
        )
        self.health_score_label.grid(row=1, column=0, padx=18, pady=(8, 0), sticky="w")

        # Out-of suffix (only shown once we have a score)
        self.dashboard_health_outof = ctk.CTkLabel(
            card,
            text="",
            font=ctk.CTkFont(size=11),
            text_color=MUTED_TEXT,
            anchor="w",
        )
        self.dashboard_health_outof.grid(row=2, column=0, padx=18, pady=(0, 4), sticky="w")

        # Summary text
        self.health_summary_label = ctk.CTkLabel(
            card,
            text="Run a full check to calculate health.",
            justify="left",
            anchor="nw",
            wraplength=320,
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=12),
        )
        self.health_summary_label.grid(row=3, column=0, padx=18, pady=(8, 14), sticky="nsew")

    def _build_dashboard_identity_hero(self, page: Any) -> None:
        """Right hero: chip-style identity panel."""

        card = ctk.CTkFrame(
            page,
            corner_radius=12,
            fg_color=CARD_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        card.grid(row=0, column=4, columnspan=8, padx=(8, 0), pady=(0, 12), sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(2, weight=1)

        # Header
        header = ctk.CTkFrame(card, fg_color="transparent")
        header.grid(row=0, column=0, padx=18, pady=(14, 0), sticky="ew")
        header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header,
            text="CURRENT NETWORK",
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
            text_color=MUTED_TEXT,
        ).grid(row=0, column=0, sticky="w")

        self.dashboard_identity_subtitle = ctk.CTkLabel(
            header,
            text="No snapshot loaded yet.",
            font=ctk.CTkFont(size=11),
            text_color=MUTED_TEXT,
            anchor="e",
        )
        self.dashboard_identity_subtitle.grid(row=0, column=1, sticky="e")

        # Top chip row: host / platform / public IP
        self.dashboard_identity_top = ctk.CTkFrame(card, fg_color="transparent")
        self.dashboard_identity_top.grid(row=1, column=0, padx=14, pady=(10, 4), sticky="ew")

        # Bottom chip row: local IPs / gateways / DNS as wrap-style chips
        self.dashboard_identity_bottom = ctk.CTkFrame(card, fg_color="transparent")
        self.dashboard_identity_bottom.grid(row=2, column=0, padx=14, pady=(2, 14), sticky="nsew")
        self.dashboard_identity_bottom.grid_columnconfigure(0, weight=1)

        # Backwards compat: keep the two label attrs as hidden labels off-screen,
        # so external configure() calls stay no-ops. We don't actually display them.
        self.dashboard_snapshot_label = ctk.CTkLabel(card, text="")
        self.dashboard_route_label = ctk.CTkLabel(card, text="")

    def _build_dashboard_attention_card(self, page: Any) -> None:
        """Lower-left card: attention items as a list with severity dots."""

        card = ctk.CTkFrame(
            page,
            corner_radius=12,
            fg_color=CARD_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        card.grid(row=2, column=0, columnspan=5, padx=(0, 8), pady=(0, 12), sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            card,
            text="ATTENTION",
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
            text_color=MUTED_TEXT,
        ).grid(row=0, column=0, padx=18, pady=(14, 4), sticky="ew")

        self.dashboard_attention_list = ctk.CTkFrame(card, fg_color="transparent")
        self.dashboard_attention_list.grid(row=1, column=0, padx=14, pady=(0, 14), sticky="nsew")
        self.dashboard_attention_list.grid_columnconfigure(0, weight=1)

        # Hidden compat label — older code may call .configure(text=...) on it.
        self.dashboard_attention_label = ctk.CTkLabel(card, text="")

    def _build_dashboard_surface_card(self, page: Any) -> None:
        """Lower-right card: network surface stats grid + ports row."""

        card = ctk.CTkFrame(
            page,
            corner_radius=12,
            fg_color=CARD_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        card.grid(row=2, column=5, columnspan=7, padx=(8, 0), pady=(0, 12), sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(
            card,
            text="NETWORK SURFACE",
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
            text_color=MUTED_TEXT,
        ).grid(row=0, column=0, padx=18, pady=(14, 4), sticky="ew")

        # Stat grid (3 cols x 2 rows) of small label/value pairs
        self.dashboard_surface_stats = ctk.CTkFrame(card, fg_color="transparent")
        self.dashboard_surface_stats.grid(row=1, column=0, padx=14, pady=(2, 2), sticky="ew")
        for col in range(3):
            self.dashboard_surface_stats.grid_columnconfigure(col, weight=1, uniform="surface")

        # Holders (built dynamically by _render_surface_stats)
        self._surface_stat_widgets: List[Any] = []

        # Ports area
        self.dashboard_surface_ports = ctk.CTkFrame(card, fg_color="transparent")
        self.dashboard_surface_ports.grid(row=2, column=0, padx=18, pady=(0, 10), sticky="nsew")
        self.dashboard_surface_ports.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self.dashboard_surface_ports,
            text="LISTENING PORTS",
            font=ctk.CTkFont(size=10, weight="bold"),
            anchor="w",
            text_color=MUTED_TEXT,
        ).grid(row=0, column=0, sticky="w", pady=(0, 2))

        self.dashboard_ports_label = ctk.CTkLabel(
            self.dashboard_surface_ports,
            text="",
            justify="left",
            anchor="w",
            wraplength=720,
            font=ctk.CTkFont(family=OUTPUT_FONT_FAMILY, size=12),
            text_color=MUTED_TEXT,
        )
        self.dashboard_ports_label.grid(row=1, column=0, sticky="ew")

        # Hidden compat label
        self.dashboard_status_label = ctk.CTkLabel(card, text="")

    # ----- dashboard helpers ---------------------------------------------

    def _make_module_tile(
        self,
        parent: Any,
        title: str,
        section: str,
        empty_detail: str,
    ) -> Any:
        """
        Tile-style card used in the module strip. Click anywhere to navigate
        to the matching section. Has a coloured severity dot, a count, a status
        line and a small chevron affordance.
        """

        tile = ctk.CTkFrame(
            parent,
            corner_radius=12,
            fg_color=CARD_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        tile.grid_columnconfigure(0, weight=1)
        tile.grid_rowconfigure(2, weight=1)

        # Header row: title + chevron
        header = ctk.CTkFrame(tile, fg_color="transparent")
        header.grid(row=0, column=0, padx=18, pady=(14, 0), sticky="ew")
        header.grid_columnconfigure(0, weight=1)

        title_lbl = ctk.CTkLabel(
            header,
            text=title,
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
            text_color=MUTED_TEXT,
        )
        title_lbl.grid(row=0, column=0, sticky="w")

        chevron = ctk.CTkLabel(
            header,
            text="›",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=MUTED_TEXT,
        )
        chevron.grid(row=0, column=1, sticky="e")

        # Count row: dot + number
        count_row = ctk.CTkFrame(tile, fg_color="transparent")
        count_row.grid(row=1, column=0, padx=18, pady=(6, 0), sticky="ew")
        count_row.grid_columnconfigure(1, weight=1)

        dot = ctk.CTkLabel(
            count_row,
            text="●",
            font=ctk.CTkFont(size=14),
            text_color="#9ca3af",
        )
        dot.grid(row=0, column=0, sticky="w", padx=(0, 8))

        count_lbl = ctk.CTkLabel(
            count_row,
            text="0",
            font=ctk.CTkFont(size=34, weight="bold"),
            anchor="w",
            text_color="#9ca3af",
        )
        count_lbl.grid(row=0, column=1, sticky="w")

        # Detail row
        detail_lbl = ctk.CTkLabel(
            tile,
            text=empty_detail,
            justify="left",
            anchor="nw",
            wraplength=240,
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=11),
        )
        detail_lbl.grid(row=2, column=0, padx=18, pady=(4, 14), sticky="nsew")

        # Expose pieces for update_dashboard
        tile.count_label = count_lbl
        tile.detail_label = detail_lbl
        tile.dot_label = dot
        tile.chevron_label = chevron

        # Click-to-navigate + hover affordance
        def _go(_evt: Any = None) -> None:
            try:
                self.show_section(section)
            except Exception:
                pass

        def _on_enter(_evt: Any = None) -> None:
            try:
                tile.configure(border_color=ACCENT)
                chevron.configure(text_color=ACCENT)
            except Exception:
                pass

        def _on_leave(_evt: Any = None) -> None:
            try:
                tile.configure(border_color=CARD_BORDER)
                chevron.configure(text_color=MUTED_TEXT)
            except Exception:
                pass

        # Bind click + hover on every interior widget so the whole tile reacts.
        for w in (tile, header, count_row, title_lbl, chevron, dot, count_lbl, detail_lbl):
            try:
                w.bind("<Button-1>", _go)
                w.bind("<Enter>", _on_enter)
                w.bind("<Leave>", _on_leave)
                w.configure(cursor="hand2")
            except Exception:
                pass

        return tile

    def _make_chip(
        self,
        parent: Any,
        label: str,
        value: str,
        accent: bool = False,
        monospace: bool = False,
    ) -> Any:
        """
        Build a small key/value chip. Returns the chip frame.

        Layout:
            [ LABEL ]
            [ value ]

        When `monospace` is True, the value is rendered in the output font
        family. This is useful for IP addresses, where colons and dots in
        proportional fonts can make addresses hard to scan.

        The value label has wraplength=0 so multi-line strings only break
        at explicit newlines — never mid-address. This is critical for
        IPv6, where tkinter's default wrap-on-colon would chop addresses
        like 2001:4860:4860::8844 in half.
        """

        chip = ctk.CTkFrame(
            parent,
            corner_radius=8,
            fg_color=PAGE_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        chip.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            chip,
            text=label.upper(),
            font=ctk.CTkFont(size=9, weight="bold"),
            text_color=MUTED_TEXT,
            anchor="w",
        ).grid(row=0, column=0, padx=10, pady=(6, 0), sticky="ew")

        if monospace:
            value_font = ctk.CTkFont(family=OUTPUT_FONT_FAMILY, size=11)
        else:
            value_font = ctk.CTkFont(
                size=12,
                weight="bold" if accent else "normal",
            )

        ctk.CTkLabel(
            chip,
            text=value or "—",
            font=value_font,
            text_color=ACCENT if accent else None,
            anchor="w",
            justify="left",
            wraplength=0,  # 0 disables wrap; only newlines break the line.
        ).grid(row=1, column=0, padx=10, pady=(0, 6), sticky="ew")

        return chip

    @staticmethod
    def _is_apipa_address(value: str) -> bool:
        """
        True for IPv4 APIPA/link-local addresses.

        These are usually unconfigured/virtual adapter noise in the dashboard.
        The raw snapshot still keeps them; the dashboard just hides them from
        the main Current Network card unless they are the only addresses found.
        """

        return str(value or "").strip().startswith("169.254.")

    def _dashboard_local_ips(self, values: List[str]) -> List[str]:
        """
        Return local IPs for dashboard display, hiding APIPA clutter when at
        least one normal local address exists.
        """

        values = [str(v).strip() for v in (values or []) if str(v).strip()]
        normal = [v for v in values if not self._is_apipa_address(v)]
        hidden = len(values) - len(normal)

        if normal:
            if hidden:
                return normal + [f"+{hidden} APIPA hidden"]
            return normal

        return values

    @staticmethod
    def _dashboard_dns_servers(values: List[str]) -> List[str]:
        """
        Clean DNS values for display and correct the known clipped Google DNS
        IPv6 edge case if it appears in older snapshots.
        """

        cleaned: List[str] = []

        for value in values or []:
            text = str(value or "").strip()

            if text.lower() in {"1:4860:4860::8888", "1:4860:4860::8844"}:
                text = "200" + text

            if text:
                cleaned.append(text)

        return cleaned

    def _render_identity_chips(
        self,
        host: str,
        platform_name: str,
        public_ip: str,
        local_ips: List[str],
        gateways: List[str],
        dns_servers: List[str],
    ) -> None:
        """Rebuild the chip rows in the identity hero."""

        # Wipe both rows
        for container in (self.dashboard_identity_top, self.dashboard_identity_bottom):
            for w in container.winfo_children():
                w.destroy()

        # Top row: 3 even-width chips for the headline identity.
        # Public IP uses monospace because it's an address, just like the
        # bottom row chips.
        for col in range(3):
            self.dashboard_identity_top.grid_columnconfigure(col, weight=1, uniform="idtop")

        self._make_chip(self.dashboard_identity_top, "Host", host or "—").grid(
            row=0, column=0, padx=(0, 6), sticky="ew"
        )
        self._make_chip(self.dashboard_identity_top, "Platform", platform_name or "—").grid(
            row=0, column=1, padx=6, sticky="ew"
        )
        public_ip_chip = self._make_chip(
            self.dashboard_identity_top,
            "Public IP",
            public_ip or "—",
            accent=bool(public_ip and public_ip != "—"),
            monospace=True,
        )
        public_ip_chip.grid(row=0, column=2, padx=(6, 0), sticky="ew")

        # Bottom row: 3 wider stacked chips for the address-style fields.
        # All three render in monospace so colons and dots align.
        for col in range(3):
            self.dashboard_identity_bottom.grid_columnconfigure(col, weight=1, uniform="idbot")

        # Show enough entries for normal IPv4/IPv6 DNS pairs while hiding
        # APIPA clutter through _dashboard_local_ips().
        local_ips_text = self._format_chip_list(local_ips, max_show=5)
        gateways_text = self._format_chip_list(gateways, max_show=4)
        dns_text = self._format_chip_list(dns_servers, max_show=5)

        self._make_chip(
            self.dashboard_identity_bottom, "Local IPs", local_ips_text, monospace=True
        ).grid(row=0, column=0, padx=(0, 6), pady=(6, 0), sticky="nsew")
        self._make_chip(
            self.dashboard_identity_bottom, "Gateways", gateways_text, monospace=True
        ).grid(row=0, column=1, padx=6, pady=(6, 0), sticky="nsew")
        self._make_chip(
            self.dashboard_identity_bottom, "DNS", dns_text, monospace=True
        ).grid(row=0, column=2, padx=(6, 0), pady=(6, 0), sticky="nsew")

    @staticmethod
    def _format_chip_list(values: List[str], max_show: int) -> str:
        if not values:
            return "None"
        head = values[:max_show]
        text = "\n".join(head)
        if len(values) > max_show:
            text += f"\n+{len(values) - max_show} more"
        return text

    def _render_surface_stats(self, stats: List[tuple]) -> None:
        """Render a 3x2 grid of (label, value, colour) stat tiles."""

        # Wipe
        for w in self._surface_stat_widgets:
            try:
                w.destroy()
            except Exception:
                pass
        self._surface_stat_widgets = []

        for i, (label, value, colour) in enumerate(stats):
            row = i // 3
            col = i % 3
            cell = ctk.CTkFrame(self.dashboard_surface_stats, fg_color="transparent")
            cell.grid(row=row, column=col, padx=4, pady=4, sticky="nsew")
            cell.grid_columnconfigure(0, weight=1)

            ctk.CTkLabel(
                cell,
                text=label.upper(),
                font=ctk.CTkFont(size=9, weight="bold"),
                text_color=MUTED_TEXT,
                anchor="w",
            ).grid(row=0, column=0, sticky="ew")

            ctk.CTkLabel(
                cell,
                text=str(value),
                font=ctk.CTkFont(size=17, weight="bold"),
                text_color=colour or None,
                anchor="w",
            ).grid(row=1, column=0, sticky="ew", pady=(2, 0))

            self._surface_stat_widgets.append(cell)

    def _render_attention_items(self, items: List[tuple]) -> None:
        """
        items: list of (severity, text). severity in {"high","warning","info","ok"}.
        """

        for w in self.dashboard_attention_list.winfo_children():
            w.destroy()

        sev_colour = {
            "high": "#ef4444",
            "warning": "#f59e0b",
            "info": "#60a5fa",
            "ok": "#22c55e",
            "muted": "#9ca3af",
        }

        for i, (sev, text) in enumerate(items[:6]):
            row = ctk.CTkFrame(self.dashboard_attention_list, fg_color="transparent")
            row.grid(row=i, column=0, sticky="ew", pady=2)
            row.grid_columnconfigure(1, weight=1)

            ctk.CTkLabel(
                row,
                text="●",
                font=ctk.CTkFont(size=12),
                text_color=sev_colour.get(sev, sev_colour["muted"]),
            ).grid(row=0, column=0, padx=(4, 8), sticky="nw")

            ctk.CTkLabel(
                row,
                text=text,
                font=ctk.CTkFont(size=12),
                anchor="w",
                justify="left",
                wraplength=420,
                text_color=None if sev in ("high", "warning") else MUTED_TEXT,
            ).grid(row=0, column=1, sticky="ew")



    # ----- System -----

    def _build_system_page(self) -> None:
        page = self._make_page("System")
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(2, weight=1)

        toolbar = make_toolbar(page)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 12))

        primary_button(toolbar, "Refresh System", self.refresh_system_clicked).grid(
            row=0, column=0, padx=(10, 6), pady=8
        )
        soft_button(toolbar, "Copy Status", self.copy_system_status_clicked).grid(
            row=0, column=1, padx=6, pady=8
        )
        soft_button(toolbar, "Clear", lambda: set_textbox(self.system_text, ""), height=32).grid(
            row=0, column=2, padx=6, pady=8
        )

        self.system_status_label = ctk.CTkLabel(
            toolbar,
            text="System status not collected.",
            anchor="e",
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=12),
        )
        self.system_status_label.grid(row=0, column=20, padx=(8, 14), pady=8, sticky="e")

        banner = make_help_banner(
            page,
            "System shows the machine's current network identity, adapter configuration, Wi-Fi details, "
            "performance vitals, and security context. Public IP, ISP, ASN, and location are only requested "
            "when public IP checking is enabled in Settings. Wireless fields are best-effort because some "
            "drivers do not expose channel width, noise floor, SNR, or spatial stream data.",
        )
        banner.grid(row=1, column=0, sticky="ew", pady=(0, 12))

        # The System page can contain more information than fits vertically on
        # smaller screens. Keep the toolbar fixed, then scroll the full body so
        # all cards and the detailed report-style output are reachable.
        body = ctk.CTkScrollableFrame(
            page,
            fg_color="transparent",
            corner_radius=0,
        )
        body.grid(row=2, column=0, sticky="nsew")
        body.grid_columnconfigure(0, weight=1)
        body.grid_columnconfigure(1, weight=1)

        self.system_identity_card = make_card(body, title="CONNECTION IDENTITY")
        self.system_identity_card.grid(row=0, column=0, padx=(0, 8), pady=(0, 12), sticky="nsew")

        self.system_config_card = make_card(body, title="NETWORK CONFIGURATION")
        self.system_config_card.grid(row=0, column=1, padx=(8, 0), pady=(0, 12), sticky="nsew")

        self.system_wireless_card = make_card(body, title="ADVANCED WIRELESS")
        self.system_wireless_card.grid(row=1, column=0, padx=(0, 8), pady=(0, 12), sticky="nsew")

        self.system_speed_card = make_card(body, title="INTERNET SPEED TEST")
        self.system_speed_card.grid(row=1, column=1, padx=(8, 0), pady=(0, 12), sticky="nsew")

        self.system_security_card = make_card(body, title="SECURITY CONTEXT")
        self.system_security_card.grid(row=2, column=0, padx=(0, 8), pady=(0, 12), sticky="nsew")

        self.system_neighbor_card = make_card(body, title="LOCAL NEIGHBOR CACHE")
        self.system_neighbor_card.grid(row=2, column=1, padx=(8, 0), pady=(0, 12), sticky="nsew")

        # Full Details mirrors the report content so the System window and
        # Reports output stay aligned. It is deliberately NOT a CTkTextbox,
        # because the System page itself is already scrollable. This avoids
        # nested mouse-wheel scrolling.
        details_card = ctk.CTkFrame(
            body,
            corner_radius=12,
            fg_color=CARD_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        details_card.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        details_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            details_card,
            text="FULL SYSTEM DETAILS",
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
            text_color=MUTED_TEXT,
        ).grid(row=0, column=0, padx=18, pady=(14, 4), sticky="ew")

        self.system_details_label = ctk.CTkLabel(
            details_card,
            text="",
            justify="left",
            anchor="nw",
            font=ctk.CTkFont(family=OUTPUT_FONT_FAMILY, size=get_output_font_size()),
            text_color=("gray15", "gray85"),
            wraplength=1200,
        )
        self.system_details_label.grid(row=1, column=0, padx=18, pady=(4, 16), sticky="ew")

        # Hidden compatibility textbox. It is never gridded, so it cannot cause
        # nested scrolling, but existing copy/refresh/report code can still use
        # self.system_text safely if needed.
        self.system_text_hidden = ctk.CTkTextbox(body)
        self.system_text = self.system_text_hidden
        self.system_details_text_cache = ""

        self._set_system_details_text(
            "System Network Status\n"
            "============================================================\n"
            "No system status has been collected yet.\n\n"
            "Click Refresh System to collect local network identity, adapter, Wi-Fi, "
            "performance, and security context."
        )

        self._render_system_cards(None)

    def _set_system_details_text(self, text: str) -> None:
        """
        Render the full System details as a normal label inside the page's one
        scrollable body.

        This avoids the awkward nested-scroll behaviour caused by putting a
        scrollable CTkTextbox inside a scrollable System page.
        """

        self.system_details_text_cache = text or ""

        try:
            self.system_details_label.configure(text=self.system_details_text_cache)
        except Exception:
            pass

        # Compatibility: older code paths may still call set_colored_textbox()
        # on self.system_text. Keep self.system_text pointing at the hidden
        # textbox for API safety, but the visible System page uses the label.
        try:
            if getattr(self, "system_text_hidden", None) is not None:
                self.system_text_hidden.configure(state="normal")
                self.system_text_hidden.delete("1.0", "end")
                self.system_text_hidden.insert("1.0", self.system_details_text_cache)
                self.system_text_hidden.configure(state="disabled")
        except Exception:
            pass

    def _make_system_value_label(self, parent: Any, row: int, label: str, value: str) -> None:
        ctk.CTkLabel(
            parent,
            text=label.upper(),
            font=ctk.CTkFont(size=9, weight="bold"),
            text_color=MUTED_TEXT,
            anchor="w",
        ).grid(row=row, column=0, padx=(0, 10), pady=(2, 0), sticky="nw")

        ctk.CTkLabel(
            parent,
            text=value or "N/A",
            font=ctk.CTkFont(size=12),
            anchor="w",
            justify="left",
            wraplength=460,
        ).grid(row=row, column=1, pady=(2, 0), sticky="ew")

    def _fill_system_card(self, card: Any, rows: List[tuple]) -> None:
        for child in card.body.winfo_children():
            child.destroy()

        card.body.grid_columnconfigure(0, weight=0)
        card.body.grid_columnconfigure(1, weight=1)

        for row, (label, value) in enumerate(rows):
            if isinstance(value, list):
                value = "\n".join(str(item) for item in value) if value else "N/A"
            self._make_system_value_label(card.body, row, label, str(value or "N/A"))

    def _render_system_cards(self, status: Any) -> None:
        if status is None:
            placeholder = [("Status", "Not collected yet")]
            self._fill_system_card(self.system_identity_card, placeholder)
            self._fill_system_card(self.system_config_card, placeholder)
            self._fill_system_card(self.system_wireless_card, placeholder)
            if hasattr(self, "system_speed_card"):
                self._fill_system_card(self.system_speed_card, placeholder)
            self._fill_system_card(self.system_security_card, placeholder)
            if hasattr(self, "system_neighbor_card"):
                self._fill_system_card(self.system_neighbor_card, placeholder)
            return

        self._fill_system_card(self.system_identity_card, [
            ("Connection", getattr(status, "connection_type", "N/A")),
            ("SSID", getattr(status, "ssid", "N/A")),
            ("BSSID", getattr(status, "bssid", "N/A")),
            ("Host", getattr(status, "host", "N/A")),
            ("Public IP", getattr(status, "public_ip", "N/A")),
            ("ISP / ASN", f"{getattr(status, 'isp', 'N/A')} / {getattr(status, 'asn', 'N/A')}"),
            ("Location", f"{getattr(status, 'city', 'N/A')}, {getattr(status, 'region', 'N/A')}, {getattr(status, 'country', 'N/A')}"),
        ])

        self._fill_system_card(self.system_config_card, [
            ("Adapter", getattr(status, "adapter_name", "N/A")),
            ("Internal IPs", getattr(status, "internal_ips", [])),
            ("Gateway", getattr(status, "gateway", "N/A")),
            ("Subnet", getattr(status, "subnet_masks", [])),
            ("Network ID", getattr(status, "network_ids", [])),
            ("DNS", getattr(status, "dns_servers", [])),
            ("DHCP", getattr(status, "dhcp_server", "N/A")),
            ("Proxy", getattr(status, "proxy_server", "N/A")),
            ("MTU", getattr(status, "mtu", "N/A")),
        ])

        self._fill_system_card(self.system_wireless_card, [
            ("Signal", getattr(status, "signal", "N/A")),
            ("Protocol", getattr(status, "wifi_protocol", "N/A")),
            ("Radio type", getattr(status, "radio_type", "N/A")),
            ("Auth / Cipher", f"{getattr(status, 'authentication', 'N/A')} / {getattr(status, 'cipher', 'N/A')}"),
            ("Band / Channel", f"{getattr(status, 'frequency_band', 'N/A')} / {getattr(status, 'channel', 'N/A')}"),
            ("Link speed", f"RX {getattr(status, 'receive_rate_mbps', 'N/A')} Mbps / TX {getattr(status, 'transmit_rate_mbps', 'N/A')} Mbps"),
        ])

        neighbor_count = len(getattr(status, "neighbor_cache", []) or [])

        if hasattr(self, "system_speed_card"):
            self._fill_system_card(self.system_speed_card, [
                ("Speed status", getattr(status, "speed_test_status", "N/A")),
                ("Download", getattr(status, "speed_download_mbps", "N/A")),
                ("Upload", getattr(status, "speed_upload_mbps", "N/A")),
                ("Speed ping", getattr(status, "speed_ping_ms", "N/A")),
                ("Probe loss", getattr(status, "packet_loss", "N/A")),
                ("Probe latency", getattr(status, "latency_ms", "N/A")),
                ("Probe jitter", getattr(status, "jitter_ms", "N/A")),
                ("Server", getattr(status, "speed_server", "N/A")),
            ])

        wifi_security = (
            f"{getattr(status, 'authentication', 'N/A')} / {getattr(status, 'cipher', 'N/A')}"
        )

        profile = getattr(status, "firewall_profile", "N/A")
        firewall_enabled = getattr(status, "firewall_enabled", "N/A")
        proxy_value = getattr(status, "proxy_server", "N/A")

        self._fill_system_card(self.system_security_card, [
            ("Firewall", f"{profile} / Enabled: {firewall_enabled}"),
            ("Wi-Fi security", wifi_security),
            ("Connection type", getattr(status, "connection_type", "N/A")),
            ("VPN", getattr(status, "vpn_status", "N/A")),
            ("DNS privacy", getattr(status, "dns_privacy", "N/A")),
            ("Proxy", proxy_value),
            ("Public IP", getattr(status, "public_ip", "N/A")),
        ])

        if hasattr(self, "system_neighbor_card"):
            neighbor_rows = list(getattr(status, "neighbor_cache", []) or [])
            gateway_row = None
            for row in neighbor_rows:
                if isinstance(row, dict) and row.get("is_gateway"):
                    gateway_row = row
                    break

            neighbor_summary = [
                ("Observed", f"{neighbor_count} entries"),
                (
                    "Gateway",
                    f"{gateway_row.get('ip', 'N/A')} / {gateway_row.get('mac', 'N/A')}"
                    if gateway_row
                    else "Not identified",
                ),
            ]

            preview_rows = []
            for row in neighbor_rows[:4]:
                if not isinstance(row, dict):
                    continue
                ip = row.get("ip", "N/A")
                mac = row.get("mac", "N/A")
                entry_type = row.get("type", "")
                text = f"{ip} / {mac}"
                if entry_type:
                    text += f" / {entry_type}"
                preview_rows.append(("Entry", text))

            if not preview_rows:
                preview_rows = [("Entry", "No ARP / neighbor cache entries observed.")]

            if neighbor_count > 4:
                preview_rows.append(("More", f"+{neighbor_count - 4} more entries"))

            self._fill_system_card(self.system_neighbor_card, neighbor_summary + preview_rows)

    # ----- Changes -----

    def _build_changes_page(self) -> None:
        page = self._make_page("Changes")
        page.grid_rowconfigure(1, weight=1)

        toolbar = make_toolbar(page)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 12))

        primary_button(toolbar, "Compare Current", self.compare_latest_clicked).grid(
            row=0, column=0, padx=(10, 6), pady=8
        )
        soft_button(toolbar, "Load Previous", self.load_previous_snapshot_clicked).grid(
            row=0, column=1, padx=6, pady=8
        )
        soft_button(toolbar, "Clear", lambda: set_textbox(self.changes_text, "")).grid(
            row=0, column=2, padx=6, pady=8
        )

        self.changes_summary_label = ctk.CTkLabel(
            toolbar,
            text="No changes calculated.",
            anchor="e",
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=12),
        )
        self.changes_summary_label.grid(row=0, column=20, padx=(8, 14), pady=8, sticky="e")

        frame, self.changes_text = make_output_frame(page)
        frame.grid(row=1, column=0, sticky="nsew")

    # ----- Diagnostics -----

    def _build_diagnostics_page(self) -> None:
        page = self._make_page("Diagnostics")
        page.grid_rowconfigure(2, weight=1)

        toolbar = make_toolbar(page)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 12))

        primary_button(toolbar, "Run Diagnostics", self.run_diagnostics_clicked).grid(
            row=0, column=0, padx=(10, 6), pady=8
        )

        # Traceroute is now included by default. Route visibility is useful for
        # troubleshooting cases where the local network is healthy but an upstream
        # hop or provider route is degraded. Keep this variable for compatibility
        # with older code paths that may still reference it.
        self.traceroute_var = tk.BooleanVar(value=True)

        soft_button(toolbar, "Clear", lambda: set_textbox(self.diagnostics_text, "")).grid(
            row=0, column=1, padx=6, pady=8
        )

        self.diagnostics_status_label = ctk.CTkLabel(
            toolbar,
            text="Diagnostics not run.",
            anchor="e",
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=12),
        )
        self.diagnostics_status_label.grid(row=0, column=20, padx=(8, 14), pady=8, sticky="e")

        banner = make_help_banner(
            page,
            "Checks local network context, route/firewall/proxy state, DNS, TCP reachability, "
            "route path, captive-portal indicators, and connection quality. These are ordinary "
            "troubleshooting checks; packet contents are not inspected.",
        )
        banner.grid(row=1, column=0, sticky="ew", pady=(0, 12))

        frame, self.diagnostics_text = make_output_frame(page)
        frame.grid(row=2, column=0, sticky="nsew")

    # ----- Exposure -----

    def _build_exposure_page(self) -> None:
        page = self._make_page("Exposure")
        page.grid_rowconfigure(2, weight=1)

        toolbar = make_toolbar(page)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 12))

        primary_button(toolbar, "Analyze Exposure", self.run_exposure_clicked).grid(
            row=0, column=0, padx=(10, 6), pady=8
        )
        soft_button(toolbar, "Fresh Snapshot + Analyze", self.fresh_exposure_clicked).grid(
            row=0, column=1, padx=6, pady=8
        )
        soft_button(toolbar, "Clear", lambda: set_textbox(self.exposure_text, "")).grid(
            row=0, column=2, padx=6, pady=8
        )

        self.exposure_status_label = ctk.CTkLabel(
            toolbar,
            text="Exposure not checked.",
            anchor="e",
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=12),
        )
        self.exposure_status_label.grid(row=0, column=20, padx=(8, 14), pady=8, sticky="e")

        banner = make_help_banner(
            page,
            "Exposure shows services listening on this machine. Hashes are calculated locally and are not uploaded. "
            "Underlined SHA256 and VirusTotal URL fields can be clicked to copy them. "
            "ClearNet only copies the URL text, it does not open a browser or contact online services.",
        )
        banner.grid(row=1, column=0, sticky="ew", pady=(0, 12))

        frame, self.exposure_text = make_output_frame(page)
        frame.grid(row=2, column=0, sticky="nsew")

    # ----- Plugins -----

    def _build_plugins_page(self) -> None:
        page = self._make_page("Plugins")
        page.grid_columnconfigure(0, weight=0, minsize=360)
        page.grid_columnconfigure(1, weight=1)
        page.grid_rowconfigure(2, weight=1)

        banner = make_help_banner(
            page,
            "Plugins extend ClearNet with optional analysis modules. They are installed disabled by default, "
            "can be security-scanned before enabling, and should only be enabled when you trust the source.",
        )
        banner.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 10))

        self.plugins_review_banner = ctk.CTkFrame(
            page,
            corner_radius=10,
            fg_color="#33270b",
            border_width=1,
            border_color="#f59e0b",
        )
        self.plugins_review_banner.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 10))
        self.plugins_review_banner.grid_columnconfigure(0, weight=1)
        self.plugins_review_banner.grid_remove()

        self.plugins_review_banner_label = ctk.CTkLabel(
            self.plugins_review_banner,
            text="",
            text_color="#fbbf24",
            anchor="w",
            justify="left",
            wraplength=1100,
            font=ctk.CTkFont(size=12),
        )
        self.plugins_review_banner_label.grid(row=0, column=0, padx=14, pady=10, sticky="ew")

        # Left: plugin browser and install controls.
        browser = ctk.CTkFrame(
            page,
            width=360,
            corner_radius=12,
            fg_color=CARD_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        browser.grid(row=2, column=0, sticky="nsew", padx=(0, 12))
        browser.grid_propagate(False)
        browser.grid_columnconfigure(0, weight=1)
        browser.grid_rowconfigure(6, weight=1)

        ctk.CTkLabel(
            browser,
            text="Plugin Browser",
            font=ctk.CTkFont(size=16, weight="bold"),
            anchor="w",
        ).grid(row=0, column=0, padx=16, pady=(16, 2), sticky="ew")

        self.plugins_count_label = ctk.CTkLabel(
            browser,
            text="No plugins loaded.",
            font=ctk.CTkFont(size=11),
            text_color=MUTED_TEXT,
            anchor="w",
            justify="left",
        )
        self.plugins_count_label.grid(row=1, column=0, padx=16, pady=(0, 10), sticky="ew")

        self.plugin_search_entry = ctk.CTkEntry(
            browser,
            placeholder_text="Search plugins...",
            height=32,
        )
        self.plugin_search_entry.grid(row=2, column=0, padx=16, pady=(0, 8), sticky="ew")
        self.plugin_search_entry.bind("<KeyRelease>", lambda _event: self.refresh_plugins_clicked(show_status=False))

        self.plugin_filter_choice = ctk.CTkOptionMenu(
            browser,
            values=["All", "Needs Review", "Enabled", "Disabled", "Warnings", "Privacy", "Network", "Exposure", "Pulse", "Reports", "Utilities"],
            width=300,
            command=lambda _value: self.refresh_plugins_clicked(show_status=False),
        )
        self.plugin_filter_choice.set("All")
        self.plugin_filter_choice.grid(row=3, column=0, padx=16, pady=(0, 8), sticky="ew")

        # Hidden fallback dropdown for old keyboard/selection code. It no longer
        # appears in the layout because the card browser is the primary control.
        self.plugin_choice = ctk.CTkOptionMenu(
            browser,
            values=["No plugins found"],
            width=1,
            command=lambda _value: self._select_plugin_from_choice(),
        )

        self.plugins_summary_strip = ctk.CTkFrame(browser, fg_color="transparent")
        self.plugins_summary_strip.grid(row=4, column=0, padx=14, pady=(0, 8), sticky="ew")
        for col in range(2):
            self.plugins_summary_strip.grid_columnconfigure(col, weight=1)

        self.plugins_enabled_summary = ctk.CTkLabel(
            self.plugins_summary_strip,
            text="Enabled: 0",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#22c55e",
            anchor="w",
        )
        self.plugins_enabled_summary.grid(row=0, column=0, padx=(0, 6), sticky="ew")

        self.plugins_review_summary = ctk.CTkLabel(
            self.plugins_summary_strip,
            text="Need review: 0",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#f59e0b",
            anchor="w",
        )
        self.plugins_review_summary.grid(row=0, column=1, padx=(6, 0), sticky="ew")

        ctk.CTkLabel(
            browser,
            text="Installed",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=MUTED_TEXT,
            anchor="w",
        ).grid(row=5, column=0, padx=16, pady=(0, 4), sticky="ew")

        self.plugins_list_frame = ctk.CTkScrollableFrame(browser, fg_color="transparent", border_width=0)
        self.plugins_list_frame.grid(row=6, column=0, padx=10, pady=(0, 10), sticky="nsew")
        self.plugins_list_frame.grid_columnconfigure(0, weight=1)

        install_panel = ctk.CTkFrame(browser, fg_color="transparent")
        install_panel.grid(row=7, column=0, padx=14, pady=(0, 14), sticky="ew")
        for col in range(2):
            install_panel.grid_columnconfigure(col, weight=1)

        soft_button(install_panel, "Install Zip", self.install_plugin_file_clicked, height=32).grid(row=0, column=0, padx=(0, 4), pady=(0, 6), sticky="ew")
        soft_button(install_panel, "Install Folder", self.install_plugin_folder_clicked, height=32).grid(row=0, column=1, padx=(4, 0), pady=(0, 6), sticky="ew")
        soft_button(install_panel, "Open Folder", self.open_plugins_folder_clicked, height=32).grid(row=1, column=0, padx=(0, 4), pady=0, sticky="ew")
        soft_button(install_panel, "Refresh", self.refresh_plugins_clicked, height=32).grid(row=1, column=1, padx=(4, 0), pady=0, sticky="ew")

        # Right: selected plugin workspace.
        work_area = ctk.CTkFrame(page, fg_color="transparent")
        work_area.grid(row=2, column=1, sticky="nsew")
        work_area.grid_columnconfigure(0, weight=1)
        work_area.grid_rowconfigure(2, weight=1)

        toolbar = ctk.CTkFrame(
            work_area,
            corner_radius=12,
            fg_color=TOOLBAR_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        for col in range(6):
            toolbar.grid_columnconfigure(col, weight=1)

        primary_button(toolbar, "Run All Enabled", self.run_plugins_clicked, height=34).grid(row=0, column=0, padx=(10, 5), pady=10, sticky="ew")
        primary_button(toolbar, "Run Selected", self.run_selected_plugin_clicked, height=34).grid(row=0, column=1, padx=5, pady=10, sticky="ew")
        soft_button(toolbar, "Security Scan", self.security_scan_selected_plugin_clicked, height=34).grid(row=0, column=2, padx=5, pady=10, sticky="ew")
        soft_button(toolbar, "Enable", self.enable_selected_plugin_clicked, height=34).grid(row=0, column=3, padx=5, pady=10, sticky="ew")
        soft_button(toolbar, "Disable", self.disable_selected_plugin_clicked, height=34).grid(row=0, column=4, padx=5, pady=10, sticky="ew")
        danger_button(toolbar, "Uninstall", self.uninstall_selected_plugin_clicked, height=34).grid(row=0, column=5, padx=(5, 10), pady=10, sticky="ew")

        header = ctk.CTkFrame(
            work_area,
            corner_radius=12,
            fg_color=CARD_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        header.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        header.grid_columnconfigure(0, weight=1)

        self.plugin_header_name = ctk.CTkLabel(
            header,
            text="Select a plugin",
            font=ctk.CTkFont(size=18, weight="bold"),
            anchor="w",
        )
        self.plugin_header_name.grid(row=0, column=0, padx=16, pady=(14, 2), sticky="ew")

        self.plugin_header_meta = ctk.CTkLabel(
            header,
            text="No plugin selected.",
            font=ctk.CTkFont(size=12),
            text_color=MUTED_TEXT,
            anchor="w",
            justify="left",
            wraplength=900,
        )
        self.plugin_header_meta.grid(row=1, column=0, padx=16, pady=(0, 12), sticky="ew")

        self.plugins_tabview = ctk.CTkTabview(
            work_area,
            corner_radius=12,
            fg_color=CARD_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        self.plugins_tabview.grid(row=2, column=0, sticky="nsew")
        self.plugins_tabview.add("Overview")
        self.plugins_tabview.add("Contract")
        self.plugins_tabview.add("Output / Security")

        for tab_name in ["Overview", "Contract", "Output / Security"]:
            tab = self.plugins_tabview.tab(tab_name)
            tab.grid_columnconfigure(0, weight=1)
            tab.grid_rowconfigure(0, weight=1)

        self.plugins_info_text = ctk.CTkTextbox(
            self.plugins_tabview.tab("Overview"),
            wrap="word",
            font=(OUTPUT_FONT_FAMILY, DEFAULT_OUTPUT_FONT_SIZE),
            fg_color="transparent",
            border_width=0,
        )
        self.plugins_info_text.grid(row=0, column=0, padx=12, pady=12, sticky="nsew")
        self.plugins_info_text.configure(state="disabled")

        self.plugins_contract_text = ctk.CTkTextbox(
            self.plugins_tabview.tab("Contract"),
            wrap="word",
            font=(OUTPUT_FONT_FAMILY, DEFAULT_OUTPUT_FONT_SIZE),
            fg_color="transparent",
            border_width=0,
        )
        self.plugins_contract_text.grid(row=0, column=0, padx=12, pady=12, sticky="nsew")
        self.plugins_contract_text.configure(state="disabled")

        output_tab = self.plugins_tabview.tab("Output / Security")
        output_tab.grid_rowconfigure(1, weight=1)

        output_bar = ctk.CTkFrame(output_tab, fg_color="transparent")
        output_bar.grid(row=0, column=0, sticky="ew", padx=12, pady=(12, 0))
        output_bar.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            output_bar,
            text="Plugin output, run results, and security scan reports appear here.",
            font=ctk.CTkFont(size=11),
            text_color=MUTED_TEXT,
            anchor="w",
        ).grid(row=0, column=0, sticky="ew")

        soft_button(output_bar, "Clear Output", lambda: set_textbox(self.plugins_result_text, ""), height=30, width=120).grid(row=0, column=1, padx=(8, 0))

        self.plugins_result_text = ctk.CTkTextbox(
            output_tab,
            wrap="word",
            font=(OUTPUT_FONT_FAMILY, DEFAULT_OUTPUT_FONT_SIZE),
            fg_color="transparent",
            border_width=0,
        )
        self.plugins_result_text.grid(row=1, column=0, padx=12, pady=12, sticky="nsew")
        self.plugins_result_text.configure(state="disabled")

        self.selected_plugin_id = ""
        self.plugin_list_buttons: Dict[str, Any] = {}
        self.installed_plugins_cache: List[Any] = []

    # ----- Reports -----

    def _build_reports_page(self) -> None:
        page = self._make_page("Reports")
        page.grid_columnconfigure(0, weight=0, minsize=330)
        page.grid_columnconfigure(1, weight=1)
        page.grid_rowconfigure(1, weight=1)

        banner = make_help_banner(
            page,
            "Build a readable report from the current ClearNet state. Choose the sections and format, preview the report, then save one format or all formats. Reports are generated locally.",
        )
        banner.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 12))

        # Left report builder panel. This keeps report actions readable and avoids
        # a crowded horizontal toolbar as the report feature grows.
        builder = ctk.CTkFrame(
            page,
            width=330,
            corner_radius=12,
            fg_color=CARD_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        builder.grid(row=1, column=0, sticky="nsew", padx=(0, 12))
        builder.grid_propagate(False)
        builder.grid_columnconfigure(0, weight=1)
        builder.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(
            builder,
            text="Report Builder",
            font=ctk.CTkFont(size=15, weight="bold"),
            anchor="w",
        ).grid(row=0, column=0, padx=16, pady=(16, 2), sticky="ew")

        ctk.CTkLabel(
            builder,
            text="Choose what to include, then preview or save.",
            font=ctk.CTkFont(size=11),
            text_color=MUTED_TEXT,
            anchor="w",
            justify="left",
            wraplength=280,
        ).grid(row=1, column=0, padx=16, pady=(0, 10), sticky="ew")

        controls = ctk.CTkScrollableFrame(builder, fg_color="transparent")
        controls.grid(row=2, column=0, padx=10, pady=(0, 10), sticky="nsew")
        controls.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            controls,
            text="Title",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=MUTED_TEXT,
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=6, pady=(0, 4))

        self.report_title_entry = ctk.CTkEntry(controls, height=32)
        self.report_title_entry.insert(0, "ClearNet Report")
        self.report_title_entry.grid(row=1, column=0, sticky="ew", padx=6, pady=(0, 10))

        ctk.CTkLabel(
            controls,
            text="Preview / save format",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=MUTED_TEXT,
            anchor="w",
        ).grid(row=2, column=0, sticky="ew", padx=6, pady=(0, 4))

        self.report_format_choice = ctk.CTkOptionMenu(
            controls,
            values=["Markdown", "Text", "JSON"],
            width=280,
        )
        self.report_format_choice.set({
            "markdown": "Markdown",
            "text": "Text",
            "json": "JSON",
        }.get(str(self.settings.get("default_report_format", "markdown")).lower(), "Markdown"))
        self.report_format_choice.grid(row=3, column=0, sticky="ew", padx=6, pady=(0, 12))

        ctk.CTkLabel(
            controls,
            text="Sections",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=MUTED_TEXT,
            anchor="w",
        ).grid(row=4, column=0, sticky="ew", padx=6, pady=(0, 4))

        self.report_include_current_snapshot_var = tk.BooleanVar(value=True)
        self.report_include_previous_snapshot_var = tk.BooleanVar(value=True)
        self.report_include_changes_var = tk.BooleanVar(value=True)
        self.report_include_exposure_var = tk.BooleanVar(value=True)
        self.report_include_diagnostics_var = tk.BooleanVar(value=True)
        self.report_include_system_var = tk.BooleanVar(value=True)
        self.report_include_plugins_var = tk.BooleanVar(value=True)
        self.report_include_notes_var = tk.BooleanVar(value=True)

        section_checks = [
            ("Current snapshot", self.report_include_current_snapshot_var),
            ("Previous snapshot", self.report_include_previous_snapshot_var),
            ("Network changes", self.report_include_changes_var),
            ("Exposure findings", self.report_include_exposure_var),
            ("Diagnostics", self.report_include_diagnostics_var),
            ("System status", self.report_include_system_var),
            ("Plugin results", self.report_include_plugins_var),
            ("Report notes", self.report_include_notes_var),
        ]

        for row_offset, (label, variable) in enumerate(section_checks, start=5):
            ctk.CTkCheckBox(
                controls,
                text=label,
                variable=variable,
                font=ctk.CTkFont(size=12),
                command=self.update_report_summary,
            ).grid(row=row_offset, column=0, sticky="w", padx=6, pady=3)

        actions = ctk.CTkFrame(builder, fg_color="transparent")
        actions.grid(row=3, column=0, padx=14, pady=(0, 14), sticky="ew")
        actions.grid_columnconfigure(0, weight=1)
        actions.grid_columnconfigure(1, weight=1)

        primary_button(actions, "Preview", self.preview_selected_report_clicked, height=32).grid(
            row=0, column=0, padx=(0, 4), pady=(0, 6), sticky="ew"
        )
        primary_button(actions, "Save", self.save_report_clicked, height=32).grid(
            row=0, column=1, padx=(4, 0), pady=(0, 6), sticky="ew"
        )
        soft_button(actions, "Save All", self.save_all_reports_clicked, height=32).grid(
            row=1, column=0, padx=(0, 4), pady=(0, 6), sticky="ew"
        )
        soft_button(actions, "Open Folder", self.open_reports_folder, height=32).grid(
            row=1, column=1, padx=(4, 0), pady=(0, 6), sticky="ew"
        )
        soft_button(actions, "Copy Preview", self.copy_report_preview_clicked, height=32).grid(
            row=2, column=0, padx=(0, 4), pady=0, sticky="ew"
        )
        soft_button(actions, "Clear", lambda: set_textbox(self.report_text, ""), height=32).grid(
            row=2, column=1, padx=(4, 0), pady=0, sticky="ew"
        )

        # Right report preview area.
        preview_area = ctk.CTkFrame(page, fg_color="transparent")
        preview_area.grid(row=1, column=1, sticky="nsew")
        preview_area.grid_columnconfigure(0, weight=1)
        preview_area.grid_rowconfigure(2, weight=1)

        summary_card = ctk.CTkFrame(
            preview_area,
            corner_radius=12,
            fg_color=CARD_BG,
            border_width=1,
            border_color=CARD_BORDER,
        )
        summary_card.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        summary_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            summary_card,
            text="Report Summary",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=MUTED_TEXT,
            anchor="w",
        ).grid(row=0, column=0, padx=16, pady=(12, 0), sticky="ew")

        self.report_summary_label = ctk.CTkLabel(
            summary_card,
            text="No report preview generated yet.",
            justify="left",
            anchor="w",
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=12),
            wraplength=900,
        )
        self.report_summary_label.grid(row=1, column=0, padx=16, pady=(4, 10), sticky="ew")

        self.report_status_label = ctk.CTkLabel(
            summary_card,
            text="Ready to build report.",
            anchor="w",
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=11),
        )
        self.report_status_label.grid(row=2, column=0, padx=16, pady=(0, 12), sticky="ew")

        ctk.CTkLabel(
            preview_area,
            text="Report Preview",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=MUTED_TEXT,
            anchor="w",
        ).grid(row=1, column=0, sticky="ew", padx=4, pady=(0, 6))

        frame, self.report_text = make_output_frame(preview_area)
        frame.grid(row=2, column=0, sticky="nsew")

        self.update_report_summary()

    # ----- Profiles -----

    def _build_profiles_page(self) -> None:
        page = self._make_page("Profiles")
        page.grid_rowconfigure(2, weight=1)

        toolbar = make_toolbar(page)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 12))

        primary_button(toolbar, "Evaluate Current Network", self.run_profiles_evaluation).grid(
            row=0, column=0, padx=(10, 6), pady=8
        )
        soft_button(toolbar, "Mark Trusted", lambda: self.mark_current_network(TRUST_TRUSTED)).grid(
            row=0, column=1, padx=6, pady=8
        )
        soft_button(toolbar, "Mark Known", lambda: self.mark_current_network(TRUST_KNOWN)).grid(
            row=0, column=2, padx=6, pady=8
        )
        soft_button(toolbar, "Mark Public", lambda: self.mark_current_network(TRUST_PUBLIC)).grid(
            row=0, column=3, padx=6, pady=8
        )
        danger_button(
            toolbar, "Mark Suspicious", lambda: self.mark_current_network(TRUST_SUSPICIOUS)
        ).grid(row=0, column=4, padx=6, pady=8)
        soft_button(toolbar, "Show Saved", self.show_saved_profiles).grid(
            row=0, column=5, padx=6, pady=8
        )

        self.profiles_status_label = ctk.CTkLabel(
            toolbar,
            text="Profiles not evaluated.",
            anchor="e",
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=12),
        )
        self.profiles_status_label.grid(row=0, column=20, padx=(8, 14), pady=8, sticky="e")

        banner = make_help_banner(
            page,
            "Profiles let ClearNet remember networks. A trusted home network, "
            "a known mobile hotspot, and an unknown public Wi-Fi network should "
            "not be treated the same way.",
        )
        banner.grid(row=1, column=0, sticky="ew", pady=(0, 12))

        frame, self.profiles_text = make_output_frame(page)
        frame.grid(row=2, column=0, sticky="nsew")

        set_colored_textbox(
            self.profiles_text,
            "Network Profiles\n"
            "============================================================\n"
            "No profile check has been run yet.\n\n"
            "Click 'Evaluate Current Network' to build or compare ClearNet's memory of this network.",
        )

    # ----- Neighborhood -----

    def _build_neighborhood_page(self) -> None:
        page = self._make_page("Neighborhood")
        page.grid_rowconfigure(2, weight=1)

        toolbar = make_toolbar(page)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 12))

        primary_button(toolbar, "Check Neighborhood", self.run_neighborhood_check).grid(
            row=0, column=0, padx=(10, 6), pady=8
        )
        soft_button(toolbar, "Fresh Snapshot + Check", self.run_fresh_neighborhood_check).grid(
            row=0, column=1, padx=6, pady=8
        )
        soft_button(toolbar, "Show Known Devices", self.show_known_neighborhood_devices).grid(
            row=0, column=2, padx=6, pady=8
        )

        self.neighborhood_status_label = ctk.CTkLabel(
            toolbar,
            text="Neighborhood not checked.",
            anchor="e",
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=12),
        )
        self.neighborhood_status_label.grid(row=0, column=20, padx=(8, 14), pady=8, sticky="e")

        banner = make_help_banner(
            page,
            "Neighborhood reads the local ARP cache to see nearby devices your "
            "machine has learned about. It is passive by default, so it may not "
            "see every device on a quiet network.",
        )
        banner.grid(row=1, column=0, sticky="ew", pady=(0, 12))

        frame, self.neighborhood_text = make_output_frame(page)
        frame.grid(row=2, column=0, sticky="nsew")

        set_colored_textbox(
            self.neighborhood_text,
            "Network Neighborhood\n"
            "============================================================\n"
            "No neighborhood check has been run yet.\n\n"
            "Click 'Check Neighborhood' to read nearby devices from the local ARP cache.",
        )

    # ----- Timeline -----

    def _build_timeline_page(self) -> None:
        page = self._make_page("Timeline")
        page.grid_rowconfigure(2, weight=1)

        toolbar = make_toolbar(page)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 12))

        primary_button(toolbar, "Build Timeline", self.run_timeline_build).grid(
            row=0, column=0, padx=(10, 6), pady=8
        )

        ctk.CTkLabel(toolbar, text="Snapshots:", font=ctk.CTkFont(size=12)).grid(
            row=0, column=1, padx=(14, 4), pady=8
        )
        self.timeline_limit_entry = ctk.CTkEntry(toolbar, width=70, height=30)
        self.timeline_limit_entry.insert(0, "50")
        self.timeline_limit_entry.grid(row=0, column=2, padx=4, pady=8)

        ctk.CTkLabel(toolbar, text="Port:", font=ctk.CTkFont(size=12)).grid(
            row=0, column=3, padx=(14, 4), pady=8
        )
        self.timeline_port_entry = ctk.CTkEntry(toolbar, width=80, height=30)
        self.timeline_port_entry.grid(row=0, column=4, padx=4, pady=8)

        soft_button(toolbar, "Port History", self.run_port_history).grid(
            row=0, column=5, padx=(8, 6), pady=8
        )

        self.timeline_status_label = ctk.CTkLabel(
            toolbar,
            text="Timeline not built.",
            anchor="e",
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=12),
        )
        self.timeline_status_label.grid(row=0, column=20, padx=(8, 14), pady=8, sticky="e")

        banner = make_help_banner(
            page,
            "Timeline reads saved snapshots and turns them into events. It helps "
            "answer when ports opened, when DNS changed, and how the machine's "
            "network story evolved.",
        )
        banner.grid(row=1, column=0, sticky="ew", pady=(0, 12))

        frame, self.timeline_text = make_output_frame(page)
        frame.grid(row=2, column=0, sticky="nsew")

        set_colored_textbox(
            self.timeline_text,
            "Timeline\n"
            "============================================================\n"
            "No timeline has been built yet.\n\n"
            "Click 'Build Timeline' after you have saved a few snapshots.",
        )

    # ----- Pulse -----

    def _build_pulse_page(self) -> None:
        page = self._make_page("Pulse")
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(3, weight=1)

        # Help / description banner first, so it appears at the top of the page
        # under the main header, instead of between the controls and summary cards.
        banner = make_help_banner(
            page,
            "Pulse measures upload and download rhythm and can optionally add outbound "
            "connection awareness. Set the sample duration beside Run Sample, then "
            "choose how much connection evidence to show with the Connection review view. "
            "Smart list keeps hashes once in Process Identity Summary, while Full list "
            "includes executable hashes under each connection. Packet contents are not "
            "inspected, and Robtex/VirusTotal URLs are generated locally and copied only "
            "when clicked.",
        )
        banner.grid(row=0, column=0, sticky="ew", pady=(0, 12))

        toolbar = make_toolbar(page)
        toolbar.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        toolbar.grid_columnconfigure(9, weight=1)
        toolbar.grid_columnconfigure(20, weight=1)

        # Sample controls: keep duration directly beside Run Sample so it is
        # visually obvious what the number applies to.
        ctk.CTkLabel(
            toolbar,
            text="SAMPLE",
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color=MUTED_TEXT,
        ).grid(row=0, column=0, columnspan=5, padx=(12, 4), pady=(8, 2), sticky="w")

        primary_button(toolbar, "Run Sample", self.run_pulse_gui_check).grid(
            row=1, column=0, padx=(10, 6), pady=(0, 8), sticky="ew"
        )
        ctk.CTkLabel(toolbar, text="Duration:", font=ctk.CTkFont(size=12)).grid(
            row=1, column=1, padx=(4, 4), pady=(0, 8), sticky="e"
        )
        self.pulse_seconds_entry = ctk.CTkEntry(toolbar, width=66, height=30)
        self.pulse_seconds_entry.insert(0, str(self.settings.get("pulse_default_sample_seconds", DEFAULT_SAMPLE_SECONDS)))
        self.pulse_seconds_entry.grid(row=1, column=2, padx=(0, 4), pady=(0, 8))
        ctk.CTkLabel(
            toolbar,
            text="sec",
            font=ctk.CTkFont(size=12),
            text_color=MUTED_TEXT,
        ).grid(row=1, column=3, padx=(0, 12), pady=(0, 8), sticky="w")
        primary_button(toolbar, "Run Idle Check", self.run_pulse_idle_check).grid(
            row=1, column=4, padx=(0, 10), pady=(0, 8), sticky="ew"
        )

        # Outbound/detail controls.
        ctk.CTkLabel(
            toolbar,
            text="CONNECTION REVIEW",
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color=MUTED_TEXT,
        ).grid(row=0, column=5, columnspan=3, padx=(18, 4), pady=(8, 2), sticky="w")

        self.pulse_outbound_var = tk.BooleanVar(value=bool(self.settings.get("pulse_include_outbound", True)))
        ctk.CTkCheckBox(
            toolbar,
            text="Include outbound",
            variable=self.pulse_outbound_var,
            font=ctk.CTkFont(size=12),
        ).grid(row=1, column=5, padx=(18, 8), pady=(0, 8))

        ctk.CTkLabel(toolbar, text="View:", font=ctk.CTkFont(size=12)).grid(
            row=1, column=6, padx=(8, 4), pady=(0, 8), sticky="e"
        )
        self.pulse_connection_detail_choice = ctk.CTkOptionMenu(
            toolbar,
            values=["Smart list", "Full list", "Summary only"],
            width=150,
        )
        self.pulse_connection_detail_choice.set("Smart list")
        self.pulse_connection_detail_choice.grid(row=1, column=7, padx=4, pady=(0, 8))

        # History controls.
        ctk.CTkLabel(
            toolbar,
            text="HISTORY",
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color=MUTED_TEXT,
        ).grid(row=0, column=8, columnspan=2, padx=(18, 4), pady=(8, 2), sticky="w")

        soft_button(toolbar, "Show History", self.show_pulse_history).grid(
            row=1, column=8, padx=(18, 6), pady=(0, 8), sticky="ew"
        )
        danger_button(toolbar, "Clear History", self.clear_pulse_history_clicked).grid(
            row=1, column=9, padx=6, pady=(0, 8), sticky="ew"
        )

        self.pulse_status_label = ctk.CTkLabel(
            toolbar,
            text="Pulse not checked.",
            anchor="e",
            text_color=MUTED_TEXT,
            font=ctk.CTkFont(size=12),
        )
        self.pulse_status_label.grid(row=1, column=20, padx=(8, 14), pady=(0, 8), sticky="e")

        summary_row = ctk.CTkFrame(page, fg_color="transparent")
        summary_row.grid(row=2, column=0, sticky="ew", pady=(0, 12))
        summary_row.grid_columnconfigure(0, weight=1)
        summary_row.grid_columnconfigure(1, weight=1)
        summary_row.grid_columnconfigure(2, weight=1)

        status_card = make_card(summary_row, title="PULSE STATUS")
        status_card.grid(row=0, column=0, padx=(0, 8), sticky="nsew")
        rate_card = make_card(summary_row, title="CURRENT RATE")
        rate_card.grid(row=0, column=1, padx=8, sticky="nsew")
        outbound_card = make_card(summary_row, title="OUTBOUND AWARENESS")
        outbound_card.grid(row=0, column=2, padx=(8, 0), sticky="nsew")

        self.pulse_summary_status_label = ctk.CTkLabel(
            status_card.body,
            text="Not sampled yet.",
            justify="left",
            anchor="w",
            wraplength=330,
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=MUTED_TEXT,
        )
        self.pulse_summary_status_label.grid(row=0, column=0, sticky="ew")

        self.pulse_summary_rate_label = ctk.CTkLabel(
            rate_card.body,
            text="Upload: —\nDownload: —",
            justify="left",
            anchor="w",
            wraplength=330,
            font=ctk.CTkFont(size=13),
        )
        self.pulse_summary_rate_label.grid(row=0, column=0, sticky="ew")

        self.pulse_summary_outbound_label = ctk.CTkLabel(
            outbound_card.body,
            text="Not checked yet.",
            justify="left",
            anchor="w",
            wraplength=330,
            font=ctk.CTkFont(size=13),
        )
        self.pulse_summary_outbound_label.grid(row=0, column=0, sticky="ew")

        frame, self.pulse_text = make_output_frame(page)
        frame.grid(row=3, column=0, sticky="nsew")

        set_colored_textbox(
            self.pulse_text,
            "Network Pulse\n"
            "============================================================\n"
            "No pulse check has been run yet.\n\n"
            "Click 'Run Sample' to sample traffic volume. Use 'Run Idle Check' "
            "when you want to look for unexpected background traffic.",
        )

    # ----- Settings -----


    # ----- Settings helpers -----

    def _settings_bool(self, key: str, default: bool = False) -> bool:
        return bool((self.settings or {}).get(key, default))

    def _settings_text(self, key: str, default: str = "") -> str:
        return str((self.settings or {}).get(key, default))

    def _settings_card(self, parent: Any, title: str, row: int) -> Any:
        card = make_card(parent, title=title)
        card.grid(row=row, column=0, sticky="ew", pady=(0, 12))
        card.body.grid_columnconfigure(0, weight=1)
        card.body.grid_columnconfigure(1, weight=1)
        return card

    def _add_settings_note(self, parent: Any, text: str, row: int, columnspan: int = 2) -> None:
        ctk.CTkLabel(
            parent,
            text=text,
            text_color=MUTED_TEXT,
            anchor="w",
            justify="left",
            wraplength=900,
            font=ctk.CTkFont(size=11),
        ).grid(row=row, column=0, columnspan=columnspan, sticky="ew", pady=(2, 8))

    def _apply_mode_preset(self, mode: str) -> None:
        mode = str(mode or "Custom")

        if mode == "Local Only":
            self.public_ip_var.set(False)
            self.system_speed_test_var.set(False)
            self.full_check_speed_test_var.set(False)

        elif mode == "Balanced":
            self.public_ip_var.set(True)
            self.system_speed_test_var.set(False)
            self.full_check_speed_test_var.set(False)

        elif mode == "Full Context":
            self.public_ip_var.set(True)
            self.system_speed_test_var.set(True)
            self.full_check_speed_test_var.set(True)

    def _settings_entry_int(self, entry: Any, default: int, minimum: int, maximum: int) -> int:
        try:
            value = int(str(entry.get()).strip())
        except Exception:
            value = default
        return max(minimum, min(maximum, value))

    def _build_settings_page(self) -> None:
        page = self._make_page("Settings")
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(0, weight=1)

        scroll = ctk.CTkScrollableFrame(page, fg_color="transparent")
        scroll.grid(row=0, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)

        mode = self._settings_card(scroll, "MODE & PRIVACY", 0)
        mode.body.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(mode.body, text="ClearNet mode", anchor="w", font=ctk.CTkFont(size=12)).grid(row=0, column=0, sticky="w", pady=6)
        self.clearnet_mode_choice = ctk.CTkOptionMenu(
            mode.body,
            values=["Local Only", "Balanced", "Full Context", "Custom"],
            width=180,
            command=self._apply_mode_preset,
        )
        self.clearnet_mode_choice.set(self._settings_text("clearnet_mode", "Balanced"))
        self.clearnet_mode_choice.grid(row=0, column=1, sticky="w", padx=(12, 0), pady=6)

        self.public_ip_var = tk.BooleanVar(value=self._settings_bool("check_public_ip", False))
        ctk.CTkCheckBox(mode.body, text="Allow public IP / ISP / approximate location lookup", variable=self.public_ip_var, font=ctk.CTkFont(size=12)).grid(row=1, column=0, columnspan=2, sticky="w", pady=4)

        self.system_speed_test_var = tk.BooleanVar(value=self._settings_bool("enable_system_speed_test", False))
        ctk.CTkCheckBox(mode.body, text="Enable System internet speed test feature", variable=self.system_speed_test_var, font=ctk.CTkFont(size=12)).grid(row=2, column=0, columnspan=2, sticky="w", pady=4)

        self.full_check_speed_test_var = tk.BooleanVar(value=self._settings_bool("include_speed_test_in_full_check", False))
        ctk.CTkCheckBox(mode.body, text="Run speed test during Full Check", variable=self.full_check_speed_test_var, font=ctk.CTkFont(size=12)).grid(row=3, column=0, columnspan=2, sticky="w", pady=4)

        self._add_settings_note(mode.body, "Local Only disables external lookups. Speed tests contact external servers and can use significant bandwidth.", 4)

        appearance = self._settings_card(scroll, "APPEARANCE & READABILITY", 1)
        appearance.body.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(appearance.body, text="Theme", anchor="w", font=ctk.CTkFont(size=12)).grid(row=0, column=0, pady=6, sticky="w")
        self.theme_choice = ctk.CTkOptionMenu(appearance.body, values=["dark", "light", "system"], width=160)
        self.theme_choice.set(str(self.settings.get("theme", "dark")))
        self.theme_choice.grid(row=0, column=1, padx=(12, 0), pady=6, sticky="w")

        ctk.CTkLabel(appearance.body, text="Output text size", anchor="w", font=ctk.CTkFont(size=12)).grid(row=1, column=0, pady=6, sticky="w")
        size_row = ctk.CTkFrame(appearance.body, fg_color="transparent")
        size_row.grid(row=1, column=1, padx=(12, 0), pady=6, sticky="w")

        self.output_font_choice = ctk.CTkOptionMenu(
            size_row,
            values=[str(size) for size in range(MIN_OUTPUT_FONT_SIZE, MAX_OUTPUT_FONT_SIZE + 1)],
            width=72,
            command=lambda value: self.set_output_font_size(value, save=False),
        )
        self.output_font_choice.set(str(self.output_font_size))
        self.output_font_choice.grid(row=0, column=0, padx=(0, 6), pady=0)
        soft_button(size_row, "−", lambda: self.adjust_output_font_size(-1), width=36).grid(row=0, column=1, padx=2)
        soft_button(size_row, "+", lambda: self.adjust_output_font_size(1), width=36).grid(row=0, column=2, padx=2)
        soft_button(size_row, "Reset", lambda: self.set_output_font_size(DEFAULT_OUTPUT_FONT_SIZE, save=False), width=64).grid(row=0, column=3, padx=(6, 0))

        self.settings_preview_text = ctk.CTkTextbox(
            appearance.body,
            wrap="none",
            height=44,
            font=output_font(),
            fg_color=PAGE_BG,
            border_width=1,
            border_color=CARD_BORDER,
            corner_radius=6,
        )
        self.settings_preview_text.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        set_colored_textbox(self.settings_preview_text, "[INFO] Preview: this is how ClearNet output text will look.")

        self.output_font_status_label = ctk.CTkLabel(appearance.body, text=f"Current output size: {self.output_font_size}", text_color=MUTED_TEXT, anchor="w", font=ctk.CTkFont(size=11))
        self.output_font_status_label.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(4, 0))

        snapshot = self._settings_card(scroll, "SNAPSHOT & DATA COLLECTION", 2)
        self.include_ports_var = tk.BooleanVar(value=self._settings_bool("include_listening_ports_in_snapshot", True))
        ctk.CTkCheckBox(snapshot.body, text="Include listening ports in snapshots", variable=self.include_ports_var, font=ctk.CTkFont(size=12)).grid(row=0, column=0, columnspan=2, sticky="w", pady=4)

        self.auto_snapshot_var = tk.BooleanVar(value=self._settings_bool("auto_snapshot_on_start", True))
        ctk.CTkCheckBox(snapshot.body, text="Auto snapshot on start", variable=self.auto_snapshot_var, font=ctk.CTkFont(size=12)).grid(row=1, column=0, columnspan=2, sticky="w", pady=4)

        self.save_snapshot_exit_var = tk.BooleanVar(value=self._settings_bool("save_snapshot_on_exit", False))
        ctk.CTkCheckBox(snapshot.body, text="Save snapshot on exit", variable=self.save_snapshot_exit_var, font=ctk.CTkFont(size=12)).grid(row=2, column=0, columnspan=2, sticky="w", pady=4)

        ctk.CTkLabel(snapshot.body, text="Max snapshots to keep", anchor="w", font=ctk.CTkFont(size=12)).grid(row=3, column=0, pady=6, sticky="w")
        self.max_snapshots_entry = ctk.CTkEntry(snapshot.body, height=32, width=120)
        self.max_snapshots_entry.insert(0, str(self.settings.get("max_snapshots_to_keep", 100)))
        self.max_snapshots_entry.grid(row=3, column=1, padx=(12, 0), pady=6, sticky="w")

        diag = self._settings_card(scroll, "DIAGNOSTICS & PERFORMANCE", 3)
        diag.body.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(diag.body, text="Default ping target", anchor="w", font=ctk.CTkFont(size=12)).grid(row=0, column=0, pady=6, sticky="w")
        self.external_ip_entry = ctk.CTkEntry(diag.body, height=32)
        ping_default = self.settings.get("default_ping_target") or self.settings.get("default_external_test_ip") or "google.com"
        self.external_ip_entry.insert(0, str(ping_default))
        self.external_ip_entry.grid(row=0, column=1, padx=(12, 0), pady=6, sticky="ew")

        ctk.CTkLabel(diag.body, text="Default DNS test domain", anchor="w", font=ctk.CTkFont(size=12)).grid(row=1, column=0, pady=6, sticky="w")
        self.dns_domain_entry = ctk.CTkEntry(diag.body, height=32)
        self.dns_domain_entry.insert(0, str(self.settings.get("default_dns_test_domain", "example.com")))
        self.dns_domain_entry.grid(row=1, column=1, padx=(12, 0), pady=6, sticky="ew")

        ctk.CTkLabel(diag.body, text="Ping count", anchor="w", font=ctk.CTkFont(size=12)).grid(row=2, column=0, pady=6, sticky="w")
        self.ping_count_entry = ctk.CTkEntry(diag.body, height=32, width=120)
        self.ping_count_entry.insert(0, str(self.settings.get("default_ping_count", 4)))
        self.ping_count_entry.grid(row=2, column=1, padx=(12, 0), pady=6, sticky="w")

        ctk.CTkLabel(diag.body, text="Ping timeout seconds", anchor="w", font=ctk.CTkFont(size=12)).grid(row=3, column=0, pady=6, sticky="w")
        self.ping_timeout_entry = ctk.CTkEntry(diag.body, height=32, width=120)
        self.ping_timeout_entry.insert(0, str(self.settings.get("default_ping_timeout_seconds", 3)))
        self.ping_timeout_entry.grid(row=3, column=1, padx=(12, 0), pady=6, sticky="w")

        self.include_traceroute_var = tk.BooleanVar(value=self._settings_bool("include_traceroute_in_full_check", True))
        ctk.CTkCheckBox(diag.body, text="Include traceroute during Full Check", variable=self.include_traceroute_var, font=ctk.CTkFont(size=12)).grid(row=4, column=0, columnspan=2, sticky="w", pady=4)

        full_check = self._settings_card(scroll, "FULL CHECK MODULES", 4)
        self.full_check_profiles_var = tk.BooleanVar(value=self._settings_bool("run_profiles_in_full_check", True))
        self.full_check_neighborhood_var = tk.BooleanVar(value=self._settings_bool("run_neighborhood_in_full_check", True))
        self.full_check_pulse_var = tk.BooleanVar(value=self._settings_bool("run_pulse_in_full_check", True))
        self.full_check_plugins_var = tk.BooleanVar(value=self._settings_bool("run_plugins_in_full_check", True))

        for row, (label, variable) in enumerate([
            ("Evaluate Profiles during Full Check", self.full_check_profiles_var),
            ("Check Neighborhood during Full Check", self.full_check_neighborhood_var),
            ("Run Pulse sample during Full Check", self.full_check_pulse_var),
            ("Run enabled plugins during Full Check", self.full_check_plugins_var),
        ]):
            ctk.CTkCheckBox(full_check.body, text=label, variable=variable, font=ctk.CTkFont(size=12)).grid(row=row, column=0, columnspan=2, sticky="w", pady=4)

        pulse = self._settings_card(scroll, "PULSE DEFAULTS", 5)
        pulse.body.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(pulse.body, text="Default sample seconds", anchor="w", font=ctk.CTkFont(size=12)).grid(row=0, column=0, pady=6, sticky="w")
        self.pulse_default_seconds_entry = ctk.CTkEntry(pulse.body, height=32, width=120)
        self.pulse_default_seconds_entry.insert(0, str(self.settings.get("pulse_default_sample_seconds", DEFAULT_SAMPLE_SECONDS)))
        self.pulse_default_seconds_entry.grid(row=0, column=1, padx=(12, 0), pady=6, sticky="w")

        self.pulse_include_outbound_default_var = tk.BooleanVar(value=self._settings_bool("pulse_include_outbound", True))
        ctk.CTkCheckBox(pulse.body, text="Include outbound connection review by default", variable=self.pulse_include_outbound_default_var, font=ctk.CTkFont(size=12)).grid(row=1, column=0, columnspan=2, sticky="w", pady=4)

        self.pulse_save_history_var = tk.BooleanVar(value=self._settings_bool("pulse_save_history", True))
        ctk.CTkCheckBox(pulse.body, text="Save Pulse history", variable=self.pulse_save_history_var, font=ctk.CTkFont(size=12)).grid(row=2, column=0, columnspan=2, sticky="w", pady=4)

        reports = self._settings_card(scroll, "REPORTS", 6)
        reports.body.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(reports.body, text="Default report format", anchor="w", font=ctk.CTkFont(size=12)).grid(row=0, column=0, pady=6, sticky="w")
        self.default_report_format_choice = ctk.CTkOptionMenu(reports.body, values=["Markdown", "Text", "JSON"], width=160)
        default_format = str(self.settings.get("default_report_format", "markdown")).strip().lower()
        self.default_report_format_choice.set({"markdown": "Markdown", "text": "Text", "json": "JSON"}.get(default_format, "Markdown"))
        self.default_report_format_choice.grid(row=0, column=1, padx=(12, 0), pady=6, sticky="w")

        self.open_reports_after_save_var = tk.BooleanVar(value=self._settings_bool("open_reports_folder_after_save", False))
        ctk.CTkCheckBox(reports.body, text="Open reports folder after saving", variable=self.open_reports_after_save_var, font=ctk.CTkFont(size=12)).grid(row=1, column=0, columnspan=2, sticky="w", pady=4)

        plugins = self._settings_card(scroll, "PLUGINS & SAFETY", 7)
        plugins.body.grid_columnconfigure(1, weight=1)

        self.enable_plugins_var = tk.BooleanVar(value=self._settings_bool("enable_plugins", True))
        ctk.CTkCheckBox(plugins.body, text="Enable plugin system", variable=self.enable_plugins_var, font=ctk.CTkFont(size=12)).grid(row=0, column=0, columnspan=2, sticky="w", pady=4)

        ctk.CTkLabel(plugins.body, text="Plugin timeout seconds", anchor="w", font=ctk.CTkFont(size=12)).grid(row=1, column=0, pady=6, sticky="w")
        self.plugin_timeout_entry = ctk.CTkEntry(plugins.body, height=32, width=120)
        self.plugin_timeout_entry.insert(0, str(self.settings.get("plugin_timeout_seconds", 30)))
        self.plugin_timeout_entry.grid(row=1, column=1, padx=(12, 0), pady=6, sticky="w")

        self._add_settings_note(plugins.body, "Only install plugins you trust. Plugins are code and may access local data depending on what they are written to do.", 2)

        maintenance = self._settings_card(scroll, "MAINTENANCE", 8)
        maintenance.body.grid_columnconfigure(0, weight=1)
        maintenance.body.grid_columnconfigure(1, weight=1)
        maintenance.body.grid_columnconfigure(2, weight=1)

        soft_button(maintenance.body, "Open Data Folder", lambda: self.open_folder_safe(DATA_DIR), height=32).grid(row=0, column=0, padx=(0, 6), pady=4, sticky="ew")
        soft_button(maintenance.body, "Open Reports Folder", self.open_reports_folder, height=32).grid(row=0, column=1, padx=6, pady=4, sticky="ew")
        soft_button(maintenance.body, "Open Plugins Folder", self.open_plugins_folder_clicked, height=32).grid(row=0, column=2, padx=(6, 0), pady=4, sticky="ew")
        soft_button(maintenance.body, "Clear Pulse History", self.clear_pulse_history_clicked, height=32).grid(row=1, column=0, padx=(0, 6), pady=4, sticky="ew")
        soft_button(maintenance.body, "Clear Reports", lambda: self.clear_folder_clicked(REPORT_DIR, "reports"), height=32).grid(row=1, column=1, padx=6, pady=4, sticky="ew")
        soft_button(maintenance.body, "Clear Logs", lambda: self.clear_folder_clicked(LOG_DIR, "logs"), height=32).grid(row=1, column=2, padx=(6, 0), pady=4, sticky="ew")

        button_row = ctk.CTkFrame(scroll, fg_color="transparent")
        button_row.grid(row=9, column=0, sticky="ew", pady=(0, 16))
        button_row.grid_columnconfigure(2, weight=1)

        primary_button(button_row, "Save Settings", self.save_settings_clicked).grid(row=0, column=0, padx=(0, 6))
        soft_button(button_row, "Reload Settings", self.reload_settings_clicked).grid(row=0, column=1, padx=6)

        ctk.CTkLabel(
            button_row,
            text="Display changes apply immediately. Saved settings persist next launch.",
            text_color=MUTED_TEXT,
            anchor="w",
            font=ctk.CTkFont(size=11),
            wraplength=420,
            justify="left",
        ).grid(row=0, column=2, padx=(12, 0), sticky="w")

    # ========================================================
    # Navigation
    # ========================================================

    def show_section(self, name: str) -> None:
        """
        Show the named page and update sidebar selection.
        """

        if name not in self.pages:
            self.show_error("Navigation Error", f"Unknown section: {name}")
            return

        for section_name, page in self.pages.items():
            if section_name == name:
                page.grid()
            else:
                page.grid_remove()

        self.current_section = name
        self._update_nav_selection(name)
        self._update_header_for_section(name)

    def _update_nav_selection(self, active_name: str) -> None:
        """
        Mark the active sidebar button.
        """

        for name, button in self.nav_buttons.items():
            if name == active_name:
                button.configure(
                    fg_color=ACCENT,
                    hover_color=ACCENT_HOVER,
                    text_color="#ffffff",
                )
            else:
                button.configure(
                    fg_color="transparent",
                    hover_color=SOFT_BUTTON_FG,
                    text_color=("gray15", "gray85"),
                )

    SECTION_SUBTITLES: Dict[str, str] = {
        "Dashboard": "An overview of network health, snapshots, and recommendations.",
        "System": "Full system networking status, identity, wireless, performance, and security context.",
        "Changes": "What is different from the last saved snapshot.",
        "Diagnostics": "Connectivity, DNS, and reachability tests.",
        "Exposure": "Services listening on this machine and their context.",
        "Plugins": "Run optional ClearNet plugins against the current snapshot.",
        "Reports": "Build and export reports of the current findings.",
        "Profiles": "Remember and trust networks ClearNet has seen before.",
        "Neighborhood": "Devices ClearNet has noticed nearby through the ARP cache.",
        "Timeline": "Network events reconstructed from saved snapshots.",
        "Pulse": "Sample upload and download volume to spot unusual spikes.",
        "Settings": "Configure ClearNet appearance, readability, and defaults.",
    }

    def _update_header_for_section(self, name: str) -> None:
        """
        Update the header title/subtitle for the current section.
        """

        self.header_title.configure(text=name)

        # On Dashboard the subtitle reflects snapshot state when available.
        if name == "Dashboard" and self.current_snapshot:
            self.header_subtitle.configure(
                text=f"Snapshot time: {self.current_snapshot.timestamp}"
            )
            return

        subtitle = self.SECTION_SUBTITLES.get(name, "")
        self.header_subtitle.configure(text=subtitle)

    # ========================================================
    # Output Font Helpers
    # ========================================================

    def _walk_widgets(self, widget: Any) -> List[Any]:
        widgets = [widget]
        try:
            children = widget.winfo_children()
        except Exception:
            children = []
        for child in children:
            widgets.extend(self._walk_widgets(child))
        return widgets

    def _refresh_output_textboxes(self) -> None:
        """
        Apply the current output font to every CTkTextbox in the app.
        """

        self.output_textboxes = []

        for widget in self._walk_widgets(self):
            try:
                is_textbox = isinstance(widget, ctk.CTkTextbox)
            except Exception:
                is_textbox = False

            if is_textbox:
                self.output_textboxes.append(widget)
                self._apply_output_font(widget)

    def _apply_output_font(self, textbox: Any) -> None:
        try:
            textbox._clearnet_output_font_size = self.output_font_size
            textbox.configure(font=output_font(textbox))
        except Exception:
            pass

    def adjust_output_font_size(self, delta: int) -> None:
        self.set_output_font_size(self.output_font_size + int(delta), save=True)

    def set_output_font_size(self, size: Any, save: bool = False) -> None:
        self.output_font_size = clamp_output_font_size(size)

        global OUTPUT_FONT_SIZE
        OUTPUT_FONT_SIZE = self.output_font_size

        if hasattr(self, "output_font_choice"):
            try:
                self.output_font_choice.set(str(self.output_font_size))
            except Exception:
                pass

        if hasattr(self, "output_font_status_label"):
            try:
                self.output_font_status_label.configure(
                    text=f"Current output size: {self.output_font_size}"
                )
            except Exception:
                pass

        self._refresh_output_textboxes()

        if hasattr(self, "system_details_label"):
            try:
                self.system_details_label.configure(
                    font=ctk.CTkFont(family=OUTPUT_FONT_FAMILY, size=self.output_font_size)
                )
            except Exception:
                pass

        for textbox in self.output_textboxes:
            try:
                textbox.configure(state="normal")
                content = textbox.get("1.0", "end-1c")
                textbox.configure(state="disabled")

                if content:
                    set_colored_textbox(textbox, content)
            except Exception:
                pass

        if save:
            self.settings["output_font_size"] = self.output_font_size
            save_settings(self.settings)
            self.set_status(f"Output text size set to {self.output_font_size}.")

    # ========================================================
    # Initial Load
    # ========================================================

    def _initial_load(self) -> None:
        self.refresh_plugins_clicked(show_status=False)

        latest = get_latest_snapshot()

        if latest:
            self.current_snapshot = latest
            self.update_dashboard()

            self.dashboard_activity_label.configure(
                text="Loaded latest snapshot from disk."
            )

            self.set_status("Loaded latest snapshot.")

        else:
            self.update_dashboard()
            self.dashboard_activity_label.configure(
                text="No previous snapshot found. Use Run Full Check in the sidebar to begin."
            )
            self.set_status("Ready. No snapshot loaded.")

    # ========================================================
    # State Helpers
    # ========================================================

    def set_busy(self, busy: bool, message: str = "") -> None:
        """
        Set busy state and disable the primary action while work is running.

        The bottom status bar has been removed, so this method must not depend
        on busy_label or status_label existing. The sidebar status card is the
        single visible status display.
        """

        self.is_busy = busy
        state = "disabled" if busy else "normal"

        try:
            self.btn_full.configure(state=state)
        except Exception:
            pass

        try:
            if getattr(self, "busy_label", None) is not None:
                self.busy_label.configure(text="● Working…" if busy else "")
        except Exception:
            pass

        if message:
            self.set_status(message)

    def set_status(self, message: str) -> None:
        """
        Update the single visible status display in the sidebar.

        If an older build still has a bottom status_label, update it too, but
        never let a missing bottom status bar stop the app from working.
        """

        try:
            self.side_status_label.configure(text=message)
        except Exception:
            pass

        try:
            if getattr(self, "status_label", None) is not None:
                self.status_label.configure(text=message)
        except Exception:
            pass

        try:
            self.update_idletasks()
        except Exception:
            pass

    def run_threaded(self, target: Any, busy_message: str) -> None:
        if self.is_busy:
            return

        self.set_busy(True, busy_message)

        def worker() -> None:
            try:
                target()
            except Exception as exc:
                def fail() -> None:
                    self._hide_full_check_overlay()
                    self.show_error("Error", str(exc))
                self.after(0, fail)
            finally:
                self.after(0, lambda: self.set_busy(False, "Ready"))

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()

    def ensure_snapshot(self) -> NetworkSnapshot:
        """
        Ensure a current snapshot exists. Used by extra modules.
        """

        if self.current_snapshot is None:
            self.current_snapshot = create_snapshot()
            save_snapshot(self.current_snapshot)

        return self.current_snapshot

    def calculate_current_health(self) -> None:
        has_any_results = bool(
            self.changes
            or self.exposures
            or self.diagnostics
            or self.plugin_results
        )

        if not has_any_results:
            self.health_result = None
            return

        self.health_result = calculate_health(
            changes=self.changes,
            exposures=self.exposures,
            diagnostics=self.diagnostics,
            plugin_results=self.plugin_results,
        )

    def update_dashboard(self) -> None:
        self.calculate_current_health()

        def severity_counts(items: Any) -> Dict[str, int]:
            counts = {"high": 0, "warning": 0, "info": 0}
            for item in items or []:
                severity = str(getattr(item, "severity", "info") or "info").lower()
                if severity in ("critical", "high"):
                    counts["high"] += 1
                elif severity in ("warn", "warning", "medium"):
                    counts["warning"] += 1
                else:
                    counts["info"] += 1
            return counts

        def metric_colour(counts: Dict[str, int], total: int) -> str:
            if counts.get("high", 0) > 0:
                return "#ef4444"
            if counts.get("warning", 0) > 0:
                return "#f59e0b"
            if total > 0:
                return ACCENT
            return "#9ca3af"

        # ----- Identity hero (chips) + Network Surface stats -------------

        if self.current_snapshot:
            snap = self.current_snapshot

            self.dashboard_identity_subtitle.configure(
                text=f"Snapshot {snap.timestamp}",
            )

            self._render_identity_chips(
                host=snap.hostname or "Unknown",
                platform_name=snap.platform or "Unknown",
                public_ip=snap.public_ip or "Unknown",
                local_ips=self._dashboard_local_ips(list(snap.local_ips or [])),
                gateways=list(snap.default_gateways or []),
                dns_servers=self._dashboard_dns_servers(list(snap.dns_servers or [])),
            )

            adapter_count = len(getattr(snap, "adapters", []) or [])
            route_count = len(getattr(snap, "routes", []) or [])
            listening_count = len(getattr(snap, "listening_ports", []) or [])
            broad_listeners = [
                p for p in (getattr(snap, "listening_ports", []) or [])
                if str(getattr(p, "local_address", "")) in {"0.0.0.0", "::", "*"}
            ]
            unique_ports = sorted({
                getattr(p, "port", None)
                for p in (getattr(snap, "listening_ports", []) or [])
                if getattr(p, "port", None)
            })
            port_display_limit = 14
            if unique_ports:
                shown_ports = ", ".join(str(p) for p in unique_ports[:port_display_limit])
                hidden_unique = max(0, len(unique_ports) - port_display_limit)

                if hidden_unique:
                    shown_ports += f"  +{hidden_unique} more unique"

                if listening_count != len(unique_ports):
                    shown_ports += f"  ({listening_count} total bindings)"
            else:
                shown_ports = "None"

            proxy_enabled = bool(getattr(getattr(snap, "proxy", None), "enabled", False))
            proxy_state = "On" if proxy_enabled else "Off"
            firewall_profiles = getattr(getattr(snap, "firewall", None), "profiles", []) or []
            enabled_fw = sum(1 for p in firewall_profiles if getattr(p, "enabled", None) is True)
            firewall_text = f"{enabled_fw}/{len(firewall_profiles)}" if firewall_profiles else "—"
            firewall_colour = (
                "#22c55e" if firewall_profiles and enabled_fw == len(firewall_profiles)
                else ("#f59e0b" if firewall_profiles and enabled_fw > 0 else "#ef4444" if firewall_profiles else None)
            )
            broad_colour = "#f59e0b" if broad_listeners else None
            proxy_colour = "#f59e0b" if proxy_enabled else None

            self._render_surface_stats([
                ("Adapters", adapter_count, None),
                ("Routes", route_count, None),
                ("Listening ports", listening_count, None),
                ("Broad listeners", len(broad_listeners), broad_colour),
                ("Proxy", proxy_state, proxy_colour),
                ("Firewall", firewall_text, firewall_colour),
            ])

            self.dashboard_ports_label.configure(text=shown_ports)

            if self.current_section == "Dashboard":
                self.header_subtitle.configure(text=f"Snapshot time: {snap.timestamp}")

        else:
            self.dashboard_identity_subtitle.configure(
                text="No snapshot loaded yet."
            )
            self._render_identity_chips(
                host="—", platform_name="—", public_ip="—",
                local_ips=[], gateways=[], dns_servers=[],
            )
            self._render_surface_stats([
                ("Adapters", "—", None),
                ("Routes", "—", None),
                ("Listening ports", "—", None),
                ("Broad listeners", "—", None),
                ("Proxy", "—", None),
                ("Firewall", "—", None),
            ])
            self.dashboard_ports_label.configure(text="No snapshot loaded.")
            if self.current_section == "Dashboard":
                self.header_subtitle.configure(
                    text="Run a full check to build a clear picture of this network."
                )

        # ----- Health hero ----------------------------------------------

        if self.health_result is None:
            if hasattr(self, "health_badge"):
                self.health_badge.configure(
                    text="Health: not calculated",
                    fg_color="#3a3f49",
                    text_color="#ffffff",
                )
            self.health_score_label.configure(
                text="—",
                text_color="#4b5563",
                font=ctk.CTkFont(size=42, weight="bold"),
            )
            self.health_summary_label.configure(
                text="Run diagnostics, exposure, or a full check to calculate health."
            )
            self.dashboard_health_pill.configure(
                text="  NOT CALCULATED  ",
                fg_color="#3a3f49",
                text_color="#ffffff",
            )
            self.dashboard_health_outof.configure(text="")

        else:
            health_text = health_status_short(self.health_result)
            health_colour = status_colour(getattr(self.health_result, "status", "unknown"))
            pill_text_colour = "#0b0b0b" if health_colour in {"#22c55e", "#84cc16", "#fbbf24"} else "#ffffff"

            if hasattr(self, "health_badge"):
                self.health_badge.configure(
                    text=health_text,
                    fg_color=health_colour,
                    text_color=pill_text_colour,
                )

            self.health_score_label.configure(
                text=f"{self.health_result.score}",
                text_color=health_colour,
                font=ctk.CTkFont(size=64, weight="bold"),
            )

            health_summary = str(self.health_result.summary or "").strip()
            if len(health_summary) > 160:
                health_summary = health_summary[:157].rstrip() + "..."
            self.health_summary_label.configure(text=health_summary)

            status_word = str(getattr(self.health_result, "status", "") or "").upper() or "—"
            self.dashboard_health_pill.configure(
                text=f"  {status_word}  ",
                fg_color=health_colour,
                text_color=pill_text_colour,
            )
            self.dashboard_health_outof.configure(text="out of 100")

        # ----- Module tile counts ---------------------------------------

        change_count = len(self.changes)
        exposure_count = len(self.exposures)
        diagnostic_count = len(self.diagnostics)
        plugin_count = len(self.plugin_results)

        change_counts = severity_counts(self.changes)
        exposure_counts = severity_counts(self.exposures)

        # Changes tile
        changes_colour = metric_colour(change_counts, change_count)
        self.dashboard_changes_count_label.configure(
            text=str(change_count),
            text_color=changes_colour,
        )
        self.dashboard_changes_tile.dot_label.configure(text_color=changes_colour)
        if change_count:
            self.dashboard_changes_detail_label.configure(
                text=(
                    f"High {change_counts['high']}  ·  "
                    f"Warn {change_counts['warning']}  ·  "
                    f"Info {change_counts['info']}"
                )
            )
        elif self.previous_snapshot and self.current_snapshot:
            self.dashboard_changes_detail_label.configure(text="No drift detected.")
        else:
            self.dashboard_changes_detail_label.configure(text="No comparison run yet.")

        # Exposure tile
        exposure_colour = metric_colour(exposure_counts, exposure_count)
        self.dashboard_exposure_count_label.configure(
            text=str(exposure_count),
            text_color=exposure_colour,
        )
        self.dashboard_exposure_tile.dot_label.configure(text_color=exposure_colour)
        if exposure_count:
            self.dashboard_exposure_detail_label.configure(
                text=(
                    f"High {exposure_counts['high']}  ·  "
                    f"Warn {exposure_counts['warning']}  ·  "
                    f"Info {exposure_counts['info']}"
                )
            )
        else:
            self.dashboard_exposure_detail_label.configure(text="No exposure findings yet.")

        # Diagnostics tile
        if self.diagnostics:
            latest_diag = self.diagnostics[-1]
            diag_status = str(getattr(latest_diag, "status", "unknown") or "unknown")
            diag_colour = status_colour(diag_status)
            self.dashboard_diagnostics_count_label.configure(
                text=str(diagnostic_count),
                text_color=diag_colour,
            )
            self.dashboard_diagnostics_tile.dot_label.configure(text_color=diag_colour)
            self.dashboard_diagnostics_detail_label.configure(
                text=f"Latest: {diag_status.upper()}"
            )
        else:
            self.dashboard_diagnostics_count_label.configure(
                text="0",
                text_color="#9ca3af",
            )
            self.dashboard_diagnostics_tile.dot_label.configure(text_color="#9ca3af")
            self.dashboard_diagnostics_detail_label.configure(text="Diagnostics not run yet.")

        # Plugins tile
        plugin_findings = []
        for result in self.plugin_results or []:
            plugin_findings.extend(getattr(result, "findings", []) or [])
        plugin_counts = severity_counts(plugin_findings)
        total_plugin_findings = len(plugin_findings)

        plugins_colour = metric_colour(plugin_counts, total_plugin_findings)
        self.dashboard_plugins_count_label.configure(
            text=str(plugin_count),
            text_color=plugins_colour,
        )
        self.dashboard_plugins_tile.dot_label.configure(text_color=plugins_colour)
        if plugin_count:
            self.dashboard_plugins_detail_label.configure(
                text=f"{total_plugin_findings} findings  ·  "
                     f"High {plugin_counts['high']}  ·  "
                     f"Warn {plugin_counts['warning']}  ·  "
                     f"Info {plugin_counts['info']}"
            )
        else:
            self.dashboard_plugins_detail_label.configure(text="Plugins not run yet.")

        # ----- Next Best Action (kept for compat) -----------------------

        if self.health_result and self.health_result.recommendations:
            top = self.health_result.recommendations[0]
            details = str(getattr(top, "details", "") or "").strip()
            if len(details) > 260:
                details = details[:257].rstrip() + "..."
            source = f"\n\nSource: {top.source}" if getattr(top, "source", "") else ""
            self.top_recommendation_label.configure(text=f"{top.title}\n\n{details}{source}")
            recommendation_text = top.title
        elif not self.current_snapshot:
            recommendation_text = "Start with Run Full Check to create a fresh baseline."
            self.top_recommendation_label.configure(text=recommendation_text)
        elif not any([self.changes, self.exposures, self.diagnostics, self.plugin_results]):
            recommendation_text = "Snapshot loaded. Run a full check to calculate health and inspect exposure."
            self.top_recommendation_label.configure(text=recommendation_text)
        else:
            recommendation_text = ""
            self.top_recommendation_label.configure(
                text="No urgent recommendation. Review the module tiles for context."
            )

        # ----- Attention list -------------------------------------------

        attention_items: List[tuple] = []

        # Surface the top recommendation first when one exists.
        if recommendation_text and self.health_result and self.health_result.recommendations:
            attention_items.append(("info", f"Next best action: {recommendation_text}"))

        if exposure_counts.get("high", 0):
            attention_items.append((
                "high",
                f"Exposure has {exposure_counts['high']} high-severity item(s).",
            ))
        if exposure_counts.get("warning", 0) and not exposure_counts.get("high", 0):
            attention_items.append((
                "warning",
                f"Exposure has {exposure_counts['warning']} warning(s).",
            ))
        if change_counts.get("high", 0):
            attention_items.append((
                "high",
                f"Changes has {change_counts['high']} high-severity item(s).",
            ))
        if self.diagnostics:
            latest_diag_status = str(getattr(self.diagnostics[-1], "status", "unknown") or "unknown").lower()
            if latest_diag_status in {"failed", "fail"}:
                attention_items.append(("high", f"Latest diagnostic: {latest_diag_status.upper()}."))
            elif latest_diag_status in {"warning", "warn", "degraded"}:
                attention_items.append(("warning", f"Latest diagnostic: {latest_diag_status.upper()}."))
        if total_plugin_findings:
            attention_items.append((
                "warning" if plugin_counts.get("warning", 0) and not plugin_counts.get("high", 0) else
                ("high" if plugin_counts.get("high", 0) else "info"),
                f"Plugin findings waiting: {total_plugin_findings}.",
            ))

        if not attention_items:
            if self.current_snapshot:
                attention_items.append(("ok", "No urgent attention items. Snapshot is loaded."))
            else:
                attention_items.append(("info", "No snapshot loaded. Click Run Full Check below to begin."))

        self._render_attention_items(attention_items)
        # Compat: keep the old attention_label text in sync (any external readers).
        self.dashboard_attention_label.configure(
            text="\n".join(t for _, t in attention_items[:4])
        )

        # ----- Action button visibility ---------------------------------

        if hasattr(self, "dashboard_action_button"):
            if self.health_result is None or not self.current_snapshot:
                self.dashboard_action_button.configure(text="Run Full Check")
                try:
                    self.dashboard_action_button.grid()
                except Exception:
                    pass
            else:
                try:
                    self.dashboard_action_button.grid_remove()
                except Exception:
                    pass

    def build_current_report_bundle(self):
        if getattr(self, "system_network_status", None) is None:
            try:
                snapshot = self.current_snapshot or get_latest_snapshot()
                self.system_network_status = collect_system_network_status(snapshot=snapshot, runtime_settings=self._system_runtime_settings())
                if hasattr(self, "system_text"):
                    self._render_system_cards(self.system_network_status)
                    self._set_system_details_text(
                        system_status_to_text(self.system_network_status)
                    )
                    self.system_status_label.configure(
                        text=f"Collected: {getattr(self.system_network_status, 'collected_at', 'now')}"
                    )
            except Exception:
                pass

        return create_report_bundle(
            current_snapshot=self.current_snapshot,
            previous_snapshot=self.previous_snapshot,
            changes=self.changes,
            exposures=self.exposures,
            diagnostics=self.diagnostics,
            plugin_results=self.plugin_results,
            system_status=(
                self.system_network_status.to_dict()
                if getattr(self, "system_network_status", None) is not None
                and hasattr(self.system_network_status, "to_dict")
                else None
            ),
            notes=[
                "This report was generated from the current ClearNet GUI state.",
                "Findings are defensive awareness notes, not proof of compromise.",
            ],
        )


    # ========================================================
    # Button Actions - System
    # ========================================================

    def _system_runtime_settings(self) -> Dict[str, Any]:
        """
        Runtime settings for System collection.

        This lets the System page respect the Settings checkbox immediately,
        even before the user clicks Save Settings.
        """

        runtime = dict(self.settings or {})

        try:
            runtime["enable_system_speed_test"] = bool(self.system_speed_test_var.get())
        except Exception:
            pass

        try:
            runtime["include_speed_test_in_full_check"] = bool(self.full_check_speed_test_var.get())
        except Exception:
            pass

        try:
            runtime["check_public_ip"] = bool(self.public_ip_var.get())
        except Exception:
            pass

        return runtime

    def refresh_system_clicked(self) -> None:
        def task() -> None:
            snapshot = self.current_snapshot
            if snapshot is None:
                snapshot = get_latest_snapshot()
            status = collect_system_network_status(snapshot=snapshot, runtime_settings=self._system_runtime_settings())
            self.system_network_status = status
            self.after(0, lambda: self.after_system_done(status))

        self.run_threaded(task, "Collecting system network status.")

    def after_system_done(self, status: Any) -> None:
        self._render_system_cards(status)
        self._set_system_details_text(system_status_to_text(status))
        self.system_status_label.configure(
            text=f"Collected: {getattr(status, 'collected_at', 'now')}"
        )
        self.set_status("System status collected.")
        self.show_section("System")

    def copy_system_status_clicked(self) -> None:
        text = str(getattr(self, "system_details_text_cache", "") or "")

        if not text.strip():
            self.set_status("No system status to copy.")
            return

        self.clipboard_clear()
        self.clipboard_append(text)
        self.set_status("System status copied.")

    # ========================================================
    # Button Actions - Snapshot / Compare / Diagnostics / Exposure
    # ========================================================

    def take_snapshot_clicked(self) -> None:
        def task() -> None:
            previous = get_latest_snapshot()
            current = create_snapshot()
            path = save_snapshot(current)

            self.previous_snapshot = previous
            self.current_snapshot = current

            self.after(0, lambda: self.after_snapshot_created(current, path))

        self.run_threaded(task, "Taking snapshot.")

    def after_snapshot_created(self, snapshot: NetworkSnapshot, path: Path) -> None:
        text = snapshot_brief_text(snapshot)
        self.dashboard_activity_label.configure(
            text=f"Snapshot saved: {path.name}"
        )

        self.update_dashboard()
        self.set_status(f"Snapshot saved: {path.name}")
        self.show_section("Dashboard")

    def compare_latest_clicked(self) -> None:
        def task() -> None:
            if self.current_snapshot is None:
                self.current_snapshot = create_snapshot()
                save_snapshot(self.current_snapshot)

            if self.previous_snapshot is None:
                self.previous_snapshot = get_previous_for_current(self.current_snapshot)

            self.changes = compare_snapshots(self.previous_snapshot, self.current_snapshot)
            self.after(0, self.after_compare_done)

        self.run_threaded(task, "Comparing snapshots.")

    def after_compare_done(self) -> None:
        text = findings_to_text(self.changes)
        set_colored_textbox(self.changes_text, text)

        summary = summarize_findings(self.changes)
        self.changes_summary_label.configure(
            text=(
                f"Total {summary['total']} | "
                f"High {summary['high']} | "
                f"Warn {summary['warning']} | "
                f"Info {summary['info']}"
            )
        )

        self.update_dashboard()
        self.set_status("Comparison complete.")
        self.show_section("Changes")

    def run_diagnostics_clicked(self) -> None:
        def task() -> None:
            if self.current_snapshot is None:
                self.current_snapshot = create_snapshot()
                save_snapshot(self.current_snapshot)

            result = run_basic_diagnostics(
                snapshot=self.current_snapshot,
                include_traceroute=True,
            )

            self.diagnostics = [result]
            self.after(0, self.after_diagnostics_done)

        self.run_threaded(task, "Running diagnostics.")

    def after_diagnostics_done(self) -> None:
        if not self.diagnostics:
            return

        result = self.diagnostics[-1]
        set_colored_textbox(self.diagnostics_text, diagnostic_to_text(result))

        self.diagnostics_status_label.configure(text=f"Status: {result.status}")

        self.update_dashboard()
        self.set_status("Diagnostics complete.")
        self.show_section("Diagnostics")

    def run_exposure_clicked(self) -> None:
        def task() -> None:
            if self.current_snapshot is None:
                self.current_snapshot = create_snapshot()
                save_snapshot(self.current_snapshot)

            self.exposures = analyze_exposure(self.current_snapshot)
            self.after(0, self.after_exposure_done)

        self.run_threaded(task, "Analyzing local exposure.")

    def fresh_exposure_clicked(self) -> None:
        def task() -> None:
            self.previous_snapshot = get_latest_snapshot()
            self.current_snapshot = create_snapshot()
            save_snapshot(self.current_snapshot)

            self.exposures = analyze_exposure(self.current_snapshot)
            self.after(0, self.after_exposure_done)

        self.run_threaded(task, "Taking fresh snapshot and analyzing exposure.")

    def after_exposure_done(self) -> None:
        set_colored_textbox(self.exposure_text, exposure_to_text(self.exposures))

        self.exposure_status_label.configure(
            text=exposure_summary_sentence(self.exposures)
        )

        self.update_dashboard()
        self.set_status("Exposure analysis complete.")
        self.show_section("Exposure")

    # ========================================================
    # Plugin Actions
    # ========================================================

    def _plugin_display_label(self, item: Any) -> str:
        """
        Build the dropdown label used for a plugin.
        """

        manifest = getattr(item, "manifest", None)
        if manifest is None:
            return "Unknown plugin"

        name = getattr(manifest, "name", "") or getattr(manifest, "plugin_id", "") or "Unknown plugin"
        plugin_id = getattr(manifest, "plugin_id", "") or name
        return f"{name} [{plugin_id}]"

    def _plugin_card_label(self, item: Any) -> str:
        """
        Build very compact text for the plugin browser card.
        """

        manifest = getattr(item, "manifest", None)
        if manifest is None:
            return "Unknown plugin"

        return getattr(manifest, "name", "") or getattr(manifest, "plugin_id", "") or "Unknown plugin"

    def _scope_plain_text(self, scope: str) -> str:
        mapping = {
            "snapshots:read": "Can read saved and current network snapshots",
            "profiles:read": "Can read saved network profile context",
            "findings:read": "Can read existing ClearNet findings",
            "timeline:read": "Can read timeline/history data",
            "settings:read": "Can read ClearNet settings",
            "diagnostics:read": "Can read diagnostics results",
            "exposure:read": "Can read exposure/listening-service findings",
            "neighborhood:read": "Can read nearby-device observations",
            "pulse:read": "Can read traffic pulse history",
            "health:read": "Can read ClearNet health score context",
            "analysis:run": "Can use ClearNet analysis helpers",
            "storage:read": "Can read its own isolated plugin storage",
            "storage:write": "Can write its own isolated plugin storage",
            "reports:write": "Can add labeled sections to ClearNet reports",
            "actions:request": "Can request user-approved actions",
            "rules:read": "Can read and run its own JSON rule packs",
        }
        return mapping.get(scope, f"Declared scope: {scope}")

    def _event_plain_text(self, event: str) -> str:
        mapping = {
            "manual_run": "Runs when you click Run Selected / Run All Enabled",
            "snapshot_taken": "Can run after a new snapshot is taken",
            "network_changed": "Can run when ClearNet detects a network change",
            "diagnostics_completed": "Can run after diagnostics complete",
            "exposure_completed": "Can run after exposure analysis completes",
            "profile_evaluated": "Can run after network profile evaluation",
            "neighborhood_checked": "Can run after neighborhood checks",
            "timeline_built": "Can run after timeline building",
            "pulse_completed": "Can run after pulse checks",
            "health_updated": "Can run after health score updates",
            "report_generated": "Can run when reports are generated",
        }
        return mapping.get(event, f"Declared event: {event}")

    def _plugin_header_meta_text(self, item: Any) -> str:
        manifest = getattr(item, "manifest", None)
        if manifest is None:
            return "Unknown plugin."

        category = getattr(manifest, "category", "Utilities") or "Utilities"
        risk = getattr(manifest, "risk_level", "low") or "low"
        version = getattr(manifest, "version", "") or "unknown"
        author = getattr(manifest, "author", "") or "unknown"
        enabled = "Enabled" if getattr(item, "enabled", False) else "Disabled"
        status = getattr(item, "status", "") or "unknown"
        trust = getattr(item, "trust_status", "") or "unreviewed"
        changed = "changed since scan" if getattr(item, "changed_since_scan", False) else "unchanged"

        return (
            f"{category}  •  risk {risk}  •  v{version}  •  {enabled}  •  "
            f"{status}  •  {trust}  •  {changed}  •  {author}"
        )

    def _plugin_contract_text(self, plugin_id: str = "") -> str:
        installed = getattr(self, "installed_plugins_cache", []) or list_installed_plugins()
        if not installed:
            return "No plugin contract available."

        if not plugin_id:
            return "Select a plugin to view its declared contract."

        for item in installed:
            manifest = getattr(item, "manifest", None)
            if manifest is None:
                continue
            if getattr(manifest, "plugin_id", "") == plugin_id:
                try:
                    return plugin_contract_to_text(manifest)
                except Exception:
                    return self._plugin_details_text(plugin_id)

        return f"Plugin not found: {plugin_id}"

    def _plugin_details_text(self, plugin_id: str = "") -> str:
        """
        Build a readable selected-plugin detail panel.
        """

        installed = getattr(self, "installed_plugins_cache", []) or list_installed_plugins()

        if not installed:
            return (
                "No plugins installed." + (chr(10) * 2) +
                "Use Install Zip or Install Folder to add one. "
                "New plugins are installed disabled by default. Use Open Folder if you want to inspect plugin files."
            )

        if not plugin_id:
            return (
                "Select a plugin from the left panel." + (chr(10) * 2) +
                "ClearNet plugins are local Python code. Scan and review a plugin before enabling it."
            )

        for item in installed:
            manifest = getattr(item, "manifest", None)
            if manifest is None:
                continue
            item_id = getattr(manifest, "plugin_id", "")
            if item_id != plugin_id:
                continue

            caps = getattr(manifest, "capabilities", None)
            scopes = getattr(caps, "scopes", []) if caps is not None else []
            events = getattr(caps, "events", []) if caps is not None else []
            network_access = getattr(caps, "network_access", False) if caps is not None else False
            internet_access = getattr(caps, "internet_access", False) if caps is not None else False
            filesystem_reads = getattr(caps, "filesystem_reads", False) if caps is not None else False
            filesystem_writes = getattr(caps, "filesystem_writes", False) if caps is not None else False
            system_commands = getattr(caps, "system_commands", False) if caps is not None else False
            requires_admin = getattr(caps, "requires_admin", False) if caps is not None else False

            lines = [
                "Selected Plugin",
                "============================================================",
                f"Name: {getattr(manifest, 'name', '') or item_id}",
                f"ID: {item_id}",
                f"Version: {getattr(manifest, 'version', '') or 'unknown'}",
                f"Author: {getattr(manifest, 'author', '') or 'unknown'}",
                f"Category: {getattr(manifest, 'category', 'Utilities')}",
                f"Declared risk: {getattr(manifest, 'risk_level', 'low')}",
                "Type: Version 2 folder",
                f"Enabled: {'Yes' if getattr(item, 'enabled', False) else 'No'}",
                f"Status: {getattr(item, 'status', '') or 'unknown'}",
            ]

            status_detail = getattr(item, "status_detail", "") or ""
            if status_detail:
                lines.append(f"Status detail: {status_detail}")

            description = getattr(manifest, "description", "") or ""
            if description:
                lines += ["", "Description:", description]

            changed_since_scan = bool(getattr(item, "changed_since_scan", False))
            trust_status = getattr(item, "trust_status", "unreviewed") or "unreviewed"
            current_hash = getattr(item, "current_hash", "") or ""
            last_scanned_hash = getattr(item, "last_scanned_hash", "") or ""
            last_scan_time = getattr(item, "last_scan_time", "") or ""
            source = getattr(item, "source", "") or "unknown"
            previous_version = getattr(item, "previous_version", "") or ""

            lines += [
                "",
                "Trust / Change State",
                "------------------------------------------------------------",
                f"Trust status: {trust_status}",
                f"Changed since scan: {'YES - rescan required before running' if changed_since_scan else 'No'}",
                f"Source: {source}",
                f"Last scan: {last_scan_time or 'not recorded'}",
                f"Current hash: {current_hash[:16] + '...' if current_hash else 'unknown'}",
                f"Last scanned hash: {last_scanned_hash[:16] + '...' if last_scanned_hash else 'none'}",
            ]

            if previous_version:
                lines.append(f"Previous version: {previous_version}")

            lines += [
                "",
                "Declared Access",
                "------------------------------------------------------------",
            ]

            if scopes:
                lines.append("Scopes:")
                for scope in scopes:
                    lines.append(f"- {scope}: {self._scope_plain_text(scope)}")
            else:
                lines.append("Scopes: (none declared)")

            if events:
                lines.append("Events:")
                for event in events:
                    lines.append(f"- {event}: {self._event_plain_text(event)}")
            else:
                lines.append("Events: (none declared)")

            lines += [
                f"Network access declared: {network_access}",
                f"Internet access declared: {internet_access}",
                f"Filesystem reads declared: {filesystem_reads}",
                f"Filesystem writes declared: {filesystem_writes}",
                f"System commands declared: {system_commands}",
                f"Requires admin declared: {requires_admin}",
                "",
                "Recommended flow: scan → review → enable → run.",
            ]
            return chr(10).join(lines)

        return f"Plugin not found: {plugin_id}"

    def _select_plugin_from_choice(self) -> None:
        """
        Sync side-panel selection from the fallback dropdown.
        """

        selected = self.plugin_choice.get()
        plugin_id = ""
        if selected and selected != "No plugins found":
            if selected.endswith("]") and "[" in selected:
                plugin_id = selected.rsplit("[", 1)[-1].rstrip("]").strip()
            else:
                plugin_id = selected.strip()
        self.select_plugin(plugin_id)

    def select_plugin(self, plugin_id: str) -> None:
        """
        Select a plugin in the browser and update the selected-plugin workspace.
        """

        self.selected_plugin_id = plugin_id or ""

        selected_item = None

        try:
            for item in getattr(self, "installed_plugins_cache", []):
                manifest = getattr(item, "manifest", None)
                item_id = getattr(manifest, "plugin_id", "") if manifest else ""
                if item_id == self.selected_plugin_id:
                    selected_item = item
                    try:
                        self.plugin_choice.set(self._plugin_display_label(item))
                    except Exception:
                        pass
                    break
        except Exception:
            pass

        self._update_plugin_list_selection_style()

        if selected_item is not None:
            manifest = getattr(selected_item, "manifest", None)
            name = getattr(manifest, "name", "") or getattr(manifest, "plugin_id", "") or "Selected plugin"
            self.plugin_header_name.configure(text=name)
            self.plugin_header_meta.configure(text=self._plugin_header_meta_text(selected_item))
        else:
            self.plugin_header_name.configure(text="Select a plugin")
            self.plugin_header_meta.configure(text="No plugin selected.")

        set_colored_textbox(self.plugins_info_text, self._plugin_details_text(self.selected_plugin_id))
        if hasattr(self, "plugins_contract_text"):
            set_colored_textbox(self.plugins_contract_text, self._plugin_contract_text(self.selected_plugin_id))

    def _update_plugin_list_selection_style(self) -> None:
        """
        Highlight the currently selected plugin card.
        """

        for plugin_id, button in getattr(self, "plugin_list_buttons", {}).items():
            try:
                if plugin_id == getattr(self, "selected_plugin_id", ""):
                    button.configure(fg_color=ACCENT, hover_color=ACCENT_HOVER, text_color="#ffffff")
                else:
                    button.configure(
                        fg_color=SOFT_BUTTON_FG,
                        hover_color=SOFT_BUTTON_HOVER,
                        text_color=("gray10", "gray90"),
                    )
            except Exception:
                pass

    def _selected_plugin_id(self) -> str:
        selected_id = getattr(self, "selected_plugin_id", "")
        if selected_id:
            return selected_id

        selected = self.plugin_choice.get()
        if not selected or selected == "No plugins found":
            return ""
        # Values are displayed as "Name [plugin_id]". Fall back to raw text
        # so older selections still work.
        if selected.endswith("]") and "[" in selected:
            return selected.rsplit("[", 1)[-1].rstrip("]").strip()
        return selected.strip()

    def _review_validation_result(self, validation) -> bool:
        lines = ["Plugin Install Review", "=" * 60]
        if validation.manifest:
            m = validation.manifest
            lines += [
                f"Name: {m.name}",
                f"ID: {m.plugin_id}",
                f"Version: {m.version}",
                f"Author: {m.author}",
                f"Description: {m.description}",
                f"Category: {getattr(m, 'category', 'Utilities')}",
                f"Declared risk: {getattr(m, 'risk_level', 'low')}",
                f"Scopes: {', '.join(m.capabilities.scopes) if m.capabilities.scopes else '(none declared)'}",
                f"Events: {', '.join(m.capabilities.events) if m.capabilities.events else '(none declared)'}",
                f"Network access declared: {m.capabilities.network_access}",
                f"Internet access declared: {getattr(m.capabilities, 'internet_access', False)}",
                f"Filesystem reads declared: {getattr(m.capabilities, 'filesystem_reads', False)}",
                f"Filesystem writes declared: {m.capabilities.filesystem_writes}",
                f"System commands declared: {getattr(m.capabilities, 'system_commands', False)}",
                f"Requires admin declared: {getattr(m.capabilities, 'requires_admin', False)}",
                "",
            ]
        if validation.errors:
            lines.append("Errors:")
            lines += [f"- {e}" for e in validation.errors]
            self.show_error("Plugin Validation Failed", "\n".join(lines))
            return False
        if validation.warnings:
            lines.append("Warnings:")
            lines += [f"- {w}" for w in validation.warnings]
            lines.append("")
        if getattr(validation, "existing_version", ""):
            lines.append("Update/Reinstall behaviour:")
            lines.append("- Same plugin ID will replace the existing installed copy.")
            lines.append("- ClearNet will make a best-effort backup first.")
            lines.append("- The plugin will be disabled after install/update.")
            lines.append("- The new hash must be reviewed/scanned before running.")
            lines.append("")
        lines.append("Install this plugin? It will be installed disabled by default until you enable it.")
        return messagebox.askyesno("Review Plugin Before Install", "\n".join(lines))

    def run_plugins_clicked(self) -> None:
        def task() -> None:
            if self.current_snapshot is None:
                self.current_snapshot = create_snapshot()
                save_snapshot(self.current_snapshot)

            self.plugin_results = run_all_plugins(snapshot=self.current_snapshot)
            self.after(0, self.after_plugins_done)

        self.run_threaded(task, "Running plugins.")

    def run_selected_plugin_clicked(self) -> None:
        selected = self._selected_plugin_id()

        if not selected:
            self.show_info("Plugins", "No plugin selected.")
            return

        def task() -> None:
            if self.current_snapshot is None:
                self.current_snapshot = create_snapshot()
                save_snapshot(self.current_snapshot)

            result = run_plugin_by_name(selected, snapshot=self.current_snapshot)

            if result is None:
                self.after(0, lambda: self.show_error("Plugin", f"Plugin not found: {selected}"))
                return

            self.plugin_results = [result]
            self.after(0, self.after_plugins_done)

        self.run_threaded(task, f"Running plugin: {selected}.")

    def after_plugins_done(self) -> None:
        if getattr(self, "pulse_last_result", None) is None and not self.settings.get("run_pulse_in_full_check", True):
            self.pulse_status_label.configure(text="Skipped by Settings")

        if not self.settings.get("enable_plugins", True) or not self.settings.get("run_plugins_in_full_check", True):
            set_colored_textbox(self.plugins_result_text, "Plugins skipped by Settings.")
        else:
            set_colored_textbox(self.plugins_result_text, plugin_results_to_text(self.plugin_results))
        try:
            self.plugins_tabview.set("Output / Security")
        except Exception:
            pass
        self.update_dashboard()
        self.set_status("Plugin run complete.")
        self.show_section("Plugins")

    def refresh_plugins_clicked(self, show_status: bool = True) -> None:
        installed = list_installed_plugins()
        self.installed_plugins_cache = installed

        # Keep hidden fallback dropdown values in sync.
        if installed:
            names = [self._plugin_display_label(item) for item in installed]
            try:
                self.plugin_choice.configure(values=names)
            except Exception:
                pass
        else:
            names = ["No plugins found"]
            try:
                self.plugin_choice.configure(values=names)
                self.plugin_choice.set("No plugins found")
            except Exception:
                pass

        enabled_count = sum(1 for item in installed if getattr(item, "enabled", False))
        disabled_count = max(0, len(installed) - enabled_count)
        warning_count = sum(
            1
            for item in installed
            if str(getattr(item, "status", "") or "").lower() not in {"ok", "disabled", "needs_review", ""}
        )
        review_count = sum(
            1
            for item in installed
            if (
                not getattr(item, "enabled", False)
                or str(getattr(item, "status", "") or "").lower() in {"needs_review", "disabled"}
                or str(getattr(item, "trust_status", "") or "").lower() in {"unreviewed", ""}
                or bool(getattr(item, "changed_since_scan", False))
            )
        )

        if hasattr(self, "plugins_count_label"):
            review_text = f"  •  {review_count} need review" if review_count else ""
            warning_text = f"  •  {warning_count} warnings" if warning_count else ""
            self.plugins_count_label.configure(
                text=f"{len(installed)} installed  •  {enabled_count} enabled  •  {disabled_count} disabled{review_text}{warning_text}"
                if installed else "No plugins installed."
            )

        if hasattr(self, "plugins_enabled_summary"):
            self.plugins_enabled_summary.configure(text=f"Enabled: {enabled_count}")
        if hasattr(self, "plugins_review_summary"):
            self.plugins_review_summary.configure(text=f"Need review: {review_count}")

        if hasattr(self, "plugins_review_banner"):
            if installed and review_count:
                self.plugins_review_banner_label.configure(
                    text=(
                        f"{review_count} plugin(s) are disabled, unreviewed, or need a security scan. "
                        "This is normal when plugins are copied directly into the plugins folder. "
                        "Select each plugin, review the Overview/Contract tabs, run Security Scan, then enable it."
                    )
                )
                self.plugins_review_banner.grid()
            else:
                self.plugins_review_banner.grid_remove()

        search_text = ""
        try:
            search_text = self.plugin_search_entry.get().strip().lower()
        except Exception:
            search_text = ""

        filter_text = "All"
        try:
            filter_text = self.plugin_filter_choice.get()
        except Exception:
            filter_text = "All"

        def item_needs_review(item: Any) -> bool:
            return (
                not getattr(item, "enabled", False)
                or str(getattr(item, "status", "") or "").lower() in {"needs_review", "disabled"}
                or str(getattr(item, "trust_status", "") or "").lower() in {"unreviewed", ""}
                or bool(getattr(item, "changed_since_scan", False))
            )

        def item_matches(item: Any) -> bool:
            manifest = getattr(item, "manifest", None)
            if manifest is None:
                return False

            name = getattr(manifest, "name", "") or ""
            plugin_id = getattr(manifest, "plugin_id", "") or ""
            category = getattr(manifest, "category", "Utilities") or "Utilities"
            risk = getattr(manifest, "risk_level", "low") or "low"
            status = getattr(item, "status", "") or ""
            enabled = bool(getattr(item, "enabled", False))

            haystack = f"{name} {plugin_id} {category} {risk} {status}".lower()
            if search_text and search_text not in haystack:
                return False

            if filter_text == "All":
                return True
            if filter_text == "Needs Review":
                return item_needs_review(item)
            if filter_text == "Enabled":
                return enabled
            if filter_text == "Disabled":
                return not enabled
            if filter_text == "Warnings":
                return str(status).lower() not in {"ok", "disabled", "needs_review", ""}
            return category.lower() == filter_text.lower()

        visible_items = [item for item in installed if item_matches(item)]

        if hasattr(self, "plugins_list_frame"):
            for child in self.plugins_list_frame.winfo_children():
                child.destroy()

        self.plugin_list_buttons = {}

        if not visible_items:
            empty = ctk.CTkLabel(
                self.plugins_list_frame,
                text="No plugins match this view.",
                text_color=MUTED_TEXT,
                font=ctk.CTkFont(size=12),
                anchor="w",
                justify="left",
                wraplength=280,
            )
            empty.grid(row=0, column=0, padx=10, pady=12, sticky="ew")

        for index, item in enumerate(visible_items):
            manifest = getattr(item, "manifest", None)
            plugin_id = getattr(manifest, "plugin_id", "") if manifest else ""
            if not plugin_id:
                continue

            enabled = getattr(item, "enabled", False)
            status = (getattr(item, "status", "unknown") or "unknown").lower()
            trust_status = str(getattr(item, "trust_status", "") or "").lower()
            changed_since_scan = bool(getattr(item, "changed_since_scan", False))

            card = ctk.CTkButton(
                self.plugins_list_frame,
                text=self._plugin_card_label(item),
                command=lambda pid=plugin_id: self.select_plugin(pid),
                anchor="w",
                height=42,
                corner_radius=10,
                fg_color=SOFT_BUTTON_FG,
                hover_color=SOFT_BUTTON_HOVER,
                text_color=("gray10", "gray90"),
                font=ctk.CTkFont(size=12),
            )
            card.grid(row=index, column=0, padx=4, pady=4, sticky="ew")
            self.plugin_list_buttons[plugin_id] = card

            if changed_since_scan or status == "needs_review" or trust_status in {"unreviewed", ""}:
                strip_colour = "#f59e0b"
            elif enabled and status == "ok":
                strip_colour = "#22c55e"
            elif enabled:
                strip_colour = "#f59e0b"
            else:
                strip_colour = "#6b7280"

            strip = ctk.CTkFrame(card, width=5, corner_radius=4, fg_color=strip_colour)
            try:
                strip.place(relx=0.0, rely=0.0, relheight=1.0, x=0, y=0)
            except Exception:
                pass

        selected = getattr(self, "selected_plugin_id", "")
        valid_ids = [getattr(getattr(item, "manifest", None), "plugin_id", "") for item in installed]

        if installed:
            if selected not in valid_ids:
                selected = valid_ids[0]
            self.selected_plugin_id = selected
            self.select_plugin(selected)
        else:
            self.selected_plugin_id = ""
            self.plugin_header_name.configure(text="Select a plugin")
            self.plugin_header_meta.configure(text="No plugin selected.")
            set_colored_textbox(self.plugins_info_text, self._plugin_details_text(""))
            if hasattr(self, "plugins_contract_text"):
                set_colored_textbox(self.plugins_contract_text, self._plugin_contract_text(""))
            set_colored_textbox(self.plugins_result_text, "No plugin output yet. Run a plugin or click Security Scan to populate this panel.")

        if show_status:
            self.set_status("Plugins refreshed.")

    def install_plugin_file_clicked(self) -> None:
        raw_path = filedialog.askopenfilename(
            title="Install ClearNet v2 plugin zip",
            filetypes=[("ClearNet v2 plugin zip", "*.zip"), ("Zip files", "*.zip"), ("All files", "*.*")],
        )
        if not raw_path:
            return
        path = Path(raw_path)
        validation = validate_plugin_package(path)
        if not self._review_validation_result(validation):
            return
        result = install_plugin_from_zip(path)
        self.refresh_plugins_clicked(show_status=False)
        self.show_info("Plugin Install", result.message)

    def install_plugin_folder_clicked(self) -> None:
        raw_path = filedialog.askdirectory(title="Install ClearNet plugin folder")
        if not raw_path:
            return
        path = Path(raw_path)
        validation = validate_plugin_package(path)
        if not self._review_validation_result(validation):
            return
        result = install_plugin_from_folder(path)
        self.refresh_plugins_clicked(show_status=False)
        self.show_info("Plugin Install", result.message)

    def enable_selected_plugin_clicked(self) -> None:
        plugin_id = self._selected_plugin_id()
        if not plugin_id:
            self.show_info("Plugins", "No plugin selected.")
            return
        report = get_plugin_security_report(plugin_id)
        if report is not None:
            text = plugin_security_report_to_text(report)
            if report.has_critical:
                self.show_error("Enable Blocked", text + "\n\nClearNet refuses to enable plugins with CRITICAL static indicators.")
                return
            if report.has_high_or_worse:
                if not messagebox.askyesno("High Risk Plugin", text + "\n\nEnable anyway?"):
                    return
        ok = enable_plugin(plugin_id)
        self.refresh_plugins_clicked(show_status=False)
        self.show_info("Plugins", f"Plugin enabled: {plugin_id}" if ok else f"Could not enable plugin: {plugin_id}")

    def disable_selected_plugin_clicked(self) -> None:
        plugin_id = self._selected_plugin_id()
        if not plugin_id:
            self.show_info("Plugins", "No plugin selected.")
            return
        ok = disable_plugin(plugin_id)
        self.refresh_plugins_clicked(show_status=False)
        self.show_info("Plugins", f"Plugin disabled: {plugin_id}" if ok else f"Could not disable plugin: {plugin_id}")

    def uninstall_selected_plugin_clicked(self) -> None:
        plugin_id = self._selected_plugin_id()
        if not plugin_id:
            self.show_info("Plugins", "No plugin selected.")
            return
        if not messagebox.askyesno("Uninstall Plugin", f"Remove plugin '{plugin_id}' from ClearNet?"):
            return
        ok = uninstall_plugin(plugin_id)
        self.refresh_plugins_clicked(show_status=False)
        self.show_info("Plugins", f"Plugin uninstalled: {plugin_id}" if ok else f"Could not uninstall plugin: {plugin_id}")


    def view_selected_plugin_contract_clicked(self) -> None:
        """
        Compatibility action.

        The selected-plugin panel already shows the plugin contract, so this
        simply refreshes that panel instead of duplicating the same content in
        the output/security report area.
        """

        plugin_id = self._selected_plugin_id()
        if not plugin_id:
            self.show_info("Plugins", "No plugin selected.")
            return

        self.select_plugin(plugin_id)
        self.set_status("Plugin contract shown in Selected Plugin panel.")

    def security_scan_selected_plugin_clicked(self) -> None:
        plugin_id = self._selected_plugin_id()
        if not plugin_id:
            self.show_info("Plugins", "No plugin selected.")
            return
        report = get_plugin_security_report(plugin_id)
        if report is None:
            self.show_error("Security Scan", f"Could not scan plugin: {plugin_id}")
            return
        set_colored_textbox(self.plugins_result_text, plugin_security_report_to_text(report))
        try:
            self.plugins_tabview.set("Output / Security")
        except Exception:
            pass
        self.set_status("Plugin security scan complete.")

    def open_plugins_folder_clicked(self) -> None:
        """
        Open the ClearNet plugins directory in the system file explorer.
        """

        try:
            open_folder(PLUGIN_DIR)
            self.set_status("Opened plugins folder.")
        except Exception as exc:
            self.show_error("Open Plugins Folder", str(exc))

    def create_example_plugin_clicked(self) -> None:
        self.show_info(
            "Plugins",
            "Built-in example plugins now use the v2 folder format. Use Install Zip or Install Folder for new plugins.",
        )

    # ========================================================
    # Full Check
    # ========================================================


    # ========================================================
    # Full Check Progress Overlay
    # ========================================================

    def _show_full_check_overlay(self) -> None:
        """
        Show a lightweight in-app progress overlay while Full Check runs.

        This is not a system dialog. It sits above the current ClearNet window
        and gives the user clear feedback that the longer full check is active.
        """

        try:
            if getattr(self, "full_check_overlay", None) is not None:
                self.full_check_overlay.destroy()
        except Exception:
            pass

        overlay = ctk.CTkFrame(
            self,
            corner_radius=18,
            fg_color=CARD_BG,
            border_width=1,
            border_color=ACCENT,
        )
        overlay.place(relx=0.5, rely=0.5, anchor="center")
        overlay.lift()

        overlay.grid_columnconfigure(0, weight=1)

        self.full_check_overlay = overlay

        ctk.CTkLabel(
            overlay,
            text="Running Full ClearNet Check",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=("gray10", "gray95"),
            anchor="center",
        ).grid(row=0, column=0, padx=34, pady=(24, 6), sticky="ew")

        self.full_check_progress_step_label = ctk.CTkLabel(
            overlay,
            text="Starting.",
            font=ctk.CTkFont(size=13),
            text_color=MUTED_TEXT,
            anchor="center",
            justify="center",
            wraplength=420,
        )
        self.full_check_progress_step_label.grid(row=1, column=0, padx=34, pady=(0, 8), sticky="ew")

        self.full_check_dots_running = True
        self.full_check_dots_index = 0
        self.full_check_dots_label = ctk.CTkLabel(
            overlay,
            text="•",
            font=ctk.CTkFont(size=24, weight="bold"),
            text_color=ACCENT,
            anchor="center",
        )
        self.full_check_dots_label.grid(row=2, column=0, padx=34, pady=(0, 10), sticky="ew")

        def animate_dots() -> None:
            if not getattr(self, "full_check_dots_running", False):
                return

            frames = ["•", "••", "•••", "••", "•"]
            index = int(getattr(self, "full_check_dots_index", 0))

            try:
                if getattr(self, "full_check_dots_label", None) is not None:
                    self.full_check_dots_label.configure(text=frames[index % len(frames)])
            except Exception:
                pass

            self.full_check_dots_index = index + 1

            try:
                self.after(360, animate_dots)
            except Exception:
                pass

        animate_dots()

        self.full_check_progress_bar = ctk.CTkProgressBar(
            overlay,
            width=420,
            height=14,
            corner_radius=8,
            progress_color=ACCENT,
        )
        self.full_check_progress_bar.grid(row=3, column=0, padx=34, pady=(0, 10), sticky="ew")
        self.full_check_progress_bar.set(0)

        self.full_check_progress_percent_label = ctk.CTkLabel(
            overlay,
            text="0%",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=ACCENT,
            anchor="center",
        )
        self.full_check_progress_percent_label.grid(row=4, column=0, padx=34, pady=(0, 10), sticky="ew")

        ctk.CTkLabel(
            overlay,
            text=(
                "ClearNet is collecting snapshots, exposure, diagnostics, system status, "
                "profiles, neighborhood, pulse, and plugins. The app will respond again when complete."
            ),
            font=ctk.CTkFont(size=11),
            text_color=MUTED_TEXT,
            anchor="center",
            justify="center",
            wraplength=430,
        ).grid(row=5, column=0, padx=34, pady=(0, 24), sticky="ew")

        try:
            self.update_idletasks()
        except Exception:
            pass

    def _update_full_check_overlay(self, step: str, current: int, total: int) -> None:
        """
        Update the Full Check overlay from the worker thread via self.after().
        """

        try:
            percent = 0 if total <= 0 else max(0, min(100, round((current / total) * 100)))
            if getattr(self, "full_check_progress_step_label", None) is not None:
                self.full_check_progress_step_label.configure(text=step)
            if getattr(self, "full_check_progress_percent_label", None) is not None:
                self.full_check_progress_percent_label.configure(text=f"{percent}%")
            if getattr(self, "full_check_progress_bar", None) is not None:
                self.full_check_progress_bar.set(percent / 100)
            self.set_status(f"Full check: {step}")
        except Exception:
            pass

    def _hide_full_check_overlay(self) -> None:
        """
        Remove the Full Check overlay after completion or failure.
        """

        self.full_check_dots_running = False

        try:
            if getattr(self, "full_check_overlay", None) is not None:
                self.full_check_overlay.destroy()
        except Exception:
            pass

        self.full_check_overlay = None
        self.full_check_progress_step_label = None
        self.full_check_dots_label = None
        self.full_check_progress_percent_label = None
        self.full_check_progress_bar = None

    def run_full_check_clicked(self) -> None:
        if self.is_busy:
            return

        self._show_full_check_overlay()

        full_check_steps = [
            "Loading previous snapshot.",
            "Taking current snapshot.",
            "Comparing changes.",
            "Analyzing local exposure.",
            "Running diagnostics.",
            "Collecting system network status.",
            "Evaluating network profile.",
            "Checking local neighborhood cache.",
            "Sampling Pulse traffic.",
            "Running plugins.",
            "Finalizing dashboard and reports.",
        ]
        total_steps = len(full_check_steps)

        def progress(index: int, message: str) -> None:
            self.after(
                0,
                lambda index=index, message=message: self._update_full_check_overlay(
                    message,
                    index,
                    total_steps,
                ),
            )

        def task() -> None:
            full_check_settings = load_settings()

            progress(1, full_check_steps[0])
            self.previous_snapshot = get_latest_snapshot()

            progress(2, full_check_steps[1])
            self.current_snapshot = create_snapshot()
            save_snapshot(self.current_snapshot)

            progress(3, full_check_steps[2])
            self.changes = compare_snapshots(self.previous_snapshot, self.current_snapshot)

            progress(4, full_check_steps[3])
            self.exposures = analyze_exposure(self.current_snapshot)

            progress(5, full_check_steps[4])
            self.diagnostics = [
                run_basic_diagnostics(
                    snapshot=self.current_snapshot,
                    include_traceroute=bool(full_check_settings.get("include_traceroute_in_full_check", True)),
                )
            ]

            progress(6, full_check_steps[5])
            system_runtime = self._system_runtime_settings()
            if not bool(full_check_settings.get("include_speed_test_in_full_check", False)):
                system_runtime["enable_system_speed_test"] = False

            self.system_network_status = collect_system_network_status(
                snapshot=self.current_snapshot,
                runtime_settings=system_runtime,
            )

            progress(7, full_check_steps[6])
            if bool(full_check_settings.get("run_profiles_in_full_check", True)):
                self.profile_last_result = evaluate_current_network_profile(
                    snapshot=self.current_snapshot,
                    auto_save_seen=True,
                )
            else:
                self.profile_last_result = None

            progress(8, full_check_steps[7])
            if bool(full_check_settings.get("run_neighborhood_in_full_check", True)):
                self.neighborhood_last_result = analyze_neighborhood(
                    snapshot=self.current_snapshot,
                    auto_save_seen=True,
                )
            else:
                self.neighborhood_last_result = None

            progress(9, full_check_steps[8])
            if bool(full_check_settings.get("run_pulse_in_full_check", True)):
                try:
                    pulse_seconds = parse_int_entry(
                        self.pulse_seconds_entry,
                        default=int(full_check_settings.get("pulse_default_sample_seconds", DEFAULT_SAMPLE_SECONDS)),
                        minimum=1,
                        maximum=120,
                    )
                except Exception:
                    pulse_seconds = int(full_check_settings.get("pulse_default_sample_seconds", DEFAULT_SAMPLE_SECONDS))

                include_outbound = bool(full_check_settings.get("pulse_include_outbound", True))
                try:
                    include_outbound = bool(self.pulse_outbound_var.get())
                except Exception:
                    pass

                self.pulse_last_result = run_pulse_check(
                    duration_seconds=pulse_seconds,
                    save_history=bool(full_check_settings.get("pulse_save_history", True)),
                    include_outbound=include_outbound,
                )
            else:
                self.pulse_last_result = None

            progress(10, full_check_steps[9])
            if bool(full_check_settings.get("enable_plugins", True)) and bool(full_check_settings.get("run_plugins_in_full_check", True)):
                self.plugin_results = run_all_plugins(snapshot=self.current_snapshot)
            else:
                self.plugin_results = []

            progress(11, full_check_steps[10])
            self.after(0, self.after_full_check_done)

        self.run_threaded(task, "Running full ClearNet check.")

    def after_full_check_done(self) -> None:
        self.calculate_current_health()

        if self.health_result is not None:
            self.dashboard_activity_label.configure(
                text="Full check complete. Snapshot, changes, exposure, diagnostics, system, profiles, neighborhood, pulse, plugins, and reports have been refreshed."
            )
        elif self.current_snapshot:
            self.dashboard_activity_label.configure(
                text="Snapshot available. Run a full check to calculate health and refresh module findings."
            )
        set_colored_textbox(self.changes_text, findings_to_text(self.changes))
        set_colored_textbox(self.exposure_text, exposure_to_text(self.exposures))

        if self.diagnostics:
            set_colored_textbox(self.diagnostics_text, diagnostic_to_text(self.diagnostics[-1]))

        if getattr(self, "system_network_status", None) is not None:
            self._render_system_cards(self.system_network_status)
            self._set_system_details_text(
                system_status_to_text(self.system_network_status)
            )
            self.system_status_label.configure(
                text=f"Collected: {getattr(self.system_network_status, 'collected_at', 'now')}"
            )

        if getattr(self, "profile_last_result", None) is not None:
            profile_text = network_profile_result_to_text(self.profile_last_result)
            set_colored_textbox(self.profiles_text, profile_text)

            profile_name = "Unknown"
            trust_label = "unknown"
            if getattr(self.profile_last_result, "matched_profile", None):
                profile_name = (
                    self.profile_last_result.matched_profile.display_name
                    or self.profile_last_result.matched_profile.profile_id
                )
                trust_label = self.profile_last_result.matched_profile.trust_label

            self.profiles_status_label.configure(
                text=f"Matched: {profile_name} | Trust: {trust_label}"
            )

        if getattr(self, "profile_last_result", None) is None and not self.settings.get("run_profiles_in_full_check", True):
            self.profiles_status_label.configure(text="Skipped by Settings")

        if getattr(self, "neighborhood_last_result", None) is not None:
            neighborhood_text = neighborhood_result_to_text(self.neighborhood_last_result)
            set_colored_textbox(self.neighborhood_text, neighborhood_text)
            self.neighborhood_status_label.configure(
                text=(
                    f"Observed: {len(self.neighborhood_last_result.observed_devices)} | "
                    f"Findings: {len(self.neighborhood_last_result.findings)} | "
                    f"Gateway: {self.neighborhood_last_result.gateway_ip or 'unknown'}"
                )
            )

        if getattr(self, "neighborhood_last_result", None) is None and not self.settings.get("run_neighborhood_in_full_check", True):
            self.neighborhood_status_label.configure(text="Skipped by Settings")

        if getattr(self, "pulse_last_result", None) is not None:
            pulse_text = pulse_result_to_text(self.pulse_last_result, outbound_detail_limit=12)
            set_colored_textbox(self.pulse_text, pulse_text)

            if self.pulse_last_result.rate is not None:
                upload_rate = self.pulse_last_result.rate.bytes_sent_per_second
                download_rate = self.pulse_last_result.rate.bytes_recv_per_second
                outbound_text = ""
                if (
                    self.pulse_last_result.outbound_summary is not None
                    and self.pulse_last_result.outbound_summary.available
                ):
                    outbound_text = f" | Outbound: {self.pulse_last_result.outbound_summary.total_connections}"

                self.pulse_status_label.configure(
                    text=(
                        f"Up: {upload_rate:.0f} B/s | "
                        f"Down: {download_rate:.0f} B/s | "
                        f"History: {self.pulse_last_result.history_count}"
                        f"{outbound_text}"
                    )
                )

                severity_values = {
                    (getattr(item, "severity", "info") or "info").lower()
                    for item in self.pulse_last_result.findings
                }
                if "high" in severity_values:
                    status_text = "Attention needed"
                    status_color = "#ef4444"
                elif "warning" in severity_values:
                    status_text = "Elevated"
                    status_color = "#f59e0b"
                elif "low" in severity_values:
                    status_text = "Review"
                    status_color = "#fbbf24"
                else:
                    status_text = "Normal"
                    status_color = "#22c55e"

                try:
                    self.pulse_summary_status_label.configure(
                        text=(
                            f"{status_text}\n"
                            f"{len(self.pulse_last_result.findings)} finding(s) | "
                            f"{self.pulse_last_result.history_count} history sample(s)"
                        ),
                        text_color=status_color,
                    )
                    self.pulse_summary_rate_label.configure(
                        text=(
                            f"Upload: {upload_rate:.0f} B/s\n"
                            f"Download: {download_rate:.0f} B/s\n"
                            f"Sample: {self.pulse_last_result.rate.duration_seconds:.1f}s"
                        )
                    )
                    if (
                        self.pulse_last_result.outbound_summary is not None
                        and self.pulse_last_result.outbound_summary.available
                    ):
                        self.pulse_summary_outbound_label.configure(
                            text=(
                                f"{self.pulse_last_result.outbound_summary.total_connections} connection(s)\n"
                                f"{self.pulse_last_result.outbound_summary.public_connections} public | "
                                f"{self.pulse_last_result.outbound_summary.private_or_local_connections} private/local"
                            )
                        )
                    elif self.pulse_last_result.outbound_summary is not None:
                        self.pulse_summary_outbound_label.configure(
                            text="Unavailable\nCheck permissions or psutil."
                        )
                    else:
                        self.pulse_summary_outbound_label.configure(text="Not requested.")
                except Exception:
                    pass
            else:
                self.pulse_status_label.configure(
                    text=f"Findings: {len(self.pulse_last_result.findings)}"
                )

        if getattr(self, "pulse_last_result", None) is None and not self.settings.get("run_pulse_in_full_check", True):
            self.pulse_status_label.configure(text="Skipped by Settings")

        if not self.settings.get("enable_plugins", True) or not self.settings.get("run_plugins_in_full_check", True):
            set_colored_textbox(self.plugins_result_text, "Plugins skipped by Settings.")
        else:
            set_colored_textbox(self.plugins_result_text, plugin_results_to_text(self.plugin_results))

        if self.changes:
            summary = summarize_findings(self.changes)
            self.changes_summary_label.configure(
                text=(
                    f"Total {summary['total']} | "
                    f"High {summary['high']} | "
                    f"Warn {summary['warning']} | "
                    f"Info {summary['info']}"
                )
            )

        if self.exposures:
            self.exposure_status_label.configure(
                text=exposure_summary_sentence(self.exposures)
            )

        if self.diagnostics:
            self.diagnostics_status_label.configure(
                text=f"Status: {self.diagnostics[-1].status}"
            )

        self.update_dashboard()
        self._update_full_check_overlay("Complete.", 11, 11)
        self._hide_full_check_overlay()
        self.set_status("Full check complete, including profiles, neighborhood, and pulse.")
        self.show_section("Dashboard")

    # ========================================================
    # Reports
    # ========================================================

    def _selected_report_format(self) -> str:
        """
        Return the selected report format as a lowercase key.
        """

        try:
            value = self.report_format_choice.get()
        except Exception:
            value = "Markdown"

        value = str(value or "Markdown").strip().lower()

        if value in {"json", "text", "markdown"}:
            return value

        if value == "txt":
            return "text"

        if value == "md":
            return "markdown"

        return "markdown"

    def _report_title(self) -> str:
        """
        Return the user-entered report title with a safe fallback.
        """

        try:
            title = self.report_title_entry.get().strip()
        except Exception:
            title = ""

        return title or "ClearNet Report"

    def _report_option_enabled(self, name: str, default: bool = True) -> bool:
        """
        Read a report section checkbox safely.
        """

        variable = getattr(self, name, None)

        if variable is None:
            return default

        try:
            return bool(variable.get())
        except Exception:
            return default

    def build_report_bundle_from_options(self):
        """
        Build a report bundle using the current report-builder section choices.
        """

        if self._report_option_enabled("report_include_system_var", True):
            if getattr(self, "system_network_status", None) is None:
                try:
                    snapshot = self.current_snapshot or get_latest_snapshot()
                    self.system_network_status = collect_system_network_status(snapshot=snapshot, runtime_settings=self._system_runtime_settings())
                    if hasattr(self, "system_text"):
                        self._render_system_cards(self.system_network_status)
                        set_colored_textbox(
                            self.system_text,
                            system_status_to_text(self.system_network_status),
                        )
                        self.system_status_label.configure(
                            text=f"Collected: {getattr(self.system_network_status, 'collected_at', 'now')}"
                        )
                except Exception:
                    pass

        include_notes = self._report_option_enabled("report_include_notes_var", True)

        notes = [
            "This report was generated from the current ClearNet GUI state.",
            "Findings are defensive awareness notes, not proof of compromise.",
        ] if include_notes else []

        return create_report_bundle(
            title=self._report_title(),
            current_snapshot=self.current_snapshot
            if self._report_option_enabled("report_include_current_snapshot_var", True)
            else None,
            previous_snapshot=self.previous_snapshot
            if self._report_option_enabled("report_include_previous_snapshot_var", True)
            else None,
            changes=self.changes
            if self._report_option_enabled("report_include_changes_var", True)
            else [],
            exposures=self.exposures
            if self._report_option_enabled("report_include_exposure_var", True)
            else [],
            diagnostics=self.diagnostics
            if self._report_option_enabled("report_include_diagnostics_var", True)
            else [],
            plugin_results=self.plugin_results
            if self._report_option_enabled("report_include_plugins_var", True)
            else [],
            system_status=(
                self.system_network_status.to_dict()
                if self._report_option_enabled("report_include_system_var", True)
                and getattr(self, "system_network_status", None) is not None
                and hasattr(self.system_network_status, "to_dict")
                else None
            ),
            notes=notes,
        )

    def _generate_report_content(self, bundle: Any, format_name: Optional[str] = None) -> str:
        """
        Generate report content for the selected format.
        """

        format_key = (format_name or self._selected_report_format()).lower()

        if format_key == "json":
            return generate_json_report(bundle)

        if format_key == "text":
            return generate_text_report(bundle)

        return generate_markdown_report(bundle)

    def update_report_summary(self) -> None:
        """
        Refresh the report summary card based on current app state and selected sections.
        """

        if not hasattr(self, "report_summary_label"):
            return

        included: List[str] = []

        if self._report_option_enabled("report_include_current_snapshot_var", True):
            included.append("current snapshot" if self.current_snapshot else "current snapshot: none loaded")
        if self._report_option_enabled("report_include_previous_snapshot_var", True):
            included.append("previous snapshot" if self.previous_snapshot else "previous snapshot: none loaded")
        if self._report_option_enabled("report_include_changes_var", True):
            included.append(f"changes: {len(self.changes)}")
        if self._report_option_enabled("report_include_exposure_var", True):
            included.append(f"exposure: {len(self.exposures)}")
        if self._report_option_enabled("report_include_diagnostics_var", True):
            included.append(f"diagnostics: {len(self.diagnostics)}")
        if self._report_option_enabled("report_include_system_var", True):
            included.append(
                "system status"
                if getattr(self, "system_network_status", None) is not None
                else "system status: not collected yet"
            )
        if self._report_option_enabled("report_include_plugins_var", True):
            included.append(f"plugins: {len(self.plugin_results)}")
        if self._report_option_enabled("report_include_notes_var", True):
            included.append("notes")

        if not included:
            included_text = "No sections selected."
        else:
            included_text = ", ".join(included)

        try:
            format_text = self.report_format_choice.get()
        except Exception:
            format_text = "Markdown"

        self.report_summary_label.configure(
            text=(
                f"Format: {format_text}\n"
                f"Included sections: {included_text}\n"
                "Use Preview to inspect before saving. Save All writes Markdown, text, and JSON using the same selected sections."
            )
        )

    def preview_selected_report_clicked(self) -> None:
        bundle = self.build_report_bundle_from_options()
        format_key = self._selected_report_format()
        content = self._generate_report_content(bundle, format_key)
        set_report_textbox(self.report_text, content)
        self.update_report_summary()
        self.report_status_label.configure(text=f"{format_key.title()} preview generated.")
        self.show_section("Reports")

    def preview_markdown_report_clicked(self) -> None:
        if hasattr(self, "report_format_choice"):
            self.report_format_choice.set({
            "markdown": "Markdown",
            "text": "Text",
            "json": "JSON",
        }.get(str(self.settings.get("default_report_format", "markdown")).lower(), "Markdown"))
        self.preview_selected_report_clicked()

    def preview_text_report_clicked(self) -> None:
        if hasattr(self, "report_format_choice"):
            self.report_format_choice.set("Text")
        self.preview_selected_report_clicked()

    def save_report_clicked(self) -> None:
        bundle = self.build_report_bundle_from_options()
        format_key = self._selected_report_format()

        if format_key == "json":
            path = save_json_report(bundle)
        elif format_key == "text":
            path = save_text_report(bundle)
        else:
            path = save_markdown_report(bundle)

        content = self._generate_report_content(bundle, format_key)
        set_report_textbox(self.report_text, content)

        self.update_report_summary()
        self.report_status_label.configure(text=f"Saved {format_key}: {path.name}")
        self.set_status(f"Report saved: {path}")
        if bool(self.settings.get("open_reports_folder_after_save", False)):
            self.open_reports_folder()
        self.show_section("Reports")

    def save_all_reports_clicked(self) -> None:
        bundle = self.build_report_bundle_from_options()
        paths = save_all_report_formats(bundle)

        lines = ["Reports saved", "=" * 60, ""]
        for report_type, path in paths.items():
            lines.append(f"{report_type.title()}: {path}")

        set_colored_textbox(self.report_text, "\n".join(lines))
        self.update_report_summary()
        self.report_status_label.configure(text="All selected report formats saved.")
        self.set_status("All report formats saved.")
        if bool(self.settings.get("open_reports_folder_after_save", False)):
            self.open_reports_folder()
        self.show_section("Reports")

    def copy_report_preview_clicked(self) -> None:
        """
        Copy the current report preview to the clipboard.
        """

        try:
            self.report_text.configure(state="normal")
            content = self.report_text.get("1.0", "end-1c")
            self.report_text.configure(state="disabled")
        except Exception:
            content = ""

        if not content:
            self.set_status("No report preview to copy.")
            return

        try:
            self.clipboard_clear()
            self.clipboard_append(content)
            self.set_status("Report preview copied.")
            self.report_status_label.configure(text="Preview copied to clipboard.")
        except Exception as exc:
            self.show_error("Copy Error", str(exc))

    def load_previous_snapshot_clicked(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Select previous ClearNet snapshot",
            initialdir=str(SNAPSHOT_DIR),
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )

        if not file_path:
            return

        snapshot = load_snapshot(file_path)

        if snapshot is None:
            self.show_error("Snapshot Error", "Could not load selected snapshot.")
            return

        self.previous_snapshot = snapshot
        self.set_status(f"Loaded previous snapshot: {Path(file_path).name}")
        self.compare_latest_clicked()


    def open_folder_safe(self, path: Path) -> None:
        try:
            ensure_app_dirs()
            open_folder(path)
            self.set_status(f"Opened folder: {path}")
        except Exception as exc:
            self.show_error("Open Folder", str(exc))

    def clear_folder_clicked(self, folder: Path, label: str) -> None:
        try:
            folder.mkdir(parents=True, exist_ok=True)
            removed = 0
            for item in folder.iterdir():
                if item.is_file():
                    item.unlink()
                    removed += 1
            self.set_status(f"Cleared {removed} {label} file(s).")
            self.show_info("Maintenance", f"Cleared {removed} {label} file(s).")
        except Exception as exc:
            self.show_error("Maintenance", str(exc))

    # ========================================================
    # Settings Actions
    # ========================================================

    def save_settings_clicked(self) -> None:
        self.settings["theme"] = self.theme_choice.get()
        self.settings["clearnet_mode"] = self.clearnet_mode_choice.get()

        self.settings["check_public_ip"] = bool(self.public_ip_var.get())
        self.settings["enable_system_speed_test"] = bool(self.system_speed_test_var.get())
        self.settings["include_speed_test_in_full_check"] = bool(self.full_check_speed_test_var.get())

        self.settings["include_listening_ports_in_snapshot"] = bool(self.include_ports_var.get())
        self.settings["auto_snapshot_on_start"] = bool(self.auto_snapshot_var.get())
        self.settings["save_snapshot_on_exit"] = bool(self.save_snapshot_exit_var.get())
        self.settings["max_snapshots_to_keep"] = self._settings_entry_int(self.max_snapshots_entry, 100, 1, 10000)

        self.settings["output_font_size"] = self.output_font_size

        ping_target = self.external_ip_entry.get().strip() or "google.com"
        self.settings["default_ping_target"] = ping_target
        self.settings["default_external_test_ip"] = ping_target
        self.settings["default_dns_test_domain"] = self.dns_domain_entry.get().strip() or "example.com"
        self.settings["default_ping_count"] = self._settings_entry_int(self.ping_count_entry, 4, 1, 20)
        self.settings["default_ping_timeout_seconds"] = self._settings_entry_int(self.ping_timeout_entry, 3, 1, 30)
        self.settings["include_traceroute_in_full_check"] = bool(self.include_traceroute_var.get())

        self.settings["run_profiles_in_full_check"] = bool(self.full_check_profiles_var.get())
        self.settings["run_neighborhood_in_full_check"] = bool(self.full_check_neighborhood_var.get())
        self.settings["run_pulse_in_full_check"] = bool(self.full_check_pulse_var.get())
        self.settings["run_plugins_in_full_check"] = bool(self.full_check_plugins_var.get())

        self.settings["pulse_default_sample_seconds"] = self._settings_entry_int(
            self.pulse_default_seconds_entry,
            DEFAULT_SAMPLE_SECONDS,
            1,
            120,
        )
        self.settings["pulse_include_outbound"] = bool(self.pulse_include_outbound_default_var.get())
        self.settings["pulse_save_history"] = bool(self.pulse_save_history_var.get())

        fmt = self.default_report_format_choice.get().strip().lower()
        self.settings["default_report_format"] = {"markdown": "markdown", "text": "text", "json": "json"}.get(fmt, "markdown")
        self.settings["open_reports_folder_after_save"] = bool(self.open_reports_after_save_var.get())

        self.settings["enable_plugins"] = bool(self.enable_plugins_var.get())
        self.settings["plugin_timeout_seconds"] = self._settings_entry_int(self.plugin_timeout_entry, 30, 1, 300)

        save_settings(self.settings)
        ctk.set_appearance_mode(self.settings["theme"])

        try:
            self.pulse_seconds_entry.delete(0, "end")
            self.pulse_seconds_entry.insert(0, str(self.settings["pulse_default_sample_seconds"]))
            self.pulse_outbound_var.set(bool(self.settings["pulse_include_outbound"]))
        except Exception:
            pass

        try:
            if hasattr(self, "report_format_choice"):
                self.report_format_choice.set({"markdown": "Markdown", "text": "Text", "json": "JSON"}.get(self.settings["default_report_format"], "Markdown"))
        except Exception:
            pass

        self.show_info("Settings Saved", "Settings saved successfully.")
        self.set_status("Settings saved.")

    def reload_settings_clicked(self) -> None:
        self.settings = load_settings()

        self.theme_choice.set(str(self.settings.get("theme", "dark")))
        self.set_output_font_size(self.settings.get("output_font_size", DEFAULT_OUTPUT_FONT_SIZE), save=False)

        self.clearnet_mode_choice.set(str(self.settings.get("clearnet_mode", "Balanced")))
        self.public_ip_var.set(bool(self.settings.get("check_public_ip", False)))
        self.system_speed_test_var.set(bool(self.settings.get("enable_system_speed_test", False)))
        self.full_check_speed_test_var.set(bool(self.settings.get("include_speed_test_in_full_check", False)))

        self.include_ports_var.set(bool(self.settings.get("include_listening_ports_in_snapshot", True)))
        self.auto_snapshot_var.set(bool(self.settings.get("auto_snapshot_on_start", True)))
        self.save_snapshot_exit_var.set(bool(self.settings.get("save_snapshot_on_exit", False)))

        self.max_snapshots_entry.delete(0, "end")
        self.max_snapshots_entry.insert(0, str(self.settings.get("max_snapshots_to_keep", 100)))

        self.external_ip_entry.delete(0, "end")
        ping_target = self.settings.get("default_ping_target") or self.settings.get("default_external_test_ip") or "google.com"
        self.external_ip_entry.insert(0, str(ping_target))

        self.dns_domain_entry.delete(0, "end")
        self.dns_domain_entry.insert(0, str(self.settings.get("default_dns_test_domain", "example.com")))

        self.ping_count_entry.delete(0, "end")
        self.ping_count_entry.insert(0, str(self.settings.get("default_ping_count", 4)))

        self.ping_timeout_entry.delete(0, "end")
        self.ping_timeout_entry.insert(0, str(self.settings.get("default_ping_timeout_seconds", 3)))

        self.include_traceroute_var.set(bool(self.settings.get("include_traceroute_in_full_check", True)))

        self.full_check_profiles_var.set(bool(self.settings.get("run_profiles_in_full_check", True)))
        self.full_check_neighborhood_var.set(bool(self.settings.get("run_neighborhood_in_full_check", True)))
        self.full_check_pulse_var.set(bool(self.settings.get("run_pulse_in_full_check", True)))
        self.full_check_plugins_var.set(bool(self.settings.get("run_plugins_in_full_check", True)))

        self.pulse_default_seconds_entry.delete(0, "end")
        self.pulse_default_seconds_entry.insert(0, str(self.settings.get("pulse_default_sample_seconds", DEFAULT_SAMPLE_SECONDS)))
        self.pulse_include_outbound_default_var.set(bool(self.settings.get("pulse_include_outbound", True)))
        self.pulse_save_history_var.set(bool(self.settings.get("pulse_save_history", True)))

        default_format = str(self.settings.get("default_report_format", "markdown")).lower()
        self.default_report_format_choice.set({"markdown": "Markdown", "text": "Text", "json": "JSON"}.get(default_format, "Markdown"))
        self.open_reports_after_save_var.set(bool(self.settings.get("open_reports_folder_after_save", False)))

        self.enable_plugins_var.set(bool(self.settings.get("enable_plugins", True)))
        self.plugin_timeout_entry.delete(0, "end")
        self.plugin_timeout_entry.insert(0, str(self.settings.get("plugin_timeout_seconds", 30)))

        self.set_status("Settings reloaded.")

    # ========================================================
    # Profiles Actions
    # ========================================================

    def run_profiles_evaluation(self) -> None:
        def task() -> None:
            snapshot = self.ensure_snapshot()
            result = evaluate_current_network_profile(snapshot=snapshot, auto_save_seen=True)
            text = network_profile_result_to_text(result)

            def finish() -> None:
                set_colored_textbox(self.profiles_text, text)

                profile_name = "Unknown"
                trust_label = "unknown"

                if result.matched_profile:
                    profile_name = result.matched_profile.display_name or result.matched_profile.profile_id
                    trust_label = result.matched_profile.trust_label

                self.profiles_status_label.configure(
                    text=f"Matched: {profile_name} | Trust: {trust_label}"
                )

                self.set_status("Network profile evaluation complete.")
                self.show_section("Profiles")

            self.after(0, finish)

        self.run_threaded(task, "Evaluating current network profile.")

    def mark_current_network(self, trust_label: str) -> None:
        def task() -> None:
            snapshot = self.ensure_snapshot()

            profile, _profiles = upsert_current_network_profile(
                snapshot=snapshot,
                trust_label=trust_label,
                notes="Updated from ClearNet GUI.",
            )

            result = evaluate_current_network_profile(snapshot=snapshot, auto_save_seen=True)
            text = network_profile_result_to_text(result)

            def finish() -> None:
                set_colored_textbox(self.profiles_text, text)
                self.profiles_status_label.configure(
                    text=f"Marked: {profile.display_name or profile.profile_id} | Trust: {profile.trust_label}"
                )
                self.set_status(f"Network marked as {trust_label}.")
                self.show_section("Profiles")

            self.after(0, finish)

        self.run_threaded(task, f"Marking current network as {trust_label}.")

    def show_saved_profiles(self) -> None:
        profiles = load_network_profiles()
        text = profiles_list_to_text(profiles)

        set_colored_textbox(self.profiles_text, text)
        self.profiles_status_label.configure(text=f"Saved profiles: {len(profiles)}")
        self.set_status("Saved network profiles displayed.")
        self.show_section("Profiles")

    # ========================================================
    # Neighborhood Actions
    # ========================================================

    def run_neighborhood_check(self) -> None:
        def task() -> None:
            snapshot = self.ensure_snapshot()
            result = analyze_neighborhood(snapshot=snapshot, auto_save_seen=True)
            text = neighborhood_result_to_text(result)

            def finish() -> None:
                set_colored_textbox(self.neighborhood_text, text)
                self.neighborhood_status_label.configure(
                    text=(
                        f"Observed: {len(result.observed_devices)} | "
                        f"Findings: {len(result.findings)} | "
                        f"Gateway: {result.gateway_ip or 'unknown'}"
                    )
                )
                self.set_status("Neighborhood check complete.")
                self.show_section("Neighborhood")

            self.after(0, finish)

        self.run_threaded(task, "Checking network neighborhood.")

    def run_fresh_neighborhood_check(self) -> None:
        def task() -> None:
            self.current_snapshot = create_snapshot()
            save_snapshot(self.current_snapshot)

            result = analyze_neighborhood(snapshot=self.current_snapshot, auto_save_seen=True)
            text = neighborhood_result_to_text(result)

            def finish() -> None:
                set_colored_textbox(self.neighborhood_text, text)
                self.neighborhood_status_label.configure(
                    text=(
                        f"Observed: {len(result.observed_devices)} | "
                        f"Findings: {len(result.findings)} | "
                        f"Gateway: {result.gateway_ip or 'unknown'}"
                    )
                )
                self.update_dashboard()
                self.set_status("Fresh neighborhood check complete.")
                self.show_section("Neighborhood")

            self.after(0, finish)

        self.run_threaded(task, "Taking fresh snapshot and checking neighborhood.")

    def show_known_neighborhood_devices(self) -> None:
        text = known_devices_to_text()
        set_colored_textbox(self.neighborhood_text, text)
        self.neighborhood_status_label.configure(text="Known devices displayed.")
        self.set_status("Known neighborhood devices displayed.")
        self.show_section("Neighborhood")

    # ========================================================
    # Timeline Actions
    # ========================================================

    def run_timeline_build(self) -> None:
        def task() -> None:
            limit = parse_int_entry(self.timeline_limit_entry, default=50, minimum=1, maximum=5000)
            result = build_recent_timeline(limit=limit, include_snapshot_events=True)
            text = timeline_result_to_text(result, event_limit=300)

            def finish() -> None:
                self.timeline_last_result = result
                set_colored_textbox(self.timeline_text, text)
                self.timeline_status_label.configure(
                    text=f"Snapshots: {result.summary.snapshot_count} | Events: {result.summary.event_count}"
                )
                self.set_status("Timeline built.")
                self.show_section("Timeline")

            self.after(0, finish)

        self.run_threaded(task, "Building timeline from saved snapshots.")

    def run_port_history(self) -> None:
        def task() -> None:
            port = parse_int_entry(self.timeline_port_entry, default=0, minimum=0, maximum=65535)

            if port <= 0:
                text = "Enter a valid port number first."
                result = None
            else:
                result = self.timeline_last_result

                if result is None:
                    limit = parse_int_entry(
                        self.timeline_limit_entry, default=50, minimum=1, maximum=5000
                    )
                    result = build_recent_timeline(limit=limit, include_snapshot_events=True)

                text = port_history_to_text(result.events, port)

            def finish() -> None:
                set_colored_textbox(self.timeline_text, text)
                if result is not None:
                    self.timeline_last_result = result
                self.timeline_status_label.configure(
                    text=f"Port history: {port}" if port > 0 else "Invalid port"
                )
                self.set_status("Port history displayed.")
                self.show_section("Timeline")

            self.after(0, finish)

        self.run_threaded(task, "Building port history.")

    # ========================================================
    # Pulse Actions
    # ========================================================

    def run_pulse_gui_check(self) -> None:
        self._run_pulse_with_options(idle_check=False)

    def run_pulse_idle_check(self) -> None:
        self._run_pulse_with_options(idle_check=True)

    def _run_pulse_with_options(self, idle_check: bool = False) -> None:
        def task() -> None:
            seconds = parse_int_entry(
                self.pulse_seconds_entry,
                default=DEFAULT_SAMPLE_SECONDS,
                minimum=1,
                maximum=120,
            )

            if idle_check:
                seconds = max(seconds, 30)

            include_outbound = True
            try:
                include_outbound = bool(self.pulse_outbound_var.get())
            except Exception:
                include_outbound = True

            result = run_pulse_check(
                duration_seconds=seconds,
                save_history=True,
                include_outbound=include_outbound,
            )

            detail_limit: Optional[int]
            detail_choice = "Smart list"
            try:
                detail_choice = str(self.pulse_connection_detail_choice.get())
            except Exception:
                detail_choice = "Smart list"

            if detail_choice == "Full list":
                detail_limit = None
            elif detail_choice == "Summary only":
                detail_limit = 0
            else:
                detail_limit = 12

            text = pulse_result_to_text(result, outbound_detail_limit=detail_limit)

            if idle_check:
                text += (
                    "\n\nIdle Check Note\n"
                    "============================================================\n"
                    "This sample was treated as an idle/background check. Close obvious "
                    "downloads, streams, syncs, or updates first when you want a cleaner "
                    "background-traffic reading."
                )

            def finish() -> None:
                set_colored_textbox(self.pulse_text, text)

                if result.rate is not None:
                    outbound_text = ""
                    if result.outbound_summary is not None and result.outbound_summary.available:
                        outbound_text = f" | Outbound: {result.outbound_summary.total_connections}"

                    upload_rate = result.rate.bytes_sent_per_second
                    download_rate = result.rate.bytes_recv_per_second
                    self.pulse_status_label.configure(
                        text=(
                            f"Up: {upload_rate:.0f} B/s | "
                            f"Down: {download_rate:.0f} B/s | "
                            f"History: {result.history_count}"
                            f"{outbound_text}"
                        )
                    )

                    severity_values = {(getattr(item, "severity", "info") or "info").lower() for item in result.findings}
                    if "high" in severity_values:
                        status_text = "Attention needed"
                        status_color = "#ef4444"
                    elif "warning" in severity_values:
                        status_text = "Elevated"
                        status_color = "#f59e0b"
                    elif "low" in severity_values:
                        status_text = "Review"
                        status_color = "#fbbf24"
                    else:
                        status_text = "Normal"
                        status_color = "#22c55e"

                    try:
                        self.pulse_summary_status_label.configure(
                            text=f"{status_text}\n{len(result.findings)} finding(s) | {result.history_count} history sample(s)",
                            text_color=status_color,
                        )
                        self.pulse_summary_rate_label.configure(
                            text=(
                                f"Upload: {upload_rate:.0f} B/s\n"
                                f"Download: {download_rate:.0f} B/s\n"
                                f"Sample: {result.rate.duration_seconds:.1f}s"
                            )
                        )
                        if result.outbound_summary is not None and result.outbound_summary.available:
                            self.pulse_summary_outbound_label.configure(
                                text=(
                                    f"{result.outbound_summary.total_connections} connection(s)\n"
                                    f"{result.outbound_summary.public_connections} public | "
                                    f"{result.outbound_summary.private_or_local_connections} private/local"
                                )
                            )
                        elif result.outbound_summary is not None:
                            self.pulse_summary_outbound_label.configure(text="Unavailable\nCheck permissions or psutil.")
                        else:
                            self.pulse_summary_outbound_label.configure(text="Not requested.")
                    except Exception:
                        pass
                else:
                    self.pulse_status_label.configure(text=f"Findings: {len(result.findings)}")

                self.set_status("Idle pulse check complete." if idle_check else "Pulse check complete.")
                self.show_section("Pulse")

            self.after(0, finish)

        self.run_threaded(task, "Running idle pulse check." if idle_check else "Running pulse check.")

    def show_pulse_history(self) -> None:
        history = load_pulse_history()
        text = pulse_history_to_text(history, limit=100)

        set_colored_textbox(self.pulse_text, text)
        self.pulse_status_label.configure(text=f"History samples: {len(history)}")
        self.set_status("Pulse history displayed.")
        self.show_section("Pulse")

    def clear_pulse_history_clicked(self) -> None:
        try:
            clear_pulse_history()
            text = (
                "Pulse History Cleared\n"
                "============================================================\n"
                "Saved pulse history has been cleared.\n\n"
                "Run new pulse checks to build a fresh baseline."
            )
            set_colored_textbox(self.pulse_text, text)
            self.pulse_status_label.configure(text="History cleared.")
            self.set_status("Pulse history cleared.")
            self.show_section("Pulse")

        except Exception as exc:
            self.show_error("Pulse Error", str(exc))

    # ========================================================
    # Folder Helpers
    # ========================================================

    def open_reports_folder(self) -> None:
        ensure_app_dirs()
        open_folder(REPORT_DIR)

    # ========================================================
    # Dialog Helpers
    # ========================================================

    def show_error(self, title: str, message: str) -> None:
        messagebox.showerror(title, message)

    def show_info(self, title: str, message: str) -> None:
        messagebox.showinfo(title, message)

    # ========================================================
    # Close
    # ========================================================

    def on_close(self) -> None:
        try:
            # Save the readable output setting, but avoid overwriting the saved
            # fallback window size with a temporary borderless fullscreen size.
            self.settings["output_font_size"] = self.output_font_size
            if not bool(getattr(self, "_fullscreen", False)):
                self.settings["window_width"] = self.winfo_width()
                self.settings["window_height"] = self.winfo_height()
            save_settings(self.settings)
        except Exception:
            pass

        self.destroy()


# ============================================================
# App Runner
# ============================================================

def run_app() -> None:
    require_customtkinter()
    app = ClearNetApp()
    app.mainloop()


# ============================================================
# Run
# ============================================================

if __name__ == "__main__":
    run_app()