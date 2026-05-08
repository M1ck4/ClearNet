"""
ClearNet - main.py

Main launcher for ClearNet.

This file should stay small.

It prepares the app folders, checks optional dependencies, and starts the GUI.
The real work is handled by the modular files:

- config.py
- models.py
- snapshot_engine.py
- compare_engine.py
- diagnostics.py
- exposure.py
- plugin_manager.py
- report_engine.py
- gui.py
"""

from __future__ import annotations

import sys
import traceback
from tkinter import messagebox

from config import (
    APP_NAME,
    APP_VERSION,
    ensure_app_dirs,
    is_supported_platform,
    get_platform_label,
)


# ============================================================
# Dependency Checks
# ============================================================

def check_dependencies() -> list[str]:
    """
    Check for important optional dependencies.

    Returns a list of missing packages.

    ClearNet can technically run some parts without psutil or requests,
    but the GUI expects customtkinter, and the snapshot/exposure features
    are much better with psutil.
    """

    missing: list[str] = []

    try:
        import customtkinter  # noqa: F401
    except ImportError:
        missing.append("customtkinter")

    try:
        import psutil  # noqa: F401
    except ImportError:
        missing.append("psutil")

    # requests is optional because public IP checking is off by default.
    # Still useful to mention if missing.
    try:
        import requests  # noqa: F401
    except ImportError:
        missing.append("requests")

    return missing


def dependency_message(missing: list[str]) -> str:
    """
    Build a readable dependency message.
    """

    if not missing:
        return ""

    install_command = "pip install " + " ".join(missing)

    return (
        "ClearNet is missing required or recommended Python packages.\n\n"
        f"Missing:\n- " + "\n- ".join(missing) + "\n\n"
        "Install them with:\n\n"
        f"{install_command}\n"
    )


# ============================================================
# Startup
# ============================================================

def print_startup_banner() -> None:
    """
    Print a small startup banner to the terminal.
    """

    print("=" * 60)
    print(f"{APP_NAME} {APP_VERSION}")
    print("Defensive network awareness and change tracking")
    print("=" * 60)
    print(f"Platform: {get_platform_label()}")
    print()


def start_gui() -> None:
    """
    Start the ClearNet GUI.
    """

    from gui import run_app

    run_app()


def main() -> None:
    """
    Main entry point.
    """

    print_startup_banner()

    ensure_app_dirs()

    if not is_supported_platform():
        print(
            "Warning: This platform is not officially supported yet. "
            "Some features may not work."
        )

    missing = check_dependencies()

    # customtkinter is required for the GUI.
    # psutil and requests are recommended, but for the first GUI app it is
    # cleaner to ask the user to install them all.
    if missing:
        msg = dependency_message(missing)
        print(msg)

        try:
            messagebox.showerror("Missing Dependencies", msg)
        except Exception:
            pass

        sys.exit(1)

    try:
        start_gui()

    except Exception as exc:
        error_text = (
            f"ClearNet encountered an error:\n\n{exc}\n\n"
            "Traceback:\n\n"
            f"{traceback.format_exc()}"
        )

        print(error_text)

        try:
            messagebox.showerror("ClearNet Error", error_text)
        except Exception:
            pass

        sys.exit(1)


# ============================================================
# Run
# ============================================================

if __name__ == "__main__":
    main()