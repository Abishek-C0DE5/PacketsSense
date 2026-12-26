"""Path resolution helpers supporting both source and PyInstaller frozen builds."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller bundle."""
    return bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))


def get_resource_root() -> Path:
    """Root directory containing bundled read-only assets (frontend/, default config/)."""
    if is_frozen():
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).resolve().parent.parent


def get_data_root() -> Path:
    """Writable directory for runtime data (database/, logs/, config/config.yaml)."""
    override = os.environ.get("PACKETSENSE_DATA_DIR", "").strip()
    if override:
        root = Path(override)
    elif is_frozen():
        base = os.environ.get("LOCALAPPDATA") or str(Path.home())
        root = Path(base) / "PacketSense"
    else:
        return Path(__file__).resolve().parent.parent

    (root / "database").mkdir(parents=True, exist_ok=True)
    (root / "logs").mkdir(parents=True, exist_ok=True)
    (root / "config").mkdir(parents=True, exist_ok=True)

    # Seed default config.yaml on first frozen run
    cfg_dst = root / "config" / "config.yaml"
    cfg_src = get_resource_root() / "config" / "config.yaml"
    if not cfg_dst.exists() and cfg_src.exists():
        shutil.copy2(cfg_src, cfg_dst)

    return root
