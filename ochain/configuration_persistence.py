from __future__ import annotations

from . import logging_setup

import configparser
import os
from typing import Any, Dict

from .banner import banner
from .constants_enumerations import CONFIG_FILE, LOG_FILE, REPORT_DIR
from .data_classes import clear_screen, err, nfo, ok, print_header, row

def load_config() -> Dict[str, Any]:
    cfg_path = abs_path(CONFIG_FILE)
    defaults: Dict[str, Any] = {
        "default_profile": "normal",
        "default_cidr":    "192.168.1.0/24",
        "default_ports":   "22 445 3389 135 139 5985 80 443",
        "report_formats":  "json html csv",
        "log_enabled":     "true",
        "log_path":        abs_path(LOG_FILE),
        "report_dir":      abs_path(REPORT_DIR),
    }
    if not os.path.exists(cfg_path):
        return defaults
    try:
        cp = configparser.ConfigParser()
        cp.read(cfg_path)
        if cp.has_section("ochain"):
            for k in defaults:
                if cp.has_option("ochain", k):
                    defaults[k] = cp.get("ochain", k)
    except Exception:
        pass
    return defaults


def save_config(cfg: Dict[str, Any]):
    cfg_path = abs_path(CONFIG_FILE)
    cp = configparser.ConfigParser()
    cp["ochain"] = {k: str(v) for k, v in cfg.items()}
    try:
        with open(cfg_path, "w") as f:
            cp.write(f)
        ok(f"Config saved → {cfg_path}")
    except Exception as e:
        err(f"Could not save config: {e}")


def config_interactive():
    clear_screen(); banner()
    print_header("Configuration")
    cfg = load_config()
    print()
    nfo("Current configuration:")
    for k, v in cfg.items():
        row(k, v, width=22)
    print()
    if _prompt_bool("Edit configuration?", False):
        cfg["default_profile"] = _prompt("Default profile (stealth/normal/noisy)",
                                         cfg["default_profile"])
        cfg["default_cidr"]    = _prompt("Default network CIDR", cfg["default_cidr"])
        cfg["default_ports"]   = _prompt("Default ports", cfg["default_ports"])
        cfg["report_formats"]  = _prompt("Report formats (json html csv xml)",
                                         cfg["report_formats"])

        # ── Storage paths ─────────────────────────────────────────────────────
        print()
        nfo("Storage paths (press Enter to keep current):")
        new_report_dir = _prompt("Reports output directory", cfg.get("report_dir", abs_path(REPORT_DIR)))
        new_report_dir = os.path.expanduser(new_report_dir.strip())
        if new_report_dir:
            try:
                os.makedirs(new_report_dir, exist_ok=True)
                cfg["report_dir"] = os.path.abspath(new_report_dir)
                ok(f"Reports directory set → {cfg['report_dir']}")
            except Exception as e:
                err(f"Cannot create directory: {e} — keeping current path")

        log_en = _prompt_bool("Enable file logging?",
                              cfg.get("log_enabled","true").lower() == "true")
        cfg["log_enabled"] = str(log_en).lower()

        if log_en:
            new_log_path = _prompt("Log file path", cfg.get("log_path", abs_path(LOG_FILE)))
            new_log_path = os.path.expanduser(new_log_path.strip())
            if new_log_path:
                try:
                    os.makedirs(os.path.dirname(os.path.abspath(new_log_path)) or ".", exist_ok=True)
                    cfg["log_path"] = os.path.abspath(new_log_path)
                    ok(f"Log file set → {cfg['log_path']}")
                except Exception as e:
                    err(f"Cannot set log path: {e} — keeping current path")

        save_config(cfg)



import sys
from datetime import datetime
from typing import Callable, List, Optional, Tuple

from .constants_enumerations import PROFILES, REPORT_DIR
from .data_classes import SimState
from .terminal_colors_styles import C, color
from .data_classes import TERM_WIDTH, err, nfo, print_header, warn

def abs_path(*parts: str) -> str:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, *parts)


def _new_state(profile: str, timeline: bool = False, quiet: bool = False) -> SimState:
    state = SimState(profile=profile, quiet=quiet)
    if timeline:
        _cfg    = load_config()
        out_dir = _cfg.get("report_dir", abs_path(REPORT_DIR))
        os.makedirs(out_dir, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        state.timeline_path = os.path.join(
            out_dir, f"ochain_timeline_{state.session_id}_{ts}.jsonl"
        )
    return state


def _prompt(label: str, default: str = "", validator: Optional[Callable] = None) -> str:
    hint = color(f" [{default}]", C.DIM) if default else ""
    while True:
        val = input(color("  [»] ", C.YELLOW) + color(f"{label}{hint}: ", C.WHITE)).strip()
        result = val if val else default
        if validator:
            try:
                validator(result)
            except (ValueError, SystemExit) as e:
                err(str(e))
                continue
        return result


def _prompt_int(label: str, default: int, lo: int = 1, hi: int = 65535) -> int:
    raw = _prompt(label, str(default))
    try:
        v = int(raw)
        return max(lo, min(hi, v))
    except ValueError:
        return default


def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    raw = input(color("  [»] ", C.YELLOW) +
                color(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")


def _prompt_profile() -> str:
    print()
    print(color("  ┌─ Execution Profile", C.YELLOW, C.BOLD))
    for num, (name, cfg) in enumerate(PROFILES.items()):
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"[{num}]", C.CYAN) + "  " +
              color(name.ljust(10), C.WHITE) +
              color("─ " + cfg["description"], C.DIM))
    print()
    raw = _prompt("Select profile (0/1/2 or name)", "1")
    mapping = {"0": "stealth", "1": "normal", "2": "noisy"}
    mapping.update({k: k for k in PROFILES})
    return mapping.get(raw.lower(), "normal")


def _prompt_formats() -> List[str]:
    print()
    print(color("  Report formats (space-separated): json html csv xml", C.DIM))
    raw = _prompt("Formats", "json html csv")
    return [f.strip().lower() for f in raw.split() if f.strip()]


def _permission_check() -> bool:
    print()
    print(color("─" * TERM_WIDTH, C.YELLOW))
    warn("AUTHORIZATION REQUIRED — READ CAREFULLY")
    nfo("This simulation must ONLY be run on systems and networks you own")
    nfo("or have explicit written permission from the owner to test.")
    nfo("Unauthorized use is illegal and unethical.")
    print(color("─" * TERM_WIDTH, C.YELLOW))
    print()
    ack = input(color("  [»] ", C.YELLOW) +
                color("I have explicit written permission to test this environment [y/N]: ",
                      C.WHITE)).strip().lower()
    if ack not in ("y", "yes"):
        return False
    operator = input(color("  [»] ", C.YELLOW) +
                     color("Operator name or initials (for report): ", C.WHITE)).strip()
    return operator, True


def _run_permission_check() -> Tuple[str, bool]:
    result = _permission_check()
    if result is False:
        return "", False
    if isinstance(result, tuple):
        return result
    return "", False


def _run_header(title: str, mitre: str = ""):
    sub = f"MITRE: {mitre}" if mitre else "Authorized purple team / defensive use only."
    print_header(title, sub)
