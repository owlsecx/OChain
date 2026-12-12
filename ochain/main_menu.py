from __future__ import annotations

from . import logging_setup

import platform
import socket
import sys
import time
import traceback
from typing import Callable, Dict

from .banner import banner
from .configuration_persistence import config_interactive, load_config
from .constants_enumerations import ExitCode, LOG_FILE, VERSION, WEBSITE
from .event_logging_engine import _current_user
from .help import show_help
from .configuration_persistence import abs_path
from .interactive_module_launchers import module_credentials_interactive, module_full_interactive, module_lateral_interactive, module_obfuscation_interactive, module_privesc_interactive, module_scan_interactive, module_shares_interactive, module_ssh_interactive, module_wmi_interactive
from .logging_setup import _flog, setup_file_logger
from .terminal_colors_styles import C, color
from .data_classes import _divider, clear_screen, err, now_str, pause, warn

def main_menu():
    cfg = load_config()
    if cfg.get("log_enabled", "true").lower() == "true":
        setup_file_logger(cfg.get("log_path", abs_path(LOG_FILE)))

    _flog("info", f"OChain {VERSION} started", user=_current_user(),
          platform=platform.platform())

    while True:
        clear_screen()
        banner()

        print(color(f"  {now_str()}  |  Host: {socket.gethostname()}  |  User: {_current_user()}", C.DIM))
        print()
        warn("Authorized defensive / purple team use only — owlsec.org")
        print()

        menu_items = [
            ("1", "Network Scan          ", "TCP connectivity + banners + DNS   [T1046]",     C.GREEN),
            ("2", "Credential Indicators ", "Exposure indicators (no auth)      [T1078/T1110]",C.GREEN),
            ("3", "Execution Discovery   ", "Sys info, processes, crons, startup[T1059/T1082]",C.CYAN),
            ("4", "SSH Exposure          ", "Keys, configs, sshd, known_hosts   [T1021.004]",  C.CYAN),
            ("5", "Obfuscation Artifact  ", "Multi-layer benign artifact        [T1027]",      C.CYAN),
            ("6", "Lateral Movement      ", "SMB/SSH/RDP/WinRM connectivity     [T1021]",      C.MAGENTA),
            ("7", "Privilege Escalation  ", "Sudo, SUID, world-writable, ctr.   [T1548]",      C.MAGENTA),
            ("8", "Share Discovery       ", "NFS/SMB exports, mounts            [T1135]",      C.PURPLE),
            ("9", "Full Chain            ", "All 8 phases in sequence",                        C.ORANGE),
        ]

        for num, name, desc, clr in menu_items:
            print("  " + color(f"[{num}]", clr, C.BOLD) + "  " +
                  color(name, C.WHITE) + color("─ " + desc, C.DIM))

        print()
        print(color("  [C]", C.TEAL)   + color("  Configuration    ", C.WHITE) + color("─ Edit defaults & logging", C.DIM))
        print(color("  [H]", C.YELLOW) + color("  Help             ", C.WHITE) + color("─ All modules, MITRE, profiles", C.DIM))
        print(color("  [0]", C.RED)    + color("  Exit", C.WHITE))
        print()
        _divider()

        choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()

        dispatch: Dict[str, Callable] = {
            "1": module_scan_interactive,
            "2": module_credentials_interactive,
            "3": module_wmi_interactive,
            "4": module_ssh_interactive,
            "5": module_obfuscation_interactive,
            "6": module_lateral_interactive,
            "7": module_privesc_interactive,
            "8": module_shares_interactive,
            "9": module_full_interactive,
            "C": config_interactive,
        }

        if choice == "0":
            print(color(f"\n  [✔] Goodbye — {WEBSITE}  🦉\n", C.GREEN))
            _flog("info", "OChain exited cleanly")
            sys.exit(ExitCode.OK)
        elif choice == "H":
            clear_screen(); banner(); show_help(); pause()
        elif choice in dispatch:
            try:
                dispatch[choice]()
            except KeyboardInterrupt:
                print()
                warn("Module interrupted.")
            except SystemExit as e:
                if str(e) not in ("0", "1", "2", "3", "4", ""):
                    err(f"Module exited: {e}")
            except Exception as e:
                err(f"Unexpected error in module: {e}")
                _flog("error", f"Module error: {traceback.format_exc()}")
            pause()
        else:
            err("Invalid option. Type H for help or 0 to exit.")
            time.sleep(0.8)
