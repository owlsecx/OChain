# -*- coding: utf-8 -*-
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║  Tool       : OChain — Advanced Propagation & BAS Simulation Engine     ║
# ║  Category   : ODefense / Purple Team / Threat Emulation                 ║
# ║  Purpose    : Propagation path discovery, MITRE ATT&CK coverage,        ║
# ║               credential exposure, lateral movement indicators,          ║
# ║               network segmentation validation & hardening advisories     ║
# ║  Developer  : khaled.s.haddad                                            ║
# ║  Website    : owlsec.org                                                 ║
# ║  Version    : v1.0                                                       ║
# ║  Year       : 2026                                                       ║
# ║                                                                          ║
# ║  SAFE SIMULATION ENGINE — READ BEFORE USE:                              ║
# ║  ▸ Non-destructive · Zero exploitation · Zero real authentication        ║
# ║  ▸ Private/loopback targets only (safety guards enforced)               ║
# ║  ▸ Requires explicit operator permission acknowledgement                 ║
# ║  ▸ All artifacts are benign, timestamped, and auto-cleaned               ║
# ║  ▸ Designed for Debian/Linux-based security OS environments              ║
# ╚══════════════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import configparser
import csv
import fcntl
import glob
import grp
import hashlib
import ipaddress
import json
import logging
import os
import platform
import pwd
import queue
import random
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import traceback
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from contextlib import contextmanager
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum, auto
from pathlib import Path
from typing import (
    Any, Callable, Dict, Generator, Iterator,
    List, Optional, Set, Tuple, Union
)

# ══════════════════════════════════════════════════════════════════════════════
#   TERMINAL COLORS & STYLES
# ══════════════════════════════════════════════════════════════════════════════

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    PURPLE  = "\033[38;5;141m"
    TEAL    = "\033[38;5;45m"
    GRAY    = "\033[38;5;245m"
    UNDER   = "\033[4m"
    BLINK   = "\033[5m"
    INVERT  = "\033[7m"

_ANSI_RE = re.compile(r"\033\[[0-9;]*m")

def strip_ansi(s: str) -> str:
    return _ANSI_RE.sub("", s)

def color(text: Any, *clrs: str) -> str:
    return "".join(clrs) + str(text) + C.RESET

def supports_color() -> bool:
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

# ══════════════════════════════════════════════════════════════════════════════
#   BANNER
# ══════════════════════════════════════════════════════════════════════════════

def banner():
    print(color(r"""
  ██████╗  ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗
 ██╔═══██╗██╔════╝██║  ██║██╔══██╗██║████╗  ██║
 ██║   ██║██║     ███████║███████║██║██╔██╗ ██║
 ██║   ██║██║     ██╔══██║██╔══██║██║██║╚██╗██║
 ╚██████╔╝╚██████╗██║  ██║██║  ██║██║██║ ╚████║
  ╚═════╝  ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝
""", C.CYAN, C.BOLD))
    print(color(f"  Propagation Path Discovery & Host BAS Engine  {VERSION}", C.MAGENTA, C.BOLD))
    print(color("  Scan · Lateral Movement · Credentials · SSH · Obfuscation · MITRE", C.WHITE))
    print()
    print(color("  Developer : ", C.DIM) + color("khaled.s.haddad", C.CYAN) +
          color("   |   Website : ", C.DIM) + color("owlsec.org", C.CYAN) +
          color("   |   Platform : ", C.DIM) + color("Debian/Linux", C.GREEN))
    _divider()
    print()

# ══════════════════════════════════════════════════════════════════════════════
#   CONSTANTS & ENUMERATIONS
# ══════════════════════════════════════════════════════════════════════════════

APP_NAME    = "OChain"
VERSION     = "v1.1"
DEVELOPER   = "khaled.s.haddad"
WEBSITE     = "owlsec.org"
REPORT_DIR  = "ochain_reports"
LOG_FILE    = "ochain.log"
CONFIG_FILE = "ochain.cfg"

class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH     = "High"
    MEDIUM   = "Medium"
    LOW      = "Low"
    INFO     = "Info"

SEV_SCORE: Dict[str, int] = {
    "Critical": 95, "High": 70, "Medium": 35, "Low": 10, "Info": 2
}

SEV_CLR: Dict[str, str] = {
    "Critical": C.RED + C.BOLD,
    "High":     C.RED,
    "Medium":   C.ORANGE,
    "Low":      C.GREEN,
    "Info":     C.TEAL,
}

class ExitCode(int, Enum):
    OK           = 0
    GENERAL_ERR  = 1
    PERM_DENIED  = 2
    BAD_INPUT    = 3
    SAFETY_BLOCK = 4
    INTERRUPTED  = 130

# ── MITRE ATT&CK mapping ────────────────────────────────────────────────────

MITRE_MAP: Dict[str, Dict[str, str]] = {
    "scan":           {"technique": "T1046",  "tactic": "Discovery",          "name": "Network Service Discovery"},
    "remote_svc":     {"technique": "T1021",  "tactic": "Lateral Movement",   "name": "Remote Services"},
    "valid_accounts": {"technique": "T1078",  "tactic": "Defense Evasion",    "name": "Valid Accounts (Indicator)"},
    "bruteforce":     {"technique": "T1110",  "tactic": "Credential Access",  "name": "Brute Force (Indicator)"},
    "cmd":            {"technique": "T1059",  "tactic": "Execution",          "name": "Command Interpreter (Local)"},
    "obfuscation":    {"technique": "T1027",  "tactic": "Defense Evasion",    "name": "Obfuscated Files (Benign)"},
    "lateral_smb":    {"technique": "T1021.002","tactic":"Lateral Movement",  "name": "SMB/Windows Admin Shares"},
    "lateral_ssh":    {"technique": "T1021.004","tactic":"Lateral Movement",  "name": "SSH Lateral Movement"},
    "lateral_rdp":    {"technique": "T1021.001","tactic":"Lateral Movement",  "name": "RDP Lateral Movement"},
    "priv_files":     {"technique": "T1083",  "tactic": "Discovery",          "name": "File & Directory Discovery"},
    "net_share":      {"technique": "T1135",  "tactic": "Discovery",          "name": "Network Share Discovery"},
    "sys_info":       {"technique": "T1082",  "tactic": "Discovery",          "name": "System Information Discovery"},
    "proc_disc":      {"technique": "T1057",  "tactic": "Discovery",          "name": "Process Discovery"},
    "cred_files":     {"technique": "T1552",  "tactic": "Credential Access",  "name": "Unsecured Credentials"},
    "env_disc":       {"technique": "T1614",  "tactic": "Discovery",          "name": "System Location Discovery"},
    "sched_task":     {"technique": "T1053",  "tactic": "Persistence",        "name": "Scheduled Task (Indicator)"},
    "startup":        {"technique": "T1547",  "tactic": "Persistence",        "name": "Boot/Startup Locations"},
    "sudo_check":     {"technique": "T1548",  "tactic": "Privilege Escalation","name":"Abuse Elevation Control"},
    "suid_check":     {"technique": "T1548.001","tactic":"Privilege Escalation","name":"SUID/GUID Binaries"},
    "world_write":    {"technique": "T1222",  "tactic": "Defense Evasion",    "name": "World-Writable Paths"},
    "container":      {"technique": "T1610",  "tactic": "Defense Evasion",    "name": "Container Discovery"},
}

# ── Execution profiles ───────────────────────────────────────────────────────

PROFILES: Dict[str, Dict[str, Any]] = {
    "stealth": {
        "max_threads":      20,
        "connect_timeout":  1.2,
        "jitter_min":       0.08,
        "jitter_max":       0.35,
        "description":      "Low noise / slow / minimal footprint",
    },
    "normal": {
        "max_threads":      60,
        "connect_timeout":  0.8,
        "jitter_min":       0.01,
        "jitter_max":       0.12,
        "description":      "Balanced speed and noise",
    },
    "noisy": {
        "max_threads":      150,
        "connect_timeout":  0.5,
        "jitter_min":       0.00,
        "jitter_max":       0.02,
        "description":      "Fast / high noise / maximum coverage",
    },
}

# ── Common services port map ─────────────────────────────────────────────────

COMMON_SERVICES: Dict[int, str] = {
    21:    "FTP",
    22:    "SSH",
    23:    "Telnet",
    25:    "SMTP",
    53:    "DNS",
    80:    "HTTP",
    110:   "POP3",
    111:   "RPCbind",
    135:   "RPC/WMI",
    139:   "NetBIOS",
    143:   "IMAP",
    389:   "LDAP",
    443:   "HTTPS",
    445:   "SMB",
    465:   "SMTPS",
    514:   "Syslog",
    587:   "SMTP-Submit",
    636:   "LDAPS",
    993:   "IMAPS",
    995:   "POP3S",
    1433:  "MSSQL",
    1521:  "Oracle",
    2049:  "NFS",
    2181:  "Zookeeper",
    3306:  "MySQL",
    3389:  "RDP",
    4443:  "Alt-HTTPS",
    5432:  "PostgreSQL",
    5900:  "VNC",
    5985:  "WinRM-HTTP",
    5986:  "WinRM-HTTPS",
    6379:  "Redis",
    6443:  "K8s-API",
    8080:  "HTTP-Alt",
    8443:  "HTTPS-Alt",
    8888:  "HTTP-Dev",
    9200:  "Elasticsearch",
    9300:  "Elasticsearch-Cluster",
    27017: "MongoDB",
}

# ── Credential wordlists (indicator-only) ───────────────────────────────────

CRED_USERNAMES = [
    "administrator", "admin", "root", "user", "guest", "test", "deploy",
    "service", "operator", "backup", "dbadmin", "sysadmin", "nagios",
    "ansible", "jenkins", "gitlab", "docker", "ubuntu", "debian",
]

CRED_PASSWORDS = [
    "Password123!", "admin123", "123456", "welcome1", "P@ssw0rd!",
    "Summer2026!", "Autumn2025!", "Winter2024!", "Spring2023!",
    "Passw0rd", "Admin@2026", "Root@123", "Test1234!", "Qwerty1!",
    "Manager1!", "Company123!", "Welcome123", "Secret123!",
]

# ── Sensitive file patterns ──────────────────────────────────────────────────

SENSITIVE_PATTERNS = [
    "*.pem", "*.key", "*.p12", "*.pfx", "*.jks",
    ".env", ".env.*", "*.env",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "authorized_keys", "known_hosts",
    "*.aws/credentials", "*.kube/config",
    "shadow", "passwd",
    "*.cfg", "*.conf", "*.ini", "*.yaml", "*.yml",
    "*.db", "*.sqlite", "*.sqlite3",
    "*.log",
    "*.bak", "*.backup", "*.old",
    "htpasswd", ".htpasswd",
    "wp-config.php", "config.php", "settings.py", "database.yml",
    "secrets.json", "credentials.json", "service-account.json",
    "*.ovpn",
    "Dockerfile", "docker-compose.yml",
    ".bash_history", ".zsh_history", ".sh_history",
    "*.history",
]

# ══════════════════════════════════════════════════════════════════════════════
#   DATA CLASSES
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class Event:
    ts_utc:    str
    module:    str
    mitre_key: str
    mitre:     Dict[str, str]
    action:    str
    severity:  str
    score:     int
    details:   Dict[str, Any] = field(default_factory=dict)
    tags:      List[str]      = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class HostResult:
    ip:       str
    hostname: str = ""
    services: List[str] = field(default_factory=list)
    ports:    List[int]  = field(default_factory=list)
    banners:  Dict[int, str] = field(default_factory=dict)
    os_hint:  str = ""
    risk:     str = "Low"

@dataclass
class SimState:
    profile:       str
    events:        List[Event]        = field(default_factory=list)
    hosts:         List[HostResult]   = field(default_factory=list)
    quiet:         bool               = False
    timeline_path: Optional[str]      = None
    start_time:    float              = field(default_factory=time.monotonic)
    operator:      str                = ""
    session_id:    str                = field(default_factory=lambda: _randstr(8).upper())

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.start_time

# ══════════════════════════════════════════════════════════════════════════════
#   LOGGING SETUP
# ══════════════════════════════════════════════════════════════════════════════

_file_logger: Optional[logging.Logger] = None

def setup_file_logger(log_path: str) -> logging.Logger:
    global _file_logger
    lgr = logging.getLogger("ochain")
    lgr.setLevel(logging.DEBUG)
    if not lgr.handlers:
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ"
        ))
        lgr.addHandler(fh)
    _file_logger = lgr
    return lgr

def _flog(level: str, msg: str, **kwargs):
    if _file_logger:
        extra = " | " + json.dumps(kwargs, ensure_ascii=False) if kwargs else ""
        getattr(_file_logger, level.lower(), _file_logger.info)(msg + extra)

# ══════════════════════════════════════════════════════════════════════════════
#   UI HELPERS
# ══════════════════════════════════════════════════════════════════════════════

TERM_WIDTH = min(shutil.get_terminal_size((80, 24)).columns, 100)

def _divider(char: str = "─", width: int = TERM_WIDTH, clr: str = C.CYAN):
    print(color(char * width, clr))

def clear_screen():
    os.system("clear")

def pause(msg: str = "  [↩] Press Enter to continue..."):
    try:
        input(color(msg, C.YELLOW))
    except (EOFError, KeyboardInterrupt):
        pass

def print_header(title: str, sub: str = ""):
    print()
    _divider()
    print(color(f"  ◆ {title}", C.BOLD, C.CYAN))
    if sub:
        print(color(f"    {sub}", C.DIM))
    _divider()

def section(title: str, clr: str = C.YELLOW):
    print()
    print(color(f"  ┌─ {title}", clr, C.BOLD))

def section_end():
    print(color("  └" + "─" * (TERM_WIDTH - 4), C.YELLOW, C.DIM))

def row(key: str, val: Any, width: int = 26, val_color: str = C.WHITE, prefix: str = "  │  "):
    pad = width - len(str(key))
    print(prefix + color(str(key) + ":" + " " * max(pad, 1), C.CYAN) + color(str(val), val_color))

def ok(msg: str):
    print("  " + color("✔", C.GREEN, C.BOLD) + "  " + color(msg, C.WHITE))
    _flog("info", f"[OK] {msg}")

def err(msg: str):
    print("  " + color("✘", C.RED, C.BOLD) + "  " + color(msg, C.RED))
    _flog("error", f"[ERR] {msg}")

def warn(msg: str):
    print("  " + color("!", C.ORANGE, C.BOLD) + "  " + color(msg, C.YELLOW))
    _flog("warning", f"[WARN] {msg}")

def nfo(msg: str):
    print("  " + color("*", C.CYAN) + "  " + color(msg, C.DIM))
    _flog("debug", f"[NFO] {msg}")

def sev_msg(severity: str, msg: str):
    clr = SEV_CLR.get(severity, C.WHITE)
    lbl = f"[{severity:<8}]"
    print("  " + color(lbl, clr) + "  " + color(msg, C.WHITE))

def spinner(msg: str, duration: float = 1.0):
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    end = time.monotonic() + duration
    i   = 0
    while time.monotonic() < end:
        print(f"\r  {color(frames[i % len(frames)], C.CYAN)}  {color(msg, C.DIM)}   ", end="", flush=True)
        time.sleep(0.08)
        i += 1
    print("\r" + " " * (len(msg) + 10) + "\r", end="", flush=True)

def progress_bar(current: int, total: int, width: int = 30, label: str = "") -> str:
    pct    = current / max(total, 1)
    filled = int(pct * width)
    empty  = width - filled
    bar    = color("█" * filled, C.CYAN) + color("░" * empty, C.DIM)
    pct_s  = color(f" {int(pct*100):3d}%", C.WHITE)
    lbl    = color(f" {label}", C.DIM) if label else ""
    return f"  [{bar}]{pct_s}{lbl}"

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def elapsed_str(seconds: float) -> str:
    m, s = divmod(int(seconds), 60)
    return f"{m}m {s:02d}s" if m else f"{s}s"

def _randstr(n: int = 12) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return "".join(random.SystemRandom().choices(alphabet, k=n))

def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
    except Exception:
        return ""
    return h.hexdigest()

# ── Risk scoring helpers ─────────────────────────────────────────────────────

def risk_color(score: int) -> str:
    if score >= 85: return C.RED + C.BOLD
    if score >= 65: return C.RED
    if score >= 40: return C.ORANGE
    if score > 0:   return C.YELLOW
    return C.DIM

def risk_bar(score: int, width: int = 28) -> str:
    filled = int((score / 100) * width)
    empty  = width - filled
    clr    = risk_color(score)
    return color("█" * filled, clr) + color("░" * empty, C.DIM)

def risk_label(score: int) -> str:
    if score >= 85: return "Critical"
    if score >= 65: return "High"
    if score >= 40: return "Medium"
    if score > 0:   return "Low"
    return "None"

def compute_risk(events: List[Event]) -> Dict[str, Any]:
    if not events:
        return {"risk_score": 0, "risk_level": "None", "total_events": 0,
                "severity_breakdown": {}}
    total  = sum(e.score for e in events)
    avg    = int(total / max(1, len(events)))
    hc     = sum(1 for e in events if e.severity in ("High", "Critical"))
    boost  = min(hc * 4, 25)
    score  = max(0, min(100, avg + boost))
    sev_bd: Dict[str, int] = {}
    for e in events:
        sev_bd[e.severity] = sev_bd.get(e.severity, 0) + 1
    return {
        "risk_score":          score,
        "risk_level":          risk_label(score),
        "total_events":        len(events),
        "high_critical_count": hc,
        "severity_breakdown":  sev_bd,
    }

def sev_color(sev: str) -> str:
    return SEV_CLR.get(sev, C.WHITE)

