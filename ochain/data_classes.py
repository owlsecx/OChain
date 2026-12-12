from __future__ import annotations


from . import logging_setup

import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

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



import hashlib
import os
import random
import shutil
from datetime import datetime, timezone
from typing import Any, Dict, List

from .constants_enumerations import SEV_CLR
from .logging_setup import _flog
from .terminal_colors_styles import C, color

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
