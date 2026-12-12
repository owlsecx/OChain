from __future__ import annotations

from . import logging_setup

import re
import sys
from typing import Any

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


def set_no_color(flag: bool = True) -> None:
    global _NO_COLOR
    _NO_COLOR = flag
