from __future__ import annotations

from . import logging_setup

import ipaddress
from typing import Union

from .constants_enumerations import ExitCode
from .network_utilities import is_private_or_loopback
from .terminal_colors_styles import C, color
from .data_classes import err, nfo, warn

def guard_target(target: str, force: bool = False):
    if is_private_or_loopback(target):
        return
    if force:
        warn(f"FORCE requested for public target: {target}")
        nfo("Type ALLOW-EXTERNAL to proceed (authorized testing only).")
        try:
            ans = input(color("  [»] Confirmation: ", C.YELLOW)).strip()
        except EOFError:
            ans = ""
        if ans != "ALLOW-EXTERNAL":
            err("Public target blocked — confirmation not provided.")
            raise SystemExit(ExitCode.SAFETY_BLOCK)
        warn("External target allowed after explicit confirmation.")
        return
    err(f"Safety guard: public target blocked — {target}")
    nfo("Only private/loopback targets are allowed by default.")
    nfo("This tool is designed for authorized internal network testing only.")
    raise SystemExit(ExitCode.SAFETY_BLOCK)


def guard_network(net: Union[ipaddress.IPv4Network, ipaddress.IPv6Network], force: bool = False):
    addr = net.network_address
    if addr.is_private or addr.is_loopback or addr.is_link_local:
        return
    if force:
        warn(f"FORCE requested for public network: {net}")
        nfo("Type ALLOW-EXTERNAL to proceed (authorized testing only).")
        try:
            ans = input(color("  [»] Confirmation: ", C.YELLOW)).strip()
        except EOFError:
            ans = ""
        if ans != "ALLOW-EXTERNAL":
            err("Public network blocked — confirmation not provided.")
            raise SystemExit(ExitCode.SAFETY_BLOCK)
        warn("External network allowed after explicit confirmation.")
        return
    err(f"Safety guard: public network blocked — {net}")
    nfo("Only RFC-1918 private or loopback networks are allowed.")
    raise SystemExit(ExitCode.SAFETY_BLOCK)
