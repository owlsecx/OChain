from __future__ import annotations

from . import logging_setup

import ipaddress
import random
import re
import socket
import time
from typing import Dict, List

def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_all_local_ips() -> List[str]:
    ips: List[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            a = info[4][0]
            if a not in ips:
                ips.append(a)
    except Exception:
        pass
    if not ips:
        ips.append("127.0.0.1")
    return ips


def is_private_or_loopback(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except Exception:
        return False


def tcp_connect_probe(ip: str, port: int, timeout: float) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, port)) == 0
    finally:
        try: s.close()
        except: pass


def grab_banner(ip: str, port: int, timeout: float = 1.5) -> str:
    """Attempt to read a short banner from an open port."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        s.sendall(b"\r\n")
        data = s.recv(256)
        s.close()
        banner_str = data.decode("utf-8", errors="replace").strip()[:80]
        return re.sub(r"[\x00-\x1f\x7f]", " ", banner_str)
    except Exception:
        return ""


def resolve_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def detect_os_hint(open_ports: List[int]) -> str:
    windows_ports = {445, 135, 139, 3389, 5985, 5986}
    linux_ports   = {22, 111, 2049}
    w = len(set(open_ports) & windows_ports)
    l = len(set(open_ports) & linux_ports)
    if w > l: return "Windows (likely)"
    if l > w: return "Linux/Unix (likely)"
    return "Unknown"


def jitter(pcfg: Dict):
    lo, hi = pcfg["jitter_min"], pcfg["jitter_max"]
    if hi > 0:
        time.sleep(random.uniform(lo, hi))
