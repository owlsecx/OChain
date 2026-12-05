from .reports import *  # noqa: F401,F403
from . import reports as _reports
globals().update({k: v for k, v in vars(_reports).items() if not k.startswith("__")})

#   NETWORK UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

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

# ══════════════════════════════════════════════════════════════════════════════
#   SAFETY GUARDS
# ══════════════════════════════════════════════════════════════════════════════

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

# ══════════════════════════════════════════════════════════════════════════════
#   EVENT LOGGING ENGINE
# ══════════════════════════════════════════════════════════════════════════════

def log_event(
    state: SimState,
    module: str,
    mitre_key: str,
    action: str,
    severity: str = "Medium",
    details: Optional[Dict[str, Any]] = None,
    tags: Optional[List[str]] = None,
    print_event: bool = True,
) -> Event:
    mitre  = MITRE_MAP.get(mitre_key, {})
    score  = SEV_SCORE.get(severity, 35)
    entry  = Event(
        ts_utc    = now_iso(),
        module    = module,
        mitre_key = mitre_key,
        mitre     = dict(mitre),
        action    = action,
        severity  = severity,
        score     = score,
        details   = details or {},
        tags      = tags or [],
    )
    state.events.append(entry)

    if state.timeline_path:
        append_jsonl(state.timeline_path, entry.to_dict())

    if not state.quiet and print_event:
        sclr  = sev_color(severity)
        tech  = mitre.get("technique", "─────")
        tact  = mitre.get("tactic", "")
        action_trunc = action[:55]
        print(
            "  " + color(f"[{severity:<8}]", sclr) +
            "  " + color(module.ljust(16), C.CYAN) +
            color(tech.ljust(11), C.YELLOW) +
            color(f"{tact.ljust(20)}", C.DIM) +
            color("→ ", C.DIM) +
            color(action_trunc, C.WHITE)
        )
    _flog("info", f"[{severity}] [{module}] {action}", mitre=mitre_key, details=details)
    return entry

# ══════════════════════════════════════════════════════════════════════════════
