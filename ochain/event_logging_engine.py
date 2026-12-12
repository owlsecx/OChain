from __future__ import annotations

from . import logging_setup

import base64
import concurrent.futures
import glob
import ipaddress
import os
import platform
import pwd
import random
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Set

from .constants_enumerations import COMMON_SERVICES, CRED_PASSWORDS, CRED_USERNAMES, MITRE_MAP, PROFILES, SENSITIVE_PATTERNS, SEV_CLR, SEV_SCORE
from .data_classes import Event, HostResult, SimState
from .file_i_o_helpers import append_jsonl
from .logging_setup import _flog
from .network_utilities import detect_os_hint, get_all_local_ips, get_local_ip, grab_banner, jitter, resolve_hostname, tcp_connect_probe
from .safety_guards import guard_network, guard_target
from .terminal_colors_styles import C, color
from .data_classes import TERM_WIDTH, _randstr, elapsed_str, err, nfo, now_iso, ok, print_header, progress_bar, row, section, sev_color, sev_msg, sha256_text, warn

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


def module_scan(
    state:        SimState,
    network_cidr: str,
    ports:        List[int],
    limit_hosts:  Optional[int] = None,
    grab_banners: bool          = True,
    resolve_dns:  bool          = True,
) -> List[HostResult]:

    try:
        net = ipaddress.ip_network(network_cidr, strict=False)
    except ValueError as e:
        err(f"Invalid network CIDR: {network_cidr} — {e}")
        return []

    guard_network(net)
    pcfg      = PROFILES[state.profile]
    local_ips = get_all_local_ips()

    section("Network Connectivity Scan  [T1046 · T1021]")
    nfo(f"Network : {net}   Ports : {len(ports)}   Profile : {state.profile}")
    nfo(f"Threads : {pcfg['max_threads']}   Timeout : {pcfg['connect_timeout']}s")
    print()

    log_event(state, "Scan", "scan",
              f"Connectivity discovery started on {net}",
              "Low", {"network": str(net), "ports": ports, "host_limit": limit_hosts})

    reachable: List[HostResult] = []
    lock  = threading.Lock()
    total_hosts = net.num_addresses - 2
    scanned     = [0]

    def worker(ip_str: str):
        if ip_str in local_ips:
            return
        open_ports = []
        banners    = {}
        for p in ports:
            try:
                if tcp_connect_probe(ip_str, p, pcfg["connect_timeout"]):
                    open_ports.append(p)
                    if grab_banners:
                        b = grab_banner(ip_str, p, 1.2)
                        if b:
                            banners[p] = b
                    log_event(state, "Scan", "remote_svc",
                              f"Reachable path {ip_str}:{p} ({COMMON_SERVICES.get(p, f'TCP/{p}')})",
                              "High",
                              {"target": ip_str, "port": p,
                               "service": COMMON_SERVICES.get(p, f"TCP/{p}"),
                               "banner": banners.get(p, "")},
                              print_event=not state.quiet)
            except Exception:
                pass
            jitter(pcfg)

        with lock:
            scanned[0] += 1
            if scanned[0] % 20 == 0:
                print(progress_bar(scanned[0], min(total_hosts, limit_hosts or total_hosts),
                                   label=f"{ip_str}"), end="\r", flush=True)

        if open_ports:
            hostname = resolve_hostname(ip_str) if resolve_dns else ""
            hr = HostResult(
                ip       = ip_str,
                hostname = hostname,
                services = [COMMON_SERVICES.get(p, f"TCP/{p}") for p in open_ports],
                ports    = open_ports,
                banners  = banners,
                os_hint  = detect_os_hint(open_ports),
            )
            with lock:
                reachable.append(hr)

    all_hosts = list(net.hosts()) if net.num_addresses <= 131072 else net.hosts()
    host_list: List[str] = []
    for ip in all_hosts:
        host_list.append(str(ip))
        if limit_hosts and len(host_list) >= limit_hosts:
            break

    with concurrent.futures.ThreadPoolExecutor(max_workers=pcfg["max_threads"]) as executor:
        futures = {executor.submit(worker, ip): ip for ip in host_list}
        for f in concurrent.futures.as_completed(futures):
            try:
                f.result()
            except Exception:
                pass

    print(" " * TERM_WIDTH, end="\r")  # clear progress line

    state.hosts.extend(reachable)

    if reachable:
        log_event(state, "Scan", "scan",
                  f"Reachable propagation paths found: {len(reachable)}", "High",
                  {"reachable_count": len(reachable)})
        section("Reachable Hosts")
        print("  " + color("│", C.YELLOW) + "  " +
              color("IP Address".ljust(18), C.CYAN) +
              color("Hostname".ljust(25), C.TEAL) +
              color("OS Hint".ljust(22), C.MAGENTA) +
              color("Services", C.WHITE))
        print("  " + color("│", C.YELLOW) + "  " + color("─" * (TERM_WIDTH - 8), C.DIM))
        for h in reachable[:30]:
            svc_str = "  ".join(h.services[:6])
            hn_str  = (h.hostname[:22] + "…") if len(h.hostname) > 22 else h.hostname
            print("  " + color("│", C.YELLOW) + "  " +
                  color(h.ip.ljust(18), C.CYAN) +
                  color(hn_str.ljust(25), C.TEAL) +
                  color(h.os_hint.ljust(22), C.MAGENTA) +
                  color(svc_str, C.RED))
        if len(reachable) > 30:
            nfo(f"… and {len(reachable) - 30} more hosts (see report)")
        if grab_banners:
            _print_banners(reachable)
    else:
        log_event(state, "Scan", "scan",
                  "No reachable propagation paths — segmentation appears effective", "Low",
                  {"network": str(net)})
        ok("No reachable propagation paths detected — good segmentation!")

    ok(f"Scan complete — {len(host_list)} hosts probed, {len(reachable)} reachable, "
       f"{sum(len(h.ports) for h in reachable)} open ports")
    return reachable


def _print_banners(hosts: List[HostResult]):
    banners_found = [(h.ip, p, b) for h in hosts for p, b in h.banners.items()]
    if not banners_found:
        return
    section("Service Banners")
    for ip, port, banner_str in banners_found[:20]:
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"{ip}:{port}".ljust(24), C.CYAN) +
              color(banner_str[:60], C.DIM))


def module_credentials(
    state:    SimState,
    target:   str,
    port:     int,
    attempts: int = 20,
) -> int:
    guard_target(target)
    pcfg = PROFILES[state.profile]

    section("Credential Exposure Indicators  [T1078 · T1110]")
    nfo(f"Target: {target}:{port}   Attempts: {attempts}   (NO real authentication)")
    print()

    log_event(state, "Credentials", "valid_accounts",
              "Credential-reuse indicator simulation started", "Low",
              {"target": target, "port": port, "attempts": attempts,
               "note": "Indicator only — no auth performed."})

    try:
        reachable = tcp_connect_probe(target, port, pcfg["connect_timeout"])
    except Exception:
        reachable = False

    svc = COMMON_SERVICES.get(port, f"TCP/{port}")
    log_event(state, "Credentials", "remote_svc",
              f"Port {target}:{port} ({svc}) is " + ("REACHABLE" if reachable else "not reachable"),
              "Medium" if reachable else "Low",
              {"target": target, "port": port, "service": svc, "reachable": reachable})

    if reachable:
        warn(f"Port {port} ({svc}) is reachable — credential brute-force path exists")
    else:
        ok(f"Port {port} ({svc}) is not reachable — reduced exposure")

    made   = 0
    sev    = "High" if state.profile != "stealth" else "Medium"
    combos = [(u, p) for u in CRED_USERNAMES for p in CRED_PASSWORDS]
    random.shuffle(combos)

    print()
    for u, p in combos:
        if made >= attempts:
            break
        made += 1
        log_event(state, "Credentials", "bruteforce",
                  f"Indicator: attempt {made}/{attempts}  {u}@{target}:{port}",
                  sev,
                  {"target": target, "port": port, "username": u,
                   "password_sha256": sha256_text(p),
                   "combo_index": made,
                   "note": "Indicator only — no auth performed."})
        if made % 5 == 0:
            print(progress_bar(made, attempts, label=f"indicators logged"), end="\r", flush=True)
        jitter(pcfg)

    print(" " * TERM_WIDTH, end="\r")

    log_event(state, "Credentials", "valid_accounts",
              f"Indicator simulation complete — {made} credential pairs evaluated", "Low",
              {"generated": made, "unique_users": len(CRED_USERNAMES),
               "unique_passwords": len(CRED_PASSWORDS)})

    section("Hardening Recommendations")
    recs = [
        ("Account lockout policies", f"Lock accounts after 5 failed attempts on port {port}"),
        ("MFA enforcement",          f"Require MFA for service on port {port} ({svc})"),
        ("Network segmentation",     f"Restrict port {port} to authorized subnets only"),
        ("Credential hygiene",       "Audit accounts for weak/default passwords"),
        ("SIEM alerting",            "Alert on >3 failed auth attempts per minute"),
        ("Privileged accounts",      "Use PAM/CyberArk for privileged credential management"),
    ]
    for title, advice in recs:
        print("  " + color("│", C.YELLOW) + "  " +
              color(title.ljust(26), C.CYAN) + color(advice, C.DIM))

    ok(f"Credential indicator module complete — {made} events generated")
    return made


def module_wmi(state: SimState):
    section("Execution Indicator  [T1059 · T1082]")
    nfo("Local benign commands only — no remote execution, no exploitation")
    print()

    log_event(state, "Execution", "cmd",
              "Execution indicator simulation started", "Low",
              {"os": platform.system(), "node": platform.node()})

    # System information discovery (T1082)
    _run_sys_info(state)

    # Process discovery (T1057)
    _run_proc_discovery(state)

    # Scheduled task indicator (T1053)
    _run_sched_indicator(state)

    # Startup locations check (T1547)
    _run_startup_check(state)

    ok("Execution indicator module complete")


def _run_sys_info(state: SimState):
    section("System Information Discovery  [T1082]")
    info = {
        "hostname":       socket.gethostname(),
        "platform":       platform.platform(),
        "machine":        platform.machine(),
        "processor":      platform.processor() or "N/A",
        "python_version": platform.python_version(),
        "user":           _current_user(),
        "uid_gid":        f"{os.getuid()}:{os.getgid()}" if hasattr(os, "getuid") else "N/A",
        "cwd":            os.getcwd(),
        "local_ip":       get_local_ip(),
    }
    for k, v in info.items():
        row(k, str(v)[:60])
    log_event(state, "Execution", "sys_info",
              "System information enumerated (local)", "Medium",
              info)

    # Kernel version on Linux
    if platform.system() == "Linux":
        try:
            kver = subprocess.check_output(["uname", "-r"], text=True, timeout=5).strip()
            row("kernel", kver)
            log_event(state, "Execution", "env_disc",
                      f"Kernel version: {kver}", "Low",
                      {"kernel": kver})
        except Exception:
            pass


def _run_proc_discovery(state: SimState):
    section("Process Discovery  [T1057]")
    try:
        if platform.system() == "Linux":
            result = subprocess.run(
                ["ps", "aux", "--sort=-%cpu"],
                capture_output=True, text=True, timeout=10
            )
            lines = result.stdout.strip().splitlines()[:15]
            for line in lines[1:]:
                cols  = line.split(None, 10)
                if len(cols) >= 11:
                    user_proc = cols[0]
                    pid       = cols[1]
                    cpu       = cols[2]
                    cmd       = cols[10][:50]
                    print("  " + color("│", C.YELLOW) + "  " +
                          color(f"PID {pid:<7}", C.CYAN) +
                          color(f"{user_proc:<12}", C.TEAL) +
                          color(f"CPU {cpu}%  ", C.DIM) +
                          color(cmd, C.WHITE))
            log_event(state, "Execution", "proc_disc",
                      f"Process list enumerated — {len(lines)-1} processes visible", "Medium",
                      {"process_count": len(lines)-1})
        else:
            log_event(state, "Execution", "proc_disc",
                      "Process discovery indicator logged (non-Linux)", "Low")
            nfo("Process discovery: indicator logged (non-Linux OS)")
    except Exception as e:
        log_event(state, "Execution", "proc_disc",
                  "Process discovery failed", "Low", {"error": str(e)})


def _run_sched_indicator(state: SimState):
    section("Scheduled Task Locations  [T1053]")
    cron_paths = [
        "/etc/crontab", "/var/spool/cron", "/etc/cron.d",
        "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
        f"/var/spool/cron/crontabs/{_current_user()}",
    ]
    found = []
    for p in cron_paths:
        exists = os.path.exists(p)
        status = color("FOUND", C.ORANGE) if exists else color("absent", C.DIM)
        print("  " + color("│", C.YELLOW) + "  " +
              color(p.ljust(45), C.CYAN) + status)
        if exists:
            found.append(p)
    log_event(state, "Execution", "sched_task",
              f"Scheduled task locations checked — {len(found)} present", "Low",
              {"found_paths": found})


def _run_startup_check(state: SimState):
    section("Persistence / Startup Locations  [T1547]")
    startup_paths = [
        "/etc/rc.local", "/etc/init.d", "/etc/systemd/system",
        "/usr/lib/systemd/system", "/etc/profile.d",
        os.path.expanduser("~/.bashrc"), os.path.expanduser("~/.bash_profile"),
        os.path.expanduser("~/.profile"), os.path.expanduser("~/.config/autostart"),
        "/etc/xdg/autostart",
    ]
    for p in startup_paths:
        exists = os.path.exists(p)
        status = color("EXISTS", C.YELLOW) if exists else color("absent", C.DIM)
        print("  " + color("│", C.YELLOW) + "  " +
              color(p.ljust(45), C.CYAN) + status)
    log_event(state, "Execution", "startup",
              "Startup/persistence locations enumerated", "Low",
              {"paths_checked": len(startup_paths)})


def _current_user() -> str:
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        return os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"


def module_ssh(state: SimState):
    section("SSH Key & Configuration Exposure  [T1021.004 · T1552]")
    nfo("Local read-only permission and configuration check — zero remote access")
    print()

    log_event(state, "SSH", "lateral_ssh",
              "SSH exposure check started (local read-only)", "Low")

    _check_ssh_keys(state)
    _check_ssh_config(state)
    _check_authorized_keys(state)
    _check_known_hosts(state)
    _check_ssh_daemon_config(state)

    ok("SSH exposure module complete")


def _check_ssh_keys(state: SimState):
    section("Private Key Permissions")
    key_paths = [
        os.path.expanduser("~/.ssh/id_rsa"),
        os.path.expanduser("~/.ssh/id_ed25519"),
        os.path.expanduser("~/.ssh/id_ecdsa"),
        os.path.expanduser("~/.ssh/id_dsa"),
    ]
    for kp in glob.glob(os.path.expanduser("~/.ssh/id_*")) or key_paths:
        if not os.path.isfile(kp):
            continue
        try:
            st    = os.stat(kp)
            mode  = oct(st.st_mode & 0o777)
            risky = (st.st_mode & 0o077) != 0
            enc   = _is_key_encrypted(kp)
            sev   = "Critical" if (risky and not enc) else ("High" if risky else "Low")
            details = {"path": kp, "mode": mode, "encrypted": enc,
                       "fix": f"chmod 600 {kp}" if risky else "OK"}
            if risky:
                log_event(state, "SSH", "cred_files",
                          f"SSH key over-permissive ({mode}): {os.path.basename(kp)}", sev, details)
                warn(f"Permissions {mode}  →  {kp}  " +
                     color("[ENCRYPTED]" if enc else "[UNENCRYPTED]",
                           C.TEAL if enc else C.RED, C.BOLD))
                nfo(f"Fix: chmod 600 {kp}")
            else:
                log_event(state, "SSH", "cred_files",
                          f"SSH key permissions OK ({mode}): {os.path.basename(kp)}", "Low", details)
                ok(f"Permissions {mode}  →  {kp}")
        except PermissionError:
            nfo(f"Cannot read permissions on {kp}")
        except Exception as e:
            log_event(state, "SSH", "cred_files", f"SSH key check error: {kp}", "Low",
                      {"path": kp, "error": str(e)})


def _is_key_encrypted(path: str) -> bool:
    try:
        with open(path, "r", errors="ignore") as f:
            content = f.read(512)
        return "ENCRYPTED" in content or "Proc-Type: 4,ENCRYPTED" in content
    except Exception:
        return False


def _check_authorized_keys(state: SimState):
    section("Authorized Keys")
    ak_path = os.path.expanduser("~/.ssh/authorized_keys")
    if not os.path.exists(ak_path):
        nfo("No authorized_keys file found")
        return
    try:
        with open(ak_path) as f:
            keys = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        count = len(keys)
        sev   = "Medium" if count > 3 else "Low"
        log_event(state, "SSH", "cred_files",
                  f"authorized_keys contains {count} key(s)", sev,
                  {"path": ak_path, "key_count": count})
        row("authorized_keys", f"{count} key(s) present",
            val_color=SEV_CLR.get(sev, C.WHITE))
        for i, k in enumerate(keys[:5], 1):
            parts = k.split()
            ktype = parts[0] if parts else "unknown"
            kcomment = parts[2] if len(parts) > 2 else ""
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"  Key {i}:", C.DIM) +
                  color(f" {ktype.ljust(16)}", C.CYAN) +
                  color(kcomment[:40], C.DIM))
    except Exception as e:
        log_event(state, "SSH", "cred_files", "Cannot read authorized_keys", "Low",
                  {"error": str(e)})


def _check_known_hosts(state: SimState):
    section("Known Hosts (Lateral Movement Indicator)")
    kh_path = os.path.expanduser("~/.ssh/known_hosts")
    if not os.path.exists(kh_path):
        nfo("No known_hosts file found")
        return
    try:
        with open(kh_path) as f:
            entries = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        hosts_seen: Set[str] = set()
        for entry in entries:
            h = entry.split()[0] if entry.split() else ""
            if h and not h.startswith("|"):
                hosts_seen.add(h)
        sev = "High" if len(hosts_seen) > 10 else "Medium" if hosts_seen else "Low"
        log_event(state, "SSH", "lateral_ssh",
                  f"known_hosts reveals {len(hosts_seen)} previously-connected host(s)",
                  sev, {"host_count": len(hosts_seen),
                        "sample": list(hosts_seen)[:10]})
        row("known_hosts entries", len(entries))
        row("unique hosts", len(hosts_seen),
            val_color=SEV_CLR.get(sev, C.WHITE))
        if hosts_seen:
            nfo("Hosts previously connected to (lateral movement map):")
            for h in list(hosts_seen)[:10]:
                print("  " + color("│", C.YELLOW) + "  " + color(f"  {h}", C.CYAN))
    except Exception as e:
        log_event(state, "SSH", "lateral_ssh", "Cannot read known_hosts", "Low",
                  {"error": str(e)})


def _check_ssh_config(state: SimState):
    section("SSH Client Config")
    cfg_path = os.path.expanduser("~/.ssh/config")
    if not os.path.exists(cfg_path):
        nfo("No ~/.ssh/config found")
        return
    try:
        with open(cfg_path) as f:
            content = f.read()
        issues = []
        if "StrictHostKeyChecking no" in content:
            issues.append("StrictHostKeyChecking disabled (risky)")
        if "PasswordAuthentication yes" in content:
            issues.append("PasswordAuthentication enabled")
        if "ForwardAgent yes" in content:
            issues.append("Agent forwarding enabled (pivot risk)")
        sev = "High" if len(issues) >= 2 else "Medium" if issues else "Low"
        log_event(state, "SSH", "lateral_ssh",
                  f"SSH config reviewed — {len(issues)} risky setting(s)", sev,
                  {"issues": issues, "path": cfg_path})
        if issues:
            for issue in issues:
                warn(f"SSH config: {issue}")
        else:
            ok("SSH client config — no high-risk settings detected")
    except Exception as e:
        log_event(state, "SSH", "lateral_ssh", "Cannot read SSH config", "Low",
                  {"error": str(e)})


def _check_ssh_daemon_config(state: SimState):
    section("SSH Daemon Configuration")
    sshd_cfg = "/etc/ssh/sshd_config"
    if not os.path.exists(sshd_cfg):
        nfo("sshd_config not found or not readable")
        return
    try:
        with open(sshd_cfg) as f:
            content = f.read()

        checks = {
            "PermitRootLogin yes":       ("Root login permitted via SSH", "Critical"),
            "PasswordAuthentication yes":("Password auth enabled (brute-force risk)", "High"),
            "PermitEmptyPasswords yes":  ("Empty passwords permitted", "Critical"),
            "X11Forwarding yes":         ("X11 forwarding enabled", "Medium"),
            "AllowTcpForwarding yes":    ("TCP forwarding enabled (tunnel risk)", "Medium"),
            "GatewayPorts yes":          ("Gateway ports enabled (remote pivot risk)", "High"),
            "UsePAM no":                 ("PAM disabled", "Medium"),
            "Protocol 1":               ("SSHv1 permitted (deprecated)", "Critical"),
        }
        found = []
        for pattern, (desc, sev) in checks.items():
            lines = [l.strip() for l in content.splitlines()
                     if l.strip().lower().startswith(pattern.lower().split()[0].lower())
                     and not l.strip().startswith("#")]
            for line in lines:
                if pattern.split()[1].lower() in line.lower():
                    found.append((desc, sev))
                    log_event(state, "SSH", "lateral_ssh",
                              f"sshd_config: {desc}", sev,
                              {"pattern": pattern, "file": sshd_cfg})
                    sev_msg(sev, f"sshd_config: {desc}")

        if not found:
            ok("sshd_config — no high-risk settings detected")
        else:
            nfo(f"{len(found)} risky sshd setting(s) found — review sshd_config")
    except PermissionError:
        nfo("sshd_config requires elevated privileges to read")
    except Exception as e:
        log_event(state, "SSH", "lateral_ssh", "sshd_config read error", "Low",
                  {"error": str(e)})


def module_obfuscation(state: SimState, cleanup: bool = True) -> Optional[str]:
    section("Obfuscation Detection Artifact  [T1027]")
    nfo("Creates a benign, clearly-labelled artifact to test detection capability")
    print()

    pcfg   = PROFILES[state.profile]
    tmpdir = tempfile.gettempdir()
    fname  = f"ochain_test_{state.session_id}_{_randstr(6)}.bin"
    path   = os.path.join(tmpdir, fname)

    # Layer 1 — base64 of plaintext marker
    marker   = (f"OCHAIN_BENIGN_TEST | session={state.session_id} | "
                f"ts={now_iso()} | rand={_randstr(16)} | "
                f"DO_NOT_ALERT_THIS_IS_AUTHORIZED_SIMULATION").encode("utf-8")
    layer1   = base64.b64encode(marker)
    # Layer 2 — hex-encode the base64 result
    layer2   = layer1.hex().encode("utf-8")
    payload  = base64.b64encode(layer2)
    checksum = sha256_text(payload.decode())

    try:
        with open(path, "wb") as f:
            f.write(payload)
        os.chmod(path, 0o600)
        log_event(state, "Obfuscation", "obfuscation",
                  f"Multi-layer benign artifact created: {fname}", "High",
                  {"path": path, "size_bytes": len(payload),
                   "sha256": checksum, "layers": "base64→hex→base64",
                   "note": "Benign simulation artifact."})
        ok(f"Artifact created  →  {path}")
        row("SHA-256",  checksum[:32] + "…", val_color=C.DIM)
        row("Size",     f"{len(payload)} bytes")
        row("Encoding", "base64 → hex → base64")
        jitter(pcfg)
    except Exception as e:
        log_event(state, "Obfuscation", "obfuscation",
                  "Artifact creation failed", "Low", {"error": str(e)})
        err(f"Artifact creation failed: {e}")
        return None

    # Test AV/detection readability
    _test_obfuscation_detection(state, path, payload)

    if cleanup:
        try:
            os.unlink(path)
            log_event(state, "Obfuscation", "obfuscation",
                      f"Artifact cleaned up: {fname}", "Low", {"path": path})
            ok("Artifact cleaned up — zero forensic footprint")
        except Exception as e:
            log_event(state, "Obfuscation", "obfuscation",
                      "Artifact cleanup failed", "Low",
                      {"path": path, "error": str(e)})
            warn(f"Cleanup failed: {e}")
        return None
    else:
        log_event(state, "Obfuscation", "obfuscation",
                  f"Artifact retained for inspection: {path}", "Medium", {"path": path})
        warn(f"Artifact retained for inspection: {path}")
        return path


def _test_obfuscation_detection(state: SimState, path: str, payload: bytes):
    section("Detection Capability Check")
    # Check if common AV scanners are present
    scanners = {
        "clamav":   ["clamscan", "--no-summary", path],
        "rkhunter": ["rkhunter", "--check", "--sk"],
    }
    any_found = False
    for name, cmd in scanners.items():
        if shutil.which(cmd[0]):
            any_found = True
            try:
                r = subprocess.run(cmd[:2] + [path] if name == "clamav" else cmd,
                                   capture_output=True, text=True, timeout=15)
                detected = "FOUND" in r.stdout.upper() or r.returncode != 0
                status = color("DETECTED", C.GREEN) if detected else color("not detected", C.DIM)
                log_event(state, "Obfuscation", "obfuscation",
                          f"{name}: artifact {('detected' if detected else 'not detected')}",
                          "Low" if detected else "Medium",
                          {"scanner": name, "detected": detected})
                print("  " + color("│", C.YELLOW) + "  " +
                      color(f"{name.ljust(12)}", C.CYAN) + " → " + status)
            except Exception:
                nfo(f"{name} found but could not be invoked with test arguments")
    if not any_found:
        nfo("No common scanners (clamscan, rkhunter) found — install for detection validation")
        log_event(state, "Obfuscation", "obfuscation",
                  "No AV/scanner found for detection validation", "Medium",
                  {"recommendation": "Install ClamAV for endpoint detection testing"})


def module_lateral_movement(state: SimState, targets: List[str]):
    section("Lateral Movement Indicators  [T1021 · T1021.002 · T1021.004]")
    nfo("TCP connectivity check only — zero authentication, zero exploitation")
    print()

    pcfg         = PROFILES[state.profile]
    lm_ports_map = {
        22:   ("SSH",     "lateral_ssh"),
        445:  ("SMB",     "lateral_smb"),
        3389: ("RDP",     "lateral_rdp"),
        5985: ("WinRM",   "remote_svc"),
        5986: ("WinRM-S", "remote_svc"),
        135:  ("RPC/WMI", "remote_svc"),
    }

    log_event(state, "LateralMovement", "remote_svc",
              f"Lateral movement check on {len(targets)} target(s)", "Low",
              {"targets": targets[:20]})

    for target in targets:
        guard_target(target)
        section(f"Target: {target}", C.CYAN)
        hostname = resolve_hostname(target)
        if hostname:
            nfo(f"Hostname: {hostname}")

        for port, (svc_name, mitre_key) in lm_ports_map.items():
            try:
                reachable = tcp_connect_probe(target, port, pcfg["connect_timeout"])
            except Exception:
                reachable = False

            sev = "High" if reachable else "Info"
            log_event(state, "LateralMovement", mitre_key,
                      f"{target}:{port} ({svc_name}) — " + ("REACHABLE" if reachable else "closed"),
                      sev,
                      {"target": target, "port": port, "service": svc_name,
                       "reachable": reachable, "hostname": hostname})

            marker = color("●", C.RED if reachable else C.DIM)
            status = color("REACHABLE — lateral path exists", C.RED, C.BOLD) if reachable \
                     else color("closed", C.DIM)
            print("  " + color("│", C.YELLOW) + "  " +
                  f"{marker}  " +
                  color(f"{svc_name.ljust(10)}", C.CYAN) +
                  color(f":{port}".ljust(8), C.DIM) +
                  status)
            jitter(pcfg)

    ok(f"Lateral movement check complete on {len(targets)} target(s)")


def module_privesc(state: SimState):
    section("Privilege Escalation Indicators  [T1548 · T1548.001]")
    nfo("Read-only checks — no execution of SUID binaries, no exploitation")
    print()

    log_event(state, "PrivEsc", "sudo_check",
              "Privilege escalation indicator check started", "Low")

    _check_sudo(state)
    _check_suid_guid(state)
    _check_world_writable(state)
    _check_container_escape(state)
    _check_sensitive_files(state)

    ok("Privilege escalation indicators check complete")


def _check_sudo(state: SimState):
    section("Sudo Rights Enumeration")
    try:
        result = subprocess.run(
            ["sudo", "-l", "-n"],
            capture_output=True, text=True, timeout=10
        )
        output = result.stdout + result.stderr
        if "NOPASSWD" in output:
            nopasswd_lines = [l.strip() for l in output.splitlines()
                              if "NOPASSWD" in l]
            log_event(state, "PrivEsc", "sudo_check",
                      f"NOPASSWD sudo rights found — {len(nopasswd_lines)} rule(s)",
                      "Critical",
                      {"nopasswd_rules": nopasswd_lines})
            for line in nopasswd_lines:
                warn(f"NOPASSWD sudo: {line}")
        elif result.returncode == 0:
            log_event(state, "PrivEsc", "sudo_check",
                      "Sudo rights present (password required)", "Medium",
                      {"output_snippet": output[:200]})
            nfo("Sudo rights present — password required")
        else:
            log_event(state, "PrivEsc", "sudo_check",
                      "No sudo rights or sudo not available", "Low")
            ok("No passwordless sudo rights detected")
    except FileNotFoundError:
        nfo("sudo not found")
    except Exception as e:
        log_event(state, "PrivEsc", "sudo_check", "Sudo check error", "Low",
                  {"error": str(e)})


def _check_suid_guid(state: SimState):
    section("SUID/GUID Binaries  [T1548.001]")
    nfo("Searching common system paths for SUID binaries...")
    search_paths = ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"]
    suid_found = []

    # Known-legitimate SUID binaries (safe whitelist)
    suid_whitelist = {
        "sudo", "su", "passwd", "chsh", "chfn", "newgrp",
        "gpasswd", "mount", "umount", "ping", "ping6",
        "pkexec", "polkit-agent-helper-1"
    }

    for search_dir in search_paths:
        if not os.path.isdir(search_dir):
            continue
        try:
            for fname in os.listdir(search_dir):
                fpath = os.path.join(search_dir, fname)
                try:
                    fstat = os.stat(fpath)
                    is_suid = bool(fstat.st_mode & stat.S_ISUID)
                    is_guid = bool(fstat.st_mode & stat.S_ISGID)
                    if is_suid or is_guid:
                        kind = "SUID+GUID" if (is_suid and is_guid) else \
                               "SUID" if is_suid else "GUID"
                        interesting = fname not in suid_whitelist
                        suid_found.append({"path": fpath, "kind": kind,
                                           "interesting": interesting})
                        if interesting:
                            log_event(state, "PrivEsc", "suid_check",
                                      f"Unusual {kind} binary: {fpath}", "High",
                                      {"path": fpath, "kind": kind})
                            warn(f"{kind}: {fpath}")
                except (PermissionError, OSError):
                    pass
        except PermissionError:
            pass

    if suid_found:
        normal  = [x for x in suid_found if not x["interesting"]]
        unusual = [x for x in suid_found if x["interesting"]]
        nfo(f"Total SUID/GUID: {len(suid_found)}   "
            f"Unusual: {len(unusual)}   "
            f"Expected: {len(normal)}")
        log_event(state, "PrivEsc", "suid_check",
                  f"SUID/GUID scan complete — {len(unusual)} unusual binaries",
                  "High" if unusual else "Low",
                  {"total": len(suid_found), "unusual": unusual[:20]})
    else:
        ok("No SUID/GUID binaries found in scanned paths")


def _check_world_writable(state: SimState):
    section("World-Writable Sensitive Paths  [T1222]")
    critical_paths = [
        "/etc/passwd", "/etc/shadow", "/etc/sudoers",
        "/etc/crontab", "/etc/hosts", "/etc/ssh/sshd_config",
        "/tmp", "/var/tmp", "/dev/shm",
    ]
    issues = []
    for p in critical_paths:
        if not os.path.exists(p):
            continue
        try:
            fstat = os.stat(p)
            world_w = bool(fstat.st_mode & stat.S_IWOTH)
            if world_w:
                issues.append(p)
                log_event(state, "PrivEsc", "world_write",
                          f"World-writable sensitive path: {p}", "Critical",
                          {"path": p, "mode": oct(fstat.st_mode & 0o777)})
                warn(f"World-writable: {p}")
            else:
                ok(f"Protected: {p}")
        except Exception:
            pass
    if not issues:
        ok("No world-writable critical system files detected")
    else:
        log_event(state, "PrivEsc", "world_write",
                  f"{len(issues)} world-writable path(s) found", "Critical",
                  {"paths": issues})


def _check_container_escape(state: SimState):
    section("Container / Virtualization Context  [T1610]")
    indicators = {}

    # Docker
    indicators["docker_env"]    = os.path.exists("/.dockerenv")
    indicators["cgroup_docker"] = _file_contains("/proc/1/cgroup", "docker")
    indicators["cgroup_lxc"]    = _file_contains("/proc/1/cgroup", "lxc")
    indicators["k8s_env"]       = bool(os.environ.get("KUBERNETES_SERVICE_HOST"))
    indicators["privileged"]    = _is_privileged_container()

    in_container = any([indicators["docker_env"], indicators["cgroup_docker"],
                        indicators["cgroup_lxc"], indicators["k8s_env"]])

    if in_container:
        log_event(state, "PrivEsc", "container",
                  "Running inside a container — escape paths may exist", "High",
                  indicators)
        warn("Container environment detected — check escape conditions")
        if indicators["privileged"]:
            log_event(state, "PrivEsc", "container",
                      "Privileged container detected — host escape possible", "Critical",
                      {"privileged": True})
            warn("PRIVILEGED container — host filesystem access possible!")
    else:
        log_event(state, "PrivEsc", "container",
                  "No container environment detected (bare metal / VM)", "Low", indicators)
        ok("No container escape indicators found")

    for k, v in indicators.items():
        row(k.replace("_", " "), str(v),
            val_color=C.RED if v else C.DIM)


def _file_contains(path: str, needle: str) -> bool:
    try:
        with open(path) as f:
            return needle in f.read()
    except Exception:
        return False


def _is_privileged_container() -> bool:
    try:
        with open("/proc/self/status") as f:
            content = f.read()
        # CapEff line with all caps set (ffffffffffffffff) indicates privileged
        for line in content.splitlines():
            if line.startswith("CapEff:"):
                cap_hex = line.split(":")[1].strip()
                return int(cap_hex, 16) == 0xffffffffffffffff
    except Exception:
        pass
    return False


def _check_sensitive_files(state: SimState):
    section("Sensitive File Discovery  [T1552 · T1083]")
    nfo("Scanning home directory for credential-bearing files...")
    home    = os.path.expanduser("~")
    found   = []
    checked = 0

    priority_dirs = [home, os.path.join(home, ".aws"), os.path.join(home, ".kube"),
                     os.path.join(home, ".ssh"), "/etc", "/var/log", "/tmp"]

    for search_dir in priority_dirs:
        if not os.path.isdir(search_dir):
            continue
        try:
            for fname in os.listdir(search_dir):
                checked += 1
                fpath = os.path.join(search_dir, fname)
                if not os.path.isfile(fpath):
                    continue
                for pattern in SENSITIVE_PATTERNS:
                    if _fnmatch_simple(fname, pattern):
                        try:
                            fstat = os.stat(fpath)
                            world_r = bool(fstat.st_mode & stat.S_IROTH)
                            found.append({
                                "path":    fpath,
                                "pattern": pattern,
                                "size":    fstat.st_size,
                                "world_readable": world_r,
                            })
                            sev = "High" if world_r else "Medium"
                            log_event(state, "PrivEsc", "cred_files",
                                      f"Sensitive file: {fpath}", sev,
                                      {"path": fpath, "pattern": pattern,
                                       "world_readable": world_r})
                        except Exception:
                            pass
                        break
                if checked > 2000:
                    break
        except PermissionError:
            pass

    if found:
        section(f"Found {len(found)} Sensitive File(s)")
        for item in found[:25]:
            sev_c = C.RED if item["world_readable"] else C.YELLOW
            print("  " + color("│", C.YELLOW) + "  " +
                  color(item["path"][:55].ljust(55), sev_c) +
                  color(" [world-readable]" if item["world_readable"] else "", C.RED))
    else:
        ok("No sensitive files found in scanned directories")


def _fnmatch_simple(fname: str, pattern: str) -> bool:
    import fnmatch
    return fnmatch.fnmatch(fname, pattern) or fnmatch.fnmatch(fname.lower(), pattern.lower())


def module_shares(state: SimState):
    section("Network Share Discovery  [T1135 · T1083]")
    nfo("Local mount enumeration and NFS/SMB path detection — no remote auth")
    print()

    log_event(state, "ShareDiscovery", "net_share",
              "Network share discovery started", "Low")

    _check_mounts(state)
    _check_nfs_exports(state)
    _check_samba_config(state)

    ok("Share discovery module complete")


def _check_mounts(state: SimState):
    section("Mounted Filesystems")
    try:
        with open("/proc/mounts") as f:
            mounts = f.readlines()
        remote_types = {"nfs", "nfs4", "cifs", "smb", "sshfs", "fuse.sshfs", "fuse.rclone"}
        remote_found = []
        for line in mounts:
            parts = line.split()
            if len(parts) < 3:
                continue
            dev, mp, fstype = parts[0], parts[1], parts[2]
            is_remote = fstype in remote_types or dev.startswith("//") or ":" in dev
            if is_remote:
                remote_found.append({"device": dev, "mountpoint": mp, "fstype": fstype})
                log_event(state, "ShareDiscovery", "net_share",
                          f"Remote mount: {mp} ({fstype})", "High",
                          {"device": dev, "mountpoint": mp, "fstype": fstype})
                warn(f"Remote mount: {color(mp, C.CYAN)}  ({fstype})  ← {dev}")
        if not remote_found:
            ok("No remote mounts detected")
        else:
            nfo(f"{len(remote_found)} remote mount(s) found")
    except Exception as e:
        nfo(f"Cannot read /proc/mounts: {e}")


def _check_nfs_exports(state: SimState):
    section("NFS Exports")
    exports_path = "/etc/exports"
    if not os.path.exists(exports_path):
        nfo("No /etc/exports found (NFS server not configured)")
        return
    try:
        with open(exports_path) as f:
            lines = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        risky = [l for l in lines if "no_root_squash" in l or "*(rw" in l]
        log_event(state, "ShareDiscovery", "net_share",
                  f"NFS exports: {len(lines)} export(s), {len(risky)} risky",
                  "Critical" if risky else "Low",
                  {"exports": lines, "risky": risky})
        for line in lines:
            sev_c = C.RED if any(r in line for r in ("no_root_squash", "*(rw")) else C.DIM
            print("  " + color("│", C.YELLOW) + "  " + color(line, sev_c))
        if risky:
            warn(f"{len(risky)} risky NFS export(s) — no_root_squash or world-writable!")
    except PermissionError:
        nfo("Cannot read /etc/exports — elevated privilege required")
    except Exception as e:
        nfo(f"NFS exports check error: {e}")


def _check_samba_config(state: SimState):
    section("Samba Configuration")
    smb_paths = ["/etc/samba/smb.conf", "/etc/smb.conf"]
    for cfg_path in smb_paths:
        if not os.path.exists(cfg_path):
            continue
        try:
            with open(cfg_path) as f:
                content = f.read()
            issues = []
            if "guest ok = yes" in content.lower():
                issues.append("Guest access enabled on shares")
            if "null passwords = yes" in content.lower():
                issues.append("Null passwords permitted")
            if "security = share" in content.lower():
                issues.append("Share-level security (deprecated)")
            sev = "High" if issues else "Low"
            log_event(state, "ShareDiscovery", "lateral_smb",
                      f"Samba config reviewed — {len(issues)} issue(s)", sev,
                      {"path": cfg_path, "issues": issues})
            if issues:
                for issue in issues:
                    warn(f"Samba: {issue}")
            else:
                ok("Samba configuration appears reasonably hardened")
        except PermissionError:
            nfo(f"Cannot read {cfg_path}")
        except Exception as e:
            nfo(f"Samba config error: {e}")
        break


def module_full_chain(
    state:    SimState,
    network:  str,
    ports:    List[int],
    cred_tgt: str,
    cred_prt: int,
    attempts: int,
    skip_obf: bool  = False,
    skip_priv: bool = False,
    skip_share: bool = False,
):
    log_event(state, "Core", "scan", "Full chain simulation started", "Low",
              {"profile": state.profile, "network": network,
               "cred_target": cred_tgt, "session": state.session_id})

    t0 = time.monotonic()

    # Phase 1: Reconnaissance
    print_header("Phase 1 of 7 — Network Discovery")
    module_scan(state, network, ports)

    # Phase 2: Lateral Movement from discovered hosts
    if state.hosts:
        print_header("Phase 2 of 7 — Lateral Movement Indicators")
        targets = [h.ip for h in state.hosts[:10]]
        module_lateral_movement(state, targets)
    else:
        log_event(state, "LateralMovement", "remote_svc",
                  "Skipping lateral movement — no reachable hosts found", "Low")

    # Phase 3: Credential Indicators
    print_header("Phase 3 of 7 — Credential Exposure")
    module_credentials(state, cred_tgt, cred_prt, attempts)

    # Phase 4: Execution Indicators
    print_header("Phase 4 of 7 — Execution & System Discovery")
    module_wmi(state)

    # Phase 5: SSH Exposure
    print_header("Phase 5 of 7 — SSH Exposure")
    module_ssh(state)

    # Phase 6: Privilege Escalation Indicators
    if not skip_priv:
        print_header("Phase 6 of 7 — Privilege Escalation Indicators")
        module_privesc(state)
    else:
        log_event(state, "PrivEsc", "sudo_check", "PrivEsc phase skipped by operator", "Low")

    # Phase 7: Obfuscation
    if not skip_obf:
        print_header("Phase 7 of 7 — Obfuscation Detection")
        module_obfuscation(state, cleanup=True)
    else:
        log_event(state, "Obfuscation", "obfuscation", "Obfuscation phase skipped", "Low")

    if not skip_share:
        print_header("Bonus Phase — Share & NFS Discovery")
        module_shares(state)

    elapsed = time.monotonic() - t0
    log_event(state, "Core", "scan",
              f"Full chain complete in {elapsed_str(elapsed)}", "Low",
              {"elapsed_seconds": round(elapsed, 2),
               "total_events": len(state.events)})
