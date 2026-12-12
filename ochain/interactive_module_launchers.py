from __future__ import annotations

from . import logging_setup

from .banner import banner
from .event_logging_engine import module_credentials, module_full_chain, module_lateral_movement, module_obfuscation, module_privesc, module_scan, module_shares, module_ssh, module_wmi
from .configuration_persistence import _new_state, _prompt, _prompt_bool, _prompt_formats, _prompt_int, _prompt_profile, _run_header, _run_permission_check
from .report_generation import print_summary, save_report
from .data_classes import clear_screen, nfo, warn

def module_scan_interactive():
    clear_screen(); banner()
    _run_header("Network Scan", "T1046 · T1021")
    operator, ok_flag = _run_permission_check()
    if not ok_flag:
        warn("Authorization not confirmed — aborting.")
        return

    network  = _prompt("Network CIDR", "192.168.1.0/24")
    ports_s  = _prompt("Ports (space-separated)", "22 445 3389 135 139 5985 80 443 3306 5432")
    limit    = _prompt("Host limit (0 = all)", "0")
    banners  = _prompt_bool("Grab service banners?", True)
    dns_res  = _prompt_bool("Resolve hostnames?", True)
    profile  = _prompt_profile()
    timeline = _prompt_bool("Save JSONL timeline?", False)

    try:
        ports = [int(p) for p in ports_s.split() if p.isdigit()]
    except Exception:
        ports = [22, 445, 3389, 135, 139, 5985]
    limit_n = int(limit) if limit.isdigit() and int(limit) > 0 else None
    state   = _new_state(profile, timeline)
    state.operator = operator

    print()
    module_scan(state, network, ports, limit_hosts=limit_n,
                grab_banners=banners, resolve_dns=dns_res)
    print_summary(state, profile)
    print()
    if _prompt_bool("Save report?", True):
        fmts = _prompt_formats()
        save_report(state, profile, timeline, fmts)


def module_credentials_interactive():
    clear_screen(); banner()
    _run_header("Credential Indicators", "T1078 · T1110")
    operator, ok_flag = _run_permission_check()
    if not ok_flag:
        warn("Authorization not confirmed — aborting.")
        return

    target   = _prompt("Target host/IP", "127.0.0.1")
    port     = _prompt_int("Target port", 445, 1, 65535)
    attempts = _prompt_int("Indicator attempts", 20, 1, 500)
    profile  = _prompt_profile()
    state    = _new_state(profile)
    state.operator = operator

    print()
    module_credentials(state, target, port, attempts)
    print_summary(state, profile)
    print()
    if _prompt_bool("Save report?", True):
        fmts = _prompt_formats()
        save_report(state, profile, formats=fmts)


def module_wmi_interactive():
    clear_screen(); banner()
    _run_header("Execution & System Discovery", "T1059 · T1082 · T1057 · T1053 · T1547")
    profile = _prompt_profile()
    state   = _new_state(profile)
    print()
    module_wmi(state)
    print_summary(state, profile)
    print()
    if _prompt_bool("Save report?", True):
        fmts = _prompt_formats()
        save_report(state, profile, formats=fmts)


def module_ssh_interactive():
    clear_screen(); banner()
    _run_header("SSH Exposure & Configuration", "T1021.004 · T1552")
    profile = _prompt_profile()
    state   = _new_state(profile)
    print()
    module_ssh(state)
    print_summary(state, profile)
    print()
    if _prompt_bool("Save report?", True):
        fmts = _prompt_formats()
        save_report(state, profile, formats=fmts)


def module_obfuscation_interactive():
    clear_screen(); banner()
    _run_header("Obfuscation Detection Artifact", "T1027")
    profile = _prompt_profile()
    keep    = _prompt_bool("Keep artifact for inspection?", False)
    state   = _new_state(profile)
    print()
    module_obfuscation(state, cleanup=not keep)
    print_summary(state, profile)
    print()
    if _prompt_bool("Save report?", True):
        fmts = _prompt_formats()
        save_report(state, profile, formats=fmts)


def module_lateral_interactive():
    clear_screen(); banner()
    _run_header("Lateral Movement Indicators", "T1021 · T1021.002 · T1021.004 · T1021.001")
    operator, ok_flag = _run_permission_check()
    if not ok_flag:
        warn("Authorization not confirmed — aborting.")
        return

    targets_s = _prompt("Target IPs (space-separated)", "192.168.1.1 192.168.1.2")
    profile   = _prompt_profile()
    state     = _new_state(profile)
    state.operator = operator

    targets = [t.strip() for t in targets_s.split() if t.strip()]
    print()
    module_lateral_movement(state, targets)
    print_summary(state, profile)
    print()
    if _prompt_bool("Save report?", True):
        fmts = _prompt_formats()
        save_report(state, profile, formats=fmts)


def module_privesc_interactive():
    clear_screen(); banner()
    _run_header("Privilege Escalation Indicators", "T1548 · T1548.001 · T1552 · T1083 · T1222")
    profile = _prompt_profile()
    state   = _new_state(profile)
    print()
    module_privesc(state)
    print_summary(state, profile)
    print()
    if _prompt_bool("Save report?", True):
        fmts = _prompt_formats()
        save_report(state, profile, formats=fmts)


def module_shares_interactive():
    clear_screen(); banner()
    _run_header("Network Share Discovery", "T1135 · T1083")
    profile = _prompt_profile()
    state   = _new_state(profile)
    print()
    module_shares(state)
    print_summary(state, profile)
    print()
    if _prompt_bool("Save report?", True):
        fmts = _prompt_formats()
        save_report(state, profile, formats=fmts)


def module_full_interactive():
    clear_screen(); banner()
    _run_header("Full Chain Simulation — All Phases")
    nfo("Phases: Discovery → Lateral Movement → Credentials → Execution")
    nfo("        SSH → Privilege Escalation → Obfuscation → Shares")
    print()

    operator, ok_flag = _run_permission_check()
    if not ok_flag:
        warn("Authorization not confirmed — aborting.")
        return

    network   = _prompt("Network CIDR", "192.168.1.0/24")
    ports_s   = _prompt("Scan ports", "22 445 3389 135 139 5985 80 443 3306")
    cred_tgt  = _prompt("Credential indicator target", "127.0.0.1")
    cred_prt  = _prompt_int("Credential target port", 445, 1, 65535)
    attempts  = _prompt_int("Credential attempts", 20, 1, 200)
    profile   = _prompt_profile()
    timeline  = _prompt_bool("Save JSONL timeline?", True)
    skip_obf  = _prompt_bool("Skip obfuscation phase?", False)
    skip_priv = _prompt_bool("Skip privilege escalation phase?", False)
    skip_share= _prompt_bool("Skip share discovery phase?", False)

    try:
        ports = [int(p) for p in ports_s.split() if p.isdigit()]
    except Exception:
        ports = [22, 445, 3389, 135, 139, 5985]

    state          = _new_state(profile, timeline)
    state.operator = operator

    print()
    module_full_chain(
        state, network, ports, cred_tgt, cred_prt, attempts,
        skip_obf=skip_obf, skip_priv=skip_priv, skip_share=skip_share,
    )

    print_summary(state, profile)
    print()
    if _prompt_bool("Save report?", True):
        fmts = _prompt_formats()
        save_report(state, profile, timeline, fmts)
