from .obfuscation import *  # noqa: F401,F403
from . import obfuscation as _obfuscation
globals().update({k: v for k, v in vars(_obfuscation).items() if not k.startswith("__")})

#   MODULE 6 — LATERAL MOVEMENT INDICATOR  [T1021]
# ══════════════════════════════════════════════════════════════════════════════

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

# ══════════════════════════════════════════════════════════════════════════════
