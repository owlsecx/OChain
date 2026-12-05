from .shares import *  # noqa: F401,F403
from . import shares as _shares
globals().update({k: v for k, v in vars(_shares).items() if not k.startswith("__")})

#   MODULE 9 — FULL CHAIN
# ══════════════════════════════════════════════════════════════════════════════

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

# ══════════════════════════════════════════════════════════════════════════════
