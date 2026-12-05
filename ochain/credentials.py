from .scan import *  # noqa: F401,F403
from . import scan as _scan
globals().update({k: v for k, v in vars(_scan).items() if not k.startswith("__")})

#   MODULE 2 — CREDENTIAL INDICATORS  [T1078 / T1110]
# ══════════════════════════════════════════════════════════════════════════════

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

# ══════════════════════════════════════════════════════════════════════════════
