from .menu import *  # noqa: F401,F403
from . import menu as _menu
globals().update({k: v for k, v in vars(_menu).items() if not k.startswith("__")})

# ══════════════════════════════════════════════════════════════════════════════
#   CLI ARG PARSING
# ══════════════════════════════════════════════════════════════════════════════


def export_mitre_coverage(out_path: str) -> str:
    """Export MITRE ATT&CK coverage map as JSON + CSV (defensive reporting)."""
    coverage = []
    for key, meta in MITRE_MAP.items():
        coverage.append({"module_key": key, **meta})
    # Detection expectations derived from techniques
    detections = []
    for item in coverage:
        detections.append({
            "technique": item["technique"],
            "tactic": item["tactic"],
            "name": item["name"],
            "expected_signal": f"Alert on indicators for {item['name']} ({item['technique']})",
            "sources": ["EDR", "SIEM", "Auditd", "NDR"],
        })
    payload = {
        "tool": APP_NAME,
        "version": VERSION,
        "developer": DEVELOPER,
        "website": WEBSITE,
        "generated_utc": now_iso(),
        "purpose": "Propagation-path discovery & host BAS — MITRE coverage",
        "mitre_map": coverage,
        "expected_detections": detections,
    }
    path = Path(out_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(str(path), payload)
    csv_path = str(path).rsplit(".", 1)[0] + ".csv"
    write_csv(csv_path, coverage)
    ok(f"MITRE JSON → {path}")
    ok(f"MITRE CSV  → {csv_path}")
    return str(path)


def export_detection_report(out_path: str) -> str:
    """Export purple-team expected detection checklist."""
    rows = []
    for key, meta in MITRE_MAP.items():
        rows.append({
            "module_key": key,
            "technique": meta["technique"],
            "tactic": meta["tactic"],
            "name": meta["name"],
            "validate": f"Confirm detection/coverage for {meta['technique']} during OChain {key} module",
            "severity_hint": "High" if meta["tactic"] in ("Credential Access", "Privilege Escalation", "Lateral Movement") else "Medium",
        })
    payload = {
        "tool": APP_NAME,
        "version": VERSION,
        "generated_utc": now_iso(),
        "checklist": rows,
        "notes": [
            "OChain is host-centric (SSH, privesc, shares, credentials, lateral connectivity).",
            "Pair with OCymulate for C2 HTTP/DNS beacon BAS.",
            "Only private/loopback targets by default.",
        ],
    }
    path = Path(out_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(str(path), payload)
    csv_path = str(path).rsplit(".", 1)[0] + ".csv"
    write_csv(csv_path, rows)
    ok(f"Detection JSON → {path}")
    ok(f"Detection CSV  → {csv_path}")
    return str(path)


def run_cli_module(args: argparse.Namespace) -> int:
    """Non-interactive module runner with safe defaults (localhost / private)."""
    banner()
    if not args.yes:
        err("Non-interactive --module requires --yes (affirm authorized testing).")
        nfo("Example: OChain --module ssh --dry-run --yes")
        return int(ExitCode.PERM_DENIED)

    target = args.target or "127.0.0.1"
    try:
        guard_target(target, force=False)
    except SystemExit as e:
        return int(getattr(e, "code", ExitCode.SAFETY_BLOCK) or ExitCode.SAFETY_BLOCK)

    ports: List[int] = []
    for p in str(args.ports).split(","):
        p = p.strip()
        if p.isdigit():
            ports.append(int(p))
    if not ports:
        ports = [22, 80, 443, 445, 3389]
    formats = [f.strip() for f in str(args.formats).split(",") if f.strip()] or ["json"]
    state = _new_state(args.profile, timeline=args.timeline)
    state.operator = "cli/--yes"
    dry = bool(args.dry_run)
    if dry:
        nfo("DRY-RUN mode: planning only — network probes / artifact writes skipped.")

    # Prefer /32 for single host scan
    network = target if "/" in target else f"{target}/32"
    name = args.module

    try:
        if name == "scan":
            if dry:
                log_event(state, "Scan", "scan",
                          f"DRY-RUN would scan {network} ports={ports}", "Info")
            else:
                module_scan(state, network, ports)
        elif name == "credentials":
            if dry:
                log_event(state, "Credentials", "valid_accounts",
                          "DRY-RUN credential exposure indicators", "Info")
            else:
                module_credentials(state, target, ports[0], attempts=5)
        elif name == "wmi":
            if dry:
                log_event(state, "Exec", "sys_info", "DRY-RUN exec discovery", "Info")
            else:
                module_wmi(state)
        elif name == "ssh":
            if dry:
                log_event(state, "SSH", "lateral_ssh", "DRY-RUN SSH exposure", "Info")
            else:
                module_ssh(state)
        elif name == "obfuscation":
            if dry:
                log_event(state, "Obfuscation", "obfuscation",
                          "DRY-RUN obfuscation artifact", "Info")
            else:
                module_obfuscation(state, cleanup=True)
        elif name == "lateral":
            if dry:
                log_event(state, "Lateral", "remote_svc",
                          f"DRY-RUN lateral to {target}", "Info")
            else:
                module_lateral_movement(state, [target])
        elif name == "privesc":
            if dry:
                log_event(state, "Privesc", "sudo_check", "DRY-RUN privesc", "Info")
            else:
                module_privesc(state)
        elif name == "shares":
            if dry:
                log_event(state, "Shares", "net_share", "DRY-RUN shares", "Info")
            else:
                module_shares(state)
        elif name == "full":
            if dry:
                for mod, key in [("scan", "scan"), ("ssh", "lateral_ssh"),
                                 ("privesc", "sudo_check"), ("shares", "net_share")]:
                    log_event(state, mod, key, f"DRY-RUN full-chain step: {mod}", "Info")
            else:
                module_full_chain(
                    state, network, ports, target, ports[0], 5,
                    skip_obf=False, skip_priv=False, skip_share=False,
                )
    except SystemExit as e:
        return int(getattr(e, "code", ExitCode.SAFETY_BLOCK) or ExitCode.SAFETY_BLOCK)

    print_summary(state, args.profile)
    # Attach detection checklist into report via save_report's build_report path:
    # monkey-patch expected detections onto state via a log note
    log_event(state, "Reporting", "scan",
              f"Events this run: {len(state.events)} (see MITRE fields in report)",
              "Info")
    save_report(state, args.profile, save_timeline=args.timeline, formats=formats)
    # Also write a sidecar detection checklist next to reports
    try:
        out = Path(load_config().get("report_dir", abs_path(REPORT_DIR)))
        export_detection_report(str(out / f"ochain_detections_{state.session_id}.json"))
    except Exception as exc:
        warn(f"Detection sidecar skipped: {exc}")
    return int(ExitCode.OK)



def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="OChain",
        description=(
            f"OChain {VERSION} — Propagation Path Discovery & Host BAS Engine\n"
            f"Developer: {DEVELOPER}   Website: {WEBSITE}\n\n"
            "Safe, non-destructive purple team simulation for authorized environments.\n"
            "Focus: host propagation paths (SSH/privesc/shares/credentials) + MITRE mapping."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(f"""
        Examples:
          OChain                                 # Interactive TUI
          OChain --help
          OChain --mitre-export /tmp/ochain_mitre.json
          OChain --detection-report /tmp/ochain_detections.json
          OChain --module ssh --dry-run --yes
          OChain --module privesc --formats json,csv --yes

        Modules: scan, credentials, wmi, ssh, obfuscation, lateral, privesc, shares, full

        {WEBSITE}  |  {DEVELOPER}
        """)
    )
    parser.add_argument("--version", action="version",
                        version=f"OChain {VERSION} by {DEVELOPER} — {WEBSITE}")
    parser.add_argument("--module", metavar="NAME",
                        choices=["scan", "credentials", "wmi", "ssh", "obfuscation",
                                 "lateral", "privesc", "shares", "full"],
                        help="Run a single module non-interactively (safe defaults)")
    parser.add_argument("--target", default="127.0.0.1",
                        help="Target host (private/loopback only; default 127.0.0.1)")
    parser.add_argument("--ports", default="22,80,443,445,3389",
                        help="Comma-separated ports for scan/lateral")
    parser.add_argument("--profile", default="normal",
                        choices=["stealth", "normal", "noisy"])
    parser.add_argument("--dry-run", action="store_true",
                        help="Plan/report only — skip network probes and file writes")
    parser.add_argument("--formats", default="json",
                        help="Report formats: json,csv,html,xml (comma-separated)")
    parser.add_argument("--mitre-export", metavar="FILE",
                        help="Export MITRE ATT&CK coverage JSON (+CSV) and exit")
    parser.add_argument("--detection-report", metavar="FILE",
                        help="Export expected-detection checklist JSON and exit")
    parser.add_argument("--timeline", action="store_true",
                        help="Enable JSONL timeline logging")
    parser.add_argument("--yes", "--i-authorize", action="store_true",
                        dest="yes",
                        help="Non-interactive: affirm authorized testing (required for --module)")
    return parser.parse_args()

def _sigint_handler(sig, frame):
    print(color(f"\n\n  [!] Interrupted — {WEBSITE}  🦉\n", C.YELLOW))
    _flog("warning", "OChain interrupted (SIGINT)")
    sys.exit(ExitCode.INTERRUPTED)
