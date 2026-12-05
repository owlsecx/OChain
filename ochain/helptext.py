from .interactive import *  # noqa: F401,F403
from . import interactive as _interactive
globals().update({k: v for k, v in vars(_interactive).items() if not k.startswith("__")})

#   HELP
# ══════════════════════════════════════════════════════════════════════════════

def show_help():
    W = TERM_WIDTH
    print()
    print(color("╔" + "═" * (W - 2) + "╗", C.CYAN))
    _help_title("OChain v1.0 — Help & Reference", W)
    print(color("╠" + "═" * (W - 2) + "╣", C.CYAN))

    sections = [
        ("DESCRIPTION", [
            "Advanced propagation & breach simulation engine for purple team",
            "exercises, network segmentation validation, and detection coverage",
            "testing. All modules are non-destructive and indicator-only.",
            "Designed for Debian/Linux-based security OS environments.",
        ]),
        ("SIMULATION MODULES", [
            "[1]  Network Scan           — TCP connectivity + banners   [T1046]",
            "[2]  Credential Indicators  — Auth exposure indicators     [T1078/T1110]",
            "[3]  Execution Discovery    — Sys info, processes, crons   [T1059/T1082]",
            "[4]  SSH Exposure           — Keys, config, sshd_config    [T1021.004]",
            "[5]  Obfuscation Artifact   — Multi-layer benign artifact  [T1027]",
            "[6]  Lateral Movement       — SMB/SSH/RDP connectivity     [T1021]",
            "[7]  Privilege Escalation   — Sudo, SUID, world-writable   [T1548]",
            "[8]  Share Discovery        — NFS, SMB, mounts             [T1135]",
            "[9]  Full Chain             — All 8 phases in sequence",
        ]),
        ("REPORT FORMATS", [
            "JSON  — Structured machine-readable full report",
            "HTML  — Interactive dark-mode web report with risk dashboard",
            "CSV   — Event log for SIEM import / spreadsheet analysis",
            "XML   — Enterprise SIEM/SOC compatible format",
            "JSONL — Real-time timeline (one event per line)",
        ]),
        ("SAFETY POLICY", [
            "✔  Private/loopback networks only (RFC-1918)",
            "✔  Requires explicit operator acknowledgement every run",
            "✔  Zero authentication — indicators and connectivity only",
            "✔  Zero remote execution — local benign commands only",
            "✔  All artifacts are benign, timestamped, auto-cleaned",
            "✔  No credentials stored — passwords SHA-256 hashed",
        ]),
        ("MITRE ATT&CK COVERAGE", [
            "T1046  Network Service Discovery",
            "T1021  Remote Services (connectivity only)",
            "T1021.002  SMB/Windows Admin Shares",
            "T1021.004  SSH Lateral Movement",
            "T1021.001  Remote Desktop Protocol",
            "T1078  Valid Accounts (indicator only)",
            "T1110  Brute Force (indicator only, no auth)",
            "T1059  Command Interpreter (local benign)",
            "T1027  Obfuscated Files (multi-layer benign)",
            "T1082  System Information Discovery",
            "T1057  Process Discovery",
            "T1053  Scheduled Task/Job",
            "T1547  Boot/Startup Locations",
            "T1548  Abuse Elevation Control (sudo/SUID)",
            "T1548.001  SUID/GUID Binaries",
            "T1552  Unsecured Credentials",
            "T1083  File & Directory Discovery",
            "T1135  Network Share Discovery",
            "T1222  File & Directory Permissions",
            "T1610  Deploy Container",
            "T1614  System Location Discovery",
        ]),
        ("EXECUTION PROFILES", [
            "stealth — threads=20   timeout=1.2s  jitter=0.08–0.35  (Low noise/slow)",
            "normal  — threads=60   timeout=0.8s  jitter=0.01–0.12  (Balanced)",
            "noisy   — threads=150  timeout=0.5s  jitter=0.00–0.02  (Fast/high noise)",
        ]),
        ("COMMAND LINE", [
            f"OChain                                 # Interactive TUI",
            f"OChain --help                          # This screen",
            f"OChain --version                       # Print version",
        ]),
    ]
    for title, lines in sections:
        _help_section(title, lines, W)
    print(color("╚" + "═" * (W - 2) + "╝", C.CYAN))
    print()

def _help_title(text: str, W: int):
    padded = text.center(W - 2)
    print(color("║", C.CYAN) + color(padded, C.BOLD, C.WHITE) + color("║", C.CYAN))

def _help_section(title: str, lines: List[str], W: int):
    inner = W - 4
    header_line = f"  ┌─ {title}"
    hpad = inner - len(header_line)
    print(color("║", C.CYAN) + color(header_line, C.YELLOW, C.BOLD) +
          " " * max(hpad, 0) + "  " + color("║", C.CYAN))
    for line in lines:
        padded_line = f"  │  {line}"
        lpad = inner - len(padded_line)
        print(color("║", C.CYAN) + color(padded_line, C.WHITE) +
              " " * max(lpad, 0) + "  " + color("║", C.CYAN))
    blank = " " * (W - 2)
    print(color("║", C.CYAN) + blank + color("║", C.CYAN))

# ══════════════════════════════════════════════════════════════════════════════
