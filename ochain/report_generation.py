from __future__ import annotations

from . import logging_setup

import os
import platform
import socket
import subprocess
from collections import Counter
from dataclasses import asdict
from datetime import datetime
from typing import Any, Dict, List, Optional

from .configuration_persistence import load_config
from .constants_enumerations import APP_NAME, DEVELOPER, MITRE_MAP, REPORT_DIR, SEV_CLR, VERSION, WEBSITE
from .data_classes import SimState
from .event_logging_engine import _current_user
from .file_i_o_helpers import atomic_write_json, write_csv, write_html_report, write_xml_report
from .configuration_persistence import abs_path
from .network_utilities import get_local_ip
from .terminal_colors_styles import C, color
from .data_classes import compute_risk, elapsed_str, now_iso, ok, print_header, risk_bar, risk_color, row, section, sev_color

def build_report(state: SimState, profile: str) -> Dict[str, Any]:
    risk     = compute_risk(state.events)
    mitre_cov = sorted({
        e.mitre.get("technique", "?")
        for e in state.events if e.mitre
    })
    tactic_cov = sorted({
        e.mitre.get("tactic", "")
        for e in state.events if e.mitre.get("tactic")
    })
    events_dicts = [e.to_dict() for e in state.events]

    return {
        "tool":            APP_NAME,
        "version":         VERSION,
        "developer":       DEVELOPER,
        "website":         WEBSITE,
        "generated_utc":   now_iso(),
        "session_id":      state.session_id,
        "operator":        state.operator,
        "profile":         profile,
        "elapsed_seconds": round(state.elapsed, 2),
        "host": {
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "kernel":   _get_kernel_version(),
            "local_ip": get_local_ip(),
            "user":     _current_user(),
            "uid_gid":  f"{os.getuid()}:{os.getgid()}" if hasattr(os, "getuid") else "N/A",
        },
        "total_events":    len(state.events),
        "risk":            risk,
        "mitre_coverage":  mitre_cov,
        "tactic_coverage": tactic_cov,
        "reachable_hosts": [asdict(h) for h in state.hosts],
        "hardening_recommendations": _generate_hardening_report(state),
        "events":          events_dicts,
    }


def _get_kernel_version() -> str:
    try:
        return subprocess.check_output(["uname", "-r"], text=True, timeout=3).strip()
    except Exception:
        return platform.release() or "N/A"


def _generate_hardening_report(state: SimState) -> List[Dict[str, str]]:
    recs = []
    sevs = Counter(e.severity for e in state.events)
    techs = Counter(e.mitre_key for e in state.events)

    if sevs.get("Critical", 0) > 0:
        recs.append({
            "priority": "IMMEDIATE",
            "category": "Critical Findings",
            "action":   "Address all Critical-severity findings before next business day",
            "mitre":    "Multiple",
        })
    if techs.get("bruteforce", 0) > 0:
        recs.append({
            "priority": "HIGH",
            "category": "Credential Security",
            "action":   "Implement account lockout: max 5 attempts, 15-min lockout, SIEM alerting",
            "mitre":    "T1110",
        })
    if techs.get("lateral_ssh", 0) > 5:
        recs.append({
            "priority": "HIGH",
            "category": "SSH Hardening",
            "action":   "Disable PasswordAuthentication, enforce key-only SSH, deploy SSH bastion",
            "mitre":    "T1021.004",
        })
    if techs.get("lateral_smb", 0) > 0:
        recs.append({
            "priority": "HIGH",
            "category": "SMB Hardening",
            "action":   "Disable SMBv1, block ports 445/139 at perimeter, enable SMB signing",
            "mitre":    "T1021.002",
        })
    if techs.get("suid_check", 0) > 0:
        recs.append({
            "priority": "MEDIUM",
            "category": "SUID Binaries",
            "action":   "Audit all SUID/GUID binaries, remove unnecessary bits, monitor with auditd",
            "mitre":    "T1548.001",
        })
    if techs.get("cred_files", 0) > 0:
        recs.append({
            "priority": "HIGH",
            "category": "Credential Files",
            "action":   "Audit file permissions on sensitive configs/keys, implement secrets manager",
            "mitre":    "T1552",
        })
    if techs.get("container", 0) > 0:
        recs.append({
            "priority": "CRITICAL",
            "category": "Container Security",
            "action":   "Never run privileged containers, use seccomp profiles, enable AppArmor/SELinux",
            "mitre":    "T1610",
        })
    recs.append({
        "priority": "MEDIUM",
        "category": "Monitoring",
        "action":   "Deploy SIEM, enable auditd, ship logs to centralized SIEM (Wazuh/ELK)",
        "mitre":    "General",
    })
    recs.append({
        "priority": "LOW",
        "category": "Regular Exercises",
        "action":   "Schedule quarterly purple team exercises to continuously validate controls",
        "mitre":    "General",
    })
    return recs


def save_report(
    state:         SimState,
    profile:       str,
    save_timeline: bool = True,
    formats:       Optional[List[str]] = None,
) -> Dict[str, str]:
    if formats is None:
        formats = ["json", "html", "csv", "xml"]

    report  = build_report(state, profile)
    _cfg    = load_config()
    out_dir = _cfg.get("report_dir", abs_path(REPORT_DIR))
    os.makedirs(out_dir, exist_ok=True)
    ts      = datetime.now().strftime("%Y%m%d_%H%M%S")
    base    = os.path.join(out_dir, f"ochain_report_{state.session_id}_{ts}")
    paths   = {}

    if "json" in formats:
        p = base + ".json"
        atomic_write_json(p, report)
        paths["json"] = p
        ok(f"JSON report  →  {p}")

    if "html" in formats:
        p = base + ".html"
        write_html_report(p, report)
        paths["html"] = p
        ok(f"HTML report  →  {p}")

    if "csv" in formats:
        p = base + "_events.csv"
        rows = []
        for e in state.events:
            d = e.to_dict()
            rows.append({
                "ts_utc":    d["ts_utc"],
                "module":    d["module"],
                "severity":  d["severity"],
                "technique": d["mitre"].get("technique", ""),
                "tactic":    d["mitre"].get("tactic", ""),
                "action":    d["action"],
            })
        write_csv(p, rows)
        paths["csv"] = p
        ok(f"CSV events   →  {p}")

    if "xml" in formats:
        p = base + ".xml"
        write_xml_report(p, report)
        paths["xml"] = p
        ok(f"XML report   →  {p}")

    if save_timeline and state.timeline_path and os.path.exists(state.timeline_path):
        ok(f"Timeline     →  {state.timeline_path}")
        paths["timeline"] = state.timeline_path

    return paths


def print_summary(state: SimState, profile: str):
    risk   = compute_risk(state.events)
    score  = risk["risk_score"]
    level  = risk["risk_level"]
    rclr   = risk_color(score)
    sev_bd = risk["severity_breakdown"]

    print_header("Simulation Summary", f"Session {state.session_id}  |  {elapsed_str(state.elapsed)}")

    section("Risk Assessment")
    print("  " + color("│", C.YELLOW) + "  " +
          color("Score  ", C.CYAN) + risk_bar(score) +
          color(f"  {score}/100", rclr, C.BOLD) +
          color(f"  [{level}]", rclr))

    section("Severity Breakdown")
    for sev in ("Critical", "High", "Medium", "Low", "Info"):
        cnt  = sev_bd.get(sev, 0)
        sclr = sev_color(sev) if cnt else C.DIM
        bar_w = int((cnt / max(len(state.events), 1)) * 20)
        bar  = color("▪" * bar_w, sclr) + color("▫" * (20 - bar_w), C.DIM)
        print("  " + color("│", C.YELLOW) + "  " +
              color(sev.ljust(10), sclr) +
              color(f" {cnt:4d}  ", C.WHITE) + bar)

    row("Total events", len(state.events))

    # MITRE ATT&CK Coverage
    mitre_cov = sorted({
        e.mitre.get("technique", "?")
        for e in state.events if e.mitre
    })
    if mitre_cov:
        section("MITRE ATT&CK Coverage")
        for tech in mitre_cov:
            name = next((v["name"] for v in MITRE_MAP.values()
                         if v.get("technique") == tech), "")
            tact = next((v.get("tactic","") for v in MITRE_MAP.values()
                         if v.get("technique") == tech), "")
            print("  " + color("│", C.YELLOW) + "  " +
                  color(tech.ljust(14), C.YELLOW) +
                  color(tact.ljust(22), C.DIM) +
                  color(name[:35], C.WHITE))

    # Reachable hosts summary
    if state.hosts:
        section(f"Reachable Hosts ({len(state.hosts)})")
        for h in state.hosts[:8]:
            print("  " + color("│", C.YELLOW) + "  " +
                  color(h.ip.ljust(18), C.CYAN) +
                  color(h.os_hint.ljust(22), C.MAGENTA) +
                  color(" ".join(h.services[:4]), C.DIM))

    # Hardening highlights
    recs = _generate_hardening_report(state)
    criticals = [r for r in recs if r["priority"] in ("IMMEDIATE", "CRITICAL", "HIGH")]
    if criticals:
        section("Top Hardening Actions")
        for rec in criticals[:5]:
            print("  " + color("│", C.YELLOW) + "  " +
                  color(f"[{rec['priority']:<9}]", SEV_CLR.get(
                      "Critical" if rec["priority"] in ("IMMEDIATE","CRITICAL") else "High",
                      C.WHITE)) + "  " +
                  color(rec["action"][:65], C.WHITE))

    section("Session")
    row("Profile",   profile,             val_color=C.MAGENTA)
    row("Elapsed",   elapsed_str(state.elapsed), val_color=C.TEAL)
    row("Session ID",state.session_id,    val_color=C.DIM)
    if state.operator:
        row("Operator", state.operator,   val_color=C.DIM)
