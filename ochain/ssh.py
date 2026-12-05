from .wmi import *  # noqa: F401,F403
from . import wmi as _wmi
globals().update({k: v for k, v in vars(_wmi).items() if not k.startswith("__")})

#   MODULE 4 — SSH EXPOSURE CHECK  [T1021]
# ══════════════════════════════════════════════════════════════════════════════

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

# ══════════════════════════════════════════════════════════════════════════════
