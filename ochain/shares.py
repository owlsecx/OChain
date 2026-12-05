from .privesc import *  # noqa: F401,F403
from . import privesc as _privesc
globals().update({k: v for k, v in vars(_privesc).items() if not k.startswith("__")})

#   MODULE 8 — NETWORK SHARE DISCOVERY  [T1135]
# ══════════════════════════════════════════════════════════════════════════════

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

# ══════════════════════════════════════════════════════════════════════════════
