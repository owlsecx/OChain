from .lateral import *  # noqa: F401,F403
from . import lateral as _lateral
globals().update({k: v for k, v in vars(_lateral).items() if not k.startswith("__")})

#   MODULE 7 — PRIVILEGE ESCALATION INDICATORS  [T1548]
# ══════════════════════════════════════════════════════════════════════════════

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

# ══════════════════════════════════════════════════════════════════════════════
