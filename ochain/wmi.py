from .credentials import *  # noqa: F401,F403
from . import credentials as _credentials
globals().update({k: v for k, v in vars(_credentials).items() if not k.startswith("__")})

#   MODULE 3 — WMI / EXECUTION INDICATOR  [T1059]
# ══════════════════════════════════════════════════════════════════════════════

def module_wmi(state: SimState):
    section("Execution Indicator  [T1059 · T1082]")
    nfo("Local benign commands only — no remote execution, no exploitation")
    print()

    log_event(state, "Execution", "cmd",
              "Execution indicator simulation started", "Low",
              {"os": platform.system(), "node": platform.node()})

    # System information discovery (T1082)
    _run_sys_info(state)

    # Process discovery (T1057)
    _run_proc_discovery(state)

    # Scheduled task indicator (T1053)
    _run_sched_indicator(state)

    # Startup locations check (T1547)
    _run_startup_check(state)

    ok("Execution indicator module complete")

def _run_sys_info(state: SimState):
    section("System Information Discovery  [T1082]")
    info = {
        "hostname":       socket.gethostname(),
        "platform":       platform.platform(),
        "machine":        platform.machine(),
        "processor":      platform.processor() or "N/A",
        "python_version": platform.python_version(),
        "user":           _current_user(),
        "uid_gid":        f"{os.getuid()}:{os.getgid()}" if hasattr(os, "getuid") else "N/A",
        "cwd":            os.getcwd(),
        "local_ip":       get_local_ip(),
    }
    for k, v in info.items():
        row(k, str(v)[:60])
    log_event(state, "Execution", "sys_info",
              "System information enumerated (local)", "Medium",
              info)

    # Kernel version on Linux
    if platform.system() == "Linux":
        try:
            kver = subprocess.check_output(["uname", "-r"], text=True, timeout=5).strip()
            row("kernel", kver)
            log_event(state, "Execution", "env_disc",
                      f"Kernel version: {kver}", "Low",
                      {"kernel": kver})
        except Exception:
            pass

def _run_proc_discovery(state: SimState):
    section("Process Discovery  [T1057]")
    try:
        if platform.system() == "Linux":
            result = subprocess.run(
                ["ps", "aux", "--sort=-%cpu"],
                capture_output=True, text=True, timeout=10
            )
            lines = result.stdout.strip().splitlines()[:15]
            for line in lines[1:]:
                cols  = line.split(None, 10)
                if len(cols) >= 11:
                    user_proc = cols[0]
                    pid       = cols[1]
                    cpu       = cols[2]
                    cmd       = cols[10][:50]
                    print("  " + color("│", C.YELLOW) + "  " +
                          color(f"PID {pid:<7}", C.CYAN) +
                          color(f"{user_proc:<12}", C.TEAL) +
                          color(f"CPU {cpu}%  ", C.DIM) +
                          color(cmd, C.WHITE))
            log_event(state, "Execution", "proc_disc",
                      f"Process list enumerated — {len(lines)-1} processes visible", "Medium",
                      {"process_count": len(lines)-1})
        else:
            log_event(state, "Execution", "proc_disc",
                      "Process discovery indicator logged (non-Linux)", "Low")
            nfo("Process discovery: indicator logged (non-Linux OS)")
    except Exception as e:
        log_event(state, "Execution", "proc_disc",
                  "Process discovery failed", "Low", {"error": str(e)})

def _run_sched_indicator(state: SimState):
    section("Scheduled Task Locations  [T1053]")
    cron_paths = [
        "/etc/crontab", "/var/spool/cron", "/etc/cron.d",
        "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
        f"/var/spool/cron/crontabs/{_current_user()}",
    ]
    found = []
    for p in cron_paths:
        exists = os.path.exists(p)
        status = color("FOUND", C.ORANGE) if exists else color("absent", C.DIM)
        print("  " + color("│", C.YELLOW) + "  " +
              color(p.ljust(45), C.CYAN) + status)
        if exists:
            found.append(p)
    log_event(state, "Execution", "sched_task",
              f"Scheduled task locations checked — {len(found)} present", "Low",
              {"found_paths": found})

def _run_startup_check(state: SimState):
    section("Persistence / Startup Locations  [T1547]")
    startup_paths = [
        "/etc/rc.local", "/etc/init.d", "/etc/systemd/system",
        "/usr/lib/systemd/system", "/etc/profile.d",
        os.path.expanduser("~/.bashrc"), os.path.expanduser("~/.bash_profile"),
        os.path.expanduser("~/.profile"), os.path.expanduser("~/.config/autostart"),
        "/etc/xdg/autostart",
    ]
    for p in startup_paths:
        exists = os.path.exists(p)
        status = color("EXISTS", C.YELLOW) if exists else color("absent", C.DIM)
        print("  " + color("│", C.YELLOW) + "  " +
              color(p.ljust(45), C.CYAN) + status)
    log_event(state, "Execution", "startup",
              "Startup/persistence locations enumerated", "Low",
              {"paths_checked": len(startup_paths)})

def _current_user() -> str:
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        return os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"

# ══════════════════════════════════════════════════════════════════════════════
