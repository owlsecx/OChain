from .helptext import *  # noqa: F401,F403
from . import helptext as _helptext
globals().update({k: v for k, v in vars(_helptext).items() if not k.startswith("__")})

#   CONFIGURATION PERSISTENCE
# ══════════════════════════════════════════════════════════════════════════════

def load_config() -> Dict[str, Any]:
    cfg_path = abs_path(CONFIG_FILE)
    defaults: Dict[str, Any] = {
        "default_profile": "normal",
        "default_cidr":    "192.168.1.0/24",
        "default_ports":   "22 445 3389 135 139 5985 80 443",
        "report_formats":  "json html csv",
        "log_enabled":     "true",
        "log_path":        abs_path(LOG_FILE),
        "report_dir":      abs_path(REPORT_DIR),
    }
    if not os.path.exists(cfg_path):
        return defaults
    try:
        cp = configparser.ConfigParser()
        cp.read(cfg_path)
        if cp.has_section("ochain"):
            for k in defaults:
                if cp.has_option("ochain", k):
                    defaults[k] = cp.get("ochain", k)
    except Exception:
        pass
    return defaults

def save_config(cfg: Dict[str, Any]):
    cfg_path = abs_path(CONFIG_FILE)
    cp = configparser.ConfigParser()
    cp["ochain"] = {k: str(v) for k, v in cfg.items()}
    try:
        with open(cfg_path, "w") as f:
            cp.write(f)
        ok(f"Config saved → {cfg_path}")
    except Exception as e:
        err(f"Could not save config: {e}")

def config_interactive():
    clear_screen(); banner()
    print_header("Configuration")
    cfg = load_config()
    print()
    nfo("Current configuration:")
    for k, v in cfg.items():
        row(k, v, width=22)
    print()
    if _prompt_bool("Edit configuration?", False):
        cfg["default_profile"] = _prompt("Default profile (stealth/normal/noisy)",
                                         cfg["default_profile"])
        cfg["default_cidr"]    = _prompt("Default network CIDR", cfg["default_cidr"])
        cfg["default_ports"]   = _prompt("Default ports", cfg["default_ports"])
        cfg["report_formats"]  = _prompt("Report formats (json html csv xml)",
                                         cfg["report_formats"])

        # ── Storage paths ─────────────────────────────────────────────────────
        print()
        nfo("Storage paths (press Enter to keep current):")
        new_report_dir = _prompt("Reports output directory", cfg.get("report_dir", abs_path(REPORT_DIR)))
        new_report_dir = os.path.expanduser(new_report_dir.strip())
        if new_report_dir:
            try:
                os.makedirs(new_report_dir, exist_ok=True)
                cfg["report_dir"] = os.path.abspath(new_report_dir)
                ok(f"Reports directory set → {cfg['report_dir']}")
            except Exception as e:
                err(f"Cannot create directory: {e} — keeping current path")

        log_en = _prompt_bool("Enable file logging?",
                              cfg.get("log_enabled","true").lower() == "true")
        cfg["log_enabled"] = str(log_en).lower()

        if log_en:
            new_log_path = _prompt("Log file path", cfg.get("log_path", abs_path(LOG_FILE)))
            new_log_path = os.path.expanduser(new_log_path.strip())
            if new_log_path:
                try:
                    os.makedirs(os.path.dirname(os.path.abspath(new_log_path)) or ".", exist_ok=True)
                    cfg["log_path"] = os.path.abspath(new_log_path)
                    ok(f"Log file set → {cfg['log_path']}")
                except Exception as e:
                    err(f"Cannot set log path: {e} — keeping current path")

        save_config(cfg)

# ══════════════════════════════════════════════════════════════════════════════
