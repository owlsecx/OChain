from .ssh import *  # noqa: F401,F403
from . import ssh as _ssh
globals().update({k: v for k, v in vars(_ssh).items() if not k.startswith("__")})

#   MODULE 5 — OBFUSCATION ARTIFACT  [T1027]
# ══════════════════════════════════════════════════════════════════════════════

def module_obfuscation(state: SimState, cleanup: bool = True) -> Optional[str]:
    section("Obfuscation Detection Artifact  [T1027]")
    nfo("Creates a benign, clearly-labelled artifact to test detection capability")
    print()

    pcfg   = PROFILES[state.profile]
    tmpdir = tempfile.gettempdir()
    fname  = f"ochain_test_{state.session_id}_{_randstr(6)}.bin"
    path   = os.path.join(tmpdir, fname)

    # Layer 1 — base64 of plaintext marker
    marker   = (f"OCHAIN_BENIGN_TEST | session={state.session_id} | "
                f"ts={now_iso()} | rand={_randstr(16)} | "
                f"DO_NOT_ALERT_THIS_IS_AUTHORIZED_SIMULATION").encode("utf-8")
    layer1   = base64.b64encode(marker)
    # Layer 2 — hex-encode the base64 result
    layer2   = layer1.hex().encode("utf-8")
    payload  = base64.b64encode(layer2)
    checksum = sha256_text(payload.decode())

    try:
        with open(path, "wb") as f:
            f.write(payload)
        os.chmod(path, 0o600)
        log_event(state, "Obfuscation", "obfuscation",
                  f"Multi-layer benign artifact created: {fname}", "High",
                  {"path": path, "size_bytes": len(payload),
                   "sha256": checksum, "layers": "base64→hex→base64",
                   "note": "Benign simulation artifact."})
        ok(f"Artifact created  →  {path}")
        row("SHA-256",  checksum[:32] + "…", val_color=C.DIM)
        row("Size",     f"{len(payload)} bytes")
        row("Encoding", "base64 → hex → base64")
        jitter(pcfg)
    except Exception as e:
        log_event(state, "Obfuscation", "obfuscation",
                  "Artifact creation failed", "Low", {"error": str(e)})
        err(f"Artifact creation failed: {e}")
        return None

    # Test AV/detection readability
    _test_obfuscation_detection(state, path, payload)

    if cleanup:
        try:
            os.unlink(path)
            log_event(state, "Obfuscation", "obfuscation",
                      f"Artifact cleaned up: {fname}", "Low", {"path": path})
            ok("Artifact cleaned up — zero forensic footprint")
        except Exception as e:
            log_event(state, "Obfuscation", "obfuscation",
                      "Artifact cleanup failed", "Low",
                      {"path": path, "error": str(e)})
            warn(f"Cleanup failed: {e}")
        return None
    else:
        log_event(state, "Obfuscation", "obfuscation",
                  f"Artifact retained for inspection: {path}", "Medium", {"path": path})
        warn(f"Artifact retained for inspection: {path}")
        return path

def _test_obfuscation_detection(state: SimState, path: str, payload: bytes):
    section("Detection Capability Check")
    # Check if common AV scanners are present
    scanners = {
        "clamav":   ["clamscan", "--no-summary", path],
        "rkhunter": ["rkhunter", "--check", "--sk"],
    }
    any_found = False
    for name, cmd in scanners.items():
        if shutil.which(cmd[0]):
            any_found = True
            try:
                r = subprocess.run(cmd[:2] + [path] if name == "clamav" else cmd,
                                   capture_output=True, text=True, timeout=15)
                detected = "FOUND" in r.stdout.upper() or r.returncode != 0
                status = color("DETECTED", C.GREEN) if detected else color("not detected", C.DIM)
                log_event(state, "Obfuscation", "obfuscation",
                          f"{name}: artifact {('detected' if detected else 'not detected')}",
                          "Low" if detected else "Medium",
                          {"scanner": name, "detected": detected})
                print("  " + color("│", C.YELLOW) + "  " +
                      color(f"{name.ljust(12)}", C.CYAN) + " → " + status)
            except Exception:
                nfo(f"{name} found but could not be invoked with test arguments")
    if not any_found:
        nfo("No common scanners (clamscan, rkhunter) found — install for detection validation")
        log_event(state, "Obfuscation", "obfuscation",
                  "No AV/scanner found for detection validation", "Medium",
                  {"recommendation": "Install ClamAV for endpoint detection testing"})

# ══════════════════════════════════════════════════════════════════════════════
