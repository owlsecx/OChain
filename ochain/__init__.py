"""OChain — Propagation Path Discovery and Host BAS Engine."""

from .core import APP_NAME, VERSION, DEVELOPER, WEBSITE

_ORDER = ['core', 'reports', 'net', 'scan', 'credentials', 'wmi', 'ssh', 'obfuscation', 'lateral', 'privesc', 'shares', 'chain', 'reportgen', 'interactive', 'helptext', 'config', 'menu', 'cli', 'entry']

def _share_namespace():
    """Give every module the same names the original single file had, so
    later helpers are visible to earlier ones at call time."""
    import importlib
    mods = []
    ns = {}
    for name in _ORDER:
        mod = importlib.import_module(f"{__name__}.{name}")
        mods.append(mod)
        ns.update({k: v for k, v in vars(mod).items() if not k.startswith("__")})
    for mod in mods:
        vars(mod).update(ns)

_share_namespace()

__all__ = ["APP_NAME", "VERSION", "DEVELOPER", "WEBSITE"]

