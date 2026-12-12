from __future__ import annotations

from . import logging_setup

from .constants_enumerations import VERSION
from .terminal_colors_styles import C, color
from .data_classes import _divider

def banner():
    print(color(r"""
  ██████╗  ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗
 ██╔═══██╗██╔════╝██║  ██║██╔══██╗██║████╗  ██║
 ██║   ██║██║     ███████║███████║██║██╔██╗ ██║
 ██║   ██║██║     ██╔══██║██╔══██║██║██║╚██╗██║
 ╚██████╔╝╚██████╗██║  ██║██║  ██║██║██║ ╚████║
  ╚═════╝  ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝
""", C.CYAN, C.BOLD))
    print(color(f"  Propagation Path Discovery & Host BAS Engine  {VERSION}", C.MAGENTA, C.BOLD))
    print(color("  Scan · Lateral Movement · Credentials · SSH · Obfuscation · MITRE", C.WHITE))
    print()
    print(color("  Developer : ", C.DIM) + color("khaled.s.haddad", C.CYAN) +
          color("   |   Website : ", C.DIM) + color("owlsec.org", C.CYAN) +
          color("   |   Platform : ", C.DIM) + color("Debian/Linux", C.GREEN))
    _divider()
    print()
