<h1 align="center">🦉 OChain</h1>

<p align="center"><b>Host Propagation-Path Discovery & Breach-and-Attack Simulation</b><br/>
SSH · privilege escalation · shares · credentials — with MITRE ATT&CK mapping</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OAttack"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OChain/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Run against hosts you own or have explicit written permission to assess. Actions are safety-guarded and support `--dry-run`. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OChain is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OChain discovers how an attacker would propagate from a host — via SSH, privilege
escalation, shares and reusable credentials — and runs these as a safety-guarded
Breach-and-Attack Simulation (BAS). Every technique is mapped to MITRE ATT&CK,
and it can export ATT&CK-coverage and detection reports. (This is the lateral /
propagation BAS, distinct from OCymulate's C2-beacon BAS.)

---

## 💭 Why I built this

BAS tools are usually heavy SaaS agents. On an authorised engagement I just want
to answer "from this host, where could an attacker go next, and would we detect
it" — enumerate the SSH trust, the sudo misconfig, the open share, the reused
credential, run each as a guarded simulation, and get the ATT&CK coverage and the
detections it should have fired. I wanted that as one offline tool with a dry-run
and hard safety guards, not a cloud platform. That is OChain.

---

## ✨ Features

- **Propagation-path discovery** — SSH trust, privesc, shares, credentials
- **Breach-and-Attack Simulation** of each technique, **safety-guarded** with `--dry-run`
- **MITRE ATT&CK** mapping for every event
- **ATT&CK coverage** export (`--mitre-export`) and **detection report** (`--detection-report`)
- Profiles (stealth / normal / noisy), structured exit codes, file logging
- Interactive menu + non-interactive CLI modules

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OChain` from the
[v1.0 release](https://github.com/owlsecx/OChain/releases/tag/v1.0):

```bash
chmod +x OChain
./OChain --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OChain.git
cd OChain
python3 -m ochain --help        # run in place
pip install .                  # or install the `OChain` command
```

---

## 🚀 Usage

```bash
OChain                                    # interactive menu
OChain --mitre-export coverage.txt        # ATT&CK coverage (offline)
OChain --detection-report detections.txt  # detection report (offline)
OChain --module <name> --target <host> --dry-run
OChain --version            # print version and exit
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ochain/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OChain.desktop
ochain/
ochain/__init__.py
ochain/__main__.py
ochain/banner.py
ochain/cli_arg_parsing.py
ochain/configuration_persistence.py
ochain/constants_enumerations.py
ochain/data_classes.py
ochain/event_logging_engine.py
ochain/file_i_o_helpers.py
ochain/help.py
ochain/interactive_module_launchers.py
ochain/logging_setup.py
ochain/main_menu.py
ochain/network_utilities.py
ochain/report_generation.py
ochain/safety_guards.py
ochain/terminal_colors_styles.py
```

---

## 🔍 Transparency

OChain is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OChain/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
