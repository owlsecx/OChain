<h1 align="center">🦉 OChain</h1>

<p align="center"><b>Propagation Path Discovery and Host BAS Engine</b><br/>
with recon, credential indicators, SSH and privesc checks, and a MITRE ATT&CK map.</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ODefense-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OChain/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. This is a non-destructive simulation: no exploitation and no real authentication. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OChain is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OChain is a safe, non-destructive propagation-path and breach-and-attack
simulation engine for authorised purple-team work. It discovers host
propagation paths (SSH, privilege-escalation indicators, shares, credential
exposure), maps MITRE ATT&CK coverage and validates network segmentation.
Safety guards restrict it to private or loopback targets and require explicit
operator authorisation. Artifacts are benign, timestamped and auto-cleaned.
`--dry-run` plans and reports without network probes or file writes.

---

## 💭 Why I built this

I wanted a purple-team helper that stays on the host I am allowed to test,
never tries a real login, and still shows the paths an attacker would look
for — open ports, SSH key hygiene, sudo and SUID, shares, leftover
credentials — with a MITRE map I can hand to the blue team. The safety
guards and the dry-run mode are there so it cannot wander onto a public
target by mistake.

---

## ✨ Features

- Non-destructive modules: scan, credentials, wmi, ssh, obfuscation, lateral, privesc, shares, full chain
- MITRE ATT&CK coverage export (`--mitre-export`) and expected-detection checklist (`--detection-report`)
- Safety guards: private / loopback targets only, explicit `--yes` / `--i-authorize` required for CLI modules
- `--dry-run` to plan and report without probes or writes
- Stealth / normal / noisy profiles
- JSON, CSV, HTML and XML report formats
- Optional JSONL timeline logging
- Interactive menu or single-module CLI

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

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
python3 -m ochain --help
```

---

## 🚀 Usage

```bash
OChain                                              # interactive menu
OChain --mitre-export /tmp/ochain_mitre.json
OChain --detection-report /tmp/ochain_detections.json
OChain --module ssh --dry-run --yes
OChain --module privesc --formats json,csv --yes
```

Modules: `scan`, `credentials`, `wmi`, `ssh`, `obfuscation`, `lateral`, `privesc`, `shares`, `full`.

`--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
ochain/__init__.py
ochain/__main__.py
ochain/chain.py
ochain/cli.py
ochain/config.py
ochain/core.py
ochain/credentials.py
ochain/entry.py
ochain/helptext.py
ochain/interactive.py
ochain/lateral.py
ochain/menu.py
ochain/net.py
ochain/obfuscation.py
ochain/privesc.py
ochain/reportgen.py
ochain/reports.py
ochain/scan.py
ochain/shares.py
ochain/ssh.py
ochain/wmi.py
```

---

## 🔍 Transparency

OChain is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OChain/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OChain is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
